"""
Switch SSH command runner — fixed, allow-listed CLI commands on a network
switch over the machine's own OpenSSH client, **standard library only**
(Python ≥ 3.9). ONE implementation for the webapp (webapp/switch_ssh.py,
local path) and the remote agent (`switch-query` executor) — the agent
file embeds this module verbatim between
`# === BEGIN/END embedded shared/switch_ssh_runner.py ===` markers and
tests/agents/test_agent.py asserts byte equality. It transports commands
and raw output; parsing is a vendor driver's job, not this module's.

Security contract (standing rules, docs/RemoteAgents.md):

* The agent never runs a command it receives. A task carries
  `command_id` + validated `args`; the command text comes from
  `SWITCH_COMMANDS` here, every argument matched against its regex.
* The password is never in argv, never in a task payload, never logged,
  never on disk. `ssh` is started with `SSH_ASKPASS` pointing at a helper
  script in a private temp dir (0700/0600); the helper prints the password
  from an environment variable set only for that child process.
  `SSH_ASKPASS_REQUIRE=force` (OpenSSH ≥ 8.4), plus `DISPLAY` and a new
  session (no controlling tty) so older clients take the askpass path too.
  The helper also touches a marker file; if ssh fails without ever running
  the helper, the client does not honour SSH_ASKPASS and the run fails
  with a clear error — there is NO fallback that echoes the password.
* Host key pinning: the task carries `host_key` ("<type> <base64>") which is
  written to a temp known_hosts (`StrictHostKeyChecking=yes`). With an empty
  key and `tofu=True`, the key is learned first (ssh-keyscan, or an auth-less
  ssh run for families keyscan cannot talk to) and the result returns it as
  `host_key` so the server can pin it. No key and no TOFU → refused.
* Every temp file is removed in `finally`; the child is killed on timeout.

Per-family behaviour (paging prologue, exit command, prompt shape, CLI error
lines, MAC rendering, pager remnants, extra ssh algorithms, how the host key
is learned, whether stdin is paced on the prompt) is DATA in
`FAMILY_PROFILES` next to `SWITCH_COMMANDS`; the code paths read the
profile and never branch on a family name. Adding a family = one entry in
each table (docs/SwitchSSH-IOS.md § Adding a family).
"""

import ipaddress
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

MAX_OUTPUT_BYTES = 512 * 1024
DEFAULT_TIMEOUT_S = 30
SSH_BIN = "ssh"
KEYSCAN_BIN = "ssh-keyscan"
PASSWORD_ENV = "SWITCH_SSH_PASSWORD"
MARK_ENV = "SWITCH_SSH_HELPER_MARK"

MAC_RE = r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"
PORT_RE = r"^[0-9]{1,3}(:[0-9]{1,3})?$"
# Cisco: MAC rendered dotted (hhhh.hhhh.hhhh); interface names in short or
# long form, slot/module/port — nothing else (no spaces, ranges or "|").
MAC_CISCO_RE = r"^[0-9a-f]{4}(\.[0-9a-f]{4}){2}$"
IOS_PORT_RE = (r"^(Fa|Gi|Te|Po|FastEthernet|GigabitEthernet|TenGigabitEthernet|Port-channel)"
               r"[0-9]{1,2}(/[0-9]{1,3}){0,2}$")
VLAN_RE = r"^(?:[1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])$"

# {os_family: {command_id: (template, {arg: regex})}} — add families here
# (and a FAMILY_PROFILES entry below).
SWITCH_COMMANDS = {
    "exos": {
        "fdb_mac":          ("show fdb {mac}", {"mac": MAC_RE}),
        "fdb_all":          ("show fdb", {}),
        "port_info":        ("show ports {port} information detail", {"port": PORT_RE}),
        "poe_port":         ("show inline-power info ports {port}", {"port": PORT_RE}),
        "lldp_neighbors":   ("show lldp neighbors", {}),
        "lldp_port_detail": ("show lldp ports {port} neighbors detailed", {"port": PORT_RE}),
        "version":          ("show version", {}),
        "switch_info":      ("show switch", {}),
        "poe_summary":      ("show inline-power", {}),
        "ports_info_all":   ("show ports information", {}),
        # VLAN id -> name (EXOS config commands address VLANs by name).
        "vlans_all":        ("show vlan", {}),
    },
    # Cisco Catalyst classic IOS 12.1/12.2 (2950/2960/3550/3560/3750): read-only,
    # user EXEC level. The `*_legacy` ids are the older hyphenated spelling
    # (`show mac-address-table`); a caller falls back to them when the modern
    # form answers "% Invalid input". NOT yet verified against a real device.
    "ios": {
        "fdb_mac":          ("show mac address-table address {mac}", {"mac": MAC_CISCO_RE}),
        "fdb_mac_legacy":   ("show mac-address-table address {mac}", {"mac": MAC_CISCO_RE}),
        "fdb_all":          ("show mac address-table", {}),
        "fdb_all_legacy":   ("show mac-address-table", {}),
        "port_info":        ("show interfaces {port} switchport", {"port": IOS_PORT_RE}),
        "port_status":      ("show interfaces {port} status", {"port": IOS_PORT_RE}),
        "ports_info_all":   ("show interfaces status", {}),
        "poe_port":         ("show power inline {port}", {"port": IOS_PORT_RE}),
        "poe_summary":      ("show power inline", {}),
        "cdp_neighbors":    ("show cdp neighbors detail", {}),
        "cdp_port_detail":  ("show cdp neighbors {port} detail", {"port": IOS_PORT_RE}),
        "lldp_neighbors":   ("show lldp neighbors detail", {}),
        "lldp_port_detail": ("show lldp neighbors {port} detail", {"port": IOS_PORT_RE}),
        "etherchannel":     ("show etherchannel summary", {}),
        "version":          ("show version", {}),
        # Port actions' pre-reads (still read-only, user EXEC level).
        "vlan_exists":      ("show vlan id {vlan}", {"vlan": VLAN_RE}),
        "port_description": ("show interfaces {port} description", {"port": IOS_PORT_RE}),
    },
}

# ── Port actions (WRITE path) ────────────────────────────────────────────
#
# A SEPARATE allow-list, reached only by `run_ssh_action` (and the agent's
# `switch-action` executor). Nothing in SWITCH_COMMANDS changes a switch and
# `build_command` / `run_ssh_commands` never look at this table, so a config
# line cannot be sent through `switch-query`.
#
# {os_family: {command_id: (template, {arg: regex}, kind, mode)}}
#   regex  matched with re.fullmatch on the value AS GIVEN (never stripped)
#   kind   "config" — changes the switch; a CLI error stops the session
#          "check"  — a read inside the session, captured for verification;
#                     a CLI error is recorded but does not stop (a PoE cycle
#                     must still restore power after a failed verify read)
#          "pause"  — nothing sent; the runner waits ACTION_PAUSE_S
#          "save"   — save to startup config; only ever the sole step of a session
#   mode   the prompt that must be showing before the line is sent
#          (profile["action_prompts"]): "exec" | "config" | "config_if" |
#          "config_any" (config or config_if)
ACTION_PORT_EXOS = r"[0-9]{1,3}(?::[0-9]{1,3})?"
# No Port-channel: actions never touch a LAG.
ACTION_PORT_IOS = (r"(?:Fa|Gi|Te|FastEthernet|GigabitEthernet|TenGigabitEthernet)"
                   r"[0-9]{1,2}(?:/[0-9]{1,3}){0,2}")
ACTION_VLAN_ID = r"(?:[1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])"
# EXOS VLAN names start with a letter; nothing that could close a quote,
# start a comment or break the command line.
ACTION_VLAN_NAME = r"[A-Za-z][A-Za-z0-9_.\-]{0,31}"
# Descriptions: 1-64 chars, letters / digits / space (not at either end) and
# _ . : / @ # + - only. No quotes, `?`, CR / LF or control characters.
ACTION_TEXT = r"[A-Za-z0-9_.:/@#+\-](?:[A-Za-z0-9 _.:/@#+\-]{0,62}[A-Za-z0-9_.:/@#+\-])?"
ACTION_PAUSE_S = 5
# A prompt counts once the output has been quiet this long (a prompt-looking
# line followed by more output is not the end of the answer).
ACTION_QUIET_S = 0.2
DEFAULT_ACTION_TIMEOUT_S = 90
MAX_ACTION_STEPS = 32
MAX_ACTION_PAUSES = 2

SWITCH_ACTION_COMMANDS = {
    # ExtremeXOS 30.x / Switch Engine — no config mode; every line at the
    # admin prompt ("Name.N #"). UNVERIFIED against a device.
    "exos": {
        "cfg_poe_disable":       ("disable inline-power ports {port}", {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_poe_enable":        ("enable inline-power ports {port}", {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_port_disable":      ("disable ports {port}", {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_port_enable":       ("enable ports {port}", {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_vlan_add_untagged": ("configure vlan {vlan_name} add ports {port} untagged",
                                  {"vlan_name": ACTION_VLAN_NAME, "port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_vlan_add_tagged":   ("configure vlan {vlan_name} add ports {port} tagged",
                                  {"vlan_name": ACTION_VLAN_NAME, "port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_vlan_delete_port":  ("configure vlan {vlan_name} delete ports {port}",
                                  {"vlan_name": ACTION_VLAN_NAME, "port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_description":       ('configure ports {port} description-string "{text}"',
                                  {"port": ACTION_PORT_EXOS, "text": ACTION_TEXT}, "config", "exec"),
        "cfg_description_clear": ("unconfigure ports {port} description-string",
                                  {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "chk_port_info":         ("show ports {port} information detail", {"port": ACTION_PORT_EXOS}, "check", "exec"),
        "chk_poe_port":          ("show inline-power info ports {port}", {"port": ACTION_PORT_EXOS}, "check", "exec"),
        "step_pause":            ("", {}, "pause", "exec"),
        "cfg_save":              ("save configuration", {}, "save", "exec"),
    },
    # Cisco classic IOS 12.x — the credential logs in at privilege 15 (prompt
    # "#"); `enable` is never sent. UNVERIFIED against a device.
    "ios": {
        "cfg_enter":             ("configure terminal", {}, "config", "exec"),
        "cfg_interface":         ("interface {port}", {"port": ACTION_PORT_IOS}, "config", "config"),
        "cfg_poe_never":         ("power inline never", {}, "config", "config_if"),
        "cfg_poe_auto":          ("power inline auto", {}, "config", "config_if"),
        "cfg_shutdown":          ("shutdown", {}, "config", "config_if"),
        "cfg_no_shutdown":       ("no shutdown", {}, "config", "config_if"),
        "cfg_access_vlan":       ("switchport access vlan {vlan}", {"vlan": ACTION_VLAN_ID}, "config", "config_if"),
        "cfg_description":       ("description {text}", {"text": ACTION_TEXT}, "config", "config_if"),
        "cfg_description_clear": ("no description", {}, "config", "config_if"),
        "cfg_trunk_vlan_add":    ("switchport trunk allowed vlan add {vlan}", {"vlan": ACTION_VLAN_ID},
                                  "config", "config_if"),
        "cfg_trunk_vlan_remove": ("switchport trunk allowed vlan remove {vlan}", {"vlan": ACTION_VLAN_ID},
                                  "config", "config_if"),
        "cfg_end":               ("end", {}, "config", "config_any"),
        "chk_poe_port":          ("show power inline {port}", {"port": ACTION_PORT_IOS}, "check", "exec"),
        "chk_port_status":       ("show interfaces {port} status", {"port": ACTION_PORT_IOS}, "check", "exec"),
        "chk_switchport":        ("show interfaces {port} switchport", {"port": ACTION_PORT_IOS}, "check", "exec"),
        "chk_description":       ("show interfaces {port} description", {"port": ACTION_PORT_IOS}, "check", "exec"),
        "step_pause":            ("", {}, "pause", "exec"),
        "cfg_save":              ("write memory", {}, "save", "exec"),
    },
}

# Output that tells us the exec-mode attempt did not actually run the command.
INVALID_MARKERS = ("Invalid input", "% Invalid", "%% Invalid", "command not found")

# EXOS prompt: optional "* " (unsaved config) and/or a parenthesised status
# such as "(Software Upgrade Required) " or "(pending-AAA) ", then
# "SysName.N" where N counts commands, then "#" (admin) or ">" (user). A
# stack prefixes the slot it runs on: "Slot-2 SysName.N >" (Switch Engine 32
# stack, lab 2026-11-25) — without it every multi-command session on a stack
# was split on the bare stdin echo and came back with empty outputs.
_PROMPT_RE = re.compile(r"^\s*(?:\*\s*)?(?:\([^)]*\)\s*)?\*?\s*(?:Slot-\d+\s+)?[\w.\-]+(\.\d+)?\s*[#>]\s*$")
# Same prompt followed by a space, used to recognise "prompt > command" echoes.
_PROMPT_PREFIX_RE = _PROMPT_RE
# IOS prompt: "hostname>" (user EXEC) or "hostname#" (privileged); no command
# counter, no space before the typed command ("Switch>show version").
_IOS_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*[>#]\s*$")

# Port actions: the prompt says which mode the session is in. EXOS has one
# mode ("#" = an admin account, ">" = a user account — refused); IOS has
# privileged EXEC "Sw#", user EXEC "Sw>" (refused) and the config modes.
_EXOS_ADMIN_PROMPT_RE = re.compile(r"^\s*(?:\*\s*)?(?:\([^)]*\)\s*)?\*?\s*[\w.\-]+(\.\d+)?\s*#\s*$")
_EXOS_USER_PROMPT_RE = re.compile(r"^\s*(?:\*\s*)?(?:\([^)]*\)\s*)?\*?\s*[\w.\-]+(\.\d+)?\s*>\s*$")
_IOS_PRIV_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*#\s*$")
_IOS_USER_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*>\s*$")
_IOS_CONFIG_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*\(config\)#\s*$")
_IOS_CONFIG_IF_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*\(config-if\)#\s*$")
_YES_NO_QUESTION_RE = re.compile(r"\((?:y/N|y/n|Y/N|Y/n|y or n)\)\s*:?\s*$")
# Anything that looks like the switch waiting for an answer — never answered
# unless it is an allow-listed question of a save step.
_ANY_QUESTION_RE = re.compile(r"(?:\?\s*|\[confirm\]\s*|\((?:y|yes)\s*(?:/|or)\s*(?:n|no)\)\s*:?\s*|"
                              r"\[(?:y|yes)\s*/\s*(?:n|no)\]\s*:?\s*)$", re.IGNORECASE)

# Per-family transport behaviour. Every code path reads these keys; adding a
# family = a SWITCH_COMMANDS entry + a profile here, no code branches.
#   label                  human name used in error messages
#   prologue               lines sent first in an interactive session (paging off)
#   exit_command           last line of an interactive session
#   prompt_re              a line that is only a prompt (no command after it)
#   exec_rejected_markers  substrings meaning "exec mode did not run it" →
#                          retry interactively (empty output always counts)
#   cli_error_re           a CLI error line; when set, every result carries
#                          "cli_error" (that line, or ""); None: key absent
#   mac_style              how a {mac} argument is rendered: "colon" | "cisco_dotted"
#   pager_re               pager remnant deleted before backspaces are applied
#   erase_backspaces       apply \b erasures in captured output
#   scrolled_echo_prefix   what a line editor puts in front of a horizontally
#                          scrolled long echo ("Sw>$ress-table address …")
#   pace_input             write each stdin line only once the prompt shows
#                          (for CLIs that may drop type-ahead at login)
#   pace_idle_s            …or after that many seconds without output
#   inband_login_re        a credential prompt INSIDE the session — refused,
#                          we never type a password into a CLI
#   exec_share             share of the budget for the exec attempt; when it
#                          times out, fall back to interactive. None: whole
#                          budget and a timeout is a failure
#   ssh_algorithms         ((ssh option, `ssh -Q` query, names, required), …)
#                          appended with "+"; only names this client lists
#                          are passed; a required option with none → refused
#   host_key_probe         TOFU: "keyscan" (ssh-keyscan) | "ssh" (an auth-less
#                          ssh run with the family's algorithms + accept-new)
#   ssh_log_level          ssh LogLevel (stderr is only read on failure)
#   rsa_key_fix            error text when the host's RSA key is too small ("" = none)
#   negotiation_hint       error text when algorithm negotiation fails ("" = none)
# Port actions (run_ssh_action only):
#   action_prompts         {mode: regex} — "exec" must be the PRIVILEGED prompt;
#                          "user" (an unprivileged login) is refused before
#                          anything is sent (stage "privilege")
#   action_error_re        a CLI error line in a line's output → stop
#   action_answers         {name: (question regex, answer)} — the ONLY
#                          questions ever answered, and only on a "save" step
#   exit_answer            (question regex, answer) on the final exit, or None
#                          (EXOS may ask whether to save on logout → "n")
#   config_exit            line that leaves config mode after an error ("" = none)
FAMILY_PROFILES = {
    "exos": {
        "label": "ExtremeXOS / Switch Engine",
        # Both spellings: EXOS 30.x accepts the legacy `disable clipaging` (and
        # prints "use new command"), Switch Engine 31+/32 only honours `disable
        # cli paging` (seen on the lab's X435 — the old form was ignored and a
        # long `show ports` stalled at "Press <SPACE> to continue"). The one
        # that doesn't apply just prints an error into the prologue, which is
        # discarded.
        "prologue": ("disable clipaging", "disable cli paging"),
        "exit_command": "exit",
        "prompt_re": _PROMPT_RE,
        "exec_rejected_markers": INVALID_MARKERS,
        "cli_error_re": None,
        "mac_style": "colon",
        "pager_re": None,
        "erase_backspaces": False,
        "scrolled_echo_prefix": None,
        "pace_input": False,
        "pace_idle_s": None,
        "inband_login_re": None,
        "exec_share": None,
        "ssh_algorithms": (),
        "host_key_probe": "keyscan",
        "ssh_log_level": "ERROR",
        "rsa_key_fix": "",
        "negotiation_hint": "",
        "action_prompts": {"exec": _EXOS_ADMIN_PROMPT_RE, "user": _EXOS_USER_PROMPT_RE},
        # "Error: …", "ERROR: …", "%% Invalid input detected at '^' marker." …
        "action_error_re": re.compile(r"^[ \t]*(?:%|error\b)[^\n]*$", re.MULTILINE | re.IGNORECASE),
        # `save configuration` asks "Do you want to save configuration to
        # primary.cfg and overwrite it? (y/N)".
        "action_answers": {"save": (_YES_NO_QUESTION_RE, "y")},
        "exit_answer": (_YES_NO_QUESTION_RE, "n"),
        "config_exit": "",
    },
    "ios": {
        "label": "Cisco IOS 12.x",
        "prologue": ("terminal length 0",),
        "exit_command": "exit",
        "prompt_re": _IOS_PROMPT_RE,
        "exec_rejected_markers": INVALID_MARKERS + ("% Incomplete command", "% Ambiguous command",
                                                    "% Unknown command", "--More--"),
        "cli_error_re": re.compile(r"^[ \t]*%[ \t]*(?:Invalid input detected|Incomplete command|"
                                   r"Ambiguous command|Unknown command)[^\n]*$", re.MULTILINE),
        "mac_style": "cisco_dotted",
        # " --More-- " followed by the backspaces / spaces / backspaces that erase it.
        "pager_re": re.compile(r" ?--More-- ?(?:\x08+ *\x08+|\x08+)?"),
        "erase_backspaces": True,
        "scrolled_echo_prefix": "$",
        "pace_input": True,
        "pace_idle_s": 3.0,
        "inband_login_re": re.compile(r"^\s*(?:Username|Password):\s*$", re.IGNORECASE),
        "exec_share": 0.5,
        "ssh_algorithms": (
            ("KexAlgorithms", "kex", ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
                                      "diffie-hellman-group-exchange-sha1"), True),
            ("Ciphers", "cipher", ("aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc"), False),
            ("MACs", "mac", ("hmac-sha1", "hmac-md5"), False),
            # Harmless (pubkey auth stays off), but a client too old to know the
            # option name would refuse the whole command line — so it is probed
            # like the rest and dropped when `ssh -Q` does not know it.
            ("PubkeyAcceptedAlgorithms", "PubkeyAcceptedAlgorithms", ("ssh-rsa",), False),
        ),
        # ssh-keyscan cannot be told to offer legacy KEX / CBC ciphers (its
        # proposal is fixed; checked against OpenSSH 10.5 + a group1/group14-
        # sha1 + CBC-only server: "no acceptable kex algorithm").
        "host_key_probe": "ssh",
        # OpenSSH prints "Unable to negotiate …" and "Invalid key length" only
        # at INFO and above — at ERROR the run would end with a bare exit 255.
        "ssh_log_level": "INFO",
        "rsa_key_fix": ("the switch's RSA host key is shorter than this OpenSSH client accepts "
                        "(1024 bits minimum; RequiredRSASize). Regenerate it on the switch with "
                        "`crypto key generate rsa modulus 2048`, then re-pin the host key"),
        "negotiation_hint": ("Cisco IOS 12.x only offers diffie-hellman-group1/14-sha1 key exchange, "
                             "CBC ciphers and hmac-sha1/md5 — this OpenSSH client must still "
                             "support them"),
        "action_prompts": {"exec": _IOS_PRIV_PROMPT_RE, "user": _IOS_USER_PROMPT_RE,
                           "config": _IOS_CONFIG_PROMPT_RE, "config_if": _IOS_CONFIG_IF_PROMPT_RE},
        # Any line starting with "%" — except a syslog message
        # ("%LINK-3-UPDOWN: …"), which reports, it does not refuse.
        "action_error_re": re.compile(r"^[ \t]*%(?![A-Z0-9_]+-\d-[A-Z0-9_]+[ \t]*:)[^\n]*$", re.MULTILINE),
        "action_answers": {},           # `write memory` asks nothing on 12.x
        "exit_answer": None,
        "config_exit": "end",
    },
}

# Kept as names for importers; derived from the profiles.
SESSION_PROLOGUE = {f: list(p["prologue"]) for f, p in FAMILY_PROFILES.items()}
SESSION_EPILOGUE = {f: [p["exit_command"]] for f, p in FAMILY_PROFILES.items()}

_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\-]{0,63}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)*$")
_HOST_KEY_RE = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|ssh-dss)\s+[A-Za-z0-9+/=]+$")
_KEY_TYPE_PREFERENCE = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256",
                        "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")


class SwitchCommandError(ValueError):
    """A command_id / os_family / argument that is not allow-listed."""


class _PermanentHostKeyError(SwitchCommandError):
    """A host-key discovery failure a retry cannot fix (key too small,
    no common algorithm)."""


# ── Command building ─────────────────────────────────────────────────────

_MAC_RENDER = {
    "colon": lambda h: ":".join(h[i:i + 2] for i in range(0, 12, 2)),
    "cisco_dotted": lambda h: ".".join(h[i:i + 4] for i in range(0, 12, 4)),
}


def _normalise_mac(value, style="colon"):
    """Any separator form (colon / dash / dotted / bare) → the family's
    style; the input unchanged when it is not 12 hex digits (the regex then
    refuses it)."""
    raw = re.sub(r"[^0-9a-fA-F]", "", str(value or ""))
    if len(raw) != 12:
        return str(value or "")
    return _MAC_RENDER[style](raw.lower())


# {arg name: f(value, profile)}
_ARG_NORMALISERS = {"mac": lambda value, profile: _normalise_mac(value, profile["mac_style"])}


def family_profile(os_family):
    """The FAMILY_PROFILES entry for `os_family`, or SwitchCommandError."""
    profile = FAMILY_PROFILES.get(str(os_family or ""))
    if profile is None or str(os_family or "") not in SWITCH_COMMANDS:
        raise SwitchCommandError(
            f"unknown os_family {os_family!r} (known: {', '.join(sorted(SWITCH_COMMANDS))})")
    return profile


def build_command(os_family, command_id, args=None):
    """(command_text, normalised_args) for an allow-listed command, or
    SwitchCommandError. Every placeholder in the template must be matched
    by a validated argument; extra args are refused."""
    profile = family_profile(os_family)
    family = SWITCH_COMMANDS[str(os_family)]
    entry = family.get(str(command_id or ""))
    if entry is None:
        raise SwitchCommandError(
            f"unknown command_id {command_id!r} for {os_family} "
            f"(allowed: {', '.join(sorted(family))})")
    template, spec = entry
    args = dict(args or {}) if isinstance(args, dict) else {}
    extra = sorted(set(args) - set(spec))
    if extra:
        raise SwitchCommandError(f"unexpected argument(s) for {command_id}: {', '.join(extra)}")
    clean = {}
    for name, regex in spec.items():
        value = args.get(name)
        if value is None or str(value).strip() == "":
            raise SwitchCommandError(f"{command_id} needs argument {name!r}")
        value = str(value).strip()
        norm = _ARG_NORMALISERS.get(name)
        if norm is not None:
            value = norm(value, profile)
        if not re.match(regex, value):
            raise SwitchCommandError(f"invalid {name} {str(args.get(name))!r} for {command_id}")
        clean[name] = value
    return template.format(**clean), clean


def build_commands(os_family, commands):
    """Validate a task's `commands` list up front (before any secret is
    redeemed or any connection opened). Returns
    [{"command_id", "args", "command"}] or raises SwitchCommandError."""
    if not isinstance(commands, (list, tuple)) or not commands:
        raise SwitchCommandError("commands must be a non-empty list of {command_id, args}")
    out = []
    for item in commands:
        if not isinstance(item, dict):
            raise SwitchCommandError("each command must be an object {command_id, args}")
        text, clean = build_command(os_family, item.get("command_id"), item.get("args"))
        out.append({"command_id": str(item.get("command_id")), "args": clean, "command": text})
    return out


# ── Target validation ────────────────────────────────────────────────────

def _check_host(host):
    host = str(host or "").strip()
    if not host:
        raise SwitchCommandError("host required")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if host.startswith("-") or not _HOSTNAME_RE.match(host) or len(host) > 253:
        raise SwitchCommandError(f"invalid host {host!r}")
    return host


def _check_port(port):
    try:
        port = int(port or 22)
    except (TypeError, ValueError):
        raise SwitchCommandError(f"invalid port {port!r}")
    if not 1 <= port <= 65535:
        raise SwitchCommandError(f"invalid port {port!r}")
    return port


def _check_username(username):
    username = str(username or "").strip()
    if not _USERNAME_RE.match(username):
        raise SwitchCommandError("invalid or missing username")
    return username


def normalise_host_key(value):
    """"<type> <base64>" with single spaces, or "" when absent/malformed."""
    parts = str(value or "").split()
    if len(parts) >= 2:
        candidate = f"{parts[0]} {parts[1]}"
        if _HOST_KEY_RE.match(candidate):
            return candidate
    return ""


def _preferred_key(lines):
    """The preferred "<type> <base64>" among known_hosts-style lines
    ("<host> <type> <base64>"), or ""."""
    found = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            key = normalise_host_key(f"{parts[1]} {parts[2]}")
            if key and parts[1] not in found:
                found[parts[1]] = key
    for ktype in _KEY_TYPE_PREFERENCE:
        if ktype in found:
            return found[ktype]
    return ""


# ── ssh client capabilities (per family legacy algorithms) ──────────────

_SSH_QUERY_CACHE = {}


def _ssh_query(binary, query):
    """Set of names `ssh -Q <query>` lists, or None when the client refuses
    the query. Cached per (binary, query) for the life of the process."""
    cache_key = (binary, query)
    if cache_key in _SSH_QUERY_CACHE:
        return _SSH_QUERY_CACHE[cache_key]
    names = None
    try:
        proc = subprocess.run([binary, "-Q", query], capture_output=True, text=True,
                              timeout=10, start_new_session=True)
        if proc.returncode == 0:
            names = set((proc.stdout or "").split())
    except (OSError, subprocess.SubprocessError):
        names = None
    _SSH_QUERY_CACHE[cache_key] = names
    return names


def _ssh_version(binary):
    cache_key = (binary, "-V")
    if cache_key not in _SSH_QUERY_CACHE:
        text = ""
        try:
            proc = subprocess.run([binary, "-V"], capture_output=True, text=True,
                                  timeout=10, start_new_session=True)
            text = ((proc.stderr or "") + (proc.stdout or "")).strip().splitlines()
            text = text[0][:120] if text else ""
        except (OSError, subprocess.SubprocessError):
            text = ""
        _SSH_QUERY_CACHE[cache_key] = text
    return _SSH_QUERY_CACHE[cache_key] or "unknown version"


def family_ssh_options(binary, profile):
    """(["-o", "Option=+a,b", …], error) for the profile's extra algorithms,
    keeping only names this client supports (an unknown name after "+" is a
    fatal config error in ssh). `error` is set when a required option has no
    supported name at all."""
    opts = []
    for option, query, names, required in profile["ssh_algorithms"]:
        supported = _ssh_query(binary, query) or set()
        usable = [n for n in names if n in supported]
        if usable:
            opts += ["-o", f"{option}=+{','.join(usable)}"]
        elif required:
            return [], (f"this machine's OpenSSH ({_ssh_version(binary)}) is too new for "
                        f"{profile['label']}: it supports none of the {option} the switch needs "
                        f"({', '.join(names)}). Run the query from a machine (or agent) whose "
                        f"OpenSSH still has one of them")
    return opts, None


# ── Host key discovery (TOFU) ────────────────────────────────────────────

def _host_key_failure(stderr, profile):
    """A clear message for a key-discovery / connection failure, or None."""
    low = (stderr or "").lower()
    if profile.get("rsa_key_fix") and "invalid key length" in low:
        return _PermanentHostKeyError(profile["rsa_key_fix"])
    if profile.get("negotiation_hint") and ("unable to negotiate" in low or "no matching" in low):
        lines = [ln for ln in (stderr or "").strip().splitlines() if ln.strip()]
        return _PermanentHostKeyError(f"algorithm negotiation failed ({lines[-1][:200]}) — "
                                      f"{profile['negotiation_hint']}")
    return None


def keyscan(host, port, timeout_s):
    """Run ssh-keyscan and return "<type> <base64>" of the preferred key, or
    raise SwitchCommandError. Only used when the task allows TOFU."""
    binary = shutil.which(KEYSCAN_BIN)
    if not binary:
        raise SwitchCommandError("ssh-keyscan not found on this machine")
    argv = [binary, "-p", str(port), "-T", str(max(1, int(timeout_s))),
            "-t", "ed25519,rsa,ecdsa", host]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=max(2, int(timeout_s)) + 5, start_new_session=True)
    except subprocess.TimeoutExpired:
        raise SwitchCommandError(f"ssh-keyscan timed out after {timeout_s}s")
    except OSError as exc:
        raise SwitchCommandError(f"ssh-keyscan failed to start: {exc}")
    key = _preferred_key((proc.stdout or "").splitlines())
    if key:
        return key
    err = (proc.stderr or "").strip().splitlines()
    raise SwitchCommandError("ssh-keyscan returned no host key" + (f": {err[-1]}" if err else ""))


def ssh_probe_host_key(binary, host, port, username, timeout_s, extra_opts, profile):
    """Learn the host key with an ssh run that cannot authenticate: every
    auth method off (BatchMode, no password / keyboard-interactive / pubkey),
    `-N` (no session even if a server accepted "none"), the family's extra
    algorithms, StrictHostKeyChecking=accept-new into an empty temp
    known_hosts. No password exists in this child's environment. Returns
    "<type> <base64>" or raises SwitchCommandError."""
    tmpdir = tempfile.mkdtemp(prefix="fea-switch-")
    try:
        os.chmod(tmpdir, 0o700)
        known_hosts = os.path.join(tmpdir, "known_hosts")
        _write_private(known_hosts, "")
        argv = [binary, "-p", str(port), "-l", username,
                "-o", "BatchMode=yes",
                "-o", "PasswordAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no",
                "-o", "PubkeyAuthentication=no",
                "-o", f"ConnectTimeout={max(1, int(timeout_s))}",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "HostKeyAlgorithms=+ssh-rsa"] + list(extra_opts) + [
                "-o", f"UserKnownHostsFile={known_hosts}",
                "-o", f"GlobalKnownHostsFile={known_hosts}",
                "-o", "HashKnownHosts=no",
                "-o", "UpdateHostKeys=no",
                "-o", f"LogLevel={profile['ssh_log_level']}",
                "-N", "-T", "--", host]
        env = {k: v for k, v in os.environ.items()
               if k not in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", PASSWORD_ENV, MARK_ENV)}
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  env=env, timeout=max(2, int(timeout_s)) + 5,
                                  start_new_session=True)
            stderr = proc.stderr or ""
        except subprocess.TimeoutExpired:
            stderr = "host key probe timed out"   # a key may still have been recorded
        except OSError as exc:
            raise SwitchCommandError(f"ssh failed to start: {exc}")
        with open(known_hosts, encoding="utf-8", errors="replace") as f:
            key = _preferred_key(f.read().splitlines())
        if key:
            return key
        failure = _host_key_failure(stderr, profile)
        if failure is not None:
            raise failure
        lines = [ln for ln in stderr.strip().splitlines() if ln.strip()]
        raise SwitchCommandError("host key probe learned no key" + (f": {lines[-1][:200]}" if lines else ""))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ── The SSH run ──────────────────────────────────────────────────────────

def _write_private(path, text, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", newline="\n") as f:
        f.write(text)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _write_askpass_helper(tmpdir):
    """The SSH_ASKPASS helper: prints $SWITCH_SSH_PASSWORD, touches the
    marker file. POSIX → sh script; Windows → .cmd that delegates to this
    very interpreter (batch cannot echo arbitrary characters safely)."""
    if os.name == "nt":
        path = os.path.join(tmpdir, "askpass.cmd")
        py = sys.executable.replace('"', "")
        body = ('@echo off\r\n"%s" -c "import os,sys;open(os.environ[\'%s\'],\'w\').close();'
                'sys.stdout.write(os.environ[\'%s\']+chr(10))"\r\n' % (py, MARK_ENV, PASSWORD_ENV))
        _write_private(path, body, 0o700)
        return path
    path = os.path.join(tmpdir, "askpass.sh")
    body = ("#!/bin/sh\n"
            ': > "$%s"\n'
            'printf \'%%s\\n\' "$%s"\n' % (MARK_ENV, PASSWORD_ENV))
    _write_private(path, body, 0o700)
    os.chmod(path, stat.S_IRWXU)
    return path


def _known_hosts_line(host, port, host_key):
    entry = host if port == 22 else f"[{host}]:{port}"
    return f"{entry} {host_key}\n"


def _ssh_argv(binary, host, port, username, known_hosts, timeout_s,
              remote_command=None, force_tty=False, extra_opts=(), log_level="ERROR"):
    argv = [binary, "-p", str(port), "-l", username,
            "-o", "BatchMode=no",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "PreferredAuthentications=password",
            "-o", "PubkeyAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", f"ConnectTimeout={max(1, int(timeout_s))}",
            "-o", "StrictHostKeyChecking=yes",
            # Many switches (ExtremeXOS 30.x/31.x among them) still sign the
            # host key with legacy ssh-rsa (SHA-1), which OpenSSH ≥ 8.8 refuses
            # by default. The key itself stays pinned in known_hosts; this only
            # re-allows that signature algorithm so the connection can start.
            "-o", "HostKeyAlgorithms=+ssh-rsa"]
    argv += list(extra_opts)
    argv += ["-o", f"UserKnownHostsFile={known_hosts}",
             "-o", f"GlobalKnownHostsFile={known_hosts}",
             "-o", f"LogLevel={log_level}"]
    if force_tty:
        argv += ["-tt"]
    else:
        argv += ["-T"]
    argv += ["--", host]
    if remote_command is not None:
        argv.append(remote_command)
    return argv


def _child_env(askpass_helper, marker, password):
    env = dict(os.environ)
    env["SSH_ASKPASS"] = askpass_helper
    env["SSH_ASKPASS_REQUIRE"] = "force"
    env.setdefault("DISPLAY", "none")
    env[MARK_ENV] = marker
    env[PASSWORD_ENV] = password
    return env


def _apply_backspaces(text):
    """Apply \b erasures line by line (a backspace never crosses a newline)."""
    if "\x08" not in text:
        return text
    out = []
    for ch in text:
        if ch == "\x08":
            if out and out[-1] != "\n":
                out.pop()
        else:
            out.append(ch)
    return "".join(out)


def _clean(text, profile=None):
    """Terminal escapes always; the family's pager remnants and backspace
    erasures when its profile asks for them."""
    text = strip_ansi(text)
    if profile is not None:
        if profile.get("pager_re") is not None:
            text = profile["pager_re"].sub("", text)
        if profile.get("erase_backspaces"):
            text = _apply_backspaces(text)
    return text


def _trim(text, profile=None):
    text = _clean(text, profile)
    if len(text) > MAX_OUTPUT_BYTES:
        return text[:MAX_OUTPUT_BYTES] + f"\n[... output truncated at {MAX_OUTPUT_BYTES} bytes]\n"
    return text


def _run_child(argv, env, timeout_s, stdin_text=None):
    """(exit_code, stdout, stderr, timed_out). Kills the child on timeout."""
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, start_new_session=True)
    try:
        out, err = proc.communicate(input=(stdin_text or "").encode("utf-8", "replace"),
                                    timeout=max(1.0, float(timeout_s)))
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            out, err = proc.communicate(timeout=5)
        except Exception:  # noqa: BLE001 — the child is dead; nothing more to collect
            out, err = b"", b""
        return proc.returncode, _decode(out), _decode(err), True
    return proc.returncode, _decode(out), _decode(err), False


def _run_child_paced(argv, env, timeout_s, lines, profile):
    """Interactive run for CLIs that may drop type-ahead: each stdin line is
    written only once the switch shows its prompt (a fresh one, after what
    we last wrote), or after `pace_idle_s` without output (once it has
    printed anything) so an unexpected prompt shape degrades to plain
    type-ahead instead of hanging.
    (exit_code, stdout, stderr, timed_out, inband_login)."""
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, start_new_session=True)
    out_chunks, err_chunks = [], []
    cond = threading.Condition()
    state = {"len": 0, "last": time.monotonic(), "eof": False}

    def pump(stream, sink, is_out):
        while True:
            try:
                data = os.read(stream.fileno(), 4096)
            except OSError:
                data = b""
            with cond:
                if not data:
                    if is_out:
                        state["eof"] = True
                    cond.notify_all()
                    return
                sink.append(data)
                if is_out:
                    state["len"] += len(data)
                    state["last"] = time.monotonic()
                cond.notify_all()

    readers = [threading.Thread(target=pump, args=(proc.stdout, out_chunks, True), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, err_chunks, False), daemon=True)]
    for t in readers:
        t.start()

    deadline = time.monotonic() + max(1.0, float(timeout_s))
    prompt_re = profile["prompt_re"]
    login_re = profile.get("inband_login_re")
    idle_s = float(profile.get("pace_idle_s") or 3.0)
    timed_out = inband = False
    sent_len, written_at = -1, time.monotonic()

    def tail():
        text = strip_ansi(b"".join(out_chunks)[-512:].decode("utf-8", "replace"))
        return re.split(r"[\r\n]", text)[-1]

    try:
        for line in lines:
            with cond:
                while True:
                    now = time.monotonic()
                    if now >= deadline:
                        timed_out = True
                        break
                    if state["eof"] or proc.poll() is not None:
                        break
                    if state["len"] > sent_len:
                        t = tail()
                        if prompt_re.match(t):
                            break
                        if login_re is not None and login_re.match(t):
                            inband = True
                            break
                    # Idle fallback only once the switch has said something
                    # (key exchange + login on an old switch can take a while
                    # with no output at all; typing then would be flushed).
                    if state["len"] > 0 and now - state["last"] >= idle_s \
                            and now - written_at >= idle_s:
                        break
                    cond.wait(min(0.2, max(0.01, deadline - now)))
            if timed_out or inband or state["eof"] or proc.poll() is not None:
                break
            try:
                proc.stdin.write((line + "\n").encode("utf-8", "replace"))
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                break
            with cond:
                sent_len = state["len"]
            written_at = time.monotonic()
        try:
            proc.stdin.close()
        except OSError:
            pass
        if timed_out or inband:
            proc.kill()
        try:
            proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
        for t in readers:
            t.join(timeout=5)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
    return (proc.returncode, _decode(b"".join(out_chunks)), _decode(b"".join(err_chunks)),
            timed_out, inband)


def _decode(data):
    return (data or b"").decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def _classify_ssh_failure(stderr, marker_path, profile=None):
    """(stage, message) for an ssh exit 255 / connection-level failure."""
    text = (stderr or "").strip()
    low = text.lower()
    if "host key verification failed" in low or "identification has changed" in low \
            or "no matching host key" in low or "offending" in low:
        return "connect", "host key verification failed — the pinned host_key does not " \
                          "match the switch (re-pin via TOFU if the switch was replaced)"
    if "permission denied" in low:
        if not os.path.exists(marker_path):
            return "auth", ("ssh never invoked the SSH_ASKPASS helper — this OpenSSH client "
                            "does not honour SSH_ASKPASS (Windows OpenSSH before 8.4 / no "
                            "SSH_ASKPASS_REQUIRE); password authentication cannot be done "
                            "safely on this machine")
        return "auth", "authentication failed (permission denied)"
    if profile is not None:
        family_failure = _host_key_failure(text, profile)
        if family_failure is not None:
            return "connect", str(family_failure)
    last = text.splitlines()[-1] if text else "ssh exited 255"
    return "connect", last[:300]


def _looks_invalid(output, profile=None):
    markers = INVALID_MARKERS if profile is None else profile["exec_rejected_markers"]
    return not output.strip() or any(m.lower() in output.lower() for m in markers)


# Terminal control sequences some builds emit (cursor save/restore, position
# query, reverse video on the pager line): CSI sequences, ESC 7 / ESC 8 and
# the bell. Stripped before any parsing so prompts and columns line up.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[78=>]|\x07")


def strip_ansi(text):
    return _ANSI_RE.sub("", text or "")


def _prompted_echo(line, text, profile):
    """True when `line` is a prompt followed by the echo of `text`."""
    prompt_re = profile["prompt_re"]
    if line != text and line.endswith(text) and prompt_re.match(line[: -len(text)]):
        return True
    marker = profile.get("scrolled_echo_prefix")
    if marker and marker in line:
        # Line editors scroll a long command left and show a marker in front
        # of what remains visible ("Sw>$ress-table address 0200.5e10.0001").
        head, _, rest = line.partition(marker)
        if prompt_re.match(head) and len(rest) >= 8 and text.endswith(rest):
            return True
    return False


def _split_interactive(output, prologue, commands, epilogue, profile=None):
    """Split one interactive session's output into per-command chunks by
    locating the remote echo of each command (pty echo: `prompt # cmd`,
    or the bare command when no pty). Returns a list of outputs aligned
    with `commands`, or None when the echoes cannot all be located."""
    profile = profile or FAMILY_PROFILES["exos"]
    prompt_re = profile["prompt_re"]
    lines = _clean(output, profile).replace("\r", "").split("\n")
    wanted = list(prologue) + [c["command"] for c in commands] + list(epilogue)
    positions = []
    start = 0
    for text in wanted:
        # With a pty the switch may first echo our whole stdin verbatim (bare
        # lines, before the banner — EXOS does), then echoes each command again
        # behind its prompt ("Switch1.2 > show fdb" / "Switch>show mac …") as it
        # executes. Only the prompted echo marks where that command's output
        # starts, so look for it first and fall back to a bare echo only when
        # none exists.
        hit = None
        for i in range(start, len(lines)):
            if _prompted_echo(lines[i].strip(), text, profile):
                hit = i
                break
        if hit is None:
            for i in range(start, len(lines)):
                if lines[i].strip() == text:
                    hit = i
                    break
        if hit is None:
            if text in epilogue:
                positions.append(len(lines))
                continue
            return None
        positions.append(hit)
        start = hit + 1
    chunks = []
    offset = len(prologue)
    for idx in range(len(commands)):
        a = positions[offset + idx] + 1
        b = positions[offset + idx + 1]
        body = [ln for ln in lines[a:b] if not prompt_re.match(ln)]
        chunks.append("\n".join(body).strip("\n") + ("\n" if body else ""))
    return chunks


def run_ssh_commands(host, port, username, password, commands, host_key="", tofu=False,
                     timeout=DEFAULT_TIMEOUT_S, os_family="exos"):
    """Run allow-listed `commands` ([{command_id, args}]) on `host` and return

        {"ok": true, "os_family", "host", "port", "mode": "exec"|"interactive",
         "results": [{command_id, args, command, output, exit_code, elapsed_ms
                      [, cli_error]}],
         "host_key": "<type> <base64>", "elapsed_ms"}

    or {"ok": false, "error", "stage": keyscan|connect|auth|command, ...}.
    One ssh session for a single command (exec mode, falling back to an
    interactive stdin session when the switch does not honour exec), one
    interactive session for several commands (per-session fallback when the
    output cannot be split). `cli_error` is present for families whose
    profile defines CLI error lines: the error line the switch printed for
    that command ("% Invalid input detected at '^' marker."), else ""."""
    started = time.monotonic()
    try:
        host = _check_host(host)
        port = _check_port(port)
        username = _check_username(username)
        built = build_commands(os_family, commands)
        profile = family_profile(os_family)
    except SwitchCommandError as exc:
        return {"ok": False, "error": str(exc), "stage": "command"}
    try:
        timeout = float(timeout or DEFAULT_TIMEOUT_S)
    except (TypeError, ValueError):
        timeout = float(DEFAULT_TIMEOUT_S)
    timeout = max(1.0, timeout)
    if not isinstance(password, str):
        return {"ok": False, "error": "password missing", "stage": "auth"}
    # An empty password is legitimate: EXOS's built-in read-only `user`
    # account ships without one, and the lab runs it that way.

    binary = shutil.which(SSH_BIN)
    key = normalise_host_key(host_key)
    if not key:
        if host_key and not tofu:
            return {"ok": False, "error": "malformed host_key (expected '<type> <base64>')",
                    "stage": "connect"}
        if not tofu:
            return {"ok": False, "stage": "connect",
                    "error": "no pinned host_key for this switch and TOFU not allowed"}
        if profile["host_key_probe"] == "ssh":
            if not binary:
                return {"ok": False, "error": "ssh client not found on this machine",
                        "stage": "connect"}
            extra, error = family_ssh_options(binary, profile)
            if error:
                return {"ok": False, "error": error, "stage": "connect"}

            def learn():
                return ssh_probe_host_key(binary, host, port, username, min(timeout, 15),
                                          extra, profile)
        else:
            def learn():
                return keyscan(host, port, min(timeout, 15))
        # Key discovery fails now and then when many switches are scanned at
        # once (the switch's SSH session limit); one retry after a pause
        # cleared every such miss seen on the lab (2026-10-28). Failures a
        # retry cannot fix (key too small, no common algorithm) are final.
        try:
            key = learn()
        except _PermanentHostKeyError as exc:
            return {"ok": False, "error": str(exc), "stage": "keyscan"}
        except SwitchCommandError:
            time.sleep(2)
            try:
                key = learn()
            except SwitchCommandError as exc:
                return {"ok": False, "error": str(exc), "stage": "keyscan"}

    if not binary:
        return {"ok": False, "error": "ssh client not found on this machine", "stage": "connect",
                "host_key": key}
    extra_opts, error = family_ssh_options(binary, profile)
    if error:
        return {"ok": False, "error": error, "stage": "connect", "host_key": key}

    deadline = started + timeout
    tmpdir = tempfile.mkdtemp(prefix="fea-switch-")
    try:
        os.chmod(tmpdir, 0o700)
        helper = _write_askpass_helper(tmpdir)
        known_hosts = os.path.join(tmpdir, "known_hosts")
        _write_private(known_hosts, _known_hosts_line(host, port, key))
        marker = os.path.join(tmpdir, "invoked")
        env = _child_env(helper, marker, password)
        base = dict(host=host, port=port, username=username, known_hosts=known_hosts,
                    timeout_s=min(timeout, 60), extra_opts=extra_opts,
                    log_level=profile["ssh_log_level"])
        prologue = list(profile["prologue"])
        epilogue = [profile["exit_command"]]
        error_re = profile.get("cli_error_re")

        def remaining():
            return deadline - time.monotonic()

        def fail(stage, error):
            return {"ok": False, "error": error, "stage": stage, "host_key": key,
                    "elapsed_ms": int((time.monotonic() - started) * 1000)}

        def connection_failure(code, err, timed_out):
            if timed_out:
                return fail("command", f"timed out after {int(timeout)}s")
            if code == 255:
                return fail(*_classify_ssh_failure(err, marker, profile))
            return None

        def result(cmd, output, code, ms):
            entry = dict(cmd, output=_trim(output, profile), exit_code=code, elapsed_ms=ms)
            if error_re is not None:
                m = error_re.search(entry["output"])
                entry["cli_error"] = m.group(0).strip() if m else ""
            return entry

        def interactive(cmds):
            """One pty session: prologue + commands + epilogue over stdin.
            (code, out, err, timed_out, elapsed_ms, inband_login)."""
            script = list(prologue) + [c["command"] for c in cmds] + list(epilogue)
            argv = _ssh_argv(binary, remote_command=None, force_tty=True, **base)
            t0 = time.monotonic()
            inband = False
            if profile.get("pace_input"):
                code, out, err, timed_out, inband = _run_child_paced(
                    argv, env, remaining(), script, profile)
            else:
                code, out, err, timed_out = _run_child(
                    argv, env, remaining(), "".join(c + "\n" for c in script))
            return code, out, err, timed_out, int((time.monotonic() - t0) * 1000), inband

        def inband_failure():
            return fail("auth", "the switch asked for a Username:/Password: inside the session "
                                "(line-password or in-band login); only SSH user authentication "
                                "is supported — configure the vty lines to authenticate the SSH "
                                "user (e.g. `login local` / AAA)")

        results = []
        mode = "exec"
        if len(built) == 1:
            cmd = built[0]
            argv = _ssh_argv(binary, remote_command=cmd["command"], **base)
            share = profile.get("exec_share")
            budget = remaining() if share is None else min(remaining(), max(1.0, timeout * share))
            t0 = time.monotonic()
            code, out, err, timed_out = _run_child(argv, env, budget)
            # A family with an exec share retries interactively after an exec
            # timeout (e.g. a pager waiting for a key) instead of failing.
            failure = None if (timed_out and share is not None) else \
                connection_failure(code, err, timed_out)
            if failure:
                return failure
            if not timed_out and not _looks_invalid(out, profile):
                results.append(result(cmd, out, code, int((time.monotonic() - t0) * 1000)))
            # else: the switch did not honour exec — fall through to interactive

        if not results:
            mode = "interactive"
            if remaining() <= 0:
                return fail("command", f"timed out after {int(timeout)}s")
            code, out, err, timed_out, ms, inband = interactive(built)
            if inband:
                return inband_failure()
            failure = connection_failure(code, err, timed_out)
            if failure:
                return failure
            chunks = _split_interactive(out, prologue, built, epilogue, profile)
            if chunks is None and len(built) == 1:
                chunks = [out]
            if chunks is not None:
                per = max(1, ms // len(built))
                for cmd, chunk in zip(built, chunks):
                    results.append(result(cmd, chunk, code, per))
            else:
                # Cannot attribute output to commands → one session per command.
                for cmd in built:
                    if remaining() <= 0:
                        return fail("command", f"timed out after {int(timeout)}s")
                    code, out, err, timed_out, ms, inband = interactive([cmd])
                    if inband:
                        return inband_failure()
                    failure = connection_failure(code, err, timed_out)
                    if failure:
                        return failure
                    one = _split_interactive(out, prologue, [cmd], epilogue, profile)
                    results.append(result(cmd, one[0] if one else out, code, ms))
        return {"ok": True, "os_family": os_family, "host": host, "port": port, "mode": mode,
                "results": results, "host_key": key,
                "elapsed_ms": int((time.monotonic() - started) * 1000)}
    finally:
        password = None
        env = None
        shutil.rmtree(tmpdir, ignore_errors=True)


# ── Port actions (WRITE path) ────────────────────────────────────────────
#
# Hard rules (docs/Switches-PortActions.md, each pinned by a test):
#   * exactly ONE interactive session per call, and NO re-execution of any
#     kind — no exec attempt, no interactive fallback, no timeout retry, no
#     per-command re-send, no TOFU (a pinned host key is required);
#   * paced: a line is written only once the prompt of the mode it needs is
#     showing — never type-ahead, never an idle fallback;
#   * stop at the first CLI error on a config / save line: nothing more is
#     sent except leaving config mode (`config_exit`) and the exit command;
#   * an unprivileged login ("user" prompt) is refused before anything is sent;
#   * only the profile's allow-listed questions are answered, and only on a
#     save step (plus the profile's exit answer, "n" on EXOS) — a credential
#     prompt inside the session is refused;
#   * a transport failure after a config line was written reports
#     state "unknown" with exactly what was sent.

def family_action_profile(os_family):
    """The profile of a family that supports port actions, or SwitchCommandError."""
    profile = family_profile(os_family)
    if str(os_family) not in SWITCH_ACTION_COMMANDS or not profile.get("action_prompts"):
        raise SwitchCommandError(f"no port actions for os_family {os_family!r}")
    return profile


def build_action_steps(os_family, steps):
    """Validate an action's `steps` ([{command_id, args}]) against
    SWITCH_ACTION_COMMANDS — before any secret is redeemed or any
    connection opened. Every argument is matched with `re.fullmatch` on the
    value as given (never stripped). A save step must be the only step.
    Returns [{"command_id", "args", "command", "kind", "mode"}] or raises
    SwitchCommandError."""
    family_action_profile(os_family)
    table = SWITCH_ACTION_COMMANDS[str(os_family)]
    if not isinstance(steps, (list, tuple)) or not steps:
        raise SwitchCommandError("steps must be a non-empty list of {command_id, args}")
    if len(steps) > MAX_ACTION_STEPS:
        raise SwitchCommandError(f"too many steps ({len(steps)} > {MAX_ACTION_STEPS})")
    out = []
    for item in steps:
        if not isinstance(item, dict):
            raise SwitchCommandError("each step must be an object {command_id, args}")
        cid = str(item.get("command_id") or "")
        entry = table.get(cid)
        if entry is None:
            raise SwitchCommandError(f"unknown action command_id {cid!r} for {os_family}")
        template, spec, kind, mode = entry
        args = item.get("args") or {}
        if not isinstance(args, dict):
            raise SwitchCommandError(f"args of {cid} must be an object")
        extra = sorted(set(args) - set(spec))
        if extra:
            raise SwitchCommandError(f"unexpected argument(s) for {cid}: {', '.join(extra)}")
        clean = {}
        for name, regex in spec.items():
            value = args.get(name)
            if value is None or isinstance(value, (dict, list, bool)):
                raise SwitchCommandError(f"{cid} needs argument {name!r}")
            value = str(value)
            if not re.fullmatch(regex, value):
                raise SwitchCommandError(f"invalid {name} {value!r} for {cid}")
            clean[name] = value
        out.append({"command_id": cid, "args": clean, "command": template.format(**clean),
                    "kind": kind, "mode": mode})
    kinds = [s["kind"] for s in out]
    if "save" in kinds and len(out) != 1:
        raise SwitchCommandError("a save step must be the only step of its session")
    if kinds.count("pause") > MAX_ACTION_PAUSES:
        raise SwitchCommandError(f"too many pauses (> {MAX_ACTION_PAUSES})")
    if not any(k in ("config", "save") for k in kinds):
        raise SwitchCommandError("an action session must contain a config or save step")
    return out


def _mode_ok(required, current):
    if required == "config_any":
        return current in ("config", "config_if")
    return required == current


def _run_action_session(argv, env, timeout_s, built, profile, pause_s=None):
    """ONE pty session, paced line by line. Returns a dict with `state`
    (completed | cli_error | failed | unknown), `stage`, `error`,
    `sent_config`, `lines` (aligned with `built`), `prologue`, `exit_code`,
    `stderr`."""
    pause_s = ACTION_PAUSE_S if pause_s is None else pause_s
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, start_new_session=True)
    buf = bytearray()
    err_chunks = []
    cond = threading.Condition()
    st = {"last": time.monotonic(), "eof": False}

    def pump(stream, is_out):
        while True:
            try:
                data = os.read(stream.fileno(), 4096)
            except OSError:
                data = b""
            with cond:
                if not data:
                    if is_out:
                        st["eof"] = True
                    cond.notify_all()
                    return
                if is_out:
                    buf.extend(data)
                    st["last"] = time.monotonic()
                else:
                    err_chunks.append(data)
                cond.notify_all()

    readers = [threading.Thread(target=pump, args=(proc.stdout, True), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, False), daemon=True)]
    for t in readers:
        t.start()

    deadline = time.monotonic() + max(1.0, float(timeout_s))
    prompts = profile["action_prompts"]
    order = [m for m in ("config_if", "config", "exec", "user") if m in prompts]
    login_re = profile.get("inband_login_re")
    answers = profile.get("action_answers") or {}
    error_re = profile["action_error_re"]
    quiet_s = ACTION_QUIET_S
    lines = [{"command_id": b["command_id"], "command": b["command"], "kind": b["kind"],
              "sent": False, "output": "", "error": ""} for b in built]
    res = {"state": "", "stage": "", "error": "", "sent_config": False, "lines": lines,
           "prologue": []}

    def text_since(offset):
        with cond:
            raw = bytes(buf[offset:])
        return _clean(_decode(raw), profile)

    def classify(text):
        tail = re.split(r"\n", text)[-1] if text else ""
        for mode in order:
            if prompts[mode].match(tail):
                return ("prompt", mode)
        if login_re is not None and login_re.match(tail):
            return ("login", None)
        for name, (rx, _answer) in answers.items():
            if rx.search(tail):
                return ("answer", name)
        exit_answer = profile.get("exit_answer")
        if (exit_answer and exit_answer[0].search(tail)) or _ANY_QUESTION_RE.search(tail):
            return ("question", None)
        return None

    def wait_for(offset, until=None):
        """("prompt", mode) | ("login", None) | ("answer", name) |
        ("question", None) | ("eof", None) | ("timeout", None) — the first
        thing showing at the tail after `offset`, once output went quiet."""
        until = deadline if until is None else min(until, deadline)
        with cond:
            while True:
                now = time.monotonic()
                if now >= until:
                    return ("timeout", None)
                if len(buf) > offset:
                    c = classify(_clean(_decode(bytes(buf[max(offset, len(buf) - 2048):])), profile))
                    if c is not None:
                        quiet = now - st["last"]
                        if quiet >= quiet_s:
                            return c
                        cond.wait(min(quiet_s - quiet, max(0.01, until - now)))
                        continue
                if st["eof"] or proc.poll() is not None:
                    return ("eof", None)
                cond.wait(min(0.1, max(0.01, until - now)))

    def send(text):
        with cond:
            offset = len(buf)
        proc.stdin.write((text + "\n").encode("utf-8", "replace"))
        proc.stdin.flush()
        return offset

    def body(offset):
        """A line's output: what came after the write, minus the echoed
        command (first line) and the prompt / question that ended it."""
        parts = text_since(offset).split("\n")
        parts = parts[1:-1] if len(parts) >= 2 else []
        return "\n".join(parts).strip("\n")

    def stop(state, stage, error):
        res["state"], res["stage"], res["error"] = state, stage, error

    def nothing_or_unknown():
        return "unknown" if res["sent_config"] else "failed"

    current = None
    try:
        first = wait_for(0)
        if first[0] == "prompt" and first[1] == "user":
            stop("failed", "privilege", "the credential logged in WITHOUT the privileges port actions "
                 "need (unprivileged prompt) — nothing was sent. Use a privileged credential "
                 "(IOS: privilege 15, prompt '#'; EXOS: an admin account)")
        elif first[0] == "login":
            stop("failed", "auth", "the switch asked for a Username:/Password: inside the session — "
                 "refused; nothing was sent")
        elif first[0] != "prompt" or first[1] != "exec":
            stop("failed", "connect", f"no privileged prompt after login ({first[0]}) — nothing was sent")
        else:
            current = "exec"
        if not res["state"]:
            for line in profile["prologue"]:
                off = send(line)
                r = wait_for(off)
                res["prologue"].append({"command": line, "output": body(off) if r[0] == "prompt" else ""})
                if r[0] != "prompt" or r[1] != "exec":
                    stop("failed", "session", f"no prompt after {line!r} ({r[0]}) — nothing was changed")
                    break
        if not res["state"]:
            for i, b in enumerate(built):
                rec = lines[i]
                if b["kind"] == "pause":
                    end = time.monotonic() + pause_s
                    if end >= deadline - 5:
                        stop(nothing_or_unknown(), "session", "no time left for the pause")
                        break
                    while time.monotonic() < end:
                        time.sleep(min(0.25, max(0.01, end - time.monotonic())))
                    rec["sent"] = True
                    rec["output"] = f"(waited {pause_s}s)"
                    continue
                if not _mode_ok(b["mode"], current):
                    stop(nothing_or_unknown(), "session",
                         f"the switch is in mode {current!r} before {b['command']!r} "
                         f"(needs {b['mode']!r}) — stopped")
                    break
                off = send(b["command"])
                rec["sent"] = True
                if b["kind"] in ("config", "save"):
                    res["sent_config"] = True
                r = wait_for(off)
                answered = False
                while r[0] == "answer" and b["kind"] == "save" and not answered:
                    answer = answers[r[1]][1]
                    rec.setdefault("answers", []).append(answer)
                    with cond:
                        mark = len(buf)
                    proc.stdin.write((answer + "\n").encode())
                    proc.stdin.flush()
                    answered = True
                    r = wait_for(mark)
                if r[0] in ("answer", "question"):
                    rec["output"] = text_since(off)[-2000:]
                    stop("unknown", "session", f"the switch asked an unexpected question after "
                         f"{b['command']!r} — not answered, session closed")
                    break
                if r[0] == "login":
                    stop(nothing_or_unknown(), "auth", "the switch asked for credentials inside the "
                         "session — refused")
                    break
                if r[0] != "prompt":
                    rec["output"] = text_since(off)[-2000:]
                    stop(nothing_or_unknown(), "session",
                         f"connection lost / no prompt after {b['command']!r} ({r[0]})")
                    break
                rec["output"] = _trim(body(off))
                current = r[1]
                m = error_re.search(rec["output"])
                if m:
                    rec["error"] = m.group(0).strip()
                    if b["kind"] in ("config", "save"):
                        stop("cli_error", "command", f"the switch refused {b['command']!r}: {rec['error']}")
                        break
                if current == "user":
                    stop(nothing_or_unknown(), "privilege", "the session lost its privileges")
                    break
        if not res["state"]:
            res["state"] = "completed"
        # Leave cleanly: config mode first (after an error), then exit. Only
        # when the session is still at a prompt — never type into a question.
        if current is not None and res["state"] in ("completed", "cli_error") \
                and proc.poll() is None:
            if current in ("config", "config_if") and profile.get("config_exit"):
                off = send(profile["config_exit"])
                r = wait_for(off, time.monotonic() + 10)
                res["config_exit"] = r[0] == "prompt"
            off = send(profile["exit_command"])
            r = wait_for(off, time.monotonic() + 5)
            exit_answer = profile.get("exit_answer")
            if r[0] in ("question", "answer") and exit_answer and exit_answer[0].search(
                    text_since(off).split("\n")[-1]):
                proc.stdin.write((exit_answer[1] + "\n").encode())
                proc.stdin.flush()
                res["exit_answer"] = exit_answer[1]
    except (BrokenPipeError, OSError) as exc:
        if not res["state"]:
            stop(nothing_or_unknown(), "session", f"connection lost: {exc.__class__.__name__}")
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=max(0.5, min(5.0, deadline - time.monotonic())))
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is None:
            proc.kill()
        for t in readers:
            t.join(timeout=5)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
    res["exit_code"] = proc.returncode
    res["stderr"] = _decode(b"".join(err_chunks))
    return res


def run_ssh_action(host, port, username, password, steps, host_key="",
                   timeout=DEFAULT_ACTION_TIMEOUT_S, os_family="exos", pause_s=None):
    """Run ONE port action — allow-listed `steps` ([{command_id, args}] of
    SWITCH_ACTION_COMMANDS) in ONE interactive session — and return

        {"ok": state == "completed", "state": "completed" | "cli_error" |
         "failed" | "unknown", "stage", "error", "os_family", "host", "port",
         "sent_config": bool,
         "lines": [{command_id, command, kind, sent, output, error}],
         "host_key", "elapsed_ms"}

    state "failed" = nothing that changes the switch was sent; "cli_error"
    = the switch refused the line marked `error` (earlier lines were
    applied, later ones not sent); "unknown" = the connection broke after a
    config line was sent — the outcome must be checked on the switch.
    Never retried, never re-sent, never TOFU."""
    started = time.monotonic()

    def refused(stage, error):
        return {"ok": False, "state": "failed", "stage": stage, "error": error,
                "os_family": os_family, "host": str(host or ""), "port": port, "sent_config": False,
                "lines": [], "host_key": "", "elapsed_ms": int((time.monotonic() - started) * 1000)}

    try:
        host = _check_host(host)
        port = _check_port(port)
        username = _check_username(username)
        built = build_action_steps(os_family, steps)
        profile = family_action_profile(os_family)
    except SwitchCommandError as exc:
        return refused("command", str(exc))
    try:
        timeout = max(5.0, float(timeout or DEFAULT_ACTION_TIMEOUT_S))
    except (TypeError, ValueError):
        timeout = float(DEFAULT_ACTION_TIMEOUT_S)
    if not isinstance(password, str):
        return refused("auth", "password missing")
    key = normalise_host_key(host_key)
    if not key:
        return refused("connect", "port actions need a pinned host key — they never trust on "
                                  "first use")
    binary = shutil.which(SSH_BIN)
    if not binary:
        return refused("connect", "ssh client not found on this machine")
    extra_opts, error = family_ssh_options(binary, profile)
    if error:
        return refused("connect", error)

    tmpdir = tempfile.mkdtemp(prefix="fea-switch-")
    try:
        os.chmod(tmpdir, 0o700)
        helper = _write_askpass_helper(tmpdir)
        known_hosts = os.path.join(tmpdir, "known_hosts")
        _write_private(known_hosts, _known_hosts_line(host, port, key))
        marker = os.path.join(tmpdir, "invoked")
        env = _child_env(helper, marker, password)
        argv = _ssh_argv(binary, host, port, username, known_hosts, min(timeout, 60),
                         remote_command=None, force_tty=True, extra_opts=extra_opts,
                         log_level=profile["ssh_log_level"])
        session = _run_action_session(argv, env, timeout, built, profile, pause_s=pause_s)
        state, stage, error = session["state"], session["stage"], session["error"]
        if state == "failed" and not session["sent_config"] and session.get("exit_code") == 255 \
                and stage == "connect":
            stage, error = _classify_ssh_failure(session.get("stderr"), marker, profile)
            error += " — nothing was sent"
        out = {"ok": state == "completed", "state": state, "stage": stage, "error": error,
               "os_family": os_family, "host": host, "port": port,
               "sent_config": bool(session["sent_config"]), "lines": session["lines"],
               "host_key": key, "elapsed_ms": int((time.monotonic() - started) * 1000)}
        if session.get("exit_answer"):
            out["exit_answer"] = session["exit_answer"]
        return out
    finally:
        password = None
        env = None
        shutil.rmtree(tmpdir, ignore_errors=True)
