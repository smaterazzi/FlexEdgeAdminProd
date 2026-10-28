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
  key and `tofu=True`, `ssh-keyscan` learns it first and the result returns
  it as `host_key` so the server can pin it. No key and no TOFU → refused.
* Every temp file is removed in `finally`; the child is killed on timeout.
"""

import ipaddress
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

MAX_OUTPUT_BYTES = 512 * 1024
DEFAULT_TIMEOUT_S = 30
SSH_BIN = "ssh"
KEYSCAN_BIN = "ssh-keyscan"
PASSWORD_ENV = "SWITCH_SSH_PASSWORD"
MARK_ENV = "SWITCH_SSH_HELPER_MARK"

MAC_RE = r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"
PORT_RE = r"^[0-9]{1,3}(:[0-9]{1,3})?$"

# {os_family: {command_id: (template, {arg: regex})}} — add families here.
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
    },
}

# Per-family session prologue (paging off) and epilogue for the interactive
# (stdin) mode. Exec mode sends the bare command.
# Both spellings: EXOS 30.x accepts the legacy `disable clipaging` (and prints
# "use new command"), Switch Engine 31+/32 only honours `disable cli paging`
# (seen on the lab's X435 — the old form was ignored and a long `show ports`
# stalled at "Press <SPACE> to continue"). The one that doesn't apply just
# prints an error into the prologue, which is discarded.
SESSION_PROLOGUE = {"exos": ["disable clipaging", "disable cli paging"]}
SESSION_EPILOGUE = {"exos": ["exit"]}
# Output that tells us the exec-mode attempt did not actually run the command.
INVALID_MARKERS = ("Invalid input", "% Invalid", "%% Invalid", "command not found")

# EXOS prompt: optional "* " (unsaved config) and/or a parenthesised status
# such as "(Software Upgrade Required) " or "(pending-AAA) ", then
# "SysName.N" where N counts commands, then "#" (admin) or ">" (user).
_PROMPT_RE = re.compile(r"^\s*(?:\*\s*)?(?:\([^)]*\)\s*)?\*?\s*[\w.\-]+(\.\d+)?\s*[#>]\s*$")
# Same prompt followed by a space, used to recognise "prompt > command" echoes.
_PROMPT_PREFIX_RE = _PROMPT_RE
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\-]{0,63}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)*$")
_HOST_KEY_RE = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|ssh-dss)\s+[A-Za-z0-9+/=]+$")
_KEY_TYPE_PREFERENCE = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256",
                        "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")


class SwitchCommandError(ValueError):
    """A command_id / os_family / argument that is not allow-listed."""


# ── Command building ─────────────────────────────────────────────────────

def _normalise_mac(value):
    raw = re.sub(r"[^0-9a-fA-F]", "", str(value or ""))
    if len(raw) != 12:
        return str(value or "")
    raw = raw.lower()
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2))


_ARG_NORMALISERS = {"mac": _normalise_mac}


def build_command(os_family, command_id, args=None):
    """(command_text, normalised_args) for an allow-listed command, or
    SwitchCommandError. Every placeholder in the template must be matched
    by a validated argument; extra args are refused."""
    family = SWITCH_COMMANDS.get(str(os_family or ""))
    if family is None:
        raise SwitchCommandError(
            f"unknown os_family {os_family!r} (known: {', '.join(sorted(SWITCH_COMMANDS))})")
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
            value = norm(value)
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


# ── Host key discovery (TOFU) ────────────────────────────────────────────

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
    found = {}
    for line in (proc.stdout or "").splitlines():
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
    err = (proc.stderr or "").strip().splitlines()
    raise SwitchCommandError("ssh-keyscan returned no host key" + (f": {err[-1]}" if err else ""))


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
              remote_command=None, force_tty=False):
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
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", f"GlobalKnownHostsFile={known_hosts}",
            "-o", "LogLevel=ERROR"]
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


def _trim(text):
    text = strip_ansi(text)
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


def _decode(data):
    return (data or b"").decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def _classify_ssh_failure(stderr, marker_path):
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
    last = text.splitlines()[-1] if text else "ssh exited 255"
    return "connect", last[:300]


def _looks_invalid(output):
    return not output.strip() or any(m.lower() in output.lower() for m in INVALID_MARKERS)


# Terminal control sequences some builds emit (cursor save/restore, position
# query, reverse video on the pager line): CSI sequences, ESC 7 / ESC 8 and
# the bell. Stripped before any parsing so prompts and columns line up.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[78=>]|\x07")


def strip_ansi(text):
    return _ANSI_RE.sub("", text or "")


def _split_interactive(output, prologue, commands, epilogue):
    """Split one interactive session's output into per-command chunks by
    locating the remote echo of each command (pty echo: `prompt # cmd`,
    or the bare command when no pty). Returns a list of outputs aligned
    with `commands`, or None when the echoes cannot all be located."""
    lines = strip_ansi(output).replace("\r", "").split("\n")
    wanted = list(prologue) + [c["command"] for c in commands] + list(epilogue)
    positions = []
    start = 0
    for text in wanted:
        # With a pty the switch first echoes our whole stdin verbatim (bare
        # lines, before the banner), then echoes each command again behind
        # its prompt ("Switch1.2 > show fdb") as it executes. Only the
        # prompted echo marks where that command's output starts, so look
        # for it first and fall back to a bare echo only when none exists.
        hit = None
        for i in range(start, len(lines)):
            s = lines[i].strip()
            if s != text and s.endswith(text) and _PROMPT_PREFIX_RE.match(s[: -len(text)]):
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
        body = [ln for ln in lines[a:b] if not _PROMPT_RE.match(ln)]
        chunks.append("\n".join(body).strip("\n") + ("\n" if body else ""))
    return chunks


def run_ssh_commands(host, port, username, password, commands, host_key="", tofu=False,
                     timeout=DEFAULT_TIMEOUT_S, os_family="exos"):
    """Run allow-listed `commands` ([{command_id, args}]) on `host` and return

        {"ok": true, "os_family", "host", "port", "mode": "exec"|"interactive",
         "results": [{command_id, args, command, output, exit_code, elapsed_ms}],
         "host_key": "<type> <base64>", "elapsed_ms"}

    or {"ok": false, "error", "stage": keyscan|connect|auth|command, ...}.
    One ssh session for a single command (exec mode, falling back to an
    interactive stdin session when the switch does not honour exec), one
    interactive session for several commands (per-session fallback when the
    output cannot be split)."""
    started = time.monotonic()
    try:
        host = _check_host(host)
        port = _check_port(port)
        username = _check_username(username)
        built = build_commands(os_family, commands)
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

    key = normalise_host_key(host_key)
    if not key:
        if host_key and not tofu:
            return {"ok": False, "error": "malformed host_key (expected '<type> <base64>')",
                    "stage": "connect"}
        if not tofu:
            return {"ok": False, "stage": "connect",
                    "error": "no pinned host_key for this switch and TOFU not allowed"}
        # ssh-keyscan fails now and then when many switches are scanned at
        # once (the switch's SSH session limit); one retry after a pause
        # cleared every such miss seen on the lab (2026-10-28).
        try:
            key = keyscan(host, port, min(timeout, 15))
        except SwitchCommandError:
            time.sleep(2)
            try:
                key = keyscan(host, port, min(timeout, 15))
            except SwitchCommandError as exc:
                return {"ok": False, "error": str(exc), "stage": "keyscan"}

    binary = shutil.which(SSH_BIN)
    if not binary:
        return {"ok": False, "error": "ssh client not found on this machine", "stage": "connect",
                "host_key": key}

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
                    timeout_s=min(timeout, 60))
        prologue = SESSION_PROLOGUE.get(os_family, [])
        epilogue = SESSION_EPILOGUE.get(os_family, [])

        def remaining():
            return deadline - time.monotonic()

        def fail(stage, error):
            return {"ok": False, "error": error, "stage": stage, "host_key": key,
                    "elapsed_ms": int((time.monotonic() - started) * 1000)}

        def connection_failure(code, err, timed_out):
            if timed_out:
                return fail("command", f"timed out after {int(timeout)}s")
            if code == 255:
                return fail(*_classify_ssh_failure(err, marker))
            return None

        def interactive(cmds):
            """One pty session: prologue + commands + epilogue over stdin."""
            script = "".join(c + "\n" for c in prologue)
            script += "".join(c["command"] + "\n" for c in cmds)
            script += "".join(c + "\n" for c in epilogue)
            argv = _ssh_argv(binary, remote_command=None, force_tty=True, **base)
            t0 = time.monotonic()
            code, out, err, timed_out = _run_child(argv, env, remaining(), script)
            return code, out, err, timed_out, int((time.monotonic() - t0) * 1000)

        results = []
        mode = "exec"
        if len(built) == 1:
            cmd = built[0]
            argv = _ssh_argv(binary, remote_command=cmd["command"], **base)
            t0 = time.monotonic()
            code, out, err, timed_out = _run_child(argv, env, remaining())
            failure = connection_failure(code, err, timed_out)
            if failure:
                return failure
            if not _looks_invalid(out):
                results.append(dict(cmd, output=_trim(out), exit_code=code,
                                    elapsed_ms=int((time.monotonic() - t0) * 1000)))
            # else: the switch did not honour exec — fall through to interactive

        if not results:
            mode = "interactive"
            if remaining() <= 0:
                return fail("command", f"timed out after {int(timeout)}s")
            code, out, err, timed_out, ms = interactive(built)
            failure = connection_failure(code, err, timed_out)
            if failure:
                return failure
            chunks = _split_interactive(out, prologue, built, epilogue)
            if chunks is None and len(built) == 1:
                chunks = [out]
            if chunks is not None:
                per = max(1, ms // len(built))
                for cmd, chunk in zip(built, chunks):
                    results.append(dict(cmd, output=_trim(chunk), exit_code=code, elapsed_ms=per))
            else:
                # Cannot attribute output to commands → one session per command.
                for cmd in built:
                    if remaining() <= 0:
                        return fail("command", f"timed out after {int(timeout)}s")
                    code, out, err, timed_out, ms = interactive([cmd])
                    failure = connection_failure(code, err, timed_out)
                    if failure:
                        return failure
                    one = _split_interactive(out, prologue, [cmd], epilogue)
                    results.append(dict(cmd, output=_trim(one[0] if one else out),
                                        exit_code=code, elapsed_ms=ms))
        return {"ok": True, "os_family": os_family, "host": host, "port": port, "mode": mode,
                "results": results, "host_key": key,
                "elapsed_ms": int((time.monotonic() - started) * 1000)}
    finally:
        password = None
        env = None
        shutil.rmtree(tmpdir, ignore_errors=True)
