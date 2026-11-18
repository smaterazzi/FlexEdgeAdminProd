"""shared/switch_drivers/ios.py — Cisco Catalyst classic IOS 12.x driver (pure parsers).

Targets Catalyst access / distribution switches on classic IOS 12.1 / 12.2
(2950, 2960, 3550, 3560, 3750 class). Stdlib only, no I/O. Every parser skips
lines it does not recognise and returns whatever it could extract — it never
raises on unexpected text (None, empty, garbage, a `% Invalid input` reply).

UNVERIFIED AGAINST A REAL DEVICE. No Cisco switch was available when this
driver was written: the parsers follow documented IOS 12.x output and are
tested against SYNTHETIC fixtures (tests/fixtures/ios/synthetic-12.2/). The
EXOS driver written the same way needed several fixes once real output
arrived, so the parsers here are deliberately defensive — one regex per
line, header column offsets for fixed-width tables, `--More--` / backspace /
prompt remnants stripped first. The layout details most likely to be wrong
are listed in the developer notes (docs/SwitchDrivers-IOS.md), per parser.

Return shapes follow ExosDriver wherever the data allows (parse_fdb rows,
parse_port_info_detail, parse_inline_power_port / _summary,
parse_lldp_port_detail), with IOS-only extras added as extra keys, so a
vendor-neutral caller keeps working. The ones that differ are documented on
each method.
"""
from __future__ import annotations

import re
from typing import Optional

from . import normalise_mac
from .contract import Action, ActionBuild, ContractDriver, Operation, bool_arg, \
    capabilities_say_switch, cmd, description_arg, merge_neighbors, neighbor, norm_poe_state, \
    result_cli_error, result_output, step, vlan_id_arg

__all__ = [
    "IosDriver", "canon_port", "cisco_mac", "is_cli_error", "cli_error",
    "is_switch_neighbor", "expand_vlan_list", "etherchannel_member_map",
]

# ---------------------------------------------------------------------------
# interface names
# ---------------------------------------------------------------------------

# (long form, short form) — the only interface types this driver accepts.
_IF_TYPES = (
    ("FastEthernet", "Fa"),
    ("GigabitEthernet", "Gi"),
    ("TenGigabitEthernet", "Te"),
    ("Port-channel", "Po"),
)

# What `commands()` accepts as a {port} argument — nothing else ever reaches a switch.
_PORT_ARG_RE = re.compile(
    r"^(?:Fa|Gi|Te|Po|FastEthernet|GigabitEthernet|TenGigabitEthernet|Port-channel)\d+(?:/\d+){0,2}$"
)

# Tolerant reader for names as printed by the various `show` commands:
# "Fa0/1", "FastEthernet0/1", "Gi1/0/24", "Gig 0/1" (cdp summary), "Po1".
_IFNAME_RE = re.compile(r"^(?P<pfx>[A-Za-z][A-Za-z\-]*?)(?P<sp>\s?)(?P<num>\d+(?:/\d+){0,2})$")


def canon_port(name, form: str = "short") -> Optional[str]:
    """Canonical IOS interface name, or None when `name` is not one we know.

    `canon_port("FastEthernet0/1") == canon_port("fa0/1") == "Fa0/1"`;
    `canon_port("Gi1/0/1", "long") == "GigabitEthernet1/0/1"`. Any unambiguous
    prefix of at least two letters is accepted ("Gig", "Ten", "Port-ch").
    A space between prefix and number is accepted only when the number has a
    slash ("Gig 0/1", as `show cdp neighbors` prints) — so a phone's CDP
    port id "Port 1" is *not* mistaken for Port-channel 1.
    """
    if name is None:
        return None
    m = _IFNAME_RE.match(str(name).strip())
    if not m:
        return None
    pfx = m.group("pfx").lower().replace("-", "")
    num = m.group("num")
    if len(pfx) < 2 or (m.group("sp") and "/" not in num):
        return None
    for long_name, short in _IF_TYPES:
        if long_name.lower().replace("-", "").startswith(pfx):
            return (long_name if form == "long" else short) + num
    return None


def cisco_mac(value) -> Optional[str]:
    """Any MAC form → Cisco dotted lowercase `aabb.ccdd.eeff`; None when invalid."""
    mac = normalise_mac(value)
    if mac is None:
        return None
    h = mac.replace(":", "")
    return f"{h[0:4]}.{h[4:8]}.{h[8:12]}"


# ---------------------------------------------------------------------------
# text clean-up shared by every parser
# ---------------------------------------------------------------------------

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# " --More-- " followed by the backspace / blank / backspace erase sequence IOS
# sends when the pager resumes. Blanks are eaten only *between* backspace runs,
# so leading spaces of the data row that follows survive (column offsets).
_MORE_RE = re.compile(r"[ \t]*-+[ \t]?More[ \t]?-+[ \t]*(?:\x08+(?:[ \t]+(?=\x08))?)*", re.I)
# "ACC-SW-01#", "ACC-SW-01>", "ACC-SW-01#show version", "Switch(config)#"
_PROMPT_RE = re.compile(r"^[A-Za-z][\w\-\.]*(?:\([\w\-]+\))?[>#](?:\s.*)?$")

_CLI_ERROR_RE = re.compile(
    r"^\s*%\s*(?P<msg>(?:Invalid input detected|Incomplete command|Ambiguous command|Unrecognized command)[^\r\n]*)",
    re.I | re.M,
)


def _lines(text) -> list[str]:
    """Split `text` into lines with pager / terminal / prompt remnants removed.

    Strips ANSI escapes, `--More--` prompts and their backspace erase
    sequence, carriage-return overwrites, trailing blanks, and whole lines
    that are a CLI prompt or a prompt + echoed command.
    """
    if not text:
        return []
    if not isinstance(text, str):
        try:
            text = text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text)
        except Exception:  # noqa: BLE001 — tolerant by contract
            return []
    text = _ANSI_RE.sub("", text)
    text = _MORE_RE.sub("", text)
    text = text.replace("\x08", "").replace("\x07", "")
    out: list[str] = []
    for raw in text.replace("\r\n", "\n").split("\n"):
        raw = raw.rstrip("\r")
        if "\r" in raw:
            raw = raw.rsplit("\r", 1)[-1]
        raw = raw.rstrip()
        if raw and _PROMPT_RE.match(raw.strip()) and not raw[:1].isspace():
            continue
        out.append(raw)
    return out


def cli_error(text) -> Optional[str]:
    """The IOS CLI error message in `text` (`Invalid input detected at '^' marker.`,
    `Incomplete command.`, `Ambiguous command: "…"`, `Unrecognized command`), or None."""
    if not text or not isinstance(text, str):
        return None
    m = _CLI_ERROR_RE.search(text)
    return m.group("msg").strip() if m else None


def is_cli_error(text) -> bool:
    """True when the switch rejected the command line itself (syntax / unknown keyword).

    Used by the caller to fall back from `fdb_mac` (`show mac address-table`)
    to `fdb_mac_legacy` (`show mac-address-table`) on 12.1 images. A feature
    message such as `% LLDP is not enabled` is *not* a CLI error.
    """
    return cli_error(text) is not None


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _int(value) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _float(value) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(str(value).strip())
    except ValueError:
        return None


def _na(value) -> Optional[str]:
    """`n/a`, `none`, `-`, `not advertised`, empty → None; else stripped text."""
    if value is None:
        return None
    s = str(value).strip()
    if not s or s.lower() in ("n/a", "none", "-", "--") or "not advertised" in s.lower():
        return None
    return s


def expand_vlan_list(text) -> Optional[list[int]]:
    """`"1,10,30-32"` → `[1, 10, 30, 31, 32]`; `"ALL"` → None; `"NONE"` / empty → [].

    Tolerant: tokens that are not numbers / ranges are skipped; ids outside
    1-4094 and absurd ranges are dropped.
    """
    s = (text or "").strip()
    if s.upper() == "ALL":
        return None
    out: list[int] = []
    for tok in re.split(r"[,\s]+", s):
        if not tok or tok.upper() == "NONE":
            continue
        m = re.match(r"^(\d+)-(\d+)$", tok)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            if 1 <= a <= b <= 4094:
                out.extend(range(a, b + 1))
            continue
        n = _int(tok)
        if n is not None and 1 <= n <= 4094:
            out.append(n)
    return out


def _vlan_pair(value) -> tuple[Optional[int], Optional[str]]:
    """`"10 (USERS)"` → (10, "USERS"); `"none"` → (None, None)."""
    m = re.match(r"^\s*(\d+)\s*(?:\((.*)\))?", value or "")
    if not m:
        return None, None
    return int(m.group(1)), (m.group(2).strip() if m.group(2) else None)


_SPEED_MAP = {"10": "10Mbps", "100": "100Mbps", "1000": "1Gbps", "10000": "10Gbps",
              "10g": "10Gbps", "1g": "1Gbps"}


def _norm_speed(raw) -> tuple[Optional[str], bool]:
    """`"a-100"` → ("100Mbps", True); `"1000"` → ("1Gbps", False); `"auto"` → (None, True)."""
    s = (raw or "").strip()
    auto = s.lower().startswith("a-") or s.lower() == "auto"
    s = s[2:] if s.lower().startswith("a-") else s
    if not s or s.lower() == "auto":
        return None, auto
    return _SPEED_MAP.get(s.lower(), s), auto


def _norm_duplex(raw) -> tuple[Optional[str], bool]:
    """`"a-full"` → ("full-duplex", True); `"half"` → ("half-duplex", False); `"auto"` → (None, True)."""
    s = (raw or "").strip().lower()
    auto = s.startswith("a-") or s == "auto"
    s = s[2:] if s.startswith("a-") else s
    if s in ("full", "half"):
        return f"{s}-duplex", auto
    return None, auto


_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_DOTTED_MAC = r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}"
_COLON_MAC = r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}"
_ANY_MAC = rf"(?:{_DOTTED_MAC}|{_COLON_MAC})"
_GENERIC_IF_RE = re.compile(r"^[A-Za-z][\w\-/\.]*\d$")


# ---------------------------------------------------------------------------
# neighbours
# ---------------------------------------------------------------------------

# CDP capability words, multi-word ones first so they survive the split.
_CDP_CAP_RE = re.compile(
    r"Two-port Mac Relay|Source-Route-Bridge|Trans-Bridge|VoIP-Phone|\S+", re.I
)
# LLDP capability codes as IOS prints them ("B,R") → the words EXOS prints.
_LLDP_CAP_CODES = {
    "B": "Bridge", "R": "Router", "T": "Telephone", "W": "WLAN AP", "P": "Repeater",
    "S": "Station Only", "O": "Other", "C": "DOCSIS Cable Device",
}
_ENDPOINT_CAPS = {"host", "phone", "telephone", "voip-phone", "station only", "station",
                  "wlan ap", "wlan access point", "cvta", "remote", "two-port mac relay"}
_FORWARDING_CAPS = {"switch", "router", "bridge", "trans-bridge", "source-route-bridge"}


def _empty_neighbor(protocol: Optional[str] = None) -> dict:
    """The neighbour dict shape — ExosDriver.parse_lldp_port_detail keys + IOS extras."""
    return {
        # ExosDriver.parse_lldp_port_detail keys
        "port": None, "chassis_id": None, "chassis_id_type": None, "port_id": None,
        "port_id_type": None, "port_desc": None, "system_name": None, "system_desc": None,
        "ttl": None, "age": None, "mgmt_addresses": [], "capabilities": [],
        "enabled_capabilities": [], "neighbor_count": None,
        # extras
        "protocol": protocol, "local_interface": None, "device_id": None,
        "system_name_short": None, "device_serial": None, "platform": None,
        "software_version": None, "port_id_short": None, "native_vlan": None,
        "vlan_id": None, "duplex": None, "vtp_domain": None, "power_drawn_w": None,
        "ipv6_addresses": [],
    }


def is_switch_neighbor(neighbor) -> bool:
    """True when a CDP / LLDP neighbour dict looks like another switch / router / bridge.

    Endpoint capabilities win: Host / Phone / Telephone / Station Only /
    WLAN AP (and a CDP platform that names an Aironet `AIR-…` or a phone) →
    False, so an IP phone with a PC behind it, an access point or a camera
    keeps its port an *edge* port. Otherwise Switch / Router / any Bridge
    capability → True. LLDP's `enabled_capabilities` is preferred over the
    advertised `capabilities` when present. Unknown / empty → False.
    """
    if not isinstance(neighbor, dict):
        return False
    caps = neighbor.get("enabled_capabilities") or neighbor.get("capabilities") or []
    caps = [str(c).strip().lower() for c in caps if str(c).strip()]
    if any(c in _ENDPOINT_CAPS for c in caps):
        return False
    platform = str(neighbor.get("platform") or "").lower()
    if re.search(r"\bair-|\bphone\b|\bap\d", platform):
        return False
    return any(c in _FORWARDING_CAPS or "bridge" in c for c in caps)


def _short_name(name: Optional[str]) -> Optional[str]:
    """`"DIST-SW-01.example.net"` → `"DIST-SW-01"`; IPs and MAC-like ids unchanged."""
    if not name:
        return None
    if _IPV4_RE.fullmatch(name) or normalise_mac(name):
        return name
    return name.split(".", 1)[0] or name


def etherchannel_member_map(groups) -> dict:
    """{member port (short form): "PoN"} from `parse_etherchannel_summary` output."""
    out: dict = {}
    for g in groups or []:
        for m in (g or {}).get("members") or []:
            if m.get("port"):
                out[m["port"]] = g.get("port_channel")
    return out


# ---------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------


class IosDriver(ContractDriver):
    """Cisco Catalyst classic IOS 12.1 / 12.2 (2950, 2960, 3550, 3560, 3750). UNVERIFIED."""

    os_family = "ios"
    aliases = ("cisco-ios",)
    SAMPLE_PORT = "Gi0/1"

    # command id -> CLI template. Args are validated before formatting so a
    # caller can never smuggle CLI text through `**args`. Every command is a
    # read-only `show` (or `terminal length 0`).
    COMMANDS = {
        "disable_paging": "terminal length 0",
        "version": "show version",
        "fdb_all": "show mac address-table",
        "fdb_all_legacy": "show mac-address-table",            # 12.1 spelling
        "fdb_mac": "show mac address-table address {mac}",
        "fdb_mac_legacy": "show mac-address-table address {mac}",
        "port_info": "show interfaces {port} switchport",
        "port_status": "show interfaces {port} status",
        "ports_info_all": "show interfaces status",
        "poe_port": "show power inline {port}",
        "poe_summary": "show power inline",
        "cdp_neighbors": "show cdp neighbors detail",
        "cdp_port_detail": "show cdp neighbors {port} detail",
        "lldp_neighbors": "show lldp neighbors detail",        # 12.2(37)SE and later only
        "lldp_port_detail": "show lldp neighbors {port} detail",
        "etherchannel": "show etherchannel summary",
    }

    # When the first id answers is_cli_error(), send the second instead.
    FALLBACKS = {"fdb_mac": "fdb_mac_legacy", "fdb_all": "fdb_all_legacy"}

    # What a Locate-host style caller sends per FDB hit (phase 2), in order.
    # Feed port_info + port_status concatenated to parse_port_info_detail,
    # poe_port to parse_inline_power_port, cdp_port_detail (or lldp_port_detail)
    # to parse_lldp_port_detail (it recognises CDP text).
    LOCATE_PHASE2 = ("port_info", "port_status", "poe_port", "cdp_port_detail")

    # ----- commands --------------------------------------------------------

    def commands(self, command_id: str, **args) -> str:
        """Return the CLI line for `command_id`. Raises KeyError / ValueError on bad input.

        `mac` is normalised and rendered in Cisco dotted form; `port` must be
        an IOS interface name (Fa / Gi / Te / Po, short or long form).
        """
        template = self.COMMANDS[command_id]
        safe: dict[str, str] = {}
        if "{mac}" in template:
            mac = cisco_mac(args.get("mac"))
            if mac is None:
                raise ValueError(f"invalid MAC for {command_id}: {args.get('mac')!r}")
            safe["mac"] = mac
        if "{port}" in template:
            port = str(args.get("port", "")).strip()
            if not _PORT_ARG_RE.match(port):
                raise ValueError(f"invalid port for {command_id}: {args.get('port')!r}")
            safe["port"] = port
        return template.format(**safe)

    canon_port = staticmethod(canon_port)
    is_cli_error = staticmethod(is_cli_error)
    is_switch_neighbor = staticmethod(is_switch_neighbor)

    # ----- show mac address-table -------------------------------------------

    # 2960 / 3550 / 3560 / 3750 (12.1(x)EA and 12.2):
    #   "  10    0200.5e10.0001    DYNAMIC     Fa0/1"
    #   " All    0100.0ccc.cccc    STATIC      CPU"
    # also accepted: a leading "*" and extra learn / age / protocol columns
    # before the port (6500 / 4500 style).
    _FDB_VLAN_FIRST = re.compile(
        rf"^\s*\*?\s*(?P<vlan>\d{{1,4}}|All|N/A)\s+(?P<mac>{_ANY_MAC})\s+(?P<type>[A-Za-z][\w\-]*)\s*(?P<rest>.*)$",
        re.I,
    )
    # Early 12.1 (2950 12.1(x)EA1, the XL heritage):
    #   "0200.5e10.0001       Dynamic         10  FastEthernet0/1"
    _FDB_MAC_FIRST = re.compile(
        rf"^\s*(?P<mac>{_ANY_MAC})\s+(?P<type>[A-Za-z][\w\-]*)\s+(?P<vlan>\d{{1,4}}|All)\s+(?P<rest>.*)$",
        re.I,
    )
    _FDB_SYSTEM_PORTS = {"CPU", "ROUTER", "SWITCH", "DROP", "SUP", "STACK"}
    _FDB_STATIC_TYPES = ("STATIC", "SECURE", "PERMANENT", "SELF", "STICKY")

    def parse_fdb(self, text, include_system: bool = False) -> list[dict]:
        """Rows of `show mac address-table [address m]` / `show mac-address-table …`.

        Same keys as ExosDriver.parse_fdb — `{mac, vlan_name, vlan_id, age,
        flags, port, ports, is_static}` — plus `type` (DYNAMIC / STATIC …
        verbatim), `is_system` and `ports_raw`. `vlan_name` / `age` are always
        None and `flags` "" (IOS prints none of them). Ports are canonical
        short names (`Fa0/1`, `Gi1/0/24`, `Po1`) whatever form the switch
        printed. System entries (VLAN `All`, port `CPU` / `Router` / `Drop`)
        are skipped unless `include_system=True`; they carry `is_system=True`.
        """
        rows: list[dict] = []
        for line in _lines(text):
            m = self._FDB_VLAN_FIRST.match(line) or self._FDB_MAC_FIRST.match(line)
            if not m:
                continue
            mac = normalise_mac(m.group("mac"))
            if mac is None:
                continue
            vlan_raw = m.group("vlan")
            rtype = m.group("type").upper()
            ports_raw: list[str] = []
            ports: list[str] = []
            system = vlan_raw.upper() in ("ALL", "N/A")
            for tok in re.split(r"[,\s]+", m.group("rest").strip()):
                if not tok:
                    continue
                short = canon_port(tok)
                if short:
                    ports_raw.append(tok)
                    ports.append(short)
                elif tok.upper() in self._FDB_SYSTEM_PORTS:
                    ports_raw.append(tok)
                    ports.append(tok)
                    system = True
                elif _GENERIC_IF_RE.match(tok) and not tok.isdigit() and "," not in tok:
                    ports_raw.append(tok)            # e.g. "Vl10" — kept verbatim
                    ports.append(tok)
            if system and not include_system:
                continue
            rows.append({
                "mac": mac,
                "vlan_name": None,
                "vlan_id": _int(vlan_raw),
                "age": None,
                "flags": "",
                "port": ports[0] if ports else "",
                "ports": ports,
                "is_static": rtype.startswith(self._FDB_STATIC_TYPES),
                "type": rtype,
                "is_system": system,
                "ports_raw": ports_raw,
            })
        return rows

    @staticmethod
    def parse_fdb_total(text) -> Optional[int]:
        """`Total Mac Addresses for this criterion: N` (counts system entries too)."""
        for line in _lines(text):
            m = re.search(r"Total\s+Mac\s+Addresses(?:\s+for\s+this\s+criterion)?\s*:\s*(\d+)", line, re.I)
            if m:
                return int(m.group(1))
        return None

    # ----- show interfaces <p> switchport ------------------------------------

    def parse_switchport(self, text) -> dict:
        """`show interfaces <p> switchport` → one dict.

        IOS-specific keys: `switchport` (bool), `admin_mode` / `oper_mode`
        (verbatim: "static access", "trunk", "dynamic auto", "down"), `mode`
        ("access" | "trunk" | None — operational, falling back to
        administrative when the port is down), `access_vlan`(+`_name`),
        `native_vlan`(+`_name`), `voice_vlan`(+`_name`, `voice_vlan_raw` for
        "dot1p" / "untagged"), `trunk_encapsulation`, `trunk_allowed` (raw),
        `trunk_allowed_vlans` (list, None when ALL), `trunk_allowed_all`.

        `vlan_memberships` uses the EXOS shape `{name, vlan_id, tagged}`:
        access → the access VLAN untagged + the voice VLAN tagged (`voice:
        True`); trunk → the native VLAN untagged + every allowed VLAN tagged
        (only the native one when the allowed list is ALL). Wrapped
        continuation lines of `Trunking VLANs Enabled:` are joined.
        """
        d: dict = {
            "port": None, "switchport": None, "admin_mode": None, "oper_mode": None, "mode": None,
            "access_vlan": None, "access_vlan_name": None, "native_vlan": None,
            "native_vlan_name": None, "voice_vlan": None, "voice_vlan_name": None,
            "voice_vlan_raw": None, "trunk_encapsulation": None, "negotiation": None,
            "trunk_allowed": None, "trunk_allowed_vlans": [], "trunk_allowed_all": False,
            "vlan_memberships": [],
        }
        last_key = None
        allowed_parts: list[str] = []
        for raw in _lines(text):
            line = raw.strip()
            if not line:
                last_key = None
                continue
            if last_key == "trunking vlans enabled" and re.match(r"^[\d,\-\s]+$", line):
                allowed_parts.append(line)
                continue
            if ":" not in line:
                last_key = None
                continue
            key, _, val = line.partition(":")
            key, val = key.strip().lower(), val.strip()
            last_key = key
            if key == "name":
                d["port"] = canon_port(val) or val or None
            elif key == "switchport":
                d["switchport"] = val.lower().startswith("enabled")
            elif key == "administrative mode":
                d["admin_mode"] = val or None
            elif key == "operational mode":
                d["oper_mode"] = val or None
            elif key == "operational trunking encapsulation":
                d["trunk_encapsulation"] = _na(val)
            elif key == "administrative trunking encapsulation" and d["trunk_encapsulation"] is None:
                d["trunk_encapsulation"] = _na(val)
            elif key == "negotiation of trunking":
                d["negotiation"] = val or None
            elif key == "access mode vlan":
                d["access_vlan"], d["access_vlan_name"] = _vlan_pair(val)
            elif key == "trunking native mode vlan":
                d["native_vlan"], d["native_vlan_name"] = _vlan_pair(val)
            elif key == "voice vlan":
                d["voice_vlan_raw"] = val or None
                d["voice_vlan"], d["voice_vlan_name"] = _vlan_pair(val)
            elif key == "trunking vlans enabled":
                allowed_parts = [val]
        if allowed_parts:
            joined = ",".join(p.strip().strip(",") for p in allowed_parts if p.strip())
            d["trunk_allowed"] = joined
            vlans = expand_vlan_list(joined)
            d["trunk_allowed_all"] = vlans is None
            d["trunk_allowed_vlans"] = vlans
        d["mode"] = self._mode(d["oper_mode"]) or self._mode(d["admin_mode"])
        if d["switchport"] is False:
            d["mode"] = None
        d["vlan_memberships"] = self._memberships(d)
        return d

    @staticmethod
    def _mode(value) -> Optional[str]:
        s = (value or "").lower()
        if "trunk" in s:
            return "trunk"
        if "access" in s:
            return "access"
        return None

    @staticmethod
    def _memberships(d: dict) -> list[dict]:
        out: list[dict] = []
        if d["mode"] == "access":
            if d["access_vlan"] is not None:
                out.append({"name": d["access_vlan_name"], "vlan_id": d["access_vlan"], "tagged": False})
            if d["voice_vlan"] is not None:
                out.append({"name": d["voice_vlan_name"], "vlan_id": d["voice_vlan"], "tagged": True,
                            "voice": True})
        elif d["mode"] == "trunk":
            native = d["native_vlan"]
            if native is not None:
                out.append({"name": d["native_vlan_name"], "vlan_id": native, "tagged": False})
            for v in d["trunk_allowed_vlans"] or []:
                if v != native:
                    out.append({"name": None, "vlan_id": v, "tagged": True})
        return out

    # ----- show interfaces [<p>] status --------------------------------------

    _STATUS_HEADER_RE = re.compile(r"^Port\s+Name\s+Status\s+Vlan\b")
    _STATUS_WORDS = (r"connected|notconnect(?:ed)?|disabled|err-disabled|errdisabled|inactive|"
                     r"suspended|monitoring|sfpAbsent|xcvrAbsent|noXcvr|faulty")
    _STATUS_FALLBACK_RE = re.compile(
        rf"^(?P<port>\S+)\s+(?:(?P<name>.*\S)\s+)?(?P<status>{_STATUS_WORDS})\s+(?P<vlan>\S+)(?P<tail>.*)$",
        re.I,
    )

    def parse_interfaces_status(self, text) -> list[dict]:
        """`show interfaces status` / `show interfaces <p> status` → one dict per row.

        `{port, port_label, name, description, display_string, status,
        link_state, link_up, admin_enabled, vlan (raw: number | trunk | routed),
        vlan_id, is_trunk, is_routed, duplex, duplex_raw, speed, speed_raw,
        autoneg, type, port_inferred}`. `duplex` / `speed` are normalised to
        the EXOS wording ("full-duplex", "100Mbps", "1Gbps"; None for "auto").

        The Name column may be empty or contain spaces, so a row is cut at the
        header's column offsets (Port | Name | Status…), not split(); only
        the part from Status onwards is tokenised (Duplex / Speed are
        right-aligned and can start left of their header). A row that does
        not fit the header (no header seen, name running into Status, a
        shifted line) falls back to a regex keyed on the status word.
        """
        rows: list[dict] = []
        cols: Optional[dict] = None
        for line in _lines(text):
            if not line.strip():
                continue
            if self._STATUS_HEADER_RE.match(line):
                cols = {"name": line.index("Name"), "status": line.index("Status")}
                continue
            if set(line.strip()) <= {"-", " "}:
                continue
            row = self._status_row_by_columns(line, cols) if cols else None
            if row is None:
                row = self._status_row_by_regex(line)
            if row is not None:
                rows.append(row)
        return rows

    def _status_row_by_columns(self, line: str, cols: dict) -> Optional[dict]:
        name_col, status_col = cols["name"], cols["status"]
        if len(line) <= status_col:
            return None
        port = line[:name_col].strip()
        if not port or " " in port or line[name_col - 1:name_col] not in (" ", ""):
            return None
        # the Status value must start at (or right after) its column, not mid-word
        if line[status_col - 1] != " ":
            return None
        rest = line[status_col:].split()
        if not rest or not re.match(r"^[A-Za-z][\w\-]*$", rest[0]):
            return None
        name = line[name_col:status_col].strip()
        return self._status_row(port, name, rest[0], rest[1] if len(rest) > 1 else None, rest[2:])

    def _status_row_by_regex(self, line: str) -> Optional[dict]:
        m = self._STATUS_FALLBACK_RE.match(line.strip())
        if not m:
            return None
        return self._status_row(m.group("port"), (m.group("name") or "").strip(), m.group("status"),
                                m.group("vlan"), m.group("tail").split())

    @staticmethod
    def _status_row(port: str, name: str, status: str, vlan: Optional[str], tail: list) -> Optional[dict]:
        short = canon_port(port)
        if short is None and not _GENERIC_IF_RE.match(port):
            return None
        duplex_raw = tail[0] if len(tail) > 0 else None
        speed_raw = tail[1] if len(tail) > 1 else None
        type_ = " ".join(tail[2:]).strip() or None
        duplex, dauto = _norm_duplex(duplex_raw)
        speed, sauto = _norm_speed(speed_raw)
        st = status.strip()
        stl = st.lower()
        vl = (vlan or "").strip()
        return {
            "port": short or port,
            "port_label": port,
            "name": name or None,
            "description": name or None,
            "display_string": name or "",
            "status": st,
            "link_state": st,
            "link_up": stl == "connected",
            "admin_enabled": False if stl == "disabled" else True,
            "vlan": vl or None,
            "vlan_id": _int(vl),
            "is_trunk": vl.lower() == "trunk",
            "is_routed": vl.lower() == "routed",
            "duplex": duplex,
            "duplex_raw": duplex_raw,
            "speed": speed,
            "speed_raw": speed_raw,
            "autoneg": (dauto or sauto) if (duplex_raw or speed_raw) else None,
            "type": type_,
            "port_inferred": False,
        }

    # ----- port detail (switchport + status merged) --------------------------

    def parse_port_info_detail(self, text) -> dict:
        """ExosDriver-compatible port detail from `port_info` + `port_status` output.

        Feed the two outputs concatenated (either order; either may be
        missing or an error). Returns the EXOS keys — `{port, description,
        display_string, type, admin_state, link_state, speed, duplex,
        vlan_memberships, lldp, last_link_change, mac_learning, link_ups,
        link_downs, virtual_router}` — the counters / VR / learning keys are
        always None on IOS; `link_state` is the IOS status word verbatim
        ("connected", "notconnect", "err-disabled"…), with `link_up` (bool)
        next to it — plus every `parse_switchport` key and `vlan`,
        `link_up`, `autoneg`. When only the status row is available its
        Vlan column seeds `vlan_memberships` (a number → untagged).
        """
        sw = self.parse_switchport(text)
        status_rows = self.parse_interfaces_status(text)
        row = None
        if status_rows:
            row = next((r for r in status_rows if sw["port"] and r["port"] == sw["port"]), status_rows[0])
        d: dict = {
            "port": sw["port"] or (row["port"] if row else None),
            "description": row["description"] if row else None,
            "display_string": row["display_string"] if row else None,
            "type": row["type"] if row else None,
            "admin_state": None, "link_state": row["status"] if row else None,
            "link_up": row["link_up"] if row else None,
            "speed": row["speed"] if row else None,
            "duplex": row["duplex"] if row else None,
            "autoneg": row["autoneg"] if row else None,
            "vlan": row["vlan"] if row else None,
            "vlan_memberships": list(sw["vlan_memberships"]),
            "lldp": None, "last_link_change": None, "mac_learning": None,
            "link_ups": None, "link_downs": None, "virtual_router": None,
            # EtherChannel membership comes from `show etherchannel summary`
            # (etherchannel_member_map), not from the port detail.
            "lag_role": None, "lag_master": None, "lag_members": [],
            # EXOS-shape key; IOS reads the full description with
            # `show interfaces <p> description` (parse_interface_description).
            "description_string": None,
        }
        if row:
            d["admin_state"] = "Disabled" if row["status"].lower() == "disabled" else "Enabled"
        for k, v in sw.items():
            if k not in d:
                d[k] = v
        if not d["vlan_memberships"] and row:
            if row["vlan_id"] is not None:
                d["vlan_memberships"] = [{"name": None, "vlan_id": row["vlan_id"], "tagged": False}]
            if d["mode"] is None:
                d["mode"] = "trunk" if row["is_trunk"] else ("access" if row["vlan_id"] is not None else None)
        return d

    def parse_ports_information(self, text) -> list[dict]:
        """ExosDriver-name alias of `parse_interfaces_status` (`show interfaces status`)."""
        return self.parse_interfaces_status(text)

    # ----- show power inline -------------------------------------------------

    # 2960 / 3560 / 3750 (12.2):
    #   "Fa0/1     auto   on         6.3     IP Phone 7960       n/a   15.4"
    # 3550-24PWR (12.1) has no Class / Max columns:
    #   "Fa0/1       auto  on          6.3             Cisco IP Phone 7960"
    _POE_ROW = re.compile(
        r"^\s*(?P<port>[A-Za-z][\w\-]*\d+(?:/\d+){0,2})\s+(?P<admin>auto|static|never|off|on|consumption)\s+"
        r"(?P<oper>[A-Za-z][\w\-]*)\s+(?P<power>\d+(?:\.\d+)?)\s*(?P<rest>.*)$",
        re.I,
    )
    _POE_TAIL = re.compile(r"^(?P<device>.*?)\s*(?P<cls>n/a|\d)\s+(?P<max>\d+(?:\.\d+)?)\s*$", re.I)
    _POE_MODULE_ROW = re.compile(r"^\s*(?P<mod>\d+)\s+(?P<avail>[\d\.]+)\s+(?P<used>[\d\.]+)\s+(?P<rem>[\d\.]+)\s*$")

    def _parse_poe_row(self, line: str) -> Optional[dict]:
        m = self._POE_ROW.match(line)
        if not m or canon_port(m.group("port")) is None:
            return None
        admin, oper = m.group("admin").lower(), m.group("oper").lower()
        rest = m.group("rest").strip()
        device, cls, max_w = rest, None, None
        t = self._POE_TAIL.match(rest) if rest else None
        if t:
            device, cls, max_w = t.group("device"), t.group("cls"), t.group("max")
        enabled = admin not in ("never", "off")
        if oper == "on":
            state = "delivering"
        elif oper == "off":
            state = "searching" if enabled else "disabled"
        elif oper in ("faulty", "err-disable", "err-disabled"):
            state = "fault"
        elif oper == "power-deny":
            state = "denied"
        else:
            state = oper
        return {
            "port": canon_port(m.group("port")),
            "poe_admin": "Enabled" if enabled else "Disabled",
            "state": state,
            "class": _int(cls) if cls and cls.isdigit() else None,
            "volts": None,
            "current_ma": None,
            "power_w": _float(m.group("power")),
            "max_w": _float(max_w),
            "priority": None,
            "fault": m.group("oper") if state in ("fault", "denied") else None,
            "admin": m.group("admin"),
            "oper": m.group("oper"),
            "device": _na(device),
        }

    def parse_power_inline(self, text) -> dict:
        """`show power inline [<p>]` → summary + per-port rows.

        ExosDriver.parse_inline_power_summary keys `{budget_w, measured_w,
        status, threshold_pct, disconnect_precedence, firmware_status, slots,
        ports}` (status / threshold / precedence / firmware always None) plus
        `remaining_w` and `modules` (= `slots`): `[{module, available_w,
        used_w, remaining_w}]` from a stack's module table; `budget_w` /
        `measured_w` are the `Available:` / `Used:` line or, for a stack, the
        sum of the modules. Port rows: see `parse_inline_power_port`. A switch
        without PoE answers `% Invalid input` → all None, lists empty.
        """
        out: dict = {
            "budget_w": None, "measured_w": None, "remaining_w": None, "status": None,
            "threshold_pct": None, "disconnect_precedence": None, "firmware_status": None,
            "slots": [], "modules": [], "ports": [],
        }
        if is_cli_error(text):
            return out
        for line in _lines(text):
            m = re.search(r"Available\s*:\s*([\d\.]+)\s*\(w\)", line, re.I)
            if m:
                out["budget_w"] = _float(m.group(1))
                mu = re.search(r"Used\s*:\s*([\d\.]+)\s*\(w\)", line, re.I)
                mr = re.search(r"Remaining\s*:\s*([\d\.]+)\s*\(w\)", line, re.I)
                out["measured_w"] = _float(mu.group(1)) if mu else None
                out["remaining_w"] = _float(mr.group(1)) if mr else None
                continue
            m = self._POE_MODULE_ROW.match(line)
            if m:
                out["modules"].append({
                    "module": int(m.group("mod")), "available_w": _float(m.group("avail")),
                    "used_w": _float(m.group("used")), "remaining_w": _float(m.group("rem")),
                })
                continue
            row = self._parse_poe_row(line)
            if row:
                out["ports"].append(row)
        out["slots"] = out["modules"]
        if out["modules"] and out["budget_w"] is None:
            out["budget_w"] = round(sum(x["available_w"] or 0 for x in out["modules"]), 1)
            out["measured_w"] = round(sum(x["used_w"] or 0 for x in out["modules"]), 1)
            out["remaining_w"] = round(sum(x["remaining_w"] or 0 for x in out["modules"]), 1)
        return out

    def parse_inline_power_summary(self, text) -> dict:
        """ExosDriver-name alias of `parse_power_inline`."""
        return self.parse_power_inline(text)

    def parse_inline_power_port(self, text) -> dict:
        """`show power inline <p>` → the ExosDriver.parse_inline_power_port shape.

        `{port, poe_admin, state, class, power_w, max_w, priority, volts,
        current_ma, fault}` + `admin` / `oper` (verbatim) and `device`.
        Oper `on` → state "delivering", `off` → "searching" (admin auto /
        static) or "disabled" (admin never), `faulty` → "fault" (fault
        "faulty"), `power-deny` → "denied" (fault "power-deny"). IOS prints
        no volts / current / priority: always None.
        """
        result: dict = {
            "port": None, "poe_admin": None, "state": None, "class": None, "power_w": None,
            "max_w": None, "priority": None, "volts": None, "current_ma": None, "fault": None,
            "admin": None, "oper": None, "device": None,
        }
        summary = self.parse_power_inline(text)
        if summary["ports"]:
            result.update(summary["ports"][0])
        return result

    # ----- CDP ---------------------------------------------------------------

    def parse_cdp_neighbors_detail(self, text) -> list[dict]:
        """`show cdp neighbors [<p>] detail` → one neighbour dict per entry.

        Shape = ExosDriver.parse_lldp_port_detail keys + extras, `protocol:
        "cdp"`. Mapping: Device ID → `device_id`, `system_name` (a trailing
        `(serial)` moved to `device_serial`) and `system_name_short` (domain
        stripped); Entry / Management address(es) → `mgmt_addresses` (IPv4,
        de-duplicated; IPv6 in `ipv6_addresses`); Platform → `platform`;
        Capabilities → `capabilities` and `enabled_capabilities` (CDP only
        advertises enabled ones); Interface → `port` (local, short form) and
        `local_interface` (verbatim); Port ID (outgoing port) → `port_id`
        (verbatim) and `port_id_short`; Holdtime → `ttl`; the Version block →
        `system_desc` (lines joined) and `software_version`; Native VLAN,
        Duplex, VTP domain, Power drawn. `chassis_id` stays None unless the
        Device ID itself is a MAC.
        """
        out: list[dict] = []
        cur: Optional[dict] = None
        in_version = False
        version_lines: list[str] = []

        def _close():
            if cur is not None:
                if version_lines:
                    cur["system_desc"] = " ".join(version_lines)
                    vm = re.search(r"Version\s+([\w\.\(\)\-]+)", cur["system_desc"])
                    cur["software_version"] = (vm.group(1).rstrip(",") if vm else version_lines[0])
                out.append(cur)

        for raw in _lines(text):
            line = raw.strip()
            m = re.match(r"^Device ID\s*:\s*(.*)$", line, re.I)
            if m:
                _close()
                cur, in_version, version_lines = _empty_neighbor("cdp"), False, []
                dev = m.group(1).strip()
                cur["device_id"] = dev or None
                ms = re.match(r"^(.*?)\(([^)]*)\)\s*$", dev)
                name = ms.group(1).strip() if ms and ms.group(1).strip() else dev
                if ms and ms.group(1).strip():
                    cur["device_serial"] = ms.group(2).strip() or None
                cur["system_name"] = name or None
                cur["system_name_short"] = _short_name(name)
                cur["chassis_id"] = normalise_mac(name)
                if cur["chassis_id"]:
                    cur["chassis_id_type"] = "MAC address"
                continue
            if cur is None:
                continue
            if in_version:
                if not line or re.match(r"^advertisement version", line, re.I) or set(line) <= {"-"}:
                    in_version = False
                else:
                    version_lines.append(line)
                    continue
            if not line or set(line) <= {"-"}:
                continue
            m = re.match(r"^Version\s*:\s*(.*)$", line, re.I)
            if m:
                in_version = True
                if m.group(1).strip():
                    version_lines.append(m.group(1).strip())
                continue
            m = re.match(r"^IP(v4)?\s+address\s*:\s*(\S+)", line, re.I)
            if m:
                ip = m.group(2).strip()
                if _IPV4_RE.fullmatch(ip) and ip not in cur["mgmt_addresses"]:
                    cur["mgmt_addresses"].append(ip)
                continue
            m = re.match(r"^IPv6\s+address\s*:\s*(\S+)", line, re.I)
            if m:
                if m.group(1) not in cur["ipv6_addresses"]:
                    cur["ipv6_addresses"].append(m.group(1))
                continue
            # "Platform: cisco WS-C3750G-24TS,  Capabilities: Switch IGMP" — the
            # two halves are also accepted on separate lines.
            m = re.match(r"^Platform\s*:\s*(.*?)\s*(?:,\s*Capabilities\s*:\s*(.*))?$", line, re.I)
            m2 = None
            if not m:
                m2 = re.match(r"^Capabilities\s*:\s*(.*)$", line, re.I)
            if m or m2:
                if m:
                    cur["platform"] = m.group(1).strip().rstrip(",") or None
                caps_text = m.group(2) if m else m2.group(1)
                if caps_text is not None:
                    caps = _CDP_CAP_RE.findall(caps_text.strip())
                    cur["capabilities"] = caps
                    cur["enabled_capabilities"] = list(caps)
                continue
            # "Interface: FastEthernet0/1,  Port ID (outgoing port): Port 1"
            m = re.match(r"^Interface\s*:\s*([^,]+)", line, re.I)
            if m:
                local = m.group(1).strip()
                cur["local_interface"] = local
                cur["port"] = canon_port(local) or local
            m2 = re.search(r"Port ID \(outgoing port\)\s*:\s*(.+)$", line, re.I)
            if m2:
                pid = m2.group(1).strip()
                cur["port_id"] = pid
                cur["port_id_type"] = "Interface name" if canon_port(pid) else "Port ID"
                cur["port_id_short"] = canon_port(pid)
            if m or m2:
                continue
            m = re.match(r"^Holdtime\s*:\s*(\d+)", line, re.I)
            if m:
                cur["ttl"] = int(m.group(1))
                continue
            m = re.match(r"^Native VLAN\s*:\s*(\d+)", line, re.I)
            if m:
                cur["native_vlan"] = int(m.group(1))
                cur["vlan_id"] = cur["native_vlan"]
                continue
            m = re.match(r"^Duplex\s*:\s*(\S+)", line, re.I)
            if m:
                cur["duplex"] = m.group(1)
                continue
            m = re.match(r"^VTP Management Domain\s*:\s*'?(.*?)'?\s*$", line, re.I)
            if m:
                cur["vtp_domain"] = m.group(1) or None
                continue
            m = re.match(r"^Power drawn\s*:\s*([\d\.]+)\s*Watts?", line, re.I)
            if m:
                cur["power_drawn_w"] = _float(m.group(1))
                continue
        _close()
        return out

    def parse_cdp_port_detail(self, text, port: Optional[str] = None) -> dict:
        """`show cdp neighbors <p> detail` → the first neighbour (EXOS lldp-detail shape).

        `neighbor_count` = entries found (0 when none — an empty dict shape is
        returned). `port` defaults to the queried port when the text lacks it.
        """
        return self._first_neighbor(self.parse_cdp_neighbors_detail(text), "cdp", port)

    @staticmethod
    def _first_neighbor(neighbors: list, protocol: str, port: Optional[str]) -> dict:
        if not neighbors:
            d = _empty_neighbor(protocol)
            d["neighbor_count"] = 0
            d["port"] = canon_port(port) or port if port else None
            return d
        d = dict(neighbors[0])
        d["neighbor_count"] = len(neighbors)
        if not d.get("port") and port:
            d["port"] = canon_port(port) or port
        return d

    # ----- LLDP --------------------------------------------------------------

    @staticmethod
    def lldp_state(text) -> str:
        """"unsupported" (image has no LLDP: `% Invalid input`), "disabled"
        (`% LLDP is not enabled` — `lldp run` missing) or "ok"."""
        if is_cli_error(text):
            return "unsupported"
        if isinstance(text, str) and re.search(r"%\s*LLDP is not enabled", text, re.I):
            return "disabled"
        return "ok"

    def parse_lldp_neighbors_detail(self, text) -> list[dict]:
        """`show lldp neighbors [<p>] detail` (12.2(37)SE+) → one neighbour dict per entry.

        Same shape as ExosDriver.parse_lldp_port_detail + extras, `protocol:
        "lldp"`. Capability codes ("B,R") are expanded to the words EXOS
        prints ("Bridge", "Router", "Telephone", "WLAN AP", "Station Only").
        12.2 is not expected to print `Local Intf:` in the detail view (15.x
        does) — `port` is None then; pass the queried port to
        `parse_lldp_port_detail`. `% Invalid input` / `% LLDP is not
        enabled` → [] (see `lldp_state`).
        """
        out: list[dict] = []
        if self.lldp_state(text) != "ok":
            return out
        cur = _empty_neighbor("lldp")
        section: Optional[str] = None
        desc_lines: list[str] = []
        touched = False

        def _close():
            nonlocal cur, desc_lines, touched, section
            if touched:
                if desc_lines and not cur["system_desc"]:
                    cur["system_desc"] = " ".join(desc_lines)
                if cur["system_desc"]:
                    vm = re.search(r"Version\s+([\w\.\(\)\-]+)", cur["system_desc"])
                    cur["software_version"] = vm.group(1).rstrip(",") if vm else None
                out.append(cur)
            cur, desc_lines, touched, section = _empty_neighbor("lldp"), [], False, None

        for raw in _lines(text):
            line = raw.strip()
            if set(line) <= {"-"} and len(line) >= 5:
                _close()
                continue
            if re.match(r"^Total entries displayed", line, re.I):
                _close()
                continue
            if section == "desc":
                if not line:
                    section = None
                    continue
                if not re.match(r"^(Time remaining|System Capabilities|Enabled Capabilities|"
                                r"Management Addresses|Local Intf|Chassis id|Port id)\b", line, re.I):
                    desc_lines.append(line)
                    continue
                section = None
            if not line:
                if section == "mgmt":
                    section = None
                continue
            if section == "mgmt":
                m = re.match(r"^IP(?:v4)?\s*:\s*(\S+)", line, re.I)
                if m:
                    if _IPV4_RE.fullmatch(m.group(1)) and m.group(1) not in cur["mgmt_addresses"]:
                        cur["mgmt_addresses"].append(m.group(1))
                    continue
                m = re.match(r"^IPV6\s*:\s*(\S+)", line, re.I)
                if m:
                    cur["ipv6_addresses"].append(m.group(1))
                    continue
                section = None
            key, sep, val = line.partition(":")
            if not sep:
                if re.match(r"^Management Addresses\s*-\s*not advertised", line, re.I):
                    touched = True
                continue
            key, val = key.strip().lower(), val.strip()
            if key in ("port description", "system name", "system description", "time remaining",
                       "system capabilities", "enabled capabilities", "management addresses", "vlan id"):
                touched = True
            if key == "local intf":
                if touched and cur["port"]:
                    _close()
                cur["local_interface"] = val or None
                cur["port"] = canon_port(val) or val or None
                touched = True
            elif key == "chassis id":
                if touched and cur["chassis_id"] is not None:
                    _close()
                cur["chassis_id"] = normalise_mac(val) or _na(val)
                cur["chassis_id_type"] = "MAC address" if normalise_mac(val) else None
                touched = True
            elif key == "port id":
                cur["port_id"] = _na(val)
                cur["port_id_short"] = canon_port(val)
                touched = True
            elif key == "port description":
                cur["port_desc"] = _na(val)
            elif key == "system name":
                cur["system_name"] = _na(val)
                cur["system_name_short"] = _short_name(cur["system_name"])
            elif key == "system description":
                if _na(val):
                    cur["system_desc"] = val
                else:
                    section = "desc"
            elif key == "time remaining":
                cur["ttl"] = _int(re.sub(r"[^\d]", "", val))
            elif key == "system capabilities":
                cur["capabilities"] = self._lldp_caps(val)
            elif key == "enabled capabilities":
                cur["enabled_capabilities"] = self._lldp_caps(val)
            elif key == "management addresses":
                section = "mgmt"
            elif key == "vlan id":
                cur["vlan_id"] = _int(val)
        _close()
        return out

    @staticmethod
    def _lldp_caps(value) -> list[str]:
        caps: list[str] = []
        for tok in re.split(r"[,\s]+", (value or "").strip()):
            if not tok or "advertised" in tok.lower() or tok.lower() == "not":
                continue
            caps.append(_LLDP_CAP_CODES.get(tok.upper(), tok))
        return caps

    def parse_lldp_port_detail(self, text, port: Optional[str] = None) -> dict:
        """ExosDriver-name entry point for "the neighbour on this port".

        Accepts LLDP *or* CDP detail text (CDP is recognised by its `Device
        ID:` lines) so a caller can hand it whichever of `lldp_port_detail` /
        `cdp_port_detail` it sent. Returns the first neighbour with
        `neighbor_count`; `port` defaults to the queried port.
        """
        if isinstance(text, str) and re.search(r"^\s*Device ID\s*:", text, re.I | re.M):
            return self.parse_cdp_port_detail(text, port=port)
        return self._first_neighbor(self.parse_lldp_neighbors_detail(text), "lldp", port)

    # ----- show etherchannel summary ----------------------------------------

    _EC_ROW = re.compile(r"^\s*(?P<group>\d+)\s+(?P<po>Po\d+)\((?P<flags>[A-Za-z]*)\)\s*(?P<rest>.*)$")
    _EC_MEMBER = re.compile(r"([A-Za-z][\w\-]*\d+(?:/\d+){0,2})\(([A-Za-z]+)\)")

    def parse_etherchannel_summary(self, text) -> list[dict]:
        """`show etherchannel summary` → one dict per channel group.

        `{group, port_channel ("Po1"), flags ("SU"), layer ("L2" | "L3" |
        None), in_use, down, protocol ("LACP" | "PAgP" | None), members:
        [{port (short), flags, bundled}]}`. Members wrapped onto continuation
        lines are joined to their group. 12.1 output without a Protocol
        column parses with protocol None. See `etherchannel_member_map`.
        """
        groups: list[dict] = []
        cur: Optional[dict] = None
        for line in _lines(text):
            m = self._EC_ROW.match(line)
            if m:
                flags = m.group("flags")
                cur = {
                    "group": int(m.group("group")),
                    "port_channel": m.group("po"),
                    "flags": flags,
                    "layer": "L3" if "R" in flags else ("L2" if "S" in flags else None),
                    "in_use": "U" in flags,
                    "down": "D" in flags,
                    "protocol": None,
                    "members": [],
                }
                rest = m.group("rest").strip()
                first = rest.split()[0] if rest else ""
                if first and not self._EC_MEMBER.match(first):
                    cur["protocol"] = None if set(first) <= {"-"} else first
                self._ec_members(cur, rest)
                groups.append(cur)
                continue
            stripped = line.strip()
            if cur is not None and stripped and line[:1].isspace() and \
                    self._EC_MEMBER.sub("", stripped).strip() == "":
                self._ec_members(cur, stripped)
                continue
            if not stripped or not line[:1].isspace():
                cur = None
        return groups

    def _ec_members(self, group: dict, text: str) -> None:
        for name, flags in self._EC_MEMBER.findall(text):
            group["members"].append({
                "port": canon_port(name) or name, "flags": flags, "bundled": "P" in flags,
            })

    etherchannel_member_map = staticmethod(etherchannel_member_map)

    # ----- show version ------------------------------------------------------

    _STACK_ROW = re.compile(
        r"^\s*(?P<star>\*)?\s*(?P<sw>\d+)\s+(?P<ports>\d+)\s+(?P<model>\S+)\s+(?P<ver>\S+)\s+(?P<img>\S+)\s*$"
    )

    def parse_version(self, text) -> dict:
        """`show version` → ExosDriver.parse_version keys + IOS extras.

        `{model, version ("12.2(55)SE7"), patch (None), os_name ("Cisco IOS
        Software" | "IOS (tm)"), serial, part_number, bootrom (BOOTLDR
        version), uptime, sysname (from "<host> uptime is"), system_mac (Base
        ethernet MAC, lowercase colon), image_booted (= image_file)}` plus
        `platform` ("C2960"), `image` ("C2960-LANBASEK9-M"), `image_file`,
        `processor_board_id`, `config_register`, `stack_members`: `[{switch,
        ports, model, version, image, is_master, mac, serial, uptime}]` (one
        row on a standalone switch) and `is_stack`. Top-level model / serial
        / MAC are the master's (the first values printed); per-member values
        come from the `Switch 0N` sections of a stack.
        """
        d: dict = {
            "model": None, "version": None, "patch": None, "os_name": None, "serial": None,
            "part_number": None, "bootrom": None, "uptime": None, "sysname": None,
            "system_mac": None, "image_booted": None, "platform": None, "image": None,
            "image_file": None, "processor_board_id": None, "config_register": None,
            "stack_members": [], "is_stack": False,
        }
        in_stack_table = False
        member: Optional[dict] = None
        proc_model = None
        for raw in _lines(text):
            line = raw.strip()
            if not line:
                in_stack_table = False if in_stack_table and d["stack_members"] else in_stack_table
                continue
            if d["version"] is None:
                m = re.search(r"(?P<plat>[\w\-]+) Software \((?P<img>[^)]+)\),\s*Version\s+(?P<ver>[^\s,]+)", line)
                if m:
                    d["platform"], d["image"], d["version"] = m.group("plat"), m.group("img"), m.group("ver")
                    os_name = line[: m.start()].strip().rstrip(",").strip()
                    d["os_name"] = os_name or d["os_name"]
                    continue
            if d["os_name"] is None and re.match(r"^Cisco Internetwork Operating System Software", line):
                d["os_name"] = "Cisco Internetwork Operating System Software"
                continue
            m = re.match(r"^BOOTLDR\s*:\s*(.*)$", line)
            if m:
                vm = re.search(r"Version\s+([^\s,]+)", m.group(1))
                d["bootrom"] = vm.group(1) if vm else m.group(1).strip()
                continue
            m = re.match(r"^(?P<host>\S+)\s+uptime is\s+(?P<up>.+)$", line)
            if m and member is None:
                d["sysname"], d["uptime"] = m.group("host"), m.group("up").strip()
                continue
            m = re.match(r'^System image file is\s+"([^"]+)"', line)
            if m:
                d["image_file"] = d["image_booted"] = m.group(1)
                continue
            m = re.match(r"^cisco\s+(\S+)\s+\(", line)
            if m and proc_model is None:
                proc_model = m.group(1)
                continue
            m = re.match(r"^Processor board ID\s+(\S+)", line)
            if m:
                d["processor_board_id"] = m.group(1).rstrip(",")
                continue
            m = re.match(r"^Configuration register is\s+(\S+)", line)
            if m:
                d["config_register"] = m.group(1)
                continue
            if re.match(r"^Switch\s+Ports\s+Model\s+SW Version", line):
                in_stack_table = True
                continue
            if in_stack_table:
                m = self._STACK_ROW.match(raw)
                if m:
                    d["stack_members"].append({
                        "switch": int(m.group("sw")), "ports": int(m.group("ports")),
                        "model": m.group("model"), "version": m.group("ver"), "image": m.group("img"),
                        "is_master": bool(m.group("star")), "mac": None, "serial": None, "uptime": None,
                    })
                    continue
                if set(line) <= {"-", " "}:
                    continue
                in_stack_table = False
            m = re.match(r"^Switch\s+0*(\d+)$", line)
            if m:
                n = int(m.group(1))
                member = next((s for s in d["stack_members"] if s["switch"] == n), None)
                if member is None:
                    member = {"switch": n, "ports": None, "model": None, "version": None, "image": None,
                              "is_master": False, "mac": None, "serial": None, "uptime": None}
                    d["stack_members"].append(member)
                continue
            key, sep, val = line.partition(":")
            if not sep:
                continue
            key, val = key.strip().lower(), val.strip()
            if key == "base ethernet mac address":
                mac = normalise_mac(val) or val
                if member is not None:
                    member["mac"] = mac
                elif d["system_mac"] is None:
                    d["system_mac"] = mac
            elif key == "model number":
                if member is not None:
                    member["model"] = member["model"] or val
                elif d["model"] is None:
                    d["model"] = val
            elif key == "system serial number":
                if member is not None:
                    member["serial"] = val
                elif d["serial"] is None:
                    d["serial"] = val
            elif key == "top assembly part number" and member is None and d["part_number"] is None:
                d["part_number"] = val
            elif key == "switch uptime" and member is not None:
                member["uptime"] = val
        master = next((s for s in d["stack_members"] if s["is_master"]), None)
        if d["model"] is None:
            d["model"] = proc_model or (master["model"] if master else None)
        if d["serial"] is None:
            d["serial"] = d["processor_board_id"]
        if master is not None:
            master["mac"] = master["mac"] or d["system_mac"]
            master["serial"] = master["serial"] or d["serial"]
            master["uptime"] = master["uptime"] or d["uptime"]
        d["is_stack"] = len(d["stack_members"]) > 1
        return d

    # =======================================================================
    # Neutral contract (shared/switch_drivers/contract.py) — the only surface
    # features use. Command ids are the runner's (SWITCH_COMMANDS["ios"]).
    # Every return-shape difference with EXOS (docs/SwitchDrivers-IOS.md) is
    # resolved here, not in features. UNVERIFIED like the parsers below it.
    # =======================================================================

    cli_error_text = staticmethod(cli_error)

    @staticmethod
    def is_lag_port(port) -> bool:
        """An EtherChannel interface (`Po1`): the FDB learns MACs on it, its
        members carry PoE and CDP / LLDP."""
        c = canon_port(port)
        return bool(c and c.startswith("Po"))

    def _port_arg(self, port) -> str:
        c = canon_port(port)
        if not c or not _PORT_ARG_RE.match(c):
            raise ValueError(f"invalid IOS port: {port!r}")
        return c

    @staticmethod
    def _ok_text(result) -> str:
        """The output of a result, or "" when the switch rejected the command."""
        return "" if result_cli_error(result, cli_error) else result_output(result)

    def _fdb_result(self, results: list) -> dict:
        r = results[0] if results else {}
        text = self._ok_text(r)
        rows = []
        for row in self.parse_fdb(text):            # system entries (CPU / VLAN All) dropped
            rows.append({"mac": row["mac"], "port": row.get("port") or "",
                         "ports": [p for p in row.get("ports") or [] if p],
                         "vlan_id": row.get("vlan_id"), "vlan_name": row.get("vlan_name") or "",
                         "is_static": bool(row.get("is_static"))})
        return {"rows": rows, "total": self.parse_fdb_total(text), "aging_s": None}

    def op_fdb_lookup(self, mac) -> Operation:
        m = normalise_mac(mac)
        if m is None:
            raise ValueError(f"invalid MAC: {mac!r}")
        # 12.1 images know only the hyphenated `show mac-address-table`.
        return Operation("fdb_lookup", (cmd("fdb_mac", mac=m),), self._fdb_result,
                         {"fdb_mac": "fdb_mac_legacy"})

    def op_fdb_table(self) -> Operation:
        return Operation("fdb_table", (cmd("fdb_all"),), self._fdb_result, {"fdb_all": "fdb_all_legacy"})

    def op_port_detail(self, port) -> Operation:
        """`show interfaces <p> switchport` + `show interfaces <p> status`,
        merged. A `Po` port is reported as a LAG master (its members come
        from `lags()` — the transport fills `lag_members`)."""
        p = self._port_arg(port)

        def parse(results):
            d = self.parse_port_info_detail("\n".join(self._ok_text(r) for r in results))
            d["port"] = d.get("port") or p
            admin = (d.get("admin_state") or "").lower()
            d["admin_enabled"] = True if admin == "enabled" else (False if admin == "disabled" else None)
            if self.is_lag_port(p):
                d["lag_role"], d["lag_master"] = "master", p
            return d
        return Operation("port_detail", (cmd("port_info", port=p), cmd("port_status", port=p)), parse)

    def op_poe_port(self, port) -> Operation:
        p = self._port_arg(port)

        def parse(results):
            raw = self.parse_inline_power_port(self._ok_text(results[0] if results else {}))
            admin = raw.get("poe_admin")
            return {"port": raw.get("port") or p, "state": norm_poe_state(raw.get("state")),
                    "state_raw": raw.get("oper"),
                    "admin_enabled": (admin == "Enabled") if admin else None,
                    "power_w": raw.get("power_w"), "max_w": raw.get("max_w"), "class": raw.get("class"),
                    "priority": None, "fault": raw.get("fault"), "device": raw.get("device"),
                    # auto | static | never — what a PoE cycle must restore
                    "admin_mode": (raw.get("admin") or "").lower() or None}
        return Operation("poe_port", (cmd("poe_port", port=p),), parse)

    @staticmethod
    def _neutral(n: dict, protocol: str, default_port: Optional[str] = None) -> dict:
        caps = n.get("enabled_capabilities") or n.get("capabilities") or []
        local = n.get("port") or (canon_port(default_port) or default_port if default_port else None)
        return neighbor(local_port=local, protocol=protocol, chassis_id=n.get("chassis_id"),
                        system_name=n.get("system_name"), system_name_short=n.get("system_name_short"),
                        port_id=n.get("port_id_short") or n.get("port_id"), port_desc=n.get("port_desc"),
                        mgmt_addresses=n.get("mgmt_addresses"), capabilities=caps,
                        platform=n.get("platform"), system_desc=n.get("system_desc"),
                        is_switch=capabilities_say_switch(caps, n.get("platform")))

    @staticmethod
    def _cdp_state(result) -> str:
        if result_cli_error(result, cli_error):
            return "unsupported"
        if re.search(r"%\s*CDP is not enabled", result_output(result), re.I):
            return "disabled"
        return "ok"

    def _neighbors_result(self, results: list, port: Optional[str] = None) -> dict:
        cdp_r = results[0] if results else {}
        lldp_r = results[1] if len(results) > 1 else {}
        cdp_state, lldp_state = self._cdp_state(cdp_r), self.lldp_state(result_output(lldp_r))
        cdp = [self._neutral(n, "cdp", port) for n in self.parse_cdp_neighbors_detail(self._ok_text(cdp_r))] \
            if cdp_state == "ok" else []
        lldp = [self._neutral(n, "lldp", port)
                for n in self.parse_lldp_neighbors_detail(result_output(lldp_r))] if lldp_state == "ok" else []
        out = {"neighbors": merge_neighbors(cdp, lldp), "protocols": {"cdp": cdp_state, "lldp": lldp_state}}
        if port is not None:
            out["port"] = port
        return out

    def op_neighbors(self) -> Operation:
        """CDP (on by default) + LLDP (12.2(37)SE+, only with `lldp run`).
        12.2's LLDP detail is not expected to print `Local Intf:` — such
        neighbours carry `local_port=None` (useful for discovery, not as a
        link of this switch's map)."""
        return Operation("neighbors", (cmd("cdp_neighbors"), cmd("lldp_neighbors")),
                         self._neighbors_result)

    def op_port_neighbors(self, port) -> Operation:
        p = self._port_arg(port)
        return Operation("port_neighbors", (cmd("cdp_port_detail", port=p), cmd("lldp_port_detail", port=p)),
                         lambda results: self._neighbors_result(results, port=p))

    def op_lags(self) -> Operation:
        def parse(results):
            groups = self.parse_etherchannel_summary(self._ok_text(results[0] if results else {}))
            lags = dict(etherchannel_member_map(groups))
            for g in groups:
                if g.get("port_channel"):
                    lags[g["port_channel"]] = g["port_channel"]
            return {"lags": lags}
        return Operation("lags", (cmd("etherchannel"),), parse)

    def op_identity(self, full: bool = True) -> Operation:
        """`show version` carries everything (model, version, serial, base
        MAC, hostname) — `full` changes nothing on IOS."""
        def parse(results):
            d = self.parse_version(self._ok_text(results[0] if results else {}))
            return {"model": d.get("model"), "version": d.get("version"), "serial": d.get("serial"),
                    "base_mac": d.get("system_mac"), "system_name": d.get("sysname")}
        return Operation("identity", (cmd("version"),), parse)

    # ----- show vlan id N / show interfaces <p> description ------------------

    def parse_vlan_id(self, text, vlan_id: int) -> dict:
        """`show vlan id N` → {"vlan_id", "exists": bool|None, "name", "status"}.
        "VLAN id N not found in current VLAN database" → exists False; a row
        `N    NAME    active …` → True; a CLI error / anything else → None.
        UNVERIFIED (synthetic)."""
        out = {"vlan_id": vlan_id, "exists": None, "name": None, "status": None}
        if is_cli_error(text):
            return out
        for line in _lines(text):
            if re.search(r"not found in current VLAN database", line, re.I):
                out["exists"] = False
                return out
            m = re.match(rf"^\s*{int(vlan_id)}\s+(\S+)\s+(active|act/lshut|act/unsup|sus|suspended|"
                         rf"act/ishut|sus/lshut)\b", line, re.I)
            if m:
                out.update(exists=True, name=m.group(1), status=m.group(2).lower())
                return out
        return out

    def op_vlan_info(self, vlan_id) -> Operation:
        vid = vlan_id_arg(vlan_id)

        def parse(results):
            d = self.parse_vlan_id(result_output(results[0] if results else {}), vid)
            return {"vlan_id": vid, "exists": d["exists"], "name": d["name"]}
        return Operation("vlan_info", (cmd("vlan_exists", vlan=vid),), parse)

    _DESC_HEADER_RE = re.compile(r"^Interface\s+Status\s+Protocol\s+Description\s*$")
    _DESC_ROW_RE = re.compile(r"^(?P<port>\S+)\s+(?P<status>admin down|up|down|deleted)\s+"
                              r"(?P<proto>up|down)\s*(?P<desc>.*)$", re.I)

    def parse_interface_description(self, text) -> dict:
        """`show interfaces <p> description` → {"port", "status", "protocol",
        "description"} ("" when none; None when no row was found). Cut at
        the header's Description column when there is one. UNVERIFIED (synthetic)."""
        out = {"port": None, "status": None, "protocol": None, "description": None}
        if is_cli_error(text):
            return out
        desc_col = None
        for line in _lines(text):
            if self._DESC_HEADER_RE.match(line.strip()):
                desc_col = line.index("Description")
                continue
            m = self._DESC_ROW_RE.match(line.strip())
            if not m or canon_port(m.group("port")) is None:
                continue
            desc = line[desc_col:].strip() if desc_col is not None and len(line) > desc_col \
                else m.group("desc").strip()
            if desc_col is not None and len(line) <= desc_col:
                desc = ""
            out.update(port=canon_port(m.group("port")), status=m.group("status").lower(),
                       protocol=m.group("proto").lower(), description=desc)
            return out
        return out

    # =======================================================================
    # Port actions (contract.ACTIONS) — UNVERIFIED against a device. The
    # credential logs in at privilege 15 (prompt "#"); config lines are ids
    # of SWITCH_ACTION_COMMANDS["ios"], each interface change wrapped in
    # `configure terminal` / `interface <p>` … `end`.
    # =======================================================================

    def _act_port(self, port) -> str:
        p = self._port_arg(port)
        if self.is_lag_port(p):
            raise ValueError(f"{p} is a Port-channel — port actions never touch a LAG")
        return p

    def _check_parse(self, op_name: str, port: str):
        op = self.operation(op_name, port=port)
        return lambda output: op.parse([{"output": output}])

    def _status_check(self, port: str):
        op = self.operation("port_detail", port=port)
        return lambda output: op.parse([{"output": ""}, {"output": output}])

    @staticmethod
    def _wrap(port: str, *lines) -> tuple:
        return (step("cfg_enter"), step("cfg_interface", port=port)) + tuple(lines) + (step("cfg_end"),)

    # Standard PoE maxima a plain `power inline auto` gives back (802.3af / at).
    _DEFAULT_POE_MAX = (15.4, 30.0)

    def act_poe_cycle(self, port) -> Action:
        p = self._act_port(port)
        poe_check = self._check_parse("poe_port", p)

        def build(pre):
            poe = pre.get("poe") or {}
            mode = poe.get("admin_mode")
            if poe.get("state") is None and mode is None:
                return ActionBuild(refusal=f"port {p} reports no PoE (or the switch has none)")
            if mode in ("never", "off") or poe.get("admin_enabled") is False:
                return ActionBuild(refusal=f"PoE is disabled on port {p} (power inline never) — "
                                           f"nothing to cycle")
            if mode != "auto":
                return ActionBuild(refusal=f"port {p}'s PoE mode is {mode or 'unknown'!r} — only "
                                           f"'auto' can be restored exactly; cycle it by hand")
            if poe.get("max_w") is not None and poe.get("max_w") not in self._DEFAULT_POE_MAX:
                return ActionBuild(refusal=f"port {p} may have a configured PoE maximum "
                                           f"({poe.get('max_w')} W) that `power inline auto` would "
                                           f"not restore — cycle it by hand")
            off = self._wrap(p, step("cfg_poe_never"))
            on = self._wrap(p, step("cfg_poe_auto"))
            steps = off + (step("chk_poe_port", port=p), step("step_pause")) + on + \
                (step("chk_poe_port", port=p),)

            def verify(parsed):
                o, n = parsed.get("off") or {}, parsed.get("on") or {}
                # `power inline never` shows as Admin "off" in `show power inline`.
                off_ok = o.get("admin_mode") in ("never", "off") or o.get("state") == "disabled"
                on_ok = n.get("admin_mode") == "auto" and n.get("admin_enabled") is True
                return off_ok and on_ok, (f"off: {o.get('admin_mode') or '?'}/{o.get('state') or '?'}; "
                                          f"restored: {n.get('admin_mode') or '?'}/{n.get('state') or '?'}")
            return ActionBuild(steps=steps,
                               checks={len(off): ("off", poe_check), len(steps) - 1: ("on", poe_check)},
                               verify=verify,
                               before=f"PoE auto, {poe.get('state') or '?'}"
                                      + (f" ({poe.get('power_w')} W)" if poe.get("power_w") else ""),
                               after="power inline never, wait, power inline auto (prior mode)")
        return Action("poe_cycle", p, {}, f"Power-cycle PoE on {p}", build,
                      danger="The device on this port loses power for several seconds.")

    def act_port_set_admin(self, port, enabled) -> Action:
        p, on = self._act_port(port), bool_arg(enabled)
        status_check = self._status_check(p)

        def build(pre):
            cur = (pre.get("port_detail") or {}).get("admin_enabled")
            if cur is None:
                return ActionBuild(refusal=f"the switch did not report {p}'s admin state")
            word = "no shutdown" if cur else "shutdown"
            if cur == on:
                return ActionBuild(noop=True, before=word, after=word)

            def verify(parsed):
                got = (parsed.get("status") or {}).get("admin_enabled")
                return got is on, (parsed.get("status") or {}).get("link_state") or "?"
            steps = self._wrap(p, step("cfg_no_shutdown" if on else "cfg_shutdown")) + \
                (step("chk_port_status", port=p),)
            return ActionBuild(steps=steps, checks={len(steps) - 1: ("status", status_check)},
                               verify=verify, before=word, after="no shutdown" if on else "shutdown")
        return Action("port_set_admin", p, {"enabled": on},
                      f"{'No shutdown' if on else 'Shut down'} {p}", build,
                      danger="" if on else "The device on this port loses its link.")

    def act_access_vlan_set(self, port, vlan_id) -> Action:
        p, vid = self._act_port(port), vlan_id_arg(vlan_id)
        sw_check = self._check_parse("port_detail", p)

        def build(pre):
            pd, v = pre.get("port_detail") or {}, pre.get("vlan") or {}
            admin_mode = (pd.get("admin_mode") or "").lower()
            if pd.get("mode") != "access" or "access" not in admin_mode or "dynamic" in admin_mode:
                return ActionBuild(refusal=f"{p} is not a static access port (mode "
                                           f"{pd.get('admin_mode') or '?'} / {pd.get('oper_mode') or '?'})")
            cur = pd.get("access_vlan")
            before = f"VLAN {cur}" + (f" ({pd.get('access_vlan_name')})" if pd.get("access_vlan_name") else "")
            if cur == vid:
                return ActionBuild(noop=True, before=before, after=before)
            if v.get("exists") is not True:
                return ActionBuild(refusal=(f"VLAN {vid} does not exist on this switch (IOS would "
                                            f"create it)" if v.get("exists") is False
                                            else "could not read the switch's VLAN table"))

            def verify(parsed):
                got = (parsed.get("port") or {}).get("access_vlan")
                return got == vid, f"VLAN {got}"
            steps = self._wrap(p, step("cfg_access_vlan", vlan=vid)) + (step("chk_switchport", port=p),)
            return ActionBuild(steps=steps, checks={len(steps) - 1: ("port", sw_check)}, verify=verify,
                               before=before, after=f"VLAN {vid}" + (f" ({v.get('name')})" if v.get("name") else ""))
        return Action("access_vlan_set", p, {"vlan_id": vid}, f"Set {p}'s access VLAN to {vid}", build,
                      reads={"vlan": self.op_vlan_info(vid)},
                      danger="The device on this port moves to another network.")

    def act_port_description_set(self, port, text) -> Action:
        p, t = self._act_port(port), description_arg(text)
        desc_op = Operation("port_description", (cmd("port_description", port=p),),
                            lambda results: self.parse_interface_description(
                                result_output(results[0] if results else {})))

        def check(output):
            return self.parse_interface_description(output)

        def build(pre):
            d = pre.get("description") or {}
            if d.get("description") is None:
                return ActionBuild(refusal=f"could not read {p}'s current description")
            cur = d["description"]
            if cur == t:
                return ActionBuild(noop=True, before=repr(cur), after=repr(cur))

            def verify(parsed):
                got = (parsed.get("description") or {}).get("description")
                return got == t, repr(got)
            steps = self._wrap(p, step("cfg_description", text=t) if t else step("cfg_description_clear")) + \
                (step("chk_description", port=p),)
            return ActionBuild(steps=steps, checks={len(steps) - 1: ("description", check)},
                               verify=verify, before=repr(cur), after=repr(t))
        return Action("port_description_set", p, {"text": t},
                      f"Set {p}'s description to {t!r}" if t else f"Clear {p}'s description", build,
                      reads={"description": desc_op})

    def act_trunk_vlan(self, port, vlan_id, add) -> Action:
        p, vid, add = self._act_port(port), vlan_id_arg(vlan_id), bool_arg(add)
        sw_check = self._check_parse("port_detail", p)

        def allowed_of(pd):
            return (True, []) if pd.get("trunk_allowed_all") else (False, list(pd.get("trunk_allowed_vlans") or []))

        def build(pre):
            pd, v = pre.get("port_detail") or {}, pre.get("vlan") or {}
            if "trunk" not in (pd.get("oper_mode") or "").lower():
                return ActionBuild(refusal=f"{p} is not operationally a trunk "
                                           f"(operational mode {pd.get('oper_mode') or '?'})")
            all_, allowed = allowed_of(pd)
            if pd.get("trunk_allowed") is None and not all_ and not allowed:
                return ActionBuild(refusal=f"could not read {p}'s allowed VLAN list")
            before = "allowed ALL" if all_ else f"allowed {allowed or 'none'}"
            if not add and vid == pd.get("native_vlan"):
                return ActionBuild(refusal=f"VLAN {vid} is {p}'s native VLAN — never removed")
            if add:
                if all_ or vid in allowed:
                    return ActionBuild(noop=True, before=before, after=before)
                if v.get("exists") is not True:
                    return ActionBuild(refusal=(f"VLAN {vid} does not exist on this switch"
                                                if v.get("exists") is False
                                                else "could not read the switch's VLAN table"))
                after = f"allowed {sorted(set(allowed) | {vid})}"
            else:
                if not all_ and vid not in allowed:
                    return ActionBuild(noop=True, before=before, after=before)
                after = f"allowed ALL except {vid}" if all_ else f"allowed {[x for x in allowed if x != vid] or 'none'}"

            def verify(parsed):
                got = parsed.get("port") or {}
                if got.get("trunk_allowed") is None:
                    return False, "allowed list not readable"
                a2, l2 = allowed_of(got)
                ok = (a2 or vid in l2) if add else (not a2 and vid not in l2)
                return ok, "allowed ALL" if a2 else f"allowed {l2 or 'none'}"
            steps = self._wrap(p, step("cfg_trunk_vlan_add" if add else "cfg_trunk_vlan_remove", vlan=vid)) + \
                (step("chk_switchport", port=p),)
            return ActionBuild(steps=steps, checks={len(steps) - 1: ("port", sw_check)}, verify=verify,
                               before=before, after=after)
        return Action("trunk_vlan", p, {"vlan_id": vid, "add": add},
                      f"{'Add' if add else 'Remove'} VLAN {vid} {'to' if add else 'from'} trunk {p}",
                      build, reads={"vlan": self.op_vlan_info(vid)},
                      danger="" if add else "Traffic of that VLAN stops on this port.")

    def save_action(self) -> ActionBuild:
        """`write memory` — saves EVERYTHING in the running config, including
        other people's unsaved changes. 12.x prints "Building
        configuration... [OK]" and asks nothing."""
        def verify(parsed):
            out = (parsed.get("save") or {}).get("output") or ""
            return "[OK]" in out, (out.strip().splitlines() or ["(no output)"])[-1][:200]
        return ActionBuild(steps=(step("cfg_save"),), checks={0: ("save", lambda o: {"output": o})},
                           verify=verify, before="running config", after="saved to the startup config")
