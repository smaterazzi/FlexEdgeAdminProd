"""shared/switch_drivers/exos.py — Extreme EXOS / Switch Engine driver (pure parsers).

Turns raw `show ...` output from ExtremeXOS 30.x and Switch Engine 31/32 into
plain dicts. Stdlib only, no I/O. Every parser skips lines it does not
recognise and returns whatever it could extract — it never raises on
unexpected text.

Every parser is verified against real output captured on 2026-10-28 from
lab ExtremeXOS 30.7.2.1 switches (X440G2-24p-10G4 access, X460G2-48x-10G4
cores) through the production SSH runner — see tests/fixtures/exos/README.md
and tests/fixtures/exos/<model>-<version>/ for the exact text each parser is
tested against. Real-output quirks the parsers account for: `show fdb` prints
its flags in fixed slots, so they read "d m" or "dhm" depending on which are
set; `show ports information` prints a port's display string *instead of* its
number; `show lldp ports … neighbors detailed` wraps long values with a
trailing backslash; PoE columns use "------" for an unknown class and "None"
for no fault.
"""
from __future__ import annotations

import re
from typing import Optional

from . import normalise_mac
from .contract import Action, ActionBuild, ContractDriver, Operation, bool_arg, \
    capabilities_say_switch, cmd, description_arg, neighbor, norm_poe_state, result_output, step, \
    vlan_id_arg

# ---------------------------------------------------------------------------
# shared regexes
# ---------------------------------------------------------------------------

_MAC = r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}"
_MAC_RE = re.compile(_MAC)
# "1:24", "24", "1:24-26", "2:1" … (EXOS port tokens; letters only for things like "CPU")
_PORT_TOKEN = r"\d+(?::\d+)?"
_PORT_RE = re.compile(rf"^{_PORT_TOKEN}$")
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_QUOTED_RE = re.compile(r'"([^"]*)"')


def _int(value) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _float(value) -> Optional[float]:
    if value is None:
        return None
    s = str(value).strip().rstrip("Ww").replace(",", ".")
    try:
        return float(s)
    except ValueError:
        return None


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] == '"':
        return s[1:-1]
    return s


def _is_port(token: str) -> bool:
    return bool(_PORT_RE.match(token or ""))


def expand_port_list(text: str) -> list[str]:
    """`"1:1, 1:3-5, 24"` -> `["1:1", "1:3", "1:4", "1:5", "24"]`.

    Tolerant: tokens that are not port specs are kept verbatim (e.g. "CPU").
    """
    out: list[str] = []
    for raw in re.split(r"[,\s]+", (text or "").strip()):
        if not raw:
            continue
        m = re.match(rf"^(?:(\d+):)?(\d+)-(\d+)$", raw)
        if m:
            slot, a, b = m.group(1), int(m.group(2)), int(m.group(3))
            if 0 <= b - a <= 1024:
                for p in range(a, b + 1):
                    out.append(f"{slot}:{p}" if slot else str(p))
                continue
        out.append(raw)
    return out


# ---------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------


# Legend printed under `show fdb` (EXOS 30.7): d s p n m i x l L M B b v P T D h o S r X E
_FDB_FLAG_CHARS = set("dspnmixlLMBbvPTDhoSrXE")


class ExosDriver(ContractDriver):
    """Extreme EXOS (ExtremeXOS 30.x) and Switch Engine (31.x / 32.x)."""

    os_family = "exos"
    aliases = ("switch-engine", "switchengine", "extremexos", "xos")
    SAMPLE_PORT = "1:24"

    # command id -> CLI template. Args are validated before formatting so a
    # caller can never smuggle shell/CLI text through `**args`.
    COMMANDS = {
        "version": "show version",
        "switch": "show switch",
        "fdb": "show fdb",
        "fdb_mac": "show fdb {mac}",
        "fdb_port": "show fdb ports {port}",
        "lldp_neighbors": "show lldp neighbors",
        "lldp_port_detail": "show lldp ports {port} neighbors detailed",
        "port_info_detail": "show ports {port} information detail",
        "ports_information": "show ports information",
        "inline_power": "show inline-power",
        "inline_power_ports_all": "show inline-power info ports all",
        "inline_power_port": "show inline-power info ports {port}",
        # Send both before anything else (the runner's SESSION_PROLOGUE does):
        # ExtremeXOS 30.x accepts the legacy spelling and names the new one,
        # Switch Engine 31+/32 honours only `disable cli paging`.
        "disable_paging": "disable clipaging",
        "disable_cli_paging": "disable cli paging",
    }

    # ----- commands --------------------------------------------------------

    def commands(self, command_id: str, **args) -> str:
        """Return the CLI line for `command_id`. Raises KeyError / ValueError on bad input."""
        template = self.COMMANDS[command_id]
        safe: dict[str, str] = {}
        if "{mac}" in template:
            mac = normalise_mac(args.get("mac"))
            if mac is None:
                raise ValueError(f"invalid MAC for {command_id}: {args.get('mac')!r}")
            safe["mac"] = mac
        if "{port}" in template:
            port = str(args.get("port", "")).strip()
            if not _is_port(port):
                raise ValueError(f"invalid port for {command_id}: {args.get('port')!r}")
            safe["port"] = port
        return template.format(**safe)

    # ----- show fdb --------------------------------------------------------

    # "00:1a:2b:3c:4d:5e    Default(0001) 0015 d m           1:24"
    _FDB_ROW = re.compile(
        rf"^\s*(?P<mac>{_MAC})\s+(?P<vlan>\S+?)\((?P<tag>\d+)\)\s+(?P<age>\S+)\s+(?P<rest>.*)$"
    )

    def parse_fdb(self, text: str) -> list[dict]:
        """Rows of `show fdb` / `show fdb <mac>` / `show fdb ports <p>`."""
        rows: list[dict] = []
        for line in (text or "").splitlines():
            m = self._FDB_ROW.match(line)
            if not m:
                continue
            mac = normalise_mac(m.group("mac"))
            if mac is None:
                continue
            rest = m.group("rest").strip()
            # flags are single-letter tokens; the port list starts at the first
            # token that is a port spec or a word like CPU/"v<n>"
            tokens = rest.split()
            flags: list[str] = []
            idx = 0
            # The Flags field is fixed-width: a flag that is not set leaves a
            # blank in its slot, so the same 30.7.2.1 build prints "d m" on the
            # X440G2 and "dhm" (h = hardware aging) on the X460G2. Consume every
            # token made only of legend letters; everything after is ports.
            while idx < len(tokens) and tokens[idx].isalpha() and set(tokens[idx]) <= _FDB_FLAG_CHARS:
                flags.extend(tokens[idx])
                idx += 1
            port_text = " ".join(tokens[idx:]).strip()
            ports = expand_port_list(port_text) if port_text else []
            tag = _int(m.group("tag"))
            rows.append({
                "mac": mac,
                "vlan_name": m.group("vlan"),
                "vlan_id": tag if tag else None,       # 0000 = untagged-internal → None
                "age": m.group("age"),
                "flags": "".join(flags),
                "port": ports[0] if ports else "",
                "ports": ports,
                "is_static": "s" in flags or "p" in flags,
            })
        return rows

    @staticmethod
    def parse_fdb_total(text: str) -> Optional[int]:
        m = re.search(r"^\s*Total:\s*(\d+)", text or "", re.M)
        return int(m.group(1)) if m else None

    # ----- show ports <p> information detail ------------------------------

    _VLAN_CFG_RE = re.compile(
        r"Name:\s*(?P<name>[^,]+?),\s*(?P<kind>Internal Tag|802\.1Q Tag)\s*=\s*(?P<tag>\d+)", re.I
    )

    def parse_port_info_detail(self, text: str) -> dict:
        """`show ports <p> information detail` → one dict.

        ExtremeXOS 30.7 prints tab-indented `Key:<TAB>value` lines; under
        `VLAN cfg:` each membership is `Name: <vlan>, Internal Tag = N` (the
        untagged VLAN) or `Name: <vlan>, 802.1Q Tag = N` (tagged).
        `admin_state` is verbatim — on a copper port it carries the autoneg
        setting ("Enabled with  auto-speed sensing  auto-duplex"). 30.7 prints
        no LLDP line here, so `lldp` stays None (LLDP lives in
        `parse_lldp_port_detail`).

        A port with a display string is headed `Port:<TAB>51(UPLINK-A):` —
        `port` is the number, the parenthesised text the display string.
        Link aggregation (lab capture of a core's LAG, 2026-10-28) is the
        `Trunking:` line: `Master port with 2 members using algorithm …`
        followed by `Members: 51-52` on the master, `Cfg master port is 51`
        on the other members, `Load sharing is not enabled.` elsewhere →
        `lag_role` ("master" | "member" | None), `lag_master`, `lag_members`.
        """
        d: dict = {
            "port": None, "description": None, "display_string": None, "type": None,
            "admin_state": None, "link_state": None, "speed": None, "duplex": None,
            "vlan_memberships": [], "lldp": None, "last_link_change": None,
            "mac_learning": None, "link_ups": None, "link_downs": None, "virtual_router": None,
            "lag_role": None, "lag_master": None, "lag_members": [],
            # Only the `Description String:` line (what `configure ports P
            # description-string` sets) — not the display string. None = absent.
            "description_string": None,
        }
        section = None
        for raw in (text or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            low = line.lower()
            if low.startswith("port:"):
                value = line.split(":", 1)[1].strip()
                m = re.match(r"^(?P<port>[^\s(]+?)(?:\((?P<display>[^)]*)\))?:?$", value)
                if m:
                    d["port"] = m.group("port")
                    if m.group("display") and d["display_string"] is None:
                        d["description"] = d["display_string"] = m.group("display")
                else:
                    d["port"] = value
                section = None
                continue
            if low.startswith("trunking:"):
                value = line.split(":", 1)[1].strip()
                vlow = value.lower()
                m = re.search(r"master port is\s+(" + _PORT_TOKEN + r")", value, re.I)
                if vlow.startswith("master port"):
                    d["lag_role"], d["lag_master"] = "master", d["port"]
                elif m:
                    d["lag_role"], d["lag_master"] = "member", m.group(1)
                section = None
                continue
            if low.startswith("members:") and d["lag_role"] == "master":
                d["lag_members"] = [p for p in expand_port_list(line.split(":", 1)[1])
                                    if _is_port(p)]
                continue
            if low.startswith("virtual-router:"):
                d["virtual_router"] = line.split(":", 1)[1].strip()
            elif low.startswith("description string:") or low.startswith("display string:"):
                d["description"] = _unquote(line.split(":", 1)[1])
                d["display_string"] = d["description"]
                if low.startswith("description string:"):
                    d["description_string"] = d["description"]
            elif low.startswith("type:"):
                d["type"] = line.split(":", 1)[1].strip()
            elif low.startswith("admin state:"):
                d["admin_state"] = line.split(":", 1)[1].strip()
            elif low.startswith("link state:"):
                parts = [p.strip() for p in line.split(":", 1)[1].split(",")]
                d["link_state"] = parts[0] if parts else None
                for p in parts[1:]:
                    pl = p.lower()
                    if "duplex" in pl:
                        d["duplex"] = p
                    elif re.search(r"\d", p):
                        d["speed"] = p
            elif low.startswith("link ups:"):
                m = re.search(r"Link Ups:\s*(\d+)\s*(?:Last:\s*(.+))?", line, re.I)
                if m:
                    d["link_ups"] = _int(m.group(1))
                    if m.group(2):
                        d["last_link_change"] = m.group(2).strip()
            elif low.startswith("link downs:"):
                m = re.search(r"Link Downs:\s*(\d+)", line, re.I)
                if m:
                    d["link_downs"] = _int(m.group(1))
            elif low.startswith("vlan cfg"):
                section = "vlan"
                continue
            elif low.startswith("stp cfg") or low.startswith("protocol:"):
                section = None
            elif low.startswith("learning:"):
                d["mac_learning"] = line.split(":", 1)[1].strip()
            elif low.startswith("lldp:"):
                d["lldp"] = line.split(":", 1)[1].strip()

            if section == "vlan":
                m = self._VLAN_CFG_RE.search(line)
                if m:
                    tagged = m.group("kind").lower().startswith("802")
                    d["vlan_memberships"].append({
                        "name": m.group("name").strip(),
                        "vlan_id": _int(m.group("tag")),
                        "tagged": tagged,
                    })
        return d

    # ----- show ports information (all) ------------------------------------

    # EXOS 30.7 `show ports information` row:
    #   "1         Em------e--fMB---x- active    - / -/ -   4   1    1     1  9216 none    "
    #   "LAG-100.> Em-la---e--fMB---x- active    - / -/ -   2   1   44     1  9216 none    51 a"
    #   "53        Em------e--fMB---x- NotPresent- / -/ -   0   1    1     1  9216 none    "
    _PORTS_INFO_ROW = re.compile(
        r"^\s*(?P<label>\S+)\s+(?P<flags>[A-Za-z\-]{8,})\s+(?P<link>[A-Za-z]+)\s*(?P<elsm>.*?)\s*"
        r"(?P<ups>\d+)\s+(?P<stp>\d+)\s+(?P<vlans>\d+)\s+(?P<proto>\d+)\s+(?P<jumbo>\d+)\s+(?P<qos>\S+)"
        r"(?:\s+(?P<master>\S+(?:\s+\S+)?))?\s*$"
    )

    def parse_ports_information(self, text: str) -> list[dict]:
        """Rows of the `show ports information` summary table — one per physical port.

        ExtremeXOS 30.7 prints `Port  Flags  Link State  ELSM/OAM/MACsec  Link UPS
        Num STP  Num VLAN  Num Proto  Jumbo Size  QOS profile  Load Master`. The
        first column is the port **number** — unless the port has a display
        string, in which case the string (cut to 8 characters + `>`) is printed
        *instead* of the number. Such rows get `display_string` set and their
        `port` inferred from the nearest numbered row (`port_inferred=True`);
        the table is always in port order. Flags `E`/`D` give `admin_enabled`;
        `link_up` is True for `active`.
        """
        rows: list[dict] = []
        for line in (text or "").splitlines():
            m = self._PORTS_INFO_ROW.match(line)
            if not m:
                continue
            label, flags = m.group("label"), m.group("flags")
            if label.lower() in ("port", "flags"):
                continue
            numbered = _is_port(label)
            link = m.group("link")
            rows.append({
                "port": label if numbered else None,
                "port_label": label,
                "port_inferred": not numbered,
                "display_string": "" if numbered else label.rstrip(">"),
                "flags": flags,
                "admin_enabled": True if "E" in flags else (False if "D" in flags else None),
                "port_state": "E" if "E" in flags else ("D" if "D" in flags else ""),
                "link_state": link,
                "link_up": link.lower().startswith("a"),
                "elsm_oam_macsec": m.group("elsm").strip(),
                "link_ups": _int(m.group("ups")),
                "stp_count": _int(m.group("stp")),
                "vlan_count": _int(m.group("vlans")),
                "vlan_name": "",
                "proto_count": _int(m.group("proto")),
                "jumbo_size": _int(m.group("jumbo")),
                "qos_profile": m.group("qos"),
                "load_master": (m.group("master") or "").strip() or None,
                "speed": None,
                "duplex": None,
            })
        self._infer_port_numbers(rows)
        return rows

    @staticmethod
    def lag_masters(rows: list[dict]) -> dict:
        """`{port: master_port}` for every LAG port of a parsed `show ports
        information` table (`Load Master` column, e.g. `51 a` on both
        members of the lab core's 51-52 LAG → {"51": "51", "52": "51"}).
        The master maps to itself; rows whose port could not be numbered
        are left out. `show fdb` reports a LAG's MACs on the master port,
        `show lldp neighbors` on each member — this map is what lets the
        two meet."""
        out: dict = {}
        for r in rows or []:
            master = (r.get("load_master") or "").split()
            if not master or not r.get("port") or not _is_port(master[0]):
                continue
            out[str(r["port"])] = master[0]
        return out

    @staticmethod
    def _infer_port_numbers(rows: list[dict]) -> None:
        """Fill `port` on display-named rows from the numbered rows around them.

        The table is in port order, so a row k positions after (or before) a
        numbered row N is port N+k (N-k). Slot prefixes ("1:24") are kept.
        When the numbered rows before and after give different answers (a
        stack's slot boundary, a gap in the table) the row keeps `port=None`
        rather than a wrong number — as do rows with no numbered row at all.
        """
        anchors = [i for i, r in enumerate(rows) if r["port"] is not None]
        if not anchors:
            return

        def _shift(port: str, delta: int) -> Optional[str]:
            slot, _, num = port.rpartition(":")
            try:
                n = int(num) + delta
            except ValueError:
                return None
            if n < 1:
                return None
            return f"{slot}:{n}" if slot else str(n)

        for i, row in enumerate(rows):
            if row["port"] is not None:
                continue
            prev = max((a for a in anchors if a < i), default=None)
            nxt = min((a for a in anchors if a > i), default=None)
            after = _shift(rows[prev]["port"], i - prev) if prev is not None else None
            before = _shift(rows[nxt]["port"], i - nxt) if nxt is not None else None
            if after is not None and before is not None and after != before:
                row["port"] = None
            else:
                row["port"] = after if after is not None else before

    # ----- show inline-power ----------------------------------------------

    # EXOS 30.7: "1     delivering      class3     56.2      95      5.300    None"
    # also accepted: a slot prefix, a bare class digit, unit suffixes, a priority word
    #              "1:24  delivering  3  54.0  50  2.6W  Low  None"
    _POE_ROW = re.compile(
        rf"^\s*(?P<port>{_PORT_TOKEN})\s+(?P<state>[A-Za-z][\w\-]*)\s+(?P<rest>.*)$"
    )
    _POE_STATES = {
        "delivering", "searching", "disabled", "fault", "other", "test", "denied",
        "deliveringpower", "faulty", "searchingdetection", "test-fault", "otherfault",
    }

    _POE_PRIORITIES = ("low", "high", "critical", "medium")

    @staticmethod
    def _dashes_or_none(token) -> Optional[str]:
        """`------` / `None` / `-` → None; anything else verbatim."""
        if token is None:
            return None
        t = str(token).strip()
        if not t or set(t) <= {"-"} or t.lower() in ("none", "n/a"):
            return None
        return t

    def _parse_poe_row(self, line: str) -> Optional[dict]:
        """One `show inline-power info ports …` table row.

        EXOS 30.7 prints `Port  State  Class  Volts  Curr(mA)  Power(Watts)  Fault`
        with `------` for an unknown class and `None` for no fault:

            1     delivering      class3     56.2      95      5.300    None
            24    searching       ------      0.0       0      0.000    None

        Tokens after the state are read positionally (class, volts, current,
        power); whatever follows is a priority word (Low / High / Critical)
        or the fault text. Dashes-only / "None" become None.
        """
        m = self._POE_ROW.match(line)
        if not m:
            return None
        state = m.group("state").lower()
        if state not in self._POE_STATES and not state.startswith(("deliver", "search", "disab", "fault", "denied")):
            return None
        tokens = m.group("rest").split()
        row: dict = {
            "port": m.group("port"), "state": state, "class": None, "volts": None,
            "current_ma": None, "power_w": None, "max_w": None, "priority": None, "fault": None,
        }
        if not tokens:
            return row
        # class: "class3" | "3" | "------"
        cls = tokens[0].lower()
        cm = re.match(r"^(?:class\s*)?(\d)$", cls)
        if cm or set(cls) <= {"-"}:
            row["class"] = int(cm.group(1)) if cm else None
            tokens = tokens[1:]
        nums: list[Optional[float]] = []
        words: list[str] = []
        for t in tokens:
            tl = t.lower()
            if re.match(r"^[\d\.]+(w|v|ma|a)?$", tl):
                nums.append(_float(re.sub(r"(w|v|ma|a)$", "", tl)))
            elif set(tl) <= {"-"} and len(nums) < 3:
                nums.append(None)        # a dashed numeric column keeps its position
            else:
                words.append(t)
        # column order after class: Volts, Curr(mA), Power(W)[, Max(W)]
        if len(nums) >= 3:
            row["volts"], row["current_ma"], row["power_w"] = nums[0], nums[1], nums[2]
            if len(nums) >= 4:
                row["max_w"] = nums[3]
        elif len(nums) == 2:
            row["power_w"], row["max_w"] = nums[0], nums[1]
        elif len(nums) == 1:
            row["power_w"] = nums[0]
        for w in words:
            wl = w.lower()
            if wl in self._POE_PRIORITIES and row["priority"] is None:
                row["priority"] = w.capitalize()
            elif row["fault"] is None:
                row["fault"] = self._dashes_or_none(w)
        return row

    def parse_inline_power_port(self, text: str) -> dict:
        """`show inline-power info ports <p>` → one dict (first PoE row found).

        `poe_admin` is derived from the state ("disabled" → Disabled) unless
        an explicit "Inline power ... Disabled/Enabled" line is present.
        """
        result: dict = {
            "port": None, "poe_admin": None, "state": None, "class": None,
            "power_w": None, "max_w": None, "priority": None, "volts": None,
            "current_ma": None, "fault": None,
        }
        for line in (text or "").splitlines():
            m = re.search(r"Inline[- ]Power\s*(?:Admin|Status)?\s*:\s*(Enabled|Disabled)", line, re.I)
            if m:
                result["poe_admin"] = m.group(1).capitalize()
                continue
            m = re.search(r"(?:Max(?:imum)?\s+(?:Allowed\s+)?Power|Operator Limit)\s*:?\s*([\d\.]+)\s*W?", line, re.I)
            if m and result["max_w"] is None:
                result["max_w"] = _float(m.group(1))
            row = self._parse_poe_row(line)
            if row and result["port"] is None:
                result.update({k: v for k, v in row.items() if k in result})
        if result["poe_admin"] is None and result["state"]:
            result["poe_admin"] = "Disabled" if result["state"].startswith("disab") else "Enabled"
        return result

    def parse_inline_power_summary(self, text: str) -> dict:
        """`show inline-power` and/or `show inline-power info ports all`.

        Returns {"budget_w", "measured_w", "status", "threshold_pct",
        "disconnect_precedence", "firmware_status", "slots": [...], "ports": [...]}.
        Per-port rows share the layout of `parse_inline_power_port`.

        EXOS 30.7 (X440G2) prints a stackable-free summary:

            Configured                 : Enabled
            Power Usage Threshold      : 70 percent
            Disconnect Precedence      : deny-port
                               Budgeted       Measured
            Firmware Status    Power (Watts)  Power (Watts)
            Operational         380 W          38 W

        A switch without PoE answers `%% Invalid input detected` — every
        field stays None and both lists empty.
        """
        out: dict = {
            "budget_w": None, "measured_w": None, "status": None, "threshold_pct": None,
            "disconnect_precedence": None, "firmware_status": None, "slots": [], "ports": [],
        }
        for line in (text or "").splitlines():
            m = re.search(r"Inline Power Budget\s*:\s*([\d\.]+)\s*W", line, re.I)
            if m:
                out["budget_w"] = _float(m.group(1))
                continue
            m = re.search(r"(?:Measured|Consumed)\s*Power\s*:\s*([\d\.]+)\s*W", line, re.I)
            if m:
                out["measured_w"] = _float(m.group(1))
                continue
            m = re.search(r"(?:Inline Power\s*(?:System\s*)?Status|^\s*Configured)\s*:\s*(\w+)", line, re.I)
            if m and out["status"] is None:
                out["status"] = m.group(1)
                continue
            m = re.search(r"Power Usage Threshold\s*:\s*(\d+)", line, re.I)
            if m:
                out["threshold_pct"] = int(m.group(1))
                continue
            m = re.search(r"Disconnect Precedence\s*:\s*(\S+)", line, re.I)
            if m:
                out["disconnect_precedence"] = m.group(1)
                continue
            # "Operational         380 W          38 W" (firmware status, budgeted, measured)
            m = re.match(r"^\s*([A-Za-z][\w\-]*)\s+([\d\.]+)\s*W\s+([\d\.]+)\s*W\s*$", line)
            if m and m.group(1).lower() not in ("firmware", "budgeted", "measured"):
                out["firmware_status"] = m.group(1)
                if out["budget_w"] is None:
                    out["budget_w"] = _float(m.group(2))
                if out["measured_w"] is None:
                    out["measured_w"] = _float(m.group(3))
                continue
            # slot row: "1   Enabled   Operational   Normal   70   740   42.3   Normal"
            sm = re.match(r"^\s*(\d+)\s+(Enabled|Disabled)\s+(\S+)\s+(\S+)\s+(\d+)\s+([\d\.]+)\s+([\d\.]+)\s*(\S+)?", line, re.I)
            if sm:
                out["slots"].append({
                    "slot": int(sm.group(1)), "admin": sm.group(2).capitalize(),
                    "firmware": sm.group(3), "power_status": sm.group(4),
                    "threshold_pct": _int(sm.group(5)), "budget_w": _float(sm.group(6)),
                    "measured_w": _float(sm.group(7)), "status": sm.group(8),
                })
                continue
            row = self._parse_poe_row(line)
            if row:
                row["poe_admin"] = "Disabled" if row["state"].startswith("disab") else "Enabled"
                out["ports"].append(row)
        return out

    # ----- show lldp neighbors ---------------------------------------------

    # EXOS 30.7: "Port  Neighbor Chassis ID  Neighbor Port ID  TTL  Age  Neighbor System Name"
    #   "24      00:04:96:00:00:01  1                  120     5       CORE-1"
    _LLDP_NEIGHBOR_ROW = re.compile(
        rf"^\s*(?P<port>{_PORT_TOKEN})\s+(?P<chassis>\S+)\s+(?P<port_id>.+?)\s+(?P<ttl>\d+)\s+(?P<age>\d+)(?:\s+(?P<name>.*?))?\s*$"
    )

    def parse_lldp_neighbors(self, text: str) -> list[dict]:
        """Rows of `show lldp neighbors`: port, chassis id, port id, ttl, age, system name.

        TTL and Age are the first two numbers after the port id, so a missing
        system name or one with spaces / digits parses fine; a port id that
        itself contained "<space><number>" would shift the fields (none in the
        lab capture does: MACs, ifNames such as "ge1", port numbers). The switch
        truncates Chassis ID / Port ID to the column width ("NOTE: ... might
        be truncated"); `parse_lldp_port_detail` has the full values.
        """
        rows: list[dict] = []
        for line in (text or "").splitlines():
            m = self._LLDP_NEIGHBOR_ROW.match(line)
            if m:
                chassis = m.group("chassis")
                name = (m.group("name") or "").strip() or None
                rows.append({
                    "port": m.group("port"),
                    "neighbor_chassis_id": normalise_mac(chassis) or chassis,
                    "neighbor_port_id": m.group("port_id").strip() or None,
                    "neighbor_system_name": name,
                    "ttl": int(m.group("ttl")),
                    "age": int(m.group("age")),
                })
                continue
            # Fallback: "<port> <chassis> <port id>" with no TTL / Age columns.
            tokens = line.split()
            if len(tokens) < 3 or not _is_port(tokens[0]):
                continue
            chassis = tokens[1]
            rows.append({
                "port": tokens[0],
                "neighbor_chassis_id": normalise_mac(chassis) or chassis,
                "neighbor_port_id": " ".join(tokens[2:]).strip() or None,
                "neighbor_system_name": None,
                "ttl": None,
                "age": None,
            })
        return rows

    @staticmethod
    def _join_continuations(text: str) -> list[str]:
        """Join lines the CLI wrapped with a trailing backslash.

        EXOS wraps long quoted values (System Description) as
        `"ExtremeXOS (X460G2-48x-10G4) version 30.7.2.1 30.\\` followed by an
        indented continuation; the backslash is dropped and the next line's
        leading whitespace with it, so the two halves read as one.
        """
        out: list[str] = []
        pending: Optional[str] = None
        for raw in (text or "").splitlines():
            if pending is not None:
                raw = pending + raw.lstrip()
                pending = None
            if raw.rstrip().endswith("\\"):
                pending = raw.rstrip()[:-1]
                continue
            out.append(raw)
        if pending is not None:
            out.append(pending)
        return out

    def parse_lldp_port_detail(self, text: str) -> dict:
        """`show lldp ports <p> neighbors detailed` → one neighbour dict (first one)."""
        d: dict = {
            "port": None, "chassis_id": None, "chassis_id_type": None, "port_id": None,
            "port_id_type": None, "port_desc": None, "system_name": None, "system_desc": None,
            "ttl": None, "age": None, "mgmt_addresses": [], "capabilities": [],
            "enabled_capabilities": [], "neighbor_count": None,
        }
        seen_neighbor = False
        for raw in self._join_continuations(text):
            line = raw.strip()
            if not line:
                continue
            m = re.match(r"^LLDP Port\s+(\S+)\s+detected\s+(\d+)\s+neighbor", line, re.I)
            if m:
                d["port"] = m.group(1)
                d["neighbor_count"] = int(m.group(2))
                continue
            if line.lower().startswith("neighbor:"):
                if seen_neighbor:
                    break            # only the first neighbour is returned
                seen_neighbor = True
                m = re.search(r"age\s+(\d+)\s+seconds", line, re.I)
                if m:
                    d["age"] = int(m.group(1))
                continue
            body = line.lstrip("- ").strip()
            if ":" not in body:
                continue
            key, _, val = body.partition(":")
            key = key.strip().lower()
            val = val.strip()
            if key == "chassis id type":
                d["chassis_id_type"] = val
            elif key == "chassis id":
                d["chassis_id"] = normalise_mac(val) or _unquote(val)
            elif key == "port id type":
                d["port_id_type"] = val
            elif key == "port id":
                d["port_id"] = _unquote(val)
            elif key == "time to live":
                d["ttl"] = _int(re.sub(r"[^\d]", "", val))
            elif key == "port description":
                d["port_desc"] = _unquote(val)
            elif key == "system name":
                d["system_name"] = _unquote(val)
            elif key == "system description":
                d["system_desc"] = _unquote(val)
            elif key == "system capabilities":
                d["capabilities"] = [c.strip() for c in _unquote(val).split(",") if c.strip()]
            elif key == "enabled capabilities":
                d["enabled_capabilities"] = [c.strip() for c in _unquote(val).split(",") if c.strip()]
            elif key == "management address":
                if val and val not in d["mgmt_addresses"]:
                    d["mgmt_addresses"].append(val)
        return d

    # ----- show version / show switch --------------------------------------

    def parse_version(self, text: str) -> dict:
        """`show version` and/or `show switch` (concatenate both for the richest result).

        {model, version, patch, os_name, serial, part_number, bootrom, uptime,
        sysname, system_mac, image_booted}

        On ExtremeXOS 30.7 `show version` carries version / serial / part
        number / BootROM / patch (`Image : ExtremeXOS version 30.7.2.1
        30.7.2.1-patch1-20 by …`) but **no model** — that is `System Type:`
        in `show switch`, together with SysName, System MAC and uptime.
        """
        d: dict = {
            "model": None, "version": None, "patch": None, "os_name": None, "serial": None,
            "part_number": None, "bootrom": None, "uptime": None, "sysname": None,
            "system_mac": None, "image_booted": None,
        }
        for raw in (text or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            # show version — "Switch : 800516-00-03 1234N-56789 Rev 3.0 BootROM: 1.0.4.0 IMG: 30.7.1.1"
            m = re.match(r"^Switch\s*:\s*(\S+)\s+(\S+)(?:\s+Rev\s+(\S+))?", line)
            if m:
                d["part_number"], d["serial"] = m.group(1), m.group(2)
                mb = re.search(r"BootROM:\s*(\S+)", line)
                if mb:
                    d["bootrom"] = mb.group(1)
                mi = re.search(r"IMG:\s*(\S+)", line)
                if mi and d["version"] is None:
                    d["version"] = mi.group(1)
                continue
            m = re.match(r"^Image\s*:\s*(.+?)\s+version\s+(\S+)(?:\s+(\S*patch\S*))?", line, re.I)
            if m:
                d["os_name"] = m.group(1).strip()
                d["version"] = m.group(2)
                if m.group(3):
                    d["patch"] = m.group(3)           # "30.7.2.1-patch1-20"
                mm = re.search(r"\(([^)]+)\)", d["os_name"])
                if mm and d["model"] is None:
                    d["model"] = mm.group(1)
                    d["os_name"] = d["os_name"][: mm.start()].strip()
                continue
            m = re.match(r"^BootROM\s*:\s*(\S+)", line)
            if m and d["bootrom"] is None:
                d["bootrom"] = m.group(1)
                continue
            # show switch
            m = re.match(r"^System Type\s*:\s*(.+)$", line)
            if m:
                d["model"] = m.group(1).strip()
                continue
            m = re.match(r"^SysName\s*:\s*(.*)$", line)
            if m:
                d["sysname"] = m.group(1).strip() or None
                continue
            m = re.match(r"^System MAC\s*:\s*(\S+)", line)
            if m:
                d["system_mac"] = normalise_mac(m.group(1)) or m.group(1)
                continue
            m = re.match(r"^System UpTime\s*:\s*(.+)$", line, re.I)
            if m:
                d["uptime"] = m.group(1).strip()
                continue
            m = re.match(r"^Image Booted\s*:\s*(\S+)", line)
            if m:
                d["image_booted"] = m.group(1)
                continue
            m = re.match(r"^(Primary|Secondary) ver\s*:\s*(\S+)", line)
            if m and d["image_booted"] and m.group(1).lower() == d["image_booted"].lower():
                d["version"] = m.group(2)
                continue
        return d

    # =======================================================================
    # Neutral contract (shared/switch_drivers/contract.py) — the only surface
    # features use. Command ids are the runner's (SWITCH_COMMANDS["exos"]).
    # =======================================================================

    @staticmethod
    def canon_port(name) -> Optional[str]:
        """EXOS ports are kept as printed (`24`, `1:24` on a stack — a stack's
        `1:24` is a different spelling from NetSight's `1:24` for a standalone
        switch's `24`; that fold is a cross-source comparison, see
        contract.generic_canon_port). None for anything that is not a port."""
        s = str(name or "").strip()
        return s if _is_port(s) else None

    @staticmethod
    def is_lag_port(port) -> bool:
        return False            # a LAG is named by its master port, a physical port

    @staticmethod
    def _aging_seconds(text: str) -> Optional[int]:
        for line in (text or "").splitlines():
            if "fdb aging time:" in line.lower():
                digits = "".join(ch for ch in line.split(":", 1)[1] if ch.isdigit())
                return int(digits) if digits else None
        return None

    def _fdb_result(self, results: list) -> dict:
        text = result_output(results[0] if results else {})
        rows = []
        for r in self.parse_fdb(text):
            ports = [p for p in (r.get("ports") or []) if p]
            rows.append({"mac": r["mac"], "port": r.get("port") or "", "ports": ports,
                         "vlan_id": r.get("vlan_id"), "vlan_name": r.get("vlan_name") or "",
                         "is_static": bool(r.get("is_static"))})
        return {"rows": rows, "total": self.parse_fdb_total(text), "aging_s": self._aging_seconds(text)}

    def op_fdb_lookup(self, mac) -> Operation:
        m = normalise_mac(mac)
        if m is None:
            raise ValueError(f"invalid MAC: {mac!r}")
        return Operation("fdb_lookup", (cmd("fdb_mac", mac=m),), self._fdb_result)

    def op_fdb_table(self) -> Operation:
        return Operation("fdb_table", (cmd("fdb_all"),), self._fdb_result)

    def _port_arg(self, port) -> str:
        p = self.canon_port(port)
        if p is None:
            raise ValueError(f"invalid EXOS port: {port!r}")
        return p

    def op_port_detail(self, port) -> Operation:
        p = self._port_arg(port)

        def parse(results):
            d = self.parse_port_info_detail(result_output(results[0] if results else {}))
            d["port"] = d.get("port") or p
            link = (d.get("link_state") or "").strip().lower()
            d["link_up"] = (link == "active") if link else None
            admin = (d.get("admin_state") or "").strip().lower()
            d["admin_enabled"] = True if admin.startswith("enabled") else (
                False if admin.startswith("disabled") else None)
            vl = d.get("vlan_memberships") or []
            d["mode"] = "trunk" if any(v.get("tagged") for v in vl) else ("access" if vl else None)
            return d
        return Operation("port_detail", (cmd("port_info", port=p),), parse)

    def op_poe_port(self, port) -> Operation:
        p = self._port_arg(port)

        def parse(results):
            raw = self.parse_inline_power_port(result_output(results[0] if results else {}))
            admin = raw.get("poe_admin")
            return {"port": raw.get("port") or p,
                    "state": norm_poe_state(raw.get("state")), "state_raw": raw.get("state"),
                    "admin_enabled": (admin == "Enabled") if admin else None,
                    "power_w": raw.get("power_w"), "max_w": raw.get("max_w"),
                    "class": raw.get("class"), "priority": raw.get("priority"),
                    "fault": raw.get("fault"), "device": None,
                    "volts": raw.get("volts"), "current_ma": raw.get("current_ma"),
                    "admin_mode": admin.lower() if admin else None}
        return Operation("poe_port", (cmd("poe_port", port=p),), parse)

    def op_neighbors(self) -> Operation:
        def parse(results):
            out = []
            for r in self.parse_lldp_neighbors(result_output(results[0] if results else {})):
                out.append(neighbor(local_port=r.get("port"), protocol="lldp",
                                    chassis_id=r.get("neighbor_chassis_id"),
                                    system_name=r.get("neighbor_system_name"),
                                    port_id=r.get("neighbor_port_id"), is_switch=None))
            return {"neighbors": out, "protocols": {"lldp": "ok"}}
        return Operation("neighbors", (cmd("lldp_neighbors"),), parse)

    def op_port_neighbors(self, port) -> Operation:
        p = self._port_arg(port)

        def parse(results):
            d = self.parse_lldp_port_detail(result_output(results[0] if results else {}))
            out = []
            if d.get("neighbor_count"):
                caps = d.get("enabled_capabilities") or d.get("capabilities") or []
                out.append(neighbor(local_port=d.get("port") or p, protocol="lldp",
                                    chassis_id=d.get("chassis_id"), system_name=d.get("system_name"),
                                    port_id=d.get("port_id"), port_desc=d.get("port_desc"),
                                    mgmt_addresses=d.get("mgmt_addresses"), capabilities=caps,
                                    system_desc=d.get("system_desc"),
                                    is_switch=capabilities_say_switch(caps)))
            return {"port": p, "neighbors": out, "protocols": {"lldp": "ok"}}
        return Operation("port_neighbors", (cmd("lldp_port_detail", port=p),), parse)

    def op_lags(self) -> Operation:
        def parse(results):
            rows = self.parse_ports_information(result_output(results[0] if results else {}))
            return {"lags": self.lag_masters(rows)}
        return Operation("lags", (cmd("ports_info_all"),), parse)

    def op_identity(self, full: bool = True) -> Operation:
        """`show switch` (+ `show version` when `full`): model / SysName /
        System MAC / booted version are in `show switch`, the serial only in
        `show version`."""
        commands = (cmd("switch_info"), cmd("version")) if full else (cmd("switch_info"),)

        def parse(results):
            d = self.parse_version("\n".join(result_output(r) for r in results))
            return {"model": d.get("model"), "version": d.get("version"), "serial": d.get("serial"),
                    "base_mac": d.get("system_mac"), "system_name": d.get("sysname")}
        return Operation("identity", commands, parse)

    # ----- show vlan ---------------------------------------------------------

    # "Scalo_TVCC0     10   ------------------------------------------------  ANY    5 /10  VR-Default"
    _VLAN_ROW = re.compile(r"^\s*(?P<name>[A-Za-z][^\s]*)\s+(?P<vid>\d{1,4})\s+\S")

    def parse_vlans(self, text: str) -> list[dict]:
        """Rows of `show vlan` → [{"name", "vlan_id"}]. UNVERIFIED layout
        (no capture yet): a row is a name starting with a letter followed by
        the VID column. A name the table truncates keeps its marker
        (e.g. a trailing ">") and is refused by the action allow-list."""
        out = []
        for line in (text or "").splitlines():
            m = self._VLAN_ROW.match(line)
            if m and m.group("name").lower() not in ("name", "total"):
                vid = _int(m.group("vid"))
                if vid is not None and 1 <= vid <= 4095:
                    out.append({"name": m.group("name"), "vlan_id": vid})
        return out

    def op_vlan_info(self, vlan_id) -> Operation:
        vid = vlan_id_arg(vlan_id)

        def parse(results):
            rows = self.parse_vlans(result_output(results[0] if results else {}))
            hit = next((r for r in rows if r["vlan_id"] == vid), None)
            if hit is not None:
                return {"vlan_id": vid, "exists": True, "name": hit["name"]}
            return {"vlan_id": vid, "exists": False if rows else None, "name": None}
        return Operation("vlan_info", (cmd("vlans_all"),), parse)

    # =======================================================================
    # Port actions (contract.ACTIONS) — UNVERIFIED against a device. Config
    # lines are ids of SWITCH_ACTION_COMMANDS["exos"]; EXOS has no config
    # mode, every line runs at the admin prompt.
    # =======================================================================

    def _check_parse(self, op_name: str, port: str):
        op = self.operation(op_name, port=port)
        return lambda output: op.parse([{"output": output}])

    @staticmethod
    def _vlan_name_ok(name) -> bool:
        return bool(name) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.\-]{0,31}", str(name)) is not None

    @staticmethod
    def _pd_read(pd) -> bool:
        """True when a port detail was actually read (the parser fills `port`
        even from empty output — an admin / link state proves a real answer)."""
        pd = pd or {}
        return pd.get("admin_state") is not None or pd.get("link_state") is not None

    @staticmethod
    def _memberships(pd: dict) -> tuple[list, list]:
        mems = (pd or {}).get("vlan_memberships") or []
        return ([m for m in mems if not m.get("tagged")], [m for m in mems if m.get("tagged")])

    def act_poe_cycle(self, port) -> Action:
        p = self._port_arg(port)
        poe_check = self._check_parse("poe_port", p)

        def build(pre):
            poe = pre.get("poe") or {}
            state, admin = poe.get("state"), poe.get("admin_enabled")
            if state is None and admin is None:
                return ActionBuild(refusal=f"port {p} reports no PoE (or the switch has none)")
            if admin is False or state == "disabled":
                return ActionBuild(refusal=f"PoE is disabled on port {p} — nothing to cycle")

            def verify(parsed):
                off, on = parsed.get("off") or {}, parsed.get("on") or {}
                off_ok = off.get("state") == "disabled" or off.get("admin_enabled") is False
                on_ok = on.get("admin_enabled") is True and on.get("state") not in (None, "disabled")
                observed = f"off: {off.get('state') or '?'}; restored: {on.get('state') or '?'}"
                return off_ok and on_ok, observed
            return ActionBuild(
                steps=(step("cfg_poe_disable", port=p), step("chk_poe_port", port=p), step("step_pause"),
                       step("cfg_poe_enable", port=p), step("chk_poe_port", port=p)),
                checks={1: ("off", poe_check), 4: ("on", poe_check)}, verify=verify,
                before=f"PoE {state or '?'}" + (f" ({poe.get('power_w')} W)" if poe.get("power_w") else ""),
                after="PoE off, wait, PoE enabled again (prior mode: enabled)")
        return Action("poe_cycle", p, {}, f"Power-cycle PoE on port {p}", build,
                      danger="The device on this port loses power for several seconds.")

    def act_port_set_admin(self, port, enabled) -> Action:
        p, on = self._port_arg(port), bool_arg(enabled)
        detail_check = self._check_parse("port_detail", p)

        def build(pre):
            cur = (pre.get("port_detail") or {}).get("admin_enabled")
            if cur is None:
                return ActionBuild(refusal=f"the switch did not report port {p}'s admin state")
            word = "enabled" if cur else "disabled"
            if cur == on:
                return ActionBuild(noop=True, before=word, after=word)

            def verify(parsed):
                got = (parsed.get("port") or {}).get("admin_enabled")
                return got is on, "enabled" if got else ("disabled" if got is False else "?")
            return ActionBuild(
                steps=(step("cfg_port_enable" if on else "cfg_port_disable", port=p),
                       step("chk_port_info", port=p)),
                checks={1: ("port", detail_check)}, verify=verify, before=word,
                after="enabled" if on else "disabled")
        return Action("port_set_admin", p, {"enabled": on},
                      f"{'Enable (no shutdown)' if on else 'Shut down'} port {p}", build,
                      danger="" if on else "The device on this port loses its link.")

    def act_access_vlan_set(self, port, vlan_id) -> Action:
        p, vid = self._port_arg(port), vlan_id_arg(vlan_id)
        detail_check = self._check_parse("port_detail", p)

        def build(pre):
            pd, v = pre.get("port_detail") or {}, pre.get("vlan") or {}
            if not self._pd_read(pd):
                return ActionBuild(refusal=f"could not read port {p}'s detail")
            untagged, tagged = self._memberships(pd)
            if tagged:
                return ActionBuild(refusal=f"port {p} carries tagged VLANs (a trunk) — the access "
                                           f"VLAN is changed only on access ports")
            if len(untagged) > 1:
                return ActionBuild(refusal=f"port {p} has several untagged VLANs — change it by hand")
            before = (f"VLAN {untagged[0].get('vlan_id')} ({untagged[0].get('name')})" if untagged
                      else "no VLAN")
            if untagged and untagged[0].get("vlan_id") == vid:
                return ActionBuild(noop=True, before=before, after=before)
            if v.get("exists") is None:
                return ActionBuild(refusal="could not read the switch's VLAN table")
            if v.get("exists") is False:
                return ActionBuild(refusal=f"VLAN {vid} does not exist on this switch")
            if not self._vlan_name_ok(v.get("name")):
                return ActionBuild(refusal=f"VLAN {vid}'s name {v.get('name')!r} cannot be used in a "
                                           f"command safely")
            steps = []
            if untagged:
                old = untagged[0].get("name")
                if not self._vlan_name_ok(old):
                    return ActionBuild(refusal=f"the current VLAN's name {old!r} cannot be used in a "
                                               f"command safely")
                steps.append(step("cfg_vlan_delete_port", vlan_name=old, port=p))
            steps += [step("cfg_vlan_add_untagged", vlan_name=v["name"], port=p),
                      step("chk_port_info", port=p)]

            def verify(parsed):
                u, t = self._memberships(parsed.get("port") or {})
                ids = [m.get("vlan_id") for m in u]
                return ids == [vid] and not t, (f"untagged {ids or 'none'}"
                                                + (f", tagged {[m.get('vlan_id') for m in t]}" if t else ""))
            return ActionBuild(steps=tuple(steps), checks={len(steps) - 1: ("port", detail_check)},
                               verify=verify, before=before, after=f"VLAN {vid} ({v['name']})")
        return Action("access_vlan_set", p, {"vlan_id": vid}, f"Set port {p}'s access VLAN to {vid}",
                      build, reads={"vlan": self.op_vlan_info(vid)},
                      danger="The device on this port moves to another network.")

    def act_port_description_set(self, port, text) -> Action:
        p, t = self._port_arg(port), description_arg(text)
        detail_check = self._check_parse("port_detail", p)

        def build(pre):
            if not self._pd_read(pre.get("port_detail")):
                return ActionBuild(refusal=f"could not read port {p}'s detail")
            cur = (pre.get("port_detail") or {}).get("description_string") or ""
            if cur == t:
                return ActionBuild(noop=True, before=repr(cur), after=repr(cur))

            def verify(parsed):
                got = (parsed.get("port") or {}).get("description_string") or ""
                return got == t, repr(got)
            first = (step("cfg_description", port=p, text=t) if t
                     else step("cfg_description_clear", port=p))
            return ActionBuild(steps=(first, step("chk_port_info", port=p)),
                               checks={1: ("port", detail_check)}, verify=verify,
                               before=repr(cur), after=repr(t))
        return Action("port_description_set", p, {"text": t},
                      f"Set port {p}'s description to {t!r}" if t else f"Clear port {p}'s description",
                      build)

    def act_trunk_vlan(self, port, vlan_id, add) -> Action:
        p, vid, add = self._port_arg(port), vlan_id_arg(vlan_id), bool_arg(add)
        detail_check = self._check_parse("port_detail", p)

        def build(pre):
            pd, v = pre.get("port_detail") or {}, pre.get("vlan") or {}
            untagged, tagged = self._memberships(pd)
            tagged_ids = [m.get("vlan_id") for m in tagged]
            before = f"tagged {tagged_ids or 'none'}"
            if not tagged:
                return ActionBuild(refusal=f"port {p} carries no tagged VLAN — it is not a trunk")
            if vid in [m.get("vlan_id") for m in untagged]:
                return ActionBuild(refusal=f"VLAN {vid} is port {p}'s untagged (native) VLAN")
            if add:
                if vid in tagged_ids:
                    return ActionBuild(noop=True, before=before, after=before)
                if v.get("exists") is not True:
                    return ActionBuild(refusal=(f"VLAN {vid} does not exist on this switch"
                                                if v.get("exists") is False
                                                else "could not read the switch's VLAN table"))
                name = v.get("name")
                first = step("cfg_vlan_add_tagged", vlan_name=name, port=p) \
                    if self._vlan_name_ok(name) else None
            else:
                if vid not in tagged_ids:
                    return ActionBuild(noop=True, before=before, after=before)
                name = next(m.get("name") for m in tagged if m.get("vlan_id") == vid)
                first = step("cfg_vlan_delete_port", vlan_name=name, port=p) \
                    if self._vlan_name_ok(name) else None
            if first is None:
                return ActionBuild(refusal=f"VLAN {vid}'s name {name!r} cannot be used in a command safely")

            def verify(parsed):
                _u, t = self._memberships(parsed.get("port") or {})
                ids = [m.get("vlan_id") for m in t]
                return (vid in ids) is add, f"tagged {ids or 'none'}"
            after = sorted(set(tagged_ids) | {vid}) if add else [x for x in tagged_ids if x != vid]
            return ActionBuild(steps=(first, step("chk_port_info", port=p)),
                               checks={1: ("port", detail_check)}, verify=verify, before=before,
                               after=f"tagged {after or 'none'}")
        return Action("trunk_vlan", p, {"vlan_id": vid, "add": add},
                      f"{'Add' if add else 'Remove'} VLAN {vid} {'to' if add else 'from'} trunk port {p}",
                      build, reads={"vlan": self.op_vlan_info(vid)},
                      danger="" if add else "Traffic of that VLAN stops on this port.")

    def save_action(self) -> ActionBuild:
        """`save configuration` — answers its "(y/N)" with y (the only
        question ever answered). Saves EVERYTHING in the running config,
        including other people's unsaved changes."""
        def verify(parsed):
            out = ((parsed.get("save") or {}).get("output") or "").lower()
            return ("saved" in out and "success" in out), (out.strip().splitlines() or ["(no output)"])[-1][:200]
        return ActionBuild(steps=(step("cfg_save"),), checks={0: ("save", lambda o: {"output": o})},
                           verify=verify, before="running config", after="saved to the startup config")
