"""shared/switch_drivers/contract.py — the vendor-neutral driver contract.

Features never call a vendor parser and never name a CLI command id. They ask
for an **operation**; every registered driver implements every operation and
returns the **same normalised shapes**, documented once below. Adding a vendor
(Huawei VRP next) = a driver implementing these operations + its
`SWITCH_COMMANDS` / `FAMILY_PROFILES` entries in shared/switch_ssh_runner.py —
no feature edit. `tests/agents/test_switch_contract.py` walks `DRIVERS` and
checks every driver against `SHAPES`, so a new driver is checked for free.

An operation is built by the driver and executed by whoever owns transport
(the webapp's `webapp/switch_objects.py`):

    op = drv.operation("fdb_lookup", mac="aa:bb:cc:dd:ee:ff")
    op.commands     # [{"command_id": "fdb_mac", "args": {"mac": ...}}]  — runner command specs
    op.fallbacks    # {"fdb_mac": "fdb_mac_legacy"} — re-send when that result's cli_error is set
    op.parse(results)   # results = the runner's per-command dicts, aligned with op.commands
                        # (each {"command_id", "output", ["cli_error"]}) → normalised dict

`op.commands` are ids of the runner's allow-list (`SWITCH_COMMANDS`) — the
only commands that ever reach a switch, every one read-only. Several
operations can share one SSH session: concatenate their `commands` and slice
the runner's `results` back by position (`split_results`).

Operations and their normalised results (every key always present; `None` =
"the switch did not say", never a guess):

  fdb_lookup(mac) · fdb_table()
      {"rows": [FDB_ROW], "total": int|None, "aging_s": int|None}
      FDB_ROW = {"mac": "aa:bb:…" (lowercase colon), "port": str (canonical,
                 "" when none), "ports": [str] (canonical; >1 for a static
                 multi-port entry), "vlan_id": int|None, "vlan_name": str
                 ("" when the switch prints none), "is_static": bool}
      System entries (CPU / router / VLAN "All") are not rows. `total` is the
      switch's own count line when it prints one (it may count system entries).
  port_detail(port)
      {"port", "description": str|None, "type": str|None,
       "admin_enabled": bool|None, "admin_state": str|None (vendor text),
       "link_up": bool|None, "link_state": str|None (vendor word),
       "speed": str|None ("100Mbps", "1Gbps"), "duplex": str|None
       ("full-duplex"), "mode": "access"|"trunk"|None,
       "vlan_memberships": [{"vlan_id": int|None, "name": str|None, "tagged": bool}],
       "lag_role": "master"|"member"|None, "lag_master": str|None,
       "lag_members": [str], "last_link_change": str|None}
  poe_port(port)
      {"port", "state": "delivering"|"searching"|"disabled"|"fault"|"denied"|None,
       "state_raw": str|None, "admin_enabled": bool|None, "power_w": float|None,
       "max_w": float|None, "class": int|None, "priority": str|None,
       "fault": str|None, "device": str|None}
      A port / switch without PoE → every value None.
  neighbors() · port_neighbors(port)
      {"neighbors": [NEIGHBOR], "protocols": {"lldp"|"cdp": "ok"|"unsupported"|"disabled"}}
      (+ "port" for port_neighbors). Every protocol the driver asked is
      merged and de-duplicated (same local port + same device); each
      neighbour says which protocol it came from.
      NEIGHBOR = {"local_port": str|None (canonical), "protocol": "lldp"|"cdp",
                  "chassis_id": str|None (lowercase colon MAC when it is one),
                  "system_name": str|None, "system_name_short": str|None
                  (domain stripped: "SW-1.example.net" → "SW-1"),
                  "port_id": str|None (canonical when it is an interface name),
                  "port_desc": str|None, "mgmt_addresses": [IPv4 str],
                  "capabilities": [str] (enabled ones when the protocol says),
                  "platform": str|None, "system_desc": str|None,
                  "is_switch": bool|None}
      `is_switch` is the driver's HINT from the advertised capabilities
      (`capabilities_say_switch`): True = forwards frames (switch / router /
      bridge, no endpoint capability), False = an endpoint (host, phone,
      station, access point), None = nothing advertised. Features match
      neighbours against their inventory first and use the hint only as a
      tie-breaker.
  lags()
      {"lags": {port: lag_port}} — every member port (and the LAG port itself)
      mapped to the name the switch's FDB uses for that LAG (EXOS: the master
      port, IOS: "PoN").
  identity()
      {"model", "version", "serial", "base_mac" (lowercase colon), "system_name"}
      — str|None each. `identity(full=False)` is the cheap variant (one
      command where the full one needs two): `base_mac` and `system_name` are
      guaranteed, the rest may be None.

  vlan_info(vlan_id)
      {"vlan_id": int, "exists": bool|None, "name": str|None} — whether the
      VLAN exists on the switch and its name (EXOS addresses VLANs by name in
      config commands). None = the switch's answer could not be read.

Every driver also provides `canon_port(name) -> str|None` (its canonical port
spelling; None = not a port of this family) and `is_lag_port(port) -> bool`
(a port name that is itself a LAG, e.g. IOS "Po1").

ACTIONS (port actions, 2026-11-16) — the only operations that change a
switch. They are SEPARATE from the read operations above: a read operation
never returns a config command, and an action's config lines come from a
separate runner allow-list (`SWITCH_ACTION_COMMANDS`, reached only through the
runner's `run_ssh_action` and the agent's `switch-action` executor):

    act = drv.action("port_set_admin", port="5", enabled=False)
    act.summary         # "Shut down port 5"
    act.reads           # {name: Operation} — extra READ operations the build
                        # needs (VLAN existence, description …); run with the
                        # read credential next to port_detail + poe_port
    plan = act.build(pre)   # pre = {"port_detail", "poe", <read names>…} → ActionBuild
    plan.refusal        # non-empty → refused, nothing is sent
    plan.noop           # True → already in the requested state, nothing is sent
    plan.steps          # [{"command_id", "args"}] — SWITCH_ACTION_COMMANDS ids, in order
    plan.checks         # {step index: (label, parse)} — verification reads inside the session
    plan.verify(parsed) # {label: parse(output)} → (ok, observed text)

  poe_cycle(port)                       power off, verify, wait, restore the PRIOR admin mode, verify
  port_set_admin(port, enabled)         shutdown / no shutdown
  access_vlan_set(port, vlan_id)        access (untagged) VLAN of an access port
  port_description_set(port, text)      "" clears it
  trunk_vlan(port, vlan_id, add)        add / remove ONE VLAN of a trunk port's allowed list

`drv.save_action()` builds the separate "save to startup configuration"
session. A driver that cannot do an action declares it in
`ACTION_UNSUPPORTED = {action: reason}`; `drv.action()` then raises
`ActionUnsupported(reason)` (the UI shows the reason).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import normalise_mac

__all__ = [
    "OPERATIONS", "SHAPES", "ContractDriver", "cmd", "POE_STATES", "NEIGHBOR_KEYS", "FDB_ROW_KEYS", "Operation",
    "split_results", "result_output", "result_cli_error", "capabilities_say_switch",
    "short_name", "norm_poe_state", "merge_neighbors", "neighbor", "ipv4_only",
    "check_shape", "generic_canon_port",
    "ACTIONS", "Action", "ActionBuild", "ActionUnsupported", "step", "vlan_id_arg",
    "description_arg", "DESCRIPTION_RE", "VLAN_ID_RE",
]

OPERATIONS = ("fdb_lookup", "fdb_table", "port_detail", "poe_port", "neighbors",
              "port_neighbors", "lags", "identity", "vlan_info")

ACTIONS = ("poe_cycle", "port_set_admin", "access_vlan_set", "port_description_set", "trunk_vlan")

POE_STATES = ("delivering", "searching", "disabled", "fault", "denied")

FDB_ROW_KEYS = ("mac", "port", "ports", "vlan_id", "vlan_name", "is_static")
NEIGHBOR_KEYS = ("local_port", "protocol", "chassis_id", "system_name", "system_name_short",
                 "port_id", "port_desc", "mgmt_addresses", "capabilities", "platform",
                 "system_desc", "is_switch")
PORT_DETAIL_KEYS = ("port", "description", "type", "admin_enabled", "admin_state", "link_up",
                    "link_state", "speed", "duplex", "mode", "vlan_memberships", "lag_role",
                    "lag_master", "lag_members", "last_link_change")
POE_KEYS = ("port", "state", "state_raw", "admin_enabled", "power_w", "max_w", "class",
            "priority", "fault", "device")
IDENTITY_KEYS = ("model", "version", "serial", "base_mac", "system_name")

# Top-level keys of each operation's normalised result.
SHAPES = {
    "fdb_lookup": ("rows", "total", "aging_s"),
    "fdb_table": ("rows", "total", "aging_s"),
    "port_detail": PORT_DETAIL_KEYS,
    "poe_port": POE_KEYS,
    "neighbors": ("neighbors", "protocols"),
    "port_neighbors": ("port", "neighbors", "protocols"),
    "lags": ("lags",),
    "identity": IDENTITY_KEYS,
    "vlan_info": ("vlan_id", "exists", "name"),
}

# Argument checks for actions — `re.fullmatch`, never stripped: a value with
# a leading / trailing space, a CR / LF, a quote, `?` or a control character
# is refused, not cleaned (the same regexes guard the runner's table).
VLAN_ID_RE = r"(?:[1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])"
DESCRIPTION_RE = r"[A-Za-z0-9_.:/@#+\-](?:[A-Za-z0-9 _.:/@#+\-]{0,62}[A-Za-z0-9_.:/@#+\-])?"


class ActionUnsupported(ValueError):
    """The driver cannot do this action (the reason is shown to operators)."""


def vlan_id_arg(value) -> int:
    s = str(value if value is not None else "")
    if not re.fullmatch(VLAN_ID_RE, s):
        raise ValueError(f"invalid VLAN id {value!r} (1-4094)")
    return int(s)


def description_arg(value) -> str:
    """"" (clear) or a description of 1-64 characters from a conservative
    set: letters, digits, space (not at either end) and `_ . : / @ # + -`."""
    s = "" if value is None else str(value)
    if s == "":
        return ""
    if not re.fullmatch(DESCRIPTION_RE, s):
        raise ValueError("invalid description: 1-64 characters, letters, digits, spaces (not at "
                         "either end) and _ . : / @ # + - only")
    return s


def bool_arg(value) -> bool:
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in ("1", "true", "yes", "on", "enable", "enabled"):
        return True
    if s in ("0", "false", "no", "off", "disable", "disabled"):
        return False
    raise ValueError(f"invalid boolean {value!r}")


def step(command_id: str, **args) -> dict:
    """One runner action step spec (an id of SWITCH_ACTION_COMMANDS)."""
    return {"command_id": command_id, "args": {k: str(v) for k, v in args.items()}}


@dataclass(frozen=True)
class ActionBuild:
    """What an action turns into once the pre-state is known."""
    steps: tuple = ()
    noop: bool = False
    refusal: str = ""
    before: str = ""
    after: str = ""
    # {step index: (label, parse(output) -> dict)} — the in-session reads to verify on
    checks: dict = field(default_factory=dict)
    # {label: parsed} -> (ok, observed text)
    verify: Optional[Callable[[dict], tuple]] = None

    def step_list(self) -> list:
        return [{"command_id": s["command_id"], "args": dict(s.get("args") or {})} for s in self.steps]


@dataclass(frozen=True)
class Action:
    """A port action before its pre-state is known (see the module docstring)."""
    name: str
    port: str
    params: dict
    summary: str
    build: Callable[[dict], ActionBuild]
    reads: dict = field(default_factory=dict)
    # Shown in red in the confirm dialog (the device on the port loses power / link).
    danger: str = ""


class ContractDriver:
    """Mixin: `operation(name, **args)` dispatches to the driver's `op_<name>`,
    `action(name, **args)` to its `act_<name>`."""

    # A port this family accepts — the contract test builds its operations with it.
    SAMPLE_PORT = ""
    # {action: reason} for actions this driver does not implement.
    ACTION_UNSUPPORTED: dict = {}

    def operation(self, name: str, **args) -> "Operation":
        if name not in OPERATIONS:
            raise KeyError(f"unknown switch operation {name!r} (known: {', '.join(OPERATIONS)})")
        return getattr(self, "op_" + name)(**args)

    def action(self, name: str, **args) -> Action:
        if name not in ACTIONS:
            raise KeyError(f"unknown switch action {name!r} (known: {', '.join(ACTIONS)})")
        reason = self.ACTION_UNSUPPORTED.get(name)
        if reason:
            raise ActionUnsupported(reason)
        return getattr(self, "act_" + name)(**args)

    def action_support(self) -> dict:
        """{action: None (supported) | reason}."""
        return {a: (self.ACTION_UNSUPPORTED.get(a) or None) for a in ACTIONS}


@dataclass(frozen=True)
class Operation:
    """What a driver hands the transport: runner command specs + a parser."""
    name: str
    commands: tuple
    parse: Callable[[list], dict]
    fallbacks: dict = field(default_factory=dict)

    def command_list(self) -> list:
        return [{"command_id": c["command_id"], "args": dict(c.get("args") or {})}
                for c in self.commands]


def cmd(command_id: str, **args) -> dict:
    return {"command_id": command_id, "args": {k: v for k, v in args.items()}}


def split_results(operations, results) -> list:
    """`results` (the runner's list for the concatenated commands of
    `operations`) cut back into one list per operation, by position. Missing
    trailing results become empty dicts so a parser still runs."""
    out, i = [], 0
    results = list(results or [])
    for op in operations:
        n = len(op.commands)
        chunk = results[i:i + n]
        chunk += [{}] * (n - len(chunk))
        out.append(chunk)
        i += n
    return out


def result_output(result) -> str:
    return str((result or {}).get("output") or "") if isinstance(result, dict) else ""


def result_cli_error(result, detector: Optional[Callable] = None) -> str:
    """The CLI error line of a runner result: its `cli_error` key (families
    whose profile defines one), else what `detector(output)` finds, else ""."""
    if not isinstance(result, dict):
        return ""
    if result.get("cli_error"):
        return str(result["cli_error"])
    if detector is not None:
        try:
            return str(detector(result_output(result)) or "")
        except Exception:  # noqa: BLE001 — tolerant by contract
            return ""
    return ""


# ---------------------------------------------------------------------------
# helpers shared by the drivers' contract layers
# ---------------------------------------------------------------------------

def generic_canon_port(port) -> str:
    """A family-agnostic port spelling for comparisons across vendors (the
    topology map holds ports of every family, and a neighbour's port id is
    spelled by the *other* switch): `1:24` → `24` (a standalone EXOS switch
    says `24` where NetSight says `1:24`; a stack says `1:24` everywhere and
    never a bare `24`, so the fold cannot collide); a Cisco interface name in
    any form → its short form (`GigabitEthernet0/1` → `Gi0/1`, `Port-channel1`
    → `Po1`); anything else stripped and unchanged."""
    s = str(port or "").strip()
    m = re.match(r"^1:(\d+)$", s)
    if m:
        return m.group(1)
    from .ios import canon_port as _ios_canon     # local: ios imports this module's package
    return _ios_canon(s) or s


_ENDPOINT_CAPS = {"host", "phone", "telephone", "voip-phone", "station only", "station",
                  "wlan ap", "wlan access point", "cvta", "remote", "two-port mac relay"}
_FORWARDING_CAPS = {"switch", "router", "bridge", "trans-bridge", "source-route-bridge"}


def capabilities_say_switch(capabilities, platform: Optional[str] = None) -> Optional[bool]:
    """The `is_switch` hint from advertised capabilities. Endpoint
    capabilities win (Host / Phone / Telephone / Station Only / WLAN AP — an
    IP phone with a PC behind it, an access point, a camera keep their port an
    edge port; so does a platform naming an Aironet `AIR-…` or a phone);
    otherwise Switch / Router / any Bridge → True; nothing advertised → None."""
    caps = [str(c).strip().lower() for c in capabilities or [] if str(c).strip()]
    plat = str(platform or "").lower()
    if any(c in _ENDPOINT_CAPS for c in caps) or re.search(r"\bair-|\bphone\b|\bap\d", plat):
        return False
    if any(c in _FORWARDING_CAPS or "bridge" in c for c in caps):
        return True
    return False if caps else None


def short_name(name) -> Optional[str]:
    """`"SW-1.example.net"` → `"SW-1"`; IPs and MAC-like ids unchanged; None for empty."""
    if not name:
        return None
    name = str(name).strip()
    if not name:
        return None
    try:
        ipaddress.ip_address(name)
        return name
    except ValueError:
        pass
    if normalise_mac(name):
        return name
    return name.split(".", 1)[0] or name


def ipv4_only(addresses) -> list:
    out = []
    for a in addresses or []:
        s = str(a or "").strip()
        try:
            if isinstance(ipaddress.ip_address(s), ipaddress.IPv4Address) and s not in out:
                out.append(s)
        except ValueError:
            continue
    return out


def norm_poe_state(raw) -> Optional[str]:
    """Vendor PoE state word → one of POE_STATES, or None."""
    s = str(raw or "").strip().lower()
    if not s:
        return None
    if s.startswith("deliver") or s == "on":
        return "delivering"
    if s.startswith("search"):
        return "searching"
    if s.startswith("disab") or s in ("off", "never"):
        return "disabled"
    if s.startswith("fault") or s in ("err-disable", "err-disabled", "test-fault", "otherfault"):
        return "fault"
    if "den" in s:
        return "denied"
    return None


def neighbor(**kw) -> dict:
    """A NEIGHBOR dict with every key, filled from `kw`."""
    d = {k: None for k in NEIGHBOR_KEYS}
    d["mgmt_addresses"], d["capabilities"] = [], []
    d.update({k: v for k, v in kw.items() if k in d})
    d["mgmt_addresses"] = ipv4_only(d["mgmt_addresses"])
    d["capabilities"] = [str(c) for c in d["capabilities"] or [] if str(c).strip()]
    if d["chassis_id"]:
        d["chassis_id"] = normalise_mac(d["chassis_id"]) or str(d["chassis_id"])
    if d["system_name"] and not d["system_name_short"]:
        d["system_name_short"] = short_name(d["system_name"])
    return d


def merge_neighbors(*lists) -> list:
    """Concatenate neighbour lists (one per protocol, in preference order),
    dropping a later entry that describes the same device on the same local
    port (same chassis id, management address or short system name)."""
    out: list = []
    for lst in lists:
        for n in lst or []:
            ids = {("c", n.get("chassis_id"))} if n.get("chassis_id") else set()
            ids |= {("a", a) for a in n.get("mgmt_addresses") or []}
            if n.get("system_name_short"):
                ids.add(("n", str(n["system_name_short"]).lower()))
            dup = False
            for o in out:
                if o.get("local_port") != n.get("local_port"):
                    continue
                oids = {("c", o.get("chassis_id"))} if o.get("chassis_id") else set()
                oids |= {("a", a) for a in o.get("mgmt_addresses") or []}
                if o.get("system_name_short"):
                    oids.add(("n", str(o["system_name_short"]).lower()))
                if ids & oids:
                    dup = True
                    break
            if not dup:
                out.append(n)
    return out


# ---------------------------------------------------------------------------
# shape checks (the contract test, and a cheap self-check for new drivers)
# ---------------------------------------------------------------------------

def check_shape(op_name: str, value) -> list:
    """Problems with `value` as the normalised result of `op_name` ([] = ok)."""
    problems = []
    if not isinstance(value, dict):
        return [f"{op_name}: result is {type(value).__name__}, not dict"]
    for k in SHAPES[op_name]:
        if k not in value:
            problems.append(f"{op_name}: missing key {k!r}")
    if op_name in ("fdb_lookup", "fdb_table"):
        for r in value.get("rows") or []:
            for k in FDB_ROW_KEYS:
                if k not in r:
                    problems.append(f"{op_name}: row missing {k!r}")
            if not isinstance(r.get("ports"), list) or not isinstance(r.get("is_static"), bool):
                problems.append(f"{op_name}: row ports/is_static types")
            if r.get("mac") != normalise_mac(r.get("mac")):
                problems.append(f"{op_name}: row mac not normalised: {r.get('mac')!r}")
    if op_name in ("neighbors", "port_neighbors"):
        for n in value.get("neighbors") or []:
            for k in NEIGHBOR_KEYS:
                if k not in n:
                    problems.append(f"{op_name}: neighbour missing {k!r}")
            if n.get("protocol") not in ("lldp", "cdp"):
                problems.append(f"{op_name}: protocol {n.get('protocol')!r}")
            if n.get("is_switch") not in (True, False, None):
                problems.append(f"{op_name}: is_switch {n.get('is_switch')!r}")
        if not isinstance(value.get("protocols"), dict):
            problems.append(f"{op_name}: protocols not a dict")
    if op_name == "poe_port" and value.get("state") not in POE_STATES + (None,):
        problems.append(f"poe_port: state {value.get('state')!r}")
    if op_name == "port_detail":
        if value.get("link_up") not in (True, False, None):
            problems.append(f"port_detail: link_up {value.get('link_up')!r}")
        if not isinstance(value.get("vlan_memberships"), list) or not isinstance(value.get("lag_members"), list):
            problems.append("port_detail: list keys")
    if op_name == "lags" and not isinstance(value.get("lags"), dict):
        problems.append("lags: not a dict")
    if op_name == "vlan_info" and value.get("exists") not in (True, False, None):
        problems.append(f"vlan_info: exists {value.get('exists')!r}")
    return problems
