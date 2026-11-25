"""
FlexEdgeAdmin — Locate host on switch port (Locate-host workstream D;
redesigned 2026-10-28: core-first walk, FDB cache, topology, Locate all).

Given a MAC, tell the operator which **edge** port the host hangs off:
switch, port, VLAN, description, link, PoE, the port's neighbour (LLDP /
CDP) — and the **path** from the core down to it.

Vendor-neutral: every switch read goes through `webapp/switch_objects.py`
(the switch platform layer) and every result is in the driver contract's
normalised shapes (shared/switch_drivers/contract.py) — this module never
names a CLI command or a vendor parser.

Single host — `start_locate()`, one `webapp.scan_jobs` job:

  * **walk** (default when the Domain has switches with role `core`, see
    `webapp/switch_topology.py` → "Suggest roles"): ask every core where the
    MAC is (`fdb_mac`, ≤ 8 in parallel). A hit's port leads, via the
    topology map, to the next switch; ask that one; repeat until a port
    with no known switch behind it — the edge. Hits on a core-to-core link,
    or on a port leading back up the walk, are ignored; ≤ 8 hops, every
    switch visited once. A port whose neighbour is a known switch that may
    not be queried (no credential / no driver / manual without a pinned
    key / not an asset) ends the walk as "behind port X of S".
  * **dual-homed switches** — whichever core (or both) learned the MAC on
    its link down to a switch, the walk reaches that switch once: a second
    switch pointing at a switch already on the walk is recorded as
    `also_via` on its path hop ("also leads to S, already on the walk"),
    never as a second answer. Before port detail, every edge candidate is
    re-checked against the map as it stands (a switch walked later may
    name the port from its side — one-way LLDP), and the map's
    `neighbor()` loads the switch the last Suggest roles found behind a
    port it does not know yet (a hint, confirmed by live data). Each path
    hop carries `dual_homed` + `uplinks` (the recorded upstream links and
    the walk's own map, merged).
  * **sweep** (fallback): no core, the MAC not at the cores, or the walk
    dead-ended → every remaining switch is asked (cached answers reused),
    every hit classified with the topology map.
  * **phase 2** — `switch_port_detail` (port_detail + poe_port +
    port_neighbors; for a LAG port such as IOS `Po1`, PoE and neighbours are
    read on its members), only on the edge candidate(s). Its neighbour / LAG
    data can still turn a candidate into an uplink (a link the topology
    lacked, or a LAG member) and the walk continues from there.
  * **uplink rule** — a port is an uplink when the topology names a switch
    behind it, or when its neighbour (LLDP / CDP) matches a switch of the
    inventory: chassis MAC, management address, system name or short system
    name (FQDN CDP device ids). Only when nothing in the inventory matches,
    the driver's `is_switch` hint is a tie-breaker: a neighbour that
    advertises switch / router / bridge capabilities (and no endpoint one)
    AND a management IPv4 address makes the port an "uplink (switch not in
    inventory)" — the walk stops there and says so (Discover from seeds can
    propose it). Without a management address it stays an edge port with a
    note (an unmanaged switch may sit behind it).
  * **cache** — every FDB answer goes through `webapp/switch_objects.py`:
    a fresh full snapshot (`switch.fdb`, filled by Locate all) answers
    without a round-trip, single lookups are cached in `switch.fdb_mac`
    (both Live tier, 5 min). `strategy` = walk | sweep, or cache when no
    FDB query reached a switch. `refresh=True` re-asks the switches.

Locate all — `start_locate_bulk()`: one FDB snapshot per queryable switch
(`fdb_all` through the cache, ≤ 8 in parallel), the whole topology, every
scan host with a MAC resolved in memory (edge = the hit whose port has no
switch behind it; several → ambiguous), then port detail + PoE for
the distinct edge ports only, batched per switch. Results land on
`engine_scan_hosts` (switch_ip / switch_name / switch_port / switch_vlan /
poe_state / poe_power_w / located_at / locate_note); a single Locate
started from a scan row writes the same columns on that row.

Security gates (who may be contacted, TOFU only for NetSight-sourced
switches) live in `switch_objects.switch_targets` / `query`; this module
never builds a target itself. The tests replace the transport seam in
`webapp.switch_objects`.
"""

import logging
import re
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

from flask import current_app

from shared.switch_drivers import UnknownDriver, normalise_mac  # noqa: F401 (UnknownDriver re-exported)
from webapp import scan_jobs
from webapp import switch_objects as so
from webapp.switch_objects import SwitchUnavailable  # noqa: F401 (re-exported for callers)
from webapp.switch_topology import TopologyLoader, canon_port, is_dual_homed, merge_uplinks

log = logging.getLogger(__name__)

AUDIT_FEATURE = "switches"
MAX_IN_FLIGHT = so.MAX_IN_FLIGHT
MAX_HOPS = 8
MAX_PHASE2 = 6
# Commands per SSH session in Locate all's port-detail phase — the remote
# agent's `switch-query` cap (SWITCH_QUERY_MAX_COMMANDS in agent/remote_agent.py),
# so a switch behind an agent gets the same batches.
BULK_MAX_COMMANDS = so.MAX_COMMANDS_PER_SESSION


# ── Pure helpers ─────────────────────────────────────────────────────────

def plan_commands(os_family: str, mac: str, port: Optional[str] = None) -> list:
    """Runner command specs of one Locate step, as the family's driver plans
    them: phase 1 (no `port`) the FDB lookup for `mac`, phase 2 (`port`
    given) port detail + PoE + the port's neighbours. Raises UnknownDriver
    for a family without a contract driver, so callers skip it."""
    return so.plan(os_family, mac=None if port is not None else mac, port=port)


def _norm_name(value) -> str:
    return str(value or "").strip().lower()


def _as_list(neighbors) -> list:
    if not neighbors:
        return []
    return [n for n in (neighbors if isinstance(neighbors, list) else [neighbors]) if n]


def _protocol_label(nb: dict) -> str:
    return str((nb or {}).get("protocol") or "LLDP").upper()


def neighbor_is_known_switch(nb: dict, *, known_ips: set, known_macs: set, known_names: set) -> bool:
    """A neighbour matching the inventory: chassis MAC, a management
    address, the system name or its short form (FQDN CDP device ids)."""
    chassis = normalise_mac(nb.get("chassis_id"))
    if chassis and chassis in known_macs:
        return True
    for addr in nb.get("mgmt_addresses") or []:
        if str(addr).strip() in known_ips:
            return True
    for cand in (nb.get("system_name"), nb.get("system_name_short")):
        name = _norm_name(cand)
        if name and name in known_names:
            return True
    return False


def unknown_switch_neighbor(neighbors) -> Optional[dict]:
    """The tie-breaker: the first neighbour the driver marks `is_switch` AND
    that advertises a management IPv4 address — a managed switch that is not
    in the inventory. None otherwise."""
    for nb in _as_list(neighbors):
        if nb.get("is_switch") is True and (nb.get("mgmt_addresses") or []):
            return nb
    return None


def classify_hit(neighbors, *, switch_ip: str, port: str, known_ips: set,
                 known_macs: set, known_names: set, firewall_ports: set) -> str:
    """firewall | uplink | unknown_switch | edge for a (switch_ip, port)
    hit, from the port's neighbour(s) (a NEIGHBOR dict or a list of them).
    Ports compare canonically (`1:27` ≡ `27` on a standalone switch —
    VLAN-check links store NetSight's `slot:port` names). Inventory first;
    the driver's `is_switch` hint only decides `unknown_switch` when nothing
    in the inventory matched (see the module docstring)."""
    fw = {(ip, canon_port(p)) for ip, p in firewall_ports or ()}
    if (switch_ip, canon_port(port)) in fw:
        return "firewall"
    nbs = _as_list(neighbors)
    for nb in nbs:
        if neighbor_is_known_switch(nb, known_ips=known_ips, known_macs=known_macs,
                                    known_names=known_names):
            return "uplink"
    if unknown_switch_neighbor(nbs) is not None:
        return "unknown_switch"
    return "edge"


def edge_note(neighbors, mac: str) -> str:
    """A hint about what the edge port's neighbour is, when it is not the
    located host itself."""
    nbs = _as_list(neighbors)
    if not nbs:
        return ""
    nb = nbs[0]
    if normalise_mac(nb.get("chassis_id")) == mac:
        return ""
    caps = [str(c).strip().lower() for c in nb.get("capabilities") or []]
    name = nb.get("system_name") or nb.get("chassis_id") or "?"
    proto = _protocol_label(nb)
    if any("wlan" in c for c in caps) or re.search(r"\bair-", str(nb.get("platform") or "").lower()):
        return (f"the port's neighbour ({proto}) {name} is an access point — wireless clients "
                "resolve to its port")
    if any("bridge" in c for c in caps) and not any(("station" in c) or ("telephone" in c)
                                                    or ("phone" in c) for c in caps):
        return (f"the port's neighbour ({proto}) {name} advertises Bridge — an unmanaged or unknown "
                "switch may sit behind this port")
    return ""


def vlan_text(vlan_id, vlan_name) -> str:
    if vlan_id and vlan_name:
        return f"{vlan_id} ({vlan_name})"
    return str(vlan_id or vlan_name or "")


def merge_port_hits(hits: list) -> list:
    """One hit per (switch, port). A MAC learned on the same port in several
    VLANs (a router, a firewall, a hypervisor on a trunk) is one FDB row per
    VLAN; without this it counted as several edge ports — "ambiguous" with
    the same port repeated — and phase 2 read that port once per VLAN. The
    first row's VLAN stays the hit's VLAN; every VLAN is listed in `vlans`."""
    out, by_key = [], {}
    for h in hits or []:
        key = (h["switch_ip"], canon_port(h["port"]))
        first = by_key.get(key)
        v = {"vlan_id": h.get("vlan_id"), "vlan_name": h.get("vlan_name") or ""}
        if first is None:
            h["vlans"] = [v]
            by_key[key] = h
            out.append(h)
        elif v not in first["vlans"]:
            first["vlans"].append(v)
    return out


def vlans_suffix(hit: Optional[dict]) -> str:
    n = len((hit or {}).get("vlans") or [])
    return f"; on {n} VLANs" if n > 1 else ""


def _utcnow():
    return datetime.now(timezone.utc)


# ── Firewall-side context (best-effort, Domain-scoped) ───────────────────

def firewall_context(domain_id: int, mac: str) -> dict:
    ctx = {"reservation": None, "scan_host": None}
    try:
        from webapp.models import DhcpReservation, DhcpScope
        res = (DhcpReservation.query.join(DhcpScope, DhcpReservation.scope_id == DhcpScope.id)
               .filter(DhcpScope.domain_id == domain_id, DhcpReservation.mac_address == mac)
               .order_by(DhcpReservation.id.desc()).first())
        if res is not None:
            ctx["reservation"] = {
                "id": res.id, "scope_id": res.scope_id, "ip": res.ip_address,
                "name": res.smc_host_name, "status": res.status,
                "engine": res.scope.engine_name if res.scope else "",
                "subnet": res.scope.subnet_cidr if res.scope else "",
            }
    except Exception as exc:  # noqa: BLE001
        log.debug("locate_host: reservation lookup failed: %s", exc)
    try:
        from webapp.models import EngineScanHost, EngineScanRecord
        row = (EngineScanHost.query.join(EngineScanRecord, EngineScanHost.scan_id == EngineScanRecord.id)
               .filter(EngineScanRecord.domain_id == domain_id,
                       EngineScanHost.mac.in_([mac, mac.upper()]))
               .order_by(EngineScanRecord.started_at.desc(), EngineScanHost.id.desc()).first())
        if row is not None:
            rec = row.scan if hasattr(row, "scan") else None
            if rec is None:
                from shared.db import db
                rec = db.session.get(EngineScanRecord, row.scan_id)
            ctx["scan_host"] = {
                "scan_id": row.scan_id, "ip": row.ip, "hostname": row.hostname,
                "open_ports": row.open_ports_csv,
                "engine": rec.engine_name if rec else "",
                "started_at": rec.started_at.isoformat(timespec="seconds") if rec else "",
            }
    except Exception as exc:  # noqa: BLE001
        log.debug("locate_host: scan host lookup failed: %s", exc)
    return ctx


# ── Entry points from other pages (DHCP scope / leases, MAC table) ───────

def locate_availability(domain_id: int) -> dict:
    """Whether Locate can run at all in the Domain — what the pages that
    offer a Locate button ask before rendering one. ``{"ready": bool —
    at least one switch may be contacted (`switch_targets`), "configured":
    bool — the Domain has active switch assets at all}``."""
    targets, _skipped, assets = so.switch_targets(domain_id)
    return {"ready": bool(targets), "configured": bool(assets)}


def _cached_lease_mac(scope, ip: str) -> str:
    """The MAC the leases viewer last read for `ip` on `scope` — from the
    `dhcp.leases` cache only (never an SSH read). Active leases win, then
    the most recent one."""
    from shared.smc_cache import peek_cached
    from webapp.models import DhcpEngineCredential

    best = None
    creds = DhcpEngineCredential.query.filter_by(domain_id=scope.domain_id,
                                                 engine_name=scope.engine_name).all()
    for cred in creds:
        cv = peek_cached("dhcp.leases", (cred.domain_id, cred.engine_name, cred.node_index))
        for lease in (cv.data if cv is not None else None) or []:
            if getattr(lease, "ip", None) != ip or not normalise_mac(getattr(lease, "mac", "")):
                continue
            rank = (getattr(lease, "binding_state", "") == "active",
                    getattr(lease, "ends", None) or getattr(lease, "starts", None) or datetime.min)
            try:
                if best is None or rank > best[0]:
                    best = (rank, lease.mac)
            except TypeError:                   # naive vs aware datetimes — keep the first
                best = best or (rank, lease.mac)
    return normalise_mac(best[1]) if best else ""


def mac_for_ip(domain_id: int, ip: str, *, scope=None) -> tuple:
    """`(mac, source)` FlexEdge already knows for `ip` in the Domain, with
    no device round-trip — `("", "")` when none. Looked up, in order: the
    scope's reservations, the scope's cached lease view, any reservation of
    the Domain, the most recent engine-scan host of the Domain."""
    from webapp.models import DhcpReservation, DhcpScope, EngineScanHost, EngineScanRecord

    if scope is not None and scope.domain_id == domain_id:
        res = DhcpReservation.query.filter_by(scope_id=scope.id, ip_address=ip).first()
        if res is not None and normalise_mac(res.mac_address):
            return normalise_mac(res.mac_address), "reservation"
        try:
            mac = _cached_lease_mac(scope, ip)
        except Exception as exc:  # noqa: BLE001 — a cache peek never breaks the lookup
            log.debug("locate_host: lease cache peek failed: %s", exc)
            mac = ""
        if mac:
            return mac, "lease"
    res = (DhcpReservation.query.join(DhcpScope, DhcpReservation.scope_id == DhcpScope.id)
           .filter(DhcpScope.domain_id == domain_id, DhcpReservation.ip_address == ip)
           .order_by(DhcpReservation.id.desc()).first())
    if res is not None and normalise_mac(res.mac_address):
        return normalise_mac(res.mac_address), "reservation"
    rows = (EngineScanHost.query.join(EngineScanRecord, EngineScanHost.scan_id == EngineScanRecord.id)
            .filter(EngineScanRecord.domain_id == domain_id, EngineScanHost.ip == ip,
                    EngineScanHost.mac != "")
            .order_by(EngineScanRecord.started_at.desc(), EngineScanHost.id.desc()).limit(5).all())
    for row in rows:
        if normalise_mac(row.mac):
            return normalise_mac(row.mac), "scan"
    return "", ""


# ── Persistence onto engine_scan_hosts ───────────────────────────────────

def apply_location(row, edge: Optional[dict], note: str, now) -> None:
    """Write a locate outcome on an EngineScanHost row. A miss keeps the
    earlier location and says so in `locate_note`."""
    if edge:
        poe = edge.get("poe") or {}
        row.switch_ip = str(edge.get("switch_ip") or "")[:45]
        row.switch_name = str(edge.get("switch_name") or "")[:255]
        row.switch_port = str(edge.get("port") or "")[:32]
        row.switch_vlan = vlan_text(edge.get("vlan_id"), edge.get("vlan_name"))[:64]
        row.poe_state = str(poe.get("state") or "")[:32]
        row.poe_power_w = poe.get("power_w") if isinstance(poe.get("power_w"), (int, float)) else None
        row.located_at = now
        row.locate_note = (note or "")[:255]
        return
    stamp = now.strftime("%Y-%m-%d %H:%M")
    if row.switch_ip and row.located_at is not None:
        row.locate_note = (f"{note} at {stamp} UTC — switch port from "
                           f"{row.located_at:%Y-%m-%d %H:%M}")[:255]
    else:
        row.locate_note = f"{note} ({stamp} UTC)"[:255]


def _scan_rows_for(domain_id: int, scan_record_id: Optional[int]):
    """(record, host rows) of a scan of this Domain, or (None, [])."""
    from webapp.models import EngineScanHost, EngineScanRecord
    if not scan_record_id:
        return None, []
    rec = EngineScanRecord.query.filter_by(id=int(scan_record_id), domain_id=domain_id).first()
    if rec is None:
        return None, []
    return rec, EngineScanHost.query.filter_by(scan_id=rec.id).all()


# ── Job context shared by the single and bulk runners ────────────────────

class _Ctx:
    def __init__(self, app, job_id: str, domain, user_email: str, refresh: bool):
        from webapp.models import SwitchPortLink
        self.app, self.job_id = app, job_id
        self.domain_ref = so.domain_ref_of(domain)
        self.domain_id = domain.id
        self.user_email, self.refresh = user_email, refresh
        self.targets, self.skipped, self.assets = so.switch_targets(domain.id)
        self.loader = TopologyLoader(self.domain_ref, self.targets, self.assets, refresh=refresh,
                                     user_email=user_email, correlation_id=job_id)
        self.firewall_ports = {(r.switch_ip, canon_port(r.port_name))
                               for r in SwitchPortLink.query.filter_by(domain_id=domain.id).all()}
        self.errors, self.cache_ages = [], []
        self.unknown_switches = {}           # mgmt ip -> next_switch view (not in inventory)
        self.fdb_live = self.fdb_cached = 0
        self.queried = set()
        self.total = 0

    # progress / log
    def log(self, line: str) -> None:
        scan_jobs.append_log(self.job_id, line)

    def add_total(self, n: int) -> None:
        self.total += max(int(n), 0)
        scan_jobs.update_extra(self.job_id, total=max(self.total, 1))

    def step(self, *_args) -> None:
        scan_jobs.update_progress(self.job_id, delta=1)

    def phase(self, number, label: str) -> None:
        scan_jobs.update_extra(self.job_id, phase=number, phase_label=label)

    # identities
    def name(self, ip: str) -> str:
        return (self.targets.get(ip) or {}).get("name") or self.loader.name_of(ip)

    def role_of(self, ip: str) -> str:
        return ((self.targets.get(ip) or self.loader.assets.get(ip) or {}).get("role") or "")

    def core_ips(self) -> list:
        """Every asset with the role core — queryable or not — the roots the
        upstream direction is counted from."""
        return [a["ip"] for a in self.assets if a.get("role") == "core"]

    def uplinks_map(self, ips) -> dict:
        """`{ip: [{"ip", "name", "port", "neighbor_port"}]}` — every link of
        each switch towards the core: what the last Suggest roles recorded,
        merged with the walk's own map."""
        cores = self.core_ips()
        live = self.loader.upstream_map(ips, cores) if cores else {}
        out = {}
        for ip in ips:
            recorded = (self.targets.get(ip) or self.loader.assets.get(ip) or {}).get("uplinks") or []
            merged = merge_uplinks(recorded, live.get(ip, []))
            out[ip] = sorted((dict(u, name=self.name(u["ip"])) for u in merged),
                             key=lambda u: (u["name"].lower(), u["ip"]))
        return out

    def switch_with_mac(self, mac: str) -> Optional[dict]:
        """`{ip, name}` when `mac` is a known switch's own MAC (NetSight
        baseMac / a learned system MAC): switches never learn their own MAC
        on a port, so such a MAC is "only on uplinks" by nature."""
        ip = self.loader.identity.by_mac.get(normalise_mac(mac) or "")
        return {"ip": ip, "name": self.name(ip)} if ip else None

    def error(self, ip: str, stage: str, reason: str) -> None:
        self.errors.append({"ip": ip, "name": self.name(ip), "stage": stage or "fdb",
                            "reason": str(reason or "")[:300]})
        self.log(f"{self.name(ip)} ({ip}): {stage or 'fdb'}: {str(reason or '')[:160]}")

    def hit(self, ip: str, r: dict) -> dict:
        """One FDB hit. `next_switch` = the switch behind the port (topology
        view), `port_detail` / `poe` / `neighbor` (the port's first neighbour,
        LLDP or CDP) / `neighbors` (all of them) = phase-2 data in the
        driver contract's shapes."""
        t = self.targets.get(ip) or {}
        return {"switch_ip": ip, "switch_name": t.get("name") or ip, "asset_id": t.get("asset_id"),
                "os_family": t.get("os_family") or "", "switch_role": t.get("role") or "",
                "port": str(r.get("port") or ""), "vlan_id": r.get("vlan_id"),
                "vlan_name": r.get("vlan_name") or "", "is_static": bool(r.get("is_static")),
                "role": None, "next_switch": None, "note": "",
                "port_detail": None, "poe": None, "neighbor": None, "neighbors": [],
                "shared_port": None}

    # FDB (single MAC, cache-aware)
    def fdb_many(self, ips: list, mac: str) -> dict:
        """{ip: [hits] | None (failed)} — snapshot / cached answer first."""
        def one(ip):
            return so.switch_fdb_lookup(self.domain_ref, self.targets[ip], mac, refresh=self.refresh,
                                        user_email=self.user_email, correlation_id=self.job_id)
        out = {}
        for ip, res, exc in so.run_parallel(self.app, ips, one, on_done=self.step):
            self.queried.add(ip)
            if exc is not None:
                self.error(ip, getattr(exc, "stage", "") or getattr(exc, "kind", "") or "fdb",
                           getattr(exc, "reason", None) or str(exc))
                out[ip] = None
                continue
            rows, meta = res
            if meta.get("cached"):
                self.fdb_cached += 1
                self.cache_ages.append(float(meta.get("age_s") or 0))
            else:
                self.fdb_live += 1
            out[ip] = merge_port_hits([self.hit(ip, r) for r in rows])
            where = ", ".join(f"port {h['port']} vlan {h['vlan_id'] or '-'}" for h in out[ip])
            self.log(f"{self.name(ip)} ({ip}): {where or 'not in FDB'}"
                     f"{' [cached]' if meta.get('cached') else ''}")
        return out

    # classification
    def neighbor_view(self, nb: dict) -> dict:
        return {"ip": nb["ip"], "name": self.name(nb["ip"]), "port": nb.get("port") or "",
                "lag": bool(nb.get("lag")), "via_port": nb.get("via_port") or ""}

    def classify_topology(self, h: dict) -> Optional[dict]:
        """Role from the topology map: firewall link, uplink (a switch is
        behind the port, LAG-aware) or edge candidate. Returns the
        neighbour for uplinks."""
        if (h["switch_ip"], canon_port(h["port"])) in self.firewall_ports:
            h["role"] = "firewall"
            return None
        nb = self.loader.neighbor(h["switch_ip"], h["port"])
        if nb is None:
            h["role"] = "edge"
            return None
        h["role"], h["next_switch"] = "uplink", self.neighbor_view(nb)
        if nb.get("lag"):
            h["note"] = f"LAG: member {nb['via_port']} leads to {self.name(nb['ip'])}"
        return nb

    def reclassify(self, h: dict, mac: str) -> Optional[str]:
        """After phase 2 — LAG membership (`port_detail.lag_role`) or a port
        neighbour that is a known switch turns an edge candidate into an
        uplink; a neighbour that is a managed switch missing from the
        inventory (the `is_switch` tie-breaker) makes it an "uplink (switch
        not in inventory)". Returns the neighbour's IP in both cases."""
        sw, port = h["switch_ip"], h["port"]
        pi = h.get("port_detail") or {}
        if pi.get("lag_role"):
            master = pi.get("lag_master") or port
            members = list(pi.get("lag_members") or []) or [port, master]
            with self.loader._lock:
                self.loader.topo.add_lag(sw, {m: master for m in set(members) | {port}})
                nb = self.loader.topo.neighbor(sw, port)
            if nb:
                h["role"], h["next_switch"] = "uplink", self.neighbor_view(nb)
                h["note"] = f"LAG {master}: member {nb['via_port']} leads to {self.name(nb['ip'])}"
                return nb["ip"]
        identity = self.loader.identity
        nbs = h.get("neighbors") or ([h["neighbor"]] if h.get("neighbor") else [])
        role = classify_hit(nbs, switch_ip=sw, port=port, known_ips=identity.ips,
                            known_macs=set(identity.by_mac), known_names=identity.known_names(),
                            firewall_ports=self.firewall_ports)
        if role == "uplink":
            h["role"] = "uplink"
            for nb in nbs:
                nb_ip = identity.resolve(mac=nb.get("chassis_id"), name=nb.get("system_name"),
                                         name_short=nb.get("system_name_short"),
                                         addresses=nb.get("mgmt_addresses") or ())
                if nb_ip and nb_ip != sw:
                    h["next_switch"] = {"ip": nb_ip, "name": self.name(nb_ip),
                                        "port": canon_port(nb.get("port_id") or ""), "lag": False,
                                        "via_port": canon_port(port)}
                    h["note"] = f"{_protocol_label(nb)} on this port shows another switch"
                    return nb_ip
            return None
        if role == "unknown_switch":
            nb = unknown_switch_neighbor(nbs)
            nb_ip = nb["mgmt_addresses"][0]
            name = nb.get("system_name") or nb_ip
            h["role"] = "uplink"
            h["next_switch"] = {"ip": nb_ip, "name": name, "port": canon_port(nb.get("port_id") or ""),
                                "lag": False, "via_port": canon_port(port), "unknown": True,
                                "protocol": nb.get("protocol") or "", "platform": nb.get("platform") or ""}
            h["note"] = (f"uplink (switch not in inventory): {_protocol_label(nb)} on this port "
                         f"shows {name}")
            self.unknown_switches[nb_ip] = h["next_switch"]
            return nb_ip
        h["role"] = role
        if role == "edge":
            h["note"] = edge_note(nbs, mac)
        return None

    def behind_entry(self, h: dict, nb_ip: str) -> dict:
        skip = next((s for s in self.skipped if s["ip"] == nb_ip), None)
        unknown = self.unknown_switches.get(nb_ip)
        if skip is not None:
            reason = f"not queried: {skip['reason']}"
        elif nb_ip in self.loader.assets:
            reason = "not queried"
        elif nb_ip in self.loader.identity.ips:
            reason = "known to NetSight but not a switch asset of this Domain — sync switch assets"
        elif unknown is not None:
            proto = (unknown.get("protocol") or "lldp").upper()
            plat = f", {unknown['platform']}" if unknown.get("platform") else ""
            reason = (f"switch not in inventory (announced by {proto}{plat}) — Discover on "
                      "Switch assets proposes it for approval")
        else:
            reason = "unmanaged device or unknown switch"
        name = unknown["name"] if unknown is not None else self.name(nb_ip)
        return {"switch_ip": h["switch_ip"], "switch_name": h["switch_name"], "port": h["port"],
                "vlan_id": h.get("vlan_id"), "vlan_name": h.get("vlan_name"),
                "neighbor_ip": nb_ip, "neighbor_name": name, "reason": reason}

    # phase 2 (single locate)
    def phase2(self, hits: list) -> None:
        def one(h):
            return so.switch_port_detail(self.domain_ref, self.targets[h["switch_ip"]], h["port"],
                                         user_email=self.user_email, correlation_id=self.job_id)
        for h, res, exc in so.run_parallel(self.app, hits, one, on_done=self.step):
            if exc is not None:
                self.errors.append({"ip": h["switch_ip"], "name": h["switch_name"],
                                    "stage": f"port {h['port']}",
                                    "reason": (getattr(exc, "reason", None) or str(exc))[:300]})
                continue
            h["port_detail"], h["poe"] = res.get("port_detail"), res.get("poe")
            h["neighbors"] = list(res.get("neighbors") or [])
            h["neighbor"] = h["neighbors"][0] if h["neighbors"] else None


# ── Single host: walk / sweep ────────────────────────────────────────────

def _walk(ctx: _Ctx, mac: str, cores: list) -> dict:
    visited, parents, depth, toward = set(), {}, {}, defaultdict(list)
    hits, edges, behind, notes, firewall = [], [], [], [], []
    frontier, hops, detailed, capped = list(cores), 0, set(), False
    core_set = set(cores)
    ctx.add_total(len(frontier))
    ctx.log("walk from the core: " + ", ".join(f"{ctx.name(c)} ({c})" for c in cores))

    def follow(h: dict, nb_ip: str) -> Optional[str]:
        """What a hit whose port leads to switch `nb_ip` means for the walk:
        the next switch to ask, or None (ignored / already reached / behind a
        switch that may not be queried)."""
        ip = h["switch_ip"]
        if ip in core_set and nb_ip in core_set:
            h["note"] = h["note"] or "core-to-core link — ignored"
            return None
        d_nb = depth.get(nb_ip)
        if nb_ip == ip or (d_nb is not None and d_nb < depth.get(ip, 0)):
            h["note"] = h["note"] or "leads back up the walk — ignored"
            return None
        if d_nb is not None and d_nb == depth.get(ip, 0):
            # a switch of the same round: a lateral link, neither up nor down
            h["note"] = h["note"] or f"leads across to {ctx.name(nb_ip)} (same hop) — ignored"
            return None
        if nb_ip in parents:
            # Another switch above already leads down there — a dual-homed switch
            # whose uplinks both learned the MAC: one path, not a second answer.
            toward[nb_ip].append((ip, h["port"]))
            h["note"] = h["note"] or f"also leads to {ctx.name(nb_ip)}, already on the walk"
            return None
        if nb_ip in ctx.targets:
            parents[nb_ip] = (ip, h["port"])
            return nb_ip
        behind.append(ctx.behind_entry(h, nb_ip))
        return None

    def recheck() -> list:
        """Edge candidates whose port the map names by now — a switch loaded
        later reported the link from its side (one-way LLDP; typically the
        second uplink of a dual-homed switch) — are links after all."""
        more = []
        for h in list(edges):
            with ctx.loader._lock:
                nb = ctx.loader.topo.neighbor(h["switch_ip"], h["port"])
            if nb is None:
                continue
            edges.remove(h)
            h["role"], h["next_switch"] = "uplink", ctx.neighbor_view(nb)
            if nb.get("lag"):
                h["note"] = f"LAG: member {nb['via_port']} leads to {ctx.name(nb['ip'])}"
            n = follow(h, nb["ip"])
            if n:
                more.append(n)
        return more

    while True:
        while frontier:
            for ip in frontier:
                depth.setdefault(ip, hops)
            # Adjacency of the whole round first (NetSight, ≤ 8 in parallel), so a
            # sibling's reverse links are known before any hit is classified.
            ctx.loader.ensure_all(ctx.app, frontier)
            results = ctx.fdb_many(frontier, mac)
            nxt = []
            for ip in frontier:
                visited.add(ip)
                hs = results.get(ip)
                if hs is None:                       # the switch failed
                    if ip in parents:
                        p_ip, p_port = parents[ip]
                        failed = next((e for e in ctx.errors if e["ip"] == ip), {})
                        behind.append({"switch_ip": p_ip, "switch_name": ctx.name(p_ip), "port": p_port,
                                       "vlan_id": None, "vlan_name": "", "neighbor_ip": ip,
                                       "neighbor_name": ctx.name(ip),
                                       "reason": f"query failed: {failed.get('reason', '')}"[:300]})
                    continue
                if not hs and ip in parents:
                    notes.append(f"{ctx.name(ip)} has no FDB entry for the MAC (aged out?)")
                for h in hs:
                    hits.append(h)
                    nb = ctx.classify_topology(h)
                    if nb is None:
                        if h["role"] == "edge":
                            edges.append(h)
                        elif h["role"] == "firewall":
                            firewall.append(h)
                        continue
                    n = follow(h, nb["ip"])
                    if n:
                        nxt.append(n)
            frontier = []
            if nxt:
                if hops >= MAX_HOPS:
                    capped = True
                    break
                hops += 1
                frontier = list(dict.fromkeys(nxt))
                ctx.add_total(len(frontier))
                ctx.log("next hop: " + ", ".join(f"{ctx.name(n)} ({n}) via {ctx.name(parents[n][0])} "
                                                 f"port {parents[n][1]}" for n in frontier))
        more = recheck()
        if not more:
            fresh = [h for h in edges if id(h) not in detailed][:MAX_PHASE2]
            if not fresh:
                break
            detailed.update(id(h) for h in fresh)
            ctx.phase(2, "port detail")
            ctx.add_total(len(fresh))
            ctx.phase2(fresh)
            for h in fresh:
                nb_ip = ctx.reclassify(h, mac)
                if h["role"] != "edge" and h in edges:
                    edges.remove(h)
                if h["role"] == "firewall":
                    firewall.append(h)
                if nb_ip:
                    n = follow(h, nb_ip)
                    if n:
                        more.append(n)
            if not more:
                break
        if hops >= MAX_HOPS:
            capped = True
            break
        hops += 1
        ctx.phase(1, "walk")
        frontier = list(dict.fromkeys(more))
        ctx.add_total(len(frontier))
    if capped:
        notes.append(f"stopped after {MAX_HOPS} hops")
    return {"visited": visited, "parents": parents, "hits": hits, "edges": edges,
            "behind": behind, "notes": notes, "hops": hops, "firewall": firewall,
            "toward": dict(toward)}


def _sweep(ctx: _Ctx, mac: str, visited: set, prior_hits: list) -> dict:
    rest = [ip for ip in ctx.targets if ip not in visited]
    ctx.add_total(len(rest))
    ctx.log(f"sweep: {len(rest)} switch(es)")
    results = ctx.fdb_many(rest, mac)
    # Adjacency of every switch that has the MAC before any hit is classified:
    # a link only one side reports (the second uplink of a dual-homed switch,
    # one-way LLDP) is then known on both sides — no false second edge.
    ctx.loader.ensure_all(ctx.app, [ip for ip in rest if results.get(ip)])
    hits = list(prior_hits)
    edges = [h for h in prior_hits if h.get("role") == "edge"]
    behind = []
    for ip in rest:
        for h in results.get(ip) or []:
            hits.append(h)
            nb = ctx.classify_topology(h)
            if nb is None:
                if h["role"] == "edge":
                    edges.append(h)
            elif nb["ip"] not in ctx.targets:
                behind.append(ctx.behind_entry(h, nb["ip"]))
    fresh = edges[:MAX_PHASE2]
    if fresh:
        ctx.phase(2, "port detail")
        ctx.add_total(len(fresh))
        ctx.phase2(fresh)
        for h in fresh:
            nb_ip = ctx.reclassify(h, mac)
            if nb_ip and nb_ip not in ctx.targets:
                behind.append(ctx.behind_entry(h, nb_ip))
        edges = [h for h in edges if h["role"] == "edge"]
    return {"hits": hits, "edges": edges, "behind": behind}


def _path(ctx: _Ctx, parents: dict, end_ip: str, end_port: str,
          toward: Optional[dict] = None) -> list:
    """Core → end hops `{switch_ip, switch_name, port, role, dual_homed,
    uplinks, also_via}`. `uplinks` = every link of the hop towards the core
    (recorded + the walk's map; two or more upstream switches =
    `dual_homed`); `also_via` = the other switches whose port also led down
    to this hop during the walk (both uplinks of a dual-homed switch learned
    the MAC)."""
    chain, seen, cur = [(end_ip, end_port)], {end_ip}, end_ip
    while cur in parents:
        p_ip, p_port = parents[cur]
        if p_ip in seen:
            break
        chain.append((p_ip, p_port))
        seen.add(p_ip)
        cur = p_ip
    chain.reverse()
    cores = set(ctx.core_ips())
    ups = ctx.uplinks_map([ip for ip, _p in chain if ip not in cores])
    out = []
    for ip, port in chain:
        links = ups.get(ip, [])
        also = [{"switch_ip": s, "switch_name": ctx.name(s), "port": str(p)}
                for s, p in (toward or {}).get(ip, []) if (s, p) != parents.get(ip)]
        out.append({"switch_ip": ip, "switch_name": ctx.name(ip), "port": str(port),
                    "role": ctx.role_of(ip), "dual_homed": is_dual_homed(links),
                    "uplinks": links, "also_via": also})
    return out


def _run_single(ctx: _Ctx, mac: str, ip: str, scan_record_id, started: float) -> dict:
    for s in ctx.skipped:
        ctx.log(f"skip {s['ip']}: {s['reason']}")
    if not ctx.targets:
        ctx.log("no switch asset with a credential and a driver")
    cores = [t for t in ctx.targets if ctx.targets[t].get("role") == "core"]
    method, fallback, walk = "walk", "", None
    own = ctx.switch_with_mac(mac)       # a switch's own MAC: the walk ends AT that switch
    if cores:
        ctx.phase(1, "walk")
        walk = _walk(ctx, mac, cores)
        failed_cores = {e["ip"] for e in ctx.errors} & set(cores)
        if not walk["hits"] and len(failed_cores) == len(cores):
            method, fallback = "sweep", "no core switch answered"
        elif not walk["hits"]:
            method, fallback = "sweep", "the MAC is not in the core switches' FDB"
        elif (not walk["edges"] and not walk["behind"] and not walk["firewall"]
              and not (own and own["ip"] in walk["visited"])):
            method = "sweep"
            fallback = "the walk dead-ended" + (f" ({'; '.join(walk['notes'])})" if walk["notes"] else "")
    else:
        method, fallback = "sweep", "no switch has the role core (Switch assets → Suggest roles)"
    if method == "sweep" and ctx.targets:
        ctx.phase(1, "sweep")
        ctx.log(f"sweep fallback: {fallback}")
        res = _sweep(ctx, mac, walk["visited"] if walk else set(), walk["hits"] if walk else [])
        hits, edges, behind = res["hits"], res["edges"], res["behind"]
        parents = walk["parents"] if walk else {}
    elif walk is not None:
        hits, edges, behind, parents = walk["hits"], walk["edges"], walk["behind"], walk["parents"]
    else:
        hits, edges, behind, parents = [], [], [], {}

    edge = edges[0] if len(edges) == 1 else None
    self_switch = ctx.switch_with_mac(mac) if edge is None else None
    toward = walk["toward"] if walk else {}
    path = []
    if edge is not None:
        path = _path(ctx, parents, edge["switch_ip"], edge["port"], toward)
    elif behind:
        path = _path(ctx, parents, behind[0]["switch_ip"], behind[0]["port"], toward)
    elif self_switch and self_switch["ip"] in parents:
        path = _path(ctx, parents, self_switch["ip"], "", toward)
    strategy = "cache" if (ctx.fdb_live == 0 and ctx.fdb_cached > 0) else method
    vendor = ""
    try:
        from webapp.oui_db import lookup_vendor
        vendor = lookup_vendor(mac) or ""
    except Exception:  # noqa: BLE001
        pass
    return {
        "kind": "single", "mac": mac, "ip": ip, "vendor": vendor, "hits": hits, "edge": edge,
        "edge_ambiguous": len(edges) > 1, "edges": edges if len(edges) > 1 else [],
        "behind": behind[0] if (edge is None and not edges and behind) else None,
        "self_switch": self_switch,
        "errors": ctx.errors, "skipped": ctx.skipped, "queried": len(ctx.queried),
        "scan_record_id": scan_record_id, "firewall": firewall_context(ctx.domain_id, mac),
        "path": path, "strategy": strategy, "method": method, "fallback_reason": fallback,
        "cores": [ctx.name(c) for c in cores], "hops": walk["hops"] if walk else 0,
        "notes": walk["notes"] if walk else [], "fdb_live": ctx.fdb_live,
        "fdb_cached": ctx.fdb_cached,
        "cache_age_s": int(max(ctx.cache_ages)) if ctx.cache_ages else None,
        "topology": dict(ctx.loader.stats), "refresh": ctx.refresh, "persisted": 0,
        "elapsed_ms": so.elapsed_ms(started),
    }


def _single_note(report: dict) -> str:
    if report.get("self_switch"):
        return f"the MAC of switch {report['self_switch']['name']} itself"
    if report["edge"]:
        return (f"located by {report['strategy']}" + (f"; {report['edge']['note']}"
                                                      if report["edge"].get("note") else "")
                + vlans_suffix(report["edge"]))
    if report["edge_ambiguous"]:
        return "ambiguous: " + ", ".join(f"{h['switch_name']} {h['port']}" for h in report["edges"][:4])
    if report["behind"]:
        b = report["behind"]
        return f"behind {b['switch_name']} port {b['port']} ({b['neighbor_name']}: {b['reason']})"
    if report["hits"]:
        return "only seen on uplinks / firewall ports"
    return "not in any FDB"


def start_locate(*, domain, mac: str, ip: str = "", user_email: str,
                 scan_record_id: Optional[int] = None, refresh: bool = False,
                 back: Optional[dict] = None) -> str:
    """Spawn the locate job for `domain`. Returns the job id. Raises
    ValueError for a MAC that does not normalise. `refresh=True` ignores
    cached FDB answers and topology and re-asks the switches. `back` —
    `{"kind": "scope"|"leases"|"fdb", "id": int}`, already validated by the
    caller — is kept with the job so the result page can offer a way back
    to where the Locate was started (re-validated when rendered)."""
    mac_n = normalise_mac(mac)
    if not mac_n:
        raise ValueError(f"not a MAC address: {mac!r}")
    ip = str(ip or "").strip()
    domain_id = domain.id
    label = getattr(domain, "display_name", None) or getattr(domain, "slug", "") or f"#{domain_id}"
    job_id = scan_jobs.register_job(
        feature=AUDIT_FEATURE, user_email=user_email, total=1,
        extra={"domain_id": domain_id, "domain_label": label, "mac": mac_n, "ip": ip,
               "scan_record_id": scan_record_id, "kind": "single", "phase": 1,
               "phase_label": "walk", "refresh": bool(refresh),
               "back": dict(back) if back else None})
    app = current_app._get_current_object()

    def _runner(_job_id: str) -> None:
        started = time.monotonic()
        with app.app_context():
            from shared.db import db
            from shared.logging import audit
            from webapp.models import Domain

            d = db.session.get(Domain, domain_id)
            if d is None:
                scan_jobs.mark_failed(_job_id, f"Domain #{domain_id} no longer exists")
                return
            ctx = _Ctx(app, _job_id, d, user_email, refresh)
            report = _run_single(ctx, mac_n, ip, scan_record_id, started)
            if scan_record_id:
                _rec, rows = _scan_rows_for(domain_id, scan_record_id)
                rows = [r for r in rows if normalise_mac(r.mac) == mac_n]
                if ip and any(r.ip == ip for r in rows):
                    rows = [r for r in rows if r.ip == ip]
                now = _utcnow()
                for r in rows:
                    apply_location(r, report["edge"], _single_note(report), now)
                if rows:
                    db.session.commit()
                report["persisted"] = len(rows)
            edge = report["edge"]
            audit(AUDIT_FEATURE, "locate", target=mac_n,
                  detail=("hits=%d edge=%s errors=%d queried=%d skipped=%d %dms strategy=%s "
                          "fdb_live=%d fdb_cached=%d hops=%d" % (
                              len(report["hits"]), f"{edge['switch_ip']} {edge['port']}" if edge else "-",
                              len(report["errors"]), report["queried"], len(report["skipped"]),
                              report["elapsed_ms"], report["strategy"], report["fdb_live"],
                              report["fdb_cached"], report["hops"]))[:480],
                  status="warning" if report["errors"] else "ok", user_email=user_email,
                  domain_id=domain_id, source_correlation_id=_job_id)
            scan_jobs.mark_done(_job_id, report)

    scan_jobs.spawn_runner(job_id, _runner)
    log.info("locate_host: job %s started for %s in %s", job_id, mac_n, label)
    return job_id


# ── Locate all hosts of a scan ───────────────────────────────────────────

def _run_bulk(ctx: _Ctx, scan_record_id: int, started: float) -> dict:
    from shared.db import db

    _rec, rows = _scan_rows_for(ctx.domain_id, scan_record_id)
    wanted = defaultdict(list)
    for r in rows:
        m = normalise_mac(r.mac)
        if m:
            wanted[m].append({"id": r.id, "ip": r.ip, "hostname": r.hostname or ""})
    for s in ctx.skipped:
        ctx.log(f"skip {s['ip']}: {s['reason']}")
    targets = ctx.targets
    ctx.add_total(2 * len(targets) + 1)

    # 1. FDB snapshot of every queryable switch (through the cache).
    ctx.phase("fdb", f"FDB snapshots of {len(targets)} switch(es)")
    snaps = {}

    def snapshot(ip):
        return so.switch_fdb(ctx.domain_ref, targets[ip], refresh=ctx.refresh,
                             user_email=ctx.user_email, correlation_id=ctx.job_id)

    for ip, res, exc in so.run_parallel(ctx.app, list(targets), snapshot, on_done=ctx.step):
        ctx.queried.add(ip)
        if exc is not None:
            ctx.error(ip, getattr(exc, "stage", "") or getattr(exc, "kind", "") or "fdb",
                      getattr(exc, "reason", None) or str(exc))
            continue
        snap, cv = res
        snaps[ip] = snap
        if cv.served_from_cache:
            ctx.fdb_cached += 1
            ctx.cache_ages.append(cv.age_seconds)
        else:
            ctx.fdb_live += 1
    ctx.log(f"FDB: {len(snaps)} snapshot(s) ({ctx.fdb_cached} cached, {ctx.fdb_live} live), "
            f"{len(ctx.errors)} error(s)")

    # 2. Topology for the switches that answered.
    ctx.phase("topology", "topology")
    ctx.loader.ensure_all(ctx.app, list(snaps), on_done=ctx.step)
    ctx.step()

    # 3. Resolve every MAC in memory.
    hits_by_mac = defaultdict(list)
    for ip, snap in snaps.items():
        for row in snap.get("rows") or []:
            if row.get("mac") in wanted:
                for hh in so.fdb_hits([row], row["mac"]):
                    hits_by_mac[row["mac"]].append(ctx.hit(ip, hh))
    edges_by_mac = {}
    for mac in list(hits_by_mac):
        hits_by_mac[mac] = hs = merge_port_hits(hits_by_mac[mac])
        for h in hs:
            ctx.classify_topology(h)
        edges_by_mac[mac] = [h for h in hs if h["role"] == "edge"]

    # 4. Port detail + PoE for the distinct edge ports — batched per switch
    #    (as many ports per SSH session as fit in BULK_MAX_COMMANDS).
    ports_by_switch = defaultdict(set)
    for es in edges_by_mac.values():
        for h in es:
            ports_by_switch[h["switch_ip"]].add(h["port"])
    ctx.add_total(len(ports_by_switch))
    ctx.phase("port", f"port detail on {len(ports_by_switch)} switch(es)")
    details = {}
    sessions = []

    def _port_key(p):
        return ([int(x) if x.isdigit() else 0 for x in re.split(r"[:/]", re.sub(r"^[A-Za-z\-]+", "", str(p)))],
                str(p))

    def batch(ip):
        ports = sorted(ports_by_switch[ip], key=_port_key)
        return so.switch_port_details(ctx.domain_ref, targets[ip], ports, poe=True,
                                      user_email=ctx.user_email, correlation_id=ctx.job_id,
                                      max_commands=BULK_MAX_COMMANDS)

    for ip, res, exc in so.run_parallel(ctx.app, list(ports_by_switch), batch, on_done=ctx.step):
        if exc is not None:
            ctx.error(ip, "port detail", getattr(exc, "reason", None) or str(exc))
            continue
        res, n = res
        sessions.append(n)
        for p, d in res.items():
            details[(ip, p)] = d
    for mac, es in edges_by_mac.items():
        keep = []
        for h in es:
            d = details.get((h["switch_ip"], h["port"])) or {}
            h["port_detail"], h["poe"] = d.get("port_detail"), d.get("poe")
            if (h.get("port_detail") or {}).get("lag_role"):
                ctx.reclassify(h, mac)       # a LAG member with a switch behind → uplink
            if h["role"] == "edge":
                keep.append(h)
        edges_by_mac[mac] = keep

    # 5. Outcomes, persisted on the scan's host rows.
    now = _utcnow()
    counts = {"resolved": 0, "ambiguous": 0, "uplink_only": 0, "not_found": 0, "switch_macs": 0}
    out_rows = []
    outcome = {}
    for mac, hosts in wanted.items():
        hs, es = hits_by_mac.get(mac, []), edges_by_mac.get(mac, [])
        edge = es[0] if len(es) == 1 else None
        if edge is not None:
            counts["resolved"] += 1
            note = ("located by Locate all" + (" (cached FDB)" if snaps and ctx.fdb_live == 0 else "")
                    + vlans_suffix(edge))
        elif es:
            counts["ambiguous"] += 1
            note = "ambiguous: " + ", ".join(f"{h['switch_name']} {h['port']}" for h in es[:4])
        elif ctx.switch_with_mac(mac):
            counts["switch_macs"] += 1
            note = f"the MAC of switch {ctx.switch_with_mac(mac)['name']} itself"
        elif hs:
            counts["uplink_only"] += 1
            note = "only seen on uplinks / firewall ports"
        else:
            counts["not_found"] += 1
            note = "not in any FDB"
        outcome[mac] = (edge, note)
        out_rows.append({"mac": mac, "ips": [h["ip"] for h in hosts],
                         "hostnames": [h["hostname"] for h in hosts if h["hostname"]],
                         "switch_ip": edge["switch_ip"] if edge else "",
                         "switch_name": edge["switch_name"] if edge else "",
                         "port": edge["port"] if edge else "",
                         "vlan": vlan_text(edge["vlan_id"], edge["vlan_name"]) if edge else "",
                         "poe_state": ((edge or {}).get("poe") or {}).get("state") or "",
                         "poe_power_w": ((edge or {}).get("poe") or {}).get("power_w"),
                         "note": note, "hits": len(hs)})
    # Re-read the rows after the long network phases, then write once.
    _rec, rows = _scan_rows_for(ctx.domain_id, scan_record_id)
    written = 0
    for r in rows:
        m = normalise_mac(r.mac)
        if m in outcome:
            apply_location(r, outcome[m][0], outcome[m][1], now)
            written += 1
    db.session.commit()
    return dict(counts, kind="bulk", scan_record_id=scan_record_id, hosts=len(rows),
                macs=len(wanted), persisted=written, switches=len(targets),
                switches_answered=len(snaps), fdb_live=ctx.fdb_live, fdb_cached=ctx.fdb_cached,
                cache_age_s=int(max(ctx.cache_ages)) if ctx.cache_ages else None,
                phase2_switches=len(ports_by_switch), phase2_sessions=sum(sessions),
                phase2_ports=sum(len(v) for v in ports_by_switch.values()),
                errors=ctx.errors, skipped=ctx.skipped, rows=out_rows,
                topology=dict(ctx.loader.stats), refresh=ctx.refresh,
                elapsed_ms=so.elapsed_ms(started))


def start_locate_bulk(*, domain, scan_record_id: int, user_email: str,
                      refresh: bool = False) -> str:
    """Spawn "Locate all" for one scan record of `domain`. Raises
    ValueError when the scan is not this Domain's or has no host with a
    MAC."""
    rec, rows = _scan_rows_for(domain.id, scan_record_id)
    if rec is None:
        raise ValueError("scan not found in the active Domain")
    macs = {normalise_mac(r.mac) for r in rows} - {None}
    if not macs:
        raise ValueError("this scan has no host with a MAC address (ARP reply) to locate")
    domain_id = domain.id
    label = getattr(domain, "display_name", None) or getattr(domain, "slug", "") or f"#{domain_id}"
    job_id = scan_jobs.register_job(
        feature=AUDIT_FEATURE, user_email=user_email, total=1,
        extra={"domain_id": domain_id, "domain_label": label, "mac": "", "ip": "",
               "scan_record_id": rec.id, "kind": "bulk", "phase": "fdb",
               "phase_label": "FDB snapshots", "macs": len(macs), "refresh": bool(refresh)})
    app = current_app._get_current_object()
    rec_id = rec.id

    def _runner(_job_id: str) -> None:
        started = time.monotonic()
        with app.app_context():
            from shared.db import db
            from shared.logging import audit
            from webapp.models import Domain

            d = db.session.get(Domain, domain_id)
            if d is None:
                scan_jobs.mark_failed(_job_id, f"Domain #{domain_id} no longer exists")
                return
            ctx = _Ctx(app, _job_id, d, user_email, refresh)
            report = _run_bulk(ctx, rec_id, started)
            audit(AUDIT_FEATURE, "locate.bulk", target=f"scan #{rec_id}",
                  detail=("macs=%(macs)d resolved=%(resolved)d ambiguous=%(ambiguous)d "
                          "uplink_only=%(uplink_only)d not_found=%(not_found)d switch_macs=%(switch_macs)d "
                          "switches=%(switches_answered)d/%(switches)d fdb_live=%(fdb_live)d "
                          "fdb_cached=%(fdb_cached)d port_sessions=%(phase2_sessions)d "
                          "%(elapsed_ms)dms" % report + f" errors={len(report['errors'])}")[:480],
                  status="warning" if report["errors"] else "ok", user_email=user_email,
                  domain_id=domain_id, source_correlation_id=_job_id)
            scan_jobs.mark_done(_job_id, report)

    scan_jobs.spawn_runner(job_id, _runner)
    log.info("locate_host: bulk job %s started for scan #%s (%d MACs) in %s",
             job_id, rec_id, len(macs), label)
    return job_id


get_status = scan_jobs.get_status
consume_report = scan_jobs.consume_report
