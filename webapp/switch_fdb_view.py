"""
FlexEdgeAdmin — the MAC table (FDB) of one switch asset: "which hosts are
connected to the ports of this switch" (page `/switches/assets/<id>/fdb`).

Pure presentation over the switch platform layer — nothing here touches a
driver, names a CLI command or opens a session:

  * the table itself is `switch_objects.switch_fdb` (section `switch.fdb`,
    Live TTL, the contract's normalised FDB rows `{mac, port, ports,
    vlan_id, vlan_name, is_static}`), so it works unchanged for every
    vendor with a contract driver;
  * the role of each port (edge / uplink / firewall, plus a LAG badge) comes
    from the topology that is already available, loaded for THIS switch
    only: `switch_topology.TopologyLoader.ensure(ip)` (NetSight ports, else
    the switch's own LLDP / CDP neighbours — both cached), links other
    switches' cached adjacency names on this switch (peeked, never
    fetched), `switch_port_links` (firewall ports) and the upstream links
    the last Suggest roles recorded (labelled as such);
  * what FlexEdge already knows about each MAC in the Domain — the most
    recent engine-scan host (IP / hostname) and DHCP reservations — read
    in a few batched, Domain-scoped queries. No device round-trip.

Hosts vs transit: an *edge* port has no switch behind it — the MACs there
are hosts plugged into this switch. Uplink / firewall ports carry everything
learned through them. When no neighbour data exists for the switch at all,
the roles cannot be told apart and the page says so (and shows every row).
"""

import logging
import re
import time
from typing import Optional

from shared.smc_cache import peek_cached
from shared.switch_drivers import normalise_mac
from webapp import switch_objects as so

log = logging.getLogger(__name__)

AUDIT_FEATURE = "switches"
MAX_ROWS = 5000
_IN_CHUNK = 500
ROLES = ("edge", "uplink", "firewall")


# ── Pure helpers ─────────────────────────────────────────────────────────

def port_sort_key(port) -> str:
    """A text key that sorts port names naturally — `2` before `10`, `1:2`
    before `1:10`, `Gi1/0/2` before `Gi1/0/10` — and groups an interface
    type together (`Fa0/x`, then `Gi…`, then `Po…`). Plain string
    comparison, so it can ride in `data-sort-value` too."""
    s = str(port or "").strip()
    if not s:
        return ""
    m = re.match(r"^([A-Za-z][A-Za-z\-]*)", s)
    prefix = m.group(1).lower() if m else ""
    rest = s[len(m.group(1)):] if m else s
    parts = []
    for tok in re.split(r"[:/.]", rest):
        parts.append(f"{int(tok):06d}" if tok.isdigit() else (tok.lower() or "~"))
    return f"{prefix}|" + ".".join(parts)


def _mac_hex(value) -> str:
    return re.sub(r"[^0-9a-f]", "", str(value or "").lower())


def _vendor(mac: str) -> str:
    try:
        from webapp.oui_db import lookup_vendor
        return lookup_vendor(mac) or ""
    except Exception:  # noqa: BLE001 — a vendor name is decoration
        return ""


def fdb_access(domain_id: int, asset) -> dict:
    """Whether the MAC table of `asset` can be read: ``{"ok": bool,
    "reason": str}`` — the reason `switch_targets` gives for skipping it
    (no credential / no driver / unpinned key / not approved), or that it
    is inactive."""
    if asset is None:
        return {"ok": False, "reason": "not a switch asset of this Domain"}
    if not asset.is_active:
        return {"ok": False, "reason": "the switch is inactive"}
    targets, skipped, _assets = so.switch_targets(domain_id)
    if asset.ip in targets:
        return {"ok": True, "reason": ""}
    reason = next((s["reason"] for s in skipped if s["ip"] == asset.ip), "may not be contacted")
    return {"ok": False, "reason": reason}


# ── Enrichment (Domain-scoped, batched) ──────────────────────────────────

def _chunks(items, n=_IN_CHUNK):
    items = list(items)
    for i in range(0, len(items), n):
        yield items[i:i + n]


def known_hosts(domain_id: int, macs) -> dict:
    """`{mac: {"ip", "hostname", "scan_id", "scan_at", "reservations":
    [{"id", "name", "ip", "scope_id", "scope"}]}}` for the MACs FlexEdge has
    seen in the Domain: the most recent engine-scan host and every DHCP
    reservation. A few queries in total (MACs in chunks), never one per row."""
    from sqlalchemy import func
    from webapp.models import DhcpReservation, DhcpScope, EngineScanHost, EngineScanRecord

    macs = sorted({m for m in (normalise_mac(x) for x in macs or []) if m})
    out = {}
    if not macs:
        return out
    for chunk in _chunks(macs):
        rows = (EngineScanHost.query
                .join(EngineScanRecord, EngineScanHost.scan_id == EngineScanRecord.id)
                .filter(EngineScanRecord.domain_id == domain_id,
                        func.lower(EngineScanHost.mac).in_(chunk))
                .with_entities(EngineScanHost.mac, EngineScanHost.ip, EngineScanHost.hostname,
                               EngineScanHost.scan_id, EngineScanRecord.started_at)
                .order_by(EngineScanRecord.started_at.desc(), EngineScanHost.id.desc())
                .all())
        for mac, ip, hostname, scan_id, started_at in rows:
            m = normalise_mac(mac)
            if m and m not in out:
                out[m] = {"ip": ip or "", "hostname": hostname or "", "scan_id": scan_id,
                          "scan_at": started_at, "reservations": []}
        res = (DhcpReservation.query
               .join(DhcpScope, DhcpReservation.scope_id == DhcpScope.id)
               .filter(DhcpScope.domain_id == domain_id,
                       func.lower(DhcpReservation.mac_address).in_(chunk))
               .with_entities(DhcpReservation.id, DhcpReservation.mac_address,
                              DhcpReservation.smc_host_name, DhcpReservation.ip_address,
                              DhcpReservation.scope_id, DhcpScope.subnet_cidr, DhcpScope.engine_name)
               .order_by(DhcpReservation.id)
               .all())
        for rid, mac, name, ip, scope_id, subnet, engine in res:
            m = normalise_mac(mac)
            if not m:
                continue
            entry = out.setdefault(m, {"ip": "", "hostname": "", "scan_id": None, "scan_at": None,
                                       "reservations": []})
            entry["reservations"].append({"id": rid, "name": name or "", "ip": ip or "",
                                          "scope_id": scope_id, "scope": f"{engine} {subnet}".strip()})
    return out


# ── Port roles (topology of THIS switch) ─────────────────────────────────

class PortRoles:
    """Role of every port of one switch, from what is already known."""

    def __init__(self, ip: str, os_family: str):
        self.ip = ip
        self.os_family = os_family
        self.topo = None
        self.source = "none"           # netsight | lldp | cdp | cdp+lldp | none
        self.error = ""
        self.firewall = {}             # canon port -> "engine node n if X"
        self.recorded = {}             # canon port -> switch name (last Suggest roles)
        self.unknown_switch = {}       # canon port -> neighbour name (SSH payload, not in inventory)
        self.name_of = lambda ip_: ip_

    @property
    def known(self) -> bool:
        """True when at least one switch / firewall link of this switch is
        known — otherwise every port would read "edge" and the roles say
        nothing."""
        if self.firewall or self.recorded or self.unknown_switch:
            return True
        return bool(self.topo is not None and self.topo.switch_ports(self.ip))

    def classify(self, port) -> dict:
        """``{"role": edge|uplink|firewall, "lag": [ports] | [], "next":
        {"ip", "name", "port", "unknown", "recorded"} | None}``."""
        cp = so.canon_port(port)
        lag = []
        if self.topo is not None:
            group = self.topo.lag_group(self.ip, cp)
            if len(group) > 1:
                lag = group
        if not lag and so.is_lag_port(self.os_family, port):
            lag = [cp]
        if cp in self.firewall:
            return {"role": "firewall", "lag": lag, "next": None, "firewall": self.firewall[cp]}
        nb = self.topo.neighbor(self.ip, cp) if self.topo is not None else None
        if nb:
            return {"role": "uplink", "lag": lag, "firewall": "",
                    "next": {"ip": nb["ip"], "name": self.name_of(nb["ip"]), "port": nb.get("port") or "",
                             "unknown": False, "recorded": False}}
        if cp in self.unknown_switch:
            return {"role": "uplink", "lag": lag, "firewall": "",
                    "next": {"ip": "", "name": self.unknown_switch[cp], "port": "", "unknown": True,
                             "recorded": False}}
        if cp in self.recorded:
            ip_, name = self.recorded[cp]
            return {"role": "uplink", "lag": lag, "firewall": "",
                    "next": {"ip": ip_, "name": name, "port": "", "unknown": False, "recorded": True}}
        return {"role": "edge", "lag": lag, "next": None, "firewall": ""}


def port_roles(domain, asset, targets: dict, assets: list, *, user_email: str = "") -> PortRoles:
    """Load this switch's adjacency (cached NetSight ports / switch
    neighbours — one switch only), fold in the links other switches'
    ALREADY CACHED adjacency names on it, the firewall-linked ports and the
    recorded upstream links. Never raises: a failure leaves roles unknown."""
    from webapp.models import SwitchPortLink
    from webapp.switch_topology import (
        TopologyLoader, apply_links, links_from_netsight, links_from_neighbors,
    )

    pr = PortRoles(asset.ip, asset.os_family)
    for link in SwitchPortLink.query.filter_by(domain_id=domain.id, switch_ip=asset.ip).all():
        pr.firewall[so.canon_port(link.port_name)] = (
            f"{link.engine_name} node {link.node_index} interface {link.interface_id} ({link.source})")
    names = {a["ip"]: a.get("name") or a["ip"] for a in assets or []}
    for a in assets or []:
        for u in a.get("uplinks") or []:
            if not isinstance(u, dict):
                continue
            if a["ip"] == asset.ip and u.get("ip") and u.get("port"):
                pr.recorded[so.canon_port(u["port"])] = (u["ip"], names.get(u["ip"], u["ip"]))
            elif u.get("ip") == asset.ip and u.get("neighbor_port"):
                pr.recorded[so.canon_port(u["neighbor_port"])] = (a["ip"], names.get(a["ip"], a["ip"]))
    try:
        loader = TopologyLoader(domain, targets, assets, user_email=user_email)
        pr.source = loader.ensure(asset.ip)
        pr.error = loader.topo.load_errors.get(asset.ip, "")
        # Other switches' adjacency, only where it is cached already: a link
        # they report towards this switch (one-way LLDP, NetSight rows that
        # name only the upstream side).
        # (single-threaded here: the loader is ours alone)
        for other in sorted(loader.ns_ips - {asset.ip}):
            cv = peek_cached("netsight.ports", (domain.id, other))
            if cv is not None and cv.data:
                links, _lag = links_from_netsight(other, cv.data, loader.identity)
                apply_links(loader.topo, other, [ln for ln in links if ln[1] == asset.ip], {}, "netsight")
        for other in sorted(set(targets) - {asset.ip}):
            payload = so.neighbors_cached(domain.id, other)
            if payload:
                links, _lag = links_from_neighbors(other, payload, loader.identity)
                apply_links(loader.topo, other, [ln for ln in links if ln[1] == asset.ip], {}, "lldp")
        own = so.neighbors_cached(domain.id, asset.ip)
        if own:
            loader.topo.add_lag(asset.ip, own.get("lags") or {})
            for nb in own.get("neighbors") or []:
                lp = so.canon_port(nb.get("local_port") or "")
                if (lp and nb.get("is_switch") is True and nb.get("mgmt_addresses")
                        and loader.topo.neighbor(asset.ip, lp) is None):
                    pr.unknown_switch[lp] = (nb.get("system_name") or nb.get("chassis_id")
                                             or (nb.get("mgmt_addresses") or ["?"])[0])
        pr.topo = loader.topo
        pr.name_of = loader.name_of
    except Exception as exc:  # noqa: BLE001 — roles are an aid, never a 500
        log.exception("fdb view: topology for %s failed", asset.ip)
        pr.error = str(exc)[:300]
    return pr


# ── The page model ───────────────────────────────────────────────────────

def _matches(row: dict, *, port: str, vlan: str, q: str) -> bool:
    if port and so.canon_port(row["port"]) != so.canon_port(port):
        return False
    if vlan:
        if vlan.isdigit():
            if str(row.get("vlan_id") or "") != vlan:
                return False
        elif vlan.lower() != str(row.get("vlan_name") or "").lower():
            return False
    if q:
        ql = q.lower()
        hexq = _mac_hex(q)
        known = row.get("known") or {}
        hay = " ".join([row.get("vendor") or "", known.get("ip") or "", known.get("hostname") or ""]
                       + [r["name"] + " " + r["ip"] for r in known.get("reservations") or []]).lower()
        if not ((len(hexq) >= 2 and hexq in _mac_hex(row["mac"])) or ql in hay or ql in row["mac"]):
            return False
    return True


def build(domain, asset, *, refresh: bool = False, user_email: str = "", port: str = "",
          vlan: str = "", q: str = "", max_rows: Optional[int] = None) -> dict:
    """Everything the MAC-table page renders. Never raises for a switch
    problem: `error` carries it (and nothing is cached on failure).
    `max_rows` defaults to MAX_ROWS (read at call time)."""
    from shared.logging import audit

    max_rows = MAX_ROWS if max_rows is None else max_rows
    started = time.monotonic()
    view = {"asset": asset, "ok": False, "reason": "", "error": None, "cache": None,
            "rows": [], "total": 0, "fdb_total": None, "aging_s": None, "counts": {},
            "roles_known": False, "topology_source": "none", "topology_error": "",
            "ports": [], "shown": 0, "truncated": False, "filters": {"port": port, "vlan": vlan, "q": q},
            "elapsed_ms": 0}
    targets, skipped, assets = so.switch_targets(domain.id)
    target = targets.get(asset.ip) if asset.is_active else None
    if target is None:
        view["reason"] = ("the switch is inactive" if not asset.is_active else
                          next((s["reason"] for s in skipped if s["ip"] == asset.ip), "may not be contacted"))
        return view
    view["ok"] = True
    try:
        payload, cv = so.switch_fdb(so.domain_ref_of(domain), target, refresh=refresh,
                                    user_email=user_email)
    except so.SwitchUnavailable as exc:
        view["error"] = {"kind": exc.kind, "reason": exc.reason or str(exc),
                         "stage": getattr(exc, "stage", "") or ""}
        return view
    except so.UnknownDriver as exc:
        view["error"] = {"kind": "refused", "reason": str(exc), "stage": ""}
        return view
    except Exception as exc:  # noqa: BLE001 — never a 500 on an inquiry page
        log.exception("fdb view: %s failed", asset.ip)
        view["error"] = {"kind": "failed", "reason": str(exc)[:300], "stage": ""}
        return view
    view["cache"] = cv
    fdb_rows = (payload or {}).get("rows") or []
    view["fdb_total"] = (payload or {}).get("total")
    view["aging_s"] = (payload or {}).get("aging_s")

    roles = port_roles(domain, asset, targets, assets, user_email=user_email)
    view["roles_known"] = roles.known
    view["topology_source"] = roles.source
    view["topology_error"] = roles.error

    known = known_hosts(domain.id, [r.get("mac") for r in fdb_rows])
    role_cache, rows = {}, []
    fam = asset.os_family
    for r in fdb_rows:
        mac = normalise_mac(r.get("mac")) or str(r.get("mac") or "")
        ports = r.get("ports") or ([r["port"]] if r.get("port") else [""])
        for p in ports:
            disp = so.canon_port(p, fam) if p else ""
            if disp not in role_cache:
                role_cache[disp] = roles.classify(disp) if disp else {"role": "edge", "lag": [],
                                                                       "next": None, "firewall": ""}
            info = role_cache[disp]
            rows.append({"mac": mac, "port": disp, "port_key": port_sort_key(disp),
                         "vlan_id": r.get("vlan_id"), "vlan_name": r.get("vlan_name") or "",
                         "is_static": bool(r.get("is_static")), "vendor": _vendor(mac),
                         "role": info["role"], "lag": info["lag"], "next": info["next"],
                         "firewall": info["firewall"], "known": known.get(mac)})
    view["total"] = len(rows)
    rows = [row for row in rows if _matches(row, port=port, vlan=vlan, q=q)]

    counts = {"all": len(rows), "edge": 0, "uplink": 0, "firewall": 0}
    per_port = {}
    for row in rows:
        counts[row["role"]] = counts.get(row["role"], 0) + 1
        pp = per_port.setdefault(row["port"], {"port": row["port"], "count": 0, "role": row["role"],
                                               "lag": row["lag"], "next": row["next"]})
        pp["count"] += 1
    view["counts"] = counts
    view["ports"] = sorted(per_port.values(), key=lambda x: port_sort_key(x["port"]))

    def _order(row):
        return (row["port_key"], row["vlan_id"] or 0, row["mac"])

    rows.sort(key=_order)
    if len(rows) > max_rows:
        # Hosts first: every edge row fits before any transit row is kept.
        edge = [row for row in rows if row["role"] == "edge"]
        rest = [row for row in rows if row["role"] != "edge"]
        rows = sorted((edge + rest)[:max_rows], key=_order)
        view["truncated"] = True
    view["rows"] = rows
    view["shown"] = len(rows)
    view["elapsed_ms"] = so.elapsed_ms(started)
    if not cv.served_from_cache:
        try:
            audit(AUDIT_FEATURE, "fdb.view", target=asset.ip,
                  detail=(f"rows={view['total']} edge={counts['edge']} shown={view['shown']} "
                          f"cached=0 topology={roles.source} {view['elapsed_ms']}ms")[:480],
                  user_email=user_email or None, domain_id=domain.id)
        except Exception:  # noqa: BLE001 — logging never breaks a read
            pass
    return view


def default_filter(view: dict) -> str:
    """`edge` when the roles are known (hosts on this switch), else `all`."""
    return "edge" if view.get("roles_known") else "all"


def nav_for_ip(domain_id: int, ip: str) -> Optional[dict]:
    """For the NetSight switch page: ``{"asset_id", "ok", "reason"}`` of the
    Domain's switch asset with `ip`, or None when there is none."""
    from webapp.models import SwitchAsset
    asset = SwitchAsset.query.filter_by(domain_id=domain_id, ip=ip).first()
    if asset is None:
        return None
    return dict(fdb_access(domain_id, asset), asset_id=asset.id)
