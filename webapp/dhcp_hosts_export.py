"""DHCP Scopes → "Export devices": one Excel workbook for the selected
interfaces — a summary sheet + one sheet per interface listing every device
FlexEdge knows there.

Per interface, four sources are merged by IP address:

  lease         dhcpd.leases, read from the cluster nodes over SSH (the same
                120 s cache the leases viewer uses) — tracked scopes on an
                engine with verified credentials only
  reservation   the scope's DhcpReservation rows
  subnet scan   the scope's LAST subnet scan (`dhcp_scan_hosts`, written
                when the leases viewer consumes a scan — `store_scan`)
  engine scan   Engines → Tools → Scan history of that engine + interface
                (latest sighting per IP)

Nothing here scans the network: an interface that was never scanned lists
its leases and reservations only, and the summary sheet says so. One
failing source never drops the others — the reason goes in the Notes column.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timezone

from shared.db import db
from shared.xlsx_writer import Sheet, build_workbook, safe_sheet_name

log = logging.getLogger(__name__)

MAX_INTERFACES = 200          # sheets per workbook


# ── Persisting a subnet scan ────────────────────────────────────────────

def store_scan(scope, report):
    """Remember what a subnet scan found on ``scope`` (responders only).

    The rows of every IP the scan PROBED are replaced — a partial scan
    (pool only, custom range) leaves the rest of the subnet as it was.
    Best effort: never raises (the leases page must still render).
    Returns the number of hosts stored, or None when storing failed.
    """
    from webapp.models import DhcpScanHost
    try:
        probed = list((report.results or {}).keys())
        when = report.finished_at or report.started_at or datetime.now(timezone.utc)
        for i in range(0, len(probed), 500):
            (DhcpScanHost.query
             .filter(DhcpScanHost.scope_id == scope.id,
                     DhcpScanHost.ip.in_(probed[i:i + 500]))
             .delete(synchronize_session=False))
        n = 0
        for ip, hit in (report.results or {}).items():
            if not (hit.icmp_reply or hit.arp_reply):
                continue
            db.session.add(DhcpScanHost(scope_id=scope.id, ip=ip, mac=hit.mac or "",
                                        icmp_reply=bool(hit.icmp_reply),
                                        arp_reply=bool(hit.arp_reply), scanned_at=when))
            n += 1
        db.session.commit()
        return n
    except Exception:                                         # noqa: BLE001
        db.session.rollback()
        log.exception("could not store the subnet scan of scope %s", getattr(scope, "id", "?"))
        return None


# ── Reading the sources ─────────────────────────────────────────────────

def read_engine_leases(domain_id: int, engine_name: str, *, refresh: bool = False):
    """Merged leases of one engine (every scope — the file is per engine).

    Returns ``(rows, errors)``; rows are `merge_cluster_leases` dicts. Uses
    the leases viewer's cache section, so a recent page view costs no SSH.
    """
    from concurrent.futures import ThreadPoolExecutor
    from shared.smc_cache import cache_get_or_fetch
    from webapp.dhcp_leases import merge_cluster_leases, parse_dhcpd_leases
    from webapp.models import DhcpEngineCredential
    from webapp import dhcp_manager as dm

    creds = (DhcpEngineCredential.query
             .filter_by(domain_id=domain_id, engine_name=engine_name)
             .order_by(DhcpEngineCredential.node_index).all())
    if not creds:
        return [], ["no SSH credentials enrolled"]
    # Plain values only cross into the worker threads (no ORM rows).
    jobs = [(c.node_index, dm._cred_to_target(c), dm._cred_to_payload(c)) for c in creds]

    def fetch(job):
        node_index, target, payload = job

        def _fetcher():
            raw = dm.ssh_get_file(target, payload, dm.LEASE_FILE)
            return parse_dhcpd_leases(raw.decode(errors="replace"))
        return cache_get_or_fetch(section="dhcp.leases",
                                  key_parts=(domain_id, engine_name, node_index),
                                  fetcher=_fetcher, ttl=120, refresh=refresh)

    per_node, errors = {}, []
    with ThreadPoolExecutor(max_workers=min(8, len(jobs)),
                            thread_name_prefix="dhcp-export") as pool:
        futures = [(job[0], pool.submit(fetch, job)) for job in jobs]
        for node_index, fut in futures:
            try:
                per_node[node_index] = fut.result().data
            except Exception as exc:                          # noqa: BLE001
                errors.append(f"node {node_index}: {exc}")
    return (merge_cluster_leases(per_node) if per_node else []), errors


def _ip_key(ip: str):
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def _in_net(ip: str, network) -> bool:
    if network is None:
        return True
    try:
        return ipaddress.ip_address(ip) in network
    except ValueError:
        return False


def _vendor(mac: str) -> str:
    if not mac:
        return ""
    try:
        from webapp.oui_db import lookup_vendor
        return lookup_vendor(mac) or ""
    except Exception:                                         # noqa: BLE001
        return ""


# ── One interface ───────────────────────────────────────────────────────

DEVICE_HEADER = [
    "IP", "MAC", "Vendor", "Hostname", "Sources",
    "Lease state", "Lease starts", "Lease ends", "Seen on nodes",
    "Reservation", "Reserved IP", "Reservation status", "Reservation matches lease",
    "Subnet scan", "Subnet scan ICMP", "Subnet scan ARP", "Subnet scan at",
    "Engine scan ICMP", "Engine scan ARP", "Open ports", "Engine scan last seen",
    "Engine scans seen in",
    "Switch", "Switch IP", "Switch port", "VLAN", "PoE", "PoE W", "Located at",
    "Locate note",
]

SUMMARY_HEADER = [
    "Engine", "Interface", "Name", "Subnet", "Gateway", "Pool start", "Pool end",
    "DHCP", "Last synced from SMC", "Devices", "Active leases", "Reservations",
    "Subnet scan hosts", "Last subnet scan", "Engine scan hosts", "Last engine scan",
    "Sheet", "Notes",
]


def _device(devices: dict, ip: str) -> dict:
    d = devices.get(ip)
    if d is None:
        d = devices[ip] = {"ip": ip, "sources": []}
    return d


def _mark(d: dict, source: str) -> None:
    if source not in d["sources"]:
        d["sources"].append(source)


def interface_devices(domain, item: dict, *, leases, lease_errors, creds_ok: bool) -> dict:
    """Merge the four sources of one interface. ``item`` =
    ``{engine_name, interface_id, scope (DhcpScope | None), label, subnets,
    dhcp}``; ``leases`` = the engine's merged leases (or None = not read)."""
    from webapp.dhcp_subnet_scan import classify
    from webapp.models import DhcpReservation, DhcpScanHost
    from webapp.scan_history import service as scan_service

    scope = item.get("scope")
    devices: dict = {}
    notes: list = []
    stats = {"active_leases": 0, "reservations": 0, "subnet_scan_hosts": 0,
             "last_subnet_scan": None, "engine_scan_hosts": 0, "last_engine_scan": None}

    network = None
    cidr = (scope.subnet_cidr if scope is not None else "") or ""
    if cidr:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            notes.append(f"subnet {cidr!r} is not parseable — leases of the whole engine listed")

    # 1) leases
    if scope is None:
        pass
    elif not creds_ok:
        notes.append("leases not read: the engine has no fully-verified SSH credentials")
    elif leases is None:
        notes.append("leases not read" + (": " + "; ".join(lease_errors) if lease_errors else ""))
    else:
        for row in leases:
            ip = row.get("ip") or ""
            if not ip or not _in_net(ip, network):
                continue
            d = _device(devices, ip)
            _mark(d, "lease")
            d.update(mac=row.get("mac") or d.get("mac", ""),
                     hostname=row.get("client_hostname") or d.get("hostname", ""),
                     lease_state=row.get("binding_state") or "",
                     lease_starts=row.get("starts"), lease_ends=row.get("ends"),
                     nodes=", ".join(str(n) for n in sorted(row.get("seen_on_nodes") or [])))
            if row.get("binding_state") == "active":
                stats["active_leases"] += 1
        for e in lease_errors or []:
            notes.append(f"leases: {e}")

    # 2) reservations
    res_by_mac = {}
    if scope is not None:
        reservations = DhcpReservation.query.filter_by(scope_id=scope.id).all()
        stats["reservations"] = len(reservations)
        for r in reservations:
            res_by_mac[(r.mac_address or "").lower()] = r
            d = _device(devices, r.ip_address)
            _mark(d, "reservation")
            d.update(res_name=r.smc_host_name, res_ip=r.ip_address, res_status=r.status)
            if not d.get("mac"):
                d["mac"] = r.mac_address
        # a lease whose MAC is reserved on ANOTHER address
        for d in devices.values():
            r = res_by_mac.get((d.get("mac") or "").lower())
            if r is not None and "lease" in d["sources"]:
                d.setdefault("res_name", r.smc_host_name)
                d.setdefault("res_ip", r.ip_address)
                d.setdefault("res_status", r.status)
                d["res_match"] = (r.ip_address == d["ip"])

    # 3) the scope's last subnet scan
    if scope is not None:
        hosts = DhcpScanHost.query.filter_by(scope_id=scope.id).all()
        stats["subnet_scan_hosts"] = len(hosts)
        for h in hosts:
            d = _device(devices, h.ip)
            _mark(d, "subnet scan")
            if h.mac and not d.get("mac"):
                d["mac"] = h.mac
            d.update(ss_icmp=bool(h.icmp_reply), ss_arp=bool(h.arp_reply), ss_at=h.scanned_at)
            if h.scanned_at and (stats["last_subnet_scan"] is None
                                 or h.scanned_at > stats["last_subnet_scan"]):
                stats["last_subnet_scan"] = h.scanned_at
        if hosts:
            for d in devices.values():
                if "ss_at" in d:
                    d["ss_state"] = classify(
                        has_lease="lease" in d["sources"],
                        lease_active=d.get("lease_state") == "active",
                        icmp_reply=d["ss_icmp"], arp_reply=d["ss_arp"])
        else:
            notes.append("no subnet scan stored — run Scan subnet on the leases page")

    # 4) Engines → Tools → Scan history of this engine + interface
    pairs = scan_service.discovered_hosts(domain, engine_name=item["engine_name"],
                                          iface_label=item["interface_id"])
    latest = scan_service.latest_per_host(pairs)
    stats["engine_scan_hosts"] = len(latest)
    for e in latest:
        rec, h = e["rec"], e["host"]
        d = _device(devices, h.ip)
        _mark(d, "engine scan")
        if h.mac and not d.get("mac"):
            d["mac"] = h.mac
        if h.hostname and not d.get("hostname"):
            d["hostname"] = h.hostname
        d.update(es_icmp=bool(h.icmp_reply), es_arp=bool(h.arp_reply),
                 open_ports=h.open_ports_csv or "", es_at=rec.started_at,
                 es_count=e["seen_in_scans"],
                 switch_name=h.switch_name or "", switch_ip=h.switch_ip or "",
                 switch_port=h.switch_port or "", switch_vlan=h.switch_vlan or "",
                 poe_state=h.poe_state or "", poe_w=h.poe_power_w,
                 located_at=h.located_at, locate_note=h.locate_note or "")
        if rec.started_at and (stats["last_engine_scan"] is None
                               or rec.started_at > stats["last_engine_scan"]):
            stats["last_engine_scan"] = rec.started_at
    if not latest:
        notes.append("no engine scan of this interface in the scan history")

    rows = []
    for ip in sorted(devices, key=_ip_key):
        d = devices[ip]
        mac = d.get("mac") or ""
        rows.append([
            ip, mac, _vendor(mac), d.get("hostname", ""), ", ".join(d["sources"]),
            d.get("lease_state", ""), d.get("lease_starts"), d.get("lease_ends"),
            d.get("nodes", ""),
            d.get("res_name", ""), d.get("res_ip", ""), d.get("res_status", ""),
            d.get("res_match"),
            d.get("ss_state", ""), d.get("ss_icmp"), d.get("ss_arp"), d.get("ss_at"),
            d.get("es_icmp"), d.get("es_arp"), d.get("open_ports", ""), d.get("es_at"),
            d.get("es_count"),
            d.get("switch_name", ""), d.get("switch_ip", ""), d.get("switch_port", ""),
            d.get("switch_vlan", ""), d.get("poe_state", ""), d.get("poe_w"),
            d.get("located_at"), d.get("locate_note", ""),
        ])
    return {"rows": rows, "notes": notes, "stats": stats}


# ── The workbook ────────────────────────────────────────────────────────

def build_export(domain, items: list, *, refresh: bool = False) -> dict:
    """``items`` — see `interface_devices`. Returns ``{"data": bytes,
    "interfaces": N, "devices": N, "notes": N}``."""
    from webapp.engine_credentials import valid_engines_for_domain

    valid = valid_engines_for_domain(domain.id)
    # The lease file is per ENGINE: read it once for all its scopes.
    leases_by_engine: dict = {}
    for name in sorted({it["engine_name"] for it in items
                        if it.get("scope") is not None and it["engine_name"] in valid}):
        try:
            leases_by_engine[name] = read_engine_leases(domain.id, name, refresh=refresh)
        except Exception as exc:                              # noqa: BLE001
            log.exception("export devices: leases of %s", name)
            leases_by_engine[name] = (None, [f"{type(exc).__name__}: {exc}"])

    summary_rows, links, sheets = [], {}, []
    used_names = {"interfaces"}          # final, legal, unique sheet names
    total_devices = total_notes = 0
    for idx, it in enumerate(items):
        name = it["engine_name"]
        leases, lease_errors = leases_by_engine.get(name, (None, []))
        try:
            res = interface_devices(domain, it, leases=leases, lease_errors=lease_errors,
                                    creds_ok=name in valid)
        except Exception as exc:                              # noqa: BLE001
            log.exception("export devices: %s %s", name, it["interface_id"])
            db.session.rollback()
            res = {"rows": [], "notes": [f"could not be read: {type(exc).__name__}: {exc}"],
                   "stats": {}}
        scope = it.get("scope")
        st = res["stats"]
        sheet_name = safe_sheet_name(f"{name} {it['interface_id']}", used_names)
        summary_rows.append([
            name, it["interface_id"], it.get("label", ""),
            (scope.subnet_cidr if scope is not None else ", ".join(it.get("subnets") or [])),
            (scope.gateway if scope is not None else ""),
            (scope.dhcp_pool_start if scope is not None else ""),
            (scope.dhcp_pool_end if scope is not None else ""),
            it.get("dhcp", ""),
            (scope.last_synced_from_smc_at if scope is not None else None),
            len(res["rows"]), st.get("active_leases", 0), st.get("reservations", 0),
            st.get("subnet_scan_hosts", 0), st.get("last_subnet_scan"),
            st.get("engine_scan_hosts", 0), st.get("last_engine_scan"),
            sheet_name, "; ".join(res["notes"]),
        ])
        links[(idx, SUMMARY_HEADER.index("Sheet"))] = sheet_name
        sheets.append(Sheet(sheet_name, DEVICE_HEADER, res["rows"]))
        total_devices += len(res["rows"])
        total_notes += len(res["notes"])

    workbook = [Sheet("Interfaces", SUMMARY_HEADER, summary_rows, links)] + sheets
    return {"data": build_workbook(workbook), "interfaces": len(items),
            "devices": total_devices, "notes": total_notes}
