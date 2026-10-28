"""
FlexEdgeAdmin — Locate host on switch port (Locate-host workstream D).

Given a MAC (and optionally the IP it was seen with), ask every switch
asset of the active Domain where that MAC is learned, then tell the
operator which **edge** port the host hangs off: switch, port, VLAN, port
description, link state / speed, PoE, LLDP neighbour.

Two phases, both running as one `webapp.scan_jobs` background job (same
shape as `vlan_check_jobs.start_discovery`):

  1. `fdb_mac` on every candidate switch in parallel (≤ 8 in flight) —
     candidate = active `SwitchAsset` with a resolvable credential
     (`switch_assets.credential_for`) and an `os_family` a driver claims
     (`shared.switch_drivers.get_driver`). Others are listed as `skipped`.
     A switch that fails lands in `errors`; the job never aborts for one
     switch. A switch without a pinned host key is dialled with TOFU and
     the learned key is persisted on the asset (audit
     `switches/asset.hostkey_pinned`).
  2. per hit: `port_info` + `poe_port` + `lldp_port_detail` on that switch,
     parsed by the driver. **Edge rule:** a hit is `uplink` when the port's
     LLDP neighbour is another switch of the Domain (chassis MAC / mgmt
     address / system name against SwitchAsset rows and, best-effort, the
     cached NetSight device list), `firewall` when a `SwitchPortLink` says
     a firewall interface is on that port, else `edge`. The report's
     `edge` is the single edge hit, or None (none found, or ambiguous).

Transport is `webapp.switch_ssh.run_switch_commands` (routing-aware: local
ssh or a remote agent with a one-shot secret ref) — the module-level name
is the seam `tests/agents/test_locate_host.py` monkeypatches. Results live
in memory only (scan_jobs 15-min TTL); nothing is persisted but the TOFU
host key.
"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Optional

from flask import current_app

from shared.switch_drivers import UnknownDriver, get_driver, normalise_mac
from webapp import scan_jobs
from webapp.switch_ssh import SwitchUnavailable, run_switch_commands  # noqa: F401 (seam)

log = logging.getLogger(__name__)

AUDIT_FEATURE = "switches"
MAX_IN_FLIGHT = 8
PHASE2_COMMANDS = ("port_info", "poe_port", "lldp_port_detail")


# ── Pure helpers ─────────────────────────────────────────────────────────

def plan_commands(os_family: str, mac: str, port: Optional[str] = None) -> list:
    """Command dicts for the runner. Phase 1 (no `port`): the FDB lookup for
    `mac`. Phase 2 (`port` given): port detail + PoE + LLDP for that port.
    Only `exos` is planned today; other families raise UnknownDriver via
    get_driver so callers skip them."""
    get_driver(os_family)      # raises UnknownDriver for unsupported families
    if port is None:
        return [{"command_id": "fdb_mac", "args": {"mac": mac}}]
    return [{"command_id": cid, "args": {"port": port}} for cid in PHASE2_COMMANDS]


def _outputs(result: dict) -> dict:
    """{command_id: output} from a runner result."""
    out = {}
    for r in (result or {}).get("results") or []:
        if isinstance(r, dict) and r.get("command_id"):
            out[r["command_id"]] = r.get("output") or ""
    return out


def _norm_name(value) -> str:
    return str(value or "").strip().lower()


def classify_hit(lldp: Optional[dict], *, switch_ip: str, port: str, known_ips: set,
                 known_macs: set, known_names: set, firewall_ports: set) -> str:
    """edge | uplink | firewall for a (switch_ip, port) hit."""
    if (switch_ip, str(port)) in firewall_ports:
        return "firewall"
    if lldp:
        chassis = normalise_mac(lldp.get("chassis_id"))
        if chassis and chassis in known_macs:
            return "uplink"
        for addr in lldp.get("mgmt_addresses") or []:
            if str(addr).strip() in known_ips:
                return "uplink"
        name = _norm_name(lldp.get("system_name"))
        if name and name in known_names:
            return "uplink"
    return "edge"


# ── Per-switch workers (run inside the thread pool, each in its own
#    app context — pick_executor + the audit row touch the DB) ───────────

def _call(app, domain_ref, sw: dict, commands: list, tofu: bool) -> dict:
    with app.app_context():
        from shared.db import db
        try:
            target = SimpleNamespace(ip=sw["ip"], ssh_port=sw["ssh_port"])
            return run_switch_commands(domain_ref, target, sw["username"], sw["password"],
                                       commands, os_family=sw["os_family"],
                                       host_key=sw["host_key"], tofu=tofu)
        finally:
            db.session.remove()


def _query_fdb(app, domain_ref, sw: dict, mac: str) -> dict:
    """Phase 1 for one switch → {"ip", "hits": [...], "host_key", "error"}."""
    out = {"ip": sw["ip"], "hits": [], "host_key": "", "error": None, "stage": ""}
    try:
        commands = plan_commands(sw["os_family"], mac)
        result = _call(app, domain_ref, sw, commands, tofu=not sw["host_key"])
    except SwitchUnavailable as exc:
        out["error"], out["stage"] = exc.reason, exc.stage or exc.kind
        if exc.result and exc.result.get("host_key") and not sw["host_key"]:
            out["host_key"] = exc.result["host_key"]
        return out
    except Exception as exc:  # noqa: BLE001 — one switch never kills the job
        out["error"], out["stage"] = str(exc)[:300], "fdb"
        return out
    if not sw["host_key"] and result.get("host_key"):
        out["host_key"] = result["host_key"]
    drv = get_driver(sw["os_family"])
    text = _outputs(result).get("fdb_mac", "")
    for row in drv.parse_fdb(text):
        if row.get("mac") != mac:
            continue
        for port in (row.get("ports") or ([row["port"]] if row.get("port") else [])):
            out["hits"].append({
                "switch_ip": sw["ip"], "switch_name": sw["name"], "asset_id": sw["asset_id"],
                "os_family": sw["os_family"], "port": str(port),
                "vlan_id": row.get("vlan_id"), "vlan_name": row.get("vlan_name"),
                "is_static": bool(row.get("is_static")),
            })
    return out


def _query_port(app, domain_ref, sw: dict, hit: dict) -> dict:
    """Phase 2 for one hit → {"port_info", "poe", "lldp", "error"}."""
    out = {"port_info": None, "poe": None, "lldp": None, "error": None}
    try:
        commands = plan_commands(sw["os_family"], "", port=hit["port"])
        result = _call(app, domain_ref, sw, commands, tofu=False)
    except SwitchUnavailable as exc:
        out["error"] = exc.reason
        return out
    except Exception as exc:  # noqa: BLE001
        out["error"] = str(exc)[:300]
        return out
    drv = get_driver(sw["os_family"])
    texts = _outputs(result)
    try:
        out["port_info"] = drv.parse_port_info_detail(texts.get("port_info", ""))
        out["poe"] = drv.parse_inline_power_port(texts.get("poe_port", ""))
        out["lldp"] = drv.parse_lldp_port_detail(texts.get("lldp_port_detail", ""))
        if out["lldp"] and not out["lldp"].get("neighbor_count"):
            out["lldp"] = None
    except Exception as exc:  # noqa: BLE001 — parsers are tolerant, but be sure
        out["error"] = f"parse: {exc}"[:300]
    return out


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


def _netsight_identities(domain) -> tuple:
    """(ips, macs, names) of switches NetSight knows — best-effort, cached."""
    ips, macs, names = set(), set(), set()
    try:
        from webapp.netsight_objects import netsight_devices
        devices, _cv = netsight_devices(domain)
        for d in devices or []:
            if d.get("ip"):
                ips.add(str(d["ip"]).strip())
            m = normalise_mac(d.get("baseMac"))
            if m:
                macs.add(m)
            if d.get("sysName"):
                names.add(_norm_name(d["sysName"]))
    except Exception as exc:  # noqa: BLE001 — no NetSight connection is normal
        log.debug("locate_host: NetSight identities unavailable: %s", exc)
    return ips, macs, names


# ── Entry point ──────────────────────────────────────────────────────────

def start_locate(*, domain, mac: str, ip: str = "", user_email: str,
                 scan_record_id: Optional[int] = None) -> str:
    """Spawn the locate job for `domain`. Returns the job id. Raises
    ValueError for a MAC that does not normalise."""
    mac_n = normalise_mac(mac)
    if not mac_n:
        raise ValueError(f"not a MAC address: {mac!r}")
    ip = str(ip or "").strip()
    domain_id = domain.id
    label = getattr(domain, "display_name", None) or getattr(domain, "slug", "") or f"#{domain_id}"
    job_id = scan_jobs.register_job(
        feature=AUDIT_FEATURE, user_email=user_email, total=1,
        extra={"domain_id": domain_id, "domain_label": label, "mac": mac_n, "ip": ip,
               "scan_record_id": scan_record_id, "phase": 1})
    app = current_app._get_current_object()

    def _runner(_job_id: str) -> None:
        started = time.monotonic()
        with app.app_context():
            from shared.db import db
            from shared.logging import audit
            from webapp.models import Domain, SwitchAsset, SwitchPortLink
            from webapp.switch_assets import credential_for

            d = db.session.get(Domain, domain_id)
            if d is None:
                scan_jobs.mark_failed(_job_id, f"Domain #{domain_id} no longer exists")
                return
            domain_ref = SimpleNamespace(id=d.id, slug=d.slug, display_name=d.display_name)

            # Candidates: plain dicts — ORM rows never cross into the pool threads.
            switches, skipped = [], []
            assets = (SwitchAsset.query.filter_by(domain_id=domain_id, is_active=True)
                      .order_by(SwitchAsset.ip).all())
            for a in assets:
                cred = credential_for(a)
                if cred is None:
                    skipped.append({"ip": a.ip, "name": a.name, "reason": "no SSH credential"})
                    continue
                try:
                    get_driver(a.os_family)
                except UnknownDriver:
                    skipped.append({"ip": a.ip, "name": a.name,
                                    "reason": f"no driver for os_family {a.os_family or 'unknown'!r}"})
                    continue
                # Trust-on-first-use only for switches whose IP comes from
                # NetSight. A manual asset's IP is typed by a Domain Admin and
                # could point at a host they control: TOFU-ing it would hand
                # that host the switch credential. Such assets need a host key
                # pinned by a Super Admin before they are ever contacted.
                if a.source != "netsight" and not (a.ssh_host_key
                                                   and a.ssh_host_key_source == "super_admin"):
                    skipped.append({"ip": a.ip, "name": a.name,
                                    "reason": "manual switch without a pinned SSH host key — "
                                              "a Super Admin must pin it on the switch's edit page"})
                    continue
                switches.append({
                    "asset_id": a.id, "ip": a.ip, "name": a.name or a.ip,
                    "os_family": a.os_family, "ssh_port": a.ssh_port or 22,
                    "host_key": a.ssh_host_key or "",
                    "username": cred.username, "password": cred.password,
                })
            known_ips = {a.ip for a in assets}
            known_names = {_norm_name(a.name) for a in assets if a.name}
            ns_ips, known_macs, ns_names = _netsight_identities(d)
            known_ips |= ns_ips
            known_names |= ns_names
            firewall_ports = {(r.switch_ip, r.port_name)
                              for r in SwitchPortLink.query.filter_by(domain_id=domain_id).all()}
            for s in skipped:
                scan_jobs.append_log(_job_id, f"skip {s['ip']}: {s['reason']}")
            scan_jobs.update_extra(_job_id, total=max(len(switches), 1), skipped=len(skipped))
            if not switches:
                scan_jobs.append_log(_job_id, "no switch asset with a credential and a driver")

            # Phase 1 — FDB lookup everywhere.
            hits, errors, learned = [], [], {}
            by_ip = {s["ip"]: s for s in switches}
            with ThreadPoolExecutor(max_workers=MAX_IN_FLIGHT) as pool:
                futures = [pool.submit(_query_fdb, app, domain_ref, s, mac_n) for s in switches]
                for fut in futures:
                    r = fut.result()
                    sw = by_ip[r["ip"]]
                    if r["host_key"]:
                        learned[sw["asset_id"]] = r["host_key"]
                        sw["host_key"] = r["host_key"]
                    if r["error"]:
                        errors.append({"ip": r["ip"], "name": sw["name"], "stage": r["stage"] or "fdb",
                                       "reason": r["error"]})
                        scan_jobs.append_log(_job_id, f"{sw['name']} ({r['ip']}): {r['error']}")
                    else:
                        hits.extend(r["hits"])
                        scan_jobs.append_log(_job_id, "%s (%s): %s" % (
                            sw["name"], r["ip"],
                            ", ".join(f"port {h['port']} vlan {h['vlan_id'] or '-'}" for h in r["hits"])
                            or "not in FDB"))
                    scan_jobs.update_progress(_job_id, delta=1)

            # TOFU: pin the learned host keys on the assets.
            for asset_id, key in learned.items():
                a = db.session.get(SwitchAsset, asset_id)
                if a is not None and not a.ssh_host_key and a.source == "netsight":
                    a.ssh_host_key, a.ssh_host_key_source = key, "tofu"
                    db.session.commit()
                    audit(AUDIT_FEATURE, "asset.hostkey_pinned", target=a.ip,
                          detail=f"{key.split(' ')[0]} learned on first contact (TOFU)",
                          user_email=user_email, domain_id=domain_id,
                          source_correlation_id=_job_id)
                    scan_jobs.append_log(_job_id, f"{a.ip}: host key pinned (TOFU)")

            # Phase 2 — port detail for every hit.
            scan_jobs.update_extra(_job_id, phase=2,
                                   total=max(len(switches), 1) + len(hits))
            with ThreadPoolExecutor(max_workers=MAX_IN_FLIGHT) as pool:
                futures = [pool.submit(_query_port, app, domain_ref, by_ip[h["switch_ip"]], h)
                           for h in hits]
                for h, fut in zip(hits, futures):
                    r = fut.result()
                    h["port_info"], h["poe"], h["lldp"] = r["port_info"], r["poe"], r["lldp"]
                    h["shared_port"] = None
                    if r["error"]:
                        errors.append({"ip": h["switch_ip"], "name": h["switch_name"],
                                       "stage": f"port {h['port']}", "reason": r["error"]})
                    h["role"] = classify_hit(r["lldp"], switch_ip=h["switch_ip"], port=h["port"],
                                             known_ips=known_ips, known_macs=known_macs,
                                             known_names=known_names,
                                             firewall_ports=firewall_ports)
                    scan_jobs.append_log(_job_id, f"{h['switch_name']} port {h['port']}: {h['role']}")
                    scan_jobs.update_progress(_job_id, delta=1)

            edge_hits = [h for h in hits if h["role"] == "edge"]
            edge = edge_hits[0] if len(edge_hits) == 1 else None
            vendor = ""
            try:
                from webapp.oui_db import lookup_vendor
                vendor = lookup_vendor(mac_n) or ""
            except Exception:  # noqa: BLE001
                pass
            report = {
                "mac": mac_n, "ip": ip, "vendor": vendor, "hits": hits, "edge": edge,
                "edge_ambiguous": len(edge_hits) > 1, "errors": errors, "skipped": skipped,
                "queried": len(switches), "scan_record_id": scan_record_id,
                "firewall": firewall_context(domain_id, mac_n),
                "elapsed_ms": int((time.monotonic() - started) * 1000),
            }
            audit(AUDIT_FEATURE, "locate", target=mac_n,
                  detail="hits=%d edge=%s errors=%d queried=%d skipped=%d %dms" % (
                      len(hits), f"{edge['switch_ip']} {edge['port']}" if edge else "-",
                      len(errors), len(switches), len(skipped), report["elapsed_ms"]),
                  status="warning" if errors else "ok", user_email=user_email,
                  domain_id=domain_id, source_correlation_id=_job_id)
            scan_jobs.mark_done(_job_id, report)

    scan_jobs.spawn_runner(job_id, _runner)
    log.info("locate_host: job %s started for %s in %s", job_id, mac_n, label)
    return job_id


get_status = scan_jobs.get_status
consume_report = scan_jobs.consume_report
