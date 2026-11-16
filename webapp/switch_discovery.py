"""
FlexEdgeAdmin — switch inventory source "discovery from seeds" (switch
platform layer, 2026-11-16). Vendor-neutral: it reads only the driver
contract's `neighbors()` through `webapp/switch_objects.py`, so it works
for CDP and LLDP alike.

The three inventory sources of `switch_assets`:

  * `netsight`   — Sync from NetSight (webapp/switch_assets.sync_from_netsight);
  * `manual`     — typed in by a Domain Admin (host key pinned by a Super Admin);
  * `discovered` — proposed by this module, approved by a Domain Admin.

Flow (`start_discovery`, a `scan_jobs` job, Domain Admin+):

  1. Seeds = every switch that is contactable under today's rules
     (`switch_objects.switch_targets`: NetSight-sourced, manual with a
     Super-Admin key, or discovered and already approved).
  2. Each seed's `neighbors()` (≤ 8 in parallel, Quick-cached unless
     refresh) — neighbours the driver marks `is_switch` with a usable
     management IPv4 address.
  3. Every address FlexEdge does not know yet in this Domain becomes a
     `discovered` asset in state **pending**, **inactive**, never contacted,
     remembering the announcing switch, local port and protocol (and the
     advertised name / platform / description). Known addresses — whatever
     their source or state, rejected ones included — are never proposed
     again.

SECURITY. CDP / LLDP are unauthenticated: a rogue device on any edge port
can announce itself as a switch with any management IP. A pending asset is
therefore never dialled and never TOFU'd (`switch_objects.contact_refusal`);
an explicit **Approve** (single / bulk, Domain Admin+) is required, and is
refused unless the address falls inside a network an agent of the Domain or
the server is declared to reach (`shared.agent_router.declared_reachable`).
Only after approval may the first contact learn the host key (TOFU, key
source `tofu`), and the next discovery run continues from that switch — the
operator approves wave by wave ("N new pending — approve to continue").

Bounded: a switch more than `MAX_DEPTH` approvals away from a NetSight /
manual seed proposes nothing; at most `MAX_NEW_PER_RUN` pending assets per
run; one failing seed never aborts the run.
"""

import ipaddress
import logging
import time
from typing import Optional

from flask import current_app

from webapp import scan_jobs
from webapp import switch_objects as so

log = logging.getLogger(__name__)

AUDIT_FEATURE = "switches"
MAX_DEPTH = 6                 # waves of approvals away from a NetSight / manual seed
MAX_NEW_PER_RUN = 50          # pending assets created per run
STATES = ("pending", "approved", "rejected")


# ── Pure helpers ─────────────────────────────────────────────────────────

def usable_mgmt_ip(addresses) -> Optional[str]:
    """The first management address that can be a switch's: IPv4, not
    loopback / link-local / multicast / unspecified / broadcast."""
    for a in addresses or []:
        try:
            ip = ipaddress.ip_address(str(a).strip())
        except ValueError:
            continue
        if (ip.version != 4 or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_unspecified or str(ip) == "255.255.255.255"):
            continue
        return str(ip)
    return None


def depths(rows) -> dict:
    """`{asset_id: depth}` — 0 for NetSight / manual assets, 1 + the
    announcing switch's depth for discovered ones (a missing / cyclic chain
    counts as MAX_DEPTH, i.e. it proposes nothing)."""
    by_id = {r["id"]: r for r in rows}
    out = {}

    def depth(i, seen=()):
        if i in out:
            return out[i]
        r = by_id.get(i)
        if r is None or i in seen:
            return MAX_DEPTH
        if r["source"] != "discovered":
            d = 0
        else:
            d = min(MAX_DEPTH, 1 + depth(r.get("via"), seen + (i,)))
        out[i] = d
        return d

    for i in by_id:
        depth(i)
    return out


def candidates(payload: dict, seed_ip: str) -> list:
    """Neighbours of one seed worth proposing: `is_switch` True and a usable
    management IPv4 (not the seed itself). `[{ip, nb}]`, first per IP."""
    out, seen = [], set()
    for nb in (payload or {}).get("neighbors") or []:
        if nb.get("is_switch") is not True:
            continue
        ip = usable_mgmt_ip(nb.get("mgmt_addresses"))
        if not ip or ip == seed_ip or ip in seen:
            continue
        seen.add(ip)
        out.append({"ip": ip, "nb": nb})
    return out


# ── The job ──────────────────────────────────────────────────────────────

def _run(app, job_id: str, domain_id: int, user_email: str, refresh: bool) -> dict:
    from shared.db import db
    from shared.logging import audit
    from webapp.models import Domain, SwitchAsset
    from webapp.switch_assets import os_family_from_sysdescr, vendor_from_sysdescr

    started = time.monotonic()
    domain = db.session.get(Domain, domain_id)
    domain_ref = so.domain_ref_of(domain)
    targets, skipped, _assets = so.switch_targets(domain_id)
    rows = [{"id": a.id, "ip": a.ip, "source": a.source, "via": a.discovered_via_asset_id}
            for a in SwitchAsset.query.filter_by(domain_id=domain_id).all()]
    known = {r["ip"] for r in rows}
    depth = depths(rows)
    seeds = [ip for ip, t in targets.items() if depth.get(t["asset_id"], MAX_DEPTH) < MAX_DEPTH]
    scan_jobs.update_extra(job_id, total=max(len(seeds), 1))
    scan_jobs.append_log(job_id, f"{len(seeds)} seed(s); {len(targets) - len(seeds)} at the depth limit")

    def fetch(ip):
        return so.switch_neighbors(domain_ref, targets[ip], refresh=refresh, user_email=user_email,
                                   correlation_id=job_id)

    errors, proposed, created, capped = [], [], set(), False
    stats = {"neighbors": 0, "switch_neighbors": 0, "no_mgmt": 0, "known": 0}
    for ip, res, exc in so.run_parallel(app, seeds, fetch,
                                        on_done=lambda *_a: scan_jobs.update_progress(job_id, delta=1)):
        if exc is not None:
            reason = getattr(exc, "reason", None) or str(exc)
            errors.append({"ip": ip, "name": targets[ip]["name"], "reason": str(reason)[:300]})
            scan_jobs.append_log(job_id, f"{targets[ip]['name']} ({ip}): {str(reason)[:160]}")
            continue
        payload, _cv = res
        nbs = payload.get("neighbors") or []
        stats["neighbors"] += len(nbs)
        switches = [n for n in nbs if n.get("is_switch") is True]
        stats["switch_neighbors"] += len(switches)
        stats["no_mgmt"] += sum(1 for n in switches if not usable_mgmt_ip(n.get("mgmt_addresses")))
        for c in candidates(payload, ip):
            if c["ip"] in known or c["ip"] in created:
                stats["known"] += c["ip"] in known
                continue
            if len(proposed) >= MAX_NEW_PER_RUN:
                capped = True
                continue
            nb = c["nb"]
            text = " ".join(t for t in (nb.get("system_desc"), nb.get("platform")) if t)
            asset = SwitchAsset(
                domain_id=domain_id, ip=c["ip"], source="discovered", is_active=False,
                discovery_state="pending",
                name=str(nb.get("system_name_short") or nb.get("system_name") or "")[:255],
                model=str(nb.get("platform") or "")[:128], sys_descr=str(nb.get("system_desc") or "")[:4000],
                os_family=os_family_from_sysdescr(text), vendor=vendor_from_sysdescr(text),
                discovered_via_asset_id=targets[ip]["asset_id"],
                discovered_via_port=str(nb.get("local_port") or "")[:64],
                discovered_protocol=str(nb.get("protocol") or "")[:8])
            db.session.add(asset)
            created.add(c["ip"])
            proposed.append({"ip": c["ip"], "name": asset.name, "via": targets[ip]["name"],
                             "via_ip": ip, "port": asset.discovered_via_port,
                             "protocol": asset.discovered_protocol, "platform": asset.model})
            scan_jobs.append_log(job_id, f"pending: {c['ip']} {asset.name or ''} — announced by "
                                         f"{targets[ip]['name']} port {asset.discovered_via_port or '?'} "
                                         f"({(asset.discovered_protocol or '?').upper()})")
    db.session.commit()
    report = {"seeds": len(seeds), "proposed": proposed, "errors": errors, "skipped": skipped,
              "capped": capped, "max_new": MAX_NEW_PER_RUN, "max_depth": MAX_DEPTH, "refresh": refresh,
              "elapsed_ms": so.elapsed_ms(started), **stats}
    audit(AUDIT_FEATURE, "discovery.run", target=getattr(domain, "slug", str(domain_id)),
          detail=(f"seeds={len(seeds)} new_pending={len(proposed)} known={stats['known']} "
                  f"switch_neighbors={stats['switch_neighbors']} no_mgmt={stats['no_mgmt']} "
                  f"errors={len(errors)} capped={int(capped)} {report['elapsed_ms']}ms "
                  + ", ".join(p["ip"] for p in proposed[:10]))[:480],
          status="warning" if errors else "ok", user_email=user_email or None, domain_id=domain_id,
          source_correlation_id=job_id)
    return report


def start_discovery(*, domain, user_email: str, refresh: bool = False) -> str:
    """Spawn one discovery run for `domain`; returns the job id."""
    domain_id = domain.id
    job_id = scan_jobs.register_job(
        feature=AUDIT_FEATURE, user_email=user_email, total=1,
        extra={"domain_id": domain_id, "kind": "discovery", "refresh": bool(refresh)})
    app = current_app._get_current_object()

    def _runner(_job_id: str) -> None:
        with app.app_context():
            try:
                scan_jobs.mark_done(_job_id, _run(app, _job_id, domain_id, user_email, refresh))
            except Exception as exc:  # noqa: BLE001
                log.exception("switch discovery %s failed", _job_id)
                scan_jobs.mark_failed(_job_id, str(exc)[:300])

    scan_jobs.spawn_runner(job_id, _runner)
    return job_id


# ── Approve / reject ─────────────────────────────────────────────────────

def approve(domain, asset, *, user_email: str = "") -> tuple:
    """`(ok, message)`. Approves a discovered asset (pending or rejected):
    refused unless its IP is inside a network an agent of the Domain or the
    server is declared to reach. Activates it — the next contact may learn
    its host key (TOFU). Audits `switches/asset.discovery_approve` with the
    announcing switch + port. Caller commits."""
    from shared.agent_router import declared_reachable
    from shared.db import db
    from shared.logging import audit
    from webapp.models import SwitchAsset

    if asset is None or asset.domain_id != domain.id or asset.source != "discovered":
        return False, "not a discovered switch of this Domain"
    if asset.discovery_state == "approved":
        return False, f"{asset.ip} is already approved"
    who = declared_reachable(domain, asset.ip)
    if who is None:
        return False, (f"{asset.ip} is not inside any network an agent of this Domain or the server is "
                       "declared to reach — declare it (Admin → Agents) before approving")
    via = db.session.get(SwitchAsset, asset.discovered_via_asset_id) if asset.discovered_via_asset_id else None
    via_text = (f"{via.name or via.ip} ({via.ip})" if via is not None
                else f"asset #{asset.discovered_via_asset_id or '?'}")
    asset.discovery_state, asset.is_active = "approved", True
    audit(AUDIT_FEATURE, "asset.discovery_approve", target=asset.ip,
          detail=(f"{asset.name or '-'} announced by {via_text} port {asset.discovered_via_port or '?'} "
                  f"({(asset.discovered_protocol or '?').upper()}); reachable by {who}; "
                  "host key will be learned on first contact (TOFU)")[:480],
          user_email=user_email or None, domain_id=domain.id)
    return True, f"{asset.ip} approved (reachable by {who})"


def reject(domain, asset, *, user_email: str = "") -> tuple:
    """`(ok, message)`. Rejects a discovered asset: inactive, never
    contacted, never proposed again (the row stays as the memory). Clears
    any host key it may have learned. Caller commits."""
    from shared.logging import audit

    if asset is None or asset.domain_id != domain.id or asset.source != "discovered":
        return False, "not a discovered switch of this Domain"
    asset.discovery_state, asset.is_active = "rejected", False
    asset.ssh_host_key, asset.ssh_host_key_source = "", ""
    audit(AUDIT_FEATURE, "asset.discovery_reject", target=asset.ip,
          detail=f"{asset.name or '-'} announced on port {asset.discovered_via_port or '?'} "
                 f"({(asset.discovered_protocol or '?').upper()})",
          status="warning", user_email=user_email or None, domain_id=domain.id)
    return True, f"{asset.ip} rejected — it will not be proposed again"


get_status = scan_jobs.get_status
consume_report = scan_jobs.consume_report
