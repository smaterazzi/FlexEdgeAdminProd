"""
FlexEdgeAdmin — Switches (RA-C, docs/RemoteAgents.md § Phase C).

Read-only view of the switches an Extreme Site Engine (NetSight) manages
for the active Domain: inventory list → per-device Ports / VLANs tabs.
Every read goes through `webapp/netsight_objects.py` (the single NetSight
read entry point — routing to a remote agent or local execution + the
`netsight.*` cache sections happen there), so this module is pure
presentation: resolve the Domain, call the accessor, render, and turn a
`NetSightUnavailable` into an operator-readable alert instead of a 500.

Blueprint `switches_bp` at /switches, Domain Admin or higher.
"""

import ipaddress
import logging

from flask import (Blueprint, abort, flash, g, jsonify, redirect, render_template, request,
                   session, url_for)

from webapp.auth_roles import domain_admin_required, domain_operator_required

log = logging.getLogger(__name__)

switches_bp = Blueprint("switches", __name__, url_prefix="/switches")


def _current_domain():
    """`g.domain` is populated by the app-level before-request hook."""
    return getattr(g, "domain", None)


def _refresh_requested() -> bool:
    return request.args.get("refresh") == "1"


def _unavailable_view(exc) -> dict:
    """Template-friendly shape of a NetSightUnavailable."""
    return {"kind": getattr(exc, "kind", "failed"),
            "reason": getattr(exc, "reason", None) or str(exc)}


def _is_ipv4(value) -> bool:
    try:
        return ipaddress.ip_address(str(value or "").strip()).version == 4
    except ValueError:
        return False


@switches_bp.route("/")
@domain_admin_required
def switches_list():
    # Lazy import: netsight_objects pulls in the agent pool + router; keeping
    # it inside the view also means this module imports cleanly on its own.
    from webapp.netsight_objects import NetSightUnavailable, netsight_devices

    domain = _current_domain()
    devices, cache_meta, unavailable = [], None, None
    if domain is None:
        unavailable = {"kind": "no_domain",
                       "reason": "No Domain selected — pick a profile first."}
    else:
        try:
            devices, cache_meta = netsight_devices(domain, refresh=_refresh_requested())
        except NetSightUnavailable as exc:
            unavailable = _unavailable_view(exc)
        except Exception as exc:  # noqa: BLE001 — never 500 on an inquiry page
            log.exception("switches list failed for domain %s", getattr(domain, "slug", "?"))
            unavailable = {"kind": "failed", "reason": str(exc)[:300]}

    return render_template("switches/list.html",
                           devices=devices or [], cache_meta=cache_meta,
                           unavailable=unavailable, domain=domain)


@switches_bp.route("/<ip>")
@domain_admin_required
def switch_detail(ip):
    from webapp.netsight_objects import (
        NetSightUnavailable, netsight_device, netsight_ports, netsight_vlans,
    )
    from shared.netsight_client import portlist_from_hex

    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        abort(400, "not an IP address")

    domain = _current_domain()
    if domain is None:
        return render_template("switches/detail.html", ip=ip, device=None,
                               device_error={"kind": "no_domain",
                                             "reason": "No Domain selected — pick a profile first."},
                               ports=None, ports_error=None, vlans=None, vlans_error=None,
                               cache_meta=None, domain=None), 200

    refresh = _refresh_requested()

    # Each tab is fetched on its own so one failure never blanks the others.
    def _fetch(accessor):
        try:
            return accessor(domain, ip, refresh=refresh), None
        except NetSightUnavailable as exc:
            return (None, None), _unavailable_view(exc)
        except Exception as exc:  # noqa: BLE001
            log.exception("switch %s accessor %s failed", ip, accessor.__name__)
            return (None, None), {"kind": "failed", "reason": str(exc)[:300]}

    (device, cache_meta), device_error = _fetch(netsight_device)
    (ports_payload, _), ports_error = _fetch(netsight_ports)
    (vlan_rows, _), vlans_error = _fetch(netsight_vlans)

    ports = None
    if ports_payload is not None:
        raw_ports = (ports_payload or {}).get("ports") or []
        ports = []
        for p in raw_ports:
            row = dict(p or {})
            nb = row.get("portNeighborAddress") or ""
            row["neighbor_is_switch"] = _is_ipv4(nb)
            ports.append(row)

    vlans = None
    if vlan_rows is not None:
        vlans = []
        for v in vlan_rows or []:
            row = dict(v or {})
            row["egress_decoded"] = portlist_from_hex(row.get("dot1qVlanStaticEgressPorts") or "")
            row["untagged_decoded"] = portlist_from_hex(row.get("dot1qVlanStaticUntaggedPorts") or "")
            vlans.append(row)

    from webapp.switch_fdb_view import nav_for_ip
    return render_template("switches/detail.html",
                           ip=ip, device=device, device_error=device_error,
                           sys_name=(ports_payload or {}).get("sysName") if ports_payload else None,
                           ports=ports, ports_error=ports_error,
                           vlans=vlans, vlans_error=vlans_error,
                           cache_meta=cache_meta, domain=domain,
                           fdb_nav=nav_for_ip(domain.id, ip))


# ── VLAN consistency check (NS2) ─────────────────────────────────────────

def _user_email() -> str:
    return (session.get("user") or {}).get("email", "")


def _user_id():
    from webapp.models import User
    email = _user_email()
    user = User.query.filter_by(email=email).first() if email else None
    return user.id if user else None


@switches_bp.route("/vlan-check")
@domain_admin_required
def vlan_check():
    """Firewall interface ↔ switch port VLAN comparison for the active Domain.
    `?job=<id>` shows the LLDP discovery watcher; on completion the summary
    is flashed and the page reloads clean."""
    from webapp import vlan_check as vc
    from webapp import vlan_check_jobs
    from webapp.models import SwitchPortLink
    from webapp.netsight_objects import NetSightUnavailable, netsight_devices, netsight_ports

    domain = _current_domain()
    if domain is None:
        return render_template("switches/vlan_check.html", domain=None, rows=[],
                               counts={}, devices=[], job=None, smc_error=None,
                               unavailable={"kind": "no_domain",
                                            "reason": "No Domain selected — pick a profile first."},
                               fw_errors=[], switch_errors={})

    job = None
    job_id = (request.args.get("job") or "").strip()
    if job_id:
        job = vlan_check_jobs.get_status(job_id, user_email=_user_email())
        if job and job["state"] == "done":
            summary = vlan_check_jobs.consume_report(job_id, user_email=_user_email()) or {}
            flash("LLDP discovery: %s switch(es) read, %s link(s) seen — %s added, %s updated, "
                  "%s removed%s%s." % (
                      summary.get("switches", 0), summary.get("found", 0), summary.get("added", 0),
                      summary.get("updated", 0), summary.get("removed", 0),
                      f", {summary['manual_conflicts']} conflict(s) with manual links (manual kept)"
                      if summary.get("manual_conflicts") else "",
                      f", {summary['switch_errors']} switch(es) failed"
                      if summary.get("switch_errors") else ""),
                  "warning" if summary.get("switch_errors") else "success")
            return redirect(url_for("switches.vlan_check"))
        if job and job["state"] == "failed":
            flash(f"LLDP discovery failed: {job.get('error')}", "danger")
            return redirect(url_for("switches.vlan_check"))
        if job is None:
            flash("That discovery run is no longer available.", "secondary")
            return redirect(url_for("switches.vlan_check"))

    refresh = _refresh_requested()
    smc_error, fw_rows, fw_errors = None, [], []
    try:
        fw_rows, fw_errors = vlan_check_jobs.collect_firewall_ports(domain, refresh=refresh)
    except Exception as exc:  # noqa: BLE001
        log.exception("vlan check: SMC inventory failed for %s", domain.slug)
        smc_error = str(exc)[:300]

    devices, unavailable = [], None
    try:
        devices, _cv = netsight_devices(domain)
    except NetSightUnavailable as exc:
        unavailable = _unavailable_view(exc)
    except Exception as exc:  # noqa: BLE001
        unavailable = {"kind": "failed", "reason": str(exc)[:300]}
    names = {d.get("ip"): d.get("sysName") or d.get("ip") for d in devices or []}

    links = {(r.engine_name, r.node_index, r.interface_id): r
             for r in SwitchPortLink.query.filter_by(domain_id=domain.id).all()}
    payloads, switch_errors = {}, {}
    if unavailable is None:
        for ip in sorted({r.switch_ip for r in links.values()}):
            try:
                payloads[ip], _ = netsight_ports(domain, ip, refresh=refresh)
            except NetSightUnavailable as exc:
                switch_errors[ip] = exc.reason or str(exc)
            except Exception as exc:  # noqa: BLE001
                switch_errors[ip] = str(exc)[:200]

    rows = []
    counts = {"ok": 0, "extra": 0, "missing": 0, "no_port": 0, "unknown": 0, "unmapped": 0}
    for fw in fw_rows:
        link = links.get(vc.port_key(fw))
        result = None
        if link is None:
            counts["unmapped"] += 1
        elif link.switch_ip in payloads:
            result = vc.compare(fw, vc.find_port(payloads[link.switch_ip], link.port_name))
            counts[result["status"]] += 1
        else:
            counts["unknown"] += 1
        sw_port = vc.find_port(payloads.get(link.switch_ip), link.port_name) if link else None
        rows.append({"fw": fw, "link": link, "result": result, "switch_port": sw_port,
                     "switch_name": names.get(link.switch_ip, link.switch_ip) if link else "",
                     "switch_error": switch_errors.get(link.switch_ip) if link else None})

    return render_template("switches/vlan_check.html", domain=domain, rows=rows,
                           counts=counts, job=job,
                           devices=sorted(devices or [], key=lambda d: str(d.get("sysName") or d.get("ip") or "")),
                           smc_error=smc_error, unavailable=unavailable,
                           fw_errors=fw_errors, switch_errors=switch_errors)


@switches_bp.route("/vlan-check/discover", methods=["POST"])
@domain_admin_required
def vlan_check_discover():
    from webapp import vlan_check_jobs
    domain = _current_domain()
    if domain is None:
        return redirect(url_for("switches.vlan_check"))
    job_id = vlan_check_jobs.start_discovery(domain=domain, user_email=_user_email())
    return redirect(url_for("switches.vlan_check", job=job_id))


@switches_bp.route("/vlan-check/job/<job_id>")
@domain_admin_required
def vlan_check_job(job_id):
    from webapp import vlan_check_jobs
    status = vlan_check_jobs.get_status(job_id, user_email=_user_email())
    if status is None:
        return jsonify({"ok": False, "error": "unknown job"}), 404
    return jsonify({"ok": True, "state": status["state"], "progress": status["progress"],
                    "total": status["total"], "log_tail": status["log_tail"],
                    "error": status["error"]})


@switches_bp.route("/vlan-check/ports/<ip>")
@domain_admin_required
def vlan_check_ports(ip):
    """Port names of one switch, for the Map dialog's picker."""
    from webapp.netsight_objects import NetSightUnavailable, netsight_ports
    domain = _current_domain()
    if domain is None or not _is_ipv4(ip):
        return jsonify({"ok": False, "error": "bad request"}), 400
    try:
        payload, _ = netsight_ports(domain, str(ipaddress.ip_address(ip.strip())))
    except NetSightUnavailable as exc:
        return jsonify({"ok": False, "error": exc.reason or str(exc)}), 502
    ports = [{"name": p.get("portName") or "", "alias": p.get("portAlias") or "",
              "tagged": p.get("vlans") or "", "untagged": p.get("untag") or ""}
             for p in (payload or {}).get("ports") or [] if p.get("portName")]
    return jsonify({"ok": True, "ports": ports})


@switches_bp.route("/vlan-check/links", methods=["POST"])
@domain_admin_required
def vlan_check_link_save():
    """Pin (or re-pin) a firewall port to a switch port. A manual link
    replaces an LLDP one on the same firewall port."""
    from shared.db import db
    from shared.logging import audit
    from webapp import vlan_check as vc
    from webapp import vlan_check_jobs
    from webapp.models import SwitchPortLink
    from webapp.netsight_objects import NetSightUnavailable, netsight_devices, netsight_ports

    domain = _current_domain()
    if domain is None:
        return redirect(url_for("switches.vlan_check"))
    f = request.form
    engine = (f.get("engine_name") or "").strip()
    iface = (f.get("interface_id") or "").strip()
    port_name = (f.get("port_name") or "").strip()
    try:
        node_index = int(f.get("node_index") or 0)
        switch_ip = str(ipaddress.ip_address((f.get("switch_ip") or "").strip()))
    except ValueError:
        flash("Pick a switch and a firewall interface.", "danger")
        return redirect(url_for("switches.vlan_check"))

    try:
        fw_rows, _ = vlan_check_jobs.collect_firewall_ports(domain)
        devices, _ = netsight_devices(domain)
        payload, _ = netsight_ports(domain, switch_ip)
    except NetSightUnavailable as exc:
        flash(f"Can't validate the link: {exc.reason or exc}", "danger")
        return redirect(url_for("switches.vlan_check"))
    except Exception as exc:  # noqa: BLE001
        flash(f"Can't validate the link: {exc}", "danger")
        return redirect(url_for("switches.vlan_check"))
    if (engine, node_index, iface) not in {vc.port_key(r) for r in fw_rows}:
        flash("That firewall interface isn't in this Domain's inventory.", "danger")
        return redirect(url_for("switches.vlan_check"))
    if switch_ip not in {d.get("ip") for d in devices or []}:
        flash(f"{switch_ip} isn't a switch managed by this Domain's Site Engine.", "danger")
        return redirect(url_for("switches.vlan_check"))
    if vc.find_port(payload, port_name) is None:
        flash(f"Switch {switch_ip} has no port named '{port_name}'.", "danger")
        return redirect(url_for("switches.vlan_check"))

    row = SwitchPortLink.query.filter_by(domain_id=domain.id, engine_name=engine,
                                         node_index=node_index, interface_id=iface).first()
    if row is None:
        row = SwitchPortLink(domain_id=domain.id, engine_name=engine,
                             node_index=node_index, interface_id=iface)
        db.session.add(row)
    previous = f"{row.switch_ip} {row.port_name} ({row.source})" if row.switch_ip else "-"
    row.switch_ip, row.port_name, row.source = switch_ip, port_name, "manual"
    row.last_seen_at, row.created_by_id = None, _user_id()
    db.session.commit()
    audit("netsight", "link.map", target=f"{engine} n{node_index} if{iface}",
          detail=f"{switch_ip} {port_name} (was {previous})")
    flash(f"{engine} node {node_index} interface {iface} → {switch_ip} {port_name}.", "success")
    return redirect(url_for("switches.vlan_check"))


@switches_bp.route("/vlan-check/links/<int:link_id>/delete", methods=["POST"])
@domain_admin_required
def vlan_check_link_delete(link_id):
    from shared.db import db
    from shared.logging import audit
    from webapp.models import SwitchPortLink

    domain = _current_domain()
    row = db.session.get(SwitchPortLink, link_id)
    if domain is None or row is None or row.domain_id != domain.id:
        flash("Link not found.", "secondary")
        return redirect(url_for("switches.vlan_check"))
    target = f"{row.engine_name} n{row.node_index} if{row.interface_id}"
    detail = f"{row.switch_ip} {row.port_name} ({row.source})"
    db.session.delete(row)
    db.session.commit()
    audit("netsight", "link.unmap", target=target, detail=detail, status="warning")
    flash(f"Link removed: {target} ↔ {detail}.", "success")
    return redirect(url_for("switches.vlan_check"))


# ── Switch assets + credentials (Locate-host workstream A) ───────────────
#
# Domain-scoped CRUD over `switch_assets` / `switch_credentials`
# (webapp/switch_assets.py). Every lookup filters on the active Domain; a
# row from another Domain reads as "not found" so existence never leaks.
# Passwords are write-only: the forms never render them.

_ASSET_LIST = "switches.assets_list"
_CRED_LIST = "switches.credentials_list"


def _asset_for_domain(asset_id: int):
    from shared.db import db
    from webapp.models import SwitchAsset
    domain = _current_domain()
    row = db.session.get(SwitchAsset, asset_id) if domain is not None else None
    if row is None or row.domain_id != domain.id:
        return None
    return row


def _credential_for_domain(cred_id: int):
    from shared.db import db
    from webapp.models import SwitchCredential
    domain = _current_domain()
    row = db.session.get(SwitchCredential, cred_id) if domain is not None else None
    if row is None or row.domain_id != domain.id:
        return None
    return row


def _domain_credentials(domain):
    from webapp.models import SwitchCredential
    return (SwitchCredential.query.filter_by(domain_id=domain.id)
            .order_by(SwitchCredential.is_default.desc(), SwitchCredential.name).all())


def _no_domain_redirect():
    flash("No Domain selected — pick a profile first.", "warning")
    return redirect(url_for("select_profile"))


@switches_bp.route("/assets")
@domain_admin_required
def assets_list():
    from webapp import switch_assets as sa
    from webapp.models import SwitchAsset

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    from webapp import switch_discovery as sd

    assets = (SwitchAsset.query.filter_by(domain_id=domain.id)
              .order_by(SwitchAsset.is_active.desc(), SwitchAsset.ip).all())
    by_id = {a.id: a for a in assets}
    default_cred = sa.default_credential(domain.id)
    rows, pending = [], []
    for a in assets:
        if a.credential is not None and a.credential.domain_id == domain.id:
            cred_label = a.credential.name
        elif default_cred is not None:
            cred_label = "Domain default"
        else:
            cred_label = "none"
        via = by_id.get(a.discovered_via_asset_id) if a.source == "discovered" else None
        row = {"asset": a, "cred_label": cred_label,
               "via": (via.name or via.ip) if via is not None else "",
               "via_ip": via.ip if via is not None else ""}
        (pending if a.source == "discovered" and a.discovery_state == "pending" else rows).append(row)

    # Discovery watcher / one-off summary (`?discovery_job=<id>`).
    discovery_job, discovery_report = None, None
    job_id = (request.args.get("discovery_job") or "").strip()
    if job_id:
        discovery_job = sd.get_status(job_id, user_email=_user_email())
        if discovery_job is None or discovery_job.get("kind") != "discovery":
            discovery_job = None
        elif discovery_job["state"] == "done":
            discovery_report = sd.consume_report(job_id, user_email=_user_email())
        elif discovery_job["state"] == "failed":
            flash(f"Discovery failed: {discovery_job.get('error')}", "danger")
            discovery_job = None
    from webapp.switch_objects import switch_targets
    fdb_ready, fdb_skipped, _assets = switch_targets(domain.id)
    return render_template("switches/assets.html", domain=domain, rows=rows, pending=pending,
                           default_cred=default_cred, discovery_job=discovery_job,
                           discovery_job_id=job_id, discovery_report=discovery_report,
                           fdb_ready=set(fdb_ready),
                           fdb_skipped={s["ip"]: s["reason"] for s in fdb_skipped})


# ── Discovery from seeds (switch platform layer) ─────────────────────────

@switches_bp.route("/assets/discover", methods=["POST"])
@domain_admin_required
def assets_discover():
    """Breadth-first from the contactable switches through their LLDP / CDP
    neighbours; every unknown switch address becomes a PENDING discovered
    asset — never contacted until approved (webapp/switch_discovery.py)."""
    from webapp import switch_discovery as sd

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    job_id = sd.start_discovery(domain=domain, user_email=_user_email(),
                                refresh=request.form.get("refresh") == "1")
    return redirect(url_for(_ASSET_LIST, discovery_job=job_id))


@switches_bp.route("/assets/discovery/job/<job_id>")
@domain_admin_required
def assets_discovery_job(job_id):
    from webapp import switch_discovery as sd
    st = sd.get_status(job_id, user_email=_user_email())
    if st is None or st.get("kind") != "discovery":
        return jsonify({"ok": False, "error": "unknown job"}), 404
    return jsonify({"ok": True, "state": st["state"], "progress": st.get("progress", 0),
                    "total": st.get("total", 0), "log_tail": st.get("log_tail", [])[-10:],
                    "error": st.get("error")})


def _discovery_decide(domain, assets, action: str) -> None:
    from shared.db import db
    from webapp import switch_discovery as sd
    if action == "approve":
        # Approval lets the Domain's switch credential be sent, on first-use
        # trust, to an address that came from an unauthenticated LLDP / CDP
        # announcement — the same decision as pinning a host key, so it is
        # Super Admin only. Domain Admins can discover and reject.
        from webapp.auth_roles import is_super_admin
        if not is_super_admin():
            flash("Only a Super Admin can approve a discovered switch.", "danger")
            return
    fn = sd.approve if action == "approve" else sd.reject
    done, refused = [], []
    for a in assets:
        ok, msg = fn(domain, a, user_email=_user_email())
        (done if ok else refused).append(msg)
    db.session.commit()
    if done:
        flash(("Approved: " if action == "approve" else "Rejected: ") + "; ".join(done[:10])
              + (f" (+{len(done) - 10} more)" if len(done) > 10 else ""), "success")
    for msg in refused[:10]:
        flash(f"Not {action}d: {msg}", "danger")


@switches_bp.route("/assets/<int:asset_id>/approve", methods=["POST"], defaults={"action": "approve"})
@switches_bp.route("/assets/<int:asset_id>/reject", methods=["POST"], defaults={"action": "reject"})
@domain_admin_required
def asset_discovery_decide(asset_id, action):
    """Approve (Super Admin) / Reject (Domain Admin+) one discovered switch."""
    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    asset = _asset_for_domain(asset_id)
    if asset is None:
        flash("Switch not found.", "secondary")
        return redirect(url_for(_ASSET_LIST))
    _discovery_decide(domain, [asset], action)
    return redirect(url_for(_ASSET_LIST))


@switches_bp.route("/assets/discovery/bulk", methods=["POST"])
@domain_admin_required
def assets_discovery_bulk():
    """Approve / Reject the ticked pending switches."""
    action = request.form.get("action") or ""
    if action not in ("approve", "reject"):
        flash("Unknown action.", "danger")
        return redirect(url_for(_ASSET_LIST))
    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    ids = []
    for raw in request.form.getlist("asset_ids"):
        try:
            ids.append(int(raw))
        except ValueError:
            continue
    assets = [a for a in (_asset_for_domain(i) for i in ids) if a is not None]
    if not assets:
        flash("Tick at least one pending switch.", "warning")
        return redirect(url_for(_ASSET_LIST))
    _discovery_decide(domain, assets, action)
    return redirect(url_for(_ASSET_LIST))


@switches_bp.route("/assets/suggest-roles", methods=["POST"])
@domain_admin_required
def assets_suggest_roles():
    """Build the Domain's switch topology (NetSight ports, the switches' own
    LLDP / CDP neighbours for the ones NetSight lacks) and suggest core / distribution / access on
    every asset whose role an operator has not set."""
    from webapp.switch_topology import suggest_roles

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    try:
        s = suggest_roles(domain, refresh=request.form.get("refresh") == "1",
                          user_email=_user_email())
    except Exception as exc:  # noqa: BLE001
        log.exception("suggest roles failed for %s", domain.slug)
        flash(f"Suggest roles failed: {str(exc)[:300]}", "danger")
        return redirect(url_for(_ASSET_LIST))
    topo = s["topology"]
    own = sum(v for k, v in topo.items() if k not in ("netsight", "none", "cached", "fetched"))
    flash("Roles suggested: %d core, %d distribution, %d access, %d unknown — %d changed, "
          "%d set by an operator kept; %d dual-homed (redundant uplinks). Topology from NetSight "
          "for %d switch(es), the switch's own neighbours over SSH (LLDP / CDP) for %d, none for %d."
          % (s["core"], s["distribution"], s["access"], s["unknown"], s["changed"], s["kept"],
             s.get("dual_homed", 0), topo.get("netsight", 0), own, topo.get("none", 0)),
          "success" if s["core"] else "warning")
    if s.get("netsight_error"):
        flash(f"NetSight unavailable — topology came from SSH only: {s['netsight_error']}", "warning")
    return redirect(url_for(_ASSET_LIST))


@switches_bp.route("/assets/sync", methods=["POST"])
@domain_admin_required
def assets_sync():
    from webapp import switch_assets as sa
    from webapp.netsight_objects import NetSightUnavailable

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    try:
        summary = sa.sync_from_netsight(domain)
    except NetSightUnavailable as exc:
        flash(f"NetSight unavailable: {exc.reason or exc}", "danger")
        return redirect(url_for(_ASSET_LIST))
    except Exception as exc:  # noqa: BLE001
        log.exception("switch asset sync failed for %s", domain.slug)
        flash(f"Sync failed: {str(exc)[:300]}", "danger")
        return redirect(url_for(_ASSET_LIST))
    flash("Synced from NetSight: %s added, %s updated, %s unchanged, %s deactivated." % (
        summary["added"], summary["updated"], summary["unchanged"], summary["deactivated"]),
        "success")
    return redirect(url_for(_ASSET_LIST))


def _asset_form_defaults(asset=None) -> dict:
    return {
        "ip": asset.ip if asset else "",
        "name": asset.name if asset else "",
        "vendor": asset.vendor if asset else "extreme",
        "model": asset.model if asset else "",
        "os_family": asset.os_family if asset else "unknown",
        "ssh_port": str(asset.ssh_port if asset else 22),
        "credential_id": str(asset.credential_id or "") if asset else "",
        "action_credential_id": str(asset.action_credential_id or "") if asset else "",
        "is_active": asset.is_active if asset else True,
        "role": (asset.role or "") if asset else "",
        "role_pinned": bool(asset and asset.role_source == "operator"),
    }


def _parse_asset_form(domain, asset=None):
    """Validate the manual-asset form. Returns (values, errors)."""
    from webapp import switch_assets as sa
    from webapp.models import SwitchAsset

    f = request.form
    values = {k: (f.get(k) or "").strip() for k in
              ("ip", "name", "vendor", "model", "os_family", "ssh_port", "credential_id")}
    values["is_active"] = f.get("is_active") == "1"
    errors = []
    # Topology role — not a security boundary, any Domain Admin edits it.
    from webapp.switch_topology import ROLES
    values["_role"] = (f.get("role") or "").strip().lower()
    values["_role_pinned"] = f.get("role_pinned") == "1"
    if values["_role"] not in ("",) + ROLES:
        errors.append("Unknown role.")
    try:
        values["ip"] = str(ipaddress.ip_address(values["ip"]))
    except ValueError:
        errors.append("IP must be a valid IPv4 or IPv6 address.")
    if values["ip"] and not errors:
        clash = SwitchAsset.query.filter_by(domain_id=domain.id, ip=values["ip"]).first()
        if clash is not None and (asset is None or clash.id != asset.id):
            errors.append(f"A switch with IP {values['ip']} already exists in this Domain.")
    if values["os_family"] not in sa.OS_FAMILIES:
        errors.append("Unknown OS family.")
    values["vendor"] = values["vendor"][:32] or "unknown"
    values["name"] = values["name"][:255]
    values["model"] = values["model"][:128]
    try:
        port = int(values["ssh_port"] or 22)
        if not 1 <= port <= 65535:
            raise ValueError
        values["ssh_port"] = port
    except ValueError:
        errors.append("SSH port must be between 1 and 65535.")
    if values["credential_id"]:
        try:
            cred = _credential_for_domain(int(values["credential_id"]))
        except ValueError:
            cred = None
        if cred is None or cred.is_privileged:
            errors.append("Pick a read credential of this Domain (or leave it on the Domain default) — "
                          "a privileged credential is never used for reads.")
            cred = None
        values["credential_id"] = cred.id if cred else None
    else:
        values["credential_id"] = None
    # The privileged (action) credential: only a Super Admin binds it (it is
    # the login that can change switches). Others keep the current binding.
    from webapp.auth_roles import is_super_admin as _is_super
    raw_action = (f.get("action_credential_id") or "").strip()
    if _is_super():
        if raw_action:
            try:
                acred = _credential_for_domain(int(raw_action))
            except ValueError:
                acred = None
            if acred is None or not acred.is_privileged:
                errors.append("Pick a privileged credential of this Domain for actions.")
                acred = None
            values["action_credential_id"] = acred.id if acred else None
        else:
            values["action_credential_id"] = None
    else:
        values["_keep_action_credential"] = True
    # Pinning a host key is what lets FlexEdge send a credential to a host, so
    # only a Super Admin may set it (a Domain Admin could otherwise pin a key of
    # a machine they control on a manual asset and collect the switch password).
    from webapp.auth_roles import is_super_admin
    from shared.switch_ssh_runner import normalise_host_key
    raw_key = (f.get("ssh_host_key") or "").strip()
    values["_host_key_clear"] = f.get("ssh_host_key_clear") == "1"
    values["_host_key"] = None
    if (raw_key or values["_host_key_clear"]) and not is_super_admin():
        errors.append("Only a Super Admin can pin or clear an SSH host key.")
    elif raw_key:
        key = normalise_host_key(raw_key)
        if not key:
            errors.append("Host key must be '<type> <base64>', e.g. the ssh-rsa line from ssh-keyscan.")
        values["_host_key"] = key or None
    return values, errors


def _asset_form_from_values(form, values) -> dict:
    out = dict(form)
    for k, v in values.items():
        if k.startswith("_"):
            continue
        out[k] = v if k == "is_active" else ("" if v is None else str(v))
    out["role"] = values.get("_role", out.get("role", ""))
    out["role_pinned"] = values.get("_role_pinned", out.get("role_pinned", False))
    return out


def _apply_role(asset, values) -> str:
    """Role from the asset form. A changed role, or the "pinned" box, makes
    it the operator's (Suggest roles never overwrites it); "unknown" hands
    the switch back to the suggestions. Returns an audit note."""
    role, pinned = values.pop("_role", ""), values.pop("_role_pinned", False)
    before = (asset.role or "", asset.role_source or "")
    if not role:
        asset.role, asset.role_source, asset.role_reason = "", "", ""
    elif role != (asset.role or "") or pinned:
        if (role, "operator") != before:
            asset.role_reason = f"set by {_user_email() or 'an operator'}"[:255]
        asset.role, asset.role_source = role, "operator"
    elif asset.role_source == "operator":
        asset.role_source = ""               # unpinned: the next suggestion may replace it
    after = (asset.role or "", asset.role_source or "")
    return "" if after == before else f" role {before[0] or '-'}/{before[1] or '-'} → {after[0] or '-'}/{after[1] or '-'}"


@switches_bp.route("/assets/new", methods=["GET", "POST"])
@domain_admin_required
def asset_new():
    from shared.db import db
    from shared.logging import audit
    from webapp import switch_assets as sa
    from webapp.models import SwitchAsset

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    form = _asset_form_defaults()
    if request.method == "POST":
        values, errors = _parse_asset_form(domain)
        form = _asset_form_from_values(form, values)
        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            new_key = values.pop("_host_key")
            values.pop("_host_key_clear")
            values.pop("_keep_action_credential", None)
            role_values = {"_role": values.pop("_role"), "_role_pinned": values.pop("_role_pinned")}
            asset = SwitchAsset(domain_id=domain.id, source="manual", **values)
            _apply_role(asset, role_values)
            if new_key:
                asset.ssh_host_key, asset.ssh_host_key_source = new_key, "super_admin"
            db.session.add(asset)
            db.session.commit()
            audit("switches", "asset.create", target=asset.ip,
                  detail=f"{asset.name or '-'} {asset.vendor}/{asset.os_family} ssh={asset.ssh_port} "
                         f"credential={asset.credential_id or 'default'}", domain_id=domain.id)
            flash(f"Switch {asset.ip} added.", "success")
            return redirect(url_for(_ASSET_LIST))
    return render_template("switches/asset_form.html", domain=domain, asset=None, form=form,
                           credentials=_domain_credentials(domain), os_families=sa.OS_FAMILIES)


@switches_bp.route("/assets/<int:asset_id>/edit", methods=["GET", "POST"])
@domain_admin_required
def asset_edit(asset_id):
    from shared.db import db
    from shared.logging import audit
    from webapp import switch_assets as sa

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    asset = _asset_for_domain(asset_id)
    if asset is None:
        flash("Switch not found.", "secondary")
        return redirect(url_for(_ASSET_LIST))
    form = _asset_form_defaults(asset)
    if request.method == "POST":
        values, errors = _parse_asset_form(domain, asset)
        form = _asset_form_from_values(form, values)
        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            before = f"{asset.ip} {asset.name!r} cred={asset.credential_id or 'default'}"
            new_key, clear_key = values.pop("_host_key"), values.pop("_host_key_clear")
            values.pop("_keep_action_credential", None)
            role_values = {"_role": values.pop("_role"), "_role_pinned": values.pop("_role_pinned")}
            old_endpoint = (asset.ip, asset.ssh_port)
            # NetSight and discovered rows take their identity (IP) from their
            # source — only the SSH port is editable, and only by a Super Admin.
            locked = asset.source in ("netsight", "discovered")
            new_endpoint = ((asset.ip if locked else values["ip"]), values["ssh_port"])
            from webapp.auth_roles import is_super_admin
            if (new_endpoint != old_endpoint and not is_super_admin()
                    and (asset.ssh_host_key or locked)):
                # Repointing a trusted switch (pinned key, or NetSight row that
                # would be TOFU'd at the new endpoint) could route the switch
                # credential to another host — Super Admin only.
                flash("Only a Super Admin can change the IP or SSH port of a switch that has a "
                      "pinned host key, is synced from NetSight or was discovered.", "danger")
                return render_template("switches/asset_form.html", domain=domain, asset=asset,
                                       form=form, credentials=_domain_credentials(domain),
                                       os_families=sa.OS_FAMILIES)
            if locked:
                # Identity fields belong to NetSight / to the discovery on these rows.
                for k in ("ssh_port", "credential_id", "action_credential_id"):
                    if k in values:
                        setattr(asset, k, values[k])
                # A discovered switch is activated by Approve, never by the form.
                if asset.source != "discovered":
                    asset.is_active = values["is_active"]
                if values["os_family"] != "unknown" or asset.source == "discovered":
                    asset.os_family = values["os_family"]
            else:
                for k, v in values.items():
                    setattr(asset, k, v)
            key_note = ""
            if (asset.ip, asset.ssh_port) != old_endpoint and asset.ssh_host_key:
                # A pinned key belongs to an endpoint: repointing the asset must
                # not carry trust (and the credential) over to a different host.
                asset.ssh_host_key, asset.ssh_host_key_source = "", ""
                key_note = " host key cleared (endpoint changed)"
            if clear_key:
                asset.ssh_host_key, asset.ssh_host_key_source = "", ""
                key_note = " host key cleared"
            if new_key:
                asset.ssh_host_key, asset.ssh_host_key_source = new_key, "super_admin"
                key_note = " host key pinned"
            key_note += _apply_role(asset, role_values)
            db.session.commit()
            audit("switches", "asset.update", target=asset.ip,
                  detail=f"was {before}; now {asset.name!r} ssh={asset.ssh_port} "
                         f"cred={asset.credential_id or 'default'} "
                         f"action_cred={asset.action_credential_id or 'default'} "
                         f"active={asset.is_active}{key_note}",
                  domain_id=domain.id)
            flash(f"Switch {asset.ip} updated.", "success")
            return redirect(url_for(_ASSET_LIST))
    return render_template("switches/asset_form.html", domain=domain, asset=asset, form=form,
                           credentials=_domain_credentials(domain), os_families=sa.OS_FAMILIES)


@switches_bp.route("/assets/<int:asset_id>/delete", methods=["POST"])
@domain_admin_required
def asset_delete(asset_id):
    from shared.db import db
    from shared.logging import audit

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    asset = _asset_for_domain(asset_id)
    if asset is None:
        flash("Switch not found.", "secondary")
        return redirect(url_for(_ASSET_LIST))
    target, detail = asset.ip, f"{asset.name or '-'} ({asset.source})"
    db.session.delete(asset)
    db.session.commit()
    audit("switches", "asset.delete", target=target, detail=detail, status="warning",
          domain_id=domain.id)
    flash(f"Switch {target} removed.", "success")
    return redirect(url_for(_ASSET_LIST))


# ── Credentials ──────────────────────────────────────────────────────────

@switches_bp.route("/credentials")
@domain_admin_required
def credentials_list():
    from webapp.models import SwitchAsset

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    creds = _domain_credentials(domain)
    usage = {}
    for a in SwitchAsset.query.filter_by(domain_id=domain.id).all():
        for cid in (a.credential_id, a.action_credential_id):
            if cid:
                usage[cid] = usage.get(cid, 0) + 1
    return render_template("switches/credentials.html", domain=domain, credentials=creds,
                           usage=usage)


def _cred_form_defaults(cred=None) -> dict:
    return {
        "name": cred.name if cred else "",
        "username": cred.username if cred else "",
        "os_family": cred.os_family if cred else "",
        "notes": cred.notes if cred else "",
        "is_default": cred.is_default if cred else False,
        "is_privileged": cred.is_privileged if cred else False,
    }


_PRIVILEGED_SUPER_ONLY = ("Only a Super Admin can create, edit, delete or make default a privileged "
                          "(action) credential — it is the login that can change switches.")


def _privileged_guard(cred) -> bool:
    """True when the current user may manage `cred` (a privileged
    credential needs a Super Admin)."""
    from webapp.auth_roles import is_super_admin
    return not (cred is not None and cred.is_privileged and not is_super_admin())


def _parse_cred_form(domain, cred=None):
    """Validate the credential form. Returns (values, password, errors).
    The password is never echoed back into the form."""
    from webapp import switch_assets as sa
    from webapp.models import SwitchCredential

    f = request.form
    values = {k: (f.get(k) or "").strip() for k in ("name", "username", "os_family", "notes")}
    values["name"], values["username"] = values["name"][:64], values["username"][:64]
    values["is_default"] = f.get("is_default") == "1"
    # The kind is chosen at creation and never changes afterwards.
    values["is_privileged"] = (f.get("is_privileged") == "1") if cred is None else cred.is_privileged
    password = f.get("password") or ""
    errors = []
    if not values["name"]:
        errors.append("Name is required.")
    if not values["username"]:
        errors.append("Username is required.")
    if values["os_family"] and values["os_family"] not in sa.OS_FAMILIES:
        errors.append("Unknown OS family.")
    # An empty password is allowed: EXOS's built-in read-only `user` account
    # has none. On edit, blank means "keep"; tick `clear_password` to blank it.
    if cred is not None and not password and f.get("clear_password") == "1":
        values["password_set"] = True        # explicit "no password" on edit
    else:
        values["password_set"] = cred is None or bool(password)
    if values["name"]:
        clash = SwitchCredential.query.filter_by(domain_id=domain.id, name=values["name"]).first()
        if clash is not None and (cred is None or clash.id != cred.id):
            errors.append(f"A credential named '{values['name']}' already exists in this Domain.")
    return values, password, errors


def _set_default(domain, cred):
    """Make `cred` the Domain's only default OF ITS KIND (read / privileged)
    — enforced in code, not DB."""
    from webapp.models import SwitchCredential
    for other in SwitchCredential.query.filter_by(domain_id=domain.id, is_default=True,
                                                  is_privileged=bool(cred.is_privileged)).all():
        if other.id != cred.id:
            other.is_default = False
    cred.is_default = True


@switches_bp.route("/credentials/new", methods=["GET", "POST"])
@domain_admin_required
def credential_new():
    from shared.db import db
    from shared.logging import audit
    from webapp import switch_assets as sa
    from webapp.models import SwitchCredential

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    form = _cred_form_defaults()
    if request.method == "POST":
        values, password, errors = _parse_cred_form(domain)
        form = {**form, **values}
        from webapp.auth_roles import is_super_admin
        if values["is_privileged"] and not is_super_admin():
            errors.append(_PRIVILEGED_SUPER_ONLY)
        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            cred = SwitchCredential(domain_id=domain.id, name=values["name"],
                                    username=values["username"], os_family=values["os_family"],
                                    notes=values["notes"], created_by_id=_user_id(),
                                    is_privileged=values["is_privileged"])
            cred.password = password
            db.session.add(cred)
            db.session.flush()
            if values["is_default"] or sa.default_credential(
                    domain.id, privileged=values["is_privileged"]) is None:
                _set_default(domain, cred)
            db.session.commit()
            audit("switches", "credential.create", target=cred.name,
                  detail=f"user={cred.username} os={cred.os_family or '-'} default={cred.is_default} "
                         f"privileged={cred.is_privileged}",
                  domain_id=domain.id)
            flash(f"Credential '{cred.name}' created.", "success")
            return redirect(url_for(_CRED_LIST))
    return render_template("switches/credential_form.html", domain=domain, cred=None, form=form,
                           os_families=sa.OS_FAMILIES)


@switches_bp.route("/credentials/<int:cred_id>/edit", methods=["GET", "POST"])
@domain_admin_required
def credential_edit(cred_id):
    from shared.db import db
    from shared.logging import audit
    from webapp import switch_assets as sa

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    cred = _credential_for_domain(cred_id)
    if cred is None:
        flash("Credential not found.", "secondary")
        return redirect(url_for(_CRED_LIST))
    if not _privileged_guard(cred):
        flash(_PRIVILEGED_SUPER_ONLY, "danger")
        return redirect(url_for(_CRED_LIST))
    form = _cred_form_defaults(cred)
    if request.method == "POST":
        values, password, errors = _parse_cred_form(domain, cred)
        form = {**form, **values}
        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            cred.name, cred.username = values["name"], values["username"]
            cred.os_family, cred.notes = values["os_family"], values["notes"]
            if values["password_set"]:
                cred.password = password
            if values["is_default"]:
                _set_default(domain, cred)
            db.session.commit()
            audit("switches", "credential.update", target=cred.name,
                  detail=f"user={cred.username} os={cred.os_family or '-'} "
                         f"default={cred.is_default}{' password changed' if values['password_set'] else ''}",
                  domain_id=domain.id)
            flash(f"Credential '{cred.name}' updated.", "success")
            return redirect(url_for(_CRED_LIST))
    return render_template("switches/credential_form.html", domain=domain, cred=cred, form=form,
                           os_families=sa.OS_FAMILIES)


@switches_bp.route("/credentials/<int:cred_id>/delete", methods=["POST"])
@domain_admin_required
def credential_delete(cred_id):
    from shared.db import db
    from shared.logging import audit
    from webapp.models import SwitchAsset

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    cred = _credential_for_domain(cred_id)
    if cred is None:
        flash("Credential not found.", "secondary")
        return redirect(url_for(_CRED_LIST))
    if not _privileged_guard(cred):
        flash(_PRIVILEGED_SUPER_ONLY, "danger")
        return redirect(url_for(_CRED_LIST))
    name = cred.name
    unbound = 0
    for a in SwitchAsset.query.filter_by(domain_id=domain.id, credential_id=cred.id).all():
        a.credential_id = None   # falls back to the Domain default
        unbound += 1
    for a in SwitchAsset.query.filter_by(domain_id=domain.id, action_credential_id=cred.id).all():
        a.action_credential_id = None   # falls back to the Domain's privileged default
        unbound += 1
    db.session.delete(cred)
    db.session.commit()
    audit("switches", "credential.delete", target=name,
          detail=f"{unbound} switch(es) reverted to the Domain default", status="warning",
          domain_id=domain.id)
    flash(f"Credential '{name}' deleted"
          + (f"; {unbound} switch(es) now use the Domain default." if unbound else "."), "success")
    return redirect(url_for(_CRED_LIST))


@switches_bp.route("/credentials/<int:cred_id>/make-default", methods=["POST"])
@domain_admin_required
def credential_make_default(cred_id):
    from shared.db import db
    from shared.logging import audit

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    cred = _credential_for_domain(cred_id)
    if cred is None:
        flash("Credential not found.", "secondary")
        return redirect(url_for(_CRED_LIST))
    if not _privileged_guard(cred):
        flash(_PRIVILEGED_SUPER_ONLY, "danger")
        return redirect(url_for(_CRED_LIST))
    _set_default(domain, cred)
    db.session.commit()
    audit("switches", "credential.default", target=cred.name,
          detail=f"privileged={cred.is_privileged}", domain_id=domain.id)
    flash(f"'{cred.name}' is now the Domain default "
          f"{'privileged (action)' if cred.is_privileged else 'read'} credential.", "success")
    return redirect(url_for(_CRED_LIST))


# ── Locate host on switch port (Locate-host workstream D) ────────────────
#
# Locate can be started from other pages (DHCP scope / leases, the MAC
# table). They pass `back` (scope | leases | fdb) + `back_id`; the pair is
# validated against the active Domain and turned into a URL with url_for
# here — a URL is never taken from the request, so it cannot redirect
# anywhere else.

BACK_KINDS = ("scope", "leases", "fdb")


def _parse_back(kind, raw_id, domain):
    """`{"kind", "id"}` for a valid back context in `domain`, else None (a
    scope / asset of another Domain, or anything malformed, is ignored)."""
    from shared.db import db
    from webapp.models import DhcpScope, SwitchAsset

    kind = (kind or "").strip()
    raw_id = str(raw_id or "").strip()
    if domain is None or kind not in BACK_KINDS or not raw_id.isdigit():
        return None
    model = SwitchAsset if kind == "fdb" else DhcpScope
    row = db.session.get(model, int(raw_id))
    if row is None or row.domain_id != domain.id:
        return None
    return {"kind": kind, "id": row.id}


def _back_view(back, domain):
    """`{"url", "label", "kind", "id"}` for the result page's back link
    (re-validated: the Domain may have been switched since the start)."""
    back = _parse_back((back or {}).get("kind"), (back or {}).get("id"), domain) if back else None
    if back is None:
        return None
    if back["kind"] == "scope":
        return dict(back, url=url_for("dhcp.scope_detail", scope_id=back["id"]), label="Back to scope")
    if back["kind"] == "leases":
        return dict(back, url=url_for("dhcp.scope_leases", scope_id=back["id"]), label="Back to leases")
    return dict(back, url=url_for("switches.asset_fdb", asset_id=back["id"]), label="Back to MAC table")


@switches_bp.route("/locate")
@domain_admin_required
def locate_host():
    """Form (MAC + optional IP). `?job=<id>` renders the watcher while the
    job runs and the result cards once it is done (the in-memory report
    is consumed on that render — reload after that and it is gone)."""
    from webapp import locate_host as lh

    domain = _current_domain()
    if domain is None:
        return render_template("switches/locate.html", domain=None, job=None, report=None,
                               form={"mac": "", "ip": ""}, assets_ready=0, assets_total=0,
                               back=None,
                               unavailable={"kind": "no_domain",
                                            "reason": "No Domain selected — pick a profile first."})

    job, report = None, None
    job_id = (request.args.get("job") or "").strip()
    if job_id:
        job = lh.get_status(job_id, user_email=_user_email())
        if job is None:
            flash("That locate run is no longer available (results are kept for 15 minutes).",
                  "secondary")
            return redirect(url_for("switches.locate_host"))
        if job.get("kind") == "bulk" and job.get("scan_record_id"):
            # Locate all lives on the scan's page (watcher + persisted columns).
            return redirect(url_for("scan_history.detail", scan_id=job["scan_record_id"],
                                    locate_job=job_id))
        if job["state"] == "done":
            report = lh.consume_report(job_id, user_email=_user_email())
        elif job["state"] == "failed":
            flash(f"Locate failed: {job.get('error')}", "danger")
            b = job.get("back") or {}
            return redirect(url_for("switches.locate_host", mac=job.get("mac", ""),
                                    ip=job.get("ip", ""), back=b.get("kind"), back_id=b.get("id")))
        back = _back_view(job.get("back"), domain)
    else:
        back = _back_view({"kind": request.args.get("back"), "id": request.args.get("back_id")}, domain)

    from webapp.switch_objects import switch_targets
    targets, _skipped, assets = switch_targets(domain.id)
    cores = [t["name"] for t in targets.values() if t.get("role") == "core"]
    form = {"mac": (request.args.get("mac") or (job or {}).get("mac") or "").strip(),
            "ip": (request.args.get("ip") or (job or {}).get("ip") or "").strip(),
            "refresh": _refresh_requested()}
    return render_template("switches/locate.html", domain=domain, job=job, report=report,
                           form=form, assets_ready=len(targets), assets_total=len(assets),
                           cores=cores, unavailable=None, back=back)


def _resolve_locate_query(domain, query: str, back):
    """The header search box of the DHCP scope page: a MAC goes straight to
    Locate; an IPv4 is turned into a MAC FlexEdge already knows (the scope's
    reservations, its cached lease view, the Domain's reservations and
    engine scans) — never by asking the firewall. Returns `(mac, ip, error)`."""
    from shared.db import db
    from shared.switch_drivers import normalise_mac
    from webapp import locate_host as lh
    from webapp.models import DhcpScope

    q = (query or "").strip()
    if normalise_mac(q):
        return q, "", None
    if not _is_ipv4(q):
        return "", "", f"{q!r} is neither a MAC address nor an IPv4 address."
    ip = str(ipaddress.ip_address(q))
    scope = None
    if back and back["kind"] in ("scope", "leases"):
        scope = db.session.get(DhcpScope, back["id"])
    mac, _source = lh.mac_for_ip(domain.id, ip, scope=scope)
    if not mac:
        return "", ip, (f"No MAC address is known for {ip} — it is not in this scope's reservations, "
                        "the last lease view or the Domain's engine scans. Open the leases (or scan "
                        "the subnet) first, or enter the MAC.")
    return mac, ip, None


@switches_bp.route("/locate", methods=["POST"])
@domain_admin_required
def locate_host_start():
    from webapp import locate_host as lh

    domain = _current_domain()
    if domain is None:
        return redirect(url_for("switches.locate_host"))
    back = _parse_back(request.form.get("back"), request.form.get("back_id"), domain)
    mac = (request.form.get("mac") or "").strip()
    ip = (request.form.get("ip") or "").strip()
    query = (request.form.get("query") or "").strip()
    if not mac and query:
        mac, ip, error = _resolve_locate_query(domain, query, back)
        if error:
            flash(error, "warning")
            bv = _back_view(back, domain)
            return redirect(bv["url"] if bv else url_for("switches.locate_host", ip=ip))
    if ip and not _is_ipv4(ip):
        flash(f"{ip!r} is not an IPv4 address.", "danger")
        return redirect(url_for("switches.locate_host", mac=mac))
    scan_record_id = None
    raw = (request.form.get("scan_record_id") or "").strip()
    if raw.isdigit():
        from webapp.models import EngineScanRecord
        # Persisting onto a scan host row is Domain-scoped: another Domain's
        # scan id is ignored (the locate still runs, nothing is written).
        if EngineScanRecord.query.filter_by(id=int(raw), domain_id=domain.id).first() is not None:
            scan_record_id = int(raw)
    try:
        job_id = lh.start_locate(domain=domain, mac=mac, ip=ip, user_email=_user_email(),
                                 scan_record_id=scan_record_id,
                                 refresh=request.form.get("refresh") == "1", back=back)
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("switches.locate_host", mac=mac, ip=ip,
                                back=(back or {}).get("kind"), back_id=(back or {}).get("id")))
    return redirect(url_for("switches.locate_host", job=job_id))


@switches_bp.route("/locate/bulk", methods=["POST"])
@domain_admin_required
def locate_host_bulk():
    """Locate all — every host with a MAC of one scan record of the active
    Domain. The watcher and the results live on the scan's page."""
    from webapp import locate_host as lh

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    raw = (request.form.get("scan_record_id") or "").strip()
    if not raw.isdigit():
        flash("No scan given.", "danger")
        return redirect(url_for("scan_history.history"))
    try:
        job_id = lh.start_locate_bulk(domain=domain, scan_record_id=int(raw),
                                      user_email=_user_email(),
                                      refresh=request.form.get("refresh") == "1")
    except ValueError as exc:
        flash(str(exc), "warning")
        return redirect(url_for("scan_history.detail", scan_id=int(raw)))
    return redirect(url_for("scan_history.detail", scan_id=int(raw), locate_job=job_id))


@switches_bp.route("/locate/job/<job_id>")
@domain_admin_required
def locate_host_job(job_id):
    from webapp import locate_host as lh
    status = lh.get_status(job_id, user_email=_user_email())
    if status is None:
        return jsonify({"ok": False, "error": "unknown job"}), 404
    return jsonify({"ok": True, "state": status["state"], "progress": status["progress"],
                    "total": status["total"], "log_tail": status["log_tail"],
                    "phase": status.get("phase"), "phase_label": status.get("phase_label") or "",
                    "kind": status.get("kind") or "single", "error": status["error"]})


# ── MAC table (FDB) of one switch asset ──────────────────────────────────

@switches_bp.route("/assets/<int:asset_id>/fdb")
@domain_admin_required
def asset_fdb(asset_id):
    """The hosts learned on the ports of one switch (its FDB, Live-cached),
    each port classified edge / uplink / firewall from the topology that is
    already available, each MAC enriched with what FlexEdge knows about it
    in this Domain (webapp/switch_fdb_view.py). `?refresh=1` re-reads the
    switch; `?port=` / `?vlan=` / `?q=` filter before the row cap."""
    from webapp import switch_fdb_view as fv

    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    asset = _asset_for_domain(asset_id)
    if asset is None:
        flash("Switch not found.", "secondary")
        return redirect(url_for(_ASSET_LIST))
    filters = {k: (request.args.get(k) or "").strip()[:64] for k in ("port", "vlan", "q")}
    view = fv.build(domain, asset, refresh=_refresh_requested(), user_email=_user_email(), **filters)
    return render_template("switches/fdb.html", domain=domain, asset=asset, view=view,
                           default_filter=fv.default_filter(view), max_rows=fv.MAX_ROWS)


# ── Port actions (2026-11-16 — docs/Switches-PortActions.md) ─────────────
#
# Operator+ may REQUEST an action; it goes through the Change Queue
# (webapp/switch_actions.py): queued for a Domain Admin's push, or pushed at
# once for Domain Admin+ / the `switches` bypass. Eligibility is enforced
# server-side on a fresh read, at request time and again at push time.

def _port_redirect(asset_id, port):
    return redirect(url_for("switches.port_view", asset_id=asset_id, port=port))


@switches_bp.route("/assets/<int:asset_id>/ports")
@domain_operator_required
def port_pick(asset_id):
    """Port picker for one switch (`?port=` jumps to the port page)."""
    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    asset = _asset_for_domain(asset_id)
    if asset is None:
        flash("Switch not found.", "secondary")
        return redirect(url_for("changes.index"))
    port = (request.args.get("port") or "").strip()
    if port:
        return _port_redirect(asset.id, port)
    return render_template("switches/port.html", domain=domain, asset=asset, port="", view=None,
                           will_run_now=False, recent=[], labels={})


@switches_bp.route("/assets/<int:asset_id>/ports/<path:port>")
@domain_operator_required
def port_view(asset_id, port):
    """One switch port: live detail (read credential) + the action panel."""
    from webapp import switch_actions as sa_
    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    asset = _asset_for_domain(asset_id)
    if asset is None:
        flash("Switch not found.", "secondary")
        return redirect(url_for("changes.index"))
    view = sa_.preview(domain, asset, port, user_email=_user_email())
    return render_template("switches/port.html", domain=domain, asset=asset, port=view["port"],
                           view=view, will_run_now=sa_.will_run_now(),
                           recent=sa_.recent_changes(domain.id, asset.id, view["port"]),
                           labels=sa_.ACTION_LABELS)


@switches_bp.route("/assets/<int:asset_id>/ports/<path:port>/action", methods=["POST"])
@domain_operator_required
def port_action(asset_id, port):
    from webapp import switch_actions as sa_
    domain = _current_domain()
    if domain is None:
        return _no_domain_redirect()
    asset = _asset_for_domain(asset_id)
    if asset is None:
        flash("Switch not found.", "secondary")
        return redirect(url_for("changes.index"))
    action = (request.form.get("action") or "").strip()
    params = sa_.parse_params(action, request.form)
    save = request.form.get("save") == "1"
    status, change, message = sa_.request_action(domain, asset, port, action, params, save=save,
                                                 user_email=_user_email())
    category = {"refused": "danger", "noop": "info", "queued": "warning", "applied": "success",
                "push_failed": "danger"}.get(status, "secondary")
    flash(message, category)
    return _port_redirect(asset.id, port)


@switches_bp.route("/actions/<int:change_id>/retry", methods=["POST"])
@domain_operator_required
def port_action_retry(change_id):
    """Re-queue a FAILED port action (never automatic). The push re-runs the
    whole pre-check on a fresh read — an already-applied change is a no-op."""
    from shared.db import db
    from webapp import switch_actions as sa_
    from webapp.models import PendingChange
    domain = _current_domain()
    change = db.session.get(PendingChange, change_id)
    # Same gate as the Change Queue's row actions: the requester or a Domain
    # Admin+ of that Domain; anything else reads as "not found" and changes
    # nothing. Whether the retry pushes is decided by the push rights
    # (sa_.will_run_now) — an Operator's retry only re-queues it.
    if domain is None or change is None or change.domain_id != domain.id \
            or change.operation != sa_.OPERATION or not sa_.may_retry(change):
        flash("Change not found.", "secondary")
        return redirect(url_for("changes.index"))
    status, change, message = sa_.retry(change)
    flash(message, {"refused": "danger", "queued": "warning", "applied": "success",
                    "push_failed": "danger"}.get(status, "secondary"))
    return redirect(request.referrer or url_for("changes.index"))
