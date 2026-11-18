"""
FlexEdgeAdmin — switch port actions ↔ Change Queue glue (2026-11-16).

The first WRITE capability of the switch platform layer. Operator guide:
docs/Switches-PortActions.md; flow: docs/flows/switch-port-action.mmd.

Standing rules enforced here:

* **Writes go through the Change Queue.** Every action becomes a
  `PendingChange(operation="switch_port_action", feature_source="switches")`.
  An Operator's request waits for a Domain Admin's push; a Domain Admin (or
  a user with the `switches` bypass) gets it pushed at once — the DHCP
  reservation pattern (webapp/dhcp_reservation_queue.py). Unlike DHCP, a
  bypass push keeps its queue row: the row carries the line-by-line record.
* **Eligibility is server-side, twice** — at request time AND at push time,
  each on a FRESH (uncached) read of the port with the READ credential:
  LAG ports / members refused; a port whose neighbour is a switch (inventory
  match, recorded uplink, or ANY driver hint) refused; a port linked to a
  firewall (SwitchPortLink) allows only `trunk_vlan` and
  `port_description_set`; every other action is for edge ports only. The
  switch must be contactable under the platform's contact rules, approved if
  discovered, and have a PINNED host key.
* **No re-execution on the action path.** The handler sends the action once
  (webapp.switch_objects.run_action → one SSH session, locally or on an
  agent); a lost connection is PUSH_FAILED "outcome unknown" and nothing
  retries it. A Retry button exists but re-runs the whole pre-check: the
  driver's no-op detection turns an already-applied change into "nothing
  to do".
* **Privileged credential separation.** Reads use the read credential, the
  action session the privileged one (switch_assets.credential_for).

This module never touches a driver or the transport: everything switch-side
goes through webapp/switch_objects.py.
"""

import json
import logging
from typing import Optional

from shared.db import db

log = logging.getLogger(__name__)

OPERATION = "switch_port_action"
FEATURE = "switches"            # PendingChange.feature_source + bypass key + audit feature
EDGE_ONLY = ("poe_cycle", "port_set_admin", "access_vlan_set")
FIREWALL_OK = ("trunk_vlan", "port_description_set")
ACTION_LABELS = {
    "poe_cycle": "PoE power-cycle",
    "port_set_admin": "Shutdown / no shutdown",
    "access_vlan_set": "Access VLAN",
    "port_description_set": "Description",
    "trunk_vlan": "Trunk VLAN add / remove",
}


class ActionRefused(Exception):
    """An action that may not be requested / pushed (operator-facing reason)."""


# ── Helpers ──────────────────────────────────────────────────────────────

def _so():
    from webapp import switch_objects
    return switch_objects


def _domain_ref(domain):
    return _so().domain_ref_of(domain)


def _norm(port) -> str:
    return _so().canon_port(port)


def parse_params(action: str, form) -> dict:
    """Action parameters from a form / dict — validated later by the driver."""
    get = (lambda k: form.get(k)) if hasattr(form, "get") else (lambda k: None)
    if action == "port_set_admin":
        return {"enabled": (get("enabled") or "") in ("1", "true", "on", "yes")}
    if action == "access_vlan_set":
        return {"vlan_id": (get("vlan_id") or "")}
    if action == "port_description_set":
        return {"text": get("text") or ""}
    if action == "trunk_vlan":
        return {"vlan_id": (get("vlan_id") or ""), "add": (get("op") or "add") == "add"}
    return {}


# ── Eligibility ──────────────────────────────────────────────────────────

def port_eligibility(domain_id: int, asset, port: str, state: dict) -> dict:
    """What a port is, from a fresh read + the inventory, and which actions
    it allows: {"role": edge | firewall | uplink | lag | unknown, "reason",
    "allowed": {action: None | refusal reason}}. Conservative: any sign of a
    switch behind the port refuses every action."""
    from webapp.models import SwitchAsset, SwitchPortLink

    so = _so()
    p = _norm(port)
    pd = state.get("port_detail") or {}

    def result(role, reason):
        allowed = {}
        for a in so.ACTION_NAMES:
            if role == "edge":
                allowed[a] = None
            elif role == "firewall":
                allowed[a] = None if a in FIREWALL_OK else (
                    "a firewall is plugged into this port — only the description and trunk VLANs "
                    "may be changed")
            else:
                allowed[a] = reason
        return {"role": role, "reason": reason, "allowed": allowed}

    # LAG port itself, or a member of one
    lags = state.get("lags") or {}
    if state.get("is_lag_port") or pd.get("lag_role") or p in {_norm(k) for k in lags} \
            or p in {_norm(v) for v in lags.values()}:
        return result("lag", "port belongs to a link aggregation (LAG) — port actions never touch a LAG")

    # A switch behind the port — inventory, recorded uplinks, any driver hint
    assets = SwitchAsset.query.filter_by(domain_id=domain_id).all()
    ips = {a.ip for a in assets}
    names = {(a.name or "").split(".", 1)[0].lower() for a in assets if a.name}
    protocols = state.get("protocols") or {}
    if not any(v == "ok" for v in protocols.values()):
        return result("unknown", "the switch's neighbour table (LLDP / CDP) could not be read — "
                                 "refused, a switch behind the port cannot be ruled out")
    for n in state.get("neighbors") or []:
        who = n.get("system_name") or n.get("chassis_id") or "a neighbour"
        if any(ip in ips for ip in n.get("mgmt_addresses") or []):
            return result("uplink", f"{who} behind this port is a switch of the inventory")
        if (n.get("system_name_short") or "").lower() in names:
            return result("uplink", f"{who} behind this port is a switch of the inventory")
        if n.get("is_switch"):
            return result("uplink", f"{who} advertises switch / router / bridge capabilities")
    for u in asset.uplinks or []:
        if _norm(u.get("port")) == p:
            return result("uplink", f"recorded uplink to {u.get('name') or u.get('ip')}")
    for other in assets:
        for u in other.uplinks or []:
            if u.get("ip") == asset.ip and _norm(u.get("neighbor_port")) == p:
                return result("uplink", f"recorded uplink of {other.name or other.ip}")

    links = SwitchPortLink.query.filter_by(domain_id=domain_id, switch_ip=asset.ip).all()
    for link in links:
        if _norm(link.port_name) == p:
            return result("firewall", f"firewall {link.engine_name} node {link.node_index} "
                                      f"interface {link.interface_id} ({link.source})")
    return result("edge", "no switch, LAG or firewall behind this port")


# ── Preview (port page) ──────────────────────────────────────────────────

def will_run_now() -> bool:
    """True when the current user's request is pushed at once (Domain Admin+
    or the `switches` bypass), False when it queues for review."""
    try:
        from webapp.auth_roles import is_domain_admin
        if is_domain_admin():
            return True
    except Exception:  # noqa: BLE001
        pass
    try:
        from shared.queue_settings import should_bypass_queue
        return should_bypass_queue(FEATURE)
    except Exception:  # noqa: BLE001
        return False


def preview(domain, asset, port: str, *, user_email: str = "") -> dict:
    """Everything the port page shows: a fresh read of the port, its
    eligibility, the driver's support, and why actions are impossible."""
    so = _so()
    out = {"port": _norm(port), "refusal": "", "state": None, "eligibility": None,
           "support": so.actions_supported(asset.os_family), "error": ""}
    read_t, _act_t, refusal = so.action_targets(asset)
    if refusal:
        out["refusal"] = refusal
    target = read_t
    if target is None:
        # the page still shows the port when only the action side is missing
        targets, _skipped, _assets = so.switch_targets(domain.id)
        target = targets.get(asset.ip)
    if target is None:
        return out
    try:
        out["state"] = so.port_state(_domain_ref(domain), target, port, user_email=user_email)
        out["port"] = out["state"]["port"]
        out["eligibility"] = port_eligibility(domain.id, asset, out["port"], out["state"])
    except so.SwitchUnavailable as exc:
        out["error"] = exc.reason
    except ValueError as exc:
        out["error"] = str(exc)
    return out


# ── The check shared by request and push ─────────────────────────────────

def _check(domain, asset, port: str, action: str, params: dict, *, user_email: str = "",
           correlation_id: Optional[str] = None):
    """Fresh pre-check → (action_target, act, build, state, eligibility).
    Raises ActionRefused (nothing sent)."""
    so = _so()
    if action not in so.ACTION_NAMES:
        raise ActionRefused(f"unknown action {action!r}")
    read_t, act_t, refusal = so.action_targets(asset)
    if refusal:
        raise ActionRefused(refusal)
    try:
        act = so.plan_action(asset.os_family, action, port, params)
    except (ValueError, KeyError, so.UnknownDriver) as exc:
        raise ActionRefused(str(exc).strip("'\""))
    try:
        state = so.port_state(_domain_ref(domain), read_t, act.port, extra_reads=act.reads,
                              user_email=user_email, correlation_id=correlation_id)
    except so.SwitchUnavailable as exc:
        raise ActionRefused(f"could not read port {act.port} with the read credential: {exc.reason}")
    elig = port_eligibility(domain.id, asset, act.port, state)
    why = elig["allowed"].get(action)
    if why:
        raise ActionRefused(f"port {act.port} is {elig['role']}: {why}")
    build = act.build(state)
    if build.refusal:
        raise ActionRefused(build.refusal)
    return act_t, act, build, state, elig


# ── Request (enqueue + auto-push) ────────────────────────────────────────

def _current_user_id() -> Optional[int]:
    try:
        from flask import has_request_context, session
        from webapp.models import User
        if not has_request_context():
            return None
        email = ((session.get("user") or {}).get("email") or "").strip().lower()
        u = User.query.filter_by(email=email).first() if email else None
        return u.id if u else None
    except Exception:  # noqa: BLE001
        return None


def request_action(domain, asset, port: str, action: str, params: dict, *, save: bool = False,
                   user_email: str = "") -> tuple:
    """Validate + enqueue (+ push when the user may). Returns
    `(status, change, message)` — status ∈ refused | noop | queued |
    applied | push_failed."""
    from shared.logging import audit
    from webapp.models import PendingChange

    try:
        _act_t, act, build, state, elig = _check(domain, asset, port, action, params,
                                                 user_email=user_email)
    except ActionRefused as exc:
        try:
            audit(FEATURE, "port.action.refused", target=f"{asset.ip} {port}",
                  detail=f"{action} {json.dumps(params)[:120]}: {exc}"[:480], status="warning",
                  domain_id=domain.id)
        except Exception:  # noqa: BLE001
            pass
        return "refused", None, str(exc)
    if build.noop:
        return "noop", None, f"{act.summary}: already in that state ({build.before}) — nothing to do."
    payload = {
        "asset_id": asset.id, "switch_ip": asset.ip, "switch_name": asset.name or asset.ip,
        "os_family": asset.os_family, "port": act.port, "action": action,
        "params": act.params, "save": bool(save), "summary": act.summary, "danger": act.danger,
        "requested_before": build.before, "requested_after": build.after,
        "requested_role": elig["role"],
        "requested_lines": _so().action_steps_text(asset.os_family, build.step_list()),
    }
    change = PendingChange(domain_id=domain.id, user_id=_current_user_id(), smc_object_id=None,
                           scope="main", operation=OPERATION, payload_json=json.dumps(payload),
                           feature_source=FEATURE, state="queued")
    db.session.add(change)
    db.session.flush()
    change.source_correlation_id = f"switch_port_action:{change.id}"
    db.session.commit()
    try:
        audit(FEATURE, "port.action.request", target=f"{asset.ip} {act.port}",
              detail=f"{act.summary} save={'yes' if save else 'no'} (change #{change.id})",
              source_correlation_id=change.source_correlation_id, domain_id=domain.id)
    except Exception:  # noqa: BLE001
        pass
    if not will_run_now():
        return "queued", change, (f"{act.summary}: queued as change #{change.id} — a Domain Admin "
                                  f"pushes it from the Change Queue.")
    return _push(change, act.summary)


def _push(change, summary: str) -> tuple:
    from shared.queue_runner import push_one
    result = push_one(change.id)
    db.session.expire_all()
    if result.success:
        return "applied", change, f"{summary}: done — {result.detail}"
    if result.skipped:
        return "queued", change, f"{summary}: change #{change.id} {result.error or 'skipped'}."
    return "push_failed", change, f"{summary}: FAILED — {result.error}"


def may_retry(change) -> bool:
    """Who may retry a failed port action — the Change Queue's rule for
    acting on a row: its requester, or a Domain Admin+ of the row's
    Domain (Super Admin: any Domain). Whether the retry then PUSHES is
    decided separately by `will_run_now()` (an Operator without the
    bypass only re-queues it for review)."""
    if change is None or change.operation != OPERATION:
        return False
    try:
        from flask import g
        from webapp.auth_roles import is_domain_admin, is_super_admin
        if not is_super_admin():
            domain = getattr(g, "domain", None)
            if domain is None or change.domain_id != domain.id:
                return False
        if is_domain_admin():
            return True
    except Exception:  # noqa: BLE001 — no request context / role → no
        return False
    me = _current_user_id()
    return me is not None and change.user_id == me


def retry(change) -> tuple:
    """PUSH_FAILED → QUEUED (never automatic), then push only when the user
    may push (Domain Admin+ or the bypass); otherwise it waits for review.
    The push re-runs the whole pre-check on a fresh read."""
    from shared.logging import audit
    from webapp.models import PendingChange

    if change is None or change.operation != OPERATION or not may_retry(change):
        return "refused", change, "Change not found."
    n = (db.session.query(PendingChange)
         .filter(PendingChange.id == change.id, PendingChange.state == "push_failed")
         .update({"state": "queued", "push_error_text": "", "push_error_at": None},
                 synchronize_session=False))
    db.session.commit()
    db.session.expire_all()
    if n != 1:
        return "refused", change, "only a failed row can be retried"
    change = db.session.get(PendingChange, change.id)
    summary = (_payload(change).get("summary") or f"change #{change.id}")
    try:
        audit(FEATURE, "port.action.retry", target=f"{_payload(change).get('switch_ip')} "
                                                   f"{_payload(change).get('port')}",
              detail=f"{summary} re-queued by operator (pre-check re-runs on push)",
              source_correlation_id=change.source_correlation_id, domain_id=change.domain_id)
    except Exception:  # noqa: BLE001
        pass
    if not will_run_now():
        return "queued", change, f"{summary}: re-queued — a Domain Admin pushes it."
    return _push(change, summary)


def _payload(change) -> dict:
    try:
        p = json.loads(change.payload_json or "{}")
        return p if isinstance(p, dict) else {}
    except ValueError:
        return {}


# ── The queue handler ────────────────────────────────────────────────────

def _lines_text(lines) -> str:
    sent = [ln.get("command") for ln in lines or [] if ln.get("sent") and ln.get("command")]
    return "; ".join(sent) if sent else "(nothing)"


def execute_change(change) -> tuple:
    """Run a queued switch port action. Returns (ok, applied, detail, error)
    for shared/queue_runner. Called by push_one with the row claimed."""
    from shared.logging import audit
    from webapp.models import Domain, SwitchAsset

    so = _so()
    p = _payload(change)
    domain = db.session.get(Domain, change.domain_id)
    asset = db.session.get(SwitchAsset, int(p.get("asset_id") or 0))
    requester = change.user.email if getattr(change, "user", None) is not None else ""
    pusher = ""
    try:
        from flask import has_request_context, session
        if has_request_context():
            pusher = ((session.get("user") or {}).get("email") or "").strip()
    except Exception:  # noqa: BLE001
        pass
    target = f"{p.get('switch_ip')} {p.get('port')}"
    record = {"pushed_by": pusher, "requested_by": requester}

    def finish(ok, applied, detail, error, status):
        record.update(outcome="ok" if ok else "failed", detail=detail, error=error)
        p["last_result"] = record
        p.setdefault("attempts", 0)
        p["attempts"] = int(p["attempts"]) + 1
        change.payload_json = json.dumps(p)
        try:
            audit(FEATURE, "port.action", target=target,
                  detail=(f"{p.get('action')} {json.dumps(p.get('params') or {})} "
                          f"{record.get('before', p.get('requested_before', ''))} → "
                          f"{record.get('observed') or record.get('after', '')} "
                          f"saved={record.get('saved', 'no')} executor={record.get('executor', '-')} "
                          f"lines: {_lines_text(record.get('lines'))}"
                          + (f" — {error}" if error else ""))[:4000],
                  status=status, user_email=pusher or requester or None, domain_id=change.domain_id,
                  source_correlation_id=str(change.id), commit=False)
        except Exception:  # noqa: BLE001
            pass
        return ok, applied, detail, error

    if domain is None or asset is None or asset.domain_id != change.domain_id \
            or asset.ip != p.get("switch_ip") or asset.os_family != p.get("os_family"):
        return finish(False, False, "", "the switch changed since the request (deleted, repointed "
                      "or reclassified) — nothing sent; request the action again", "error")
    try:
        act_t, act, build, state, elig = _check(domain, asset, p.get("port"), p.get("action"),
                                                p.get("params") or {}, user_email=pusher,
                                                correlation_id=str(change.id))
    except ActionRefused as exc:
        return finish(False, False, "", f"refused at push time (fresh read) — nothing sent: {exc}",
                      "error")
    record.update(before=build.before, after=build.after, role=elig["role"])
    if build.noop:
        record.update(lines=[], executor="-")
        return finish(True, True, f"already in the requested state ({build.before}) — nothing sent",
                      "", "ok")
    try:
        res = so.run_action(_domain_ref(domain), act_t, build)
    except so.SwitchUnavailable as exc:
        return finish(False, False, "", f"not sent: {exc.reason}", "error")
    record.update(executor=res["executor"], lines=res["lines"], state=res["state"],
                  observed=res["observed"])
    so.invalidate_switch(domain.id, asset.ip)
    if res["state"] == "unknown":
        return finish(False, False, "", (
            f"OUTCOME UNKNOWN — the session to {asset.ip} broke after sending: "
            f"{_lines_text(res['lines'])}. Check port {act.port} on the switch before doing "
            f"anything else; this row is never retried automatically (Retry re-reads the port "
            f"first). {res['error']}"), "error")
    if res["state"] == "cli_error":
        return finish(False, False, "", (
            f"the switch refused a line — {res['error']}. Lines applied before it: "
            f"{_lines_text([ln for ln in res['lines'] if ln.get('sent') and not ln.get('error')])}; "
            f"nothing after it was sent."), "error")
    if res["state"] != "completed":
        return finish(False, False, "", f"nothing changed: {res['error'] or res['state']}", "error")
    if not res["verified"]:
        return finish(False, False, "", (
            f"sent, but VERIFICATION FAILED: expected {build.after}, the switch reports "
            f"{res['observed']}. Lines sent: {_lines_text(res['lines'])}"), "error")
    detail = f"{act.summary}: {build.before} → {res['observed']} ({res['executor']})"
    record["saved"] = "no"
    if p.get("save"):
        try:
            sres = so.run_action(_domain_ref(domain), act_t, so.save_build(asset.os_family))
        except so.SwitchUnavailable as exc:
            sres = {"state": "failed", "error": exc.reason, "verified": False, "lines": []}
        record["save_lines"] = sres.get("lines") or []
        if sres["state"] == "completed" and sres.get("verified"):
            record["saved"] = "yes"
            detail += "; saved to the startup configuration"
        else:
            record["saved"] = "unknown" if sres["state"] == "unknown" else "failed"
            return finish(False, False, "", (
                f"the change was applied and verified ({build.before} → {res['observed']}) but "
                f"SAVING to the startup configuration "
                f"{'has an unknown outcome' if sres['state'] == 'unknown' else 'failed'}: "
                f"{sres.get('error') or sres.get('observed') or sres['state']}. Save by hand."), "error")
    return finish(True, True, detail, "", "ok")


# ── Port page helpers ────────────────────────────────────────────────────

def recent_changes(domain_id: int, asset_id: int, port: str, limit: int = 10) -> list:
    from webapp.models import PendingChange
    rows = (PendingChange.query.filter_by(domain_id=domain_id, operation=OPERATION)
            .order_by(PendingChange.created_at.desc()).limit(200).all())
    out = []
    p = _norm(port)
    for r in rows:
        pl = _payload(r)
        if int(pl.get("asset_id") or 0) == asset_id and _norm(pl.get("port")) == p:
            out.append({"change": r, "payload": pl,
                        "may_retry": r.state == "push_failed" and may_retry(r)})
        if len(out) >= limit:
            break
    return out
