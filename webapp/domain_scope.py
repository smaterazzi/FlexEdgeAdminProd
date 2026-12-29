"""
FlexEdgeAdmin — THE Domain-scoping check for rows loaded by id.

Standing rule (Domain-scoping sweep, 2026-11-25): a route never loads a row
of a Domain-scoped model by an identifier that came from the request (path,
query, form, JSON, WebSocket message) — or from a payload that originated in
one — and acts on it without asking this module first. Another Domain's row
"reads as not found": the caller answers exactly as for a missing id.

The rule, identical everywhere (it is the one the DHCP scope check of audit
S4 established):

  * no active Domain on the request (``g.domain is None``)   → not visible
    (fail CLOSED — whoever you are);
  * the row has a ``domain_id``                              → visible only
    when it is the active Domain's id;
  * the row has ``domain_id IS NULL`` (pre-revamp legacy data, no provable
    owner)                                                    → Super Admin
    only.

``tests/agents/test_domain_scope_contract.py`` scans ``webapp/`` for bare
by-id loads of the models listed in ``DOMAIN_SCOPED_MODELS`` and fails on any
call site that is neither a helper nor on its justified allow-list.

Public API
----------

  DOMAIN_SCOPED_MODELS                 model name → how its Domain is reached
  domain_id_visible(domain_id)         the rule above, for a bare id
  row_in_active_domain(row, owner=)    the rule above, for a row (or its owner)
  get_in_domain(Model, row_id, owner=) load by id, None unless visible
  domain_access_decision(...)          pure: may this user act in this Domain?
"""

from __future__ import annotations

from typing import Callable, Optional

# Every model whose rows belong to one Domain — directly (``domain_id``) or
# only through a parent. Keep this the ONE list: the regression scan reads it.
DOMAIN_SCOPED_MODELS: dict[str, str] = {
    # direct domain_id
    "DhcpScope": "domain_id",
    "DhcpEngineCredential": "domain_id",
    "DhcpEngineSshAccess": "domain_id",
    "TLSDeployment": "domain_id",
    "ManagedCertificate": "domain_id (+ visible where deployed: Path I)",
    "DomainCertPattern": "domain_id",
    "SmtpConfig": "domain_id",
    "RemoteAgent": "domain_id",
    "NetSightConnection": "domain_id",
    "SwitchPortLink": "domain_id",
    "SwitchCredential": "domain_id",
    "SwitchAsset": "domain_id",
    "OptimizationSubmission": "domain_id",
    "EngineScanRecord": "domain_id",
    "EngineSginfoCollection": "domain_id",
    "PendingChange": "domain_id",
    "SmcObject": "domain_id",
    "FeatureBypassSetting": "domain_id",
    # only through a parent
    "DhcpReservation": "scope.domain_id",
    "DhcpDeployment": "scope.domain_id",
    "DhcpScanHost": "scope.domain_id",
    "TLSDeploymentLog": "deployment.domain_id",
    "CertExpirationNotification": "certificate.domain_id",
    "EngineScanHost": "scan.domain_id",
    "EngineTerminalSession": "credential.domain_id",
}


def _active_domain():
    try:
        from flask import g, has_request_context
        if not has_request_context():
            return None
        return getattr(g, "domain", None)
    except Exception:
        return None


def _is_super_admin() -> bool:
    try:
        from webapp.auth_roles import is_super_admin
        return bool(is_super_admin())
    except Exception:
        return False


def domain_id_visible(domain_id, *, active=None) -> bool:
    """The rule for a bare ``domain_id`` value (see the module docstring)."""
    active = active if active is not None else _active_domain()
    if active is None:
        return False
    if domain_id is not None:
        try:
            return int(domain_id) == int(active.id)
        except (TypeError, ValueError):
            return False
    return _is_super_admin()


def row_in_active_domain(row, owner: Optional[Callable] = None) -> bool:
    """True when ``row`` (or ``owner(row)``, the parent that carries the
    ``domain_id`` — e.g. ``lambda r: r.scope``) belongs to the active Domain."""
    if row is None:
        return False
    try:
        holder = owner(row) if owner is not None else row
    except Exception:
        return False
    if holder is None:
        return False
    return domain_id_visible(getattr(holder, "domain_id", None))


def get_in_domain(model, row_id, owner: Optional[Callable] = None):
    """Load ``model`` by primary key; return it only when it is visible in
    the active Domain, else ``None`` — indistinguishable from a real miss.
    A malformed id is a miss too."""
    try:
        pk = int(row_id)
    except (TypeError, ValueError):
        return None
    if _active_domain() is None:
        return None                     # fail closed before touching the DB
    from shared.db import db
    row = db.session.get(model, pk)
    return row if row_in_active_domain(row, owner) else None


def bind_cfg_to_active_domain(cfg: dict) -> dict:
    """"The object that was authorised is the object that is used"
    (security review 2026-11-25): when the request has an active Domain,
    the SMC config's server, API key and SMC admin-domain come from THAT
    Domain row (``g.domain`` / its ``api_key``) — never from session-held
    values (``session["active_domain"]``, the cached profile dict) that may
    disagree with what the route's Domain check passed on. Without an active
    Domain (JSON-fallback / DB-less mode) ``cfg`` is returned unchanged."""
    domain = _active_domain()
    if domain is None:
        return cfg
    out = dict(cfg)
    out["domain"] = domain.smc_domain_name or ""
    ak = getattr(domain, "api_key", None)
    if ak is not None:
        out["smc_url"] = ak.smc_url or out.get("smc_url")
        out["api_key"] = ak.decrypted_key if ak.is_active else ""
        out["verify_ssl"] = bool(ak.verify_ssl)
        if ak.timeout:
            out["timeout"] = ak.timeout
    return out


def domain_access_decision(*, user, domain, row_domain_id=None,
                           check_row: bool = False) -> tuple[bool, str]:
    """Pure decision for callers that cannot rely on ``g.domain`` / the
    request-scoped role cache — the terminal WebSocket handshake.

    ``user``   the authenticated, active ``User`` row (or None);
    ``domain`` the session's Domain row (or None) — must be ``is_active``;
    ``row_domain_id`` the Domain of the row about to be used.

    Returns ``(allowed, reason)``. Super Admin: allowed in any active Domain
    and on any row (cross-Domain operations are their role, audit C4) — but
    still needs an active Domain. Everyone else: a ``UserDomainAccess`` role
    in that Domain (the audit-S5 guard) AND, when ``check_row``, a row of
    that very Domain (a row with no Domain is Super Admin only)."""
    if user is None or not getattr(user, "is_active", True):
        return False, "not authenticated"
    if domain is None or not getattr(domain, "is_active", False):
        return False, "no active domain"
    if getattr(user, "is_super_admin", False):
        return True, "super admin"
    try:
        from webapp.models import UserDomainAccess
        access = UserDomainAccess.query.filter_by(
            user_id=user.id, domain_id=domain.id).first()
    except Exception:
        access = None
    if access is None or (access.role or "").lower() not in (
            "global_admin", "admin", "operator"):
        return False, "no role in the active domain"
    if check_row and (row_domain_id is None or row_domain_id != domain.id):
        return False, "not found"
    return True, "ok"
