"""
FlexEdgeAdmin — SMC Administration & Migration Manager
Web-based browser for Forcepoint SMC objects and policies,
plus a full FortiGate-to-Forcepoint migration workflow.

Authentication
--------------
All routes are protected by Microsoft Entra ID (Azure AD) OIDC.
After login, users select an SMC API profile (from users.json) and then
choose an SMC admin domain — this session context is used for all subsequent
SMC API calls.

Required environment variables
-------------------------------
  AZURE_TENANT_ID      — Azure / Entra ID tenant UUID
  AZURE_CLIENT_ID      — App registration client ID
  AZURE_CLIENT_SECRET  — App registration client secret
  FLASK_SECRET_KEY     — Persistent session signing key (generate once)
  USERS_CONFIG         — Path to users.json (default: ../users.json)

Optional
--------
  SMC_CONFIG   — Fallback smc_config.yml path (legacy; not used by the UI)
  FLASK_DEBUG  — Set to "1" to enable debug mode
  PORT         — Listening port (default 8088; --port / -p wins)
  DATA_DIR     — Data root (default <repo>/data; see shared/paths.py)

Routes
------
  /login                         Microsoft Entra ID redirect
  /auth/callback                 OIDC callback
  /logout                        Clear session + Entra ID end-session redirect
  /logged-out                    Post-logout landing (no auto sign-in)
  /select-profile                Pick an SMC API profile
  /select-domain                 Pick an SMC admin domain
  /                              Dashboard
  /browse/<type>                 List SMC elements
  /detail/<type>/<name>          Element detail
  /policies                      Policy list
  /policy/<name>                 Policy rules viewer
  /migration/                    Migration projects list
  /migration/new                 Create project (upload .conf)
  /migration/<id>/parsed         View parsed objects
  /migration/<id>/target         Configure SMC target
  /migration/<id>/dedup          Deduplication analysis
  /migration/<id>/rules          Rule conversion + selection
  /migration/<id>/import         Import execution
"""

import logging
import os
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

from flask import (
    Flask, render_template, request, jsonify,
    redirect, url_for, flash, session, g,
)
from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.middleware.proxy_fix import ProxyFix

# ── Path setup ───────────────────────────────────────────────────────────
sys.path.insert(0, str(Path(__file__).resolve().parent))
import smc_client
import project_manager
import fgt_parser
from auth import auth_bp, init_auth, login_required, profile_required
from webapp.auth_roles import (
    domain_admin_required, super_admin_required, is_super_admin,
)
import user_manager

# ── App Setup ────────────────────────────────────────────────────────────

app = Flask(__name__)

# Stable secret key — must be set via env var in production
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.urandom(32)
if not os.environ.get("FLASK_SECRET_KEY"):
    app.logger.warning(
        "FLASK_SECRET_KEY is not set — sessions will be invalidated on restart. "
        "Set this env var for production deployments."
    )

def _session_cookie_secure_default() -> bool:
    """Default for SESSION_COOKIE_SECURE.

    Production deployments terminate TLS at nginx/traefik upstream of
    gunicorn so the cookie must be marked Secure to keep the browser
    from leaking it on plain-HTTP fallbacks. Local dev runs on plain
    HTTP (`make dev`, port 8088) so the flag must be off there or the
    operator gets blank sessions and 302 loops.

    Heuristic: ON unless `FLASK_DEBUG=1` or `FLEXEDGE_INSECURE_COOKIES=1`.
    Operators can force either way with the env var. Audit fix-up M1
    (2026-05-09).
    """
    if os.environ.get("FLEXEDGE_INSECURE_COOKIES") == "1":
        return False
    if os.environ.get("FLASK_DEBUG") == "1":
        return False
    return True


app.config.update(
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,   # 16 MB upload limit
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_session_cookie_secure_default(),
    # CSRF — enabled app-wide via flask-wtf. Bearer-token webhooks
    # (TLS / DHCP renew endpoints) are explicitly exempted at the route.
    WTF_CSRF_TIME_LIMIT=None,                # token valid for the session lifetime
    WTF_CSRF_SSL_STRICT=False,               # ProxyFix terminates TLS upstream
    # Entra ID / OAuth settings (required)
    AZURE_TENANT_ID=os.environ.get("AZURE_TENANT_ID", ""),
    AZURE_CLIENT_ID=os.environ.get("AZURE_CLIENT_ID", ""),
    AZURE_CLIENT_SECRET=os.environ.get("AZURE_CLIENT_SECRET", ""),
)

# Trust X-Forwarded-* headers from reverse proxies (nginx, traefik, etc.)
# so that url_for(_external=True) produces correct HTTPS URLs in Docker.
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# ── CSRF protection (app-wide) ──────────────────────────────────────────
# Every state-changing POST/PUT/PATCH/DELETE must carry a csrf_token form
# field OR an X-CSRFToken header. Bearer-token webhook endpoints exempt
# themselves explicitly via @csrf.exempt at the route definition site.
csrf = CSRFProtect(app)


@app.errorhandler(CSRFError)
def _handle_csrf_error(e):
    """Surface CSRF failures as a flash + redirect rather than a 400 dump."""
    log.warning("CSRF rejection on %s %s: %s", request.method, request.path, e.description)
    if request.is_json or request.headers.get("Accept", "").startswith("application/json"):
        return jsonify(error="CSRF token missing or invalid"), 400
    flash("Your form session expired or was tampered with. Please retry.", "danger")
    return redirect(request.referrer or url_for("index")), 303


def _is_ajax_request() -> bool:
    """True when the caller looks like an XHR / fetch JSON consumer.

    Two signals: the standard ``X-Requested-With`` header set by our
    `fexFetch` wrapper and other XHR libs, OR an ``Accept`` header that
    explicitly asks for JSON. Either alone is enough.
    """
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True
    accept = request.headers.get("Accept") or ""
    return "application/json" in accept


@app.errorhandler(Exception)
def _handle_uncaught_exception(e):
    """Generic last-resort error handler.

    Without this, an uncaught Python exception inside any route returns
    Flask's default HTML 500 page. AJAX callers then crash trying to
    parse `<!doctype html>` as JSON ("Unexpected token '<'..." in the
    browser console). Per-route try/excepts catch business errors but
    can't catch a SQLAlchemy disconnect, a paramiko hiccup, etc. —
    those bubble up here.

    For AJAX requests we always return JSON with the error class +
    message. For HTML page navigation we re-raise so Flask's normal
    error rendering still produces a readable HTML page.
    """
    from werkzeug.exceptions import HTTPException
    is_http_exc = isinstance(e, HTTPException)
    code = e.code if is_http_exc and e.code else 500

    if not _is_ajax_request():
        # Let Flask handle the HTML rendering. Re-raise rather than
        # suppress — non-AJAX users should still see the dev/prod
        # error page they expect.
        if is_http_exc:
            return e
        raise e

    # AJAX path — keep the response JSON-shaped so `await r.json()` on
    # the client side never trips over `<!doctype`. Truncate the
    # error message defensively (some libraries throw very long ones).
    if is_http_exc:
        log.warning("AJAX %d on %s %s: %s",
                    code, request.method, request.path, e.description)
        return jsonify(error=e.description or str(e), code=code), code

    log.exception("AJAX uncaught exception on %s %s",
                  request.method, request.path)
    # Audit L1 (2026-06-11): only echo the Python class + message when
    # debugging — a TypeError on an SQLAlchemy column could still leak
    # a row value to the browser. Production callers get a generic
    # message; the full traceback is always in the server log above.
    if app.debug:
        return jsonify(
            error=f"{type(e).__name__}: {str(e)[:500]}",
            code=500,
        ), 500
    return jsonify(
        error="Internal server error — check the server log for details.",
        code=500,
    ), 500

# ── Logging ──────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger(__name__)

# ── Database ────────────────────────────────────────────────────────────

from shared.db import db
from shared import paths as data_paths

# One data root (Application Portal spec §4.3) — every persisted location is
# resolved by shared/paths.py from $DATA_DIR (image: /app/data, local:
# <repo>/data, legacy dev checkouts keep <repo>/config). Existing overrides
# ($DATABASE_URL, $ENCRYPTION_KEY_FILE, $CONFIG_DIR, ...) still win.
app.config["SQLALCHEMY_DATABASE_URI"] = data_paths.database_url()
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config.setdefault("CONFIG_DIR", str(data_paths.config_dir()))
# Refuse to start next to an orphaned pre-DATA_DIR /config database rather
# than create a fresh, empty one (and a fresh encryption key) beside it.
data_paths.assert_data_layout(
    data_paths.sqlite_path(app.config["SQLALCHEMY_DATABASE_URI"]))
data_paths.ensure_layout()
log.info("Data root %s · config dir %s · database %s",
         data_paths.data_dir(), app.config["CONFIG_DIR"],
         app.config["SQLALCHEMY_DATABASE_URI"])

db.init_app(app)

from webapp.db_init import init_database
init_database(app)

from webapp.models import enable_wal_mode
enable_wal_mode(app)

# Register every platform feature in the log registry. The /admin/log-settings
# page lists these in stable insertion order, exposing a per-feature on/off
# toggle. New features must register themselves here at boot.
from shared.logging import register_feature
register_feature("dhcp",      "DHCP Manager")
register_feature("tls",       "TLS Manager")
register_feature("engines",   "Engines")
register_feature("migration", "Migration")
register_feature("optimizer", "Rule Optimizer")
register_feature("admin",     "Admin Portal")
register_feature("auth",      "Authentication")
register_feature("changes",   "Change Management")
register_feature("system",    "System")
# Roadmap item 5 / Phase LE.2 (2026-05-11) — Let's Encrypt CRUD.
register_feature("letsencrypt", "Let's Encrypt")
# `tls_deploy` was already implicitly tracked via the `tls_deploy.<op>`
# action namespace but never explicitly registered; do so now so the
# per-feature toggle on /admin/log-settings can mute it independently
# from the broader `tls` (TLS Manager) feature.
register_feature("tls_deploy", "TLS — deploy pipeline")
register_feature("engine_scan_history", "Engine Scan History")
register_feature("engine_sginfo", "Engine sgInfo")
# Switch assets (Workstream A assets + C drivers + Workstream B `switch-query` SSH
# transport, 2026-10-28). register_feature is idempotent, so the same call
# in webapp/switch_ssh.py is harmless whichever module loads first.
register_feature("switches", "Switch assets")

# ── Auth ─────────────────────────────────────────────────────────────────

init_auth(app)
app.register_blueprint(auth_bp)

# Local accounts: e-mail + password + e-mailed code (off until a Super Admin
# turns it on at /admin/local-auth).
from webapp.local_auth import local_auth_bp, local_auth_admin_bp
app.register_blueprint(local_auth_bp)
app.register_blueprint(local_auth_admin_bp)

# V3 dev-auth bypass (audit, 2026-05-29) — boot-time visibility.
# When the bypass is active, every authenticated request synthesises a
# session for the configured email instead of going through Entra ID.
# This is local-verification-only; the boot log makes accidental
# activation impossible to miss.
try:
    from auth import dev_auth_bypass_is_active
    if dev_auth_bypass_is_active():
        bypass_email = os.environ.get("FEA_DEV_AUTH_BYPASS_EMAIL", "")
        app.logger.warning(
            "═════════════════════════════════════════════════════════════\n"
            "  DEV AUTH BYPASS IS ACTIVE — Entra ID login is SKIPPED.\n"
            "  Every request becomes user=%s.\n"
            "  Set both FLASK_DEBUG=0 AND unset FEA_DEV_AUTH_BYPASS_EMAIL\n"
            "  to disable. NEVER ship a production image with this on.\n"
            "═════════════════════════════════════════════════════════════",
            bypass_email,
        )
except Exception:
    pass

# ── Setup wizard (one-time, before admin blueprint) ─────────────────────

from setup import setup_bp
app.register_blueprint(setup_bp)

from admin import admin_bp
app.register_blueprint(admin_bp)

# ── TLS Manager ──────────────────────────────────────────────────────────

from tls_manager import tls_bp, init_tls_manager
# CONFIG_DIR is set above, from shared/paths.py.
# Roadmap item 5 / Phase LE.2 hotfix (2026-05-11): certbot writes under
# `<config_dir>/letsencrypt/live/` (the persisted volume — `/config` before
# the DATA_DIR layout), NOT `/etc/letsencrypt/live/` (read-only inside the
# container). The
# legacy `CERTBOT_LIVE_DIR` config key still drives the certbot_reader
# auto-discovery in TLS Manager, so we point it at the new location
# unless the operator overrode it via env var. Existing host-mounted
# certbot lineages (operators who ran certbot outside the container)
# can still be picked up by setting `CERTBOT_LIVE_DIR=/etc/letsencrypt/live`
# in .env.
app.config.setdefault("CERTBOT_LIVE_DIR", data_paths.certbot_live_dir())
init_tls_manager(app)
app.register_blueprint(tls_bp)

# Roadmap item 5 / Phase LE.2 (2026-05-11) — Let's Encrypt CRUD blueprint.
# Mounts at /tls/letsencrypt/*; sibling of the existing TLS Manager.
from webapp.letsencrypt_manager import letsencrypt_bp, acme_challenge_bp
app.register_blueprint(letsencrypt_bp)
# Public ACME challenge file server at `/.well-known/acme-challenge/*`.
# nginx/Traefik in front MUST forward this path to FEA's gunicorn — a
# one-line proxy rule. See docs/deployment-guide.md § Let's Encrypt.
app.register_blueprint(acme_challenge_bp)

# ── DHCP Manager ─────────────────────────────────────────────────────────

# NOTE: use the `webapp.`-prefixed path (NOT bare `dhcp_manager`). The
# credentials feature ([webapp/credentials_manager.py]) attaches its
# `/dhcp/credentials/*` routes to `webapp.dhcp_manager.dhcp_bp`. A bare
# `from dhcp_manager import dhcp_bp` loads a SECOND, distinct module
# (webapp/ is on sys.path) with its own blueprint object — the app would
# then register a `dhcp_bp` that never received the credentials routes,
# 500ing the DHCP dashboard on `url_for('dhcp.credentials_list')`.
from webapp.dhcp_manager import dhcp_bp, init_dhcp_manager
init_dhcp_manager(app)
app.register_blueprint(dhcp_bp)

# ── CSRF exemptions for Bearer-token webhook endpoints ──────────────────
# These routes authenticate via @require_api_token (Authorization: Bearer ...)
# called by certbot deploy-hook scripts and external schedulers. They never
# carry session cookies, so CSRF doesn't apply.
for _endpoint in ("tls.api_renew", "tls.api_check_renewals"):
    _view = app.view_functions.get(_endpoint)
    if _view is not None:
        csrf.exempt(_view)

# ── Remote agents (docs/RemoteAgents.md, Phase A) ───────────────────────
# /agent/* is MACHINE-authenticated (X-Agent-Key + X-Agent-Device, checked
# by the kit's dispatcher) and must bypass both session auth and CSRF —
# same posture as acme_challenge_bp. /api/agents* and /admin/agents* are
# Super Admin via the normal session. `webapp.`-prefixed import on purpose
# (see the dhcp_manager note above).
from webapp.agents_manager import (
    agents_machine_bp, agents_api_bp, agents_admin_bp, init_agents_manager,
)
app.register_blueprint(agents_machine_bp)
csrf.exempt(agents_machine_bp)
app.register_blueprint(agents_api_bp)
app.register_blueprint(agents_admin_bp)
init_agents_manager(app)

# NetSight (Extreme Site Engine) connection per Domain — RA-B, Super Admin only.
from webapp.netsight_manager import netsight_admin_bp, init_netsight_manager
app.register_blueprint(netsight_admin_bp)
init_netsight_manager(app)

# Switches — NetSight-backed inventory per Domain (RA-C, Domain Admin+).
from webapp.switches_manager import switches_bp
app.register_blueprint(switches_bp)

# ── Engines (clusters, credentials link, tools, terminal) ───────────────

from engines_manager import engines_bp, init_engines_manager
app.register_blueprint(engines_bp)
init_engines_manager(app)

# ── Engine Scan History (Phase 1 of docs/Engines-ScanHistory.md) ────────
# Persists every scan into the DB; provides /engines/scans/* UI for
# history list, detail view, comments, star, retention sweep. Compare /
# time-graph / scheduler land in later phases. Re-usable: any future
# feature that wants scan persistence calls
# `webapp.scan_history.service.register_scan(domain, report, ...)`.

from webapp import scan_history
scan_history.register_blueprint(app)

# ── Change Management Queue ─────────────────────────────────────────────
# Operator-facing UI for the two-phase commit queue. Backed by the push
# runner in shared/queue_runner.py. Spec: docs/ChangeManagementProcess.md.

from webapp.changes import changes_bp, init_changes_blueprint
app.register_blueprint(changes_bp)
init_changes_blueprint(app)


# ── Session-based SMC config ─────────────────────────────────────────────

def get_user_cfg() -> dict:
    """Build the SMC config dict for the current request.

    H2 (audit fix-up, 2026-05-09): the plaintext API key is no longer
    cached in the session cookie. ``user_manager.active_api_key_plaintext``
    resolves it from ``g.api_key_obj.decrypted_key`` (populated by the
    `_resolve_active_domain` before-request hook from the session's
    ``tenant`` slug), with a JSON-fallback to ``profile['api_key']`` for
    legacy sessions. Server-level fields (smc_url / verify_ssl / timeout)
    still ride on the session profile dict — they're not secret.

    Raises ValueError if no profile has been selected yet.
    """
    profile = session.get("active_profile")
    if not profile:
        raise ValueError("No SMC profile selected. Please choose a profile first.")
    from webapp.domain_scope import bind_cfg_to_active_domain
    # Security review 2026-11-25: with an active Domain, server / key / SMC
    # admin-domain come from g.domain — the object the route authorised —
    # not from session["active_domain"]; the session value is only the
    # JSON-fallback path.
    return bind_cfg_to_active_domain({
        "smc_url":      profile["smc_url"],
        "api_key":      user_manager.active_api_key_plaintext(profile),
        "verify_ssl":   profile.get("verify_ssl", False),
        "timeout":      profile.get("timeout", 120),
        "domain":       session.get("active_domain"),
        "retry_on_busy": True,
    })


@app.before_request
def _resolve_active_domain():
    """Phase B.2: derive `g.domain` from the existing session shape.

    Today's session carries `active_profile["tenant"]` (the slug) — Phase A
    backfilled each old Tenant.slug onto the derived Domain.slug, so the
    same value resolves a Domain row directly. This populates `g.domain`
    and `g.api_key_obj` for the duration of the request so feature code
    can switch from `Tenant.query.filter_by(slug=...)` to `g.domain.id`
    without touching the auth flow itself.

    Failures are silent — `g.domain` stays None and the route handlers
    fall back to legacy tenant lookups.
    """
    g.domain = None
    g.api_key_obj = None
    profile = session.get("active_profile") or {}
    slug = profile.get("tenant")
    if not slug:
        return
    try:
        from webapp.models import Domain
        d = Domain.query.filter_by(slug=slug).first()
        if d is not None and d.is_active:
            g.domain = d
            g.api_key_obj = d.api_key
    except Exception:
        # before_request must never raise — leave g.domain unset.
        pass


def _current_domain():
    """Return the active Domain for this request, or None if not set.

    Prefer this over `_current_tenant_row()` going forward — every feature
    table now carries `domain_id`, and `g.domain` is populated by the
    `_resolve_active_domain` before-request hook.
    """
    return getattr(g, "domain", None)


def stamp_domain_scope(row):
    """Phase B.2 write-side helper: stamp the active Domain scope onto a
    new feature row.

    Sets `domain_id` (canonical, going forward) AND populates legacy
    `tenant_id` + `api_key_id` (still NOT NULL on existing rows in
    operational tables until Phase B.3 drops them). Safe to call on any
    row whether or not those columns exist on its model.

    Returns the row for easy chaining: ``db.session.add(stamp_domain_scope(MyRow(...)))``.
    """
    domain = getattr(g, "domain", None)
    if domain is None:
        return row
    if hasattr(row, "domain_id") and row.domain_id is None:
        row.domain_id = domain.id
    api_key = domain.api_key
    if api_key is not None:
        if hasattr(row, "api_key_id") and row.api_key_id is None:
            row.api_key_id = api_key.id
        if hasattr(row, "tenant_id") and row.tenant_id is None:
            row.tenant_id = api_key.tenant_id
    return row


@app.context_processor
def inject_globals():
    """
    Inject template globals: element_types, cfg (may be None), current user info.
    """
    cfg = None
    if session.get("active_profile") and session.get("active_domain"):
        try:
            cfg = get_user_cfg()
        except Exception:
            pass
    current_user = session.get("user")
    current_user_role = "viewer"
    if current_user:
        current_user_role = user_manager.get_user_role(current_user.get("email", ""))

    # Sidebar drag-and-drop order (per-user UI preference, 2026-05-31).
    # Loaded once per request so the sidebar can render in the saved
    # order server-side, eliminating FOUC reordering. Read failure
    # falls through to the default (empty) order.
    user_sidebar_order = ""
    if current_user:
        try:
            from webapp.models import User as _User
            _u = _User.query.filter_by(email=current_user.get("email", "")).first()
            if _u is not None and _u.sidebar_section_order:
                user_sidebar_order = _u.sidebar_section_order
        except Exception:
            pass

    # Phase B (Change Management, refined 2026-05-01) — fine-grained role
    # resolution against the active Domain. The legacy
    # `current_user_role == 'admin'` check in templates keeps working
    # unchanged for backward compatibility; new templates can use the
    # more specific flags exposed below.
    from webapp.auth_roles import (
        is_super_admin as _is_super_admin,
        is_global_admin as _is_global_admin,
        is_domain_admin as _is_domain_admin,
        is_domain_operator as _is_domain_operator,
        current_role_for_active_domain,
    )
    try:
        _resolved_role = current_role_for_active_domain()
        _is_sa, _is_ga, _is_da, _is_do = (
            _is_super_admin(), _is_global_admin(),
            _is_domain_admin(), _is_domain_operator(),
        )
        # Surface the legacy 'admin'/'viewer' string so existing templates
        # (sidebar admin section gate, optimizer review queue) keep
        # rendering the same as before for today's admins.
        if _is_da:
            current_user_role = "admin"
        _role_name = _resolved_role.name.lower()
    except Exception:
        _is_sa = _is_ga = _is_da = _is_do = False
        _role_name = "viewer"
    # Resolve the user's available Domains once per request so the topbar
    # switcher can render without an extra DB round-trip per template tag.
    available_profiles = []
    if current_user:
        if hasattr(g, "_available_profiles"):
            available_profiles = g._available_profiles
        else:
            try:
                available_profiles = user_manager.get_user_profiles(
                    current_user.get("email", "")
                )
            except Exception:
                available_profiles = []
            g._available_profiles = available_profiles

    return {
        "element_types":    smc_client.ELEMENT_TYPES,
        "cfg":              cfg,
        "current_user":     current_user,
        "current_user_role": current_user_role,
        # Phase B role flags — legacy `current_user_role == 'admin'` still
        # works for the existing sidebar gate; new templates should prefer
        # these specific flags. Each flag is "this tier OR HIGHER":
        # is_super_admin → super only; is_global_admin → super + GA;
        # is_domain_admin → super + GA + admin; is_domain_operator → any role.
        "is_super_admin":    _is_sa,
        "is_global_admin":   _is_ga,
        "is_domain_admin":   _is_da,
        "is_domain_operator": _is_do,
        "current_role":      _role_name,
        "active_profile":   session.get("active_profile"),
        "active_domain":    session.get("active_domain"),
        "active_domain_obj": getattr(g, "domain", None),
        "available_profiles": available_profiles,
        "app_title":        os.environ.get("APP_TITLE", "FlexEdgeAdmin"),
        "user_sidebar_order": user_sidebar_order,
        "setup_required":   app.config.get("SETUP_REQUIRED", False),
        "build_version":    _build_version,
        # M11 (audit fix-up, 2026-05-09): short cache-bust token for
        # vendored static assets. Templates reference it as `?v=...`
        # on the bootstrap CSS/JS so a new release auto-busts the
        # browser cache. Prefer commit (changes per deploy); fall back
        # to version, then to literal "dev".
        "app_version":      (_build_version.get("commit")
                             or _build_version.get("version")
                             or "dev"),
        # Phase E.1 (Q12) — to_be_deleted strikethrough lookup. Templates
        # call `is_smc_to_be_deleted(href_or_name)` and toggle the
        # `.smc-to-be-deleted` CSS class on listing rows. Lookup is
        # request-scoped (one query per page, lazy on first call).
        "is_smc_to_be_deleted": _is_smc_to_be_deleted,
        # Phase E.2 — bypass queue lookup for per-feature listing badges.
        # `bypass_active(feature)` returns True iff the current user is
        # configured to bypass the queue for `feature` in the active
        # Domain. Listing pages use this to show a "Bypass active" badge
        # so the operator knows their next action will commit immediately.
        "bypass_active": _bypass_active,
        # Phase G — per-row drift badge lookup. Templates call
        # `smc_drift_state(href_or_name)` and render a small badge
        # ('drifted' / 'gone') beside the row. Returns None for clean
        # or untracked elements. Lazy + cached per request.
        "smc_drift_state": _smc_drift_state,
    }


def _to_be_deleted_set():
    """Lazily load the set of (href, name) flagged is_to_be_deleted in active Domain.

    Cached on `g` per request so a listing with N rows runs ONE query
    instead of N. Returns a set containing every href AND every name
    that's flagged — templates can call `is_smc_to_be_deleted(x)` with
    either identifier without knowing which.

    Falls through to the empty set when there's no active Domain or the
    SmcObject table isn't reachable yet (early-boot, JSON-fallback).
    """
    if hasattr(g, "_to_be_deleted_set"):
        return g._to_be_deleted_set
    flagged = set()
    try:
        domain = getattr(g, "domain", None)
        if domain is not None:
            from webapp.models import SmcObject
            rows = (SmcObject.query
                    .filter_by(domain_id=domain.id, is_to_be_deleted=True)
                    .with_entities(SmcObject.smc_href, SmcObject.smc_name)
                    .all())
            for href, name in rows:
                if href:
                    flagged.add(href)
                if name:
                    flagged.add(name)
    except Exception:
        # Non-fatal: fall through to empty set (no strikethrough rendered).
        pass
    g._to_be_deleted_set = flagged
    return flagged


def _is_smc_to_be_deleted(href_or_name):
    """Template helper — True when this SMC element has a queued delete pending."""
    if not href_or_name:
        return False
    return href_or_name in _to_be_deleted_set()


def _drift_state_map():
    """Lazily load the {href|name → drift_state} map for the active Domain.

    Returns ONE dict (cached on `g`) covering every non-clean SmcObject
    row, so listing pages can call `smc_drift_state(...)` per-row
    without re-querying.
    """
    if hasattr(g, "_drift_state_map"):
        return g._drift_state_map
    out: dict = {}
    try:
        domain = getattr(g, "domain", None)
        if domain is not None:
            from shared.smc_drift import drifted_keys_for_domain
            out = drifted_keys_for_domain(domain) or {}
    except Exception:
        out = {}
    g._drift_state_map = out
    return out


def _smc_drift_state(href_or_name):
    """Template helper — return 'drifted' / 'gone' / None for an SMC element.

    Pass either the smc_href or the smc_name (whichever the template has
    handy). Returns None for clean / untracked / unknown elements so
    templates can use `{% if smc_drift_state(x) %}` directly.
    """
    if not href_or_name:
        return None
    return _drift_state_map().get(href_or_name)


def _bypass_active(feature: str) -> bool:
    """Template helper — True iff the current user bypasses queue for `feature`.

    Cached on `g` per request: a listing page that calls this once is
    free to call it again on every row (memoized).
    """
    if not feature:
        return False
    cache = getattr(g, "_bypass_active_cache", None)
    if cache is None:
        cache = {}
        g._bypass_active_cache = cache
    if feature in cache:
        return cache[feature]
    try:
        from shared.queue_settings import should_bypass_queue
        cache[feature] = should_bypass_queue(feature)
    except Exception:
        cache[feature] = False
    return cache[feature]


def _bypass_push_migration_batch(bypass_feature: str, audit_feature: str,
                                 correlation_id: str, enqueued_count: int,
                                 import_log: dict) -> None:
    """Bypass-push a migration batch (objects / rules / NAT) inline.

    Shared helper for the migration import route. When per-user bypass
    is on for `bypass_feature` in the active Domain, this:
      1. Looks up every `pending_changes` row in the active Domain with
         `state='queued'` and `source_correlation_id=correlation_id`.
      2. Calls `push_batch` on the whole group (halt-on-failure per Q4).
      3. Deletes successfully-pushed rows and emits a per-row
         `<audit_feature>.<op>.bypass_queue` audit marker.
      4. Stamps `import_log` with `<audit_feature>_bypass_*` counters
         for the import-summary template.

    Failed rows stay so the operator can retry from `/changes/`.
    """
    if not correlation_id or enqueued_count <= 0:
        return
    try:
        from shared.queue_settings import should_bypass_queue
        if not should_bypass_queue(bypass_feature):
            return
    except Exception:
        return

    active_dom = getattr(g, "domain", None)
    if active_dom is None:
        return

    from shared.queue_runner import push_batch
    from webapp.models import PendingChange
    from shared.logging import audit

    batch_q = PendingChange.query.filter_by(
        domain_id=active_dom.id, state="queued", scope="main",
        source_correlation_id=correlation_id,
        feature_source="migration",
    )
    batch_ids = [r.id for r in batch_q.all()]
    if not batch_ids:
        return

    batch_result = push_batch(batch_ids)
    deleted = 0
    for cid in batch_ids:
        ch = db.session.get(PendingChange, cid)
        if ch is None:
            continue
        if ch.state in ("pushed", "applied"):
            try:
                audit(
                    feature=audit_feature,
                    action=f"{ch.operation}.bypass_queue",
                    target=f"#{cid}",
                    detail=("bypass_queue=True; queue row deleted on "
                            f"success (was change_id={cid})"),
                    source_correlation_id=correlation_id,
                    domain_id=ch.domain_id,
                )
            except Exception:
                pass
            db.session.delete(ch)
            deleted += 1
    db.session.commit()

    import_log[f"{audit_feature}_bypass_pushed"] = (
        batch_result.applied + batch_result.pushed
    )
    import_log[f"{audit_feature}_bypass_failed"] = batch_result.failed
    import_log[f"{audit_feature}_bypass_deleted"] = deleted
    import_log[f"{audit_feature}_bypass_active"] = True
    import_log["entries"].append({"level": "info", "msg": (
        f"{audit_feature} bypass mode — pushed inline: "
        f"applied={batch_result.applied + batch_result.pushed} "
        f"failed={batch_result.failed} "
        f"deleted_on_success={deleted}.")})


from shared.version import APP_IDENTITY, DEFAULT_PORT, get_version
_build_version = get_version()


@app.template_filter("from_json")
def _jinja_from_json(value):
    """Parse a JSON string in templates. Returns {} on failure.

    Used by the Change Queue's expanded-detail panel to surface the
    `steps` array from bundle handlers (deploy_tls, install_ssh_rule).
    """
    if not value:
        return {}
    try:
        import json as _json
        return _json.loads(value)
    except Exception:
        return {}


@app.route("/version")
def version_info():
    """Return JSON build version — safe to hit unauthenticated for health checks."""
    from flask import jsonify
    return jsonify(_build_version)


# Application Portal contract (spec v1.3.0 §2): public GET /health with a
# STABLE body — identity slug + build, nothing per-request (the portal hashes
# it). 200 only when the database answers; 503 + the same identity otherwise.
# No auth decorator, no SMC call; no before_request hook redirects it.
@app.route("/health")
def health():
    from sqlalchemy import text
    body = {"status": "healthy", "app": APP_IDENTITY,
            "version": _build_version["version"], "git_sha": _build_version["commit"]}
    try:
        db.session.execute(text("SELECT 1"))
    except Exception as exc:
        db.session.rollback()
        log.warning("/health: database check failed: %s", exc)
        return jsonify(dict(body, status="unhealthy")), 503
    return jsonify(body), 200


# ═══════════════════════════════════════════════════════════════════════════
#  PROFILE & DOMAIN SELECTION
# ═══════════════════════════════════════════════════════════════════════════

def _warm_cache_for_profile(profile: dict) -> None:
    """CE2 (2026-06-11): fire-and-forget SMC cache pre-warm for the
    Domain the operator just activated. Never raises into the caller."""
    try:
        from webapp.cache_warmer import warm_active_domain_async
        warm_active_domain_async(
            app, ((profile or {}).get("tenant") or "").strip(),
        )
    except Exception as exc:
        log.debug("cache warm skipped: %s", exc)


@app.route("/select-profile", methods=["GET", "POST"])
@login_required
def select_profile():
    """Let the user choose which SMC API profile (= Domain) to use.

    Phase B.3 simplification: each profile dict already carries the SMC
    admin-domain name (Domain.smc_domain_name), so we set both
    `active_profile` AND `active_domain` here in one shot — no need for
    the user to walk through /select-domain (which fetches the live SMC
    domain list and was a leftover from the pre-revamp two-step flow).
    """
    email = session["user"]["email"]
    profiles = user_manager.get_user_profiles(email)

    if request.method == "POST":
        idx = request.form.get("profile_index", type=int)
        if idx is None or idx < 0 or idx >= len(profiles):
            flash("Invalid profile selection.", "danger")
            return render_template("auth/select_profile.html", profiles=profiles)
        chosen = profiles[idx]
        session["active_profile"] = chosen
        # Auto-set active_domain from the Domain's pinned smc_domain_name.
        # Falls back to "Shared Domain" if somehow blank — old JSON-fallback
        # profiles may not carry the field.
        session["active_domain"] = (chosen.get("domain") or "").strip() or "Shared Domain"
        log.info(
            "User %s selected profile '%s' (smc-domain '%s')",
            email, chosen.get("name"), session["active_domain"],
        )
        _warm_cache_for_profile(chosen)
        return redirect(url_for("index"))

    return render_template("auth/select_profile.html", profiles=profiles)


@app.route("/switch-domain", methods=["POST"])
@login_required
def switch_domain():
    """Topbar Domain switcher endpoint.

    Reloads the same `(active_profile, active_domain)` shape that
    `/select-profile` POST uses, but accepts a slug of any Domain the
    logged-in user has UserDomainAccess for. Drops the SMC read cache so
    the next page load fetches against the new Domain's API key.
    Bounces back to the referring page (or `/` if none).
    """
    slug = (request.form.get("slug") or "").strip()
    if not slug:
        flash("Pick a Domain to switch to.", "warning")
        return redirect(request.referrer or url_for("index"))

    email = session["user"]["email"]
    profiles = user_manager.get_user_profiles(email)
    chosen = next((p for p in profiles if p.get("tenant") == slug), None)
    if chosen is None:
        log.warning("User %s tried to switch to Domain slug '%s' "
                    "they don't have access to", email, slug)
        flash("You do not have access to that Domain.", "danger")
        return redirect(request.referrer or url_for("index"))

    session["active_profile"] = chosen
    session["active_domain"] = (chosen.get("domain") or "").strip() or "Shared Domain"

    # Cached SMC reads belonged to the previous Domain — drop everything.
    try:
        from shared.smc_cache import invalidate_all
        invalidate_all()
    except Exception:
        pass

    # CE2 (2026-06-11): re-warm for the new Domain so the post-switch
    # landing page doesn't pay the cold-cache SMC roundtrip.
    _warm_cache_for_profile(chosen)

    log.info("User %s switched to Domain '%s' (smc-domain '%s')",
             email, chosen.get("name"), session["active_domain"])
    flash(f"Switched to {chosen.get('name')}.", "success")
    return redirect(request.referrer or url_for("index"))


@app.route("/select-domain", methods=["GET", "POST"])
@login_required
def select_domain():
    """LEGACY fallback after the Multi-Domain Revamp.

    Today's `/select-profile` already sets `session["active_domain"]`
    from the picked Domain's pinned `smc_domain_name`, so this page is
    only reached if:
      * the user typed the URL manually, or
      * a legacy JSON-fallback profile resolved without a smc-domain.

    Kept routable for those edge cases. The fetched list is whatever
    SMC returns for the API key's actual permissions — no FlexEdge-side
    cache.
    """
    if "active_profile" not in session:
        flash("Select a profile first.", "warning")
        return redirect(url_for("select_profile"))
    if getattr(g, "domain", None) is not None:
        # Security review 2026-11-25: a profile that resolves to a Domain row
        # pins its SMC admin-domain (Multi-Domain Revamp). This legacy page
        # must not move such a session onto another SMC domain — switch
        # Domains with the topbar selector instead.
        flash("The SMC domain is set by the active Domain — use the Domain "
              "selector to change it.", "info")
        return redirect(url_for("index"))

    profile = session["active_profile"]
    domains = []
    error = None

    # Fetch domain list from SMC — needed for both the GET render and
    # the POST validation (audit L3, 2026-06-11: only domain names SMC
    # actually reports for this profile may enter the session; an
    # operator-typed arbitrary string is refused).
    try:
        cfg = {
            "smc_url":    profile["smc_url"],
            "api_key":    user_manager.active_api_key_plaintext(profile),
            "verify_ssl": profile.get("verify_ssl", False),
            "timeout":    profile.get("timeout", 60),
        }
        domains = smc_client.list_domains(cfg)
    except Exception as exc:
        log.error("Could not fetch domains: %s", exc)
        error = str(exc)
        domains = [{"name": "Shared Domain", "href": ""}]

    if request.method == "POST":
        chosen = request.form.get("domain", "").strip()
        valid_names = {(d.get("name") or "").strip() for d in domains}
        if not chosen:
            flash("Please select a domain.", "warning")
        elif chosen not in valid_names:
            log.warning(
                "User %s tried to select unknown SMC domain %r on "
                "profile '%s' — refused",
                session["user"]["email"], chosen, profile["name"],
            )
            flash("That domain is not available on this profile.", "danger")
        else:
            session["active_domain"] = chosen
            log.info(
                "User %s selected domain '%s' on profile '%s'",
                session["user"]["email"], chosen, profile["name"],
            )
            return redirect(url_for("index"))

    return render_template(
        "auth/select_domain.html",
        profile=profile,
        domains=domains,
        error=error,
    )


# ═══════════════════════════════════════════════════════════════════════════
#  SMC EXPLORER ROUTES  (read-only — require profile + domain)
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/")
@profile_required
def index():
    """Dashboard — connection info and element type menu."""
    return render_template("index.html")


@app.route("/browse/<type_key>")
@profile_required
def browse(type_key):
    """List all elements of a given type.

    Cached read-through via [domain_objects.elements()](webapp/domain_objects.py)
    — section ``element_list.<type_key>``, **Quick TTL** (1h default).
    Operators DO write hosts/networks/services through the queue, so
    the shorter TTL plus the queue runner's auto-invalidation keeps
    the list fresh after each push. Cache key is ``(domain_id,
    filter_text, fgt_only)`` so a filtered view doesn't pollute the
    unfiltered cache (and vice versa).

    ``?refresh=1`` is family-wide: it also drops every cached
    per-element detail (``element.<type_key>``) so a deeper page visit
    after Refresh sees fresh data without a second click.
    """
    if type_key not in smc_client.ELEMENT_TYPES:
        return redirect(url_for("index"))
    # Engines have a dedicated, richer view at /engines/clusters that
    # covers every engine type (clusters, virtual, IPS, masters), not
    # just the Layer3Firewall subclass this generic explorer enumerates.
    # Hard-redirect so any old bookmark + the dashboard tile both land
    # on the canonical page.
    if type_key == "l3_firewalls":
        return redirect(url_for("engines.clusters"))
    filter_text = request.args.get("q", "").strip()
    fgt_only = request.args.get("fgt", "0") == "1"
    label = smc_client.ELEMENT_TYPES[type_key]["label"]
    try:
        from shared.smc_cache import invalidate
        from webapp import domain_objects
        cfg = get_user_cfg()
        domain_obj = getattr(g, "domain", None)
        refresh_requested = (request.args.get("refresh") == "1")

        if refresh_requested:
            # Q5 family-wide: refreshing the explorer also drops every
            # cached per-element detail entry of THIS type (section
            # ``element.<type_key>``) so deeper pages don't surprise the
            # operator with stale data.
            invalidate(f"element.{type_key}")

        elements, cv = domain_objects.elements(
            domain_obj, cfg, type_key, filter_text, fgt_only,
            refresh=refresh_requested)
    except Exception as e:
        log.error("SMC connection error: %s", e)
        return render_template("error.html", message=str(e))
    return render_template(
        "browse.html", type_key=type_key, label=label,
        elements=elements, filter_text=filter_text,
        fgt_only=fgt_only, count=len(elements),
        cache_meta=cv,
    )


@app.route("/detail/<type_key>/<path:element_name>")
@profile_required
def detail(type_key, element_name):
    """Show full detail for a single element.

    Cached read-through via [domain_objects.element()](webapp/domain_objects.py)
    — section ``element.<type_key>``, key ``(domain_id, element_name)``,
    **Quick TTL** (1h). Auto-invalidated by the queue runner after any
    create/update of the same element type, and by the parent
    ``/browse/<type_key>?refresh=1`` (family-wide).
    """
    try:
        from webapp import domain_objects
        cfg = get_user_cfg()
        domain_obj = getattr(g, "domain", None)
        data, cv = domain_objects.element(
            domain_obj, cfg, type_key, element_name,
            refresh=(request.args.get("refresh") == "1"),
        )
    except Exception as e:
        return render_template("error.html", message=str(e))
    label = smc_client.ELEMENT_TYPES.get(type_key, {}).get("label", type_key)
    return render_template("detail.html", type_key=type_key, label=label,
                           element=data, cache_meta=cv)


@app.route("/policies")
@profile_required
def policies():
    """Legacy listing — preserves bookmarks; redirects to the canonical
    Infrastructure → Firewall Policies surface.

    Roadmap item 3 (Batch J, 2026-05-11): the operator confirmed the
    Infrastructure listing is the canonical one. This route used to
    render a separate cards-grid template (`policies.html`) which
    duplicated `/browse/fw_policies` and forced the operator to choose
    between two visually-different surfaces for the same data.
    Bookmarks preserved via 302; querystring forwarded so a `?refresh=1`
    operator action still busts the cache on the target.
    """
    target = url_for("browse", type_key="fw_policies",
                     **{k: v for k, v in request.args.items() if v})
    return redirect(target)


@app.route("/policy/<path:policy_name>")
@profile_required
def policy_rules(policy_name):
    """Show all rules in a firewall policy.

    Cached read-through via [domain_objects.policy()](webapp/domain_objects.py)
    — section ``policy``, key ``(domain_id, policy_name)``,
    **Quick TTL** (1h). Queue runner auto-invalidates after rule
    create/update/delete so operator edits show up on the next visit
    without a manual refresh.
    """
    try:
        from webapp import domain_objects
        cfg = get_user_cfg()
        domain_obj = getattr(g, "domain", None)
        rules, cv = domain_objects.policy(
            domain_obj, cfg, policy_name,
            refresh=(request.args.get("refresh") == "1"),
        )
    except Exception as e:
        return render_template("error.html", message=str(e))
    sections = [r for r in rules if r.get("is_section")]
    access_rules = [r for r in rules if not r.get("is_section")]
    disabled = [r for r in access_rules if r.get("is_disabled")]
    return render_template(
        "policy_rules.html", policy_name=policy_name,
        rules=rules, total_rules=len(access_rules),
        total_sections=len(sections), disabled_count=len(disabled),
        cache_meta=cv,
    )


# ── JSON API (read-only) ────────────────────────────────────────────────

_ALLOWED_SIDEBAR_SECTIONS = frozenset({
    "navigation", "network_objects", "services", "infrastructure",
    "migration", "optimizer",
    "change_queue", "tls", "engines", "dhcp", "logs",
    "administration",
})


@app.route("/api/sidebar-order", methods=["POST"])
@login_required
def api_sidebar_order_save():
    """Persist the user's drag-and-drop sidebar section order.

    Body: ``{"order": ["navigation", "tls", "engines", ...]}``.

    Whitelists every section ID against the known set so a malicious
    payload can't store junk that downstream renders process. Drops
    duplicates while preserving first-seen order. Hard-caps the list
    length at the size of the whitelist so the column can't grow
    unboundedly via repeated POSTs.
    """
    current_user = session.get("user")
    if not current_user or not current_user.get("email"):
        return jsonify({"ok": False, "error": "unauthenticated"}), 401
    try:
        payload = request.get_json(silent=True) or {}
    except Exception:
        payload = {}
    raw = payload.get("order")
    if not isinstance(raw, list):
        return jsonify({"ok": False, "error": "order must be a list"}), 400
    seen = set()
    cleaned = []
    for item in raw:
        if not isinstance(item, str):
            continue
        sid = item.strip().lower()
        if sid in _ALLOWED_SIDEBAR_SECTIONS and sid not in seen:
            seen.add(sid)
            cleaned.append(sid)
        if len(cleaned) >= len(_ALLOWED_SIDEBAR_SECTIONS):
            break
    try:
        from webapp.models import User as _User
        from shared.db import db as _db
        u = _User.query.filter_by(email=current_user["email"]).first()
        if u is None:
            return jsonify({"ok": False, "error": "user not found"}), 404
        u.sidebar_section_order = ",".join(cleaned)
        _db.session.commit()
    except Exception as exc:
        try:
            from shared.db import db as _db
            _db.session.rollback()
        except Exception:
            pass
        return jsonify({"ok": False, "error": str(exc)}), 500
    return jsonify({"ok": True, "order": cleaned})


@app.route("/api/quick-search")
@profile_required
def api_quick_search():
    """Top-center search bar feed.

    Two sources, ranked features-first:

    1. **Menu features** — every sidebar destination (label + URL),
       filtered by case-insensitive substring on the visible label.
       Fast, always-on, no SMC traffic.

    2. **Cached SMC elements** — best-effort walk of the
       ``shared.smc_cache`` section caches. We inspect each cached
       value and pick out items with a `name` key (the standard SMC
       element shape). For each match we synthesise a navigable href:
       SMC explorer types deep-link to ``/browse/<type>``; engines and
       policies deep-link to their dedicated pages. Items that we
       can't translate to a real FEA URL are still returned with the
       raw href so power users can copy it.

    Returns at most 30 results to keep the dropdown readable.
    Substring match is case-insensitive; queries shorter than 2 chars
    return no results.
    """
    q = (request.args.get("q") or "").strip().lower()
    if len(q) < 2:
        return jsonify(results=[])
    # Audit L11 (2026-06-11): bound the query early — no legitimate
    # element name needs more, and it caps the substring-scan cost.
    if len(q) > 64:
        return jsonify(results=[], error="query too long (max 64 chars)"), 400

    out: list[dict] = []

    # 1. Menu features. Built from a static map so the list is the
    # canonical source of truth — anyone adding a new menu entry must
    # add it here too. Order = sidebar order so the dropdown is
    # predictable.
    features = [
        ("Engines / Clusters",        "/engines/clusters",          "bi-bricks"),
        ("Engines / Credentials",     "/dhcp/credentials",          "bi-key"),
        ("Engines / Tools",           "/engines/tools",             "bi-tools"),
        ("Engines / Scan history",    "/engines/scans",             "bi-clock-history"),
        ("Engines / Scan time graph", "/engines/scans/graph",       "bi-graph-up"),
        ("DHCP / Dashboard",          "/dhcp/",                     "bi-router"),
        ("DHCP / Scopes",             "/dhcp/scopes",               "bi-diagram-3"),
        ("DHCP / Activity",           "/dhcp/activity",             "bi-list-ul"),
        ("DHCP / History",            "/dhcp/history",              "bi-clock"),
        ("TLS / Dashboard",           "/tls/",                      "bi-shield-lock"),
        ("TLS / Certificates",        "/tls/certificates",          "bi-file-earmark-lock"),
        ("TLS / Deploy",              "/tls/deploy",                "bi-cloud-upload"),
        ("TLS / Renewal hook",        "/tls/hook",                  "bi-arrow-repeat"),
        ("TLS / History",             "/tls/history",               "bi-clock"),
        ("Migration / Projects",      "/migration/",                "bi-arrow-left-right"),
        ("Optimizer",                 "/optimize",                  "bi-lightning-charge"),
        ("Optimizer / Submissions",   "/optimize/submissions",      "bi-inbox"),
        ("Change Queue",              "/changes/",                  "bi-list-check"),
        ("Change Queue / Drift",      "/changes/drift",             "bi-exclamation-triangle"),
        ("Logs",                      "/logs",                      "bi-journal-text"),
        ("Admin / Dashboard",         "/admin/",                    "bi-shield-check"),
        ("Admin / Tenants",           "/admin/tenants",             "bi-building"),
        ("Admin / Domains",           "/admin/domains",             "bi-diagram-3"),
        ("Admin / API keys",          "/admin/api-keys",            "bi-key-fill"),
        ("Admin / Users",             "/admin/users",               "bi-people"),
        ("Admin / Local accounts",    "/admin/local-auth",          "bi-envelope-check"),
        ("Admin / Backup",            "/admin/backup",              "bi-archive"),
        ("Admin / Log settings",      "/admin/log-settings",        "bi-funnel"),
        ("Admin / Cache settings",    "/admin/cache-settings",      "bi-database-gear"),
    ]
    for label, href, icon in features:
        if q in label.lower():
            out.append({
                "label": label, "href": href, "icon": icon,
                "type": "feature", "source": "menu",
            })

    # 2. Cached SMC elements — per-Domain exact-key lookups.
    #
    # C5 (audit fix-up, 2026-05-09): the previous implementation iterated
    # `_section_caches.items()` directly, which surfaced element names
    # cached by ANY Domain (cache keys are SHA-256 prefixes — you can't
    # tell which Domain owns an entry by inspecting the key). Operators
    # in Domain A could see hosts/networks/services from Domain B in
    # quick-search results. Now we ONLY peek at the canonical (domain.id,
    # ...) cache key for each list section and walk only what we own.
    #
    # Translation rules (Phase 0 short section names):
    #   element_list.<type_key>  → /browse/<type_key>     (key: (domain.id, "", ""))
    #   engines                  → /engines/clusters       (key: (domain.id,))
    #   policy_list              → /policies               (key: (domain.id,))
    #
    # element.<type_key> / cluster / policy / dhcp_host (single-instance
    # detail sections) are NOT walked here — operators usually find them
    # via the list section, then drill in. Walking them safely would need
    # the cache to expose key_parts on every entry (deferred).
    try:
        from shared.smc_cache import peek, list_sections
        active_domain = getattr(g, "domain", None)
        active_domain_id = getattr(active_domain, "id", None)
        if active_domain_id is None:
            raise RuntimeError("no active domain")  # caught below

        # Build the list of (section, key_parts, href_resolver, kind)
        # to peek at. Only sections keyed by (domain_id, …) with
        # well-known shape — no opaque wildcard walks.
        targets: list[tuple[str, tuple, callable, str]] = []
        targets.append((
            "engines", (active_domain_id,),
            lambda _name: url_for("engines.clusters"),
            "engine",
        ))
        targets.append((
            "policy_list", (active_domain_id,),
            lambda name: url_for("policy_rules", policy_name=name),
            "policy",
        ))
        for section in list_sections():
            if section.startswith("element_list."):
                type_key = section.split(".", 1)[-1]

                def _href_for(name, _tk=type_key):
                    return f"/browse/{_tk}"
                targets.append((
                    section, (active_domain_id, "", ""),
                    _href_for, type_key,
                ))

        for section, key_parts, href_for, kind in targets:
            data = peek(section, key_parts)
            if not isinstance(data, list):
                continue
            for item in data:
                if not isinstance(item, dict):
                    continue
                name = item.get("name") or item.get("display_name") or ""
                if not name or q not in str(name).lower():
                    continue
                out.append({
                    "label": name,
                    "href": href_for(name),
                    "icon": "bi-box",
                    "type": kind,
                    "source": "cache",
                })
                if len(out) >= 60:
                    break
            if len(out) >= 60:
                break
    except Exception as exc:
        log.debug("quick-search cache walk failed: %s", exc)

    # De-dup by (label, href) — caches and features can overlap.
    seen = set()
    unique = []
    for r in out:
        k = (r["label"], r["href"])
        if k in seen:
            continue
        seen.add(k)
        unique.append(r)

    return jsonify(results=unique[:30])


@app.route("/api/elements/<type_key>")
@profile_required
def api_elements(type_key):
    """JSON twin of /browse/<type> — same cache section, same key shape."""
    filter_text = request.args.get("q", "").strip()
    fgt_only = request.args.get("fgt", "0") == "1"
    try:
        from webapp import domain_objects
        cfg = get_user_cfg()
        domain_obj = getattr(g, "domain", None)
        elements, _cv = domain_objects.elements(
            domain_obj, cfg, type_key, filter_text, fgt_only)
        return jsonify({"status": "ok", "type": type_key,
                        "count": len(elements), "elements": elements})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/policy/<path:policy_name>/rules")
@profile_required
def api_policy_rules(policy_name):
    """JSON twin of /policy/<name> — same cache section."""
    try:
        from webapp import domain_objects
        cfg = get_user_cfg()
        domain_obj = getattr(g, "domain", None)
        rules, _cv = domain_objects.policy(domain_obj, cfg, policy_name)
        return jsonify({"status": "ok", "policy": policy_name, "rules": rules})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ═══════════════════════════════════════════════════════════════════════════
#  MIGRATION ROUTES  (Domain-Admin gated, use project-stored target)
# ═══════════════════════════════════════════════════════════════════════════
#
# C2 (audit fix-up): every migration route requires Domain Admin privileges
# in the active Domain. Each project carries a `domain_id` stamp so a user
# with admin privileges in Domain A cannot drive a SMC import in Domain B
# by guessing project IDs. Legacy projects (no `domain_id`) stay visible
# everywhere with a "no Domain" badge — the first mutating action claims
# them for the operator's active Domain.

def _migration_project_for_domain(project_id, *, mutating: bool = False):
    """Load a migration project + enforce Domain isolation.

    Returns the project dict on success, or a Flask redirect/abort on
    failure (caller forwards it).

    Logic:
      * Project not found → flash + redirect to /migration/.
      * Project has ``domain_id`` set and it doesn't match ``g.domain.id``
        → refuse (HTTP 403 + flash). Same for both mutating + viewing
        callers — operators shouldn't see other Domains' migrations.
      * Project has no ``domain_id`` (legacy manifest from before C2):
        * On a mutating call, claim it for the current Domain — write
          back ``domain_id = g.domain.id`` so subsequent calls are
          properly scoped.
        * On a viewing call, allow access and leave the field unset
          so the operator can decide whether to claim it explicitly
          later. Surfaces as "Legacy (no Domain)" badge in the list.
    """
    import re as _re
    from webapp.domain_scope import domain_id_visible

    # Sweep 2026-11-25: same rule as every other Domain-scoped row
    # (webapp/domain_scope.py) — fail closed with no active Domain, another
    # Domain's project reads as "not found" (it used to say "belongs to a
    # different Domain"), a legacy manifest with no Domain is Super Admin
    # only (view + claim). A malformed id never reaches the filesystem.
    project = None
    if isinstance(project_id, str) and _re.fullmatch(r"[A-Za-z0-9_-]{1,128}", project_id):
        project = project_manager.get_project(project_id)
    active_did = getattr(getattr(g, "domain", None), "id", None)
    proj_did = project.get("domain_id") if project else None
    if not project or not domain_id_visible(proj_did):
        flash("Project not found.", "danger")
        return redirect(url_for("migration_projects"))

    if proj_did is None and mutating and active_did is not None:
        # Implicit claim — first mutation pins the project to the
        # operator's active Domain. This keeps legacy manifests usable
        # without forcing a manual UI step. Audit-logged via project
        # manifest's updated_at timestamp.
        project_manager.update_project(project_id, {"domain_id": active_did})
        project["domain_id"] = active_did

    return project


@app.route("/migration/")
@domain_admin_required
def migration_projects():
    """List migration projects scoped to the active Domain.

    Projects whose ``domain_id`` doesn't match the active Domain are
    hidden — operators only see their own Domain's work. Legacy
    manifests (no ``domain_id`` field) are surfaced to a Super Admin only
    (sweep 2026-11-25) with a "no Domain" badge, to be claimed or cleaned.
    """
    from webapp.domain_scope import domain_id_visible
    active_did = getattr(getattr(g, "domain", None), "id", None)
    projects = ([] if active_did is None else
                [p for p in project_manager.list_projects(domain_id=active_did)
                 if domain_id_visible(p.get("domain_id"))])
    return render_template("migration/projects.html", projects=projects)


@app.route("/migration/new", methods=["GET", "POST"])
@domain_admin_required
def migration_new():
    """Create a new migration project from a FortiGate config file."""
    if request.method == "GET":
        return render_template("migration/new_project.html")

    name = request.form.get("name", "").strip()
    file = request.files.get("config_file")

    if not name:
        flash("Project name is required.", "danger")
        return render_template("migration/new_project.html")
    if not file or not file.filename:
        flash("Please upload a FortiGate .conf file.", "danger")
        return render_template("migration/new_project.html")

    active_did = getattr(getattr(g, "domain", None), "id", None)
    with tempfile.NamedTemporaryFile(delete=False, suffix=".conf") as tmp:
        file.save(tmp.name)
        tmp_path = tmp.name

    try:
        project = project_manager.create_project(
            name, tmp_path, file.filename, domain_id=active_did)
    finally:
        # Clean up temp file after create_project copies it to data/projects/
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)

    try:
        source_path = project_manager.get_source_path(project["id"])
        parsed = fgt_parser.parse_fortigate_config(str(source_path))
        project_manager.save_parsed_objects(project["id"], parsed)
        project_manager.update_project(project["id"], {
            "status": "parsed",
            "source_hostname": parsed.get("hostname", ""),
            "stats": parsed.get("stats", {}),
        })
        flash(f"Project '{name}' created and config parsed successfully.", "success")
    except Exception as e:
        project_manager.update_project(project["id"], {"status": "error", "error": str(e)})
        flash(f"Config parsing failed: {e}", "danger")

    return redirect(url_for("migration_parsed", project_id=project["id"]))


@app.route("/migration/<project_id>/parsed")
@domain_admin_required
def migration_parsed(project_id):
    """View parsed objects from the FortiGate config."""
    project = _migration_project_for_domain(project_id, mutating=False)
    if not isinstance(project, dict):
        return project
    parsed = project_manager.get_parsed_objects(project_id)
    if not parsed:
        flash("Config not yet parsed.", "warning")
        return redirect(url_for("migration_projects"))
    tab = request.args.get("tab", "policies")
    return render_template("migration/parsed.html", project=project, parsed=parsed, tab=tab)


@app.route("/migration/<project_id>/target", methods=["GET", "POST"])
@domain_admin_required
def migration_target(project_id):
    """Configure SMC target for migration.

    C1 (audit fix-up, 2026-05-09): the target SMC server / API key /
    admin domain / verify_ssl are NO LONGER collected from the form.
    Migration always runs against the operator's active Domain (gated
    by `_migration_project_for_domain`'s domain_id check).
    Only project-specific fields are persisted: ``policy_name`` and
    ``object_prefix`` (and ``dhcp_mappings``, set by the dhcp-map route).
    The plaintext API key never lands in the project file or DOM.
    """
    project = _migration_project_for_domain(
        project_id, mutating=(request.method == "POST"))
    if not isinstance(project, dict):
        return project

    if request.method == "POST":
        # Preserve existing project-only settings (e.g. dhcp_mappings); only
        # rewrite the two fields the form still collects. ``smc_url`` is
        # left empty in the persisted dict — downstream code reads SMC
        # config from the active Domain via `get_user_cfg()`.
        existing_target = project.get("target") or {}
        new_target = {
            **existing_target,
            "policy_name":   request.form.get("policy_name", "").strip(),
            "object_prefix": request.form.get("object_prefix", "FGT-").strip(),
            # Drop legacy plaintext fields if a pre-C1 project file still
            # carries them — never re-persist secrets.
            "api_key": "",
        }
        for legacy in ("smc_url", "domain", "verify_ssl"):
            new_target.pop(legacy, None)
        project_manager.update_project(project_id, {"target": new_target})
        flash("Target configuration saved.", "success")
        return redirect(url_for("migration_dedup", project_id=project_id))

    target = project.get("target") or {}
    # Display-only labels: show the operator which active Domain / SMC URL
    # the migration will run against. Read from the active Domain row via
    # `g.api_key_obj` (no plaintext involved).
    active_domain_label = ""
    active_smc_url = ""
    try:
        active = getattr(g, "domain", None)
        if active is not None:
            active_domain_label = (
                active.display_name or active.smc_domain_name or active.slug or ""
            )
        ak = getattr(g, "api_key_obj", None)
        if ak is not None:
            active_smc_url = ak.smc_url or ""
    except Exception:
        pass

    return render_template(
        "migration/target_config.html",
        project=project,
        target=target,
        active_domain_label=active_domain_label,
        active_smc_url=active_smc_url,
    )


@app.route("/migration/<project_id>/dhcp-map", methods=["GET", "POST"])
@domain_admin_required
def migration_dhcp_map(project_id):
    """Map FortiGate DHCP servers to target SMC scopes.

    Phase B of the FortiGate DHCP migration: persists a mapping
    ``{ fg_server_id: target_scope_id | "skip" }`` into the project's
    ``target.dhcp_mappings`` dict. Phase D's importer reads this when
    creating SMC Hosts and DhcpReservation rows.

    The page is opt-in (operator hits it from the parsed-objects DHCP
    tab) — no DHCP servers means the wizard goes straight from target
    config to dedup as before.
    """
    from webapp.dhcp_readiness import find_tenant_for_target, list_scope_options

    project = _migration_project_for_domain(
        project_id, mutating=(request.method == "POST"))
    if not isinstance(project, dict):
        return project

    parsed = project_manager.get_parsed_objects(project_id)
    if not parsed:
        flash("Config not yet parsed.", "warning")
        return redirect(url_for("migration_projects"))

    fg_servers = parsed.get("dhcp_servers", [])
    if not fg_servers:
        flash("No DHCP servers in this configuration — nothing to map.", "info")
        return redirect(url_for("migration_parsed",
                                project_id=project_id, tab="dhcp"))

    target = project.get("target") or {}

    if request.method == "POST":
        new_mappings = {}
        rejected = 0
        for srv in fg_servers:
            field = f"map_{srv['id']}"
            value = request.form.get(field, "").strip()
            if not value or value == "skip":
                new_mappings[str(srv["id"])] = "skip"
            else:
                # Only a scope of the project's (= the active) Domain may be
                # a target; anything else is stored as "skip" and reported.
                from webapp.dhcp_readiness import scope_in_domain
                picked = scope_in_domain(value, project.get("domain_id"))
                if picked is None:
                    new_mappings[str(srv["id"])] = "skip"
                    rejected += 1
                else:
                    new_mappings[str(srv["id"])] = picked.id
        target["dhcp_mappings"] = new_mappings
        project_manager.update_project(project_id, {"target": target})
        if rejected:
            flash(f"{rejected} mapping(s) pointed at a scope that is not in this Domain "
                  f"and were set to skip.", "warning")
        flash(
            f"DHCP mapping saved ({sum(1 for v in new_mappings.values() if v != 'skip')} "
            f"of {len(fg_servers)} FG scopes mapped).",
            "success",
        )
        # Continue to dedup — the migration wizard's natural next step
        return redirect(url_for("migration_dedup", project_id=project_id))

    # GET: build the form data.
    # C1 (audit fix-up, 2026-05-09): resolve the tenant from the active
    # Domain row instead of from the project's stored target. Domain-match
    # is enforced by `_migration_project_for_domain`, so the active
    # Domain's tenant IS the project's tenant.
    tenant = None
    try:
        ak = getattr(g, "api_key_obj", None)
        if ak is not None and ak.tenant_id is not None:
            from webapp.models import Tenant as _Tenant
            tenant = db.session.get(_Tenant, ak.tenant_id)
    except Exception:
        tenant = None
    # Legacy fallback: pre-C1 project files might still carry plaintext.
    if tenant is None and target.get("smc_url") and target.get("api_key"):
        tenant = find_tenant_for_target(target)
    # Sweep 2026-11-25: only the project's Domain's scopes are offered (the
    # tenant is shared by every Domain on that SMC — the POST already
    # accepted only these). A legacy, still unclaimed project → the active
    # Domain's; no Domain → nothing.
    scope_domain_id = project.get("domain_id") or getattr(
        getattr(g, "domain", None), "id", None)
    scope_options = list_scope_options(tenant, scope_domain_id) if tenant else []
    saved_mappings = (target.get("dhcp_mappings") or {})

    return render_template(
        "migration/dhcp_map.html",
        project=project,
        fg_servers=fg_servers,
        scope_options=scope_options,
        saved_mappings=saved_mappings,
        tenant=tenant,
        target=target,
    )


@app.route("/migration/<project_id>/dedup")
@domain_admin_required
def migration_dedup(project_id):
    """Run deduplication and show results."""
    project = _migration_project_for_domain(project_id, mutating=False)
    if not isinstance(project, dict):
        return project
    parsed = project_manager.get_parsed_objects(project_id)
    if not parsed:
        flash("Config not yet parsed.", "warning")
        return redirect(url_for("migration_parsed", project_id=project_id))

    force = request.args.get("force", "0") == "1"
    dedup = project_manager.get_dedup_results(project_id)

    if not dedup or force:
        target = project.get("target", {})
        # C1 (audit fix-up, 2026-05-09): SMC config resolved from the
        # active Domain row, not from the project's stored target. The
        # `_migration_project_for_domain` guard already ensured the
        # project's `domain_id` matches the active Domain.
        if not target.get("policy_name"):
            flash("Configure target policy first.", "warning")
            return redirect(url_for("migration_target", project_id=project_id))
        try:
            cfg = get_user_cfg()
        except ValueError:
            flash("No SMC profile selected.", "warning")
            return redirect(url_for("select_profile"))
        try:
            import dedup_engine
            dedup = dedup_engine.run_dedup(
                parsed, cfg, target_dict=target,
                # a legacy project not yet claimed is viewed from the active Domain
                domain_id=project.get("domain_id") or getattr(getattr(g, "domain", None), "id", None))
            project_manager.save_dedup_results(project_id, dedup)
            project_manager.update_project(project_id, {"status": "validated"})
            flash("Deduplication analysis complete.", "success")
        except Exception as e:
            flash(f"Deduplication failed: {e}", "danger")
            return render_template(
                "migration/dedup.html",
                project=project, dedup=None, error=str(e),
            )

    dedup_stats = {}
    for category in ("addresses", "services", "address_groups", "service_groups", "nat_hosts"):
        items = dedup.get(category, [])
        dedup_stats[category] = {
            "total":  len(items),
            "create": sum(1 for i in items if i["action"] == "create"),
            "reuse":  sum(1 for i in items if i["action"] == "reuse"),
            "skip":   sum(1 for i in items if i["action"] == "skip"),
        }

    # DHCP reservations have a different shape (nested per FG scope) — compute
    # dedicated stats so the UI's stat-card row stays balanced.
    dhcp_entries = dedup.get("dhcp_reservations", []) or []
    dhcp_total_reservations = sum(len(e.get("reservations", [])) for e in dhcp_entries)
    dhcp_selected = sum(1 for e in dhcp_entries
                        for r in e.get("reservations", []) if r.get("selected"))
    dhcp_conflicts = sum(1 for e in dhcp_entries
                         for r in e.get("reservations", [])
                         if r.get("match_type") in ("mac_conflict", "ip_conflict"))
    dedup_stats["dhcp_reservations"] = {
        "total": dhcp_total_reservations,
        "create": dhcp_selected,
        "reuse": sum(1 for e in dhcp_entries
                     for r in e.get("reservations", [])
                     if r.get("match_type") == "already_migrated"),
        "skip": dhcp_conflicts,
    }

    tab = request.args.get("tab", "addresses")
    return render_template(
        "migration/dedup.html",
        project=project, dedup=dedup, dedup_stats=dedup_stats, tab=tab,
    )


@app.route("/migration/<project_id>/dedup/update", methods=["POST"])
@domain_admin_required
def migration_dedup_update(project_id):
    """Update dedup action for a specific object (AJAX)."""
    project = _migration_project_for_domain(project_id, mutating=True)
    if not isinstance(project, dict):
        return jsonify({"status": "error", "message": "domain mismatch"}), 403
    data = request.get_json()
    if not data:
        return jsonify({"status": "error", "message": "No data"}), 400
    category   = data.get("category")
    parsed_name = data.get("parsed_name")
    new_action  = data.get("action")
    if not all([category, parsed_name, new_action]):
        return jsonify({"status": "error", "message": "Missing fields"}), 400
    dedup = project_manager.get_dedup_results(project_id)
    if not dedup:
        return jsonify({"status": "error", "message": "No dedup results"}), 404
    key_field = "ip" if category == "nat_hosts" else "parsed_name"
    for entry in dedup.get(category, []):
        if entry.get(key_field) == parsed_name:
            entry["action"] = new_action
            break
    project_manager.save_dedup_results(project_id, dedup)
    return jsonify({"status": "ok"})


@app.route("/migration/<project_id>/dhcp/update", methods=["POST"])
@domain_admin_required
def migration_dhcp_update(project_id):
    """Toggle DHCP-reservation selection (AJAX).

    Body: {fg_server_id: <int>, fg_res_id: <str>, selected: <bool>,
           action?: <str>}
    Optional ``action`` lets the operator flip a conflict to
    ``conflict_overwrite`` (so the importer treats it as an explicit
    overwrite of the existing Host) — UI button does this in one click.
    """
    project = _migration_project_for_domain(project_id, mutating=True)
    if not isinstance(project, dict):
        return jsonify({"status": "error", "message": "domain mismatch"}), 403
    data = request.get_json() or {}
    fg_server_id = data.get("fg_server_id")
    fg_res_id    = str(data.get("fg_res_id", ""))
    new_selected = bool(data.get("selected"))
    new_action   = data.get("action")
    if fg_server_id is None or not fg_res_id:
        return jsonify({"status": "error", "message": "Missing fields"}), 400

    dedup = project_manager.get_dedup_results(project_id)
    if not dedup:
        return jsonify({"status": "error", "message": "No dedup results"}), 404

    found = False
    for entry in dedup.get("dhcp_reservations", []):
        if str(entry.get("fg_server_id")) != str(fg_server_id):
            continue
        for r in entry.get("reservations", []):
            if str(r.get("fg_id", "")) == fg_res_id:
                r["selected"] = new_selected
                if new_action:
                    r["action"] = new_action
                found = True
                break
        if found:
            break

    if not found:
        return jsonify({"status": "error", "message": "Reservation not found"}), 404

    project_manager.save_dedup_results(project_id, dedup)
    return jsonify({"status": "ok"})


@app.route("/migration/<project_id>/rules")
@domain_admin_required
def migration_rules(project_id):
    """View converted rules and select which to import."""
    project = _migration_project_for_domain(project_id, mutating=False)
    if not isinstance(project, dict):
        return project
    parsed = project_manager.get_parsed_objects(project_id)
    dedup  = project_manager.get_dedup_results(project_id)
    if not parsed or not dedup:
        flash("Run deduplication first.", "warning")
        return redirect(url_for("migration_dedup", project_id=project_id))

    force = request.args.get("force", "0") == "1"
    converted = project_manager.get_converted_rules(project_id)
    if not converted or force:
        try:
            import rule_converter
            converted = rule_converter.convert_policies(parsed, dedup)
            if parsed.get("vpn_tunnels"):
                vpn_result = rule_converter.convert_vpn_tunnels(parsed, dedup)
                converted["vpn_configs"] = vpn_result.get("vpn_configs", [])
                converted["vpn_stats"]   = vpn_result.get("stats", {})
            project_manager.save_converted_rules(project_id, converted)
            project_manager.update_project(project_id, {"status": "ready"})
        except Exception as e:
            flash(f"Rule conversion failed: {e}", "danger")
            return redirect(url_for("migration_dedup", project_id=project_id))
    return render_template("migration/rules.html", project=project, converted=converted)


@app.route("/migration/<project_id>/rules/update", methods=["POST"])
@domain_admin_required
def migration_rules_update(project_id):
    """Update rule selection (AJAX)."""
    project = _migration_project_for_domain(project_id, mutating=True)
    if not isinstance(project, dict):
        return jsonify({"status": "error", "message": "domain mismatch"}), 403
    data = request.get_json()
    if not data:
        return jsonify({"status": "error", "message": "No data"}), 400
    converted = project_manager.get_converted_rules(project_id)
    if not converted:
        return jsonify({"status": "error", "message": "No converted rules"}), 404
    selections = data.get("selections", {})
    for section in converted.get("sections", []):
        for rule in section.get("rules", []):
            fgt_id_str = str(rule["fgt_id"])
            if fgt_id_str in selections:
                rule["selected"] = selections[fgt_id_str]
    project_manager.save_converted_rules(project_id, converted)
    return jsonify({"status": "ok"})


@app.route("/migration/<project_id>/nat-rules/update", methods=["POST"])
@domain_admin_required
def migration_nat_rules_update(project_id):
    """Update NAT rule selection (AJAX)."""
    project = _migration_project_for_domain(project_id, mutating=True)
    if not isinstance(project, dict):
        return jsonify({"status": "error", "message": "domain mismatch"}), 403
    data = request.get_json()
    if not data:
        return jsonify({"status": "error", "message": "No data"}), 400
    converted = project_manager.get_converted_rules(project_id)
    if not converted:
        return jsonify({"status": "error", "message": "No converted rules"}), 404
    selections = data.get("selections", {})
    for rule in converted.get("nat_rules", []):
        fgt_id_str = str(rule["fgt_id"])
        if fgt_id_str in selections:
            rule["selected"] = selections[fgt_id_str]
    project_manager.save_converted_rules(project_id, converted)
    return jsonify({"status": "ok"})


@app.route("/migration/<project_id>/vpn/update", methods=["POST"])
@domain_admin_required
def migration_vpn_update(project_id):
    """Update VPN tunnel selection (AJAX)."""
    project = _migration_project_for_domain(project_id, mutating=True)
    if not isinstance(project, dict):
        return jsonify({"status": "error", "message": "domain mismatch"}), 403
    data = request.get_json()
    if not data:
        return jsonify({"status": "error", "message": "No data"}), 400
    converted = project_manager.get_converted_rules(project_id)
    if not converted:
        return jsonify({"status": "error", "message": "No converted rules"}), 404
    selections = data.get("selections", {})
    for vpn in converted.get("vpn_configs", []):
        if vpn["name"] in selections:
            vpn["selected"] = selections[vpn["name"]]
    project_manager.save_converted_rules(project_id, converted)
    return jsonify({"status": "ok"})


@app.route("/migration/<project_id>/import", methods=["GET", "POST"])
@domain_admin_required
def migration_import(project_id):
    """Import execution page."""
    project = _migration_project_for_domain(
        project_id, mutating=(request.method == "POST"))
    if not isinstance(project, dict):
        return project

    if request.method == "POST":
        import_type = request.form.get("import_type", "all")
        # Opt-in policy install on the engine after the rules are created.
        # Default OFF (matches the project safety constraint
        # "Never push policy to engine without review"). When ticked, we
        # call Engine(...).upload(policy=...) right after the import loop
        # so the new rules become live without an extra trip to SMC GUI.
        auto_install_policy = request.form.get("auto_install_policy") == "on"
        target = project.get("target", {})
        # C1 (audit fix-up, 2026-05-09): SMC config resolved from the
        # active Domain (`g.api_key_obj.decrypted_key`), not from a
        # plaintext-stored target. Domain-match was already enforced by
        # `_migration_project_for_domain`.
        if not target.get("policy_name"):
            flash("Configure target policy first.", "warning")
            return redirect(url_for("migration_target", project_id=project_id))
        try:
            cfg = get_user_cfg()
        except ValueError:
            flash("No SMC profile selected.", "warning")
            return redirect(url_for("select_profile"))
        parsed    = project_manager.get_parsed_objects(project_id)
        dedup     = project_manager.get_dedup_results(project_id)
        converted = project_manager.get_converted_rules(project_id)
        import_log = {
            "entries": [],
            "objects_created": 0, "objects_skipped": 0, "objects_errors": 0,
            "rules_created": 0, "rules_errors": 0,
            "nat_created": 0, "nat_errors": 0,
            "vpn_profiles": 0, "vpn_gateways": 0, "vpn_policies": 0, "vpn_errors": 0,
            "dhcp_scopes_processed": 0, "dhcp_scopes_skipped": 0,
            "dhcp_reservations_created": 0, "dhcp_reservations_updated": 0,
            "dhcp_reservations_skipped": 0, "dhcp_reservations_errors": 0,
            "policy_install_status": "not_requested",   # not_requested | ok | failed | skipped
            "policy_install_message": "",
            "status": "running",
        }
        try:
            import smc_writer
            if import_type in ("all", "objects") and parsed and dedup:
                # Phase E.2 (Q20) — objects go through the queue with
                # `migration_object_writer.enqueue_object_imports`. The
                # legacy SMC-direct `smc_writer.create_objects` is no
                # longer called for the import path. Rules / NAT / VPN
                # below still use smc_writer.* until those convert.
                from webapp.migration_object_writer import (
                    enqueue_object_imports,
                )
                obj_result = enqueue_object_imports(
                    parsed, dedup, getattr(g, "domain", None), project_id,
                )
                import_log["entries"].extend(obj_result.get("entries", []))
                import_log["objects_created"] = obj_result.get("objects_created", 0)
                import_log["objects_skipped"] = obj_result.get("objects_skipped", 0)
                import_log["objects_errors"]  = obj_result.get("objects_errors", 0)
                # Surface the queue correlation id so the import-summary
                # template can show the same "Open Change Queue" CTA the
                # DHCP path already uses, AND reuse the bypass-mode path
                # below so admins-with-bypass push immediately.
                import_log["objects_changes_enqueued"] = obj_result.get("changes_enqueued", 0)
                import_log["objects_correlation_id"]   = obj_result.get("correlation_id", "")
                import_log["objects_by_type"]          = obj_result.get("by_type", {})

                # Bypass mode (per-user, per-domain on `migration_object`):
                # immediately push the whole batch + delete successful
                # rows. Failed rows stay so the operator can retry from
                # /changes/. Same pattern as `migration_dhcp` below.
                try:
                    from shared.queue_settings import should_bypass_queue
                    is_bypass_obj = should_bypass_queue("migration_object")
                except Exception:
                    is_bypass_obj = False
                obj_corr = obj_result.get("correlation_id", "")
                if is_bypass_obj and obj_corr and obj_result.get("changes_enqueued", 0) > 0:
                    from shared.queue_runner import push_batch
                    from webapp.models import PendingChange
                    from shared.logging import audit
                    active_dom = getattr(g, "domain", None)
                    if active_dom is not None:
                        # Only push the OBJECT rows in this batch — the
                        # DHCP rows (if any) get their own bypass check
                        # below. Objects use feature_source='migration'.
                        batch_q = PendingChange.query.filter_by(
                            domain_id=active_dom.id, state="queued",
                            scope="main",
                            source_correlation_id=obj_corr,
                            feature_source="migration",
                        )
                        batch_ids = [r.id for r in batch_q.all()]
                        if batch_ids:
                            batch_result = push_batch(batch_ids)
                            deleted = 0
                            for cid in batch_ids:
                                ch = db.session.get(PendingChange, cid)
                                if ch is None:
                                    continue
                                if ch.state in ("pushed", "applied"):
                                    try:
                                        audit(
                                            feature="migration_object",
                                            action=f"{ch.operation}.bypass_queue",
                                            target=f"#{cid}",
                                            detail=("bypass_queue=True; queue "
                                                    "row deleted on success "
                                                    f"(was change_id={cid})"),
                                            source_correlation_id=obj_corr,
                                            domain_id=ch.domain_id,
                                        )
                                    except Exception:
                                        pass
                                    db.session.delete(ch)
                                    deleted += 1
                            db.session.commit()
                            import_log["objects_bypass_pushed"] = (
                                batch_result.applied + batch_result.pushed
                            )
                            import_log["objects_bypass_failed"] = batch_result.failed
                            import_log["objects_bypass_deleted"] = deleted
                            import_log["objects_bypass_active"] = True
                            import_log["entries"].append({"level": "info", "msg": (
                                f"Object bypass mode — pushed inline: "
                                f"applied={batch_result.applied + batch_result.pushed} "
                                f"failed={batch_result.failed} "
                                f"deleted_on_success={deleted}.")})
            if import_type in ("all", "rules") and converted:
                # Phase E.2 — rules go through the queue. Sections enqueue
                # before their rules; the natural created_at order ensures
                # objects (already enqueued above) push first.
                from webapp.migration_rule_writer import enqueue_rule_imports
                policy_name = target.get("policy_name", "Migration from Fortinet")
                rule_result = enqueue_rule_imports(
                    converted, getattr(g, "domain", None), project_id,
                    policy_name,
                )
                import_log["entries"].extend(rule_result.get("entries", []))
                import_log["rules_created"] = rule_result.get("rules_created", 0)
                import_log["rules_errors"]  = rule_result.get("rules_errors", 0)
                import_log["sections_created"] = rule_result.get("sections_created", 0)
                import_log["rules_changes_enqueued"] = rule_result.get("changes_enqueued", 0)
                import_log["rules_correlation_id"]   = rule_result.get("correlation_id", "")
                _bypass_push_migration_batch(
                    "migration_rule", "rule",
                    rule_result.get("correlation_id", ""),
                    rule_result.get("changes_enqueued", 0),
                    import_log,
                )
            if import_type in ("all", "nat") and converted and dedup:
                # Phase E.2 — NAT rules go through the queue. Pre-resolves
                # IPs → SMC Host names from the dedup map at enqueue time.
                from webapp.migration_rule_writer import enqueue_nat_rule_imports
                policy_name = target.get("policy_name", "Migration from Fortinet")
                nat_result  = enqueue_nat_rule_imports(
                    converted, dedup, getattr(g, "domain", None), project_id,
                    policy_name,
                )
                import_log["entries"].extend(nat_result.get("entries", []))
                import_log["nat_created"] = nat_result.get("nat_created", 0)
                import_log["nat_errors"]  = nat_result.get("nat_errors", 0)
                import_log["nat_changes_enqueued"] = nat_result.get("changes_enqueued", 0)
                import_log["nat_correlation_id"]   = nat_result.get("correlation_id", "")
                _bypass_push_migration_batch(
                    "migration_nat", "nat_rule",
                    nat_result.get("correlation_id", ""),
                    nat_result.get("changes_enqueued", 0),
                    import_log,
                )
            if import_type in ("all", "vpn") and converted and converted.get("vpn_configs"):
                # Phase E.2 — VPN goes through the queue. ONE row per
                # VPN config; the bundle handler runs the 6-step
                # pipeline (profile / gateway / endpoint / site /
                # PolicyVPN / topology) inside the queue runner's SMC
                # session. Last remaining migration tier converted.
                from webapp.migration_vpn_writer import enqueue_vpn_imports
                engine_name = target.get("engine_name")
                vpn_result  = enqueue_vpn_imports(
                    converted, getattr(g, "domain", None),
                    project_id, engine_name,
                )
                import_log["entries"].extend(vpn_result.get("entries", []))
                import_log["vpn_profiles"] = vpn_result.get("vpn_profiles", 0)
                import_log["vpn_gateways"] = vpn_result.get("gateways", 0)
                import_log["vpn_policies"] = vpn_result.get("vpn_policies", 0)
                import_log["vpn_errors"]   = vpn_result.get("vpn_errors", 0)
                import_log["vpn_changes_enqueued"] = vpn_result.get("changes_enqueued", 0)
                import_log["vpn_correlation_id"]   = vpn_result.get("correlation_id", "")
                _bypass_push_migration_batch(
                    "migration_vpn", "vpn",
                    vpn_result.get("correlation_id", ""),
                    vpn_result.get("changes_enqueued", 0),
                    import_log,
                )

            # DHCP migration — Phase E.2 (Q20): writer now ENQUEUES instead
            # of calling SMC directly. The summary still surfaces the same
            # counts; operators visit /changes/?source=migration:<id> to
            # push the staged batch.
            if (import_type in ("all", "dhcp")
                    and parsed and parsed.get("dhcp_servers")
                    and dedup and dedup.get("dhcp_reservations")):
                from migration_dhcp_writer import import_dhcp_reservations
                dhcp_result = import_dhcp_reservations(
                    parsed, dedup, target, project_id,
                    domain_id=project.get("domain_id"),
                )
                import_log["entries"].extend(dhcp_result.get("entries", []))
                import_log["dhcp_scopes_processed"]      = dhcp_result.get("scopes_processed", 0)
                import_log["dhcp_scopes_skipped"]        = dhcp_result.get("scopes_skipped", 0)
                import_log["dhcp_reservations_created"]  = dhcp_result.get("reservations_created", 0)
                import_log["dhcp_reservations_updated"]  = dhcp_result.get("reservations_updated", 0)
                import_log["dhcp_reservations_skipped"]  = dhcp_result.get("reservations_skipped", 0)
                import_log["dhcp_reservations_errors"]   = dhcp_result.get("reservations_errors", 0)
                # Phase E.2 — surface the queue correlation id so the
                # import-summary template can render a "Visit Change Queue"
                # CTA pointing at /changes/?source=<corr>.
                import_log["dhcp_changes_enqueued"] = dhcp_result.get("changes_enqueued", 0)
                import_log["dhcp_correlation_id"]   = dhcp_result.get("correlation_id", "")

                # Bypass mode (per-user, per-domain on `migration_dhcp`):
                # immediately push the whole batch + delete successful
                # rows + emit `*.bypass_queue` audit markers. Failed rows
                # stay so the operator can retry from /changes/.
                try:
                    from shared.queue_settings import should_bypass_queue
                    is_bypass_mig = should_bypass_queue("migration_dhcp")
                except Exception:
                    is_bypass_mig = False
                corr = dhcp_result.get("correlation_id", "")
                if is_bypass_mig and corr:
                    from shared.queue_runner import push_all_for_domain
                    from webapp.models import PendingChange
                    from shared.logging import audit
                    # Find every queued change in this batch (filter by
                    # correlation id explicitly so we don't push other
                    # rows from concurrent activity).
                    active_dom = getattr(g, "domain", None)
                    if active_dom is None:
                        log.warning("DHCP bypass push skipped: g.domain is None")
                        batch_ids = []
                    else:
                        batch_q = PendingChange.query.filter_by(
                            domain_id=active_dom.id,
                            state="queued", scope="main",
                            source_correlation_id=corr,
                        )
                        batch_ids = [r.id for r in batch_q.all()]
                    if batch_ids:
                        from shared.queue_runner import push_batch
                        batch_result = push_batch(batch_ids)
                        # Sweep DB rows for successfully pushed changes.
                        deleted = 0
                        for cid in batch_ids:
                            ch = db.session.get(PendingChange, cid)
                            if ch is None:
                                continue
                            if ch.state in ("pushed", "applied"):
                                try:
                                    audit(
                                        feature="migration_dhcp",
                                        action=f"{ch.operation}.bypass_queue",
                                        target=f"#{cid}",
                                        detail=("bypass_queue=True; queue "
                                                "row deleted on success "
                                                f"(was change_id={cid})"),
                                        source_correlation_id=corr,
                                        domain_id=ch.domain_id,
                                    )
                                except Exception:
                                    pass
                                db.session.delete(ch)
                                deleted += 1
                        db.session.commit()
                        import_log["dhcp_bypass_pushed"] = (
                            batch_result.applied + batch_result.pushed
                        )
                        import_log["dhcp_bypass_failed"] = batch_result.failed
                        import_log["dhcp_bypass_deleted"] = deleted
                        import_log["dhcp_bypass_active"] = True
                        import_log["entries"].append({"level": "info", "msg": (
                            f"DHCP bypass mode — pushed inline: "
                            f"applied={batch_result.applied + batch_result.pushed} "
                            f"failed={batch_result.failed} "
                            f"deleted_on_success={deleted}.")})

            import_log["status"] = "done"

            # ── Two-step push: optional policy install on the engine ────
            # Up to here we've created rules / NAT / VPN config in the SMC
            # POLICY DATABASE — but the engine is still running its old
            # policy. To activate the new rules the policy must be
            # installed on the engine. Safety-first: only do it if the
            # operator opted in via the checkbox.
            policy_name = target.get("policy_name", "Migration from Fortinet")
            engine_name = target.get("engine_name") or ""
            mutated_rules = (import_log["rules_created"] > 0
                             or import_log["nat_created"] > 0)

            if auto_install_policy:
                if not engine_name:
                    import_log["policy_install_status"] = "skipped"
                    import_log["policy_install_message"] = (
                        "Auto-install was requested but no engine_name is "
                        "configured for this project."
                    )
                    import_log["entries"].append({
                        "level": "warning",
                        "msg": ("⚠ Policy install SKIPPED — no engine_name "
                                "in target config. Install manually via SMC "
                                "Management Client."),
                    })
                elif not mutated_rules:
                    import_log["policy_install_status"] = "skipped"
                    import_log["policy_install_message"] = (
                        "Auto-install was requested but no rules / NAT were "
                        "created in this run, so an install would be a no-op."
                    )
                    import_log["entries"].append({
                        "level": "info",
                        "msg": ("ℹ Policy install skipped — no rule changes "
                                "were made in this import."),
                    })
                else:
                    try:
                        from smc_tls_client import policy_upload
                        with smc_client.smc_session(cfg):
                            upload_msg = policy_upload(engine_name, policy_name)
                        import_log["policy_install_status"] = "ok"
                        import_log["policy_install_message"] = str(upload_msg)
                        import_log["entries"].append({
                            "level": "info",
                            "msg": (f"✓ Policy '{policy_name}' installed on engine "
                                    f"'{engine_name}'. Rules are now LIVE."),
                        })
                    except Exception as exc:
                        import_log["policy_install_status"] = "failed"
                        import_log["policy_install_message"] = str(exc)
                        import_log["entries"].append({
                            "level": "error",
                            "msg": (f"✗ Policy install on '{engine_name}' FAILED: "
                                    f"{exc}. Rules ARE in the policy database "
                                    f"but the engine is still running the old "
                                    f"policy. Fix and retry, or install manually "
                                    f"via SMC Management Client."),
                        })
            else:
                # Operator did NOT tick auto-install: tell them clearly
                # what to do next so they don't think the import "didn't
                # work" when they look at the engine.
                if mutated_rules:
                    import_log["entries"].append({
                        "level": "warning",
                        "msg": (f"NEXT STEP: open SMC Management Client → "
                                f"policy '{policy_name}' → right-click → "
                                f"'Install Policy' on engine "
                                f"'{engine_name or '<configure target engine first>'}' "
                                f"to activate the {import_log['rules_created']} "
                                f"new rule(s). Until you do, the engine is "
                                f"still running its previous policy."),
                    })

            project_manager.update_project(project_id, {"status": "imported"})

            # Flash message: differentiate the three outcomes so the
            # operator knows whether the engine is live yet.
            install_state = import_log["policy_install_status"]
            n_rules = import_log["rules_created"]
            n_nat   = import_log["nat_created"]
            if install_state == "ok":
                flash(
                    f"Import completed AND policy installed on "
                    f"'{engine_name}'. {n_rules} rule(s) + {n_nat} NAT "
                    f"rule(s) are now live on the engine.",
                    "success",
                )
            elif install_state == "failed":
                flash(
                    f"Import created {n_rules} rule(s) in policy "
                    f"'{policy_name}', BUT the auto-install on "
                    f"'{engine_name}' failed: "
                    f"{import_log['policy_install_message']}. "
                    f"The engine is still running the old policy — fix the "
                    f"error and retry, or install manually in SMC GUI.",
                    "danger",
                )
            elif install_state == "skipped":
                flash(
                    f"Import completed: {n_rules} rule(s) + {n_nat} NAT "
                    f"rule(s) created in policy '{policy_name}'. "
                    f"Auto-install was skipped — "
                    f"{import_log['policy_install_message']}",
                    "warning",
                )
            elif mutated_rules:
                # Operator imported rules but didn't tick auto-install.
                flash(
                    f"Import completed: {n_rules} rule(s) + {n_nat} NAT "
                    f"rule(s) created in policy '{policy_name}'. "
                    f"⚠ The engine is NOT yet running them — open SMC "
                    f"Management Client and install the policy on engine "
                    f"'{engine_name or '(set engine in target config)'}' "
                    f"to activate. (Or re-run with 'Auto-install' ticked.)",
                    "warning",
                )
            else:
                flash("Import completed.", "success")
        except Exception as e:
            import_log["status"] = "error"
            import_log["entries"].append({"level": "error", "msg": str(e)})
            flash(f"Import failed: {e}", "danger")
        project_manager.save_import_log(project_id, import_log)
        return redirect(url_for("migration_import", project_id=project_id))

    import_log        = project_manager.get_import_log(project_id)
    converted         = project_manager.get_converted_rules(project_id)
    selected_count    = 0
    nat_selected_count = 0
    vpn_selected_count = 0
    if converted:
        for section in converted.get("sections", []):
            selected_count += sum(1 for r in section.get("rules", []) if r.get("selected"))
        nat_selected_count = sum(1 for r in converted.get("nat_rules", []) if r.get("selected"))
        vpn_selected_count = sum(1 for v in converted.get("vpn_configs", []) if v.get("selected"))
    return render_template(
        "migration/import.html",
        project=project, import_log=import_log,
        selected_count=selected_count,
        nat_selected_count=nat_selected_count,
        vpn_selected_count=vpn_selected_count,
    )


@app.route("/migration/<project_id>/delete", methods=["POST"])
@domain_admin_required
def migration_delete(project_id):
    """Delete a migration project."""
    project = _migration_project_for_domain(project_id, mutating=True)
    if not isinstance(project, dict):
        return project
    project_manager.delete_project(project_id)
    flash("Project deleted.", "info")
    return redirect(url_for("migration_projects"))


# ── Migration API ────────────────────────────────────────────────────────

@app.route("/api/migration/<project_id>/status")
@domain_admin_required      # was @login_required: any signed-in user (sweep 2026-11-25)
def api_migration_status(project_id):
    project = _migration_project_for_domain(project_id, mutating=False)
    # The helper returns a Flask redirect on not-found / cross-Domain;
    # API callers want JSON, so substitute.
    if not isinstance(project, dict):
        return jsonify({"status": "error",
                        "message": "Not found or domain mismatch"}), 404
    return jsonify({"status": "ok", "project": project})


@app.route("/api/migration/<project_id>/import-log")
@domain_admin_required      # was @login_required: any signed-in user (sweep 2026-11-25)
def api_migration_import_log(project_id):
    project = _migration_project_for_domain(project_id, mutating=False)
    if not isinstance(project, dict):
        return jsonify({"status": "error",
                        "message": "Not found or domain mismatch"}), 404
    log_data = project_manager.get_import_log(project_id)
    if not log_data:
        return jsonify({"status": "ok", "log": None})
    return jsonify({"status": "ok", "log": log_data})


# ═══════════════════════════════════════════════════════════════════════════
#  RULE OPTIMIZER
# ═══════════════════════════════════════════════════════════════════════════

import json as _json
from admin import admin_required
import rule_optimizer
from webapp.models import OptimizationSubmission, Tenant, User


def _current_user_row():
    info = session.get("user") or {}
    email = (info.get("email") or "").lower().strip()
    if not email:
        return None
    return User.query.filter_by(email=email).first()


def _current_tenant_row():
    profile = session.get("active_profile") or {}
    slug = profile.get("tenant")
    if not slug:
        return None
    return Tenant.query.filter_by(slug=slug).first()


@app.route("/optimize")
@profile_required
def optimize_list():
    """Pick a policy to analyze; show this user's own submissions.

    Cached read-through via [domain_objects.policies()](webapp/domain_objects.py)
    — shares the ``policy_list`` cache section with /policies."""
    try:
        from webapp import domain_objects
        cfg = get_user_cfg()
        domain_obj = getattr(g, "domain", None)
        policy_list, _cv = domain_objects.policies(domain_obj, cfg)
    except Exception as e:
        return render_template("error.html", message=str(e))

    me = _current_user_row()
    my_subs = []
    domain_id = g.domain.id if getattr(g, "domain", None) else None
    if me and domain_id is not None:
        my_subs = (OptimizationSubmission.query
                   .filter_by(submitted_by_id=me.id, domain_id=domain_id)
                   .order_by(OptimizationSubmission.submitted_at.desc())
                   .limit(20).all())

    return render_template("optimize/list.html",
                           policies=policy_list,
                           my_submissions=my_subs)


def _fetch_policy_for_analysis(policy_name):
    """Fetch both access + NAT rules in a single SMC session."""
    cfg = get_user_cfg()
    with smc_client.smc_session(cfg):
        access = smc_client.get_policy_rules(policy_name)
        nat = smc_client.get_policy_nat_rules(policy_name)
    return access, nat


@app.route("/optimize/<path:policy_name>")
@profile_required
def optimize_report(policy_name):
    """Run the analyzer live against the selected policy."""
    try:
        access, nat = _fetch_policy_for_analysis(policy_name)
    except Exception as e:
        return render_template("error.html", message=str(e))

    result = rule_optimizer.analyze_policy(policy_name, access, nat)
    return render_template("optimize/report.html",
                           policy_name=policy_name,
                           result=result)


@app.route("/optimize/<path:policy_name>/submit", methods=["POST"])
@profile_required
def optimize_submit(policy_name):
    """Snapshot current findings and persist them for admin review."""
    me = _current_user_row()
    tenant = _current_tenant_row()
    if not tenant:
        flash("Cannot resolve the active tenant from your session.", "danger")
        return redirect(url_for("optimize_report", policy_name=policy_name))

    try:
        access, nat = _fetch_policy_for_analysis(policy_name)
    except Exception as e:
        flash(f"Failed to re-fetch rules for submission: {e}", "danger")
        return redirect(url_for("optimize_report", policy_name=policy_name))

    result = rule_optimizer.analyze_policy(policy_name, access, nat)
    if not result["findings"]:
        flash("No findings to submit — this policy looks clean.", "info")
        return redirect(url_for("optimize_report", policy_name=policy_name))

    sub = OptimizationSubmission(
        tenant_id=tenant.id,                                    # legacy — kept until B.3
        domain_id=g.domain.id if getattr(g, "domain", None) else None,
        policy_name=policy_name,
        submitted_by_id=me.id if me else None,
        findings_json=_json.dumps(result),
        finding_count=len(result["findings"]),
        status="pending",
    )
    db.session.add(sub)
    db.session.commit()
    log.info("Optimization submission #%s created by %s for policy %s",
             sub.id, (me.email if me else "?"), policy_name)
    flash(f"Submitted {sub.finding_count} finding(s) for admin review (#{sub.id}).", "success")
    return redirect(url_for("optimize_list"))


@app.route("/optimize/submissions")
@admin_required
def optimize_submissions():
    """Admin inbox: pending submissions first, then decided ones.

    Scoped to the active Domain — the inbox shows only submissions made
    against policies in the current Domain. Submissions from other Domains
    the admin has access to are reviewed after switching context.
    """
    domain_id = g.domain.id if getattr(g, "domain", None) else None
    if domain_id is None:
        pending, decided = [], []
    else:
        pending = (OptimizationSubmission.query
                   .filter_by(status="pending", domain_id=domain_id)
                   .order_by(OptimizationSubmission.submitted_at.desc()).all())
        decided = (OptimizationSubmission.query
                   .filter(OptimizationSubmission.status != "pending",
                           OptimizationSubmission.domain_id == domain_id)
                   .order_by(OptimizationSubmission.reviewed_at.desc().nullslast())
                   .limit(50).all())
    return render_template("optimize/submissions.html",
                           pending=pending, decided=decided)


def _load_submission_payload(sub):
    """Read the submission JSON, accepting both the old flat-list format
    (Phase 1) and the new ``analyze_policy`` dict format (Phase 1.5+)."""
    try:
        raw = _json.loads(sub.findings_json)
    except Exception:
        return {"findings": [], "disabled_rules": [],
                "access": {"rule_count": 0, "disabled_count": 0,
                           "summary": {"exact_duplicate": 0,
                                       "shadowed_same_action": 0}},
                "nat": {"rule_count": 0, "disabled_count": 0,
                        "summary": {"exact_duplicate": 0,
                                    "shadowed_same_action": 0}}}
    if isinstance(raw, list):
        # Legacy: a flat list of findings (access only, no NAT awareness).
        for f in raw:
            f.setdefault("rule_kind", "access")
        return {"findings": raw, "disabled_rules": [],
                "access": {"rule_count": 0, "disabled_count": 0,
                           "summary": {"exact_duplicate": 0,
                                       "shadowed_same_action": 0}},
                "nat": {"rule_count": 0, "disabled_count": 0,
                        "summary": {"exact_duplicate": 0,
                                    "shadowed_same_action": 0}}}
    return raw


def _load_submission_in_active_domain(sub_id):
    """Fetch an optimizer submission, scoped to the active Domain.

    404s on cross-Domain access — never reveal that a row exists in
    another Domain. Same hardening logic as `/optimize/submissions`
    list view + the sidebar pending-count badge: the admin sees only
    submissions tied to the Domain currently in `g.domain`.
    """
    from flask import abort
    domain_id = g.domain.id if getattr(g, "domain", None) else None
    if domain_id is None:
        abort(404)
    # Filter at the query level (defence-in-depth — a future code path
    # that reuses this helper will not bypass the scope check). Any
    # mismatch returns 404, never reveal that a row exists in another
    # Domain.
    return (OptimizationSubmission.query
            .filter_by(id=sub_id, domain_id=domain_id)
            .first_or_404())


@app.route("/optimize/submissions/<int:sub_id>")
@admin_required
def optimize_submission_detail(sub_id):
    sub = _load_submission_in_active_domain(sub_id)
    payload = _load_submission_payload(sub)
    return render_template("optimize/submission_detail.html",
                           submission=sub, payload=payload,
                           findings=payload["findings"])


@app.route("/optimize/submissions/<int:sub_id>/decide", methods=["POST"])
@admin_required
def optimize_submission_decide(sub_id):
    """Record per-finding decisions + close the submission."""
    sub = _load_submission_in_active_domain(sub_id)
    payload = _load_submission_payload(sub)
    findings = payload["findings"]

    for f in findings:
        fid = f.get("id", "")
        decision = request.form.get(f"decision_{fid}", "").strip().lower()
        note = request.form.get(f"note_{fid}", "").strip()
        if decision in ("approved", "rejected"):
            f["decision"] = decision
            f["decision_note"] = note
        else:
            f["decision"] = None
            f["decision_note"] = note

    admin_notes = request.form.get("admin_notes", "").strip()
    close = request.form.get("action") == "close"

    me = _current_user_row()
    sub.findings_json = _json.dumps(payload)
    sub.admin_notes = admin_notes
    sub.reviewed_by_id = me.id if me else None
    from datetime import datetime, timezone as _tz
    sub.reviewed_at = datetime.now(_tz.utc)
    sub.status = "closed" if close else "reviewed"
    db.session.commit()

    flash(f"Saved decisions for submission #{sub.id}.", "success")
    return redirect(url_for("optimize_submission_detail", sub_id=sub.id))


@app.context_processor
def inject_optimizer_pending_count():
    """Expose pending-submission count for the sidebar badge (admin only).

    Scoped to the active Domain so the badge reflects the inbox the admin
    will actually see when they click into the Review Queue.
    """
    try:
        info = session.get("user")
        if not info or not user_manager.is_admin(info.get("email", "")):
            return {"optimizer_pending_count": 0}
        domain_id = g.domain.id if getattr(g, "domain", None) else None
        if domain_id is None:
            return {"optimizer_pending_count": 0}
        return {"optimizer_pending_count":
                OptimizationSubmission.query
                .filter_by(status="pending", domain_id=domain_id).count()}
    except Exception:
        return {"optimizer_pending_count": 0}


# ═══════════════════════════════════════════════════════════════════════════
#  PLATFORM LOGS
# ═══════════════════════════════════════════════════════════════════════════

def _strip_args(args, *keys):
    """Jinja helper: copy a request.args MultiDict minus the given keys.

    Used to build "remove this filter" links and toggle anchors that
    flip a boolean URL flag without dragging it through unchanged.
    """
    out = {}
    for k, v in args.items(multi=False):
        if k in keys:
            continue
        out[k] = v
    return out


app.jinja_env.globals["strip_args"] = _strip_args


# OUI vendor lookup — exposed to every template so result tables can
# decorate MAC addresses with vendor names from the operator's local
# OUI DB. Loaded once at app boot; refresh button on the scan picker
# triggers re-download. Returns "" for unknown / no-DB-loaded.
try:
    from webapp import oui_db
    oui_db.load_db()
    app.jinja_env.globals["oui_vendor"] = oui_db.lookup_vendor
except Exception as _exc:   # noqa: BLE001 — don't let OUI failures block boot
    log.warning("OUI DB init skipped: %s", _exc)
    app.jinja_env.globals["oui_vendor"] = lambda _mac: ""


@app.route("/logs")
@admin_required
def logs_index():
    """Unified platform logs viewer (admin only).

    Reads from `platform_logs` — the canonical funnel established by the
    standing rule (memory: feedback_logging_standing_rule). Per-feature
    activity tables are no longer written, only read for legacy backfill.

    Scope (Domain-Scoping Audit, fix B): always filtered to the active
    Domain. System rows with `domain_id IS NULL` (bootstrap markers,
    pre-Domain events) stay visible because they belong to no Domain
    and are domain-agnostic — they don't constitute a cross-Domain
    leak. The legacy `active_only=0` widen branch was removed; an
    operator who needs to inspect another Domain's logs must switch
    Domains in the topbar selector first.

    Filtering: feature, level, status, since-hours, free-text.
    """
    from datetime import datetime, timezone, timedelta
    from webapp.models import PlatformLog
    from shared.logging import list_features, current_log_mode

    feature = (request.args.get("feature") or "").strip()
    level   = (request.args.get("level") or "").strip()
    status  = (request.args.get("status") or "").strip()
    q       = (request.args.get("q") or "").strip()
    try:
        since_hours = int(request.args.get("since_hours", "24"))
    except ValueError:
        since_hours = 24
    try:
        limit = max(50, min(2000, int(request.args.get("limit", "200"))))
    except ValueError:
        limit = 200

    qry = PlatformLog.query
    if feature:
        qry = qry.filter(PlatformLog.feature == feature)
    if level in ("audit", "op"):
        qry = qry.filter(PlatformLog.level == level)
    if status:
        qry = qry.filter(PlatformLog.status == status)
    if since_hours > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=since_hours)
        qry = qry.filter(PlatformLog.timestamp >= cutoff)
    if q:
        like = f"%{q}%"
        qry = qry.filter((PlatformLog.target.ilike(like)) |
                         (PlatformLog.detail.ilike(like)) |
                         (PlatformLog.action.ilike(like)))

    # Domain-scoping invariant: only the active Domain's rows + system
    # (domain_id IS NULL) rows are eligible. There is NO Super-Admin
    # widen toggle on this view — switch Domains in the topbar to see
    # another Domain's history.
    active_id = g.domain.id if getattr(g, "domain", None) else None
    if active_id is None:
        qry = qry.filter(PlatformLog.domain_id.is_(None))
    else:
        qry = qry.filter((PlatformLog.domain_id == active_id) |
                         (PlatformLog.domain_id.is_(None)))

    total_count = qry.count()
    logs = qry.order_by(PlatformLog.timestamp.desc()).limit(limit).all()

    return render_template(
        "logs/index.html",
        logs=logs,
        total_count=total_count,
        features=list_features(),
        log_mode=current_log_mode(),
        filters={
            "feature": feature, "level": level, "status": status,
            "q": q, "since_hours": since_hours,
        },
    )


# ═══════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="FlexEdgeAdmin — SMC Administration")
    parser.add_argument("--host",  default=os.environ.get("HOST", "0.0.0.0"))
    # Port precedence (Application Portal spec §1): --port/-p → $PORT → 8088.
    parser.add_argument("-p", "--port", type=int,
                        default=int(os.environ.get("PORT") or DEFAULT_PORT))
    parser.add_argument("--debug", action="store_true",
                        default=os.environ.get("FLASK_DEBUG", "0") == "1")
    args = parser.parse_args()
    app.run(host=args.host, port=args.port, debug=args.debug)
