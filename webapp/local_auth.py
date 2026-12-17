"""
FlexEdgeAdmin — local accounts: e-mail + password + a one-time code by e-mail.

For people who are not in the organisation's Entra ID. OFF until a Super
Admin turns it on at /admin/local-auth and gives it a mail server (the
per-Domain SMTP settings can't serve here: nobody has a Domain before
signing in).

Rules:
  * Verifying an e-mail grants NOTHING. A new account has no Domain; it gets
    in only once an administrator gives it one.
  * One sign-in method per account (User.auth_source). A local password is
    never created for a Microsoft account — it would bypass Entra ID's MFA.
  * The public pages answer the same whether or not an address is known;
    what differs is only the e-mail its owner receives.
  * A code is bound to the browser that asked for it, lives 10 minutes, dies
    after 5 wrong tries and is used once.

Flow diagram: docs/flows/local-account-auth.mmd
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
import uuid
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint, current_app, flash, redirect, render_template, request,
    session, url_for,
)
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from shared.db import db
from webapp.auth_roles import super_admin_required

log = logging.getLogger(__name__)

local_auth_bp = Blueprint("local_auth", __name__, url_prefix="/auth/local")
local_auth_admin_bp = Blueprint("local_auth_admin", __name__, url_prefix="/admin/local-auth")

CODE_TTL = timedelta(minutes=10)
CHAIN_TTL = timedelta(minutes=30)     # "send a new code" works this long
MAX_ATTEMPTS = 5
# Codes per (e-mail, purpose): (per hour, per day). A login code needs the
# right password first, so a stranger can't use up the owner's allowance.
CODE_LIMITS = {"register": (5, 15), "reset": (5, 15), "login": (10, 40)}
PASSWORD_MIN, PASSWORD_MAX = 12, 128
_EMAIL_RE = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(\.[a-z0-9-]+)+")


# ── Settings (platform_settings) ─────────────────────────────────────────

def _flag(key: str) -> bool:
    from shared.logging import get_setting
    return get_setting(key, "0") == "1"


def local_auth_enabled() -> bool:
    return not current_app.config.get("SETUP_REQUIRED") and _flag("local_auth_enabled")


def self_registration_enabled() -> bool:
    return _flag("local_auth_self_registration")


def allowed_email_domains() -> list[str]:
    from shared.logging import get_setting
    raw = get_setting("local_auth_allowed_domains", "") or ""
    return [d for d in re.split(r"[\s,;]+", raw.lower()) if d]


def smtp_values() -> dict:
    """The sign-in mail server, password still encrypted."""
    from shared.logging import get_setting
    try:
        return json.loads(get_setting("local_auth_smtp", "") or "{}")
    except ValueError:
        return {}


def _smtp_settings():
    from shared.encryption import decrypt_value
    from webapp.smtp_sender import SmtpSettings
    v = smtp_values()
    if not v.get("host") or not v.get("from_address"):
        return None
    return SmtpSettings(
        host=v["host"], port=int(v.get("port") or 587),
        security=v.get("security") or "starttls", username=v.get("username") or "",
        password=decrypt_value(v["password_enc"]) if v.get("password_enc") else "",
        from_address=v["from_address"],
        from_name=v.get("from_name") or "FlexEdgeAdmin")


@local_auth_bp.app_context_processor
def _inject():
    # Functions, so only the templates that ask pay for the lookup.
    return {"local_auth_enabled": local_auth_enabled,
            "local_self_registration": self_registration_enabled}


# ── Small helpers ────────────────────────────────────────────────────────

def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)      # SQLite is naive UTC


def normalise_email(raw: str) -> str:
    """Lower-case ASCII address, or "". ASCII is checked BEFORE lower(): some
    Unicode letters lower-case into ASCII and would alias another address."""
    raw = (raw or "").strip()
    if not raw.isascii() or len(raw) > 254:
        return ""
    raw = raw.lower()
    return raw if _EMAIL_RE.fullmatch(raw) else ""


def password_problem(password: str, confirm: str, email: str) -> str:
    if password != confirm:
        return "The two passwords are different."
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        return f"The password must be {PASSWORD_MIN} to {PASSWORD_MAX} characters long."
    if len(set(password)) < 5:
        return "That password is too simple."
    local = email.split("@")[0]
    if len(local) >= 4 and local in password.lower():
        return "The password must not contain your e-mail address."
    return ""


def _user(email: str):
    from webapp.models import User
    return User.query.filter_by(email=email).first() if email else None


def is_local_account(email: str) -> bool:
    u = _user(email)
    return u is not None and u.auth_source == "local"


def _usable(u) -> bool:
    """A registered, active local account."""
    return bool(u is not None and u.is_active and u.auth_source == "local"
                and u.local_password_hash)


def clear_local_password(user) -> None:
    """Drop the password and end every open local session (caller commits)."""
    user.local_password_hash = ""
    user.email_verified_at = None
    user.local_session_version = (user.local_session_version or 0) + 1


def _audit(action: str, email: str, *, status="ok", detail="") -> None:
    from shared.logging import audit
    audit("auth", action, target=email, detail=detail, status=status, user_email=email)


# ── Throttling (process memory: the app runs one worker, `-w 1`) ─────────

class _Throttle:
    """Sliding-window counters. At ``max_keys`` the least recently hit key
    goes — never all of them, or a flood would reset every limit."""
    def __init__(self, max_keys: int):
        self._hits: OrderedDict = OrderedDict()
        self._max = max_keys
        self._lock = threading.Lock()

    def _recent(self, key, window):
        q = self._hits.get(key)
        while q and q[0] < time.monotonic() - window:
            q.popleft()
        if not q:
            self._hits.pop(key, None)
        return len(q or ())

    def blocked(self, key, limit, window) -> bool:
        with self._lock:
            return self._recent(key, window) >= limit

    def add(self, key) -> None:
        with self._lock:
            self._hits.setdefault(key, deque(maxlen=200)).append(time.monotonic())
            self._hits.move_to_end(key)
            if len(self._hits) > self._max:
                self._hits.popitem(last=False)

    def clear(self, key=None) -> None:
        with self._lock:
            self._hits.clear() if key is None else self._hits.pop(key, None)


throttle = _Throttle(20_000)
# The per-address limit must hold even when a flood of made-up addresses / IPs
# evicts keys above: one counter per keyed-hash bucket, as many keys as
# buckets, so nothing is ever evicted. Unknown addresses count the same.
_BUCKETS = 65_536
address_throttle = _Throttle(_BUCKETS)
_WINDOW = 15 * 60


def _address_bucket(email: str) -> int:
    key = current_app.secret_key
    key = key.encode() if isinstance(key, str) else key
    digest = hmac.new(key, f"addr:{email}".encode(), hashlib.sha256).digest()
    return int.from_bytes(digest[:8], "big") % _BUCKETS


def _trusted_proxy(peer: str) -> bool:
    """May this peer tell us the client's address? $TRUSTED_PROXIES (CIDRs,
    comma-separated; "none" = nobody), else loopback / private addresses,
    where nginx / Traefik sit in every supported deployment."""
    try:
        ip = ipaddress.ip_address(peer)
    except ValueError:
        return False
    raw = (os.environ.get("TRUSTED_PROXIES") or "").strip()
    if not raw:
        return ip.is_private or ip.is_loopback
    for cidr in raw.split(","):
        try:
            if ip in ipaddress.ip_network(cidr.strip(), strict=False):
                return True
        except ValueError:
            continue                        # "none" / a typo trusts nobody
    return False


def _client_ip() -> str:
    """The peer, or — only when the peer is a trusted proxy — the right-most
    X-Forwarded-For entry (the one that proxy added; earlier ones are the
    client's own claim)."""
    peer = request.remote_addr or "?"
    if not _trusted_proxy(peer):
        return peer
    fwd = (request.headers.get("X-Forwarded-For") or "").split(",")[-1].strip()
    try:
        return str(ipaddress.ip_address(fwd))
    except ValueError:
        return peer


def _ip_flooding() -> bool:
    key = ("req", _client_ip())
    if throttle.blocked(key, 40, _WINDOW):
        return True
    throttle.add(key)
    return False


# ── E-mail ───────────────────────────────────────────────────────────────

def send_mail(to: list[str], subject: str, body: str) -> None:
    """Send in the background, so response time tells nothing about whether
    an address is known. Failures are logged and audited."""
    settings = _smtp_settings()
    app = current_app._get_current_object()

    def _run():
        from webapp.smtp_sender import send_smtp
        if settings is None:
            ok, err = False, "no mail server configured"
        else:
            r = send_smtp(settings=settings, to_addrs=to, subject=subject, body_text=body)
            ok, err = r.ok, r.error
        if not ok:
            log.error("Sign-in e-mail to %s failed: %s", to, err)
            with app.app_context():
                _audit("local.mail_failed", to[0], status="error", detail=err[:400])

    _spawn(_run)


def _spawn(fn) -> None:
    threading.Thread(target=fn, name="local-auth-mail", daemon=True).start()


def _title() -> str:
    return os.environ.get("APP_TITLE", "FlexEdgeAdmin")


def send_invitation(user) -> None:
    """Tell an invited local user where to set their password. Called from an
    administrator's request only (the link is built from that request)."""
    base = (os.environ.get("PUBLIC_URL") or "").rstrip("/")
    url = (base + url_for("local_auth.register")) if base \
        else url_for("local_auth.register", _external=True)
    send_mail([user.email], f"{_title()}: your access",
              f"An administrator created an account for you on {_title()}.\n\n"
              f"Open {url}\nand register with this e-mail address ({user.email}) to "
              f"choose your password. You will receive a code by e-mail to confirm it.\n")


# ── One-time codes ───────────────────────────────────────────────────────

def _code_hash(challenge_id: str, code: str) -> str:
    key = current_app.secret_key
    key = key.encode() if isinstance(key, str) else key
    return hmac.new(key, f"otp:{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()


def registration_status(email: str) -> str:
    """register | existing | entra | no — what may happen with this address."""
    u = _user(email)
    if u is not None:
        if u.auth_source != "local":
            return "entra"
        if not u.is_active:
            return "no"
        return "existing" if u.local_password_hash else "register"
    import user_manager
    if user_manager._find_user_json(email):          # legacy users.json = Microsoft
        return "entra"
    allowed = allowed_email_domains()
    if self_registration_enabled() and (not allowed or email.split("@")[1] in allowed):
        return "register"
    return "no"


def issue_code(purpose: str, email: str, payload: dict) -> bool:
    """Create a challenge, mail what the owner of the address should get, and
    bind it to this browser. False = too many codes asked for."""
    from webapp.models import EmailOtpChallenge as C
    now = _now()
    C.query.filter(C.created_at < now - timedelta(hours=48)).delete(synchronize_session=False)
    mine = C.query.filter_by(email=email, purpose=purpose)
    per_hour, per_day = CODE_LIMITS[purpose]
    if (mine.filter(C.created_at > now - timedelta(hours=1)).count() >= per_hour
            or mine.filter(C.created_at > now - timedelta(hours=24)).count() >= per_day):
        db.session.commit()
        return False

    cid, code = str(uuid.uuid4()), f"{secrets.randbelow(10 ** 6):06d}"
    app_name = _title()
    real, text = False, ""
    if purpose == "register":
        st = registration_status(email)
        real = st == "register"
        text = {"existing": f"Someone tried to register on {app_name} with this address, "
                            f"but you already have an account. Sign in with your password, "
                            f"or use \"Forgot password\".",
                "entra": f"Someone tried to register on {app_name} with this address, but "
                         f"your account signs in with Microsoft. Use \"Sign in with "
                         f"Microsoft\"."}.get(st, "")
    else:
        real = _usable(_user(email))
    if real:
        what = {"register": "confirm your e-mail address", "login": "sign in",
                "reset": "choose a new password"}[purpose]
        text = (f"Your {app_name} code to {what} is:\n\n    {code}\n\n"
                f"It is valid for {int(CODE_TTL.total_seconds() // 60)} minutes. Never give "
                f"it to anyone. If you did not ask for it, ignore this e-mail"
                + (" and change your password: someone else knows it." if purpose == "login"
                   else "."))
    payload = {"started_at": now.isoformat(), **payload}
    db.session.add(C(id=cid, email=email, purpose=purpose, payload_json=json.dumps(payload),
                     code_hash=_code_hash(cid, code) if real else "",
                     created_at=now, expires_at=now + CODE_TTL))
    db.session.commit()
    if text:
        send_mail([email], f"{app_name}: your code" if real else f"{app_name}: your account",
                  text + "\n")
    session["otp_id"] = cid
    return True


def _current_challenge():
    """This browser's open challenge, or None (also when expired / used)."""
    from webapp.models import EmailOtpChallenge as C
    cid = session.get("otp_id")
    c = C.query.filter_by(id=cid).first() if cid else None
    return c if c is not None and c.consumed_at is None else None


def check_code(c, code: str) -> str:
    """"" when the code is right (the challenge is then used up), else why not.
    Both steps are conditional UPDATEs: parallel requests can't get extra
    tries or use one code twice."""
    from webapp.models import EmailOtpChallenge as C
    cid, expected = c.id, c.code_hash
    counted = (C.query.filter(C.id == cid, C.consumed_at.is_(None),
                              C.attempts < MAX_ATTEMPTS, C.expires_at > _now())
               .update({C.attempts: C.attempts + 1}, synchronize_session=False))
    db.session.commit()
    if not counted:
        return "This code has expired or was tried too many times. Ask for a new one."
    if not expected or not hmac.compare_digest(expected, _code_hash(cid, code)):
        return "Wrong code."
    used = (C.query.filter(C.id == cid, C.consumed_at.is_(None))
            .update({C.consumed_at: _now(), C.payload_json: "{}"}, synchronize_session=False))
    db.session.commit()
    return "" if used else "This code was already used. Ask for a new one."


# ── Sessions ─────────────────────────────────────────────────────────────

def _sign_in(user):
    """The code was right: open the session — if there is anything to open."""
    import user_manager
    from webapp.auth import land_after_login
    email, name = user.email, user.display_name or user.email
    uid, version = user.id, user.local_session_version
    profiles = user_manager._get_profiles_from_db(email)
    session.clear()
    if not profiles:
        flash("Your e-mail address is confirmed. An administrator still has to give "
              "you access — you can sign in once that is done.", "info")
        return redirect(url_for("auth.logged_out", pending=1))
    session["user"] = {"email": email, "name": name, "sub": ""}
    session["local_auth"] = {"uid": uid, "v": version}
    session.permanent = True
    log.info("User logged in (local): %s", email)
    _audit("local.login", email)
    return land_after_login(email, profiles)


@local_auth_bp.before_app_request
def _check_local_session():
    """A local session ends at once when the account is deactivated, its
    password / method / e-mail changes, or local accounts are turned off."""
    s = session.get("local_auth")
    if not s or request.endpoint == "static":
        return None
    from webapp.models import User
    u = User.query.filter_by(id=s.get("uid")).first()
    if (_usable(u) and u.local_session_version == s.get("v")
            and u.email == (session.get("user") or {}).get("email")
            and local_auth_enabled()):
        return None
    session.clear()
    flash("Your session has ended. Sign in again.", "warning")
    return redirect(url_for("auth.logged_out", pending=1))


@local_auth_bp.before_request
def _gate():
    if not local_auth_enabled():
        flash("Sign-in with e-mail and password is turned off.", "warning")
        return redirect(url_for("auth.logged_out", pending=1))
    if "user" in session:
        return redirect(url_for("index"))
    return None


# ── Public pages ─────────────────────────────────────────────────────────

_TOO_MANY = "Too many attempts. Wait a while and try again."


@local_auth_bp.route("/login", methods=["POST"])
def login():
    email = normalise_email(request.form.get("email"))
    password = (request.form.get("password") or "")[:PASSWORD_MAX + 1]
    pair, bucket = ("pw", email, _client_ip()), _address_bucket(email)
    if (_ip_flooding() or throttle.blocked(pair, 5, _WINDOW)
            or address_throttle.blocked(bucket, 20, _WINDOW)):
        flash(_TOO_MANY, "danger")
        return render_template("auth/login.html"), 429
    u = _user(email)
    good = _usable(u)
    # Always hash something: response time must not reveal known addresses.
    match = check_password_hash(u.local_password_hash if good else _dummy_hash(), password)
    if not (good and match):
        throttle.add(pair)
        address_throttle.add(bucket)
        _audit("local.login_failed", email or "-", status="error", detail=f"ip={_client_ip()}")
        flash("Wrong e-mail address or password.", "danger")
        return render_template("auth/login.html", email=email), 401
    throttle.clear(pair)
    if not issue_code("login", email, {"uid": u.id, "v": u.local_session_version}):
        flash(_TOO_MANY, "danger")
        return render_template("auth/login.html"), 429
    return redirect(url_for("local_auth.verify"))


_DUMMY = None


def _dummy_hash() -> str:
    global _DUMMY
    if _DUMMY is None:
        _DUMMY = generate_password_hash(secrets.token_hex(16))
    return _DUMMY


@local_auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("auth/local_register.html", form={}, min_len=PASSWORD_MIN)
    form = request.form
    email = normalise_email(form.get("email"))
    name = re.sub(r"[\x00-\x1f\x7f]+", " ", form.get("name") or "").strip()[:100]
    password = form.get("password") or ""
    problem = ("Enter a valid e-mail address." if not email
               else "Enter your name." if not name
               else password_problem(password, form.get("confirm") or "", email))
    if not problem and _ip_flooding():
        problem = _TOO_MANY
    if not problem and not issue_code(
            "register", email, {"name": name, "pw_hash": generate_password_hash(password)}):
        problem = _TOO_MANY
    if problem:
        flash(problem, "danger")
        return render_template("auth/local_register.html", form=form, min_len=PASSWORD_MIN), 400
    return redirect(url_for("local_auth.verify"))


@local_auth_bp.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "GET":
        return render_template("auth/local_forgot.html")
    email = normalise_email(request.form.get("email"))
    problem = ("Enter a valid e-mail address." if not email
               else _TOO_MANY if _ip_flooding() or not issue_code("reset", email, {}) else "")
    if problem:
        flash(problem, "danger")
        return render_template("auth/local_forgot.html"), 400
    return redirect(url_for("local_auth.verify"))


@local_auth_bp.route("/verify", methods=["GET", "POST"])
def verify():
    c = _current_challenge()
    if c is None:
        flash("Start again: there is no code waiting in this browser.", "warning")
        return redirect(url_for("auth.login"))
    email, purpose, payload = c.email, c.purpose, json.loads(c.payload_json or "{}")

    def page(problem="", status=200):
        if problem:
            flash(problem, "danger")
        return render_template("auth/local_verify.html", email=email, purpose=purpose,
                               min_len=PASSWORD_MIN), status

    if request.method == "GET":
        return page()
    password = request.form.get("password") or ""
    if purpose == "reset":            # checked first: don't waste a try on a typo
        problem = password_problem(password, request.form.get("confirm") or "", email)
        if problem:
            return page(problem, 400)
    problem = check_code(c, re.sub(r"\s+", "", request.form.get("code") or ""))
    if problem:
        _audit(f"local.{purpose}_code_failed", email, status="error",
               detail=f"ip={_client_ip()}")
        return page(problem, 400)
    session.pop("otp_id", None)

    if purpose == "register":
        return _finish_registration(email, payload)
    u = _user(email)
    if not _usable(u) or (purpose == "login" and (
            u.id != payload.get("uid") or u.local_session_version != payload.get("v"))):
        flash("This account can't sign in. Contact the administrator.", "danger")
        return redirect(url_for("auth.login"))
    if purpose == "login":
        return _sign_in(u)
    # reset
    u.local_password_hash = generate_password_hash(password)
    u.local_session_version = (u.local_session_version or 0) + 1
    db.session.commit()
    _audit("local.password_reset", email)
    send_mail([email], f"{_title()}: password changed",
              f"Your {_title()} password was just changed. If it wasn't you, contact "
              f"your administrator now.\n")
    flash("Password changed. Sign in with the new one.", "success")
    return redirect(url_for("auth.login"))


def _finish_registration(email: str, payload: dict):
    from webapp.models import User
    # Asked again: things may have changed since the code was sent.
    if registration_status(email) != "register":
        flash("This address can't be registered. Contact the administrator.", "danger")
        return redirect(url_for("auth.login"))
    u = _user(email)
    invited = u is not None
    if u is None:
        u = User(email=email, role="viewer", is_active=True, auth_source="local",
                 local_session_version=0)
        db.session.add(u)
    u.display_name = u.display_name or payload.get("name") or email
    u.local_password_hash = payload["pw_hash"]
    u.local_session_version = (u.local_session_version or 0) + 1
    u.email_verified_at = _now()
    try:
        db.session.commit()
    except IntegrityError:            # registered twice at the same moment
        db.session.rollback()
        flash("This address is already registered. Sign in.", "warning")
        return redirect(url_for("auth.login"))
    _audit("local.register", email, detail=f"invited={invited}")
    if not u.domain_accesses:
        admins = [a.email for a in User.query.filter_by(is_super_admin=True, is_active=True)]
        for a in admins:
            send_mail([a], f"{_title()}: new account waiting for access",
                      f"{u.display_name} <{email}> registered on {_title()} and confirmed "
                      f"the e-mail address. The account has no access until you give it a "
                      f"Domain:\n\n"
                      f"- as Operator: Admin > Users > Invite Operator, same e-mail\n"
                      f"- as Domain Admin: Admin > Users > edit the user, tick the Domain\n\n"
                      f"If you don't know this person, deactivate the account.\n")
    return _sign_in(u)


@local_auth_bp.route("/resend", methods=["POST"])
def resend():
    c = _current_challenge()
    if c is None:
        return redirect(url_for("auth.login"))
    payload = json.loads(c.payload_json or "{}")
    try:
        started = datetime.fromisoformat(payload.get("started_at") or "")
    except ValueError:
        started = datetime.min
    if started < _now() - CHAIN_TTL:
        session.pop("otp_id", None)
        flash("That took too long. Start again.", "warning")
        return redirect(url_for("auth.login"))
    old_id = c.id
    if _ip_flooding() or not issue_code(c.purpose, c.email, payload):
        flash(_TOO_MANY, "danger")
    else:
        from webapp.models import EmailOtpChallenge as C
        C.query.filter_by(id=old_id).update({"consumed_at": _now(), "payload_json": "{}"})
        db.session.commit()
        flash("A new code is on its way. The previous one no longer works.", "info")
    return redirect(url_for("local_auth.verify"))


# ── Settings page (Super Admin) ──────────────────────────────────────────

@local_auth_admin_bp.route("", methods=["GET", "POST"])
@super_admin_required
def settings():
    from shared.encryption import encrypt_value
    from shared.logging import audit, set_setting
    from webapp.smtp_sender import plain_mode_refusal, send_smtp
    me = (session.get("user") or {}).get("email", "")
    if request.method == "GET":
        return render_template(
            "admin/local_auth.html", smtp=smtp_values(), enabled=_flag("local_auth_enabled"),
            self_registration=self_registration_enabled(),
            allowed_domains=", ".join(allowed_email_domains()))

    back = redirect(url_for("local_auth_admin.settings"))
    f = request.form
    if f.get("action") == "test":
        s = _smtp_settings()
        if s is None:
            flash("Save the mail server first.", "warning")
            return back
        r = send_smtp(settings=s, to_addrs=[me], subject=f"{_title()}: test",
                      body_text="The sign-in mail server works.\n")
        audit("auth", "local.smtp_test", target=s.host, detail=r.error[:400],
              status="ok" if r.ok else "error")
        flash(f"Test e-mail sent to {me}." if r.ok else f"Test failed: {r.error}",
              "success" if r.ok else "danger")
        return back

    old = smtp_values()
    host = (f.get("host") or "").strip()
    security = f.get("security") if f.get("security") in ("starttls", "ssl", "plain") else "starttls"
    from_address = normalise_email(f.get("from_address"))
    try:
        port = int(f.get("port") or 587)
    except ValueError:
        port = 0
    username = (f.get("username") or "").strip()
    new_pw = f.get("smtp_password") or ""
    # A stored password only ever goes to the server it was typed for.
    same_server = (host, username) == (old.get("host"), old.get("username"))
    pw_enc = encrypt_value(new_pw) if new_pw else (
        old.get("password_enc", "") if same_server and username else "")
    enabled = "enabled" in f
    problem = ""
    if host or enabled:
        if not host or not from_address or not 1 <= port <= 65535:
            problem = "The mail server needs a host, a port and a valid sender address."
        elif username and not pw_enc:
            problem = "Type the mail server password (it is asked again when the host or user changes)."
        elif security == "plain":
            problem = plain_mode_refusal(host, port)
    bad = [d for d in re.split(r"[\s,;]+", (f.get("allowed_domains") or "").lower())
           if d and not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d)]
    if not problem and bad:
        problem = f"Not a valid e-mail domain: {', '.join(bad)}"
    if problem:
        flash(f"{problem} Nothing was saved.", "danger")
        return back
    set_setting("local_auth_smtp", json.dumps({
        "host": host, "port": port, "security": security, "username": username,
        "password_enc": pw_enc, "from_address": from_address,
        "from_name": (f.get("from_name") or "").strip()[:100]}), by_email=me)
    set_setting("local_auth_allowed_domains", (f.get("allowed_domains") or "").strip(), by_email=me)
    set_setting("local_auth_self_registration", "1" if "self_registration" in f else "0", by_email=me)
    set_setting("local_auth_enabled", "1" if enabled else "0", by_email=me)
    audit("auth", "local.settings", target=host,
          detail=f"enabled={enabled} self_registration={'self_registration' in f} "
                 f"domains={f.get('allowed_domains') or '-'}")
    flash("Saved." + (" Send a test e-mail to check the mail server." if enabled else ""), "success")
    return back
