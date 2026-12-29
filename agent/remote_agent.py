#!/usr/bin/env python3
"""
remote_agent.py — FlexEdgeAdmin's outbound-only remote agent. ONE file,
ZERO dependencies: Python 3.9+ standard library only (the python3 macOS and
most Linux distributions ship is enough — no venv, no pip).

Derived from remote-agent-kit (the protocol reference, kept in-tree); owned
and versioned by FlexEdge since RA-C — design, phases and operator procedure
in docs/RemoteAgents.md. It runs on a machine inside a customer network and
only ever DIALS OUT to the Portal:

    enroll (once) → register → heartbeat every N s → long-poll for tasks
    → run them locally → post the result (streaming partials when asked)

It opens no inbound port. The server never needs to reach the machine.

CONFIGURATION (environment, or the matching --flags)

    AGENT_SERVER_URL      https://your-server.example   (required)
    AGENT_ENROLL_TOKEN    et_…  the ONE-TIME enrollment token (valid 15 min,
                          single use) from the admin UI / POST /api/agents/new.
                          Redeemed on this machine; the key received is stored
                          in the macOS Keychain or ~/.remote-agent/key-<name>
                          (mode 600). Never typed again, never in a plist.
    AGENT_KEY             ak_…  a raw key instead (development only)
    AGENT_NAME            label; the server identifies the agent by its key
                          (default: hostname slug)
    AGENT_HEARTBEAT_EVERY seconds (5..600); unset = server's advertised value
    AGENT_POLL_WAIT       long-poll seconds (1..300); unset = server's value
    AGENT_AUTOUPDATE      0/1; unset = server's advertised default
    AGENT_KEY_FILE        override the key file path (skips the Keychain)
    AGENT_DEVICE_FILE     where the first launch records the device fingerprint
                          (default ~/.remote-agent/device)
    AGENT_EXECUTORS       optional "module[:function]" imported at start to
                          register project-specific executors (see EXECUTORS)
    --env-file PATH       KEY=VALUE lines with the settings above (what the
                          Windows scheduled task uses); the environment wins
    --log-file PATH       rotating log file instead of stderr (AGENT_LOG_FILE)
    AGENT_SUPERVISE       0/1; unset = on under Windows only (see WINDOWS)

SELF-UPDATE

    SCRIPT_VERSION is sha256[:16] of this file, sent on register/heartbeat.
    The server answers with the version it distributes + update_url. When
    they differ the agent — between tasks only, at most once per 10 min,
    never with --once — downloads the file, checks the X-Agent-Script-Version
    header against the download's sha256 and that it compiles, atomically
    replaces this file and re-executes itself. The URL must be on the agent's
    own server origin.

WINDOWS

    os.execv does not replace a process there, so the started process only
    supervises: it runs the agent as a child and starts it again after a
    self-update (the child exits 75) or a failure (after 30 s). Task
    Scheduler therefore always tracks one long-lived process. Installed by
    agent/install.ps1 (served at /agent/install.ps1). UNVERIFIED on a real
    Windows machine: written from documentation, exercised on macOS only.

DEVICE BINDING

    Every launch computes a salted sha256 of stable hardware ids (never the
    raw ids), compares it with the copy kept in AGENT_DEVICE_FILE (a copied
    install refuses to start, exit 3) and sends it on every request as
    X-Agent-Device; the server binds it on first sight and refuses any other
    machine with 403 (an admin re-binds).

EXECUTORS

    A task is {"task_id", "attempt", "type", ...}. EXECUTORS maps a type to
    a function(task, ctx) -> result dict {"ok": bool, "content"?, "error"?,
    "usage"?, "data"?}. `ctx.partial(text)` streams a chunk to the server
    (the consumer sees it live); `ctx.thinking()` flags a reasoning phase.
    Built-ins (allow-listed, never free-form — the agent never runs a
    command, path or raw query it receives):
      ping            liveness round-trip.
      netsight-query  one NAMED query (connect/devices/device/ports/vlans)
                      against an Extreme Site Engine the Portal cannot reach.
                      The task carries a one-shot `secret_ref`, never the
                      client secret: the executor redeems it once at
                      GET /agent/secret?ref= with its own key, and the
                      server's cert must be pinned (`cert_sha256`).
      switch-query    allow-listed CLI commands (`command_id` + validated
                      args, table SWITCH_COMMANDS per os_family — exos,
                      ios — with per-family transport in FAMILY_PROFILES) on a network
                      switch over the machine's own `ssh` binary. Password =
                      one-shot `secret_ref`, handed to ssh through an
                      SSH_ASKPASS helper in a private temp dir — never argv,
                      never a file, never a log line. Host key pinned
                      (`host_key`) or learned once with `tofu: true` and
                      returned for the server to pin.
      switch-action   ONE port action (shutdown, PoE cycle, VLAN …): steps
                      from a SEPARATE allow-list (SWITCH_ACTION_COMMANDS,
                      unreachable from switch-query), ONE paced interactive
                      session, stop at the first CLI error, no retry of any
                      kind, pinned host key required (never TOFU), the
                      privileged password as a one-shot `secret_ref`.
    Register your own with `register_executor("my-type", fn)` from the
    module named in AGENT_EXECUTORS. A crash inside an executor never kills
    the agent: it is reported as {"ok": false, "error"}.

EXIT CODES   0 ok · 1 server unreachable · 2 bad configuration · 3 device
             mismatch · 4 enrollment refused

SIGTERM      sets the stop flag; the current task finishes and is reported,
             then the loops end (a second SIGTERM is not needed).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import logging
import logging.handlers
import os
import platform
import py_compile
import random
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

LOG = logging.getLogger("remote_agent")

KEY_HEADER = "X-Agent-Key"
DEVICE_HEADER = "X-Agent-Device"
SCRIPT_VERSION_HEADER = "X-Agent-Script-Version"

HEARTBEAT_EVERY = 20
POLL_WAIT = 30
HEARTBEAT_RANGE = (5, 600)
POLL_WAIT_RANGE = (1, 300)
BACKOFF_MIN, BACKOFF_MAX = 1.0, 60.0
RESULT_RETRIES = 4           # a FINAL result is worth retrying; partials are not
PARTIAL_EVERY = 0.5          # s between streamed partial posts
UPDATE_EVERY = 600           # s minimum gap between self-update attempts
TASK_TIMEOUT = 600           # s default for a task without its own timeout
RESTART_EXIT = 75            # a supervised agent asks to be started again (new script)
SUPERVISE_DELAY = 30         # s before the supervisor restarts an agent that failed
SUPERVISED_ENV = "AGENT_SUPERVISED"
CREATE_NO_WINDOW = 0x08000000
LOG_FORMAT = "%(asctime)s %(levelname)s %(message)s"

SCRIPT_PATH = os.path.abspath(__file__)
KEYCHAIN_SERVICE = "remote-agent"
KEYCHAIN_ACCOUNT = "remote-agent"
DEFAULT_DEVICE_FILE = os.path.expanduser("~/.remote-agent/device")
_DEVICE_SALT = "remote-agent-device-v1"

TRUE_WORDS = ("1", "true", "yes", "on")
FALSE_WORDS = ("0", "false", "no", "off")


def file_version(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except OSError:
        return None


SCRIPT_VERSION = file_version(SCRIPT_PATH)


# ===============================
# 🔧 SMALL HELPERS
# ===============================

def env_bool(name):
    """(pinned, value): pinned False when unset or unparseable."""
    raw = (os.environ.get(name) or "").strip().lower()
    if raw in TRUE_WORDS:
        return True, True
    if raw in FALSE_WORDS:
        return True, False
    return False, None


def clamp_num(value, lo, hi):
    try:
        val = float(value)
    except (TypeError, ValueError):
        return None
    if val != val:
        return None
    return max(lo, min(hi, val))


def env_num(name, lo, hi):
    raw = os.environ.get(name)
    return clamp_num(raw, lo, hi) if raw not in (None, "") else None


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", text or "").strip("-")[:40] or "agent"


def _run(cmd, timeout=5) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return out.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


class Backoff:
    def __init__(self, low=BACKOFF_MIN, high=BACKOFF_MAX):
        self.low, self.high, self.cur = low, high, low

    def next(self) -> float:
        delay = self.cur * (0.8 + 0.4 * random.random())
        self.cur = min(self.high, self.cur * 2)
        return delay

    def reset(self):
        self.cur = self.low


# ===============================
# 🌐 HTTP (urllib only)
# ===============================

class AuthError(Exception):
    """401: the key is revoked or wrong."""


class DeviceError(AuthError):
    """403: this machine is not the one bound to the agent."""


class ServerError(Exception):
    """5xx or a malformed reply."""


class HttpResponse:
    def __init__(self, status, headers, raw, stream=False):
        self.status_code = status
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self._raw = raw
        self._content = None if stream else raw.read()
        if not stream:
            raw.close()

    def header(self, name, default=None):
        return self.headers.get(name.lower(), default)

    @property
    def content(self) -> bytes:
        if self._content is None:
            self._content = self._raw.read()
            self._raw.close()
        return self._content

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text) if self.content else None

    def iter_lines(self):
        buf = b""
        while True:
            chunk = self._raw.read(1024)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                yield line.decode("utf-8", "replace").rstrip("\r")
        if buf:
            yield buf.decode("utf-8", "replace")
        self._raw.close()


class HttpSession:
    """A requests-like shim over urllib. Tests inject a fake with the same
    get/post signature."""

    def request(self, method, url, data=None, json_body=None, headers=None, params=None,
                timeout=30, stream=False):
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        body = None
        hdrs = dict(headers or {})
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif data is not None:
            body = data if isinstance(data, bytes) else str(data).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        try:
            raw = urllib.request.urlopen(req, timeout=timeout)
            return HttpResponse(raw.status, dict(raw.headers), raw, stream=stream)
        except urllib.error.HTTPError as exc:
            return HttpResponse(exc.code, dict(exc.headers or {}), exc, stream=False)
        except (urllib.error.URLError, socket.timeout, ConnectionError) as exc:
            raise OSError(f"{method} {url}: {getattr(exc, 'reason', exc)}") from exc

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)


# ===============================
# 🔐 KEY STORAGE + ENROLLMENT
# ===============================

def key_file_path(name) -> str:
    return os.environ.get("AGENT_KEY_FILE") or os.path.expanduser(f"~/.remote-agent/key-{_slug(name)}")


def _use_keychain() -> bool:
    return sys.platform == "darwin" and not os.environ.get("AGENT_KEY_FILE")


def save_key(name, key, runner=None) -> str:
    """Stores the key; returns "keychain" or "file"."""
    runner = runner or subprocess.run
    service = f"{KEYCHAIN_SERVICE}.{_slug(name)}"
    if _use_keychain():
        try:
            out = runner(["security", "add-generic-password", "-a", KEYCHAIN_ACCOUNT,
                          "-s", service, "-w", key, "-U"], capture_output=True, text=True,
                         timeout=20)
            if out.returncode == 0:
                return "keychain"
            LOG.warning("keychain store failed (%s); using a file", (out.stderr or "").strip()[:200])
        except (OSError, subprocess.SubprocessError) as exc:
            # Never str(exc): a timeout's message quotes the command, key included.
            LOG.warning("keychain unavailable (%s); using a file", type(exc).__name__)
    path = key_file_path(name)
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key + "\n")
    return "file"


def load_key(name, runner=None) -> str:
    runner = runner or subprocess.run
    service = f"{KEYCHAIN_SERVICE}.{_slug(name)}"
    if _use_keychain():
        try:
            out = runner(["security", "find-generic-password", "-a", KEYCHAIN_ACCOUNT,
                          "-s", service, "-w"], capture_output=True, text=True, timeout=20)
            if out.returncode == 0 and (out.stdout or "").strip():
                return out.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        with open(key_file_path(name), "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def enroll(server_url, token, name, device, session=None) -> str:
    """Redeems the one-time token: returns the minted key. AuthError with
    the server's reason (expired / used / unknown / revoked)."""
    session = session or HttpSession()
    body = {"token": token, "device": device, "host": socket.gethostname(), "agent_name": name}
    resp = session.post(server_url.rstrip("/") + "/agent/enroll", json_body=body, timeout=30)
    if resp.status_code != 200:
        try:
            reason = (resp.json() or {}).get("error") or ""
        except (ValueError, AttributeError):
            reason = ""
        raise AuthError(f"enrollment refused ({resp.status_code}): {reason or 'see the server log'}")
    key = (resp.json() or {}).get("key") or ""
    if not key:
        raise AuthError("enrollment answered without a key")
    return key


# ===============================
# 🔏 DEVICE FINGERPRINT
# ===============================

def _device_components():
    parts = []
    if sys.platform == "darwin":
        text = _run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
        for key in ("IOPlatformUUID", "IOPlatformSerialNumber"):
            m = re.search(rf'"{key}"\s*=\s*"([^"]+)"', text)
            if m:
                parts.append(f"{key}={m.group(1)}")
    elif sys.platform.startswith("linux"):
        for path in ("/etc/machine-id", "/sys/class/dmi/id/product_uuid",
                     "/sys/class/dmi/id/board_serial"):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    value = f.read().strip()
            except OSError:
                value = ""
            if value:
                parts.append(f"{os.path.basename(path)}={value}")
    elif sys.platform == "win32":
        text = _run(["reg", "query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"])
        m = re.search(r"MachineGuid\s+REG_SZ\s+(\S+)", text)
        if m:
            parts.append(f"MachineGuid={m.group(1)}")
    if parts:
        return parts, "hardware"
    return [f"node={uuid.getnode():012x}", f"host={socket.gethostname()}"], "weak"


def device_fingerprint(components=None) -> str:
    parts = components if components is not None else _device_components()[0]
    return hashlib.sha256((_DEVICE_SALT + "|" + "|".join(parts)).encode("utf-8")).hexdigest()


def device_identity():
    parts, strength = _device_components()
    return device_fingerprint(parts), strength


def check_device_file(path, fingerprint) -> str:
    """First launch records the fingerprint ("enrolled"); later launches
    must match ("ok") or raise DeviceError (copied install)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            stored = f.read().strip()
    except OSError:
        stored = ""
    if stored:
        if stored == fingerprint:
            return "ok"
        raise DeviceError(
            f"this agent was first launched on a different machine ({path} does not match "
            f"this hardware). Only the designated machine may run it; after a hardware change "
            f"an admin must re-bind the agent and you must delete {path}.")
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(fingerprint + "\n")
    return "enrolled"


# ===============================
# 🖥️ LOCAL FACTS
# ===============================

def machine_info() -> dict:
    info = {"host": socket.gethostname(), "platform": f"{platform.system()} {platform.machine()}",
            "cpus": os.cpu_count()}
    try:
        if sys.platform == "darwin":
            mem = int(_run(["sysctl", "-n", "hw.memsize"]).strip() or 0)
            info["memory_gb"] = round(mem / 2 ** 30, 1) if mem else None
        elif sys.platform.startswith("linux"):
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        info["memory_gb"] = round(int(line.split()[1]) / 2 ** 20, 1)
                        break
    except (OSError, ValueError):
        pass
    return info


def free_memory_gb():
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemAvailable:"):
                        return round(int(line.split()[1]) / 2 ** 20, 1)
        elif sys.platform == "darwin":
            text = _run(["vm_stat"])
            page = int(re.search(r"page size of (\d+)", text).group(1))
            free = sum(int(re.search(rf"{k}:\s+(\d+)", text).group(1))
                       for k in ("Pages free", "Pages inactive", "Pages speculative")
                       if re.search(rf"{k}:\s+(\d+)", text))
            return round(free * page / 2 ** 30, 1)
    except (OSError, ValueError, AttributeError):
        pass
    return None


def load1():
    try:
        return round(os.getloadavg()[0], 2)
    except (OSError, AttributeError):
        return None


# ===============================
# 🧩 EXECUTORS
# ===============================

class TaskContext:
    """What an executor gets besides the task: streaming + settings."""

    def __init__(self, agent, task):
        self.agent = agent
        self.task = task
        self.stop = agent.stop

    def partial(self, text: str):
        if text:
            self.agent.post_partial(self.task["task_id"], text)

    def thinking(self):
        self.agent.post_partial(self.task["task_id"], "", reasoning=True)


EXECUTORS = {}


def register_executor(task_type: str, fn=None):
    """register_executor("t", fn) or as a decorator: @register_executor("t")."""
    if fn is None:
        return lambda f: register_executor(task_type, f)
    EXECUTORS[task_type] = fn
    return fn


def capabilities() -> list:
    """What this agent advertises on register/heartbeat. Executors may add
    richer entries (e.g. models) through `CAPABILITY_PROVIDERS`."""
    caps = [f"task:{t}" for t in sorted(EXECUTORS)]
    for provider in CAPABILITY_PROVIDERS:
        try:
            caps.extend(provider() or [])
        except Exception as exc:  # noqa: BLE001 — a probe never breaks a heartbeat
            LOG.debug("capability provider failed: %s", exc)
    return caps


CAPABILITY_PROVIDERS = []


@register_executor("ping")
def exec_ping(task, ctx):
    return {"ok": True, "content": "pong", "data": {"attempt": task.get("attempt")}}


# === BEGIN embedded shared/netsight_client.py (keep in sync; tests/agents/test_agent.py asserts equality) ===
"""
NetSight (Extreme Site Engine / XIQ-SE) GraphQL NBI client — pure protocol
logic, no CLI, no Flask, **standard library only**. Imported by
cli/netsight.py, by the webapp (webapp/netsight_manager.py) and embedded
verbatim in agent/remote_agent.py for the `netsight-query` executor (the
agent is a single stdlib-only file, so this module must stay that way —
tests/agents/test_agent.py asserts the embedded copy is byte-identical).

Verified against Site Engine 25.08 (2026-10-21): the token endpoint takes
HTTP Basic (client_id:client_secret); /nbi/graphql takes Bearer.

TLS: Site Engine ships a self-signed cert with no SAN, so CA + hostname
verification can't succeed by IP. With `cert_sha256` the client pins the
exact leaf certificate — handshake without CA verification, then compare
sha256(DER) to the pin BEFORE a single byte of the request is sent; on
mismatch the socket is closed and NetSightTlsError raised. Without a pin
the default verified context is used; `insecure=True` disables
verification silently — it is the CALLER's job to warn the operator (the
CLI does; the webapp and the agent never allow it).
"""

import base64
import hashlib
import http.client
import json
import re
import socket
import ssl
import time

TOKEN_PATH = "/oauth/token/access-token?grant_type=client_credentials"
GRAPHQL_PATH = "/nbi/graphql"
NBI_ROOTS = ("network", "accessControl", "policy", "administration",
             "inventory", "workflows")

# What may be interpolated into a GraphQL query as a device address. The
# agent receives `ip` from a task, so this is the injection guard.
_ADDR_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?"
                      r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")


def normalise_fingerprint(value):
    """'AA:BB:…' / 'aabb…' → lowercase hex without separators."""
    return (value or "").replace(":", "").replace(" ", "").strip().lower()


class NetSightError(Exception):
    """Any failure talking to NetSight (auth, GraphQL, transport)."""


class NetSightTlsError(NetSightError):
    """Certificate pin mismatch or TLS handshake failure."""


class NetSightTransportError(NetSightError):
    """Connect / DNS / timeout / connection reset."""


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that verifies the peer's leaf-cert SHA-256 right after
    the handshake, before anything is written."""

    def __init__(self, host, port, *, pin, timeout):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE          # replaced by the pin check
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._pin = pin

    def connect(self):
        super().connect()
        der = self.sock.getpeercert(binary_form=True) or b""
        seen = hashlib.sha256(der).hexdigest()
        if seen != self._pin:
            self.close()
            raise NetSightTlsError(
                f"certificate fingerprint mismatch: server presented "
                f"{seen[:16]}… expected {self._pin[:16]}…")


class NetSightClient:
    """Minimal GraphQL NBI client (see module docstring for TLS modes)."""

    def __init__(self, host, client_id, client_secret, port=8443,
                 cert_sha256=None, ca_bundle=None, insecure=False, timeout=30):
        self.host = host
        self.port = int(port or 8443)
        self.base = f"https://{host}:{self.port}"
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout
        self.pin = normalise_fingerprint(cert_sha256) if cert_sha256 else ""
        if self.pin and len(self.pin) != 64:
            raise NetSightError("cert_sha256 must be a 64-hex SHA-256 fingerprint")
        self.ca_bundle = ca_bundle
        self.insecure = bool(insecure) and not self.pin
        self.token = None

    # -- Transport ---------------------------------------------------------

    def _connection(self, timeout):
        if self.pin:
            return _PinnedHTTPSConnection(self.host, self.port, pin=self.pin,
                                          timeout=timeout)
        if self.insecure:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx = ssl.create_default_context(cafile=self.ca_bundle)
        return http.client.HTTPSConnection(self.host, self.port, timeout=timeout,
                                           context=ctx)

    def _request(self, method, path, body=None, headers=None, timeout=None):
        """One HTTPS round-trip → (status, text). Transport problems become
        NetSightTransportError / NetSightTlsError."""
        hdrs = {"Accept": "application/json"}
        hdrs.update(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        conn = self._connection(timeout or self.timeout)
        try:
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            text = resp.read().decode("utf-8", "replace")
            return resp.status, text
        except NetSightError:
            raise
        except ssl.SSLError as exc:
            raise NetSightTlsError(f"TLS handshake failed: {exc}") from None
        except (socket.timeout, TimeoutError) as exc:
            raise NetSightTransportError(f"timeout talking to {self.base}: {exc}") from None
        except (OSError, http.client.HTTPException) as exc:
            raise NetSightTransportError(f"cannot reach {self.base}: {exc}") from None
        finally:
            conn.close()

    # -- Protocol ----------------------------------------------------------

    def login(self):
        basic = base64.b64encode(
            f"{self.client_id}:{self.client_secret}".encode("utf-8")).decode("ascii")
        status, text = self._request("POST", TOKEN_PATH,
                                     headers={"Authorization": "Basic " + basic,
                                              "Content-Length": "0"})
        if status < 200 or status >= 300:
            raise NetSightError(f"Token request failed: HTTP {status} {text[:200].strip()}")
        try:
            body = json.loads(text)
        except ValueError:
            raise NetSightError(f"Token response was not JSON: {text[:200]!r}") from None
        self.token = body.get("access_token") or body.get("token")
        if not self.token:
            raise NetSightError(f"Token response had no access_token: {body}")
        return self.token

    def query(self, query, variables=None):
        if not self.token:
            self.login()
        status, text = self._request(
            "POST", GRAPHQL_PATH,
            body={"query": query, "variables": variables or {}},
            headers={"Authorization": f"Bearer {self.token}"},
            timeout=max(self.timeout, 60),
        )
        if status < 200 or status >= 300:
            raise NetSightError(f"GraphQL HTTP {status}: {text[:500]}")
        try:
            data = json.loads(text)
        except ValueError:
            raise NetSightError(f"GraphQL response was not JSON: {text[:200]!r}") from None
        if data.get("errors"):
            msgs = "; ".join(e.get("message", "?") for e in data["errors"])
            raise NetSightError(f"GraphQL error: {msgs}")
        return data.get("data") or {}

    # -- Typed helpers -----------------------------------------------------

    DEVICE_FIELDS = ("ip sysName nickName deviceDisplayFamily firmware up down "
                     "sitePath status sysLocation sysContact baseMac")

    @staticmethod
    def _addr(ip):
        """Validate an address before it is interpolated into a query."""
        ip = (ip or "").strip()
        if not _ADDR_RE.match(ip):
            raise NetSightError(f"invalid device address: {ip!r}")
        return ip

    def devices(self):
        return self.query(f"{{ network {{ devices {{ {self.DEVICE_FIELDS} }} }} }}") \
            ["network"]["devices"] or []

    def device(self, ip):
        ip = self._addr(ip)
        q = f"""{{ network {{ device(ip: "{ip}") {{ {self.DEVICE_FIELDS}
                 deviceData {{ serialNumber productName physicalPortCount
                               macAddress sysDescr lastSeenTime }} }} }} }}"""
        return self.query(q)["network"]["device"]

    def ports(self, ip):
        ip = self._addr(ip)
        q = f"""{{ network {{ device(ip: "{ip}") {{ sysName deviceData {{ ports {{
                 portName portAlias portType portAdmin portPvid untagged tagged
                 portNeighborAddress portNeighborPortName uplink isLagMaster lagId
                 }} }} }} }} }}"""
        dev = self.query(q)["network"]["device"]
        if not dev:
            raise NetSightError(f"No device with IP {ip}")
        return dev["sysName"], (dev["deviceData"] or {}).get("ports") or []

    def vlans(self, ip):
        ip = self._addr(ip)
        q = f"""{{ network {{ deviceVlans(ip: "{ip}") {{
                 vid name primaryIp netmask vrName dot1qVlanStaticEgressPorts
                 dot1qVlanStaticUntaggedPorts }} }} }}"""
        return self.query(q)["network"]["deviceVlans"] or []

    def connect_check(self):
        """Login + probe every NBI root. JSON-serialisable summary:
        {ok, server, roots: {name: "ok"|"denied"|<error>}, elapsed_ms, error?}.
        `ok` is True only when the token was issued AND every root is readable.
        Never raises on NetSight-level errors; transport / TLS errors do
        propagate (NetSightTransportError / NetSightTlsError)."""
        started = time.monotonic()
        out = {"ok": False, "server": self.base, "roots": {}, "elapsed_ms": 0}
        try:
            self.login()
        except (NetSightTlsError, NetSightTransportError):
            raise
        except NetSightError as exc:
            out["error"] = str(exc)
            out["elapsed_ms"] = int((time.monotonic() - started) * 1000)
            return out
        for s in NBI_ROOTS:
            try:
                self.query(f"{{ {s} {{ __typename }} }}")
                out["roots"][s] = "ok"
            except (NetSightTlsError, NetSightTransportError):
                raise
            except NetSightError as e:
                out["roots"][s] = ("denied" if "Insufficient capabilities" in str(e)
                                   else str(e)[:200])
        out["ok"] = all(v == "ok" for v in out["roots"].values())
        if not out["ok"]:
            bad = [k for k, v in out["roots"].items() if v != "ok"]
            out["error"] = "not readable: " + ", ".join(bad)
        out["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return out


# ---------------------------------------------------------------------------
# Decoding helpers
# ---------------------------------------------------------------------------

def portlist_from_hex(mask):
    """Decode a Q-BRIDGE-MIB PortList hex string (bit 1 = port 1, MSB first)."""
    if not mask:
        return ""
    ports = []
    for byte_idx in range(0, len(mask), 2):
        byte = int(mask[byte_idx:byte_idx + 2], 16)
        for bit in range(8):
            if byte & (0x80 >> bit):
                ports.append(byte_idx // 2 * 8 + bit + 1)
    # Collapse runs: 1,2,3,5 -> 1-3,5
    out, start, prev = [], None, None
    for p in ports:
        if start is None:
            start = prev = p
        elif p == prev + 1:
            prev = p
        else:
            out.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = p
    if start is not None:
        out.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(out)


def tname(t):
    """Render a GraphQL introspection type reference as `Name`, `[Name]`, `Name!`."""
    if not t:
        return "?"
    if t.get("name"):
        return t["name"]
    inner = tname(t.get("ofType"))
    return f"[{inner}]" if t["kind"] == "LIST" else f"{inner}!"
# === END embedded shared/netsight_client.py ===


# === BEGIN embedded shared/switch_ssh_runner.py (keep in sync; tests/agents/test_agent.py asserts equality) ===
"""
Switch SSH command runner — fixed, allow-listed CLI commands on a network
switch over the machine's own OpenSSH client, **standard library only**
(Python ≥ 3.9). ONE implementation for the webapp (webapp/switch_ssh.py,
local path) and the remote agent (`switch-query` executor) — the agent
file embeds this module verbatim between
`# === BEGIN/END embedded shared/switch_ssh_runner.py ===` markers and
tests/agents/test_agent.py asserts byte equality. It transports commands
and raw output; parsing is a vendor driver's job, not this module's.

Security contract (standing rules, docs/RemoteAgents.md):

* The agent never runs a command it receives. A task carries
  `command_id` + validated `args`; the command text comes from
  `SWITCH_COMMANDS` here, every argument matched against its regex.
* The password is never in argv, never in a task payload, never logged,
  never on disk. `ssh` is started with `SSH_ASKPASS` pointing at a helper
  script in a private temp dir (0700/0600); the helper prints the password
  from an environment variable set only for that child process.
  `SSH_ASKPASS_REQUIRE=force` (OpenSSH ≥ 8.4), plus `DISPLAY` and a new
  session (no controlling tty) so older clients take the askpass path too.
  The helper also touches a marker file; if ssh fails without ever running
  the helper, the client does not honour SSH_ASKPASS and the run fails
  with a clear error — there is NO fallback that echoes the password.
* Host key pinning: the task carries `host_key` ("<type> <base64>") which is
  written to a temp known_hosts (`StrictHostKeyChecking=yes`). With an empty
  key and `tofu=True`, the key is learned first (ssh-keyscan, or an auth-less
  ssh run for families keyscan cannot talk to) and the result returns it as
  `host_key` so the server can pin it. No key and no TOFU → refused.
* Every temp file is removed in `finally`; the child is killed on timeout.

Per-family behaviour (paging prologue, exit command, prompt shape, CLI error
lines, MAC rendering, pager remnants, extra ssh algorithms, how the host key
is learned, whether stdin is paced on the prompt) is DATA in
`FAMILY_PROFILES` next to `SWITCH_COMMANDS`; the code paths read the
profile and never branch on a family name. Adding a family = one entry in
each table (docs/SwitchSSH-IOS.md § Adding a family).
"""

import ipaddress
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

MAX_OUTPUT_BYTES = 512 * 1024
DEFAULT_TIMEOUT_S = 30
SSH_BIN = "ssh"
KEYSCAN_BIN = "ssh-keyscan"
PASSWORD_ENV = "SWITCH_SSH_PASSWORD"
MARK_ENV = "SWITCH_SSH_HELPER_MARK"

MAC_RE = r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"
PORT_RE = r"^[0-9]{1,3}(:[0-9]{1,3})?$"
# Cisco: MAC rendered dotted (hhhh.hhhh.hhhh); interface names in short or
# long form, slot/module/port — nothing else (no spaces, ranges or "|").
MAC_CISCO_RE = r"^[0-9a-f]{4}(\.[0-9a-f]{4}){2}$"
IOS_PORT_RE = (r"^(Fa|Gi|Te|Po|FastEthernet|GigabitEthernet|TenGigabitEthernet|Port-channel)"
               r"[0-9]{1,2}(/[0-9]{1,3}){0,2}$")
VLAN_RE = r"^(?:[1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])$"

# {os_family: {command_id: (template, {arg: regex})}} — add families here
# (and a FAMILY_PROFILES entry below).
SWITCH_COMMANDS = {
    "exos": {
        "fdb_mac":          ("show fdb {mac}", {"mac": MAC_RE}),
        "fdb_all":          ("show fdb", {}),
        "port_info":        ("show ports {port} information detail", {"port": PORT_RE}),
        "poe_port":         ("show inline-power info ports {port}", {"port": PORT_RE}),
        "lldp_neighbors":   ("show lldp neighbors", {}),
        "lldp_port_detail": ("show lldp ports {port} neighbors detailed", {"port": PORT_RE}),
        "version":          ("show version", {}),
        "switch_info":      ("show switch", {}),
        "poe_summary":      ("show inline-power", {}),
        "ports_info_all":   ("show ports information", {}),
        # VLAN id -> name (EXOS config commands address VLANs by name).
        "vlans_all":        ("show vlan", {}),
    },
    # Cisco Catalyst classic IOS 12.1/12.2 (2950/2960/3550/3560/3750): read-only,
    # user EXEC level. The `*_legacy` ids are the older hyphenated spelling
    # (`show mac-address-table`); a caller falls back to them when the modern
    # form answers "% Invalid input". NOT yet verified against a real device.
    "ios": {
        "fdb_mac":          ("show mac address-table address {mac}", {"mac": MAC_CISCO_RE}),
        "fdb_mac_legacy":   ("show mac-address-table address {mac}", {"mac": MAC_CISCO_RE}),
        "fdb_all":          ("show mac address-table", {}),
        "fdb_all_legacy":   ("show mac-address-table", {}),
        "port_info":        ("show interfaces {port} switchport", {"port": IOS_PORT_RE}),
        "port_status":      ("show interfaces {port} status", {"port": IOS_PORT_RE}),
        "ports_info_all":   ("show interfaces status", {}),
        "poe_port":         ("show power inline {port}", {"port": IOS_PORT_RE}),
        "poe_summary":      ("show power inline", {}),
        "cdp_neighbors":    ("show cdp neighbors detail", {}),
        "cdp_port_detail":  ("show cdp neighbors {port} detail", {"port": IOS_PORT_RE}),
        "lldp_neighbors":   ("show lldp neighbors detail", {}),
        "lldp_port_detail": ("show lldp neighbors {port} detail", {"port": IOS_PORT_RE}),
        "etherchannel":     ("show etherchannel summary", {}),
        "version":          ("show version", {}),
        # Port actions' pre-reads (still read-only, user EXEC level).
        "vlan_exists":      ("show vlan id {vlan}", {"vlan": VLAN_RE}),
        "port_description": ("show interfaces {port} description", {"port": IOS_PORT_RE}),
    },
}

# ── Port actions (WRITE path) ────────────────────────────────────────────
#
# A SEPARATE allow-list, reached only by `run_ssh_action` (and the agent's
# `switch-action` executor). Nothing in SWITCH_COMMANDS changes a switch and
# `build_command` / `run_ssh_commands` never look at this table, so a config
# line cannot be sent through `switch-query`.
#
# {os_family: {command_id: (template, {arg: regex}, kind, mode)}}
#   regex  matched with re.fullmatch on the value AS GIVEN (never stripped)
#   kind   "config" — changes the switch; a CLI error stops the session
#          "check"  — a read inside the session, captured for verification;
#                     a CLI error is recorded but does not stop (a PoE cycle
#                     must still restore power after a failed verify read)
#          "pause"  — nothing sent; the runner waits ACTION_PAUSE_S
#          "save"   — save to startup config; only ever the sole step of a session
#   mode   the prompt that must be showing before the line is sent
#          (profile["action_prompts"]): "exec" | "config" | "config_if" |
#          "config_any" (config or config_if)
ACTION_PORT_EXOS = r"[0-9]{1,3}(?::[0-9]{1,3})?"
# No Port-channel: actions never touch a LAG.
ACTION_PORT_IOS = (r"(?:Fa|Gi|Te|FastEthernet|GigabitEthernet|TenGigabitEthernet)"
                   r"[0-9]{1,2}(?:/[0-9]{1,3}){0,2}")
ACTION_VLAN_ID = r"(?:[1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])"
# EXOS VLAN names start with a letter; nothing that could close a quote,
# start a comment or break the command line.
ACTION_VLAN_NAME = r"[A-Za-z][A-Za-z0-9_.\-]{0,31}"
# Descriptions: 1-64 chars, letters / digits / space (not at either end) and
# _ . : / @ # + - only. No quotes, `?`, CR / LF or control characters.
ACTION_TEXT = r"[A-Za-z0-9_.:/@#+\-](?:[A-Za-z0-9 _.:/@#+\-]{0,62}[A-Za-z0-9_.:/@#+\-])?"
ACTION_PAUSE_S = 5
# A prompt counts once the output has been quiet this long (a prompt-looking
# line followed by more output is not the end of the answer).
ACTION_QUIET_S = 0.2
DEFAULT_ACTION_TIMEOUT_S = 90
MAX_ACTION_STEPS = 32
MAX_ACTION_PAUSES = 2

SWITCH_ACTION_COMMANDS = {
    # ExtremeXOS 30.x / Switch Engine — no config mode; every line at the
    # admin prompt ("Name.N #"). UNVERIFIED against a device.
    "exos": {
        "cfg_poe_disable":       ("disable inline-power ports {port}", {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_poe_enable":        ("enable inline-power ports {port}", {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_port_disable":      ("disable ports {port}", {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_port_enable":       ("enable ports {port}", {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_vlan_add_untagged": ("configure vlan {vlan_name} add ports {port} untagged",
                                  {"vlan_name": ACTION_VLAN_NAME, "port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_vlan_add_tagged":   ("configure vlan {vlan_name} add ports {port} tagged",
                                  {"vlan_name": ACTION_VLAN_NAME, "port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_vlan_delete_port":  ("configure vlan {vlan_name} delete ports {port}",
                                  {"vlan_name": ACTION_VLAN_NAME, "port": ACTION_PORT_EXOS}, "config", "exec"),
        "cfg_description":       ('configure ports {port} description-string "{text}"',
                                  {"port": ACTION_PORT_EXOS, "text": ACTION_TEXT}, "config", "exec"),
        "cfg_description_clear": ("unconfigure ports {port} description-string",
                                  {"port": ACTION_PORT_EXOS}, "config", "exec"),
        "chk_port_info":         ("show ports {port} information detail", {"port": ACTION_PORT_EXOS}, "check", "exec"),
        "chk_poe_port":          ("show inline-power info ports {port}", {"port": ACTION_PORT_EXOS}, "check", "exec"),
        "step_pause":            ("", {}, "pause", "exec"),
        "cfg_save":              ("save configuration", {}, "save", "exec"),
    },
    # Cisco classic IOS 12.x — the credential logs in at privilege 15 (prompt
    # "#"); `enable` is never sent. UNVERIFIED against a device.
    "ios": {
        "cfg_enter":             ("configure terminal", {}, "config", "exec"),
        "cfg_interface":         ("interface {port}", {"port": ACTION_PORT_IOS}, "config", "config"),
        "cfg_poe_never":         ("power inline never", {}, "config", "config_if"),
        "cfg_poe_auto":          ("power inline auto", {}, "config", "config_if"),
        "cfg_shutdown":          ("shutdown", {}, "config", "config_if"),
        "cfg_no_shutdown":       ("no shutdown", {}, "config", "config_if"),
        "cfg_access_vlan":       ("switchport access vlan {vlan}", {"vlan": ACTION_VLAN_ID}, "config", "config_if"),
        "cfg_description":       ("description {text}", {"text": ACTION_TEXT}, "config", "config_if"),
        "cfg_description_clear": ("no description", {}, "config", "config_if"),
        "cfg_trunk_vlan_add":    ("switchport trunk allowed vlan add {vlan}", {"vlan": ACTION_VLAN_ID},
                                  "config", "config_if"),
        "cfg_trunk_vlan_remove": ("switchport trunk allowed vlan remove {vlan}", {"vlan": ACTION_VLAN_ID},
                                  "config", "config_if"),
        "cfg_end":               ("end", {}, "config", "config_any"),
        "chk_poe_port":          ("show power inline {port}", {"port": ACTION_PORT_IOS}, "check", "exec"),
        "chk_port_status":       ("show interfaces {port} status", {"port": ACTION_PORT_IOS}, "check", "exec"),
        "chk_switchport":        ("show interfaces {port} switchport", {"port": ACTION_PORT_IOS}, "check", "exec"),
        "chk_description":       ("show interfaces {port} description", {"port": ACTION_PORT_IOS}, "check", "exec"),
        "step_pause":            ("", {}, "pause", "exec"),
        "cfg_save":              ("write memory", {}, "save", "exec"),
    },
}

# Output that tells us the exec-mode attempt did not actually run the command.
INVALID_MARKERS = ("Invalid input", "% Invalid", "%% Invalid", "command not found")

# EXOS prompt: optional "* " (unsaved config) and/or a parenthesised status
# such as "(Software Upgrade Required) " or "(pending-AAA) ", then
# "SysName.N" where N counts commands, then "#" (admin) or ">" (user). A
# stack prefixes the slot it runs on: "Slot-2 SysName.N >" (Switch Engine 32
# stack, lab 2026-11-25) — without it every multi-command session on a stack
# was split on the bare stdin echo and came back with empty outputs.
_PROMPT_RE = re.compile(r"^\s*(?:\*\s*)?(?:\([^)]*\)\s*)?\*?\s*(?:Slot-\d+\s+)?[\w.\-]+(\.\d+)?\s*[#>]\s*$")
# Same prompt followed by a space, used to recognise "prompt > command" echoes.
_PROMPT_PREFIX_RE = _PROMPT_RE
# IOS prompt: "hostname>" (user EXEC) or "hostname#" (privileged); no command
# counter, no space before the typed command ("Switch>show version").
_IOS_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*[>#]\s*$")

# Port actions: the prompt says which mode the session is in. EXOS has one
# mode ("#" = an admin account, ">" = a user account — refused); IOS has
# privileged EXEC "Sw#", user EXEC "Sw>" (refused) and the config modes.
_EXOS_ADMIN_PROMPT_RE = re.compile(r"^\s*(?:\*\s*)?(?:\([^)]*\)\s*)?\*?\s*[\w.\-]+(\.\d+)?\s*#\s*$")
_EXOS_USER_PROMPT_RE = re.compile(r"^\s*(?:\*\s*)?(?:\([^)]*\)\s*)?\*?\s*[\w.\-]+(\.\d+)?\s*>\s*$")
_IOS_PRIV_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*#\s*$")
_IOS_USER_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*>\s*$")
_IOS_CONFIG_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*\(config\)#\s*$")
_IOS_CONFIG_IF_PROMPT_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9_.\-]*\(config-if\)#\s*$")
_YES_NO_QUESTION_RE = re.compile(r"\((?:y/N|y/n|Y/N|Y/n|y or n)\)\s*:?\s*$")
# Anything that looks like the switch waiting for an answer — never answered
# unless it is an allow-listed question of a save step.
_ANY_QUESTION_RE = re.compile(r"(?:\?\s*|\[confirm\]\s*|\((?:y|yes)\s*(?:/|or)\s*(?:n|no)\)\s*:?\s*|"
                              r"\[(?:y|yes)\s*/\s*(?:n|no)\]\s*:?\s*)$", re.IGNORECASE)

# Per-family transport behaviour. Every code path reads these keys; adding a
# family = a SWITCH_COMMANDS entry + a profile here, no code branches.
#   label                  human name used in error messages
#   prologue               lines sent first in an interactive session (paging off)
#   exit_command           last line of an interactive session
#   prompt_re              a line that is only a prompt (no command after it)
#   exec_rejected_markers  substrings meaning "exec mode did not run it" →
#                          retry interactively (empty output always counts)
#   cli_error_re           a CLI error line; when set, every result carries
#                          "cli_error" (that line, or ""); None: key absent
#   mac_style              how a {mac} argument is rendered: "colon" | "cisco_dotted"
#   pager_re               pager remnant deleted before backspaces are applied
#   erase_backspaces       apply \b erasures in captured output
#   scrolled_echo_prefix   what a line editor puts in front of a horizontally
#                          scrolled long echo ("Sw>$ress-table address …")
#   pace_input             write each stdin line only once the prompt shows
#                          (for CLIs that may drop type-ahead at login)
#   pace_idle_s            …or after that many seconds without output
#   inband_login_re        a credential prompt INSIDE the session — refused,
#                          we never type a password into a CLI
#   exec_share             share of the budget for the exec attempt; when it
#                          times out, fall back to interactive. None: whole
#                          budget and a timeout is a failure
#   ssh_algorithms         ((ssh option, `ssh -Q` query, names, required), …)
#                          appended with "+"; only names this client lists
#                          are passed; a required option with none → refused
#   host_key_probe         TOFU: "keyscan" (ssh-keyscan) | "ssh" (an auth-less
#                          ssh run with the family's algorithms + accept-new)
#   ssh_log_level          ssh LogLevel (stderr is only read on failure)
#   rsa_key_fix            error text when the host's RSA key is too small ("" = none)
#   negotiation_hint       error text when algorithm negotiation fails ("" = none)
# Port actions (run_ssh_action only):
#   action_prompts         {mode: regex} — "exec" must be the PRIVILEGED prompt;
#                          "user" (an unprivileged login) is refused before
#                          anything is sent (stage "privilege")
#   action_error_re        a CLI error line in a line's output → stop
#   action_answers         {name: (question regex, answer)} — the ONLY
#                          questions ever answered, and only on a "save" step
#   exit_answer            (question regex, answer) on the final exit, or None
#                          (EXOS may ask whether to save on logout → "n")
#   config_exit            line that leaves config mode after an error ("" = none)
FAMILY_PROFILES = {
    "exos": {
        "label": "ExtremeXOS / Switch Engine",
        # Both spellings: EXOS 30.x accepts the legacy `disable clipaging` (and
        # prints "use new command"), Switch Engine 31+/32 only honours `disable
        # cli paging` (seen on the lab's X435 — the old form was ignored and a
        # long `show ports` stalled at "Press <SPACE> to continue"). The one
        # that doesn't apply just prints an error into the prologue, which is
        # discarded.
        "prologue": ("disable clipaging", "disable cli paging"),
        "exit_command": "exit",
        "prompt_re": _PROMPT_RE,
        "exec_rejected_markers": INVALID_MARKERS,
        "cli_error_re": None,
        "mac_style": "colon",
        "pager_re": None,
        "erase_backspaces": False,
        "scrolled_echo_prefix": None,
        "pace_input": False,
        "pace_idle_s": None,
        "inband_login_re": None,
        "exec_share": None,
        "ssh_algorithms": (),
        "host_key_probe": "keyscan",
        "ssh_log_level": "ERROR",
        "rsa_key_fix": "",
        "negotiation_hint": "",
        "action_prompts": {"exec": _EXOS_ADMIN_PROMPT_RE, "user": _EXOS_USER_PROMPT_RE},
        # "Error: …", "ERROR: …", "%% Invalid input detected at '^' marker." …
        "action_error_re": re.compile(r"^[ \t]*(?:%|error\b)[^\n]*$", re.MULTILINE | re.IGNORECASE),
        # `save configuration` asks "Do you want to save configuration to
        # primary.cfg and overwrite it? (y/N)".
        "action_answers": {"save": (_YES_NO_QUESTION_RE, "y")},
        "exit_answer": (_YES_NO_QUESTION_RE, "n"),
        "config_exit": "",
    },
    "ios": {
        "label": "Cisco IOS 12.x",
        "prologue": ("terminal length 0",),
        "exit_command": "exit",
        "prompt_re": _IOS_PROMPT_RE,
        "exec_rejected_markers": INVALID_MARKERS + ("% Incomplete command", "% Ambiguous command",
                                                    "% Unknown command", "--More--"),
        "cli_error_re": re.compile(r"^[ \t]*%[ \t]*(?:Invalid input detected|Incomplete command|"
                                   r"Ambiguous command|Unknown command)[^\n]*$", re.MULTILINE),
        "mac_style": "cisco_dotted",
        # " --More-- " followed by the backspaces / spaces / backspaces that erase it.
        "pager_re": re.compile(r" ?--More-- ?(?:\x08+ *\x08+|\x08+)?"),
        "erase_backspaces": True,
        "scrolled_echo_prefix": "$",
        "pace_input": True,
        "pace_idle_s": 3.0,
        "inband_login_re": re.compile(r"^\s*(?:Username|Password):\s*$", re.IGNORECASE),
        "exec_share": 0.5,
        "ssh_algorithms": (
            ("KexAlgorithms", "kex", ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
                                      "diffie-hellman-group-exchange-sha1"), True),
            ("Ciphers", "cipher", ("aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc"), False),
            ("MACs", "mac", ("hmac-sha1", "hmac-md5"), False),
            # Harmless (pubkey auth stays off), but a client too old to know the
            # option name would refuse the whole command line — so it is probed
            # like the rest and dropped when `ssh -Q` does not know it.
            ("PubkeyAcceptedAlgorithms", "PubkeyAcceptedAlgorithms", ("ssh-rsa",), False),
        ),
        # ssh-keyscan cannot be told to offer legacy KEX / CBC ciphers (its
        # proposal is fixed; checked against OpenSSH 10.5 + a group1/group14-
        # sha1 + CBC-only server: "no acceptable kex algorithm").
        "host_key_probe": "ssh",
        # OpenSSH prints "Unable to negotiate …" and "Invalid key length" only
        # at INFO and above — at ERROR the run would end with a bare exit 255.
        "ssh_log_level": "INFO",
        "rsa_key_fix": ("the switch's RSA host key is shorter than this OpenSSH client accepts "
                        "(1024 bits minimum; RequiredRSASize). Regenerate it on the switch with "
                        "`crypto key generate rsa modulus 2048`, then re-pin the host key"),
        "negotiation_hint": ("Cisco IOS 12.x only offers diffie-hellman-group1/14-sha1 key exchange, "
                             "CBC ciphers and hmac-sha1/md5 — this OpenSSH client must still "
                             "support them"),
        "action_prompts": {"exec": _IOS_PRIV_PROMPT_RE, "user": _IOS_USER_PROMPT_RE,
                           "config": _IOS_CONFIG_PROMPT_RE, "config_if": _IOS_CONFIG_IF_PROMPT_RE},
        # Any line starting with "%" — except a syslog message
        # ("%LINK-3-UPDOWN: …"), which reports, it does not refuse.
        "action_error_re": re.compile(r"^[ \t]*%(?![A-Z0-9_]+-\d-[A-Z0-9_]+[ \t]*:)[^\n]*$", re.MULTILINE),
        "action_answers": {},           # `write memory` asks nothing on 12.x
        "exit_answer": None,
        "config_exit": "end",
    },
}

# Kept as names for importers; derived from the profiles.
SESSION_PROLOGUE = {f: list(p["prologue"]) for f, p in FAMILY_PROFILES.items()}
SESSION_EPILOGUE = {f: [p["exit_command"]] for f, p in FAMILY_PROFILES.items()}

_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\-]{0,63}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)*$")
_HOST_KEY_RE = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|ssh-dss)\s+[A-Za-z0-9+/=]+$")
_KEY_TYPE_PREFERENCE = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256",
                        "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")


class SwitchCommandError(ValueError):
    """A command_id / os_family / argument that is not allow-listed."""


class _PermanentHostKeyError(SwitchCommandError):
    """A host-key discovery failure a retry cannot fix (key too small,
    no common algorithm)."""


# ── Command building ─────────────────────────────────────────────────────

_MAC_RENDER = {
    "colon": lambda h: ":".join(h[i:i + 2] for i in range(0, 12, 2)),
    "cisco_dotted": lambda h: ".".join(h[i:i + 4] for i in range(0, 12, 4)),
}


def _normalise_mac(value, style="colon"):
    """Any separator form (colon / dash / dotted / bare) → the family's
    style; the input unchanged when it is not 12 hex digits (the regex then
    refuses it)."""
    raw = re.sub(r"[^0-9a-fA-F]", "", str(value or ""))
    if len(raw) != 12:
        return str(value or "")
    return _MAC_RENDER[style](raw.lower())


# {arg name: f(value, profile)}
_ARG_NORMALISERS = {"mac": lambda value, profile: _normalise_mac(value, profile["mac_style"])}


def family_profile(os_family):
    """The FAMILY_PROFILES entry for `os_family`, or SwitchCommandError."""
    profile = FAMILY_PROFILES.get(str(os_family or ""))
    if profile is None or str(os_family or "") not in SWITCH_COMMANDS:
        raise SwitchCommandError(
            f"unknown os_family {os_family!r} (known: {', '.join(sorted(SWITCH_COMMANDS))})")
    return profile


def build_command(os_family, command_id, args=None):
    """(command_text, normalised_args) for an allow-listed command, or
    SwitchCommandError. Every placeholder in the template must be matched
    by a validated argument; extra args are refused."""
    profile = family_profile(os_family)
    family = SWITCH_COMMANDS[str(os_family)]
    entry = family.get(str(command_id or ""))
    if entry is None:
        raise SwitchCommandError(
            f"unknown command_id {command_id!r} for {os_family} "
            f"(allowed: {', '.join(sorted(family))})")
    template, spec = entry
    args = dict(args or {}) if isinstance(args, dict) else {}
    extra = sorted(set(args) - set(spec))
    if extra:
        raise SwitchCommandError(f"unexpected argument(s) for {command_id}: {', '.join(extra)}")
    clean = {}
    for name, regex in spec.items():
        value = args.get(name)
        if value is None or str(value).strip() == "":
            raise SwitchCommandError(f"{command_id} needs argument {name!r}")
        value = str(value).strip()
        norm = _ARG_NORMALISERS.get(name)
        if norm is not None:
            value = norm(value, profile)
        if not re.match(regex, value):
            raise SwitchCommandError(f"invalid {name} {str(args.get(name))!r} for {command_id}")
        clean[name] = value
    return template.format(**clean), clean


def build_commands(os_family, commands):
    """Validate a task's `commands` list up front (before any secret is
    redeemed or any connection opened). Returns
    [{"command_id", "args", "command"}] or raises SwitchCommandError."""
    if not isinstance(commands, (list, tuple)) or not commands:
        raise SwitchCommandError("commands must be a non-empty list of {command_id, args}")
    out = []
    for item in commands:
        if not isinstance(item, dict):
            raise SwitchCommandError("each command must be an object {command_id, args}")
        text, clean = build_command(os_family, item.get("command_id"), item.get("args"))
        out.append({"command_id": str(item.get("command_id")), "args": clean, "command": text})
    return out


# ── Target validation ────────────────────────────────────────────────────

def _check_host(host):
    host = str(host or "").strip()
    if not host:
        raise SwitchCommandError("host required")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if host.startswith("-") or not _HOSTNAME_RE.match(host) or len(host) > 253:
        raise SwitchCommandError(f"invalid host {host!r}")
    return host


def _check_port(port):
    try:
        port = int(port or 22)
    except (TypeError, ValueError):
        raise SwitchCommandError(f"invalid port {port!r}")
    if not 1 <= port <= 65535:
        raise SwitchCommandError(f"invalid port {port!r}")
    return port


def _check_username(username):
    username = str(username or "").strip()
    if not _USERNAME_RE.match(username):
        raise SwitchCommandError("invalid or missing username")
    return username


def normalise_host_key(value):
    """"<type> <base64>" with single spaces, or "" when absent/malformed."""
    parts = str(value or "").split()
    if len(parts) >= 2:
        candidate = f"{parts[0]} {parts[1]}"
        if _HOST_KEY_RE.match(candidate):
            return candidate
    return ""


def _preferred_key(lines):
    """The preferred "<type> <base64>" among known_hosts-style lines
    ("<host> <type> <base64>"), or ""."""
    found = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            key = normalise_host_key(f"{parts[1]} {parts[2]}")
            if key and parts[1] not in found:
                found[parts[1]] = key
    for ktype in _KEY_TYPE_PREFERENCE:
        if ktype in found:
            return found[ktype]
    return ""


# ── ssh client capabilities (per family legacy algorithms) ──────────────

_SSH_QUERY_CACHE = {}


def _ssh_query(binary, query):
    """Set of names `ssh -Q <query>` lists, or None when the client refuses
    the query. Cached per (binary, query) for the life of the process."""
    cache_key = (binary, query)
    if cache_key in _SSH_QUERY_CACHE:
        return _SSH_QUERY_CACHE[cache_key]
    names = None
    try:
        proc = subprocess.run([binary, "-Q", query], capture_output=True, text=True,
                              timeout=10, start_new_session=True)
        if proc.returncode == 0:
            names = set((proc.stdout or "").split())
    except (OSError, subprocess.SubprocessError):
        names = None
    _SSH_QUERY_CACHE[cache_key] = names
    return names


def _ssh_version(binary):
    cache_key = (binary, "-V")
    if cache_key not in _SSH_QUERY_CACHE:
        text = ""
        try:
            proc = subprocess.run([binary, "-V"], capture_output=True, text=True,
                                  timeout=10, start_new_session=True)
            text = ((proc.stderr or "") + (proc.stdout or "")).strip().splitlines()
            text = text[0][:120] if text else ""
        except (OSError, subprocess.SubprocessError):
            text = ""
        _SSH_QUERY_CACHE[cache_key] = text
    return _SSH_QUERY_CACHE[cache_key] or "unknown version"


def family_ssh_options(binary, profile):
    """(["-o", "Option=+a,b", …], error) for the profile's extra algorithms,
    keeping only names this client supports (an unknown name after "+" is a
    fatal config error in ssh). `error` is set when a required option has no
    supported name at all."""
    opts = []
    for option, query, names, required in profile["ssh_algorithms"]:
        supported = _ssh_query(binary, query) or set()
        usable = [n for n in names if n in supported]
        if usable:
            opts += ["-o", f"{option}=+{','.join(usable)}"]
        elif required:
            return [], (f"this machine's OpenSSH ({_ssh_version(binary)}) is too new for "
                        f"{profile['label']}: it supports none of the {option} the switch needs "
                        f"({', '.join(names)}). Run the query from a machine (or agent) whose "
                        f"OpenSSH still has one of them")
    return opts, None


# ── Host key discovery (TOFU) ────────────────────────────────────────────

def _host_key_failure(stderr, profile):
    """A clear message for a key-discovery / connection failure, or None."""
    low = (stderr or "").lower()
    if profile.get("rsa_key_fix") and "invalid key length" in low:
        return _PermanentHostKeyError(profile["rsa_key_fix"])
    if profile.get("negotiation_hint") and ("unable to negotiate" in low or "no matching" in low):
        lines = [ln for ln in (stderr or "").strip().splitlines() if ln.strip()]
        return _PermanentHostKeyError(f"algorithm negotiation failed ({lines[-1][:200]}) — "
                                      f"{profile['negotiation_hint']}")
    return None


def keyscan(host, port, timeout_s):
    """Run ssh-keyscan and return "<type> <base64>" of the preferred key, or
    raise SwitchCommandError. Only used when the task allows TOFU."""
    binary = shutil.which(KEYSCAN_BIN)
    if not binary:
        raise SwitchCommandError("ssh-keyscan not found on this machine")
    argv = [binary, "-p", str(port), "-T", str(max(1, int(timeout_s))),
            "-t", "ed25519,rsa,ecdsa", host]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=max(2, int(timeout_s)) + 5, start_new_session=True)
    except subprocess.TimeoutExpired:
        raise SwitchCommandError(f"ssh-keyscan timed out after {timeout_s}s")
    except OSError as exc:
        raise SwitchCommandError(f"ssh-keyscan failed to start: {exc}")
    key = _preferred_key((proc.stdout or "").splitlines())
    if key:
        return key
    err = (proc.stderr or "").strip().splitlines()
    raise SwitchCommandError("ssh-keyscan returned no host key" + (f": {err[-1]}" if err else ""))


def ssh_probe_host_key(binary, host, port, username, timeout_s, extra_opts, profile):
    """Learn the host key with an ssh run that cannot authenticate: every
    auth method off (BatchMode, no password / keyboard-interactive / pubkey),
    `-N` (no session even if a server accepted "none"), the family's extra
    algorithms, StrictHostKeyChecking=accept-new into an empty temp
    known_hosts. No password exists in this child's environment. Returns
    "<type> <base64>" or raises SwitchCommandError."""
    tmpdir = tempfile.mkdtemp(prefix="fea-switch-")
    try:
        os.chmod(tmpdir, 0o700)
        known_hosts = os.path.join(tmpdir, "known_hosts")
        _write_private(known_hosts, "")
        argv = [binary, "-p", str(port), "-l", username,
                "-o", "BatchMode=yes",
                "-o", "PasswordAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no",
                "-o", "PubkeyAuthentication=no",
                "-o", f"ConnectTimeout={max(1, int(timeout_s))}",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "HostKeyAlgorithms=+ssh-rsa"] + list(extra_opts) + [
                "-o", f"UserKnownHostsFile={known_hosts}",
                "-o", f"GlobalKnownHostsFile={known_hosts}",
                "-o", "HashKnownHosts=no",
                "-o", "UpdateHostKeys=no",
                "-o", f"LogLevel={profile['ssh_log_level']}",
                "-N", "-T", "--", host]
        env = {k: v for k, v in os.environ.items()
               if k not in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", PASSWORD_ENV, MARK_ENV)}
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  env=env, timeout=max(2, int(timeout_s)) + 5,
                                  start_new_session=True)
            stderr = proc.stderr or ""
        except subprocess.TimeoutExpired:
            stderr = "host key probe timed out"   # a key may still have been recorded
        except OSError as exc:
            raise SwitchCommandError(f"ssh failed to start: {exc}")
        with open(known_hosts, encoding="utf-8", errors="replace") as f:
            key = _preferred_key(f.read().splitlines())
        if key:
            return key
        failure = _host_key_failure(stderr, profile)
        if failure is not None:
            raise failure
        lines = [ln for ln in stderr.strip().splitlines() if ln.strip()]
        raise SwitchCommandError("host key probe learned no key" + (f": {lines[-1][:200]}" if lines else ""))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ── The SSH run ──────────────────────────────────────────────────────────

def _write_private(path, text, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", newline="\n") as f:
        f.write(text)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _write_askpass_helper(tmpdir):
    """The SSH_ASKPASS helper: prints $SWITCH_SSH_PASSWORD, touches the
    marker file. POSIX → sh script; Windows → .cmd that delegates to this
    very interpreter (batch cannot echo arbitrary characters safely)."""
    if os.name == "nt":
        path = os.path.join(tmpdir, "askpass.cmd")
        py = sys.executable.replace('"', "")
        body = ('@echo off\r\n"%s" -c "import os,sys;open(os.environ[\'%s\'],\'w\').close();'
                'sys.stdout.write(os.environ[\'%s\']+chr(10))"\r\n' % (py, MARK_ENV, PASSWORD_ENV))
        _write_private(path, body, 0o700)
        return path
    path = os.path.join(tmpdir, "askpass.sh")
    body = ("#!/bin/sh\n"
            ': > "$%s"\n'
            'printf \'%%s\\n\' "$%s"\n' % (MARK_ENV, PASSWORD_ENV))
    _write_private(path, body, 0o700)
    os.chmod(path, stat.S_IRWXU)
    return path


def _known_hosts_line(host, port, host_key):
    entry = host if port == 22 else f"[{host}]:{port}"
    return f"{entry} {host_key}\n"


def _ssh_argv(binary, host, port, username, known_hosts, timeout_s,
              remote_command=None, force_tty=False, extra_opts=(), log_level="ERROR"):
    argv = [binary, "-p", str(port), "-l", username,
            "-o", "BatchMode=no",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "PreferredAuthentications=password",
            "-o", "PubkeyAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", f"ConnectTimeout={max(1, int(timeout_s))}",
            "-o", "StrictHostKeyChecking=yes",
            # Many switches (ExtremeXOS 30.x/31.x among them) still sign the
            # host key with legacy ssh-rsa (SHA-1), which OpenSSH ≥ 8.8 refuses
            # by default. The key itself stays pinned in known_hosts; this only
            # re-allows that signature algorithm so the connection can start.
            "-o", "HostKeyAlgorithms=+ssh-rsa"]
    argv += list(extra_opts)
    argv += ["-o", f"UserKnownHostsFile={known_hosts}",
             "-o", f"GlobalKnownHostsFile={known_hosts}",
             "-o", f"LogLevel={log_level}"]
    if force_tty:
        argv += ["-tt"]
    else:
        argv += ["-T"]
    argv += ["--", host]
    if remote_command is not None:
        argv.append(remote_command)
    return argv


def _child_env(askpass_helper, marker, password):
    env = dict(os.environ)
    env["SSH_ASKPASS"] = askpass_helper
    env["SSH_ASKPASS_REQUIRE"] = "force"
    env.setdefault("DISPLAY", "none")
    env[MARK_ENV] = marker
    env[PASSWORD_ENV] = password
    return env


def _apply_backspaces(text):
    """Apply \b erasures line by line (a backspace never crosses a newline)."""
    if "\x08" not in text:
        return text
    out = []
    for ch in text:
        if ch == "\x08":
            if out and out[-1] != "\n":
                out.pop()
        else:
            out.append(ch)
    return "".join(out)


def _clean(text, profile=None):
    """Terminal escapes always; the family's pager remnants and backspace
    erasures when its profile asks for them."""
    text = strip_ansi(text)
    if profile is not None:
        if profile.get("pager_re") is not None:
            text = profile["pager_re"].sub("", text)
        if profile.get("erase_backspaces"):
            text = _apply_backspaces(text)
    return text


def _trim(text, profile=None):
    text = _clean(text, profile)
    if len(text) > MAX_OUTPUT_BYTES:
        return text[:MAX_OUTPUT_BYTES] + f"\n[... output truncated at {MAX_OUTPUT_BYTES} bytes]\n"
    return text


def _run_child(argv, env, timeout_s, stdin_text=None):
    """(exit_code, stdout, stderr, timed_out). Kills the child on timeout."""
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, start_new_session=True)
    try:
        out, err = proc.communicate(input=(stdin_text or "").encode("utf-8", "replace"),
                                    timeout=max(1.0, float(timeout_s)))
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            out, err = proc.communicate(timeout=5)
        except Exception:  # noqa: BLE001 — the child is dead; nothing more to collect
            out, err = b"", b""
        return proc.returncode, _decode(out), _decode(err), True
    return proc.returncode, _decode(out), _decode(err), False


def _run_child_paced(argv, env, timeout_s, lines, profile):
    """Interactive run for CLIs that may drop type-ahead: each stdin line is
    written only once the switch shows its prompt (a fresh one, after what
    we last wrote), or after `pace_idle_s` without output (once it has
    printed anything) so an unexpected prompt shape degrades to plain
    type-ahead instead of hanging.
    (exit_code, stdout, stderr, timed_out, inband_login)."""
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, start_new_session=True)
    out_chunks, err_chunks = [], []
    cond = threading.Condition()
    state = {"len": 0, "last": time.monotonic(), "eof": False}

    def pump(stream, sink, is_out):
        while True:
            try:
                data = os.read(stream.fileno(), 4096)
            except OSError:
                data = b""
            with cond:
                if not data:
                    if is_out:
                        state["eof"] = True
                    cond.notify_all()
                    return
                sink.append(data)
                if is_out:
                    state["len"] += len(data)
                    state["last"] = time.monotonic()
                cond.notify_all()

    readers = [threading.Thread(target=pump, args=(proc.stdout, out_chunks, True), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, err_chunks, False), daemon=True)]
    for t in readers:
        t.start()

    deadline = time.monotonic() + max(1.0, float(timeout_s))
    prompt_re = profile["prompt_re"]
    login_re = profile.get("inband_login_re")
    idle_s = float(profile.get("pace_idle_s") or 3.0)
    timed_out = inband = False
    sent_len, written_at = -1, time.monotonic()

    def tail():
        text = strip_ansi(b"".join(out_chunks)[-512:].decode("utf-8", "replace"))
        return re.split(r"[\r\n]", text)[-1]

    try:
        for line in lines:
            with cond:
                while True:
                    now = time.monotonic()
                    if now >= deadline:
                        timed_out = True
                        break
                    if state["eof"] or proc.poll() is not None:
                        break
                    if state["len"] > sent_len:
                        t = tail()
                        if prompt_re.match(t):
                            break
                        if login_re is not None and login_re.match(t):
                            inband = True
                            break
                    # Idle fallback only once the switch has said something
                    # (key exchange + login on an old switch can take a while
                    # with no output at all; typing then would be flushed).
                    if state["len"] > 0 and now - state["last"] >= idle_s \
                            and now - written_at >= idle_s:
                        break
                    cond.wait(min(0.2, max(0.01, deadline - now)))
            if timed_out or inband or state["eof"] or proc.poll() is not None:
                break
            try:
                proc.stdin.write((line + "\n").encode("utf-8", "replace"))
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                break
            with cond:
                sent_len = state["len"]
            written_at = time.monotonic()
        try:
            proc.stdin.close()
        except OSError:
            pass
        if timed_out or inband:
            proc.kill()
        try:
            proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
        for t in readers:
            t.join(timeout=5)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
    return (proc.returncode, _decode(b"".join(out_chunks)), _decode(b"".join(err_chunks)),
            timed_out, inband)


def _decode(data):
    return (data or b"").decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def _classify_ssh_failure(stderr, marker_path, profile=None):
    """(stage, message) for an ssh exit 255 / connection-level failure."""
    text = (stderr or "").strip()
    low = text.lower()
    if "host key verification failed" in low or "identification has changed" in low \
            or "no matching host key" in low or "offending" in low:
        return "connect", "host key verification failed — the pinned host_key does not " \
                          "match the switch (re-pin via TOFU if the switch was replaced)"
    if "permission denied" in low:
        if not os.path.exists(marker_path):
            return "auth", ("ssh never invoked the SSH_ASKPASS helper — this OpenSSH client "
                            "does not honour SSH_ASKPASS (Windows OpenSSH before 8.4 / no "
                            "SSH_ASKPASS_REQUIRE); password authentication cannot be done "
                            "safely on this machine")
        return "auth", "authentication failed (permission denied)"
    if profile is not None:
        family_failure = _host_key_failure(text, profile)
        if family_failure is not None:
            return "connect", str(family_failure)
    last = text.splitlines()[-1] if text else "ssh exited 255"
    return "connect", last[:300]


def _looks_invalid(output, profile=None):
    markers = INVALID_MARKERS if profile is None else profile["exec_rejected_markers"]
    return not output.strip() or any(m.lower() in output.lower() for m in markers)


# Terminal control sequences some builds emit (cursor save/restore, position
# query, reverse video on the pager line): CSI sequences, ESC 7 / ESC 8 and
# the bell. Stripped before any parsing so prompts and columns line up.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[78=>]|\x07")


def strip_ansi(text):
    return _ANSI_RE.sub("", text or "")


def _prompted_echo(line, text, profile):
    """True when `line` is a prompt followed by the echo of `text`."""
    prompt_re = profile["prompt_re"]
    if line != text and line.endswith(text) and prompt_re.match(line[: -len(text)]):
        return True
    marker = profile.get("scrolled_echo_prefix")
    if marker and marker in line:
        # Line editors scroll a long command left and show a marker in front
        # of what remains visible ("Sw>$ress-table address 0200.5e10.0001").
        head, _, rest = line.partition(marker)
        if prompt_re.match(head) and len(rest) >= 8 and text.endswith(rest):
            return True
    return False


def _split_interactive(output, prologue, commands, epilogue, profile=None):
    """Split one interactive session's output into per-command chunks by
    locating the remote echo of each command (pty echo: `prompt # cmd`,
    or the bare command when no pty). Returns a list of outputs aligned
    with `commands`, or None when the echoes cannot all be located."""
    profile = profile or FAMILY_PROFILES["exos"]
    prompt_re = profile["prompt_re"]
    lines = _clean(output, profile).replace("\r", "").split("\n")
    wanted = list(prologue) + [c["command"] for c in commands] + list(epilogue)
    positions = []
    start = 0
    for text in wanted:
        # With a pty the switch may first echo our whole stdin verbatim (bare
        # lines, before the banner — EXOS does), then echoes each command again
        # behind its prompt ("Switch1.2 > show fdb" / "Switch>show mac …") as it
        # executes. Only the prompted echo marks where that command's output
        # starts, so look for it first and fall back to a bare echo only when
        # none exists.
        hit = None
        for i in range(start, len(lines)):
            if _prompted_echo(lines[i].strip(), text, profile):
                hit = i
                break
        if hit is None:
            for i in range(start, len(lines)):
                if lines[i].strip() == text:
                    hit = i
                    break
        if hit is None:
            if text in epilogue:
                positions.append(len(lines))
                continue
            return None
        positions.append(hit)
        start = hit + 1
    chunks = []
    offset = len(prologue)
    for idx in range(len(commands)):
        a = positions[offset + idx] + 1
        b = positions[offset + idx + 1]
        body = [ln for ln in lines[a:b] if not prompt_re.match(ln)]
        chunks.append("\n".join(body).strip("\n") + ("\n" if body else ""))
    return chunks


def run_ssh_commands(host, port, username, password, commands, host_key="", tofu=False,
                     timeout=DEFAULT_TIMEOUT_S, os_family="exos"):
    """Run allow-listed `commands` ([{command_id, args}]) on `host` and return

        {"ok": true, "os_family", "host", "port", "mode": "exec"|"interactive",
         "results": [{command_id, args, command, output, exit_code, elapsed_ms
                      [, cli_error]}],
         "host_key": "<type> <base64>", "elapsed_ms"}

    or {"ok": false, "error", "stage": keyscan|connect|auth|command, ...}.
    One ssh session for a single command (exec mode, falling back to an
    interactive stdin session when the switch does not honour exec), one
    interactive session for several commands (per-session fallback when the
    output cannot be split). `cli_error` is present for families whose
    profile defines CLI error lines: the error line the switch printed for
    that command ("% Invalid input detected at '^' marker."), else ""."""
    started = time.monotonic()
    try:
        host = _check_host(host)
        port = _check_port(port)
        username = _check_username(username)
        built = build_commands(os_family, commands)
        profile = family_profile(os_family)
    except SwitchCommandError as exc:
        return {"ok": False, "error": str(exc), "stage": "command"}
    try:
        timeout = float(timeout or DEFAULT_TIMEOUT_S)
    except (TypeError, ValueError):
        timeout = float(DEFAULT_TIMEOUT_S)
    timeout = max(1.0, timeout)
    if not isinstance(password, str):
        return {"ok": False, "error": "password missing", "stage": "auth"}
    # An empty password is legitimate: EXOS's built-in read-only `user`
    # account ships without one, and the lab runs it that way.

    binary = shutil.which(SSH_BIN)
    key = normalise_host_key(host_key)
    if not key:
        if host_key and not tofu:
            return {"ok": False, "error": "malformed host_key (expected '<type> <base64>')",
                    "stage": "connect"}
        if not tofu:
            return {"ok": False, "stage": "connect",
                    "error": "no pinned host_key for this switch and TOFU not allowed"}
        if profile["host_key_probe"] == "ssh":
            if not binary:
                return {"ok": False, "error": "ssh client not found on this machine",
                        "stage": "connect"}
            extra, error = family_ssh_options(binary, profile)
            if error:
                return {"ok": False, "error": error, "stage": "connect"}

            def learn():
                return ssh_probe_host_key(binary, host, port, username, min(timeout, 15),
                                          extra, profile)
        else:
            def learn():
                return keyscan(host, port, min(timeout, 15))
        # Key discovery fails now and then when many switches are scanned at
        # once (the switch's SSH session limit); one retry after a pause
        # cleared every such miss seen on the lab (2026-10-28). Failures a
        # retry cannot fix (key too small, no common algorithm) are final.
        try:
            key = learn()
        except _PermanentHostKeyError as exc:
            return {"ok": False, "error": str(exc), "stage": "keyscan"}
        except SwitchCommandError:
            time.sleep(2)
            try:
                key = learn()
            except SwitchCommandError as exc:
                return {"ok": False, "error": str(exc), "stage": "keyscan"}

    if not binary:
        return {"ok": False, "error": "ssh client not found on this machine", "stage": "connect",
                "host_key": key}
    extra_opts, error = family_ssh_options(binary, profile)
    if error:
        return {"ok": False, "error": error, "stage": "connect", "host_key": key}

    deadline = started + timeout
    tmpdir = tempfile.mkdtemp(prefix="fea-switch-")
    try:
        os.chmod(tmpdir, 0o700)
        helper = _write_askpass_helper(tmpdir)
        known_hosts = os.path.join(tmpdir, "known_hosts")
        _write_private(known_hosts, _known_hosts_line(host, port, key))
        marker = os.path.join(tmpdir, "invoked")
        env = _child_env(helper, marker, password)
        base = dict(host=host, port=port, username=username, known_hosts=known_hosts,
                    timeout_s=min(timeout, 60), extra_opts=extra_opts,
                    log_level=profile["ssh_log_level"])
        prologue = list(profile["prologue"])
        epilogue = [profile["exit_command"]]
        error_re = profile.get("cli_error_re")

        def remaining():
            return deadline - time.monotonic()

        def fail(stage, error):
            return {"ok": False, "error": error, "stage": stage, "host_key": key,
                    "elapsed_ms": int((time.monotonic() - started) * 1000)}

        def connection_failure(code, err, timed_out):
            if timed_out:
                return fail("command", f"timed out after {int(timeout)}s")
            if code == 255:
                return fail(*_classify_ssh_failure(err, marker, profile))
            return None

        def result(cmd, output, code, ms):
            entry = dict(cmd, output=_trim(output, profile), exit_code=code, elapsed_ms=ms)
            if error_re is not None:
                m = error_re.search(entry["output"])
                entry["cli_error"] = m.group(0).strip() if m else ""
            return entry

        def interactive(cmds):
            """One pty session: prologue + commands + epilogue over stdin.
            (code, out, err, timed_out, elapsed_ms, inband_login)."""
            script = list(prologue) + [c["command"] for c in cmds] + list(epilogue)
            argv = _ssh_argv(binary, remote_command=None, force_tty=True, **base)
            t0 = time.monotonic()
            inband = False
            if profile.get("pace_input"):
                code, out, err, timed_out, inband = _run_child_paced(
                    argv, env, remaining(), script, profile)
            else:
                code, out, err, timed_out = _run_child(
                    argv, env, remaining(), "".join(c + "\n" for c in script))
            return code, out, err, timed_out, int((time.monotonic() - t0) * 1000), inband

        def inband_failure():
            return fail("auth", "the switch asked for a Username:/Password: inside the session "
                                "(line-password or in-band login); only SSH user authentication "
                                "is supported — configure the vty lines to authenticate the SSH "
                                "user (e.g. `login local` / AAA)")

        results = []
        mode = "exec"
        if len(built) == 1:
            cmd = built[0]
            argv = _ssh_argv(binary, remote_command=cmd["command"], **base)
            share = profile.get("exec_share")
            budget = remaining() if share is None else min(remaining(), max(1.0, timeout * share))
            t0 = time.monotonic()
            code, out, err, timed_out = _run_child(argv, env, budget)
            # A family with an exec share retries interactively after an exec
            # timeout (e.g. a pager waiting for a key) instead of failing.
            failure = None if (timed_out and share is not None) else \
                connection_failure(code, err, timed_out)
            if failure:
                return failure
            if not timed_out and not _looks_invalid(out, profile):
                results.append(result(cmd, out, code, int((time.monotonic() - t0) * 1000)))
            # else: the switch did not honour exec — fall through to interactive

        if not results:
            mode = "interactive"
            if remaining() <= 0:
                return fail("command", f"timed out after {int(timeout)}s")
            code, out, err, timed_out, ms, inband = interactive(built)
            if inband:
                return inband_failure()
            failure = connection_failure(code, err, timed_out)
            if failure:
                return failure
            chunks = _split_interactive(out, prologue, built, epilogue, profile)
            if chunks is None and len(built) == 1:
                chunks = [out]
            if chunks is not None:
                per = max(1, ms // len(built))
                for cmd, chunk in zip(built, chunks):
                    results.append(result(cmd, chunk, code, per))
            else:
                # Cannot attribute output to commands → one session per command.
                for cmd in built:
                    if remaining() <= 0:
                        return fail("command", f"timed out after {int(timeout)}s")
                    code, out, err, timed_out, ms, inband = interactive([cmd])
                    if inband:
                        return inband_failure()
                    failure = connection_failure(code, err, timed_out)
                    if failure:
                        return failure
                    one = _split_interactive(out, prologue, [cmd], epilogue, profile)
                    results.append(result(cmd, one[0] if one else out, code, ms))
        return {"ok": True, "os_family": os_family, "host": host, "port": port, "mode": mode,
                "results": results, "host_key": key,
                "elapsed_ms": int((time.monotonic() - started) * 1000)}
    finally:
        password = None
        env = None
        shutil.rmtree(tmpdir, ignore_errors=True)


# ── Port actions (WRITE path) ────────────────────────────────────────────
#
# Hard rules (docs/Switches-PortActions.md, each pinned by a test):
#   * exactly ONE interactive session per call, and NO re-execution of any
#     kind — no exec attempt, no interactive fallback, no timeout retry, no
#     per-command re-send, no TOFU (a pinned host key is required);
#   * paced: a line is written only once the prompt of the mode it needs is
#     showing — never type-ahead, never an idle fallback;
#   * stop at the first CLI error on a config / save line: nothing more is
#     sent except leaving config mode (`config_exit`) and the exit command;
#   * an unprivileged login ("user" prompt) is refused before anything is sent;
#   * only the profile's allow-listed questions are answered, and only on a
#     save step (plus the profile's exit answer, "n" on EXOS) — a credential
#     prompt inside the session is refused;
#   * a transport failure after a config line was written reports
#     state "unknown" with exactly what was sent.

def family_action_profile(os_family):
    """The profile of a family that supports port actions, or SwitchCommandError."""
    profile = family_profile(os_family)
    if str(os_family) not in SWITCH_ACTION_COMMANDS or not profile.get("action_prompts"):
        raise SwitchCommandError(f"no port actions for os_family {os_family!r}")
    return profile


def build_action_steps(os_family, steps):
    """Validate an action's `steps` ([{command_id, args}]) against
    SWITCH_ACTION_COMMANDS — before any secret is redeemed or any
    connection opened. Every argument is matched with `re.fullmatch` on the
    value as given (never stripped). A save step must be the only step.
    Returns [{"command_id", "args", "command", "kind", "mode"}] or raises
    SwitchCommandError."""
    family_action_profile(os_family)
    table = SWITCH_ACTION_COMMANDS[str(os_family)]
    if not isinstance(steps, (list, tuple)) or not steps:
        raise SwitchCommandError("steps must be a non-empty list of {command_id, args}")
    if len(steps) > MAX_ACTION_STEPS:
        raise SwitchCommandError(f"too many steps ({len(steps)} > {MAX_ACTION_STEPS})")
    out = []
    for item in steps:
        if not isinstance(item, dict):
            raise SwitchCommandError("each step must be an object {command_id, args}")
        cid = str(item.get("command_id") or "")
        entry = table.get(cid)
        if entry is None:
            raise SwitchCommandError(f"unknown action command_id {cid!r} for {os_family}")
        template, spec, kind, mode = entry
        args = item.get("args") or {}
        if not isinstance(args, dict):
            raise SwitchCommandError(f"args of {cid} must be an object")
        extra = sorted(set(args) - set(spec))
        if extra:
            raise SwitchCommandError(f"unexpected argument(s) for {cid}: {', '.join(extra)}")
        clean = {}
        for name, regex in spec.items():
            value = args.get(name)
            if value is None or isinstance(value, (dict, list, bool)):
                raise SwitchCommandError(f"{cid} needs argument {name!r}")
            value = str(value)
            if not re.fullmatch(regex, value):
                raise SwitchCommandError(f"invalid {name} {value!r} for {cid}")
            clean[name] = value
        out.append({"command_id": cid, "args": clean, "command": template.format(**clean),
                    "kind": kind, "mode": mode})
    kinds = [s["kind"] for s in out]
    if "save" in kinds and len(out) != 1:
        raise SwitchCommandError("a save step must be the only step of its session")
    if kinds.count("pause") > MAX_ACTION_PAUSES:
        raise SwitchCommandError(f"too many pauses (> {MAX_ACTION_PAUSES})")
    if not any(k in ("config", "save") for k in kinds):
        raise SwitchCommandError("an action session must contain a config or save step")
    return out


def _mode_ok(required, current):
    if required == "config_any":
        return current in ("config", "config_if")
    return required == current


def _run_action_session(argv, env, timeout_s, built, profile, pause_s=None):
    """ONE pty session, paced line by line. Returns a dict with `state`
    (completed | cli_error | failed | unknown), `stage`, `error`,
    `sent_config`, `lines` (aligned with `built`), `prologue`, `exit_code`,
    `stderr`."""
    pause_s = ACTION_PAUSE_S if pause_s is None else pause_s
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, start_new_session=True)
    buf = bytearray()
    err_chunks = []
    cond = threading.Condition()
    st = {"last": time.monotonic(), "eof": False}

    def pump(stream, is_out):
        while True:
            try:
                data = os.read(stream.fileno(), 4096)
            except OSError:
                data = b""
            with cond:
                if not data:
                    if is_out:
                        st["eof"] = True
                    cond.notify_all()
                    return
                if is_out:
                    buf.extend(data)
                    st["last"] = time.monotonic()
                else:
                    err_chunks.append(data)
                cond.notify_all()

    readers = [threading.Thread(target=pump, args=(proc.stdout, True), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, False), daemon=True)]
    for t in readers:
        t.start()

    deadline = time.monotonic() + max(1.0, float(timeout_s))
    prompts = profile["action_prompts"]
    order = [m for m in ("config_if", "config", "exec", "user") if m in prompts]
    login_re = profile.get("inband_login_re")
    answers = profile.get("action_answers") or {}
    error_re = profile["action_error_re"]
    quiet_s = ACTION_QUIET_S
    lines = [{"command_id": b["command_id"], "command": b["command"], "kind": b["kind"],
              "sent": False, "output": "", "error": ""} for b in built]
    res = {"state": "", "stage": "", "error": "", "sent_config": False, "lines": lines,
           "prologue": []}

    def text_since(offset):
        with cond:
            raw = bytes(buf[offset:])
        return _clean(_decode(raw), profile)

    def classify(text):
        tail = re.split(r"\n", text)[-1] if text else ""
        for mode in order:
            if prompts[mode].match(tail):
                return ("prompt", mode)
        if login_re is not None and login_re.match(tail):
            return ("login", None)
        for name, (rx, _answer) in answers.items():
            if rx.search(tail):
                return ("answer", name)
        exit_answer = profile.get("exit_answer")
        if (exit_answer and exit_answer[0].search(tail)) or _ANY_QUESTION_RE.search(tail):
            return ("question", None)
        return None

    def wait_for(offset, until=None):
        """("prompt", mode) | ("login", None) | ("answer", name) |
        ("question", None) | ("eof", None) | ("timeout", None) — the first
        thing showing at the tail after `offset`, once output went quiet."""
        until = deadline if until is None else min(until, deadline)
        with cond:
            while True:
                now = time.monotonic()
                if now >= until:
                    return ("timeout", None)
                if len(buf) > offset:
                    c = classify(_clean(_decode(bytes(buf[max(offset, len(buf) - 2048):])), profile))
                    if c is not None:
                        quiet = now - st["last"]
                        if quiet >= quiet_s:
                            return c
                        cond.wait(min(quiet_s - quiet, max(0.01, until - now)))
                        continue
                if st["eof"] or proc.poll() is not None:
                    return ("eof", None)
                cond.wait(min(0.1, max(0.01, until - now)))

    def send(text):
        with cond:
            offset = len(buf)
        proc.stdin.write((text + "\n").encode("utf-8", "replace"))
        proc.stdin.flush()
        return offset

    def body(offset):
        """A line's output: what came after the write, minus the echoed
        command (first line) and the prompt / question that ended it."""
        parts = text_since(offset).split("\n")
        parts = parts[1:-1] if len(parts) >= 2 else []
        return "\n".join(parts).strip("\n")

    def stop(state, stage, error):
        res["state"], res["stage"], res["error"] = state, stage, error

    def nothing_or_unknown():
        return "unknown" if res["sent_config"] else "failed"

    current = None
    try:
        first = wait_for(0)
        if first[0] == "prompt" and first[1] == "user":
            stop("failed", "privilege", "the credential logged in WITHOUT the privileges port actions "
                 "need (unprivileged prompt) — nothing was sent. Use a privileged credential "
                 "(IOS: privilege 15, prompt '#'; EXOS: an admin account)")
        elif first[0] == "login":
            stop("failed", "auth", "the switch asked for a Username:/Password: inside the session — "
                 "refused; nothing was sent")
        elif first[0] != "prompt" or first[1] != "exec":
            stop("failed", "connect", f"no privileged prompt after login ({first[0]}) — nothing was sent")
        else:
            current = "exec"
        if not res["state"]:
            for line in profile["prologue"]:
                off = send(line)
                r = wait_for(off)
                res["prologue"].append({"command": line, "output": body(off) if r[0] == "prompt" else ""})
                if r[0] != "prompt" or r[1] != "exec":
                    stop("failed", "session", f"no prompt after {line!r} ({r[0]}) — nothing was changed")
                    break
        if not res["state"]:
            for i, b in enumerate(built):
                rec = lines[i]
                if b["kind"] == "pause":
                    end = time.monotonic() + pause_s
                    if end >= deadline - 5:
                        stop(nothing_or_unknown(), "session", "no time left for the pause")
                        break
                    while time.monotonic() < end:
                        time.sleep(min(0.25, max(0.01, end - time.monotonic())))
                    rec["sent"] = True
                    rec["output"] = f"(waited {pause_s}s)"
                    continue
                if not _mode_ok(b["mode"], current):
                    stop(nothing_or_unknown(), "session",
                         f"the switch is in mode {current!r} before {b['command']!r} "
                         f"(needs {b['mode']!r}) — stopped")
                    break
                off = send(b["command"])
                rec["sent"] = True
                if b["kind"] in ("config", "save"):
                    res["sent_config"] = True
                r = wait_for(off)
                answered = False
                while r[0] == "answer" and b["kind"] == "save" and not answered:
                    answer = answers[r[1]][1]
                    rec.setdefault("answers", []).append(answer)
                    with cond:
                        mark = len(buf)
                    proc.stdin.write((answer + "\n").encode())
                    proc.stdin.flush()
                    answered = True
                    r = wait_for(mark)
                if r[0] in ("answer", "question"):
                    rec["output"] = text_since(off)[-2000:]
                    stop("unknown", "session", f"the switch asked an unexpected question after "
                         f"{b['command']!r} — not answered, session closed")
                    break
                if r[0] == "login":
                    stop(nothing_or_unknown(), "auth", "the switch asked for credentials inside the "
                         "session — refused")
                    break
                if r[0] != "prompt":
                    rec["output"] = text_since(off)[-2000:]
                    stop(nothing_or_unknown(), "session",
                         f"connection lost / no prompt after {b['command']!r} ({r[0]})")
                    break
                rec["output"] = _trim(body(off))
                current = r[1]
                m = error_re.search(rec["output"])
                if m:
                    rec["error"] = m.group(0).strip()
                    if b["kind"] in ("config", "save"):
                        stop("cli_error", "command", f"the switch refused {b['command']!r}: {rec['error']}")
                        break
                if current == "user":
                    stop(nothing_or_unknown(), "privilege", "the session lost its privileges")
                    break
        if not res["state"]:
            res["state"] = "completed"
        # Leave cleanly: config mode first (after an error), then exit. Only
        # when the session is still at a prompt — never type into a question.
        if current is not None and res["state"] in ("completed", "cli_error") \
                and proc.poll() is None:
            if current in ("config", "config_if") and profile.get("config_exit"):
                off = send(profile["config_exit"])
                r = wait_for(off, time.monotonic() + 10)
                res["config_exit"] = r[0] == "prompt"
            off = send(profile["exit_command"])
            r = wait_for(off, time.monotonic() + 5)
            exit_answer = profile.get("exit_answer")
            if r[0] in ("question", "answer") and exit_answer and exit_answer[0].search(
                    text_since(off).split("\n")[-1]):
                proc.stdin.write((exit_answer[1] + "\n").encode())
                proc.stdin.flush()
                res["exit_answer"] = exit_answer[1]
    except (BrokenPipeError, OSError) as exc:
        if not res["state"]:
            stop(nothing_or_unknown(), "session", f"connection lost: {exc.__class__.__name__}")
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=max(0.5, min(5.0, deadline - time.monotonic())))
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is None:
            proc.kill()
        for t in readers:
            t.join(timeout=5)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
    res["exit_code"] = proc.returncode
    res["stderr"] = _decode(b"".join(err_chunks))
    return res


def run_ssh_action(host, port, username, password, steps, host_key="",
                   timeout=DEFAULT_ACTION_TIMEOUT_S, os_family="exos", pause_s=None):
    """Run ONE port action — allow-listed `steps` ([{command_id, args}] of
    SWITCH_ACTION_COMMANDS) in ONE interactive session — and return

        {"ok": state == "completed", "state": "completed" | "cli_error" |
         "failed" | "unknown", "stage", "error", "os_family", "host", "port",
         "sent_config": bool,
         "lines": [{command_id, command, kind, sent, output, error}],
         "host_key", "elapsed_ms"}

    state "failed" = nothing that changes the switch was sent; "cli_error"
    = the switch refused the line marked `error` (earlier lines were
    applied, later ones not sent); "unknown" = the connection broke after a
    config line was sent — the outcome must be checked on the switch.
    Never retried, never re-sent, never TOFU."""
    started = time.monotonic()

    def refused(stage, error):
        return {"ok": False, "state": "failed", "stage": stage, "error": error,
                "os_family": os_family, "host": str(host or ""), "port": port, "sent_config": False,
                "lines": [], "host_key": "", "elapsed_ms": int((time.monotonic() - started) * 1000)}

    try:
        host = _check_host(host)
        port = _check_port(port)
        username = _check_username(username)
        built = build_action_steps(os_family, steps)
        profile = family_action_profile(os_family)
    except SwitchCommandError as exc:
        return refused("command", str(exc))
    try:
        timeout = max(5.0, float(timeout or DEFAULT_ACTION_TIMEOUT_S))
    except (TypeError, ValueError):
        timeout = float(DEFAULT_ACTION_TIMEOUT_S)
    if not isinstance(password, str):
        return refused("auth", "password missing")
    key = normalise_host_key(host_key)
    if not key:
        return refused("connect", "port actions need a pinned host key — they never trust on "
                                  "first use")
    binary = shutil.which(SSH_BIN)
    if not binary:
        return refused("connect", "ssh client not found on this machine")
    extra_opts, error = family_ssh_options(binary, profile)
    if error:
        return refused("connect", error)

    tmpdir = tempfile.mkdtemp(prefix="fea-switch-")
    try:
        os.chmod(tmpdir, 0o700)
        helper = _write_askpass_helper(tmpdir)
        known_hosts = os.path.join(tmpdir, "known_hosts")
        _write_private(known_hosts, _known_hosts_line(host, port, key))
        marker = os.path.join(tmpdir, "invoked")
        env = _child_env(helper, marker, password)
        argv = _ssh_argv(binary, host, port, username, known_hosts, min(timeout, 60),
                         remote_command=None, force_tty=True, extra_opts=extra_opts,
                         log_level=profile["ssh_log_level"])
        session = _run_action_session(argv, env, timeout, built, profile, pause_s=pause_s)
        state, stage, error = session["state"], session["stage"], session["error"]
        if state == "failed" and not session["sent_config"] and session.get("exit_code") == 255 \
                and stage == "connect":
            stage, error = _classify_ssh_failure(session.get("stderr"), marker, profile)
            error += " — nothing was sent"
        out = {"ok": state == "completed", "state": state, "stage": stage, "error": error,
               "os_family": os_family, "host": host, "port": port,
               "sent_config": bool(session["sent_config"]), "lines": session["lines"],
               "host_key": key, "elapsed_ms": int((time.monotonic() - started) * 1000)}
        if session.get("exit_answer"):
            out["exit_answer"] = session["exit_answer"]
        return out
    finally:
        password = None
        env = None
        shutil.rmtree(tmpdir, ignore_errors=True)
# === END embedded shared/switch_ssh_runner.py ===


NETSIGHT_QUERIES = ("connect", "devices", "device", "ports", "vlans")
SECRET_REDEEM_TIMEOUT = 15


def _redeem_secret(agent, ref):
    """GET /agent/secret?ref= with the agent's own key + device. Returns
    (secret, "") or (None, reason). Never logs the ref or the secret."""
    if not isinstance(ref, str) or not ref:
        return None, "secret_ref missing"
    try:
        resp = agent.session.get(agent.server + "/agent/secret", params={"ref": ref},
                                 headers=agent._headers(), timeout=SECRET_REDEEM_TIMEOUT)
    except (OSError, ValueError) as exc:
        return None, f"secret ref redeem failed: {exc.__class__.__name__}"
    if resp.status_code != 200:
        return None, f"secret ref refused (HTTP {resp.status_code})"
    try:
        secret = (resp.json() or {}).get("secret")
    except (ValueError, AttributeError):
        secret = None
    if secret is None:
        return None, "secret ref refused (empty reply)"
    return str(secret), ""   # "" is a valid secret (password-less read-only switch accounts)


@register_executor("netsight-query")
def exec_netsight_query(task, ctx):
    """{"host","port","cert_sha256","client_id","secret_ref","query","args":{ip},"timeout"}
    → {"ok": true, "content": <JSON rows>, "query", "elapsed_ms"}."""
    q = task.get("query")
    if q not in NETSIGHT_QUERIES:
        return {"ok": False, "error": f"query not allowed: {q!r} "
                                      f"(allowed: {', '.join(NETSIGHT_QUERIES)})"}
    host = str(task.get("host") or "").strip()
    if not host:
        return {"ok": False, "error": "host required", "query": q}
    pin = normalise_fingerprint(task.get("cert_sha256"))
    if not pin:
        return {"ok": False, "error": "pinned fingerprint required (cert_sha256)", "query": q}
    args = task.get("args") if isinstance(task.get("args"), dict) else {}
    ip = args.get("ip")
    if q in ("device", "ports", "vlans") and not ip:
        return {"ok": False, "error": f"query {q!r} needs args.ip", "query": q}
    port = task.get("port") or 8443
    timeout = float(task.get("timeout") or 30)
    ctx.partial(f"netsight-query {q} → {host}:{port}\n")

    secret, reason = _redeem_secret(ctx.agent, task.get("secret_ref"))
    if secret is None:
        return {"ok": False, "error": reason, "query": q}
    try:
        client = NetSightClient(host, task.get("client_id") or "", secret, port=port,
                                cert_sha256=pin, timeout=timeout)
    finally:
        secret = None   # the client holds it; nothing else should
    started = time.monotonic()
    try:
        if q == "connect":
            data = client.connect_check()
        elif q == "devices":
            data = client.devices()
        elif q == "device":
            data = client.device(ip)
        elif q == "ports":
            sys_name, ports = client.ports(ip)
            data = {"sysName": sys_name, "ports": ports}
        else:
            data = client.vlans(ip)
    except NetSightError as exc:
        return {"ok": False, "error": str(exc)[:500], "query": q}
    return {"ok": True, "content": json.dumps(data), "query": q,
            "elapsed_ms": int((time.monotonic() - started) * 1000)}


SWITCH_QUERY_MAX_COMMANDS = 20


@register_executor("switch-query")
def exec_switch_query(task, ctx):
    """{"host","port","username","os_family","host_key","tofu",
        "commands":[{"command_id","args"}],"secret_ref","timeout"}
    → {"ok", "content": <JSON of run_ssh_commands()>, "data": {"stage"|"mode"}}.
    Everything is validated BEFORE the secret ref is redeemed, so a malformed
    task never burns the one-shot password."""
    os_family = str(task.get("os_family") or "")
    commands = task.get("commands")
    if commands is None and task.get("command_id"):
        commands = [{"command_id": task.get("command_id"), "args": task.get("args") or {}}]
    try:
        host = _check_host(task.get("host"))
        port = _check_port(task.get("port"))
        username = _check_username(task.get("username"))
        built = build_commands(os_family, commands)
    except SwitchCommandError as exc:
        return {"ok": False, "error": str(exc), "data": {"stage": "command"}}
    if len(built) > SWITCH_QUERY_MAX_COMMANDS:
        return {"ok": False, "data": {"stage": "command"},
                "error": f"too many commands ({len(built)} > {SWITCH_QUERY_MAX_COMMANDS})"}
    host_key = normalise_host_key(task.get("host_key"))
    tofu = task.get("tofu") is True
    if not host_key and not tofu:
        return {"ok": False, "data": {"stage": "connect"},
                "error": "no pinned host_key for this switch and TOFU not allowed"}
    try:
        timeout = float(task.get("timeout") or DEFAULT_TIMEOUT_S)
    except (TypeError, ValueError):
        timeout = float(DEFAULT_TIMEOUT_S)
    ctx.partial(f"switch-query {os_family} {len(built)} cmd(s) → {username}@{host}:{port}\n")

    secret, reason = _redeem_secret(ctx.agent, task.get("secret_ref"))
    if secret is None:
        return {"ok": False, "error": reason, "data": {"stage": "redeem"}}
    try:
        result = run_ssh_commands(host, port, username, secret, commands,
                                  host_key=host_key, tofu=tofu, timeout=timeout,
                                  os_family=os_family)
    finally:
        secret = None   # the runner passed it to the child env and dropped it
    out = {"ok": bool(result.get("ok")), "content": json.dumps(result)}
    if out["ok"]:
        out["data"] = {"mode": result.get("mode"), "commands": len(result.get("results") or [])}
    else:
        out["error"] = str(result.get("error") or "switch query failed")[:500]
        out["data"] = {"stage": result.get("stage") or "command"}
    return out


@register_executor("switch-action")
def exec_switch_action(task, ctx):
    """{"host","port","username","os_family","host_key","steps":[{"command_id","args"}],
        "secret_ref","timeout"} → {"ok", "content": <JSON of run_ssh_action()>,
    "data": {"state", "stage"}}. Everything is validated BEFORE the secret
    ref is redeemed; a missing host key is refused (actions never TOFU, the
    task's `tofu` key is ignored). The runner sends each step once — this
    executor never retries."""
    os_family = str(task.get("os_family") or "")
    try:
        host = _check_host(task.get("host"))
        port = _check_port(task.get("port"))
        username = _check_username(task.get("username"))
        built = build_action_steps(os_family, task.get("steps"))
    except SwitchCommandError as exc:
        return {"ok": False, "error": str(exc), "data": {"stage": "command", "state": "failed"},
                "content": json.dumps({"ok": False, "state": "failed", "stage": "command",
                                       "error": str(exc), "sent_config": False, "lines": []})}
    host_key = normalise_host_key(task.get("host_key"))
    if not host_key:
        error = "port actions need a pinned host key — they never trust on first use"
        return {"ok": False, "error": error, "data": {"stage": "connect", "state": "failed"},
                "content": json.dumps({"ok": False, "state": "failed", "stage": "connect",
                                       "error": error, "sent_config": False, "lines": []})}
    try:
        timeout = float(task.get("timeout") or DEFAULT_ACTION_TIMEOUT_S)
    except (TypeError, ValueError):
        timeout = float(DEFAULT_ACTION_TIMEOUT_S)
    ctx.partial(f"switch-action {os_family} {len(built)} step(s) → {username}@{host}:{port}\n")

    secret, reason = _redeem_secret(ctx.agent, task.get("secret_ref"))
    if secret is None:
        return {"ok": False, "error": reason, "data": {"stage": "redeem", "state": "failed"},
                "content": json.dumps({"ok": False, "state": "failed", "stage": "redeem",
                                       "error": reason, "sent_config": False, "lines": []})}
    try:
        result = run_ssh_action(host, port, username, secret, task.get("steps"),
                                host_key=host_key, timeout=timeout, os_family=os_family)
    finally:
        secret = None
    out = {"ok": bool(result.get("ok")), "content": json.dumps(result),
           "data": {"state": result.get("state"), "stage": result.get("stage") or ""}}
    if not out["ok"]:
        out["error"] = str(result.get("error") or "switch action failed")[:500]
    return out


def load_extra_executors(spec: str):
    """AGENT_EXECUTORS="pkg.module" imports it (its decorators register) or
    "pkg.module:setup" also calls setup(register_executor)."""
    if not spec:
        return
    mod_name, _, fn_name = spec.partition(":")
    sys.path.insert(0, os.path.dirname(SCRIPT_PATH))
    mod = importlib.import_module(mod_name)
    if fn_name:
        getattr(mod, fn_name)(register_executor)
    LOG.info("executors: %s", ", ".join(sorted(EXECUTORS)))


# ===============================
# 🤖 THE AGENT
# ===============================

class Agent:
    """One agent process. Every I/O seam is injectable for tests:
    `session` (HttpSession-like), `runner` (subprocess.run-like), `sleep`,
    `clock`, `execv`."""

    def __init__(self, server_url, key, name=None, *, device="", session=None, runner=None,
                 sleep=time.sleep, clock=time.monotonic, script_path=None,
                 script_version=None, autoupdate=None, execv=None, heartbeat_every=None,
                 poll_wait=None):
        self.server = (server_url or "").rstrip("/")
        self.key = key or ""
        self.device = device or ""
        self.name = name or _slug(socket.gethostname().split(".")[0])
        self.session = session or HttpSession()
        self.runner = runner or subprocess.run
        self.sleep, self.clock = sleep, clock
        hb = (clamp_num(heartbeat_every, *HEARTBEAT_RANGE) if heartbeat_every is not None
              else env_num("AGENT_HEARTBEAT_EVERY", *HEARTBEAT_RANGE))
        self._heartbeat_pinned = hb is not None
        self.heartbeat_every = hb if hb is not None else HEARTBEAT_EVERY
        pw = (clamp_num(poll_wait, 0, POLL_WAIT_RANGE[1]) if poll_wait is not None
              else env_num("AGENT_POLL_WAIT", *POLL_WAIT_RANGE))
        self._poll_pinned = pw is not None
        self.poll_wait = pw if pw is not None else POLL_WAIT
        env_pinned, env_value = env_bool("AGENT_AUTOUPDATE")
        if autoupdate is not None:
            self.autoupdate, self._autoupdate_pinned = bool(autoupdate), True
        elif env_pinned:
            self.autoupdate, self._autoupdate_pinned = env_value, True
        else:
            self.autoupdate, self._autoupdate_pinned = True, False
        self.script_path = script_path or SCRIPT_PATH
        self.script_version = script_version if script_version is not None else SCRIPT_VERSION
        self.execv = execv or os.execv
        self.once = False
        self.pending_update = None
        self._last_update_attempt = None
        self._update_lock = threading.Lock()
        self.current_task = None
        self.stop = threading.Event()
        self.backoff = Backoff()
        self.registered = False

    # --- server I/O -----------------------------------------------------
    def _headers(self) -> dict:
        headers = {KEY_HEADER: self.key, "Content-Type": "application/json"}
        if self.device:
            headers[DEVICE_HEADER] = self.device
        return headers

    def _check(self, resp):
        if resp.status_code == 401:
            raise AuthError("server rejected the agent key (401): revoked or wrong key")
        if resp.status_code == 403:
            try:
                reason = (resp.json() or {}).get("error") or ""
            except (ValueError, AttributeError):
                reason = ""
            raise DeviceError("server refused this machine (403): "
                              + (reason or "the agent is bound to another device"))
        if resp.status_code >= 500:
            raise ServerError(f"server answered {resp.status_code}")
        return resp

    def _post(self, path, body, timeout=30):
        resp = self.session.post(self.server + path, json_body=body, headers=self._headers(),
                                 timeout=timeout)
        return self._check(resp)

    def info(self, full=True) -> dict:
        info = {"capabilities": capabilities(), "script_version": self.script_version,
                "free_memory_gb": free_memory_gb(), "load1": load1(),
                "busy": self.current_task is not None}
        if full:
            info.update(machine_info())
        return info

    def register(self) -> dict:
        resp = self._post("/agent/register", self.info(full=True))
        if resp.status_code != 200:
            raise ServerError(f"register answered {resp.status_code}")
        LOG.info("registered with %s as %s", self.server, self.name)
        body = resp.json()
        self.registered = True
        self.note_server_reply(body)
        return body

    def register_with_backoff(self) -> bool:
        while not self.stop.is_set():
            try:
                self.register()
                self.backoff.reset()
                return True
            except AuthError as exc:
                LOG.error("%s", exc)
                self.sleep(BACKOFF_MAX)
            except (OSError, ServerError, ValueError) as exc:
                delay = self.backoff.next()
                LOG.warning("register failed (%s); retrying in %.0fs", exc, delay)
                self.sleep(delay)
        return False

    def send_heartbeat(self):
        """Best effort. When the server holds no registration (it restarted),
        presence.registered is False and the agent registers again."""
        try:
            resp = self._post("/agent/heartbeat", self.info(full=False), timeout=15)
        except Exception as exc:  # noqa: BLE001 — heartbeats are best effort
            LOG.debug("heartbeat failed: %s", exc)
            return
        try:
            body = resp.json() if resp.status_code == 200 else None
        except Exception:  # noqa: BLE001
            body = None
        self.note_server_reply(body)
        presence = body.get("presence") if isinstance(body, dict) else None
        if isinstance(presence, dict) and presence.get("registered") is False:
            LOG.info("server has no registration for %s; re-registering", self.name)
            try:
                self.register()
            except Exception as exc:  # noqa: BLE001 — next heartbeat retries
                LOG.warning("re-register failed: %s", exc)

    def note_server_reply(self, body):
        """Adopts advertised defaults (unless pinned) and notes a pending
        script update when the server's version differs from ours."""
        if not isinstance(body, dict):
            return
        hb = clamp_num(body.get("heartbeat_every"), *HEARTBEAT_RANGE)
        if hb is not None and not self._heartbeat_pinned:
            self.heartbeat_every = hb
        pw = clamp_num(body.get("poll_wait"), *POLL_WAIT_RANGE)
        if pw is not None and not self._poll_pinned:
            self.poll_wait = pw
        adv = body.get("autoupdate")
        if isinstance(adv, bool) and not self._autoupdate_pinned:
            self.autoupdate = adv
        version = body.get("script_version")
        if not isinstance(version, str) or not re.fullmatch(r"[0-9a-f]{8,64}", version):
            return
        if version == self.script_version:
            self.pending_update = None
            return
        url = body.get("update_url")
        if not isinstance(url, str) or not url.startswith(self.server + "/"):
            url = self.server + "/agent/script"
        if not self.pending_update or self.pending_update.get("version") != version:
            LOG.info("server distributes agent script %s (running %s)", version, self.script_version)
        self.pending_update = {"version": version, "url": url}

    # --- self-update ----------------------------------------------------
    def maybe_self_update(self) -> bool:
        pending = self.pending_update
        if not pending or not self.autoupdate or self.once or self.current_task:
            return False
        now = self.clock()
        if self._last_update_attempt is not None and now - self._last_update_attempt < UPDATE_EVERY:
            return False
        if not self._update_lock.acquire(blocking=False):
            return False
        try:
            self._last_update_attempt = now
            version = self.self_update(pending["url"])
        finally:
            self._update_lock.release()
        if not version:
            return False
        self.restart()
        return True

    def self_update(self, url):
        """Downloads, verifies (header == sha256, compiles) and installs the
        new file atomically. Returns the version, or None (logged)."""
        new_path = self.script_path + ".new"
        try:
            resp = self.session.get(url, timeout=60)
            if resp.status_code != 200:
                raise ValueError(f"download answered {resp.status_code}")
            data = resp.content
            header = (resp.header(SCRIPT_VERSION_HEADER) or "").strip()
            got = hashlib.sha256(data).hexdigest()[:16]
            if not header or header != got:
                raise ValueError(f"version header {header or '(missing)'} != sha256 {got}")
            with open(new_path, "wb") as f:
                f.write(data)
            cfile = new_path + "c"
            try:
                py_compile.compile(new_path, cfile=cfile, doraise=True)
            finally:
                try:
                    os.remove(cfile)
                except OSError:
                    pass
            try:
                os.chmod(new_path, os.stat(self.script_path).st_mode & 0o7777)
            except OSError:
                pass
            os.replace(new_path, self.script_path)
        except Exception as exc:  # noqa: BLE001 — retried after UPDATE_EVERY
            LOG.warning("self-update failed (%s); retrying in %ds", exc, UPDATE_EVERY)
            try:
                os.remove(new_path)
            except OSError:
                pass
            return None
        LOG.info("updated to %s", got)
        self.script_version = got
        return got

    def restart(self):
        self.stop.set()
        for handler in logging.getLogger().handlers:
            try:
                handler.flush()
            except Exception:  # noqa: BLE001
                pass
        if os.environ.get(SUPERVISED_ENV) == "1":
            raise SystemExit(RESTART_EXIT)      # the supervisor starts the new file
        self.execv(sys.executable, [sys.executable, self.script_path, *sys.argv[1:]])

    # --- tasks ----------------------------------------------------------
    def heartbeat_loop(self):
        while not self.stop.wait(self.heartbeat_every):
            self.send_heartbeat()

    def poll_once(self, wait=None):
        """One long-poll. Returns the handled task id, or None when idle."""
        if wait is None:
            wait = self.poll_wait
        params = {"wait": wait}
        for key, val in (("load1", load1()), ("free_memory_gb", free_memory_gb())):
            if val is not None:
                params[key] = val
        resp = self.session.get(self.server + "/agent/poll", params=params,
                                headers=self._headers(), timeout=wait + 15)
        self._check(resp)
        if resp.status_code == 204:
            return None
        if resp.status_code != 200:
            raise ServerError(f"poll answered {resp.status_code}")
        try:
            task = resp.json()
        except ValueError:
            raise ServerError("poll answered non-JSON")
        if not isinstance(task, dict) or not task.get("task_id"):
            LOG.warning("ignoring malformed task: %r", task)
            return None
        self.handle_task(task)
        return task["task_id"]

    def handle_task(self, task: dict):
        task_id = task["task_id"]
        self.current_task = task_id
        started = self.clock()
        try:
            result = self.run_task(task)
            if not isinstance(result, dict):
                result = {"ok": False, "error": "executor returned no result dict"}
        except Exception as exc:  # noqa: BLE001 — a bad task must not kill the agent
            LOG.exception("task %s crashed", task_id)
            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        result["elapsed"] = round(self.clock() - started, 3)
        self.current_task = None
        self.post_result(task_id, result)

    def run_task(self, task: dict) -> dict:
        fn = EXECUTORS.get(task.get("type"))
        if fn is None:
            return {"ok": False, "error": f"unknown task type: {task.get('type')!r}"}
        return fn(task, TaskContext(self, task))

    def post_result(self, task_id, result):
        body = dict(result, task_id=task_id, partial=False)
        backoff = Backoff()
        for attempt in range(RESULT_RETRIES):
            try:
                resp = self._post("/agent/result", body)
                if resp.status_code != 200:
                    LOG.warning("result for %s refused: %s", task_id, resp.status_code)
                return
            except AuthError:
                raise
            except (OSError, ServerError) as exc:
                if attempt == RESULT_RETRIES - 1:
                    LOG.error("could not deliver result for %s: %s", task_id, exc)
                    return
                self.sleep(backoff.next())

    def post_partial(self, task_id, delta, reasoning=False):
        body = {"task_id": task_id, "partial": True, "delta": delta}
        if reasoning:
            body["reasoning"] = True
        try:
            self._post("/agent/result", body, timeout=15)
        except Exception as exc:  # noqa: BLE001 — losing a partial is cosmetic
            LOG.debug("partial for %s failed: %s", task_id, exc)

    # --- loops ----------------------------------------------------------
    def run_forever(self):
        if not self.register_with_backoff():
            return
        threading.Thread(target=self.heartbeat_loop, daemon=True, name="agent-heartbeat").start()
        while not self.stop.is_set():
            try:
                self.poll_once()
                self.backoff.reset()
                self.maybe_self_update()        # between tasks only
            except AuthError as exc:
                LOG.error("%s — retrying in %.0fs", exc, BACKOFF_MAX)
                self.sleep(BACKOFF_MAX)
            except (OSError, ServerError) as exc:
                delay = self.backoff.next()
                LOG.warning("poll failed (%s); retrying in %.0fs", exc, delay)
                self.sleep(delay)
            except Exception:  # noqa: BLE001 — the loop itself must never die
                LOG.exception("unexpected error in poll loop")
                self.sleep(self.backoff.next())

    def run_once(self, wait=None):
        """Register, poll once, run at most one task. Never self-updates."""
        self.once = True
        self.register()
        return self.poll_once(wait=wait)


# ===============================
# 🪟 ENV FILE · LOG FILE · SUPERVISOR
# ===============================

def load_env_file(path) -> int:
    """KEY=VALUE lines into os.environ; a variable already set wins. Lets a
    service definition that cannot source a shell file (Windows Task
    Scheduler) carry the settings. Accepts what install.sh writes too: an
    optional `export `, one pair of surrounding quotes."""
    count = 0
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if line.startswith("export "):
                line = line[7:].lstrip()
            key, sep, value = line.partition("=")
            key = key.strip()
            if not sep or line.startswith("#") or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                continue
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            os.environ.setdefault(key, value)
            count += 1
    return count


def setup_logging(verbose=False, log_file=None, max_bytes=5 * 2 ** 20, backups=3):
    """stderr, or a rotating file (a pythonw / service process has no stderr)."""
    level = logging.DEBUG if verbose else logging.INFO
    if log_file:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)
            handler = logging.handlers.RotatingFileHandler(
                log_file, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
            handler.setFormatter(logging.Formatter(LOG_FORMAT))
            root = logging.getLogger()
            root.setLevel(level)
            root.addHandler(handler)
            return
        except OSError as exc:
            print(f"cannot write the log file {log_file}: {exc}", file=sys.stderr)
    logging.basicConfig(level=level, format=LOG_FORMAT)


def should_supervise(once=False, enroll_only=False) -> bool:
    """On Windows os.execv does not replace the process: it starts a new one
    and the old one exits, so after a self-update the agent would no longer
    be the process Task Scheduler started (and would be started twice). There
    the started process only supervises: it runs the agent as a child and
    starts it again after an update (RESTART_EXIT) or a failure.
    AGENT_SUPERVISE=1/0 forces it on / off on any platform."""
    if once or enroll_only or os.environ.get(SUPERVISED_ENV) == "1":
        return False
    pinned, value = env_bool("AGENT_SUPERVISE")
    return value if pinned else sys.platform == "win32"


def _console_python() -> str:
    """python.exe next to pythonw.exe: the child needs a console (a hidden
    one) so that the programs IT starts (reg, ssh) do not each open a window."""
    exe = sys.executable
    if os.path.basename(exe).lower() == "pythonw.exe":
        sibling = os.path.join(os.path.dirname(exe), "python.exe")
        if os.path.isfile(sibling):
            return sibling
    return exe


def _spawn_child(cmd, env, flags) -> int:
    """Runs the child to its end. 0 when the supervisor itself was asked to
    stop (SIGTERM is passed on to the child; Ctrl+C reaches it directly):
    the child finishes its task and is not started again."""
    proc = subprocess.Popen(cmd, env=env, creationflags=flags)
    asked_to_stop = []

    def _forward(signum, frame):
        asked_to_stop.append(signum)
        proc.terminate()
    try:
        previous = signal.signal(signal.SIGTERM, _forward)
    except (ValueError, OSError):       # not the main thread
        previous = None
    try:
        while True:
            try:
                code = proc.wait()
                break
            except KeyboardInterrupt:
                asked_to_stop.append(signal.SIGINT)
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
    return 0 if asked_to_stop else code


def _drop_enrollment(argv, env):
    """A token is single-use: after the first start the key is stored."""
    env.pop("AGENT_ENROLL_TOKEN", None)
    out, skip = [], False
    for arg in argv:
        if skip:
            skip = False
        elif arg == "--enroll":
            skip = True
        elif not arg.startswith("--enroll="):
            out.append(arg)
    return out


def supervise(argv, spawn=None, sleep=None, max_starts=None) -> int:
    """Runs the agent as a child until it stops on its own (exit 0)."""
    spawn, sleep = spawn or _spawn_child, sleep or time.sleep
    env = dict(os.environ)
    env[SUPERVISED_ENV] = "1"
    argv = list(argv)
    flags = CREATE_NO_WINDOW if sys.platform == "win32" and sys.stderr is None else 0
    starts = 0
    while True:
        starts += 1
        LOG.info("supervisor: starting the agent (start %d)", starts)
        try:
            code = spawn([_console_python(), SCRIPT_PATH, *argv], env, flags)
        except OSError as exc:
            LOG.error("supervisor: cannot start the agent: %s", exc)
            code = 1
        if code == 0:
            LOG.info("supervisor: the agent stopped; exiting")
            return 0
        if starts == 1:
            argv = _drop_enrollment(argv, env)
        if max_starts is not None and starts >= max_starts:
            return code
        if code == RESTART_EXIT:
            LOG.info("supervisor: the agent updated itself; starting the new script")
        else:
            LOG.warning("supervisor: the agent exited with %s; starting it again in %ds",
                        code, SUPERVISE_DELAY)
            sleep(SUPERVISE_DELAY)


def _supervisor_log(log_file):
    """Its own file: two processes cannot rotate one log on Windows."""
    if not log_file:
        return None
    root, ext = os.path.splitext(log_file)
    return f"{root}-supervisor{ext or '.log'}"


# ===============================
# 🚪 ENTRY POINT
# ===============================

def main(argv=None, session=None, runner=None, configure_logging=True) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # --env-file first: the options below take their defaults from the environment.
    pre = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    pre.add_argument("--env-file")
    env_file = pre.parse_known_args(argv)[0].env_file
    if env_file:
        try:
            load_env_file(env_file)
        except OSError as exc:
            print(f"cannot read --env-file {env_file}: {exc}", file=sys.stderr)
            return 2
    parser = argparse.ArgumentParser(description="Outbound-only remote agent", allow_abbrev=False)
    parser.add_argument("--env-file", metavar="PATH",
                        help="KEY=VALUE settings (AGENT_SERVER_URL, AGENT_NAME, …); the "
                             "real environment wins")
    parser.add_argument("--log-file", metavar="PATH", default=os.environ.get("AGENT_LOG_FILE"),
                        help="log to this file (rotated) instead of stderr")
    parser.add_argument("--url", default=os.environ.get("AGENT_SERVER_URL"))
    parser.add_argument("--key", default=os.environ.get("AGENT_KEY"))
    parser.add_argument("--enroll", default=os.environ.get("AGENT_ENROLL_TOKEN"), metavar="TOKEN",
                        help="redeem a one-time enrollment token for this machine")
    parser.add_argument("--enroll-only", action="store_true",
                        help="with --enroll: store the key and exit (the installer's step)")
    parser.add_argument("--name", default=os.environ.get("AGENT_NAME"))
    parser.add_argument("--once", action="store_true",
                        help="register, poll once, run at most one task, exit")
    parser.add_argument("--wait", type=float, default=None, help="long-poll seconds (pins it)")
    parser.add_argument("--device-file", default=os.environ.get("AGENT_DEVICE_FILE")
                        or DEFAULT_DEVICE_FILE)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    # (an injected session = a test driving main() in-process: never supervise)
    supervising = session is None and should_supervise(args.once, args.enroll_only)
    if configure_logging:
        setup_logging(args.verbose, _supervisor_log(args.log_file) if supervising else args.log_file)
    if supervising:
        return supervise(argv)
    name = args.name or _slug(socket.gethostname().split(".")[0])
    if args.url and not args.key and not args.enroll:
        args.key = load_key(name, runner)
    if not args.url or not (args.key or args.enroll):
        print("AGENT_SERVER_URL and AGENT_KEY (or AGENT_ENROLL_TOKEN) are required", file=sys.stderr)
        return 2
    fingerprint, strength = device_identity()
    try:
        state = check_device_file(args.device_file, fingerprint)
    except DeviceError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    except OSError as exc:
        print(f"cannot record the device fingerprint at {args.device_file}: {exc}", file=sys.stderr)
        return 3
    LOG.info("device %s… (%s fingerprint, %s)", fingerprint[:12], strength, state)
    if strength == "weak":
        LOG.warning("no platform hardware id found; fingerprint falls back to MAC + hostname")
    if args.enroll:
        try:
            key = enroll(args.url, args.enroll, name, fingerprint, session=session)
        except AuthError as exc:
            print(str(exc), file=sys.stderr)
            return 4
        except (OSError, ValueError) as exc:
            print(f"server unreachable for enrollment: {exc}", file=sys.stderr)
            return 1
        where = save_key(name, key, runner)
        LOG.info("enrolled as %s; key stored in the %s", name, where)
        args.key = key
        if args.enroll_only:
            print(f"enrolled {name}: key stored in the {where}")
            return 0
    try:
        load_extra_executors(os.environ.get("AGENT_EXECUTORS") or "")
    except Exception as exc:  # noqa: BLE001
        print(f"cannot load AGENT_EXECUTORS: {exc}", file=sys.stderr)
        return 2
    agent = Agent(args.url, args.key, name, device=fingerprint, session=session, runner=runner,
                  poll_wait=args.wait)
    agent.once = bool(args.once)
    LOG.info("agent script %s (%s); executors: %s", agent.script_version, agent.script_path,
             ", ".join(sorted(EXECUTORS)))

    def _terminate(signum, frame):
        LOG.info("signal %s: finishing the current task, then stopping", signum)
        agent.stop.set()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _terminate)
        except (ValueError, OSError):   # not the main thread / unsupported
            pass

    if args.once:
        try:
            task_id = agent.run_once(wait=args.wait)
        except AuthError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        except (OSError, ServerError) as exc:
            print(f"server unreachable: {exc}", file=sys.stderr)
            return 1
        print(f"handled task {task_id}" if task_id else "no task")
        return 0
    agent.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
