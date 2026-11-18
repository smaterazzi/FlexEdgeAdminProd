"""
FlexEdgeAdmin — the ONE place that decides where persisted data lives.

Application Portal contract (spec v1.3.0 §4.3): everything the app stores
lives under one data root read from ``$DATA_DIR``. Standing rule: no new
hard-coded persisted path anywhere in ``webapp/``, ``shared/`` or ``cli/`` —
add a helper here and call it.

Layout
------
::

    $DATA_DIR                      default <repo>/data (image: /app/data)
    ├── config/                    = config_dir() — what used to be /config
    │   ├── flexedge.db            database
    │   ├── encryption.key         Fernet key (without it the DB is useless)
    │   ├── .tls_api_token / .dhcp_api_token
    │   ├── oui.json               MAC-vendor DB
    │   ├── logs/                  per-scan debug logs
    │   ├── sginfo/<id>/           sgInfo archives
    │   ├── imported-certs/        PFX-imported cert lineages
    │   ├── letsencrypt{,-work,-logs,-webroot}/   certbot state
    │   └── users.json / tenants.json             legacy JSON import (optional)
    ├── projects/                  migration projects
    └── agents/                    remote-agent registry + restart mirror

Precedence (every existing override keeps working and wins)
-----------------------------------------------------------
1. A specific env var for one location (``DATABASE_URL``,
   ``ENCRYPTION_KEY_FILE``, ``CERTBOT_CONFIG_DIR``, ``FEA_SCAN_LOG_DIR``,
   ``FEA_OUI_DB_PATH``, ``FLEXEDGE_SGINFO_DIR``, ``FEA_PFX_DIR``,
   ``FLEXEDGE_PROJECTS_DIR``, ``FLEXEDGE_AGENTS_DIR``, ``USERS_CONFIG``,
   ``TENANTS_CONFIG``, ...) — read by the module that owns the location,
   which falls back to the helper here.
2. ``$CONFIG_DIR`` for everything under ``config/``.
3. ``$DATA_DIR`` (``config/`` = ``$DATA_DIR/config``).
4. ``<repo>/data``.

Two back-compat rules
---------------------
* **Legacy dev checkout.** With neither ``DATA_DIR`` nor ``CONFIG_DIR`` set,
  if ``<repo>/config`` already holds ``flexedge.db`` / ``encryption.key`` and
  ``<repo>/data/config`` does not, ``config_dir()`` stays ``<repo>/config``
  (one INFO line). A fresh encryption key next to an existing database would
  make every stored API key unreadable, so the old location is never silently
  abandoned.
* **Stale container path.** Images before 1.0 mounted the config volume at
  ``/config`` and their ``.env`` templates spelled ``/config/...`` paths out.
  When such a value is still in the environment, ``$DATA_DIR`` is set and
  ``/config`` does not exist in the container (it is no longer mounted), the
  value is rewritten onto ``config_dir()`` (one WARNING line) — honouring it
  literally would write into the container's throw-away layer. When
  ``/config`` does exist the value is used as is.

``assert_data_layout()`` refuses to start when a database sits at the legacy
``/config`` mount but not in the resolved config dir — the volume was left at
the old mount point; creating a fresh, empty database (and key) beside it
would look like data loss.

Stdlib only; importable without Flask (CLI tools, tests, the image's init).
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

log = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parent.parent

DB_FILENAME = "flexedge.db"
KEY_FILENAME = "encryption.key"

# Where the config volume was mounted inside the container before the
# DATA_DIR layout (images built from the former docker/Dockerfile).
LEGACY_CONTAINER_CONFIG = Path("/config")

_said: set[str] = set()   # one log line per message, not one per call


def _say_once(level: int, key: str, msg: str, *args) -> None:
    if key in _said:
        return
    if not log.hasHandlers():
        # Logging not configured yet (module-level path constants resolve at
        # import time, before the app's basicConfig) — say it on a later call.
        return
    _said.add(key)
    log.log(level, msg, *args)


def _env(name: str) -> str | None:
    """The env var's value, or None when unset or blank."""
    value = os.environ.get(name, "").strip()
    return value or None


def _abs(value: str) -> Path:
    """An env-supplied path; a relative one is anchored at the repo root
    (gunicorn runs with --chdir webapp, so the CWD is not a stable base)."""
    p = Path(value).expanduser()
    return p if p.is_absolute() else REPO_ROOT / p


# ── Roots ────────────────────────────────────────────────────────────────

def data_dir() -> Path:
    """The data root: ``$DATA_DIR``, else ``<repo>/data``."""
    value = os.environ.get("DATA_DIR", "").strip()
    return _abs(value) if value else REPO_ROOT / "data"


def _has_store(d: Path) -> bool:
    return (d / DB_FILENAME).exists() or (d / KEY_FILENAME).exists()


def legacy_repo_config_dir() -> Path | None:
    """``<repo>/config`` when the legacy dev fallback applies, else None."""
    if _env("DATA_DIR") or _env("CONFIG_DIR"):
        return None
    legacy = REPO_ROOT / "config"
    new = REPO_ROOT / "data" / "config"
    if _has_store(legacy) and not _has_store(new):
        return legacy
    return None


def config_dir() -> Path:
    """Database, key, tokens, certbot state, ... — see the module docstring."""
    value = _env("CONFIG_DIR")
    if value:
        return Path(remap_legacy(str(_abs(value)), "CONFIG_DIR"))
    legacy = legacy_repo_config_dir()
    if legacy is not None:
        _say_once(logging.INFO, "legacy-repo-config",
                  "Using the legacy config directory %s (it holds the database / "
                  "encryption key; %s does not). Move it to data/config — or set "
                  "CONFIG_DIR — to adopt the DATA_DIR layout.",
                  legacy, REPO_ROOT / "data" / "config")
        return legacy
    return data_dir() / "config"


def remap_legacy(value: str, var: str = "") -> str:
    """Rewrite a stale ``/config/...`` container path onto ``config_dir()``.

    Only when ``$DATA_DIR`` is set (we are in the new image / layout) and
    ``/config`` does not exist; otherwise ``value`` is returned unchanged.
    """
    if not value or not _env("DATA_DIR"):
        return value
    legacy = str(LEGACY_CONTAINER_CONFIG)
    if value != legacy and not value.startswith(legacy + "/"):
        return value
    if LEGACY_CONTAINER_CONFIG.exists():
        return value
    if var == "CONFIG_DIR":
        target = data_dir() / "config"
    else:
        target = config_dir()
    rest = value[len(legacy):].lstrip("/")
    new = str(target / rest) if rest else str(target)
    _say_once(logging.WARNING, f"remap:{var}:{value}",
              "%s=%s points at the pre-DATA_DIR /config mount, which no longer "
              "exists in this container — using %s instead. Remove the variable "
              "(or update it) to silence this warning.", var or "path", value, new)
    return new


def env_path(var: str, default: Path | str) -> str:
    """``$var`` (stale ``/config`` paths remapped) or ``default``, as a str."""
    value = _env(var)
    if value:
        return remap_legacy(value, var)
    return str(default)


# ── Locations under config_dir() ─────────────────────────────────────────

def database_path() -> Path:
    return config_dir() / DB_FILENAME


def database_url() -> str:
    """``$DATABASE_URL`` (honoured; a stale ``/config`` sqlite path is
    remapped) or ``sqlite:///<config_dir>/flexedge.db``."""
    value = _env("DATABASE_URL")
    if value:
        prefix = "sqlite:///"
        if value.startswith(prefix):
            path = value[len(prefix):]
            mapped = remap_legacy(path, "DATABASE_URL")
            if mapped != path:
                return prefix + mapped
        return value
    return "sqlite:///" + str(database_path())


def sqlite_path(url: str) -> str | None:
    """The file path of a ``sqlite:///`` URL, or None for anything else."""
    prefix = "sqlite:///"
    if not url.startswith(prefix):
        return None
    path = url[len(prefix):].split("?", 1)[0]
    return path if path and path != ":memory:" else None


def encryption_key_file() -> str:
    return env_path("ENCRYPTION_KEY_FILE", config_dir() / KEY_FILENAME)


def tls_token_file(base: Path | str | None = None) -> Path:
    return Path(base or config_dir()) / ".tls_api_token"


def dhcp_token_file(base: Path | str | None = None) -> Path:
    return Path(base or config_dir()) / ".dhcp_api_token"


def users_config() -> str:
    return env_path("USERS_CONFIG", _json_config("users.json"))


def tenants_config() -> str:
    return env_path("TENANTS_CONFIG", _json_config("tenants.json"))


def _json_config(name: str) -> Path:
    """Legacy JSON config (read-only input): config_dir()/name, falling back
    to <repo>/config/name where standalone CLI users historically kept it."""
    primary = config_dir() / name
    if primary.exists():
        return primary
    legacy = REPO_ROOT / "config" / name
    return legacy if legacy.exists() else primary


def oui_db_file() -> Path:
    return config_dir() / "oui.json"


def scan_log_dir() -> Path:
    return config_dir() / "logs"


def sginfo_dir() -> str:
    return env_path("FLEXEDGE_SGINFO_DIR", config_dir() / "sginfo")


def pfx_dir() -> str:
    return env_path("FEA_PFX_DIR", config_dir() / "imported-certs")


def certbot_config_dir() -> str:
    return env_path("CERTBOT_CONFIG_DIR", config_dir() / "letsencrypt")


def certbot_work_dir() -> str:
    return env_path("CERTBOT_WORK_DIR", config_dir() / "letsencrypt-work")


def certbot_logs_dir() -> str:
    return env_path("CERTBOT_LOGS_DIR", config_dir() / "letsencrypt-logs")


def certbot_webroot() -> str:
    return env_path("CERTBOT_WEBROOT", config_dir() / "letsencrypt-webroot")


def certbot_live_dir() -> str:
    return env_path("CERTBOT_LIVE_DIR", Path(certbot_config_dir()) / "live")


# ── Locations under data_dir() ───────────────────────────────────────────

def projects_dir() -> Path:
    return Path(env_path("FLEXEDGE_PROJECTS_DIR", data_dir() / "projects"))


def agents_dir() -> Path:
    return Path(env_path("FLEXEDGE_AGENTS_DIR", data_dir() / "agents"))


# ── Boot-time checks ─────────────────────────────────────────────────────

class DataLayoutError(RuntimeError):
    """The data layout is inconsistent; starting would orphan existing data."""


def assert_data_layout(database_file: str | None = None) -> None:
    """Refuse to start beside an orphaned legacy ``/config`` database.

    Raises DataLayoutError when ``/config/flexedge.db`` exists, the resolved
    config dir is somewhere else and holds no database, and the database in
    use is not that legacy file either.
    """
    legacy_db = LEGACY_CONTAINER_CONFIG / DB_FILENAME
    if not legacy_db.is_file():
        return
    cfg = config_dir()
    try:
        if cfg.resolve() == LEGACY_CONTAINER_CONFIG.resolve():
            return
    except OSError:
        pass
    if (cfg / DB_FILENAME).exists():
        return
    if database_file:
        try:
            if Path(database_file).resolve() == legacy_db.resolve():
                # DATABASE_URL explicitly points at the legacy DB — the rest
                # of config/ (certbot, tokens, archives) would still move.
                pass
            elif Path(database_file).exists():
                return
        except OSError:
            pass
    raise DataLayoutError(
        f"Found a FlexEdgeAdmin database at {legacy_db} (the pre-DATA_DIR "
        f"volume mount) but none in the config directory {cfg}. Refusing to "
        f"start: a fresh, empty database and encryption key would be created "
        f"next to the existing ones. Fix: mount that volume at {cfg} instead "
        f"of {LEGACY_CONTAINER_CONFIG} (see docs/deployment-guide.md, "
        f"'Upgrading an existing deployment'), or set CONFIG_DIR="
        f"{LEGACY_CONTAINER_CONFIG} to keep the old layout."
    )


def ensure_layout() -> None:
    """Create the data root and the config dir (SQLite needs the directory
    of its file to exist). Never raises on an existing directory."""
    for d in (data_dir(), config_dir()):
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise DataLayoutError(
                f"Cannot create the data directory {d}: {exc}. Set DATA_DIR "
                f"(or CONFIG_DIR) to a writable location."
            ) from exc
