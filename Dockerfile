# FlexEdgeAdmin — the one image (web app + CLI + scripts).
#
# Application Portal compatible (spec v1.3.0): binds 0.0.0.0:$PORT (default
# 8088), runs as the non-root `appuser` (uid 10001), HEALTHCHECK on /health
# (identity slug `flexedge-admin`), every persisted file under
# $DATA_DIR=/app/data (shared/paths.py). No secret is baked in — Azure AD and
# Flask secrets arrive as runtime env vars.
#
# Build:  docker build -t flexedge-admin .
# Run:    docker run -e PORT=8088 -p 8088:8088 \
#           -v flexedge-config:/app/data/config flexedge-admin
#
# Compose files (docker/docker-compose*.yml) build from this file and run a
# one-shot `flexedge-init` service (same image, root) that chowns /app/data
# to 10001 — volumes written by the pre-non-root image are root-owned.

FROM python:3.12-slim

LABEL maintainer="Be TakeOff Sagl" \
      description="FlexEdgeAdmin — Forcepoint SMC Administration & Migration"

# curl — HEALTHCHECK. certbot — Let's Encrypt CRUD (all its dirs are
# redirected under $DATA_DIR/config, see webapp/letsencrypt_certbot.py).
# openssh-client — `ssh` / `ssh-keyscan` for the switch CLI runner
# (shared/switch_ssh_runner.py) when a switch is reachable from the server.
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    certbot \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Non-root runtime user (spec §4). Fixed uid/gid 10001 so volume ownership is
# predictable across rebuilds (the compose init service chowns to 10001).
RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app

# Install Python dependencies (layer cached)
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY shared/ ./shared/
COPY webapp/  ./webapp/
COPY cli/     ./cli/
COPY scripts/ ./scripts/
COPY agent/   ./agent/

# Optional: .version.json is stamped by pack-release.sh into FlexEdgeAdminProd
# and serves as the version source for Coolify/CI deploys that don't set
# FLEXEDGE_* build args. The [n] glob makes the COPY a no-op when it's missing.
COPY CHANGELOG.md ./CHANGELOG.md
COPY .version.jso[n] ./

# Ensure shared module is importable from everywhere. The code tree stays
# root-owned and read-only for appuser, so no bytecode is written next to it.
ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1

# ── Persistent data root (spec §4.3) ─────────────────────────────────────
# Everything the app stores lives under $DATA_DIR (shared/paths.py):
#   $DATA_DIR/config/    flexedge.db, encryption.key, webhook tokens, oui.json,
#                        scan logs, sginfo archives, PFX imports, certbot state
#                        (this is what was mounted at /config before)
#   $DATA_DIR/projects/  migration projects
#   $DATA_DIR/agents/    remote-agent registry + restart mirror
# Created and handed to appuser BEFORE `USER`, so a fresh volume mounted on
# any of them starts out writable. A volume carried over from the root-run
# image is fixed by the compose `flexedge-init` service.
ENV DATA_DIR=/app/data
RUN mkdir -p "$DATA_DIR/config" "$DATA_DIR/projects" "$DATA_DIR/agents" \
    && chown -R appuser:appuser "$DATA_DIR"

# ── Runtime configuration ────────────────────────────────────────────────
# All secrets are injected via environment variables or volume mounts.
# Never bake API keys or secrets into the image. Paths (DATABASE_URL,
# ENCRYPTION_KEY_FILE, ...) are no longer set here: they derive from
# DATA_DIR, and an explicit env var still overrides any of them.
ENV FLASK_SECRET_KEY=""
ENV AZURE_TENANT_ID=""
ENV AZURE_CLIENT_ID=""
ENV AZURE_CLIENT_SECRET=""
ENV FLASK_DEBUG=0
ENV APP_TITLE=FlexEdgeAdmin

# ── Build version (injected by build args from deploy.sh / Makefile) ─────
ARG FLEXEDGE_VERSION=dev
ARG FLEXEDGE_COMMIT=unknown
ARG FLEXEDGE_COMMIT_FULL=unknown
ARG FLEXEDGE_BUILD_DATE=unknown
ENV FLEXEDGE_VERSION=$FLEXEDGE_VERSION
ENV FLEXEDGE_COMMIT=$FLEXEDGE_COMMIT
ENV FLEXEDGE_COMMIT_FULL=$FLEXEDGE_COMMIT_FULL
ENV FLEXEDGE_BUILD_DATE=$FLEXEDGE_BUILD_DATE

USER appuser

# Default port; Coolify / compose may override $PORT at runtime. Keep in sync
# with restart.sh DEFAULT_PORT and the portal registration.
ENV PORT=8088
EXPOSE 8088

# Docker-native health check — Coolify honours it. Same /health the portal
# verifier uses (public; 200 only when the database answers).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://localhost:${PORT}/health" || exit 1

# Default: run the web app via gunicorn.
# Threaded workers (-k gthread) are required for flask-sock WebSocket terminals.
#
# --preload imports the app ONCE in the gunicorn master before forking workers.
# Without it, each worker independently runs init_database() → db.create_all()
# and they race on freshly-added tables (the loser crashes with "table already
# exists"). Preload also halves memory via copy-on-write fork semantics.
# CLI tools available via: docker compose exec flexedge-web python -m cli.connect --tenant prod
#
# --timeout 360: bumped from 120 (LE hygiene, 2026-05-29). Cover the
# worst-case synchronous certbot round-trips that hold a worker:
#   * first-time ACME account registration ([webapp/letsencrypt_certbot]
#     register_account, up to 300s)
#   * TLS deploy auto-push (engine SMC operations behind smc_global_lock,
#     ~30-60s per engine, can stack)
# The shorter 120s default would 504 the operator's request mid-LE-flow
# before certbot finishes. Operators on faster networks can reduce this
# back to 120 via compose override; the warning logs in
# letsencrypt_manager.account_view name the constraint.
# ONE worker, many threads (was `-w 2 --threads 8`; changed 2026-07-22).
# Several subsystems keep state in PROCESS-LOCAL memory and assume a single
# worker process:
#   * webapp/scan_jobs.py `_JOBS` — DHCP subnet scan + Engines scan tool
#     job registry. With 2 workers the POST that starts a scan registers
#     the job in worker A, but the redirect + every /scan/status poll
#     round-robins across workers; when a poll hits worker B the scan
#     reads as "not found" and the page bounces back to the scope summary.
#   * shared/smc_cache.py — process-local TTL cache + in-flight coalescing.
#   * the browser SSH terminal + Flask-Sock sessions.
# The SMC SDK session is a module-level singleton serialised process-wide
# by shared/smc_lock.py anyway, so a second worker bought little for this
# admin-scale tool while breaking the scan feature. `--threads 32` (was 16,
# raised 2026-10-21 for remote agents): every ONLINE remote agent parks one
# thread for up to poll_wait_max_s (20 s) in its /agent/poll long-poll, so
# the 16-socket terminal budget needs headroom on top. The agent pool
# (shared/agent_pool.py) is also process-local state — one more reason
# for `-w 1`.
#
# Shell form via `sh -c` so ${PORT} expands; `exec` makes gunicorn PID 1, so
# SIGTERM from `docker stop` / Coolify reaches it directly (graceful stop).
# restart.sh launches the same command for the portal target.
CMD ["sh", "-c", "exec gunicorn --preload -w 1 -k gthread --threads 32 -b 0.0.0.0:${PORT} --timeout 360 --chdir /app/webapp app:app"]
