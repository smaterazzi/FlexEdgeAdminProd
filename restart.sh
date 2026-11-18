#!/bin/bash
#
# FlexEdgeAdmin Start/Restart Script — Portal-compatible (Flask + gunicorn)
# Compatible with Application Portal Broker (spec v1.3.0)
#
# Usage: ./restart.sh [-p PORT]
#
# Contract:
#   - accepts -p PORT (default below if absent)
#   - kills the prior instance (only if it runs from this dir) AND whatever
#     LISTENS on the port — never client sockets connected to it (idempotent)
#   - starts the app daemonized
#   - writes .pid: PID on line 1, PORT on line 2
#

# ============================================
# CONFIGURATION - Modify these for your app
# ============================================
#
# FlexEdgeAdmin: identity slug `flexedge-admin` (the "app" field of GET
# /health). Data lives under $DATA_DIR (default ./data; a legacy ./config that
# holds flexedge.db / encryption.key keeps being used — see shared/paths.py).

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Default port (used if -p not provided). Must match the portal registration
# and your Dockerfile EXPOSE.
DEFAULT_PORT=8088

# Environment: ./.env (if present) supplies what the shell does not — a
# variable already set in the environment always wins. Plain KEY=VALUE lines
# are read; nothing in the file is executed.
if [ -f "$_HERE/.env" ]; then
    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in ''|'#'*) continue ;; esac
        _line="${_line#export }"
        _key="${_line%%=*}"
        _val="${_line#*=}"
        case "$_key" in ''|*[!A-Za-z0-9_]*) continue ;; esac
        case "$_val" in
            \"*\") _val="${_val#\"}"; _val="${_val%\"}" ;;
            \'*\') _val="${_val#\'}"; _val="${_val%\'}" ;;
        esac
        [ -n "${!_key+x}" ] || export "$_key=$_val"
    done < "$_HERE/.env"
fi
# `shared/` is imported from the repo root (the image sets PYTHONPATH=/app).
export PYTHONPATH="$_HERE${PYTHONPATH:+:$PYTHONPATH}"

# gunicorn from the project venv convention (scripts/fea_sync.py builds it at
# ~/.venvs/flexedgeadmin), then ./venv or ./.venv, then PATH. Its directory is
# put first on PATH so APP_COMMAND stays plain words (a path with spaces would
# break the unquoted expansion below).
GUNICORN=""
for _cand in "$HOME/.venvs/flexedgeadmin/bin/gunicorn" "$_HERE/venv/bin/gunicorn" \
             "$_HERE/.venv/bin/gunicorn" "$(command -v gunicorn 2>/dev/null)"; do
    if [ -n "$_cand" ] && [ -x "$_cand" ]; then GUNICORN="$_cand"; break; fi
done
if [ -z "$GUNICORN" ]; then
    echo "ERROR: gunicorn not found (looked in ~/.venvs/flexedgeadmin, ./venv, ./.venv, PATH)." >&2
    echo "       Create the venv: python3.12 scripts/fea_sync.py bootstrap" >&2
    echo "       or: python3 -m venv venv && venv/bin/pip install -r requirements.txt" >&2
    exit 1
fi
PATH="$(dirname "$GUNICORN"):$PATH"
export PATH

# Application start command — the SAME flags as the Dockerfile CMD. `-w 1` is
# mandatory: scan jobs, the SMC cache, terminal sessions and the remote-agent
# pool live in process memory (CLAUDE.md, Browser SSH terminal).
APP_COMMAND="gunicorn --preload -w 1 -k gthread --threads 32 --timeout 360 --chdir webapp app:app"

# Port argument format. Use {PORT} as the placeholder.
PORT_ARG="-b 0.0.0.0:{PORT}"

# Log file (raw stdout/stderr capture; the audit log is /logs in the app).
LOG_FILE="restart.log"

# ============================================
# DO NOT MODIFY BELOW THIS LINE
# ============================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
APP_DIR="$(pwd -P)"   # symlink-free, to compare with a process's cwd

PORT=$DEFAULT_PORT
while getopts "p:" opt; do
    case $opt in
        p) PORT=$OPTARG ;;
        *) echo "Usage: $0 [-p port]" >&2; exit 1 ;;
    esac
done

PID_FILE="$SCRIPT_DIR/.pid"

# Is PID plausibly ours? Its working directory must be this app dir (or below
# it). Returns 0 = ours, 1 = someone else's, 2 = cannot tell (no /proc, no
# lsof, or not permitted to look). Callers only ever kill on 0.
pid_is_ours() {
    _pid=$1
    _cwd=""
    if [ -e "/proc/$_pid/cwd" ]; then
        _cwd=$(readlink "/proc/$_pid/cwd" 2>/dev/null)
    elif command -v lsof >/dev/null 2>&1; then
        _cwd=$(lsof -a -p "$_pid" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' | head -n 1)
    fi
    [ -n "$_cwd" ] || return 2
    case "$_cwd" in
        "$APP_DIR"|"$APP_DIR"/*) return 0 ;;
        *) return 1 ;;
    esac
}

stop_existing() {
    if [ -f "$PID_FILE" ]; then
        OLD_PID=$(head -n 1 "$PID_FILE")
        if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
            # A .pid outlives its process; the PID may since have been reused
            # by something unrelated. Only kill it when it runs from this dir.
            pid_is_ours "$OLD_PID"
            case $? in
                0)
                    echo "Stopping existing process (PID: $OLD_PID)..."
                    kill "$OLD_PID" 2>/dev/null
                    for _ in $(seq 1 10); do
                        kill -0 "$OLD_PID" 2>/dev/null || break
                        sleep 1
                    done
                    if kill -0 "$OLD_PID" 2>/dev/null; then
                        echo "Force killing process..."
                        kill -9 "$OLD_PID" 2>/dev/null
                    fi
                    ;;
                1) echo "WARNING: stale .pid — PID $OLD_PID is not running from $APP_DIR; not killing it." >&2 ;;
                *) echo "WARNING: cannot determine the working dir of PID $OLD_PID; not killing it." >&2 ;;
            esac
        fi
        rm -f "$PID_FILE"
    fi

    # Also clear whatever LISTENS on our port. -sTCP:LISTEN is essential: without
    # it lsof also matches processes merely CONNECTED to the port — e.g. the
    # portal's pooled keep-alive connection — and the restart would kill them.
    PORT_PIDS=""
    for p in $(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN -t 2>/dev/null | sort -u); do
        [ "$p" = "$$" ] && continue
        [ "$p" = "$PPID" ] && continue
        PORT_PIDS="$PORT_PIDS $p"
    done
    if [ -n "$PORT_PIDS" ]; then
        echo "Killing listener(s) on port $PORT (PID:$PORT_PIDS)..."
        # shellcheck disable=SC2086 # word-splitting the PID list is intended
        kill $PORT_PIDS 2>/dev/null
        sleep 1
        for p in $PORT_PIDS; do
            kill -0 "$p" 2>/dev/null && kill -9 "$p" 2>/dev/null
        done
    fi
}

start_app() {
    FINAL_PORT_ARG=$(echo "$PORT_ARG" | sed "s/{PORT}/$PORT/g")
    echo "Starting on port $PORT: $APP_COMMAND $FINAL_PORT_ARG"

    # PORT is also exported so apps that read $PORT (instead of --port) work.
    PORT=$PORT nohup $APP_COMMAND $FINAL_PORT_ARG > "$LOG_FILE" 2>&1 &
    APP_PID=$!
    sleep 2

    if kill -0 "$APP_PID" 2>/dev/null; then
        echo "$APP_PID" > "$PID_FILE"
        echo "$PORT" >> "$PID_FILE"
        echo "Started. PID=$APP_PID Port=$PORT Log=$LOG_FILE"
    else
        echo "ERROR: app failed to start — see $LOG_FILE"
        exit 1
    fi
}

echo "=========================================="
echo "Application Restart Script (Portal-compatible)"
echo "=========================================="
stop_existing
start_app
echo "=========================================="
