"""
FlexEdgeAdmin — routing-aware switch SSH queries (Workstream B,
docs/RemoteAgents.md § switch-query).

Mirrors `webapp/netsight_objects.run_query_detailed`: one entry point,
`run_switch_commands()`, asks the reachable-networks router where the
switch is reachable from:

  * "local"   — `shared.switch_ssh_runner.run_ssh_commands` runs here, in
                the request thread, with the FlexEdge host's own `ssh`;
  * "agent"   — the task is enqueued on that agent with a ONE-SHOT
                `secret_ref` (shared/agent_secrets.py) — the password never
                enters a task payload — and we block on `pool.wait_result`;
  * "refused" — `SwitchUnavailable(kind="refused")` with the router's
                operator-worded reason.

This module transports commands and raw output only. Vendor parsing lives
in the switch drivers (Workstream A); the command allow-list lives in
`shared/switch_ssh_runner.SWITCH_COMMANDS` (the agent embeds it verbatim).

Module-level names `_resolve`, `pick_executor`, `run_ssh_commands`,
`get_pool`, `issue_ref`, `audit` are the seams tests/agents/test_switch_ssh.py
monkeypatches — keep them as names.
"""

import json
import logging
import socket
import time
from typing import Any, Optional, Tuple

from shared.agent_router import RouteDecision, pick_executor  # noqa: F401 (seam)
from shared.agent_secrets import issue_ref  # noqa: F401 (seam)
from shared.logging import audit, register_feature  # noqa: F401 (seam)
from shared.switch_ssh_runner import (  # noqa: F401 (seam)
    DEFAULT_TIMEOUT_S, SWITCH_COMMANDS, SwitchCommandError, build_commands,
    normalise_host_key, run_ssh_commands,
)

log = logging.getLogger(__name__)

CAPABILITY = "switch-query"
AUDIT_FEATURE = "switches"

# Idempotent — Workstream A registers the same feature; register_feature
# is a no-op on a second call with the same name.
register_feature(AUDIT_FEATURE, "Switch assets")


class SwitchUnavailable(Exception):
    """The switch query could not be run or failed. `kind` ∈ "refused" |
    "failed" | "timeout"; `stage` ∈ command | keyscan | connect | auth |
    redeem | "" ; `reason` is operator-facing; `result` is the runner's
    failure dict when one exists (it may carry a TOFU-learned host_key)."""

    def __init__(self, kind: str, reason: str, stage: str = "", result: Optional[dict] = None):
        super().__init__(reason)
        self.kind = kind
        self.reason = reason
        self.stage = stage
        self.result = result
        self.task_id = None


# ── Seams ────────────────────────────────────────────────────────────────

def _resolve(host: str) -> str:
    return socket.gethostbyname(host)


def get_pool():
    from webapp.agents_manager import get_pool as _gp
    return _gp()


# ── Helpers ──────────────────────────────────────────────────────────────

def _target_of(asset_like) -> Tuple[str, int]:
    """(host, port) from a plain "host[:port]" string or any object with a
    host-ish attribute (`host`, `mgmt_ip`, `ip`, `address`) and optional
    `ssh_port` / `port`."""
    if isinstance(asset_like, str):
        host, _, port = asset_like.rpartition(":") if asset_like.count(":") == 1 else (asset_like, "", "")
        return host.strip() or asset_like.strip(), int(port or 22)
    host = ""
    for attr in ("host", "mgmt_ip", "ip", "address", "ip_address"):
        value = getattr(asset_like, attr, None)
        if value:
            host = str(value).strip()
            break
    port = getattr(asset_like, "ssh_port", None) or getattr(asset_like, "port", None) or 22
    return host, int(port)


def _build_task(agent_name: str, host: str, port: int, username: str, password: str,
                os_family: str, host_key: str, tofu: bool, commands: list,
                timeout_s: int) -> dict:
    """The task payload — carries a one-shot `secret_ref`, NEVER the password.
    The pool's validate_task hook (agent_secrets.validate_task_payload)
    refuses anything else at enqueue."""
    ref = issue_ref(password, agent_name=agent_name)
    return {
        "type": CAPABILITY,
        "host": host,
        "port": int(port),
        "username": username,
        "os_family": os_family,
        "host_key": host_key,
        "tofu": bool(tofu),
        "commands": [{"command_id": c["command_id"], "args": c["args"]} for c in commands],
        "secret_ref": ref,
        "timeout": int(timeout_s),
        "ttl": int(timeout_s) + 30,
    }


def _run_agent(decision: RouteDecision, task: dict, timeout_s: int) -> Tuple[dict, str]:
    pool = get_pool()
    try:
        task_id = pool.enqueue(decision.agent_name, task)
    except (KeyError, ValueError) as exc:
        raise SwitchUnavailable("failed", f"could not enqueue on agent "
                                          f"{decision.agent_name}: {exc}")
    res = pool.wait_result(task_id, int(timeout_s) + 10)
    if res is None:
        exc = SwitchUnavailable("timeout", f"agent {decision.agent_name} did not answer within "
                                           f"{int(timeout_s) + 10}s (task {task_id})")
        exc.task_id = task_id
        raise exc
    try:
        result = json.loads(res.get("content") or "null")
    except ValueError:
        result = None
    if not isinstance(result, dict):
        result = None
    if not res.get("ok"):
        stage = ""
        data = res.get("data")
        if isinstance(data, dict):
            stage = str(data.get("stage") or "")
        if result and not stage:
            stage = str(result.get("stage") or "")
        exc = SwitchUnavailable("failed", f"agent {decision.agent_name}: "
                                          f"{res.get('error') or 'unknown error'}",
                                stage=stage, result=result)
        exc.task_id = task_id
        raise exc
    if result is None:
        exc = SwitchUnavailable("failed", f"agent {decision.agent_name} returned "
                                          "unparsable content")
        exc.task_id = task_id
        raise exc
    return result, task_id


def _where(decision: RouteDecision) -> str:
    return f"agent:{decision.agent_name}" if decision.kind == "agent" else decision.kind


def _audit(target, decision, started, status, err, task_id, domain, n_cmds):
    elapsed = int((time.monotonic() - started) * 1000)
    detail = f"{_where(decision)} {elapsed}ms {n_cmds} cmd(s)"
    if err:
        detail += f" — {err}"
    try:
        audit(AUDIT_FEATURE, "ssh.query", target=target, detail=detail[:480], status=status,
              source_correlation_id=task_id, domain_id=getattr(domain, "id", None))
    except Exception:  # noqa: BLE001 — logging never breaks a read
        pass


# ── Entry points ─────────────────────────────────────────────────────────

def run_switch_commands_detailed(domain, asset_like, username: str, password: str,
                                 commands: list, *, os_family: str = "exos",
                                 host_key: str = "", tofu: bool = False,
                                 timeout_s: int = DEFAULT_TIMEOUT_S
                                 ) -> Tuple[dict, RouteDecision]:
    """Run allow-listed `commands` ([{command_id, args}]) on the switch
    `asset_like` points at. Returns `(result, decision)` where `result` is
    the runner's dict (`results[]` tagged per command, `host_key` — pin it
    when `tofu` was used). Raises SwitchUnavailable."""
    host, port = _target_of(asset_like)
    try:
        built = build_commands(os_family, commands)
        if not host:
            raise SwitchCommandError("switch host required")
    except SwitchCommandError as exc:
        raise SwitchUnavailable("failed", str(exc), stage="command")
    username = str(username or "").strip()
    if not username:
        raise SwitchUnavailable("failed", "switch username required", stage="auth")
    if password is None:
        raise SwitchUnavailable("failed", "switch password required", stage="auth")
    password = str(password)   # "" is valid: EXOS's read-only `user` account has no password
    key = normalise_host_key(host_key)
    if host_key and not key:
        raise SwitchUnavailable("failed", "malformed host_key (expected '<type> <base64>')",
                                stage="connect")
    if not key and not tofu:
        raise SwitchUnavailable("failed", "no pinned host key for this switch and TOFU not "
                                          "allowed — pin it (or allow TOFU once)", stage="connect")
    try:
        ip = _resolve(host)
    except OSError as exc:
        raise SwitchUnavailable("failed", f"cannot resolve {host}: {exc}", stage="connect")

    decision = pick_executor(domain, [ip], CAPABILITY)
    target = f"{host}:{port} {os_family}"
    started = time.monotonic()
    task_id = None
    n = len(built)
    try:
        if decision.kind == "refused":
            raise SwitchUnavailable("refused", decision.reason)
        if decision.kind == "agent":
            task = _build_task(decision.agent_name, host, port, username, password, os_family,
                               key, tofu, built, int(timeout_s))
            try:
                result, task_id = _run_agent(decision, task, int(timeout_s))
            except SwitchUnavailable as exc:
                task_id = getattr(exc, "task_id", None)
                raise
        else:
            result = run_ssh_commands(host, port, username, password, commands, host_key=key,
                                      tofu=tofu, timeout=int(timeout_s), os_family=os_family)
            if not isinstance(result, dict) or not result.get("ok"):
                result = result if isinstance(result, dict) else {}
                raise SwitchUnavailable("failed", str(result.get("error") or "switch query failed"),
                                        stage=str(result.get("stage") or ""), result=result)
    except SwitchUnavailable as exc:
        _audit(target, decision, started, "error",
               f"{exc.stage + ': ' if exc.stage else ''}{exc.reason}", task_id, domain, n)
        raise
    _audit(target, decision, started, "ok", "", task_id, domain, n)
    return result, decision


def run_switch_commands(domain, asset_like, username: str, password: str, commands: list, *,
                        os_family: str = "exos", host_key: str = "", tofu: bool = False,
                        timeout_s: int = DEFAULT_TIMEOUT_S) -> dict:
    result, _ = run_switch_commands_detailed(
        domain, asset_like, username, password, commands, os_family=os_family,
        host_key=host_key, tofu=tofu, timeout_s=timeout_s)
    return result
