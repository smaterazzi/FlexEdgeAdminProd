"""
FlexEdgeAdmin — THE single read entry point for switch data (the
`domain_objects` of switches; switch platform layer, 2026-11-16).

Standing rule: features (Locate, topology / roles, discovery, VLAN check,
scan enrichment, …) read switch data **only** through this module. They
never import a driver, never name a CLI command id and never call
`webapp.switch_ssh` directly — `tests/agents/test_switch_contract.py` greps
webapp/ for that. A vendor is a driver implementing the neutral contract
(shared/switch_drivers/contract.py) + its `SWITCH_COMMANDS` /
`FAMILY_PROFILES` entries in shared/switch_ssh_runner.py; nothing here
branches on a vendor.

This module owns:

  * `switch_targets(domain_id)` — the Domain's switch assets that may be
    contacted, as plain dicts (ORM rows never cross into worker threads),
    plus the ones that are skipped and why. **The security gates live here,
    once**: an active asset needs a credential (`credential_for`), an
    `os_family` whose driver implements the contract, and a host key it may
    be dialled with — trust-on-first-use only for NetSight-sourced assets
    and *approved* discovered ones; a manual asset needs a key a Super Admin
    pinned (`ssh_host_key_source == "super_admin"`); a discovered asset that
    is pending or rejected is never contacted (`contact_refusal`).
  * `query(...)` — runs allow-listed command specs through
    `webapp.switch_ssh.run_switch_commands` (routing-aware: local ssh or a
    remote agent with a one-shot `secret_ref`) and pins a TOFU-learned host
    key (audit `switches/asset.hostkey_pinned`). The module-level name
    `run_switch_commands` is the seam the tests monkeypatch.
  * `run_ops(...)` — executes driver operations in ONE session, applies the
    driver's declared fallbacks (a second session for the commands whose
    result carries a CLI error) and returns the normalised results.
  * Neutral accessors, Domain-scoped cache sections keyed `(domain.id, …)`:

      switch.fdb        (domain.id, switch_ip)       Live   fdb_table()
      switch.fdb_mac    (domain.id, switch_ip, mac)  Live   fdb_lookup(mac)
      switch.neighbors  (domain.id, switch_ip)       Quick  neighbors() + lags()
                                                            + identity(full=False)
      switch.identity   (domain.id, switch_ip)       Quick  identity()

    plus the live (uncached) `switch_port_detail` / `switch_port_details`
    (port_detail + poe_port + port_neighbors). FDB data ages on the switch
    itself (EXOS: 300 s), hence the Live tier (`get_live_ttl()`, 5 min
    default). Failures are never cached. `refresh=True` re-reads the switch.

Every function that touches the DB or the router must run inside an app
context; `in_app_context` / `run_parallel` provide one per worker thread.
"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from types import SimpleNamespace
from typing import Callable, Optional

from shared.smc_cache import (
    cache_get_or_fetch, get_live_ttl, get_quick_ttl, invalidate, peek_cached,
)
from shared.switch_drivers import UnknownDriver, get_driver, implements_contract, normalise_mac
from shared.switch_drivers.contract import (
    generic_canon_port, result_cli_error, split_results,
)
from webapp.switch_ssh import SwitchUnavailable, run_switch_action, run_switch_commands  # noqa: F401 (seams)

log = logging.getLogger(__name__)

AUDIT_FEATURE = "switches"
MAX_IN_FLIGHT = 8
SECTIONS = ("switch.fdb", "switch.fdb_mac", "switch.neighbors", "switch.identity")
# Commands per SSH session for batched per-port reads — the remote agent's
# `switch-query` cap (SWITCH_QUERY_MAX_COMMANDS in agent/remote_agent.py).
MAX_COMMANDS_PER_SESSION = 20
# A LAG port (IOS "Po1") is read on at most this many members.
MAX_LAG_MEMBERS = 8

__all__ = [
    "UnknownDriver", "SwitchUnavailable", "switch_targets", "domain_ref_of", "in_app_context",
    "run_parallel", "query", "run_ops", "plan", "driver_supported", "canon_port",
    "switch_fdb", "switch_fdb_lookup", "fdb_snapshot_cached", "fdb_hits", "switch_neighbors",
    "switch_identity", "switch_port_detail", "switch_port_details", "switch_poe",
    "invalidate_switch_cache", "elapsed_ms", "MANUAL_UNPINNED_REASON",
    # port actions (WRITE path)
    "actions_supported", "action_targets", "plan_action", "port_state", "run_action", "save_build",
    "action_steps_text", "invalidate_switch", "ACTION_NAMES",
]


# ── Drivers (the only place in webapp/ that touches one) ─────────────────

def _driver(os_family: str):
    drv = get_driver(os_family)                 # raises UnknownDriver
    if not implements_contract(drv):
        raise UnknownDriver(f"the {os_family!r} driver does not implement the switch contract")
    return drv


def driver_supported(os_family: str) -> bool:
    """True when a driver implementing the neutral contract claims `os_family`."""
    try:
        _driver(os_family)
        return True
    except UnknownDriver:
        return False


def canon_port(port, os_family: Optional[str] = None) -> str:
    """A port name in canonical form. With `os_family`: that driver's
    spelling (unchanged when the driver does not recognise it). Without:
    the cross-vendor comparison form (`1:24` → `24`, `GigabitEthernet0/1` →
    `Gi0/1`) the topology map keys on."""
    if os_family:
        try:
            return _driver(os_family).canon_port(port) or str(port or "").strip()
        except UnknownDriver:
            pass
    return generic_canon_port(port)


def is_lag_port(os_family: str, port) -> bool:
    try:
        return bool(_driver(os_family).is_lag_port(port))
    except UnknownDriver:
        return False


def plan(os_family: str, *, mac: Optional[str] = None, port: Optional[str] = None) -> list:
    """The runner command specs a single Locate step sends: `fdb_lookup(mac)`
    (no `port`), or port_detail + poe_port + port_neighbors for `port`.
    Raises UnknownDriver for a family without a contract driver."""
    drv = _driver(os_family)
    if port is None:
        return drv.operation("fdb_lookup", mac=mac).command_list()
    ops = [drv.operation(n, port=port) for n in ("port_detail", "poe_port", "port_neighbors")]
    return [c for op in ops for c in op.command_list()]


# ── Targets — the one place the contact rules are enforced ──────────────

MANUAL_UNPINNED_REASON = ("manual switch without a pinned SSH host key — "
                          "a Super Admin must pin it on the switch's edit page")
DISCOVERED_PENDING_REASON = ("discovered switch not approved yet — approve it on Switch "
                             "assets (a discovered switch is never contacted before that)")
DISCOVERED_REJECTED_REASON = "discovered switch rejected by an operator"

# Sources whose IP FlexEdge did not take from an operator's keyboard and that
# may therefore be trusted on first use (TOFU) — a discovered asset only once
# an operator approved it (LLDP / CDP are unauthenticated: until then the
# address is just a claim made by whatever sits on the announcing port).
TOFU_SOURCES = ("netsight", "discovered")


def _asset_info(a) -> dict:
    """Identity / role / upstream-link fields of an asset — safe to log and
    to render. `uplinks` is what the last Suggest roles recorded (every link
    towards the core); the topology loader uses it as a hint of which
    switch's adjacency to load when a port's other end is not known yet."""
    return {
        "asset_id": a.id, "ip": a.ip, "name": a.name or a.ip, "source": a.source,
        "os_family": a.os_family, "model": a.model or "", "sys_descr": a.sys_descr or "",
        "port_count": a.port_count, "role": a.role or "", "role_source": a.role_source or "",
        "uplinks": a.uplinks, "dual_homed": bool(a.dual_homed),
    }


def contact_refusal(a) -> Optional[str]:
    """Why asset `a` may not be dialled at all (host-key / approval rules),
    or None. Credential and driver are checked by `switch_targets`."""
    if a.source == "discovered":
        state = getattr(a, "discovery_state", "") or ""
        if state == "approved":
            return None
        return DISCOVERED_REJECTED_REASON if state == "rejected" else DISCOVERED_PENDING_REASON
    if a.source in TOFU_SOURCES:
        return None
    # A manual asset's IP is typed by a Domain Admin and could point at a host
    # they control: TOFU-ing it would hand that host the switch credential.
    if a.ssh_host_key and a.ssh_host_key_source == "super_admin":
        return None
    return MANUAL_UNPINNED_REASON


def switch_targets(domain_id: int):
    """`(targets, skipped, assets)` for the Domain.

    * `targets` — `{ip: target}` of switches that may be contacted; a target
      is `_asset_info` + `ssh_port`, `host_key`, `tofu_ok`, `username`,
      `password` (the password stays in this dict — never put a target in
      a report, a log line or a cache entry).
    * `skipped` — `[{ip, name, reason}]` for active assets that may not.
    * `assets` — `_asset_info` of every active asset (topology identities).
    """
    from webapp.models import SwitchAsset
    from webapp.switch_assets import credential_for

    targets, skipped, assets = {}, [], []
    rows = (SwitchAsset.query.filter_by(domain_id=domain_id, is_active=True)
            .order_by(SwitchAsset.ip).all())
    for a in rows:
        info = _asset_info(a)
        assets.append(info)
        cred = credential_for(a)
        if cred is None:
            skipped.append({"ip": a.ip, "name": info["name"], "reason": "no SSH credential"})
            continue
        if not driver_supported(a.os_family):
            skipped.append({"ip": a.ip, "name": info["name"],
                            "reason": f"no driver for os_family {a.os_family or 'unknown'!r}"})
            continue
        refusal = contact_refusal(a)
        if refusal:
            skipped.append({"ip": a.ip, "name": info["name"], "reason": refusal})
            continue
        targets[a.ip] = dict(info, ssh_port=a.ssh_port or 22, host_key=a.ssh_host_key or "",
                             tofu_ok=(a.source in TOFU_SOURCES),
                             username=cred.username, password=cred.password)
    return targets, skipped, assets


def domain_ref_of(domain) -> SimpleNamespace:
    """A thread-safe stand-in for the Domain row (what the router reads)."""
    return SimpleNamespace(id=domain.id, slug=getattr(domain, "slug", ""),
                           display_name=getattr(domain, "display_name", ""))


# ── App-context helpers for worker threads ───────────────────────────────

def in_app_context(app, fn: Callable, *args, **kwargs):
    """Run `fn` inside a fresh app context of `app` (and drop the scoped
    session afterwards) — what every worker thread needs before it touches
    the router, the audit log or the DB."""
    with app.app_context():
        from shared.db import db
        try:
            return fn(*args, **kwargs)
        finally:
            db.session.remove()


def run_parallel(app, items, fn: Callable, *, max_workers: int = MAX_IN_FLIGHT,
                 on_done: Optional[Callable] = None):
    """`[(item, result, exc)]` for `fn(item)` run ≤ `max_workers` at a time,
    each call in its own app context. Order follows `items`; `on_done(item,
    result, exc)` is called in the calling thread as each one finishes
    (progress bars)."""
    items = list(items)
    if not items:
        return []
    results = {}
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(items)))) as pool:
        futures = {pool.submit(in_app_context, app, fn, it): idx for idx, it in enumerate(items)}
        for fut in as_completed(futures):
            idx = futures[fut]
            try:
                res, exc = fut.result(), None
            except Exception as e:  # noqa: BLE001 — one switch never kills a job
                res, exc = None, e
            results[idx] = (items[idx], res, exc)
            if on_done is not None:
                try:
                    on_done(items[idx], res, exc)
                except Exception:  # noqa: BLE001 — a progress callback never breaks the job
                    log.exception("run_parallel: on_done failed")
    return [results[i] for i in range(len(items))]


# ── Transport + TOFU pin ─────────────────────────────────────────────────

def pin_learned_key(target: dict, key: str, *, domain_id: int, user_email: str = "",
                    correlation_id: Optional[str] = None) -> bool:
    """Persist a TOFU-learned host key on the asset — only for sources that
    allow TOFU and assets without a key (re-checked against the DB row).
    Updates `target["host_key"]` so the rest of the job reuses it."""
    from shared.db import db
    from shared.logging import audit
    from webapp.models import SwitchAsset

    if not key:
        return False
    target["host_key"] = key
    a = db.session.get(SwitchAsset, target.get("asset_id"))
    if a is None or a.ssh_host_key or a.domain_id != domain_id or contact_refusal(a) \
            or a.source not in TOFU_SOURCES:
        return False
    a.ssh_host_key, a.ssh_host_key_source = key, "tofu"
    db.session.commit()
    try:
        audit(AUDIT_FEATURE, "asset.hostkey_pinned", target=a.ip,
              detail=f"{key.split(' ')[0]} learned on first contact (TOFU)",
              user_email=user_email or None, domain_id=domain_id,
              source_correlation_id=correlation_id)
    except Exception:  # noqa: BLE001 — logging never breaks a read
        pass
    return True


def query(domain_ref, target: dict, commands: list, *, user_email: str = "",
          correlation_id: Optional[str] = None, timeout_s: int = 30) -> dict:
    """Run `commands` ([{command_id, args}], allow-listed ids only) on one
    target. Raises SwitchUnavailable. TOFU only when the target has no key
    AND its source allows it; anything else without a key is refused here
    too (defence in depth — `switch_targets` skips it)."""
    host_key = target.get("host_key") or ""
    if not host_key and not target.get("tofu_ok"):
        raise SwitchUnavailable("refused", MANUAL_UNPINNED_REASON, stage="connect")
    tofu = not host_key
    asset_like = SimpleNamespace(ip=target["ip"], ssh_port=target.get("ssh_port") or 22)
    try:
        result = run_switch_commands(domain_ref, asset_like, target["username"],
                                     target["password"], commands,
                                     os_family=target["os_family"], host_key=host_key,
                                     tofu=tofu, timeout_s=timeout_s)
    except SwitchUnavailable as exc:
        learned = (exc.result or {}).get("host_key") if tofu else ""
        if learned:
            # The key was learned from the address the asset names even if
            # the login then failed — pin it, as on success.
            pin_learned_key(target, learned, domain_id=domain_ref.id,
                            user_email=user_email, correlation_id=correlation_id)
        raise
    if tofu and result.get("host_key"):
        pin_learned_key(target, result["host_key"], domain_id=domain_ref.id,
                        user_email=user_email, correlation_id=correlation_id)
    return result


def run_ops(domain_ref, target: dict, ops: list, *, user_email: str = "",
            correlation_id: Optional[str] = None, timeout_s: int = 30) -> list:
    """Execute driver operations on one target in ONE session and return
    their normalised results (same order). A command whose result carries a
    CLI error and for which the operation declares a fallback (IOS 12.1:
    `show mac-address-table`) is re-sent in a second session and its result
    substituted. Raises SwitchUnavailable."""
    drv = _driver(target["os_family"])
    commands = [c for op in ops for c in op.command_list()]
    res = query(domain_ref, target, commands, user_email=user_email,
                correlation_id=correlation_id, timeout_s=timeout_s)
    per_op = split_results(ops, (res or {}).get("results") or [])
    detector = getattr(drv, "cli_error_text", None)
    retry = []
    for i, (op, results) in enumerate(zip(ops, per_op)):
        for j, (c, r) in enumerate(zip(op.commands, results)):
            fb = (op.fallbacks or {}).get(c["command_id"])
            if fb and result_cli_error(r, detector):
                retry.append((i, j, {"command_id": fb, "args": dict(c.get("args") or {})}))
    if retry:
        res2 = query(domain_ref, target, [spec for _i, _j, spec in retry], user_email=user_email,
                     correlation_id=correlation_id, timeout_s=timeout_s)
        for (i, j, _spec), r in zip(retry, (res2 or {}).get("results") or []):
            per_op[i][j] = r
    return [op.parse(results) for op, results in zip(ops, per_op)]


# ── FDB ──────────────────────────────────────────────────────────────────

def fdb_hits(rows: list, mac: str) -> list:
    """`[{port, vlan_id, vlan_name, is_static}]` for `mac` in FDB rows — one
    per port (a static multi-port entry yields several)."""
    hits = []
    for r in rows or []:
        if r.get("mac") != mac:
            continue
        for port in (r.get("ports") or ([r["port"]] if r.get("port") else [])):
            hits.append({"port": str(port), "vlan_id": r.get("vlan_id"),
                         "vlan_name": r.get("vlan_name") or "",
                         "is_static": bool(r.get("is_static"))})
    return hits


def switch_fdb(domain_ref, target: dict, *, refresh: bool = False, user_email: str = "",
               correlation_id: Optional[str] = None):
    """Full FDB snapshot of one switch (`fdb_table()`). Section
    ``switch.fdb``, key ``(domain.id, switch_ip)``, **Live TTL**. Returns
    ``({"rows", "total", "aging_s"}, CachedValue)``."""
    def _fetch():
        op = _driver(target["os_family"]).operation("fdb_table")
        return run_ops(domain_ref, target, [op], user_email=user_email,
                       correlation_id=correlation_id, timeout_s=60)[0]

    cv = cache_get_or_fetch(section="switch.fdb", key_parts=(domain_ref.id, target["ip"]),
                            fetcher=_fetch, ttl=get_live_ttl(), refresh=refresh)
    return cv.data or {"rows": [], "total": None, "aging_s": None}, cv


def fdb_snapshot_cached(domain_id: int, switch_ip: str):
    """The fresh ``switch.fdb`` snapshot of a switch, or None — never fetches."""
    return peek_cached("switch.fdb", (domain_id, switch_ip))


def switch_fdb_lookup(domain_ref, target: dict, mac: str, *, refresh: bool = False,
                      user_email: str = "", correlation_id: Optional[str] = None):
    """Where one MAC sits on one switch → ``(hits, meta)``.

    A fresh full snapshot (``switch.fdb``) answers without a round-trip;
    otherwise `fdb_lookup(mac)` is asked and the answer cached in section
    ``switch.fdb_mac``, key ``(domain.id, switch_ip, mac)``, **Live TTL**.
    `meta` = ``{"source": "snapshot"|"lookup", "cached": bool, "age_s": float}``.
    `refresh=True` asks the switch and drops its (older) snapshot."""
    mac_n = normalise_mac(mac)
    if not mac_n:
        raise ValueError(f"not a MAC address: {mac!r}")
    if refresh:
        invalidate("switch.fdb", (domain_ref.id, target["ip"]))
    else:
        snap = fdb_snapshot_cached(domain_ref.id, target["ip"])
        if snap is not None:
            return (fdb_hits((snap.data or {}).get("rows"), mac_n),
                    {"source": "snapshot", "cached": True, "age_s": snap.age_seconds})

    def _fetch():
        op = _driver(target["os_family"]).operation("fdb_lookup", mac=mac_n)
        return run_ops(domain_ref, target, [op], user_email=user_email,
                       correlation_id=correlation_id)[0].get("rows") or []

    cv = cache_get_or_fetch(section="switch.fdb_mac", key_parts=(domain_ref.id, target["ip"], mac_n),
                            fetcher=_fetch, ttl=get_live_ttl(), refresh=refresh)
    return (fdb_hits(cv.data, mac_n),
            {"source": "lookup", "cached": bool(cv.served_from_cache), "age_s": cv.age_seconds})


# ── Neighbours / LAGs / identity ─────────────────────────────────────────

_EMPTY_NEIGHBORS = {"neighbors": [], "lags": {}, "protocols": {}, "base_mac": "", "system_name": ""}


def switch_neighbors(domain_ref, target: dict, *, refresh: bool = False, user_email: str = "",
                     correlation_id: Optional[str] = None):
    """What a switch says about its own neighbours, for switches NetSight
    does not cover — one SSH session: `neighbors()` (LLDP and/or CDP, each
    neighbour tagged with its protocol) + `lags()` + `identity(full=False)`
    (its own base MAC / system name, so other switches' rows can name it).
    ``{"neighbors": [NEIGHBOR], "lags": {port: lag_port}, "protocols",
    "base_mac", "system_name"}``. Section ``switch.neighbors``, key
    ``(domain.id, switch_ip)``, **Quick TTL** (cabling changes rarely)."""
    def _fetch():
        drv = _driver(target["os_family"])
        ops = [drv.operation("neighbors"), drv.operation("lags"),
               drv.operation("identity", full=False)]
        nb, lags, ident = run_ops(domain_ref, target, ops, user_email=user_email,
                                  correlation_id=correlation_id, timeout_s=60)
        return {"neighbors": nb.get("neighbors") or [], "protocols": nb.get("protocols") or {},
                "lags": lags.get("lags") or {}, "base_mac": ident.get("base_mac") or "",
                "system_name": ident.get("system_name") or ""}

    cv = cache_get_or_fetch(section="switch.neighbors", key_parts=(domain_ref.id, target["ip"]),
                            fetcher=_fetch, ttl=get_quick_ttl(), refresh=refresh)
    return cv.data or dict(_EMPTY_NEIGHBORS), cv


def neighbors_cached(domain_id: int, switch_ip: str):
    """The fresh ``switch.neighbors`` payload of a switch, or None — never fetches."""
    cv = peek_cached("switch.neighbors", (domain_id, switch_ip))
    return cv.data if cv is not None else None


def switch_identity(domain_ref, target: dict, *, refresh: bool = False, user_email: str = "",
                    correlation_id: Optional[str] = None):
    """`identity()` of a switch — model / version / serial / base MAC /
    system name. Section ``switch.identity``, **Quick TTL**."""
    def _fetch():
        op = _driver(target["os_family"]).operation("identity")
        return run_ops(domain_ref, target, [op], user_email=user_email,
                       correlation_id=correlation_id)[0]

    cv = cache_get_or_fetch(section="switch.identity", key_parts=(domain_ref.id, target["ip"]),
                            fetcher=_fetch, ttl=get_quick_ttl(), refresh=refresh)
    return cv.data or {}, cv


# ── Port detail (live, never cached) ─────────────────────────────────────

def _lag_members(domain_ref, target: dict, port: str, **kw) -> list:
    """Member ports of LAG port `port` (from the cached neighbours payload,
    fetched when absent). [] when unknown."""
    try:
        payload, _cv = switch_neighbors(domain_ref, target, **kw)
    except SwitchUnavailable:
        return []
    lag_port = canon_port(port, target["os_family"])
    members = sorted(p for p, m in (payload.get("lags") or {}).items() if m == lag_port and p != lag_port)
    return members[:MAX_LAG_MEMBERS]


def switch_port_detail(domain_ref, target: dict, port: str, *, poe: bool = True,
                       neighbors: bool = True, user_email: str = "",
                       correlation_id: Optional[str] = None) -> dict:
    """Live detail of one port, one SSH session: ``{"port", "port_detail",
    "poe", "neighbors": [NEIGHBOR], "members": [str]}`` (`poe` / `neighbors`
    None / [] when not asked). A LAG port (`is_lag_port`, e.g. IOS "Po1")
    is detailed on the LAG itself, while PoE and neighbours are read on its
    member ports (from `lags()`); `port_detail.lag_members` is filled."""
    fam = target["os_family"]
    drv = _driver(fam)
    port = canon_port(port, fam)
    members = []
    if drv.is_lag_port(port):
        members = _lag_members(domain_ref, target, port, user_email=user_email,
                               correlation_id=correlation_id)
    on = members or [port]
    ops = [drv.operation("port_detail", port=port)]
    if poe:
        ops += [drv.operation("poe_port", port=p) for p in on]
    if neighbors:
        ops += [drv.operation("port_neighbors", port=p) for p in on]
    out = run_ops(domain_ref, target, ops, user_email=user_email, correlation_id=correlation_id,
                  timeout_s=min(180, 30 + 3 * sum(len(o.commands) for o in ops)))
    detail = out[0]
    if members:
        detail = dict(detail, lag_role=detail.get("lag_role") or "master",
                      lag_master=detail.get("lag_master") or port,
                      lag_members=detail.get("lag_members") or members)
    poes = out[1:1 + len(on)] if poe else []
    nbs = out[1 + (len(on) if poe else 0):] if neighbors else []
    poe_row = None
    if poes:
        poe_row = next((p for p in poes if p.get("state") == "delivering"), poes[0])
    merged = []
    for n in nbs:
        merged.extend(n.get("neighbors") or [])
    return {"port": port, "port_detail": detail, "poe": poe_row, "neighbors": merged,
            "members": members}


def switch_port_details(domain_ref, target: dict, ports, *, poe: bool = True,
                        user_email: str = "", correlation_id: Optional[str] = None,
                        max_commands: int = MAX_COMMANDS_PER_SESSION):
    """Detail + PoE of many ports of one switch, batched: as many ports per
    SSH session as fit in `max_commands`. Returns ``({port: {"port_detail",
    "poe"}}, sessions)``. LAG ports get the LAG's own detail only."""
    fam = target["os_family"]
    drv = _driver(fam)
    ports = [canon_port(p, fam) for p in ports]
    names = ["port_detail"] + (["poe_port"] if poe else [])
    if not ports:
        return {}, 0
    per_port = sum(len(drv.operation(n, port=ports[0]).commands) for n in names)
    per_session = max(1, max_commands // max(per_port, 1))
    out, sessions = {}, 0
    for i in range(0, len(ports), per_session):
        chunk = ports[i:i + per_session]
        ops = [drv.operation(n, port=p) for p in chunk for n in names]
        n_cmds = sum(len(o.commands) for o in ops)
        res = run_ops(domain_ref, target, ops, user_email=user_email,
                      correlation_id=correlation_id, timeout_s=min(180, 30 + 3 * n_cmds))
        sessions += 1
        for k, p in enumerate(chunk):
            got = res[k * len(names):(k + 1) * len(names)]
            out[p] = {"port_detail": got[0], "poe": got[1] if poe else None}
    return out, sessions


def switch_poe(domain_ref, target: dict, port: str, **kw) -> dict:
    """`poe_port(port)` of one switch, live."""
    op = _driver(target["os_family"]).operation("poe_port", port=port)
    return run_ops(domain_ref, target, [op], **kw)[0]


def invalidate_switch_cache() -> int:
    """Drop every switch.* section (all Domains — keys are per switch IP)."""
    return sum(invalidate(s) for s in SECTIONS)


def invalidate_switch(domain_id: int, switch_ip: str) -> int:
    """Drop what is cached about ONE switch after it was changed: its FDB
    snapshot, neighbours, identity and NetSight ports / VLANs; the per-MAC
    lookups (keyed by MAC too) are dropped section-wide."""
    n = 0
    for section in ("switch.fdb", "switch.neighbors", "switch.identity", "netsight.ports",
                    "netsight.vlans"):
        n += invalidate(section, (domain_id, switch_ip))
    n += invalidate("switch.fdb_mac")
    return n


# ── Port actions (WRITE path, 2026-11-16) ────────────────────────────────
#
# Features never touch a driver's action API or the action transport
# directly — they go through these functions (webapp/switch_actions.py is the
# Change Queue glue). Reads for an action use the READ credential through the
# read path above; the action session uses the PRIVILEGED credential through
# `webapp.switch_ssh.run_switch_action` (never retried, never TOFU).

ACTION_NAMES = ("poe_cycle", "port_set_admin", "access_vlan_set", "port_description_set", "trunk_vlan")
NO_ACTION_DRIVER_REASON = "no driver with port actions for this switch's OS family"


def actions_supported(os_family: str) -> dict:
    """{action: None (supported) | reason} for a family."""
    try:
        drv = _driver(os_family)
        support = drv.action_support()
    except (UnknownDriver, AttributeError):
        return {a: NO_ACTION_DRIVER_REASON for a in ACTION_NAMES}
    return {a: support.get(a) for a in ACTION_NAMES}


def action_targets(asset):
    """`(read_target, action_target, refusal)` for port actions on `asset`.

    Both targets are plain dicts (like `switch_targets`); `refusal` is the
    operator-facing reason when actions are impossible: the asset may not
    be contacted at all (`contact_refusal`), is inactive, has no driver,
    has NO PINNED host key (actions never trust on first use, whatever the
    asset's source), or misses a read or a privileged credential. The
    privileged password stays in `action_target` only."""
    from webapp.switch_assets import credential_for

    if asset is None:
        return None, None, "switch not found"
    if not asset.is_active:
        return None, None, "the switch is inactive"
    refusal = contact_refusal(asset)
    if refusal:
        return None, None, refusal
    if not driver_supported(asset.os_family):
        return None, None, f"no driver for os_family {asset.os_family or 'unknown'!r}"
    if not asset.ssh_host_key:
        return None, None, ("no pinned SSH host key — port actions never trust on first use; "
                            "read the switch once (Locate / Discover learn the key of NetSight and "
                            "approved switches) or have a Super Admin pin it")
    read_cred = credential_for(asset)
    if read_cred is None:
        return None, None, "no read credential for this switch"
    action_cred = credential_for(asset, purpose="action")
    if action_cred is None:
        return None, None, ("no privileged (action) credential for this switch — a Super Admin "
                            "creates one on Switch credentials")
    info = _asset_info(asset)
    base = dict(info, ssh_port=asset.ssh_port or 22, host_key=asset.ssh_host_key, tofu_ok=False)
    read_target = dict(base, username=read_cred.username, password=read_cred.password)
    action_target = dict(base, username=action_cred.username, password=action_cred.password,
                         credential_name=action_cred.name)
    return read_target, action_target, None


def plan_action(os_family: str, action: str, port: str, params: dict):
    """The driver's `Action` for `action` on `port` (arguments validated).
    Raises UnknownDriver, KeyError (unknown action), ValueError (bad
    argument) or ActionUnsupported (a ValueError)."""
    return _driver(os_family).action(action, port=port, **dict(params or {}))


def port_state(domain_ref, read_target: dict, port: str, *, extra_reads: Optional[dict] = None,
               user_email: str = "", correlation_id: Optional[str] = None) -> dict:
    """A FRESH (never cached) read of one port with the READ credential, in
    one session: port detail + PoE + the port's neighbours + the switch's
    LAG map, plus an action's own pre-reads (`extra_reads` {name:
    Operation}). Returns {"port", "port_detail", "poe", "neighbors",
    "protocols", "lags", "is_lag_port", <extra names>…}. Raises SwitchUnavailable."""
    fam = read_target["os_family"]
    drv = _driver(fam)
    port = canon_port(port, fam)
    if drv.is_lag_port(port):
        return {"port": port, "is_lag_port": True, "port_detail": {}, "poe": {}, "neighbors": [],
                "protocols": {}, "lags": {}}
    names = ["port_detail", "poe", "port_neighbors", "lags"]
    ops = [drv.operation("port_detail", port=port), drv.operation("poe_port", port=port),
           drv.operation("port_neighbors", port=port), drv.operation("lags")]
    for name, op in (extra_reads or {}).items():
        names.append(name)
        ops.append(op)
    out = run_ops(domain_ref, read_target, ops, user_email=user_email,
                  correlation_id=correlation_id,
                  timeout_s=min(180, 30 + 3 * sum(len(o.commands) for o in ops)))
    res = dict(zip(names, out))
    nb = res.pop("port_neighbors") or {}
    res["neighbors"] = nb.get("neighbors") or []
    res["protocols"] = nb.get("protocols") or {}
    res["lags"] = (res.get("lags") or {}).get("lags") or {}
    res["port"] = port
    res["is_lag_port"] = False
    return res


def action_steps_text(os_family: str, steps: list) -> list:
    """The CLI lines `steps` render to (for previews and the audit trail)."""
    from shared.switch_ssh_runner import build_action_steps
    return [b["command"] or "(pause)" for b in build_action_steps(os_family, steps)]


def _verify(build, result: dict):
    """(ok, observed) for a completed action session."""
    lines = result.get("lines") or []
    parsed = {}
    for idx, (label, parse) in (build.checks or {}).items():
        line = lines[idx] if idx < len(lines) else None
        if line and line.get("sent"):
            try:
                parsed[label] = parse(line.get("output") or "")
            except Exception:  # noqa: BLE001 — a parser never decides "ok" by crashing
                parsed[label] = {}
    if build.verify is None:
        return False, "no verification"
    try:
        ok, observed = build.verify(parsed)
    except Exception as exc:  # noqa: BLE001
        return False, f"verification could not be evaluated: {exc}"
    return bool(ok), str(observed)


def run_action(domain_ref, action_target: dict, build) -> dict:
    """Send one built action in ONE session with the PRIVILEGED credential
    and verify it. Returns {"state", "stage", "error", "executor",
    "lines": [{command, sent, output, error}], "verified": bool,
    "observed": str}. Never retried. Raises SwitchUnavailable only when
    nothing was sent."""
    asset_like = SimpleNamespace(ip=action_target["ip"], ssh_port=action_target.get("ssh_port") or 22)
    result, executor = run_switch_action(domain_ref, asset_like, action_target["username"],
                                         action_target["password"], build.step_list(),
                                         os_family=action_target["os_family"],
                                         host_key=action_target.get("host_key") or "")
    out = {"state": result.get("state") or "unknown", "stage": result.get("stage") or "",
           "error": result.get("error") or "", "executor": executor,
           "lines": [dict({k: ln.get(k) for k in ("command", "kind", "sent", "error")},
                          output=str(ln.get("output") or "")[:2000])
                     for ln in result.get("lines") or []],
           "verified": False, "observed": ""}
    if out["state"] == "completed":
        out["verified"], out["observed"] = _verify(build, result)
    return out


def save_build(os_family: str):
    """The driver's save-to-startup-config build (its own session)."""
    return _driver(os_family).save_action()


def elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
