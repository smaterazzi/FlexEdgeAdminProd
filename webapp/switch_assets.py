"""
FlexEdgeAdmin — Switch assets + per-Domain switch SSH credentials
(Locate-host-on-switch-port, workstream A).

Two Domain-scoped tables (webapp/models.py):

- `switch_assets` (`SwitchAsset`) — every switch FlexEdge knows about:
  what NetSight reports (`source='netsight'`, upserted by
  `sync_from_netsight`) plus switches the operator typed in by hand
  (`source='manual'`). Carries the SSH endpoint (`ssh_port`, pinned
  `ssh_host_key`) and an optional per-switch `credential_id`.
- `switch_credentials` (`SwitchCredential`) — SSH logins, Fernet-encrypted
  password, one `is_default` per Domain. `credential_for(asset)` resolves
  the per-switch override → Domain default → None. Port actions (2026-11-16)
  add PRIVILEGED credentials (`is_privileged`, Super Admin only) with their
  own default and per-switch `action_credential_id`:
  `credential_for(asset, purpose="action")` never falls back to a read
  credential and reads never resolve a privileged one.

Pure helpers (`os_family_from_sysdescr`, `vendor_from_sysdescr`) have no
Flask dependency so they're unit-tested without an app. `sync_from_netsight`
reads through `webapp.netsight_objects` (the single NetSight read entry
point — routing to an agent and the `netsight.*` cache happen there) and
never deletes: a switch Site Engine stops reporting is flipped
`is_active=False` so pinned host keys and credential bindings survive.
"""

import logging
import re
from datetime import datetime, timezone

log = logging.getLogger(__name__)

OS_FAMILIES = ("exos", "ios", "voss", "isw", "unknown")
VENDORS = ("extreme", "cisco", "unknown")
FAMILY_VENDOR = {"exos": "extreme", "voss": "extreme", "isw": "extreme", "ios": "cisco"}
# What the asset form's OS-family select shows next to each value.
OS_FAMILY_LABELS = {
    "exos": "exos — ExtremeXOS / Switch Engine",
    "ios": "ios — Cisco classic IOS 12.x (unverified)",
    "voss": "voss — VOSS / Fabric Engine (no driver yet)",
    "isw": "isw — Extreme ISW (no driver yet)",
    "unknown": "unknown",
}

# Ordered: first match wins. "Switch Engine" is the XIQ-era name of EXOS,
# "Fabric Engine" the XIQ-era name of VOSS.
_OS_MARKERS = (
    ("extremexos", "exos"),
    ("switch engine", "exos"),
    ("voss", "voss"),
    ("fabric engine", "voss"),
    ("isw", "isw"),
)

# Cisco classic IOS (12.x on Catalyst): "Cisco IOS Software, C2960 Software
# (…)" (12.2) or "Cisco Internetwork Operating System Software … IOS (tm)"
# (12.1). IOS-XE ("IOS-XE Software", "IOS XE", Catalyst 9k / 3650 / 3850)
# and NX-OS are different CLIs the ios driver does not claim → unknown.
_CISCO_IOS_RE = re.compile(r"cisco ios software|cisco internetwork operating system software")
_CISCO_NOT_CLASSIC_RE = re.compile(r"ios[\s\-_]?xe|nx-os|nxos|nexus|ios-xr|ios xr"
                                   # IOS-XE 16+/17+ often has no "XE" in sysDescr: a
                                   # bracketed release-train codename ("Cisco IOS Software
                                   # [Everest], …") or a 16.x / 17.x version gives it away.
                                   r"|cisco ios software \[|version 1[6-9]\.")


def os_family_from_sysdescr(sys_descr: str) -> str:
    """Map a switch's sysDescr (or product/family text) to an OS family:
    ``exos`` / ``ios`` / ``voss`` / ``isw`` / ``unknown``. Case-insensitive.
    Cisco: classic IOS only — IOS-XE / NX-OS / IOS-XR stay ``unknown``."""
    text = (sys_descr or "").lower()
    if not text:
        return "unknown"
    if _CISCO_IOS_RE.search(text):
        return "unknown" if _CISCO_NOT_CLASSIC_RE.search(text) else "ios"
    if _CISCO_NOT_CLASSIC_RE.search(text) or text.startswith("cisco"):
        return "unknown"
    for marker, family in _OS_MARKERS:
        if marker in text:
            return family
    return "unknown"


def vendor_from_sysdescr(sys_descr: str) -> str:
    """``extreme`` when the sysDescr identifies an Extreme OS family (or
    names Extreme explicitly), ``cisco`` for anything Cisco, else
    ``unknown``."""
    text = (sys_descr or "").lower()
    fam = os_family_from_sysdescr(text)
    if fam in FAMILY_VENDOR:
        return FAMILY_VENDOR[fam]
    if "cisco" in text:
        return "cisco"
    if "extreme" in text:
        return "extreme"
    return "unknown"


def _utcnow():
    return datetime.now(timezone.utc)


def _s(value, limit: int = 255) -> str:
    """Stringify a NetSight field defensively (None → "", trimmed)."""
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _int_or_none(value):
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


# ── NetSight sync ────────────────────────────────────────────────────────

def _classify(sys_descr: str, product: str, family: str) -> tuple[str, str]:
    """(vendor, os_family) from the richest text available."""
    for text in (sys_descr, product, family):
        fam = os_family_from_sysdescr(text)
        if fam != "unknown":
            return FAMILY_VENDOR.get(fam, "unknown"), fam
    joined = " ".join(t for t in (sys_descr, product, family) if t)
    return vendor_from_sysdescr(joined), "unknown"


def sync_from_netsight(domain) -> dict:
    """Upsert the Domain's switch inventory from NetSight.

    Returns ``{"added", "updated", "deactivated", "unchanged"}``. Reads the
    device list through `netsight_devices` and, per device, `netsight_device`
    for `deviceData` (productName / serialNumber / physicalPortCount /
    sysDescr); a failing detail call still upserts what the list gave.
    Manual rows keep their name; NetSight-sourced rows not reported any more
    are deactivated, never deleted. Commits; audits ``switches/assets.sync``.
    """
    from shared.db import db
    from shared.logging import audit
    from webapp.models import SwitchAsset
    from webapp.netsight_objects import netsight_device, netsight_devices

    devices, _cv = netsight_devices(domain)
    now = _utcnow()
    summary = {"added": 0, "updated": 0, "deactivated": 0, "unchanged": 0}

    existing = {a.ip: a for a in SwitchAsset.query.filter_by(domain_id=domain.id).all()}
    seen_ips = set()

    for dev in devices or []:
        ip = _s((dev or {}).get("ip"), 45)
        if not ip or ip in seen_ips:
            continue
        seen_ips.add(ip)

        detail = {}
        try:
            full, _ = netsight_device(domain, ip)
            detail = dict((full or {}).get("deviceData") or {})
        except Exception as exc:  # noqa: BLE001 — list data is still worth keeping
            log.warning("switch sync: deviceData for %s unavailable: %s", ip, exc)

        sys_descr = _s(detail.get("sysDescr"), 4000)
        product = _s(detail.get("productName"), 128)
        family = _s(dev.get("deviceDisplayFamily"), 128)
        vendor, os_family = _classify(sys_descr, product, family)
        incoming = {
            "name": _s(dev.get("sysName") or dev.get("nickName"), 255),
            "vendor": vendor,
            "model": product or family,
            "os_family": os_family,
            "firmware": _s(dev.get("firmware"), 128),
            "serial": _s(detail.get("serialNumber"), 128),
            "port_count": _int_or_none(detail.get("physicalPortCount")),
            "sys_descr": sys_descr,
            "site": _s(dev.get("sitePath"), 255),
        }

        asset = existing.get(ip)
        if asset is None:
            asset = SwitchAsset(domain_id=domain.id, ip=ip, source="netsight", is_active=True)
            for k, v in incoming.items():
                setattr(asset, k, v)
            asset.last_seen_at = now
            db.session.add(asset)
            summary["added"] += 1
            continue

        if asset.source == "manual":
            # Operator-owned identity: refresh only what NetSight knows better.
            fields = {k: incoming[k] for k in ("firmware", "sys_descr", "serial", "port_count")}
            if asset.os_family == "unknown" and os_family != "unknown":
                fields["os_family"], fields["vendor"] = os_family, vendor
        else:
            fields = incoming
            if not asset.is_active:
                fields = dict(fields, is_active=True)
            if asset.source == "discovered":
                # NetSight reports a switch discovery had proposed: NetSight is the
                # stronger source (its IP comes from Site Engine) — the row becomes
                # a NetSight row and leaves the approval queue.
                fields = dict(fields, source="netsight", discovery_state="")

        changed = False
        for k, v in fields.items():
            if k == "port_count" and v is None:
                continue
            if getattr(asset, k) != v:
                setattr(asset, k, v)
                changed = True
        asset.last_seen_at = now
        summary["updated" if changed else "unchanged"] += 1

    for ip, asset in existing.items():
        if ip not in seen_ips and asset.source == "netsight" and asset.is_active:
            asset.is_active = False
            summary["deactivated"] += 1

    db.session.commit()
    detail_str = ", ".join(f"{k}={v}" for k, v in summary.items())
    audit("switches", "assets.sync", target=getattr(domain, "slug", str(domain.id)),
          detail=f"{len(seen_ips)} device(s) from NetSight: {detail_str}",
          domain_id=domain.id)
    return summary


# ── Credential resolution ────────────────────────────────────────────────

def default_credential(domain_id: int, *, privileged: bool = False):
    """The Domain's default READ credential — or, with `privileged=True`, its
    default privileged (action) credential. Each kind has its own default."""
    from webapp.models import SwitchCredential
    return (SwitchCredential.query
            .filter_by(domain_id=domain_id, is_default=True, is_privileged=bool(privileged))
            .order_by(SwitchCredential.id)
            .first())


def default_action_credential(domain_id: int):
    return default_credential(domain_id, privileged=True)


def credential_for(asset, purpose: str = "read"):
    """The SSH credential to use for `asset`, never crossing Domains.

    * `purpose="read"` (every read feature): the asset's own binding, else
      the Domain's read default — a PRIVILEGED credential is never returned,
      even if one were bound.
    * `purpose="action"` (port actions only): the asset's action binding,
      else the Domain's privileged default — NEVER a read credential (no
      fallback), so None when the Domain has no privileged credential."""
    if asset is None:
        return None
    if purpose == "action":
        cred = getattr(asset, "action_credential", None)
        if cred is not None and cred.domain_id == asset.domain_id and cred.is_privileged:
            return cred
        return default_action_credential(asset.domain_id)
    if purpose != "read":
        raise ValueError(f"unknown credential purpose {purpose!r}")
    cred = getattr(asset, "credential", None)
    if cred is not None and cred.domain_id == asset.domain_id and not cred.is_privileged:
        return cred
    return default_credential(asset.domain_id)
