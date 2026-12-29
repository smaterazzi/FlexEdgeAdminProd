"""Every firewall interface of a Domain, for the DHCP Scopes page.

The page lists tracked DHCP scopes. With "Show all interfaces" on, it also
lists the interfaces that are NOT a tracked scope, so the operator sees the
whole interface plan of each firewall in one place.

Read-only, and only through ``webapp.domain_objects`` (the shared SMC read
cache): ``engines`` + ``cluster`` for the interfaces, ``scopes`` to tell a
DHCP-enabled interface that was never discovered from one without DHCP.
One failing engine never blanks the others.
"""

from __future__ import annotations

import ipaddress
import logging

log = logging.getLogger(__name__)

# What an interface is, DHCP-wise, when it is not a tracked scope.
NO_DHCP = "no_dhcp"                  # no internal DHCP server on it in SMC
NOT_DISCOVERED = "not_discovered"    # DHCP server on in SMC, never discovered
HIDDEN_SCOPE = "hidden_scope"        # tracked, hidden (engine credentials)
UNKNOWN = "unknown"                  # the DHCP state could not be read


def interface_label(interface_id: str, vlan_id: str = "") -> str:
    """``("1", "42")`` → ``"1.42"`` — the form `dhcp_scopes.interface_id` uses."""
    return f"{interface_id}.{vlan_id}" if vlan_id else str(interface_id)


def _network(address: str, network_value: str) -> str:
    """The subnet an interface address sits in, as CIDR ("" when unknown)."""
    nv = (network_value or "").strip()
    addr = (address or "").strip()
    try:
        if "/" in nv:
            return str(ipaddress.ip_network(nv, strict=False))
        if addr and nv:
            return str(ipaddress.ip_interface(f"{addr}/{nv}").network)
    except ValueError:
        pass
    return nv


def _sort_key(label: str):
    out = []
    for part in str(label).split("."):
        out.append((0, int(part), "") if part.isdigit() else (1, 0, part))
    return out


def untracked_interfaces(domain, cfg: dict, *, shown: set, hidden: set,
                         refresh: bool = False) -> dict:
    """Interfaces of the Domain's firewalls that are not a scope shown above.

    ``shown`` / ``hidden`` are sets of ``(engine_name, interface_id)`` of the
    tracked scopes the page shows / hides. Returns::

        {"rows": [{engine_name, interface_id, label, zone, subnets, addresses, state}],
         "errors": ["<engine>: <reason>"], "engines": N,
         "cached": bool, "age_seconds": int | None}
    """
    from webapp import domain_objects

    out = {"rows": [], "errors": [], "engines": 0, "cached": True, "age_seconds": None}
    if domain is None:
        return out
    try:
        engines, cv = domain_objects.engines(domain, cfg, refresh=refresh)
    except Exception as exc:                                  # noqa: BLE001
        log.warning("all-interfaces: engine list failed: %s", exc)
        out["errors"].append(f"engine list: {exc}")
        out["cached"] = False
        return out
    metas = [cv]

    for eng in sorted(engines, key=lambda e: (e.name or "").lower()):
        name = eng.name
        try:
            detail, cv = domain_objects.cluster(domain, cfg, name, refresh=refresh)
        except Exception as exc:                              # noqa: BLE001
            log.warning("all-interfaces: %s: %s", name, exc)
            out["errors"].append(f"{name}: {exc}")
            continue
        metas.append(cv)
        out["engines"] += 1

        # Which interfaces run a DHCP server in SMC (None = could not read).
        try:
            scope_dicts, cv = domain_objects.scopes(domain, cfg, name, refresh=refresh)
            dhcp_ids = {str(s.get("interface_id", "")) for s in scope_dicts}
            metas.append(cv)
        except Exception as exc:                              # noqa: BLE001
            log.warning("all-interfaces: %s: DHCP state unreadable: %s", name, exc)
            out["errors"].append(f"{name}: DHCP state not readable ({exc})")
            dhcp_ids = None

        seen = set()
        rows = []
        for iface in (detail.interfaces if detail else []) or []:
            label = interface_label(iface.interface_id, iface.vlan_id)
            if not label or label in seen:
                continue
            seen.add(label)
            if (name, label) in shown:
                continue
            subnets, addresses = [], []
            for a in iface.addresses or []:
                net = _network(a.address, a.network_value)
                if net and net not in subnets:
                    subnets.append(net)
                if a.address and a.address not in addresses:
                    addresses.append(a.address)
            if (name, label) in hidden:
                state = HIDDEN_SCOPE
            elif dhcp_ids is None:
                state = UNKNOWN
            elif label in dhcp_ids:
                state = NOT_DISCOVERED
            else:
                state = NO_DHCP
            # label = the interface's Comment in SMC (what a tracked scope
            # shows as its name). zone is SMC's zone reference — often an
            # API link, not a name, so only a plain name is kept.
            zone = iface.zone or ""
            if "://" in zone:
                zone = ""
            rows.append({"engine_name": name, "interface_id": label,
                         "label": getattr(iface, "comment", "") or "",
                         "zone": zone, "subnets": subnets,
                         "addresses": addresses, "state": state})
        rows.sort(key=lambda r: _sort_key(r["interface_id"]))
        out["rows"].extend(rows)

    metas = [m for m in metas if m is not None]
    out["cached"] = bool(metas) and all(getattr(m, "served_from_cache", False) for m in metas)
    ages = [getattr(m, "age_seconds", None) for m in metas]
    ages = [a for a in ages if a is not None]
    out["age_seconds"] = int(max(ages)) if ages else None
    return out
