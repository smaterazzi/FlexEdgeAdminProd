"""shared.switch_drivers — vendor "drivers" for switch CLI output.

A driver knows (1) which CLI command to send for a given *command id* and
(2) how to turn the raw text that comes back into plain dicts/lists. Drivers
are **stdlib-only and pure** — no SSH, no Flask, no network — so the same code
runs inside the webapp, the CLI and the remote agent (which embeds modules
verbatim). Transport lives elsewhere; a driver only ever sees text.

Every parser is tolerant: lines it does not understand are skipped, partial
data is returned, nothing raises on unexpected input.

Two layers per driver:

* the **neutral contract** (`contract.py`) — operations (`fdb_lookup`,
  `fdb_table`, `port_detail`, `poe_port`, `neighbors`, `port_neighbors`,
  `lags`, `identity`) that return runner command specs + a parser producing
  vendor-neutral shapes. This is what the webapp uses, and only through
  `webapp/switch_objects.py`:

      op = get_driver("exos").operation("fdb_lookup", mac="aa:bb:cc:dd:ee:ff")
      op.commands  -> [{"command_id": "fdb_mac", "args": {"mac": "aa:bb:cc:dd:ee:ff"}}]
      op.parse(results) -> {"rows": [...], "total": ..., "aging_s": ...}

* the **low-level parsers** underneath (`parse_fdb`, `parse_lldp_neighbors`,
  …) — one per CLI command, vendor-shaped, tested against fixtures.
"""
from __future__ import annotations

import re
from typing import Optional

__all__ = ["DRIVERS", "get_driver", "normalise_mac", "UnknownDriver", "families",
           "implements_contract"]

_HEX12 = re.compile(r"^[0-9a-f]{12}$")


def normalise_mac(value) -> Optional[str]:
    """Return a MAC in lowercase colon form, or None when `value` is not a MAC.

    Accepts ``aa:bb:cc:dd:ee:ff``, ``AA-BB-CC-DD-EE-FF``, ``aabb.ccdd.eeff``,
    ``aabbccddeeff`` and mixed case; surrounding whitespace is ignored.
    """
    if value is None:
        return None
    s = str(value).strip().lower()
    if not s:
        return None
    digits = re.sub(r"[:\-\.\s]", "", s)
    if not _HEX12.match(digits):
        return None
    # Reject separators used inconsistently (e.g. "aa:bb-cc:dd:ee:ff") only
    # when they are present at all — plain 12-hex is fine.
    seps = set(re.findall(r"[:\-\.]", s))
    if len(seps) > 1:
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


class UnknownDriver(KeyError):
    """Raised by get_driver() for an os_family no driver claims."""


def _build_registry():
    from .exos import ExosDriver   # local import keeps the package import light

    from .ios import IosDriver     # Cisco Catalyst classic IOS 12.x — UNVERIFIED (synthetic fixtures)

    reg = {"exos": ExosDriver, "ios": IosDriver}
    for cls in (ExosDriver, IosDriver):
        for alias in getattr(cls, "aliases", ()):
            reg.setdefault(alias, cls)
    return reg


DRIVERS = _build_registry()


def get_driver(os_family: str):
    """Instantiate the driver for `os_family` (case-insensitive; aliases accepted)."""
    key = (os_family or "").strip().lower().replace("_", "-")
    cls = DRIVERS.get(key)
    if cls is None:
        raise UnknownDriver(f"no switch driver for os_family {os_family!r} (known: {sorted(DRIVERS)})")
    return cls()


def implements_contract(driver) -> bool:
    """True when `driver` (class or instance) implements every operation of
    the neutral contract (shared/switch_drivers/contract.py) plus
    `canon_port` / `is_lag_port`. Only such drivers are used by features."""
    from .contract import OPERATIONS
    return all(callable(getattr(driver, "op_" + n, None)) for n in OPERATIONS) and \
        callable(getattr(driver, "canon_port", None)) and callable(getattr(driver, "is_lag_port", None))


def implements_actions(driver) -> bool:
    """True when `driver` implements every port action of the contract or
    declares it unsupported (`ACTION_UNSUPPORTED[action] = reason`), plus
    `save_action()`."""
    from .contract import ACTIONS
    unsupported = getattr(driver, "ACTION_UNSUPPORTED", {}) or {}
    return all(callable(getattr(driver, "act_" + a, None)) or bool(unsupported.get(a))
               for a in ACTIONS) and callable(getattr(driver, "save_action", None))


def families() -> list:
    """The canonical os_family of every registered driver (aliases folded)."""
    return sorted({cls.os_family for cls in DRIVERS.values()})
