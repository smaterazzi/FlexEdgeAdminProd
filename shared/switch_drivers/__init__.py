"""shared.switch_drivers — vendor "drivers" for switch CLI output.

A driver knows (1) which CLI command to send for a given *command id* and
(2) how to turn the raw text that comes back into plain dicts/lists. Drivers
are **stdlib-only and pure** — no SSH, no Flask, no network — so the same code
runs inside the webapp, the CLI and the remote agent (which embeds modules
verbatim). Transport lives elsewhere; a driver only ever sees text.

Every parser is tolerant: lines it does not understand are skipped, partial
data is returned, nothing raises on unexpected input.

    from shared.switch_drivers import get_driver, normalise_mac
    drv = get_driver("exos")            # or "switch-engine"
    drv.commands("fdb_mac", mac="aa:bb:cc:dd:ee:ff")   -> "show fdb aa:bb:cc:dd:ee:ff"
    drv.parse_fdb(text)                 -> [{"mac": ..., "port": ..., ...}, ...]
"""
from __future__ import annotations

import re
from typing import Optional

__all__ = ["DRIVERS", "get_driver", "normalise_mac", "UnknownDriver"]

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

    reg = {"exos": ExosDriver}
    for alias in getattr(ExosDriver, "aliases", ()):
        reg.setdefault(alias, ExosDriver)
    return reg


DRIVERS = _build_registry()


def get_driver(os_family: str):
    """Instantiate the driver for `os_family` (case-insensitive; aliases accepted)."""
    key = (os_family or "").strip().lower().replace("_", "-")
    cls = DRIVERS.get(key)
    if cls is None:
        raise UnknownDriver(f"no switch driver for os_family {os_family!r} (known: {sorted(DRIVERS)})")
    return cls()
