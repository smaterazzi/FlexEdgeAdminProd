"""
FlexEdgeAdmin — switch topology + switch roles (Locate redesign, 2026-10-28).

What Locate needs to walk from the core to the edge: for a `(switch_ip,
port)` the switch behind that port, if any. Built per switch, in order of
preference:

  1. **NetSight** (`netsight_objects.netsight_ports`, Quick-cached, no SSH):
     `portNeighborAddress` / `portNeighborPortName` per port, by management
     IP. Site Engine fills it for ANY LLDP neighbour with a management
     address (IP phones too), so only addresses of known switches become
     links; ports are named `slot:port` (`1:24`) even on a standalone switch.
  2. **The switch itself over SSH** (`switch_objects.switch_neighbors`,
     Quick-cached) for assets NetSight does not cover — vendor-neutral:
     the driver's `neighbors()` (LLDP and/or CDP; each neighbour says which,
     and the switch's adjacency source label is the protocol actually used:
     `lldp` | `cdp` | `cdp+lldp`), `lags()` and `identity(full=False)` (its
     own base MAC / system name, so other switches' rows can name it).

**Ports.** `canon_port()` is the cross-vendor comparison form
(`switch_objects.canon_port`): `1:24` folds onto `24` (a standalone EXOS
switch prints `24` in `show fdb` / LLDP while NetSight says `1:24`; a stack
prints `1:24` everywhere and never a bare `24`, so the fold cannot
collide), and a Cisco interface name in any spelling folds to its short
form (`GigabitEthernet1/0/24` → `Gi1/0/24`, as CDP prints the far end).

**LAGs.** `show fdb` reports a LAG's MACs on the master port (the lab core:
212 MACs on 51 of the 51-52 LAG, none on 52) while LLDP / NetSight report a
neighbour per member. `Topology.neighbor()` therefore answers for a port
from any member of its LAG group. Groups come from NetSight `lagId` /
`isLagMaster` when Site Engine fills them (it does not on the lab), from
the SSH path's `lags()` (EXOS Load Master column, IOS EtherChannel
summary: members → `PoN`), and — during Locate — from the edge port's own
`port_detail()` (`lag_role` / `lag_members`).

**Identities.** A neighbour is a known switch when its chassis MAC,
management address, system name or short system name (CDP / LLDP names are
often FQDNs: `SW-1.example.net` matches the asset `SW-1`) matches a
SwitchAsset (ip, name), a NetSight device (ip, baseMac, sysName) or a base
MAC learned over SSH. A system name shared by two switches is ignored
(ambiguous). A neighbour with no local port (IOS 12.2 LLDP detail prints
none) cannot be a link of this switch's map — the other side's row still
names it as a reverse link.

**Roles.** `suggest_roles_from()` is pure and explainable — every
suggestion carries the rule that fired (`role_reason`):

  * core — a firewall interface is linked to it (`switch_port_links`),
    or it is among the most connected switches (≥ 3 distinct switch
    neighbours and ≥ 75 % of the best), or it is a core-class model
    (X460 / X465 / X590 / X690 / X870 / Universal 5520+) with ≥ 2
    switch neighbours and ≥ 50 % of the best;
  * then hop distance from the cores (BFS over the switch graph):
    distribution — has switches below it (farther from the core);
    access — no switch below it, however many switches above it.
  No core found → no suggestion (set the core by hand, suggest again).
  Operator-set roles are never overwritten (`role_source = "operator"`),
  and an operator's core seeds the hop distances.

**Redundant (dual-homed) uplinks.** `upstream_links()` lists EVERY link
of a switch to a switch one hop closer to the core — from either side of
the map — not just the one the hop count went through. Links to two or
more *different* upstream switches make the switch `dual_homed` ("access:
no switch below; redundant uplinks to CORE1 + CORE2"). Suggest roles
stores them on every active asset (`uplinks_json`, `dual_homed`, shown as
a badge on /switches/assets); the loader turns them into **hints**: when a
port's other end is not in the map yet (the switch behind it does not
report it — one-way LLDP), it loads the adjacency of the switch the last
Suggest roles found there and the live data confirms the link (or the
record is stale and the port stays an edge). A hint never adds a link by
itself, so a recabled port cannot be kept alive by an old record.
"""

import logging
import re
import threading
from collections import defaultdict, deque
from typing import Optional

from shared.switch_drivers import normalise_mac
from webapp import switch_objects as so
from webapp.netsight_objects import (  # noqa: F401 (seams)
    NetSightUnavailable, netsight_devices, netsight_ports,
)
from webapp.switch_objects import SwitchUnavailable

log = logging.getLogger(__name__)

ROLES = ("core", "distribution", "access")
CORE_FAMILIES = ("X460", "X465", "X590", "X690", "X870")
CORE_UNIVERSAL_MIN = 5520          # Universal platform 5520 / 5720 / 7520 / 7720 …
_CORE_FAMILY_RE = re.compile(r"(?<![A-Za-z0-9])(" + "|".join(CORE_FAMILIES) + r")", re.I)
_UNIVERSAL_RE = re.compile(r"(?<![A-Za-z0-9])(\d{4})[A-Za-z]{0,2}-")
_PAREN_RE = re.compile(r"\(([^)]+)\)")


# ── Pure helpers ─────────────────────────────────────────────────────────

def canon_port(port) -> str:
    """The cross-vendor comparison form of a port name: `1:24` → `24`
    (standalone EXOS vs NetSight's slot:port), `2:28` → `2:28` (a stack's
    second slot keeps its slot), `GigabitEthernet0/1` → `Gi0/1`."""
    return so.canon_port(port)


def _port_sort_key(port: str):
    """Numeric order of `24`, `2:28`, `Gi1/0/24` (an interface-type prefix is
    ignored for the numbers, then breaks ties)."""
    s = str(port)
    prefix = re.match(r"^[A-Za-z\-]*", s).group(0)
    parts = re.split(r"[:/]", s[len(prefix):])
    return tuple(int(p) if p.isdigit() else 0 for p in parts) + (prefix,)


def model_label(asset: dict) -> str:
    """The most specific model text of an asset: the parenthesised model in
    sysDescr (`ExtremeXOS (X460G2-48x-10G4) version …`) unless it is a
    stack, else the model column."""
    for m in _PAREN_RE.finditer(asset.get("sys_descr") or ""):
        text = m.group(1).strip()
        if text and text.lower() != "stack":
            return text
    return (asset.get("model") or "").strip()


def is_core_class_model(asset: dict) -> bool:
    """X460 / X465 / X590 / X690 / X870, or a Universal switch numbered
    5520 or higher, named in sysDescr or the model column."""
    text = f"{asset.get('sys_descr') or ''} {asset.get('model') or ''}"
    if _CORE_FAMILY_RE.search(text):
        return True
    return any(int(m.group(1)) >= CORE_UNIVERSAL_MIN for m in _UNIVERSAL_RE.finditer(text))


class Identity:
    """Which IP a switch identity (management address / chassis MAC /
    system name) belongs to. Only switches FlexEdge knows are in here."""

    def __init__(self):
        self.ips = set()
        self.by_mac = {}
        self.by_name = {}
        self._dup_names = set()
        self.names = {}

    def add(self, ip, *, mac=None, name=None) -> None:
        ip = str(ip or "").strip()
        if not ip:
            return
        self.ips.add(ip)
        m = normalise_mac(mac)
        if m:
            self.by_mac.setdefault(m, ip)
        n = str(name or "").strip().lower()
        if n:
            prev = self.by_name.get(n)
            if prev is not None and prev != ip:
                self._dup_names.add(n)
            else:
                self.by_name[n] = ip
        if name and ip not in self.names:
            self.names[ip] = str(name).strip()

    def resolve(self, *, ip=None, mac=None, name=None, addresses=(), name_short=None) -> Optional[str]:
        for a in ([ip] if ip else []) + list(addresses or ()):
            a = str(a or "").strip()
            if a in self.ips:
                return a
        m = normalise_mac(mac)
        if m and m in self.by_mac:
            return self.by_mac[m]
        for cand in (name, name_short):
            n = str(cand or "").strip().lower()
            if n and n in self.by_name and n not in self._dup_names:
                return self.by_name[n]
        return None

    def name_of(self, ip) -> str:
        return self.names.get(ip, "") or str(ip or "")

    def known_names(self) -> set:
        return set(self.by_name) - set(self._dup_names)      # C-level copies: safe vs. concurrent add()


class Topology:
    """`(switch_ip, canon_port) → neighbour switch`, LAG-aware."""

    def __init__(self):
        self.links = {}                       # (sw, port) -> {"ip", "port", "source"}
        self.lag_master = {}                  # (sw, port) -> master port
        self.lag_members = defaultdict(set)   # (sw, master) -> {ports}
        self.loaded = {}                      # sw -> "netsight" | "lldp" | "cdp" | "cdp+lldp" | "none"
        self.load_errors = {}                 # sw -> reason

    def add_link(self, sw: str, port, nb_ip: str, nb_port="", source: str = "netsight",
                 *, reverse: bool = False) -> None:
        key = (sw, canon_port(port))
        if not key[1] or not nb_ip or nb_ip == sw:
            return
        if reverse and key in self.links:
            return                            # a direct observation always wins
        self.links[key] = {"ip": nb_ip, "port": canon_port(nb_port) if nb_port else "",
                           "source": source + ("-reverse" if reverse else "")}

    def add_lag(self, sw: str, mapping: dict) -> None:
        for p, m in (mapping or {}).items():
            cp, cm = canon_port(p), canon_port(m)
            if not cp or not cm:
                continue
            self.lag_master[(sw, cp)] = cm
            self.lag_members[(sw, cm)].update({cp, cm})

    def lag_group(self, sw: str, port) -> list:
        cp = canon_port(port)
        master = self.lag_master.get((sw, cp)) or (cp if (sw, cp) in self.lag_members else None)
        if master is None:
            return [cp]
        return sorted(self.lag_members.get((sw, master), {cp}) | {cp}, key=_port_sort_key)

    def neighbor(self, sw: str, port) -> Optional[dict]:
        """The switch behind `port` of `sw` — directly, or through any
        member of the port's LAG — as `{"ip", "port", "source", "via_port",
        "lag"}`, or None."""
        cp = canon_port(port)
        hit = self.links.get((sw, cp))
        if hit:
            return dict(hit, via_port=cp, lag=False)
        for q in self.lag_group(sw, cp):
            if q != cp and (sw, q) in self.links:
                return dict(self.links[(sw, q)], via_port=q, lag=True)
        return None

    def neighbors_of(self, sw: str) -> set:
        return {v["ip"] for (s, _p), v in self.links.items() if s == sw}

    def switch_ports(self, sw: str) -> set:
        return {p for (s, p) in self.links if s == sw}

    def graph(self) -> dict:
        """Symmetric `{ip: {neighbour ips}}` over every known link."""
        g = defaultdict(set)
        for (s, _p), v in self.links.items():
            g[s].add(v["ip"])
            g[v["ip"]].add(s)
        return g


def _lag_from_netsight(ports: list) -> dict:
    groups = defaultdict(list)
    for p in ports or []:
        lag_id = str((p or {}).get("lagId") or "").strip()
        name = str((p or {}).get("portName") or "").strip()
        if lag_id and name:
            groups[lag_id].append((name, bool(p.get("isLagMaster"))))
    out = {}
    for members in groups.values():
        masters = [n for n, is_master in members if is_master]
        master = masters[0] if masters else min((n for n, _ in members), key=_port_sort_key)
        for n, _ in members:
            out[n] = master
    return out


def links_from_netsight(sw_ip: str, payload: dict, identity: Identity) -> tuple:
    """`([(port, neighbour_ip, neighbour_port)], lag_map)` from a
    `netsight_ports` payload. Only neighbours that resolve to a known switch
    (a NetSight device or a switch asset) become links: Site Engine fills
    `portNeighborAddress` from LLDP for ANY device that advertises a
    management address — an IP phone on an access port showed up there on
    the lab (2026-11-25) and made the port an "uplink", so the phone (and
    the PC behind it) were reported "behind" it and its switch got the role
    distribution. A real switch missing from the inventory is still caught
    on the edge by the port's own neighbours (`is_switch` tie-breaker)."""
    links = []
    ports = (payload or {}).get("ports") or []
    for p in ports:
        port = str((p or {}).get("portName") or "").strip()
        nb = str((p or {}).get("portNeighborAddress") or "").strip()
        if not port or not nb:
            continue
        ip = identity.resolve(ip=nb)
        if ip and ip != sw_ip:
            links.append((port, ip, str(p.get("portNeighborPortName") or "")))
    return links, _lag_from_netsight(ports)


def resolve_neighbor(identity: Identity, nb: dict) -> Optional[str]:
    """The known switch a neutral NEIGHBOR dict names, or None."""
    return identity.resolve(mac=nb.get("chassis_id"), name=nb.get("system_name"),
                            name_short=nb.get("system_name_short"),
                            addresses=nb.get("mgmt_addresses") or ())


def links_from_neighbors(sw_ip: str, payload: dict, identity: Identity) -> tuple:
    """`([(port, neighbour_ip, neighbour_port, protocol)], lag_map)` from a
    `switch_neighbors` payload: only neighbours that resolve to a known
    switch and name the local port."""
    links = []
    for nb in (payload or {}).get("neighbors") or []:
        ip = resolve_neighbor(identity, nb)
        if ip and ip != sw_ip and nb.get("local_port"):
            links.append((nb["local_port"], ip, nb.get("port_id") or "", nb.get("protocol") or "lldp"))
    return links, dict((payload or {}).get("lags") or {})


def neighbor_source_label(payload: dict) -> str:
    """The protocol(s) a switch's SSH adjacency actually came from:
    `lldp` | `cdp` | `cdp+lldp` (several) — or, when it reported no
    neighbour, the protocols it answered for."""
    used = sorted({nb.get("protocol") for nb in (payload or {}).get("neighbors") or []
                   if nb.get("protocol")})
    if not used:
        used = sorted(p for p, state in ((payload or {}).get("protocols") or {}).items() if state == "ok")
    return "+".join(used) or "lldp"


def apply_links(topo: Topology, sw_ip: str, links: list, lag: dict, source: str) -> None:
    """Add `links` (`(port, nb_ip, nb_port[, protocol])` — the protocol, when
    given, is the link's source label) and the switch's LAG map."""
    for link in links:
        port, nb_ip, nb_port = link[0], link[1], link[2]
        src = link[3] if len(link) > 3 and link[3] else source
        topo.add_link(sw_ip, port, nb_ip, nb_port, src)
        if nb_port:
            topo.add_link(nb_ip, nb_port, sw_ip, port, src, reverse=True)
    topo.add_lag(sw_ip, lag)


# ── Hop distances + upstream links (pure) ────────────────────────────────

def hop_distances(graph: dict, cores) -> dict:
    """`{ip: hops to the nearest core}` — BFS over the switch graph; switches
    with no path to a core are absent."""
    dist = {c: 0 for c in cores}
    q = deque(dist)
    while q:
        u = q.popleft()
        for v in graph.get(u, ()):
            if v not in dist:
                dist[v] = dist[u] + 1
                q.append(v)
    return dist


def _merge_pairs(pairs) -> list:
    """`(upstream_ip, port, neighbor_port)` tuples: drop a half-known link
    (one side's port "") when a fully known one with the same upstream
    switch and the same known port exists; sorted."""
    pairs = set(pairs)
    full = [t for t in pairs if t[1] and t[2]]
    out = [(u, a, b) for (u, a, b) in pairs
           if (a and b) or not any(fu == u and (not a or fa == a) and (not b or fb == b)
                                   for fu, fa, fb in full)]
    return sorted(out, key=lambda t: (t[0], _port_sort_key(t[1]), _port_sort_key(t[2])))


def upstream_links(topo: Topology, dist: dict, ip: str, graph: Optional[dict] = None) -> list:
    """EVERY link from `ip` to a switch one hop closer to the core —
    `[{"ip", "port", "neighbor_port"}]` (`port` = `ip`'s side) — read from
    both sides of the map: `ip`'s own row for the port, or the upstream
    switch's row naming `ip` (a side nobody named stays ""). A LAG or two
    parallel links to the same switch are several entries for ONE upstream
    switch; links to two or more different ones = dual-homed. [] for a core
    and for a switch with no path to one."""
    d = dist.get(ip)
    if not d:
        return []
    graph = topo.graph() if graph is None else graph
    up = {n for n in graph.get(ip, ()) if dist.get(n) == d - 1}
    pairs = []
    for (s, p), v in topo.links.items():
        if s == ip and v["ip"] in up:
            pairs.append((v["ip"], p, v.get("port") or ""))
        elif v["ip"] == ip and s in up:
            pairs.append((s, v.get("port") or "", p))
    return [{"ip": u, "port": a, "neighbor_port": b} for u, a, b in _merge_pairs(pairs)]


def merge_uplinks(*lists) -> list:
    """Union of upstream-link lists (the recorded ones + the live map's),
    one entry per link: `[{"ip", "port", "neighbor_port"}]`."""
    pairs = []
    for links in lists:
        for u in links or []:
            if isinstance(u, dict) and u.get("ip"):
                pairs.append((str(u["ip"]), canon_port(u.get("port") or ""),
                              canon_port(u.get("neighbor_port") or "")))
    return [{"ip": u, "port": a, "neighbor_port": b} for u, a, b in _merge_pairs(pairs)]


def is_dual_homed(uplinks) -> bool:
    """Links to two or more DIFFERENT upstream switches."""
    return len({u.get("ip") for u in uplinks or [] if u.get("ip")}) >= 2


# ── Loader (glue: NetSight first, the switch's own neighbours for the rest)

class TopologyLoader:
    """Adjacency per switch, loaded on demand (`ensure`, the single walk) or
    for everyone at once (`ensure_all`, roles + Locate all). Thread-safe;
    every call runs inside an app context (worker threads get one from
    `switch_objects.run_parallel`)."""

    def __init__(self, domain, targets: dict, assets: list, *, refresh: bool = False,
                 ssh_fallback: bool = True, user_email: str = "",
                 correlation_id: Optional[str] = None):
        self.domain_ref = so.domain_ref_of(domain)
        self.targets = targets or {}
        self.assets = {a["ip"]: a for a in assets or []}
        self.refresh = refresh
        self.ssh_fallback = ssh_fallback
        self.user_email = user_email
        self.correlation_id = correlation_id
        self.topo = Topology()
        self.identity = Identity()
        self.ns_ips = set()
        self.ns_available = False
        self.ns_error = ""
        self.stats = {"netsight": 0, "lldp": 0, "cdp": 0, "none": 0, "cached": 0, "fetched": 0}
        self._lock = threading.RLock()
        self._events = {}
        self._done = {}
        self._nb_payloads = {}
        # (switch, port) → switches whose adjacency named that port at the last
        # Suggest roles (both ends of every recorded upstream link). Only used
        # to decide what to load — never a link by itself.
        self._hints = defaultdict(set)
        for a in self.assets.values():
            self.identity.add(a["ip"], name=a.get("name"))
            for u in a.get("uplinks") or []:
                up_ip = str((u or {}).get("ip") or "").strip()
                if not up_ip or up_ip == a["ip"]:
                    continue
                if u.get("neighbor_port"):
                    self._hints[(up_ip, canon_port(u["neighbor_port"]))].add(a["ip"])
                if u.get("port"):
                    self._hints[(a["ip"], canon_port(u["port"]))].add(up_ip)
        self._init_netsight()

    def _init_netsight(self) -> None:
        try:
            devices, _cv = netsight_devices(self.domain_ref)
        except NetSightUnavailable as exc:
            self.ns_error = exc.reason
            return
        except Exception as exc:  # noqa: BLE001 — topology degrades to the switches' own neighbours
            self.ns_error = str(exc)[:300]
            return
        self.ns_available = True
        for d in devices or []:
            ip = str((d or {}).get("ip") or "").strip()
            if ip:
                self.ns_ips.add(ip)
                self.identity.add(ip, mac=d.get("baseMac"), name=d.get("sysName"))

    def ensure(self, sw_ip: str) -> str:
        """Load `sw_ip`'s adjacency once; returns its source
        (netsight | lldp | cdp | cdp+lldp | none)."""
        with self._lock:
            if sw_ip in self._done:
                return self._done[sw_ip]
            event = self._events.get(sw_ip)
            first = event is None
            if first:
                event = self._events[sw_ip] = threading.Event()
        if not first:                      # another thread is loading it — wait for it
            event.wait(120)
            with self._lock:
                return self._done.get(sw_ip, "none")
        try:
            return self._load(sw_ip)
        finally:
            event.set()

    def _load(self, sw_ip: str) -> str:
        source, error = "none", ""
        if self.ns_available and sw_ip in self.ns_ips:
            try:
                payload, cv = netsight_ports(self.domain_ref, sw_ip, refresh=self.refresh)
                links, lag = links_from_netsight(sw_ip, payload, self.identity)
                with self._lock:
                    apply_links(self.topo, sw_ip, links, lag, "netsight")
                source = "netsight"
                self._count(cv)
            except NetSightUnavailable as exc:
                error = f"NetSight: {exc.reason}"
            except Exception as exc:  # noqa: BLE001
                error = f"NetSight: {str(exc)[:200]}"
        if source == "none" and self.ssh_fallback and sw_ip in self.targets:
            try:
                payload, cv = so.switch_neighbors(self.domain_ref, self.targets[sw_ip],
                                                  refresh=self.refresh, user_email=self.user_email,
                                                  correlation_id=self.correlation_id)
                label = neighbor_source_label(payload)
                with self._lock:
                    if payload.get("base_mac") or payload.get("system_name"):
                        self.identity.add(sw_ip, mac=payload.get("base_mac"),
                                          name=payload.get("system_name"))
                    self._nb_payloads[sw_ip] = (payload, label)
                    links, lag = links_from_neighbors(sw_ip, payload, self.identity)
                    apply_links(self.topo, sw_ip, links, lag, label)
                source = label
                self._count(cv)
            except SwitchUnavailable as exc:
                error = (error + "; " if error else "") + f"SSH neighbours: {exc.reason}"
            except Exception as exc:  # noqa: BLE001
                error = (error + "; " if error else "") + f"SSH neighbours: {str(exc)[:200]}"
        with self._lock:
            self.topo.loaded[sw_ip] = source
            if error and source == "none":
                self.topo.load_errors[sw_ip] = error[:300]
            self.stats[source] = self.stats.get(source, 0) + 1
            self._done[sw_ip] = source
        return source

    def _count(self, cv) -> None:
        with self._lock:
            self.stats["cached" if getattr(cv, "served_from_cache", False) else "fetched"] += 1

    def ensure_all(self, app, ips, *, on_done=None) -> None:
        """Load every switch in `ips` (≤ 8 in parallel), then re-resolve the
        SSH-sourced neighbour rows now that every learned base MAC is known."""
        so.run_parallel(app, list(dict.fromkeys(ips)), self.ensure, on_done=on_done)
        with self._lock:
            for sw_ip, (payload, label) in self._nb_payloads.items():
                links, lag = links_from_neighbors(sw_ip, payload, self.identity)
                apply_links(self.topo, sw_ip, links, lag, label)

    def neighbor(self, sw_ip: str, port) -> Optional[dict]:
        """The switch behind `port` of `sw_ip` (see `Topology.neighbor`). When
        the map has none but the last Suggest roles recorded a link on that
        port (or on another member of its LAG), the adjacency of the switch(es)
        it named is loaded first — typically the other uplink of a dual-homed
        switch whose upstream switch does not report it."""
        self.ensure(sw_ip)
        with self._lock:
            nb = self.topo.neighbor(sw_ip, port)
            if nb is not None:
                return nb
            hinted = sorted({ip for q in self.topo.lag_group(sw_ip, port)
                             for ip in self._hints.get((sw_ip, q), ())} - set(self._done))
        if not hinted:
            return None
        for ip in hinted:
            self.ensure(ip)
        with self._lock:
            return self.topo.neighbor(sw_ip, port)

    def upstream_map(self, ips, cores) -> dict:
        """`{ip: upstream_links(...)}` for `ips` over the map loaded so far,
        hop distances counted from `cores`."""
        with self._lock:
            graph = self.topo.graph()
            dist = hop_distances(graph, cores)
            return {ip: upstream_links(self.topo, dist, ip, graph=graph) for ip in ips}

    def name_of(self, ip: str) -> str:
        a = self.assets.get(ip)
        return (a or {}).get("name") or self.identity.name_of(ip)


# ── Roles (pure) ─────────────────────────────────────────────────────────

def _names(ips, name_of, limit: int = 3) -> str:
    ips = list(ips)
    head = ", ".join(name_of(i) for i in ips[:limit])
    return head + (f" +{len(ips) - limit}" if len(ips) > limit else "")


def _uplink_text(up_ips: list, name_of) -> str:
    """"uplink to A" / "redundant uplinks to A + B" (+ "+ N more" past 3)."""
    if len(up_ips) < 2:
        return f"uplink to {_names(up_ips, name_of)}"
    head = " + ".join(name_of(i) for i in up_ips[:3])
    more = f" + {len(up_ips) - 3} more" if len(up_ips) > 3 else ""
    return f"redundant uplinks to {head}{more}"


def suggest_roles_from(assets: list, topo: Topology, fw_links: dict,
                       name_of=None) -> dict:
    """`{ip: {"role", "reason", "uplinks", "dual_homed"}}` for every asset
    (role "" when no rule fires). `uplinks` = every link towards the core
    (`upstream_links`, with the upstream switch's name), for operator-set
    roles too. Pure — see the module docstring for the rules."""
    name_of = name_of or (lambda ip: ip)
    graph = topo.graph()
    ips = [a["ip"] for a in assets]
    deg = {ip: len(graph.get(ip, ())) for ip in ips}
    max_deg = max(deg.values(), default=0)
    out = {}

    # An operator's role is never second-guessed: their cores seed the walk
    # below, their other roles are reported back unchanged.
    op_role = {a["ip"]: a["role"] for a in assets
               if a.get("role_source") == "operator" and a.get("role") in ROLES}
    cores = []
    for a in assets:
        ip, d = a["ip"], deg[a["ip"]]
        if ip in op_role:
            out[ip] = {"role": op_role[ip], "reason": "set by an operator"}
            if op_role[ip] == "core":
                cores.append(ip)
            continue
        facts = []
        fw = int(fw_links.get(ip) or 0)
        if fw:
            facts.append(f"firewall plugged in ({fw} link{'s' if fw != 1 else ''})")
        top = d >= 3 and max_deg and d >= 0.75 * max_deg
        if top:
            facts.append(f"{d} switch neighbours (most connected)")
        core_model = is_core_class_model(a)
        if core_model and d >= 2 and d >= 0.5 * max_deg:
            facts.append(f"core-class model {model_label(a) or a.get('model') or ''}".strip())
        if fw or top or (core_model and d >= 2 and d >= 0.5 * max_deg):
            cores.append(ip)
            out[ip] = {"role": "core", "reason": ("core: " + "; ".join(facts))[:255]}

    dist = hop_distances(graph, cores)
    uplinks = {}
    for ip in ips:
        links = upstream_links(topo, dist, ip, graph=graph)
        uplinks[ip] = sorted(({"ip": u["ip"], "name": name_of(u["ip"]), "port": u["port"],
                               "neighbor_port": u["neighbor_port"]} for u in links),
                             key=lambda u: (u["name"].lower(), u["ip"], _port_sort_key(u["port"])))

    for a in assets:
        ip = a["ip"]
        if ip in out:
            continue
        nbrs = graph.get(ip, set())
        if not nbrs:
            out[ip] = {"role": "", "reason": "no switch neighbour known (NetSight / LLDP / CDP)"}
            continue
        if ip not in dist:
            out[ip] = {"role": "", "reason": (
                "no path to a core in the known topology" if cores else
                "no core identified (no firewall link, core-class model or most-connected "
                "switch) — set the core by hand, then Suggest roles again")}
            continue
        # Every switch one hop closer to the core — two or more = redundant uplinks.
        up = list(dict.fromkeys(u["ip"] for u in uplinks[ip]))
        down = sorted((n for n in nbrs if dist.get(n) == dist[ip] + 1), key=name_of)
        if down:
            reason = (f"distribution: {len(down)} switch{'es' if len(down) != 1 else ''} below "
                      f"({_names(down, name_of)}); {_uplink_text(up, name_of)}")
            out[ip] = {"role": "distribution", "reason": reason[:255]}
        else:
            # A leaf: access, however many switches it is wired to above it.
            edge_ports = ""
            if a.get("port_count"):
                n = max(int(a["port_count"]) - len(topo.switch_ports(ip)), 0)
                edge_ports = f"; {n} non-switch port{'s' if n != 1 else ''}"
            reason = f"access: no switch below; {_uplink_text(up, name_of)}{edge_ports}"
            out[ip] = {"role": "access", "reason": reason[:255]}

    for ip, entry in out.items():
        links = uplinks.get(ip, []) if entry["role"] != "core" else []
        entry["uplinks"] = links
        entry["dual_homed"] = is_dual_homed(links)
    return out


# ── Roles (glue) ─────────────────────────────────────────────────────────

def suggest_roles(domain, *, refresh: bool = False, user_email: str = "") -> dict:
    """Build the Domain's topology, suggest a role per active asset and
    write it where the operator has not set one; record every active
    asset's upstream links + `dual_homed` (operator-set ones too — cabling
    is not a decision). Commits; audits `switches/roles.suggest`. Returns a
    summary dict."""
    import json

    from flask import current_app
    from shared.db import db
    from shared.logging import audit
    from webapp.models import SwitchAsset, SwitchPortLink

    targets, _skipped, assets = so.switch_targets(domain.id)
    loader = TopologyLoader(domain, targets, assets, refresh=refresh, user_email=user_email)
    loader.ensure_all(current_app._get_current_object(), [a["ip"] for a in assets])
    fw_links = defaultdict(int)
    for link in SwitchPortLink.query.filter_by(domain_id=domain.id).all():
        fw_links[link.switch_ip] += 1
    proposal = suggest_roles_from(assets, loader.topo, fw_links, name_of=loader.name_of)

    summary = {"core": 0, "distribution": 0, "access": 0, "unknown": 0, "kept": 0,
               "changed": 0, "dual_homed": 0, "topology": dict(loader.stats),
               "netsight_error": loader.ns_error}
    for a in SwitchAsset.query.filter_by(domain_id=domain.id, is_active=True).all():
        p = proposal.get(a.ip) or {"role": "", "reason": "", "uplinks": [], "dual_homed": False}
        a.uplinks_json = json.dumps(p.get("uplinks") or [], separators=(",", ":"))
        a.dual_homed = bool(p.get("dual_homed"))
        summary["dual_homed"] += int(a.dual_homed)
        if a.role_source == "operator":
            summary["kept"] += 1
            continue
        summary[p["role"] or "unknown"] += 1
        new = (p["role"], "suggested" if p["role"] else "", p["reason"][:255])
        if (a.role, a.role_source, a.role_reason) != new:
            a.role, a.role_source, a.role_reason = new
            summary["changed"] += 1
    db.session.commit()
    audit("switches", "roles.suggest", target=getattr(domain, "slug", str(domain.id)),
          detail=("core=%(core)d distribution=%(distribution)d access=%(access)d "
                  "unknown=%(unknown)d kept=%(kept)d changed=%(changed)d "
                  "dual_homed=%(dual_homed)d" % summary
                  + " topology netsight=%(netsight)d lldp=%(lldp)d cdp=%(cdp)d none=%(none)d"
                  % loader.stats),
          domain_id=domain.id, user_email=user_email or None)
    return summary
