"""Découverte par rebond (LLDP), à partir d'un équipement déjà dans l'inventaire.

Garde-fous (docs/DECISIONS.md) :
- un équipement est reconnu par son identifiant de châssis, pas par son adresse : pas de boucle ;
- Vigil n'interroge un voisin que si son adresse est dans les plages autorisées ;
- profondeur et nombre d'équipements bornés, délai par équipement, connexions simultanées limitées ;
- tout ce qu'annonce un voisin est nettoyé et les contenus suspects sont signalés ;
- seule l'empreinte SSH est lue sur un nouvel équipement (aucun identifiant SSH envoyé).
"""
import asyncio
import logging
from dataclasses import asdict, dataclass, field

from ..netguard import AddressRefused, check_address
from ..sanitize import chassis_id
from . import cdp
from .lldp import LOC_CHASSIS, LOC_PORT, MAN, REM, parse

log = logging.getLogger("vigil.discovery")


@dataclass
class Node:
    chassis: str
    name: str
    ip: str | None
    descr: str
    status: str               # seed | known | new | addr_missing | out_of_range | unreachable
    depth: int
    via: dict = field(default_factory=dict)
    fingerprint: str = ""
    suspicious: bool = False
    device_id: str = ""
    reason: str = ""
    protocol: str = "lldp"


class DiscoveryEngine:
    def __init__(self, snmp, allowed: list, known: dict[str, dict], fingerprint_fn, *, max_depth: int,
                 max_nodes: int, concurrency: int, timeout: float, own_addresses=frozenset(), on_progress=None,
                 cancelled=None, fetch_fingerprints: bool = True):
        self.snmp, self.allowed, self.known, self.fp = snmp, allowed, known, fingerprint_fn
        self.max_depth, self.max_nodes, self.timeout = max_depth, max_nodes, timeout
        self.sem = asyncio.Semaphore(concurrency)
        self.own = own_addresses
        self.on_progress = on_progress or (lambda *_: None)
        self.cancelled = cancelled or (lambda: False)
        self.fetch_fingerprints = fetch_fingerprints
        self.nodes: dict[str, Node] = {}
        self.links: list[dict] = []
        self.by_ip = {d["ip"]: d for d in known.values()}
        self.alias: dict[str, str] = {}

    async def _walk(self, ip: str):
        async with self.sem:
            rows = []
            for base in (LOC_PORT, REM, MAN):
                rows += await asyncio.wait_for(self.snmp.walk(ip, base), self.timeout)
            try:                                     # CDP : facultatif (équipements non Cisco)
                cdp_rows = await asyncio.wait_for(self.snmp.walk(ip, cdp.CDP), self.timeout)
                if cdp_rows:
                    rows += cdp_rows + await asyncio.wait_for(self.snmp.walk(ip, cdp.IF_NAME), self.timeout)
            except Exception as e:
                log.debug("CDP illisible sur %s : %s", ip, type(e).__name__)
            chassis = (await asyncio.wait_for(self.snmp.get(ip, [LOC_CHASSIS]), self.timeout)).get(LOC_CHASSIS, b"")
            return rows, chassis

    def _classify(self, n, depth) -> Node:
        known = self.known.get(n.chassis) or (self.by_ip.get(n.mgmt_ip) if n.mgmt_ip else None)
        node = Node(chassis=n.chassis, name=n.name, ip=n.mgmt_ip, descr=n.descr, status="new", depth=depth,
                    suspicious=n.suspicious, protocol="cdp" if n.chassis.startswith("cdp:") else "lldp")
        if known:
            node.status, node.device_id, node.ip = "known", known["id"], known["ip"]
        elif not n.mgmt_ip:
            node.status, node.reason = "addr_missing", "Adresse de gestion absente de l'annonce LLDP."
        else:
            try:
                check_address(n.mgmt_ip, self.allowed, self.own)
            except AddressRefused as e:
                node.status, node.reason = "out_of_range", str(e)
        return node

    async def run(self, seed: dict) -> dict:
        frontier = [(seed["ip"], seed.get("chassis") or f"ip:{seed['ip']}", 0)]
        self.nodes[frontier[0][1]] = Node(chassis=frontier[0][1], name=seed["name"], ip=seed["ip"], descr="",
                                          status="seed", depth=0, device_id=seed["id"])
        interrogated: set[str] = set()
        for depth in range(1, self.max_depth + 1):
            if not frontier or self.cancelled():
                break
            results = await asyncio.gather(*[self._walk(ip) for ip, _, _ in frontier], return_exceptions=True)
            next_frontier = []
            for (ip, key, _), res in zip(frontier, results):
                interrogated.add(ip)
                if isinstance(res, BaseException):
                    if key in self.nodes and self.nodes[key].status not in ("seed", "known"):
                        self.nodes[key].status, self.nodes[key].reason = "unreachable", "Pas de réponse SNMPv3."
                    continue
                rows, own_chassis = res
                real = chassis_id(own_chassis) if own_chassis else ""
                if real and real != key and key in self.nodes:      # l'équipement révèle son vrai châssis
                    node = self.nodes.pop(key)
                    self.alias[key] = real
                    node.chassis = real
                    self.nodes.setdefault(real, node)
                    key = real
                lldp_nb = parse(rows)
                lldp_ips = {n.mgmt_ip for n in lldp_nb if n.mgmt_ip}
                # un voisin vu en LLDP et en CDP n'est compté qu'une fois (LLDP prioritaire)
                cdp_nb = [n for n in cdp.parse(rows) if not (n.mgmt_ip and n.mgmt_ip in lldp_ips)]
                for nb in lldp_nb + cdp_nb:
                    if nb.chassis.startswith("cdp:") and nb.mgmt_ip:
                        same = next((k for k, v in self.nodes.items() if v.ip == nb.mgmt_ip), None)
                        if same:
                            nb.chassis = same
                    self.links.append({"from": key, "local_port": nb.local_port, "to": nb.chassis, "remote_port": nb.port})
                    if nb.chassis in self.nodes:
                        continue
                    if len(self.nodes) >= self.max_nodes:
                        break
                    node = self._classify(nb, depth)
                    node.via = {"chassis": key, "local_port": nb.local_port, "remote_port": nb.port}
                    self.nodes[nb.chassis] = node
                    if node.status in ("new", "known") and node.ip and node.ip not in interrogated and depth < self.max_depth:
                        next_frontier.append((node.ip, nb.chassis, depth))
            # empreintes SSH des nouveaux équipements (lecture seule, sans authentification)
            new = [n for n in self.nodes.values() if n.status == "new" and not n.fingerprint] if self.fetch_fingerprints else []
            fps = await asyncio.gather(*[self.fp(n.ip) for n in new], return_exceptions=True)
            for n, fp in zip(new, fps):
                if isinstance(fp, tuple):
                    n.fingerprint = fp[1]
            self.on_progress(depth, len(self.nodes))
            frontier = next_frontier
        for link in self.links:                       # liens réécrits avec les vrais châssis
            link["from"] = self.alias.get(link["from"], link["from"])
            link["to"] = self.alias.get(link["to"], link["to"])
        stats = {}
        for n in self.nodes.values():
            stats[n.status] = stats.get(n.status, 0) + 1
        return {"nodes": [asdict(n) for n in self.nodes.values()], "links": self.links, "stats": stats,
                "truncated": len(self.nodes) >= self.max_nodes}
