"""Lecture des voisins CDP (CISCO-CDP-MIB) : pour les équipements Cisco où LLDP est désactivé.

CDP n'annonce pas d'identifiant de châssis : le voisin est repéré par son nom (« cdp:<nom> ») et
dédoublonné par son adresse ; s'il est interrogé, son vrai châssis LLDP le remplace.
"""
import ipaddress

from ..sanitize import clean
from .lldp import Neighbor

CDP = "1.3.6.1.4.1.9.9.23.1.2.1.1"     # cdpCacheTable
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"      # ifName (nom du port local à partir de l'ifIndex)
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
COLS = {"3": "addr_type", "4": "addr", "5": "version", "6": "device_id", "7": "port", "8": "platform"}


def _addr(addr_type, raw) -> str | None:
    if addr_type != 1 or not isinstance(raw, (bytes, bytearray)) or len(raw) != 4:
        return None                    # seules les adresses IPv4 (type 1) sont exploitées
    return str(ipaddress.IPv4Address(bytes(raw)))


def parse(rows: list[tuple[str, object]]) -> list[Neighbor]:
    names: dict[str, str] = {}
    cache: dict[tuple[str, str], dict] = {}
    for oid, value in rows:
        for base in (IF_NAME, IF_DESCR):
            if oid.startswith(base + "."):
                names.setdefault(oid[len(base) + 1:], clean(value, 40)[0])
        if oid.startswith(CDP + "."):
            parts = oid[len(CDP) + 1:].split(".")
            if len(parts) == 3 and parts[0] in COLS:
                cache.setdefault((parts[1], parts[2]), {})[COLS[parts[0]]] = value
    out = []
    for (ifi, idx), c in sorted(cache.items(), key=lambda kv: (int(kv[0][0]), int(kv[0][1]))):
        name, s1 = clean(c.get("device_id"), 64)
        if not name:
            continue
        port, s2 = clean(c.get("port"), 64)
        platform, s3 = clean(c.get("platform"), 64)
        version, s4 = clean(c.get("version"), 96)
        descr = f"{platform} · {version}".strip(" ·")[:128]
        out.append(Neighbor(local_port=names.get(ifi, f"ifIndex {ifi}"), chassis=f"cdp:{name.lower()}", port=port,
                            port_desc="", name=name.split(".")[0], descr=descr,
                            mgmt_ip=_addr(c.get("addr_type"), c.get("addr")), suspicious=s1 or s2 or s3 or s4))
    return out
