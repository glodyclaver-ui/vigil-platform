"""Lecture des voisins LLDP (LLDP-MIB, IEEE 802.1AB) à partir d'un parcours SNMP."""
from dataclasses import dataclass

from ..sanitize import chassis_id, clean

REM = "1.0.8802.1.1.2.1.4.1.1"       # lldpRemTable
MAN = "1.0.8802.1.1.2.1.4.2.1"       # lldpRemManAddrTable
LOC_PORT = "1.0.8802.1.1.2.1.3.7.1.4"  # lldpLocPortDesc
LOC_CHASSIS = "1.0.8802.1.1.2.1.3.2.0"
COLS = {"5": "chassis", "7": "port", "8": "port_desc", "9": "name", "10": "descr"}


@dataclass
class Neighbor:
    local_port: str
    chassis: str
    port: str
    port_desc: str
    name: str
    descr: str
    mgmt_ip: str | None
    suspicious: bool


def parse(rows: list[tuple[str, object]]) -> list[Neighbor]:
    """rows : couples (OID, valeur) des tables lldpLocPortTable, lldpRemTable et lldpRemManAddrTable."""
    local_ports: dict[str, str] = {}
    remote: dict[tuple[str, str], dict] = {}
    mgmt: dict[tuple[str, str], str] = {}
    for oid, value in rows:
        if oid.startswith(LOC_PORT + "."):
            local_ports[oid[len(LOC_PORT) + 1:]] = clean(value, 40)[0]
        elif oid.startswith(REM + "."):
            parts = oid[len(REM) + 1:].split(".")
            if len(parts) != 4 or parts[0] not in COLS:
                continue
            col, _, lport, ridx = parts
            remote.setdefault((lport, ridx), {})[COLS[col]] = value
        elif oid.startswith(MAN + "."):
            parts = oid[len(MAN) + 1:].split(".")
            # colonne . timeMark . port local . index distant . sous-type . longueur . adresse…
            if len(parts) >= 10 and parts[4] == "1" and parts[5] == "4":
                mgmt[(parts[2], parts[3])] = ".".join(parts[6:10])
    out = []
    for (lport, ridx), cols in sorted(remote.items(), key=lambda kv: (int(kv[0][0]), int(kv[0][1]))):
        fields = {k: clean(cols.get(k), 128 if k == "descr" else 64) for k in ("port", "port_desc", "name", "descr")}
        ch = chassis_id(cols.get("chassis"))
        if not ch:
            continue
        out.append(Neighbor(local_port=local_ports.get(lport, f"port {lport}"), chassis=ch,
                            port=fields["port"][0], port_desc=fields["port_desc"][0], name=fields["name"][0],
                            descr=fields["descr"][0], mgmt_ip=mgmt.get((lport, ridx)),
                            suspicious=any(s for _, s in fields.values())))
    return out
