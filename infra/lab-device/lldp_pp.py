"""Agent pass_persist pour net-snmp : les tables « réseau » d'un switch virtuel.

Lancé une fois par racine (argument) :
  .1.0.8802.1.1.2      LLDP-MIB (ports locaux, voisins, adresses de gestion)
  .1.3.6.1.4.1.9.9.23  CISCO-CDP-MIB (cache des voisins CDP)
  .1.3.6.1.2.1.17      BRIDGE-MIB (table des adresses MAC apprises, compteur de changements STP)

Variables (fichiers écrits par entrypoint.sh) :
  voisins LLDP : port_local|chassis|port_distant|desc_port|nom|description|ip_gestion ; …
  voisins CDP  : port_local|nom|port_distant|plateforme|version|ip ; …
  table MAC    : mac|port ; …
Une boucle se simule en créant /tmp/lab-boucle : le compteur STP s'emballe tant qu'il existe.
"""
import os
import sys
import time

LLDP = (1, 0, 8802, 1, 1, 2, 1)
CDP = (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1)
BRIDGE = (1, 3, 6, 1, 2, 1, 17)
STP_CHANGES = BRIDGE + (2, 4, 0)
LOOP_FLAG = "/tmp/lab-boucle"


def oid_t(s):
    return tuple(int(x) for x in s.strip().strip(".").split("."))


def read(name):
    try:
        return open(f"/etc/lab/{name}").read().strip()
    except OSError:
        return ""


def entries(name, fields):
    return [e.split("|") for e in read(name).split(";") if e.count("|") >= fields - 1]


def ifindex():
    try:
        return int(open("/sys/class/net/eth0/ifindex").read())
    except (OSError, ValueError):
        return 2


def build():
    t = {}
    lldp = entries("neighbors", 7)
    cdp = entries("cdp", 6)
    fdb = entries("fdb", 2)
    ports = {}
    for e in lldp:
        ports.setdefault(e[0], len(ports) + 1)
    for _, port in fdb:
        ports.setdefault(port, len(ports) + 1)
    # ---- LLDP
    t[LLDP + (3, 1, 0)] = ("integer", "4")
    t[LLDP + (3, 2, 0)] = ("string", read("chassis"))
    t[LLDP + (3, 3, 0)] = ("string", read("name"))
    for lp, num in ports.items():
        t[LLDP + (3, 7, 1, 3, num)] = ("string", lp)
        t[LLDP + (3, 7, 1, 4, num)] = ("string", lp)
    for lp, ch, rp, rdesc, rname, rdescr, mgmt in lldp:
        idx = (0, ports[lp], 1)
        t[LLDP + (4, 1, 1, 4) + idx] = ("integer", "4")
        t[LLDP + (4, 1, 1, 5) + idx] = ("string", ch)
        t[LLDP + (4, 1, 1, 6) + idx] = ("integer", "5")
        t[LLDP + (4, 1, 1, 7) + idx] = ("string", rp)
        t[LLDP + (4, 1, 1, 8) + idx] = ("string", rdesc)
        t[LLDP + (4, 1, 1, 9) + idx] = ("string", rname)
        t[LLDP + (4, 1, 1, 10) + idx] = ("string", rdescr)
        if mgmt:
            a = tuple(int(x) for x in mgmt.split("."))
            t[LLDP + (4, 2, 1, 3) + idx + (1, 4) + a] = ("integer", "2")
    # ---- CDP (index : ifIndex local . numéro du voisin)
    ifi = ifindex()
    for i, (lp, name, rp, platform, version, ip) in enumerate(cdp, 1):
        idx = (ifi, i)
        if ip:
            t[CDP + (3,) + idx] = ("integer", "1")
            t[CDP + (4,) + idx] = ("octet", " ".join(f"{int(x):02x}" for x in ip.split(".")))
        t[CDP + (5,) + idx] = ("string", version)
        t[CDP + (6,) + idx] = ("string", name)
        t[CDP + (7,) + idx] = ("string", rp)
        t[CDP + (8,) + idx] = ("string", platform)
    # ---- BRIDGE-MIB : adresses MAC apprises -> port de pont (= numéro de port LLDP)
    for mac, port in fdb:
        m = tuple(int(x, 16) for x in mac.split(":"))
        t[BRIDGE + (4, 3, 1, 1) + m] = ("octet", " ".join(f"{x:02x}" for x in m))
        t[BRIDGE + (4, 3, 1, 2) + m] = ("integer", str(ports[port]))
        t[BRIDGE + (4, 3, 1, 3) + m] = ("integer", "3")       # learned
    t[STP_CHANGES] = ("counter", "0")
    return t


def stp_changes():
    """Compteur de changements de topologie : stable, sauf pendant une boucle simulée."""
    try:
        started = os.path.getmtime(LOOP_FLAG)
    except OSError:
        return 3
    return 3 + int((time.time() - started) * 2)


def main():
    root = oid_t(sys.argv[1]) if len(sys.argv) > 1 else LLDP[:6]
    table = {k: v for k, v in build().items() if k[:len(root)] == root}
    keys = sorted(table)
    out = sys.stdout
    while True:
        line = sys.stdin.readline()
        if not line:
            return
        cmd = line.strip().lower()
        if cmd == "ping":
            out.write("PONG\n")
        elif cmd in ("get", "getnext"):
            oid = oid_t(sys.stdin.readline())
            if cmd == "get":
                hit = oid if oid in table else None
            else:
                hit = next((k for k in keys if k > oid), None)
            if hit is None:
                out.write("NONE\n")
            else:
                typ, val = table[hit]
                if hit == STP_CHANGES:
                    val = str(stp_changes())
                out.write("." + ".".join(map(str, hit)) + "\n" + typ + "\n" + val + "\n")
        elif cmd == "set":
            sys.stdin.readline(); sys.stdin.readline()
            out.write("not-writable\n")
        out.flush()


if __name__ == "__main__":
    main()
