"""Décodage des trames écoutées par la sonde : en-têtes ARP et DHCP uniquement, jamais le contenu du trafic."""
import ipaddress
import struct

ETH_ARP, ETH_IP, ETH_VLAN = 0x0806, 0x0800, 0x8100
DHCP_TYPES = {2: "offer", 5: "ack"}


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def ip_str(b: bytes) -> str:
    return str(ipaddress.IPv4Address(b))


def frame(data: bytes) -> dict | None:
    """Renvoie {"type": "arp"|"dhcp", ...} ou None. Toute trame tronquée ou étrange est ignorée."""
    if len(data) < 14:
        return None
    src = data[6:12]
    etype = struct.unpack("!H", data[12:14])[0]
    off = 14
    if etype == ETH_VLAN and len(data) >= 18:
        etype = struct.unpack("!H", data[16:18])[0]
        off = 18
    if etype == ETH_ARP:
        a = data[off:off + 28]
        if len(a) < 28 or a[0:2] != b"\x00\x01" or a[2:4] != b"\x08\x00" or a[4] != 6 or a[5] != 4:
            return None
        op = struct.unpack("!H", a[6:8])[0]
        return {"type": "arp", "op": op, "eth_src": mac_str(src), "mac": mac_str(a[8:14]), "ip": ip_str(a[14:18]),
                "target_ip": ip_str(a[24:28])}
    if etype == ETH_IP:
        ip = data[off:]
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
            return None
        ihl = (ip[0] & 0x0F) * 4
        udp = ip[ihl:]
        if len(udp) < 8:
            return None
        sport, dport = struct.unpack("!HH", udp[0:4])
        if sport != 67 or dport != 68:
            return None
        b = udp[8:]
        if len(b) < 240 or b[0] != 2 or b[236:240] != b"\x63\x82\x53\x63":
            return None
        opts, i = {}, 240
        while i < len(b) and b[i] != 255:
            if b[i] == 0:
                i += 1
                continue
            if i + 1 >= len(b):
                break
            code, ln = b[i], b[i + 1]
            opts[code] = b[i + 2:i + 2 + ln]
            i += 2 + ln
        kind = DHCP_TYPES.get(opts.get(53, b"\x00")[0] if opts.get(53) else 0)
        if not kind:
            return None
        server = ip_str(opts[54]) if len(opts.get(54, b"")) == 4 else ip_str(ip[12:16])
        gw = ip_str(opts[3][:4]) if len(opts.get(3, b"")) >= 4 else ""
        return {"type": "dhcp", "msg": kind, "mac": mac_str(src), "ip": ip_str(ip[12:16]), "server": server,
                "offered": ip_str(b[16:20]), "gateway": gw}
    return None


def arp_request(src_mac: bytes, src_ip: str, target_ip: str) -> bytes:
    """Demande ARP « qui a cette adresse ? » (diffusion) : sert à apprendre la vraie MAC des équipements inscrits."""
    return (b"\xff" * 6 + src_mac + struct.pack("!H", ETH_ARP) +
            struct.pack("!HHBBH", 1, ETH_IP, 6, 4, 1) + src_mac + ipaddress.IPv4Address(src_ip).packed +
            b"\x00" * 6 + ipaddress.IPv4Address(target_ip).packed)
