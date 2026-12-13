"""Sonde passive : décodage des trames et détections (nouvel appareil, usurpation ARP, DHCP pirate)."""
import ipaddress
import struct

from app.probe.engine import ProbeEngine
from app.probe.parse import arp_request, frame

ROUTER = bytes.fromhex("525400990011")
INTRUS = bytes.fromhex("02420a630066")
PROBE = bytes.fromhex("02420a630009")


def arp(op, mac, ip, target="10.99.0.1", vlan=False):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mac + ipaddress.IPv4Address(ip).packed + b"\x00" * 6 + \
        ipaddress.IPv4Address(target).packed
    head = b"\xff" * 6 + mac
    head += (struct.pack("!HH", 0x8100, 99) if vlan else b"") + struct.pack("!H", 0x0806)
    return head + body


def dhcp_offer(mac, server, offered, gw):
    bootp = bytes([2, 1, 6, 0]) + b"\x00" * 12 + ipaddress.IPv4Address(offered).packed + b"\x00" * 216
    bootp += b"\x63\x82\x53\x63" + bytes([53, 1, 2, 54, 4]) + ipaddress.IPv4Address(server).packed
    bootp += bytes([3, 4]) + ipaddress.IPv4Address(gw).packed + b"\xff"
    udp = struct.pack("!HHHH", 67, 68, 8 + len(bootp), 0) + bootp
    ip = bytes([0x45, 0]) + struct.pack("!H", 20 + len(udp)) + b"\x00" * 5 + bytes([17]) + b"\x00\x00" + \
        ipaddress.IPv4Address(server).packed + b"\xff" * 4
    return b"\xff" * 6 + mac + struct.pack("!H", 0x0800) + ip + udp


def test_parse_arp_vlan_dhcp_and_garbage():
    f = frame(arp(2, ROUTER, "10.99.0.11", vlan=True))
    assert f == {"type": "arp", "op": 2, "eth_src": "52:54:00:99:00:11", "mac": "52:54:00:99:00:11", "ip": "10.99.0.11",
                 "target_ip": "10.99.0.1"}
    d = frame(dhcp_offer(INTRUS, "10.99.0.102", "10.99.0.150", "10.99.0.102"))
    assert d["msg"] == "offer" and d["server"] == "10.99.0.102" and d["offered"] == "10.99.0.150"
    for junk in (b"", b"\x00" * 13, b"\xff" * 60, arp(2, ROUTER, "10.99.0.11")[:30]):
        assert frame(junk) is None
    req = frame(arp_request(PROBE, "10.99.0.9", "10.99.0.11"))
    assert req["op"] == 1 and req["target_ip"] == "10.99.0.11"


def test_spoof_detected_against_mac_learned_by_arp_watch():
    e = ProbeEngine(own_mac="02:42:0a:63:00:09")
    e.watch = {"10.99.0.11"}
    ev = e.handle(frame(arp(2, ROUTER, "10.99.0.11")), now=100)
    assert ev == [{"kind": "new_device", "mac": "52:54:00:99:00:11", "ip": "10.99.0.11"}]
    ev = e.handle(frame(arp(2, INTRUS, "10.99.0.11")), now=110)        # gratuitous ARP de l'intrus
    kinds = {x["kind"] for x in ev}
    assert kinds == {"new_device", "arp_spoof"}
    spoof = [x for x in ev if x["kind"] == "arp_spoof"][0]
    assert spoof["mac"] == "02:42:0a:63:00:66" and spoof["old_mac"] == "52:54:00:99:00:11"
    assert e.trusted["10.99.0.11"] == "52:54:00:99:00:11"                 # l'intrus ne remplace pas la vraie MAC
    assert e.handle(frame(arp(2, INTRUS, "10.99.0.11")), now=120) == []   # pas d'avalanche
    assert e.handle(frame(arp(2, INTRUS, "10.99.0.11")), now=200)[0]["kind"] == "arp_spoof"


def test_own_frames_ignored_and_dhcp_reported():
    e = ProbeEngine(own_mac="02:42:0a:63:00:09")
    assert e.handle(frame(arp_request(PROBE, "10.99.0.9", "10.99.0.11"))) == []
    ev = e.handle(frame(dhcp_offer(INTRUS, "10.99.0.102", "10.99.0.150", "10.99.0.102")), now=1)
    assert ev[0]["kind"] == "rogue_dhcp" and ev[0]["server"] == "10.99.0.102"
