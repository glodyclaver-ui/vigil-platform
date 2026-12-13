"""Sonde passive de Vigil Réseau.

Branchée sur un port miroir (ou, dans le labo, sur le réseau des équipements), elle lit seulement
les en-têtes ARP et DHCP et pousse des événements dans Redis ; le collecteur décide quoi en faire.
Elle n'a ni accès à la base, ni identifiants d'équipement ; seule capacité Linux : NET_RAW.
Une fois par minute, elle envoie une demande ARP pour chaque équipement inscrit (liste publiée par
le collecteur) afin de connaître sa vraie adresse MAC : une usurpation ne passe alors pas inaperçue.
"""
import asyncio
import fcntl
import json
import logging
import os
import socket
import struct

from redis.asyncio import Redis

from .engine import ProbeEngine
from .parse import arp_request, frame

log = logging.getLogger("vigil.probe")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
EVENTS, WATCH = "reseau:probe:events", "reseau:probe:watch"


def interface_for(address: str) -> str | None:
    """Interface qui porte cette adresse (l'ordre des interfaces n'est pas garanti dans un conteneur)."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _, name in socket.if_nameindex():
            try:
                raw = fcntl.ioctl(probe.fileno(), 0x8915, struct.pack("256s", name.encode()[:15]))  # SIOCGIFADDR
            except OSError:
                continue
            if socket.inet_ntoa(raw[20:24]) == address:
                return name
    finally:
        probe.close()
    return None


async def main() -> None:
    iface = os.environ.get("PROBE_INTERFACE") or interface_for(os.environ.get("PROBE_ADDRESS", "")) or "eth0"
    redis = Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    sock.bind((iface, 0))
    sock.setblocking(False)
    own_mac_b = sock.getsockname()[4]
    own_mac = ":".join(f"{x:02x}" for x in own_mac_b)
    own_ip = os.environ.get("PROBE_ADDRESS", "")
    engine = ProbeEngine(own_mac)
    loop = asyncio.get_running_loop()
    log.info("Sonde à l'écoute sur %s (%s)", iface, own_mac)

    async def arp_watch():
        while True:
            try:
                engine.watch = set(await redis.smembers(WATCH))
                if own_ip:
                    for ip in sorted(engine.watch):
                        await loop.sock_sendall(sock, arp_request(own_mac_b, own_ip, ip))
                        await asyncio.sleep(0.05)
            except Exception:
                log.exception("Veille ARP en échec")
            await asyncio.sleep(60)

    async def listen():
        while True:
            data = await loop.sock_recv(sock, 2048)
            try:
                f = frame(data)
            except (ValueError, IndexError, KeyError) as e:     # trame mal formée : ignorée, mais tracée
                log.debug("Trame ignorée : %s", type(e).__name__)
                f = None
            if f is None:
                continue
            for ev in engine.handle(f):
                await redis.rpush(EVENTS, json.dumps(ev))
                await redis.ltrim(EVENTS, -5000, -1)          # file bornée

    await asyncio.gather(arp_watch(), listen())


if __name__ == "__main__":
    asyncio.run(main())
