"""Logique de la sonde (sans réseau, donc testable) : transforme des trames en événements."""
import time

UNSPECIFIED = {"0.0.0.0"}        # adresse « non configurée » (sondes ARP d'un appareil qui démarre)  # nosec B104
IGNORED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


class ProbeEngine:
    def __init__(self, own_mac: str, ttl: float = 900.0, repeat_after: float = 60.0):
        self.own_mac = own_mac
        self.ttl, self.repeat_after = ttl, repeat_after
        self.bindings: dict[str, tuple[str, float]] = {}   # ip -> (mac, vu à)
        self.trusted: dict[str, str] = {}                   # ip d'un équipement inscrit -> MAC apprise par sa réponse ARP
        self.watch: set[str] = set()
        self.macs: set[str] = set()
        self.sent: dict[tuple, float] = {}

    def _emit(self, out: list, ev: dict, now: float) -> None:
        key = (ev["kind"], ev["mac"], ev.get("ip"))
        last = self.sent.get(key)
        if last is not None and now - last < self.repeat_after:  # pas d'avalanche : un événement par minute
            return
        self.sent[key] = now
        out.append(ev)

    def handle(self, f: dict, now: float | None = None) -> list[dict]:
        now = now or time.time()
        out: list[dict] = []
        if f["type"] == "arp":
            mac, ip = f["mac"], f["ip"]
            if mac == self.own_mac or ip in UNSPECIFIED or mac in IGNORED_MACS:
                return out
            if mac not in self.macs:
                self.macs.add(mac)
                self._emit(out, {"kind": "new_device", "mac": mac, "ip": ip}, now)
            # réponse à notre propre demande : vraie adresse d'un équipement inscrit
            if f["op"] == 2 and ip in self.watch and ip not in self.trusted:
                self.trusted[ip] = mac
            ref = self.trusted.get(ip)
            if ref is None:
                prev = self.bindings.get(ip)
                if prev and prev[0] != mac and now - prev[1] < self.ttl:
                    ref = prev[0]
            if ref and ref != mac:
                self._emit(out, {"kind": "arp_spoof", "mac": mac, "ip": ip, "old_mac": ref}, now)
            elif ip not in self.trusted:
                self.bindings[ip] = (mac, now)
        elif f["type"] == "dhcp":
            if f["mac"] not in self.macs:
                self.macs.add(f["mac"])
            self._emit(out, {"kind": "rogue_dhcp", "mac": f["mac"], "ip": f["ip"], "server": f["server"],
                             "offered": f["offered"], "gateway": f["gateway"]}, now)
        return out
