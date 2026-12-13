"""Génère un peu de trafic UDP vers les voisins pour que les compteurs d'interface bougent."""
import math, os, random, socket, time

peers = [p for p in os.environ.get("LAB_TRAFFIC_PEERS", "").split(",") if p]
base = int(os.environ.get("LAB_TRAFFIC_KBPS", "400"))
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
payload = os.urandom(1200)
t0 = time.time()
while True:
    if not peers:
        time.sleep(5)
        continue
    t = time.time() - t0
    kbps = base * (1 + 0.6 * math.sin(t / 40)) * random.uniform(0.7, 1.3)
    if random.random() < 0.01:
        kbps *= 6                      # pic ponctuel
    packets = max(1, int(kbps * 1000 / 8 / 1200 / 10))
    for _ in range(packets):
        try:
            sock.sendto(payload, (random.choice(peers), 9))   # port « discard »
        except OSError:
            pass
    time.sleep(0.1)
