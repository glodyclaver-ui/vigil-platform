"""Règles de supervision (fonctions pures, testées sans réseau)."""
from dataclasses import dataclass

COUNTER64 = 2 ** 64


def rate_bps(prev: int | None, cur: int | None, dt: float) -> float | None:
    """Débit en bit/s entre deux relevés de compteur 64 bits (gère le retour à zéro et le redémarrage)."""
    if prev is None or cur is None or dt <= 0:
        return None
    delta = cur - prev
    if delta < 0:
        # retour à zéro du compteur 64 bits, ou redémarrage de l'équipement : on ignore ce relevé
        if prev > COUNTER64 * 0.9:
            delta += COUNTER64
        else:
            return None
    return round(delta * 8 / dt, 1)


@dataclass
class Health:
    failures: int
    slow_polls: int
    state: str


@dataclass
class Event:
    kind: str          # open | close
    alert: str         # down | latency
    severity: str
    message: str


def evaluate(h: Health, reachable: bool, latency_ms: float | None, *, down_after: int, latency_limit: float,
             name: str) -> tuple[Health, list[Event]]:
    events: list[Event] = []
    failures = 0 if reachable else h.failures + 1
    state = h.state
    if reachable:
        if h.state == "down":
            events.append(Event("close", "down", "crit", f"{name} répond de nouveau"))
        state = "up"
    elif failures >= down_after and h.state != "down":
        state = "down"
        events.append(Event("open", "down", "crit", f"{name} ne répond plus ({failures} relevés manqués)"))
    slow = h.slow_polls + 1 if (reachable and latency_ms is not None and latency_ms > latency_limit) else 0
    if slow == 3:
        events.append(Event("open", "latency", "maj", f"Latence élevée vers {name} : {latency_ms:.0f} ms"))
    if h.slow_polls >= 3 and slow == 0 and reachable:
        events.append(Event("close", "latency", "maj", f"Latence normale vers {name}"))
    return Health(failures=failures, slow_polls=slow, state=state), events
