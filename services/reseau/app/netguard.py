"""Où Vigil a le droit de se connecter.

Une adresse doit être DANS une plage autorisée par l'administrateur ET hors des plages
toujours interdites (boucle locale, lien local, multicast, adresses publiques par défaut…).
Les adresses annoncées par les équipements (LLDP, CDP) passent par ici avant toute connexion :
un faux voisin ne peut pas faire se connecter Vigil n'importe où (SSRF).
"""
import ipaddress

ALWAYS_FORBIDDEN = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fe80::/10", "ff00::/8",
)]


class AddressRefused(ValueError):
    pass


def parse_ranges(values: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for v in values:
        net = ipaddress.ip_network(v.strip(), strict=False)
        if net.prefixlen < (16 if net.version == 4 else 64):   # un site, pas tout un bloc privé
            raise AddressRefused(f"Plage trop large : {v}")
        if any(net.overlaps(f) for f in ALWAYS_FORBIDDEN):
            raise AddressRefused(f"Plage interdite : {v}")
        nets.append(net)
    return nets


def check_address(ip: str, allowed: list, own_addresses: frozenset[str] = frozenset()) -> str:
    """Renvoie l'adresse normalisée ou lève AddressRefused avec une raison lisible."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        raise AddressRefused("Adresse IP invalide.")
    if any(addr in f for f in ALWAYS_FORBIDDEN):
        raise AddressRefused("Adresse toujours interdite (boucle locale, lien local, multicast…).")
    if str(addr) in own_addresses:
        raise AddressRefused("Vigil ne se connecte pas à lui-même.")
    if not any(addr in n for n in allowed):
        raise AddressRefused("Adresse hors des plages autorisées.")
    return str(addr)
