"""Sondes : ping, empreinte de la clé SSH (sans s'authentifier), connexion SSH par clé."""
import asyncio
import hashlib

import asyncssh
from icmplib import async_ping


async def ping(host: str, timeout: float = 1.0) -> float | None:
    """Latence en ms, ou None. ICMP « non privilégié » : le conteneur n'a besoin d'aucun droit root."""
    try:
        r = await async_ping(host, count=1, timeout=timeout, privileged=False)
    except Exception:
        return None
    return round(r.avg_rtt, 2) if r.is_alive else None


def fingerprint(key: asyncssh.SSHKey) -> str:
    return key.get_fingerprint("sha256")


async def ssh_host_fingerprint(host: str, timeout: float = 4.0) -> tuple[str, str] | None:
    """Récupère la clé d'hôte AVANT toute authentification : aucun identifiant n'est envoyé."""
    try:
        key = await asyncio.wait_for(asyncssh.get_server_host_key(host, 22), timeout)
    except (OSError, asyncssh.Error, asyncio.TimeoutError):
        return None
    if key is None:
        return None
    return key.get_algorithm(), fingerprint(key)


async def ssh_run(host: str, user: str, private_key_pem: str, expected_fp: str, command: str,
                  timeout: float = 8.0) -> str:
    """Exécute UNE commande de lecture et renvoie sa sortie."""
    return (await ssh_exec(host, user, private_key_pem, expected_fp, command, timeout=timeout))[1]


async def ssh_exec(host: str, user: str, private_key_pem: str, expected_fp: str, command: str,
                   stdin: str | None = None, timeout: float = 8.0) -> tuple[int, str]:
    """Exécute UNE commande (texte éventuel sur l'entrée standard) ; renvoie (code de sortie, sortie).
    Refuse si la clé d'hôte n'est pas celle confirmée au premier contact."""
    if not expected_fp:
        raise PermissionError("Empreinte non confirmée : connexion refusée.")
    key = asyncssh.import_private_key(private_key_pem)

    class Pinned(asyncssh.SSHClient):
        def validate_host_public_key(self, host, addr, port, k):      # noqa: D401
            return fingerprint(k) == expected_fp

    # known_hosts=() : AUCUNE clé de confiance a priori, donc asyncssh demande à Pinned de valider
    # la clé présentée (known_hosts=None désactiverait toute vérification : attaque de l'intercepteur).
    conn = await asyncio.wait_for(asyncssh.connect(host, 22, username=user, client_keys=[key], known_hosts=(),
                                                   client_factory=Pinned, password=None, kbdint_auth=False,
                                                   agent_path=None, config=None), timeout)
    async with conn:
        r = await asyncio.wait_for(conn.run(command, check=False, input=stdin), timeout)
        return (r.exit_status if r.exit_status is not None else 255), str(r.stdout)[:300_000]
