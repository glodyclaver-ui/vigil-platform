"""Mots de passe : Argon2id uniquement (jamais en clair, jamais MD5/SHA1)."""
import hashlib
import logging

import httpx
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

log = logging.getLogger(__name__)

# Paramètres OWASP 2024+ pour Argon2id : 64 Mio de mémoire, 3 passes, 2 fils.
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)

# Empreinte factice : on vérifie quand même un mot de passe pour un compte inexistant,
# pour que le temps de réponse ne révèle pas si l'adresse existe.
_DUMMY_HASH = _hasher.hash("vigil-dummy-password-for-timing")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def policy_errors(password: str, email: str, min_length: int) -> list[str]:
    errors = []
    if len(password) < min_length:
        errors.append(f"Au moins {min_length} caractères.")
    if len(password) > 256:
        errors.append("256 caractères au maximum.")
    local = email.split("@")[0].lower()
    if local and len(local) >= 4 and local in password.lower():
        errors.append("Ne doit pas contenir ton adresse e-mail.")
    return errors


async def is_pwned(password: str, timeout: float = 3.0) -> bool:
    """Have I Been Pwned, k-anonymat : seuls les 5 premiers caractères du SHA-1 quittent le serveur.

    SHA-1 sert ici uniquement d'identifiant pour l'API publique, jamais de stockage.
    En cas d'indisponibilité, on n'empêche pas l'inscription (et on le journalise).
    """
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            r = await client.get(f"https://api.pwnedpasswords.com/range/{prefix}", headers={"Add-Padding": "true"})
            r.raise_for_status()
    except httpx.HTTPError:
        log.warning("Vérification des fuites de mots de passe indisponible")
        return False
    return any(line.split(":")[0] == suffix for line in r.text.splitlines())
