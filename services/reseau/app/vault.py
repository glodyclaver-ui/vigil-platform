"""Coffre des identifiants d'équipements (chiffrement asymétrique, type ECIES).

Format : b"V1" | clé publique éphémère X25519 (32 o) | nonce (12 o) | AES-256-GCM(texte)
La clé de chiffrement est dérivée par HKDF-SHA256 du secret ECDH. Le « contexte » (par
exemple ``profile:<id>:snmp``) est authentifié comme donnée associée : on ne peut pas
déplacer un secret chiffré d'une ligne à une autre.

L'API ne charge que la clé publique : elle peut chiffrer un secret saisi, jamais le relire.
Seul le collecteur, qui parle aux équipements, possède la clé privée.
"""
import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"V1"


class VaultError(Exception):
    pass


def _derive(shared: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + recipient_pub, info=b"vigil-vault-v1").derive(shared)


def _raw(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class VaultWriter:
    """Chiffre pour le collecteur. Ne peut rien déchiffrer."""

    def __init__(self, public_key_pem_b64: str):
        if not public_key_pem_b64:
            raise VaultError("Clé publique du coffre absente.")
        key = serialization.load_pem_public_key(base64.b64decode(public_key_pem_b64))
        if not isinstance(key, X25519PublicKey):
            raise VaultError("La clé du coffre doit être X25519.")
        self.pub = key

    def seal(self, data: dict, context: str) -> bytes:
        eph = X25519PrivateKey.generate()
        eph_pub = _raw(eph.public_key())
        key = _derive(eph.exchange(self.pub), eph_pub, _raw(self.pub))
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, json.dumps(data, separators=(",", ":")).encode(), context.encode())
        return MAGIC + eph_pub + nonce + ct


class VaultReader(VaultWriter):
    """Côté collecteur uniquement."""

    def __init__(self, private_key_pem_b64: str):
        if not private_key_pem_b64:
            raise VaultError("Clé privée du coffre absente.")
        key = serialization.load_pem_private_key(base64.b64decode(private_key_pem_b64), password=None)
        if not isinstance(key, X25519PrivateKey):
            raise VaultError("La clé du coffre doit être X25519.")
        self.priv = key
        self.pub = key.public_key()

    def open(self, blob: bytes, context: str) -> dict:
        if not blob or blob[:2] != MAGIC or len(blob) < 2 + 32 + 12 + 16:
            raise VaultError("Secret illisible.")
        eph_pub, nonce, ct = blob[2:34], blob[34:46], blob[46:]
        shared = self.priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        key = _derive(shared, eph_pub, _raw(self.pub))
        try:
            return json.loads(AESGCM(key).decrypt(nonce, ct, context.encode()))
        except InvalidTag as e:
            raise VaultError("Secret altéré ou déplacé.") from e
