"""Autres méthodes de vérification, comme chez Google : application d'authentification (TOTP) et
codes de secours.

TOTP (RFC 6238) : HMAC-SHA1, 30 s, 6 chiffres, ±1 intervalle de tolérance. Le secret est chiffré en
base (AES-256-GCM, clé dérivée de la clé serveur OTP_HMAC_KEY, l'identifiant du compte en donnée
associée) ; un même code ne peut servir deux fois (dernier intervalle utilisé mémorisé).

Codes de secours : 10 codes « XXXX-XXXX » (40 bits d'aléa chacun), montrés une seule fois ; seule
leur empreinte HMAC est gardée. Un code utilisé est grillé.
"""
import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

STEP, DIGITS, WINDOW = 30, 6, 1
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"    # sans 0/O ni 1/I : lisible à la main
RECOVERY_COUNT = 10


def _key(server_key: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"vigil-methods", info=info).derive(server_key.encode())


# ---------------------------------------------------------------- TOTP
def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def seal_secret(secret: str, user_id: str, server_key: str) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(_key(server_key, b"totp")).encrypt(nonce, secret.encode(), user_id.encode())


def open_secret(blob: bytes, user_id: str, server_key: str) -> str:
    return AESGCM(_key(server_key, b"totp")).decrypt(blob[:12], blob[12:], user_id.encode()).decode()


def _hotp(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS
    return f"{value:0{DIGITS}d}"


def totp_now(secret: str, at: float | None = None) -> str:
    return _hotp(secret, int((at or time.time()) // STEP))


def totp_check(secret: str, code: str, last_step: int | None, at: float | None = None) -> int | None:
    """Renvoie l'intervalle accepté (à mémoriser), ou None. Refuse un intervalle déjà utilisé (rejeu)."""
    code = (code or "").strip()
    if len(code) != DIGITS or not code.isdigit():
        return None
    now = int((at or time.time()) // STEP)
    for step in range(now - WINDOW, now + WINDOW + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(_hotp(secret, step), code):
            return step
    return None


def otpauth_uri(secret: str, email: str, issuer: str = "Vigil") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(email)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP}")


def qr_matrix(text: str) -> list[list[int]]:
    """Le QR code est renvoyé comme une grille de 0/1 : l'interface le dessine elle-même (aucun HTML reçu)."""
    import qrcode
    qr = qrcode.QRCode(border=0, error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(text)
    qr.make(fit=True)
    return [[1 if c else 0 for c in row] for row in qr.get_matrix()]


# ---------------------------------------------------------------- codes de secours
def new_recovery_codes() -> list[str]:
    return ["".join(secrets.choice(ALPHABET) for _ in range(4)) + "-" + "".join(secrets.choice(ALPHABET) for _ in range(4))
            for _ in range(RECOVERY_COUNT)]


def normalize_recovery(code: str) -> str:
    c = "".join(ch for ch in (code or "").upper() if ch.isalnum())
    return f"{c[:4]}-{c[4:]}" if len(c) == 8 else ""


def recovery_digest(code: str, user_id: str, server_key: str) -> str:
    return hmac.new(_key(server_key, b"recovery"), f"{user_id}:{normalize_recovery(code)}".encode(), hashlib.sha256).hexdigest()
