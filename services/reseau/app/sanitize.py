"""Tout ce qu'un équipement annonce (nom, description, port…) est une donnée NON FIABLE.

On retire les caractères de contrôle, on borne la longueur et on signale les contenus qui
ressemblent à du code. L'interface affichera toujours ces valeurs comme du texte brut ;
ce filtrage est une défense en profondeur, pas la seule protection.
"""
import re
import unicodedata

_CTRL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_SUSPICIOUS = re.compile(r"[<>\"'`]|javascript:|data:|\{\{|\$\{", re.I)


def clean(value, max_len: int = 128) -> tuple[str, bool]:
    """Renvoie (texte nettoyé, suspect)."""
    if value is None:
        return "", False
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    text = unicodedata.normalize("NFKC", str(value))
    text = _CTRL.sub("", text).replace("\n", " ").replace("\r", " ").strip()
    suspicious = bool(_SUSPICIOUS.search(text))
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text, suspicious


def chassis_id(value) -> str:
    """Normalise un identifiant de châssis LLDP : adresse MAC en texte ou octets bruts."""
    if isinstance(value, bytes):
        if len(value) == 6:
            return ":".join(f"{b:02x}" for b in value)
        value = value.decode("utf-8", errors="replace")
    text, _ = clean(value, 64)
    return text.lower()
