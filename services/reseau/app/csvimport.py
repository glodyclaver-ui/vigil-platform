"""Lecture d'un inventaire CSV. Le fichier est une donnée non fiable :

- colonnes attendues : nom, ip, type, site, criticite (en-tête obligatoire, ordre libre, « ; » ou « , ») ;
- toute colonne qui ressemble à un secret (mot de passe, communauté, clé…) fait refuser le fichier :
  les identifiants ne passent JAMAIS par un CSV, seulement par le coffre ;
- 500 lignes au plus ; chaque ligne est validée (adresse, plages autorisées, doublons) ;
- les cellules commençant par = + - @ sont refusées (injection de formules dans un tableur).
"""
import csv
import io
import re

from .netguard import AddressRefused, check_address
from .sanitize import clean

MAX_ROWS = 500
SECRET_COLUMN = re.compile(r"pass|mdp|secret|communaut|community|key|cl[eé]|token|auth|priv", re.I)
ALIASES = {"nom": "name", "name": "name", "hostname": "name", "ip": "ip", "adresse": "ip", "address": "ip",
           "type": "kind", "kind": "kind", "site": "site", "criticite": "criticality", "criticité": "criticality",
           "criticality": "criticality", "systeme": "os", "système": "os", "os": "os"}
KINDS = {"switch", "routeur", "pare-feu", "wifi", "autre"}
CRIT = {"basse", "normale", "critique"}
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


class CsvRefused(ValueError):
    pass


def parse(text: str, allowed: list, known_ips: set[str], known_names: set[str], own=frozenset()) -> list[dict]:
    text = text.lstrip("﻿")
    try:
        dialect = csv.Sniffer().sniff(text.splitlines()[0], delimiters=",;")
    except (csv.Error, IndexError):
        raise CsvRefused("Fichier illisible : séparateur « , » ou « ; » attendu.")
    reader = csv.reader(io.StringIO(text), dialect)
    header = next(reader, [])
    secrets = [h for h in header if SECRET_COLUMN.search(h)]
    if secrets:
        raise CsvRefused(f"Colonne refusée : {clean(secrets[0], 40)[0]}. Les identifiants se saisissent dans le coffre, jamais dans un CSV.")
    cols = [ALIASES.get(h.strip().lower()) for h in header]
    if "ip" not in cols:
        raise CsvRefused("Colonne « ip » obligatoire.")
    rows, seen = [], set()
    for line_no, raw in enumerate(reader, start=2):
        if not any(c.strip() for c in raw):
            continue
        if len(rows) >= MAX_ROWS:
            raise CsvRefused(f"{MAX_ROWS} lignes au plus par import.")
        rec = {k: (raw[i].strip() if i < len(raw) else "") for i, k in enumerate(cols) if k}
        row = {"line": line_no, "ip": rec.get("ip", ""), "name": rec.get("name", ""), "kind": rec.get("kind", "switch").lower() or "switch",
               "site": clean(rec.get("site", ""), 80)[0], "criticality": (rec.get("criticality") or "normale").lower(),
               "status": "pending", "error": ""}
        problem = ""
        if any(v[:1] in ("=", "+", "-", "@") for v in rec.values() if v):
            problem = "Cellule commençant par = + - @ (formule de tableur) : refusée."
        else:
            try:
                row["ip"] = check_address(row["ip"], allowed, own)
            except AddressRefused as e:
                problem = str(e)
        if not problem and row["name"] and not NAME.match(row["name"]):
            problem = "Nom invalide (lettres, chiffres, . - _ ; 63 caractères)."
        if not problem and row["kind"] not in KINDS:
            problem = f"Type inconnu (attendu : {', '.join(sorted(KINDS))})."
        if not problem and row["criticality"] not in CRIT:
            problem = "Criticité : basse, normale ou critique."
        if not problem and row["ip"] in seen:
            problem = "Adresse en double dans le fichier."
        if problem:
            row.update(status="refused", error=problem, name=clean(row["name"], 63)[0])
        elif row["ip"] in known_ips or (row["name"] and row["name"] in known_names):
            row.update(status="known", error="Déjà dans l'inventaire.")
        seen.add(row["ip"])
        rows.append(row)
    if not rows:
        raise CsvRefused("Aucune ligne à importer.")
    return rows
