"""Traitement des configurations (aucun accès réseau) : normalisation, masquage des secrets,
conformité, garde-fous de déploiement, prévision et comparaison.

Une configuration vient d'un équipement : c'est une donnée non fiable (D3). Elle est bornée en taille,
débarrassée des caractères de contrôle, et n'est jamais interprétée autrement que ligne par ligne.
"""
import difflib
import hashlib
import hmac
import re

MAX_CONFIG = 256_000
MAX_LINE = 512
CTRL = re.compile("[\\x00-\\x08\\x0b-\\x1f\\x7f\\u200b-\\u200f\\u202a-\\u202e\\u2066-\\u2069]")
VOLATILE = re.compile(r"^(! (Last configuration change|NVRAM config last updated|Time:)|ntp clock-period|Building configuration|Current configuration :)")

# Secrets : on garde le mot-clé, on remplace la valeur par une empreinte courte (HMAC) — on voit qu'un
# secret a changé d'une version à l'autre, sans pouvoir le retrouver (même un « public » faible).
SECRETS = [
    re.compile(r"(\b(?:secret|password|key-string|pre-shared-key|community|key)(?: [0-9])? )(\S+)", re.I),
    re.compile(r"(\bauth (?:sha256|sha|md5|sha512|sha384|sha224) )(\S+)", re.I),
    re.compile(r"(\bpriv (?:aes(?: \d+)?|des|3des) )(\S+)", re.I),
]
NOT_SECRET = re.compile(r"^(service password-encryption|no service password-encryption|password encryption aes)$", re.I)


def normalize(raw: str) -> str:
    """Texte borné, sans caractères de contrôle ni lignes qui changent à chaque lecture."""
    raw = raw[:MAX_CONFIG].replace("\r\n", "\n").replace("\r", "\n")
    out = []
    for line in raw.split("\n"):
        line = CTRL.sub("", line)[:MAX_LINE].rstrip()
        if VOLATILE.match(line):
            continue
        out.append(line)
    while out and not out[-1]:
        out.pop()
    return "\n".join(out) + "\n"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def mask(text: str, key: bytes) -> str:
    def tag(value: str) -> str:
        return "<masqué:" + hmac.new(key, value.encode(), hashlib.sha256).hexdigest()[:8] + ">"

    lines = []
    for line in text.split("\n"):
        if not NOT_SECRET.match(line.strip()):
            for rx in SECRETS:
                line = rx.sub(lambda m: m.group(1) + tag(m.group(2)), line)
        lines.append(line)
    return "\n".join(lines)


# ---------------------------------------------------------------------- conformité
BUILTIN_RULES = [
    ("ssh-v2", "SSH version 2 uniquement", "required", r"^ip ssh version 2$", "crit", "Ajouter « ip ssh version 2 »."),
    ("telnet", "Telnet interdit", "forbidden", r"^\s*transport input .*telnet", "crit", "Remplacer par « transport input ssh »."),
    ("http", "Serveur web non chiffré désactivé", "forbidden", r"^ip http server$", "maj", "Ajouter « no ip http server »."),
    ("chiffrement-mdp", "Mots de passe chiffrés dans la configuration", "required", r"^service password-encryption$", "maj",
     "Ajouter « service password-encryption »."),
    ("mdp-clair", "Aucun mot de passe en clair", "forbidden", r"^\s*(enable password|username \S+ .*password (0 )?[^07 ])", "crit",
     "Utiliser « secret 9 » (scrypt) à la place de « password »."),
    ("snmp-v1v2", "SNMP v1/v2c interdit (communautés)", "forbidden", r"^snmp-server community ", "crit",
     "Supprimer la communauté ; utiliser SNMPv3 authPriv."),
    ("dhcp-snooping", "DHCP snooping activé", "required", r"^ip dhcp snooping$", "maj", "Ajouter « ip dhcp snooping » et les VLAN."),
    ("dai", "Dynamic ARP Inspection activée", "required", r"^ip arp inspection vlan ", "maj",
     "Ajouter « ip arp inspection vlan … » (protège contre l'usurpation ARP)."),
    ("ntp", "Heure synchronisée (NTP)", "required", r"^ntp server ", "min", "Ajouter « ntp server … »."),
    ("syslog", "Journaux envoyés à un serveur", "required", r"^logging host ", "min", "Ajouter « logging host … »."),
]
NESTED_QUANTIFIER = re.compile(r"\([^)]*[+*][^)]*\)[+*{]")


class RuleRefused(ValueError):
    pass


def check_pattern(pattern: str) -> re.Pattern:
    """Règle écrite par un administrateur : bornée, sans quantificateurs imbriqués (ReDoS), compilable."""
    if not pattern or len(pattern) > 200:
        raise RuleRefused("Motif vide ou trop long (200 caractères au plus).")
    if NESTED_QUANTIFIER.search(pattern) or "(?" in pattern.replace("(?:", ""):
        raise RuleRefused("Motif refusé : quantificateurs imbriqués ou extensions non autorisées.")
    try:
        return re.compile(pattern, re.I)
    except re.error as e:
        raise RuleRefused(f"Motif invalide : {e}")


def evaluate(text: str, rules: list) -> dict:
    """Vérifie ligne par ligne (lignes bornées à 512 caractères : pas d'emballement d'expression)."""
    lines = text.split("\n")
    failed = []
    for r in rules:
        rx = check_pattern(r["pattern"])
        hits = [i + 1 for i, line in enumerate(lines) if rx.search(line)]
        bad = (r["kind"] == "required" and not hits) or (r["kind"] == "forbidden" and hits)
        if bad:
            failed.append({"id": r["id"], "name": r["name"], "severity": r["severity"], "advice": r.get("advice", ""),
                           "lines": hits[:5]})
    return {"failed": failed, "passed": len(rules) - len(failed), "total": len(rules)}


# ---------------------------------------------------------------------- déploiement de masse
FORBIDDEN_COMMANDS = [
    (r"^(write erase|erase |format |delete |reload|boot system|crypto key zeroize)", "efface ou redémarre l'équipement"),
    (r"^(no )?username ", "touche aux comptes locaux (passer par une procédure dédiée)"),
    (r"^(no )?aaa ", "change l'authentification (risque de verrouillage)"),
    (r"^no ip ssh|^ip ssh version 1", "couperait ou affaiblirait SSH, le seul accès de Vigil"),
    (r"^\s*transport input .*telnet", "réactive Telnet (non chiffré)"),
    (r"^snmp-server community ", "crée une communauté SNMP v1/v2c"),
    (r"^(enable password|.* password (0 )?[^07 ])", "écrit un mot de passe en clair"),
    (r"^(no )?(enable secret|snmp-server user)", "change un secret : passer par le coffre"),
    (r"^(do |tclsh|event manager|alias )", "exécute des commandes arbitraires"),
]
FORBIDDEN_RX = [(re.compile(p, re.I), why) for p, why in FORBIDDEN_COMMANDS]
MAX_DEPLOY_LINES = 50


def check_lines(lines: list[str]) -> list[str]:
    """Renvoie les lignes nettoyées, ou lève RuleRefused avec la première ligne interdite."""
    if not lines or len(lines) > MAX_DEPLOY_LINES:
        raise RuleRefused(f"Entre 1 et {MAX_DEPLOY_LINES} lignes.")
    clean = []
    for i, line in enumerate(lines, 1):
        line = CTRL.sub("", line).rstrip()
        if not line.strip():
            continue
        if len(line) > 200:
            raise RuleRefused(f"Ligne {i} trop longue (200 caractères au plus).")
        for rx, why in FORBIDDEN_RX:
            if rx.search(line.strip()):
                raise RuleRefused(f"Ligne {i} refusée : « {line.strip()[:60]} » {why}.")
        clean.append(line)
    if not clean:
        raise RuleRefused("Aucune ligne à appliquer.")
    return clean


def predict(config: str, lines: list[str]) -> str:
    """Prévision de la configuration après déploiement (même règle que l'équipement : « no X » retire X,
    une ligne absente est ajoutée avant « end »). C'est une PRÉVISION : l'équipement fait foi."""
    cur = config.rstrip("\n").split("\n")
    for line in lines:
        if line.startswith("no ") and line[3:] in cur:
            cur = [x for x in cur if x != line[3:]]
        elif line not in cur:
            idx = cur.index("end") if "end" in cur else len(cur)
            cur.insert(idx, line)
    return "\n".join(cur) + "\n"


def diff(a: str, b: str, a_name: str = "avant", b_name: str = "après") -> dict:
    lines = list(difflib.unified_diff(a.splitlines(), b.splitlines(), a_name, b_name, lineterm="", n=2))
    added = sum(1 for x in lines if x.startswith("+") and not x.startswith("+++"))
    removed = sum(1 for x in lines if x.startswith("-") and not x.startswith("---"))
    return {"added": added, "removed": removed, "unified": "\n".join(lines[:2000])}
