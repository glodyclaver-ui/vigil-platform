"""Vigil · parcours de l'interface web dans Chromium, avec un authentificateur WebAuthn virtuel (le « visage »).

Usage (plateforme neuve, démarrée avec make up) :
    pip install playwright && playwright install chromium
    python scripts/e2e_interface.py . docs/captures
Vérifie : connexion mot de passe + code + visage, tous les écrans, ajout d'un équipement avec double validation,
application d'authentification (QR code), codes de secours, « Essayer une autre méthode », thème clair,
tablette, mobile, espace d'administration, en-têtes de sécurité, erreurs de console et violations de CSP.
"""
import base64, hashlib, hmac, json, pathlib, re, struct, sys, time, urllib.request
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(sys.argv[1])
OUT = pathlib.Path(sys.argv[2]); OUT.mkdir(parents=True, exist_ok=True)
ENV = dict(l.split("=", 1) for l in (ROOT / ".env").read_text().splitlines() if "=" in l and not l.startswith("#"))
BASE = "https://localhost:8443"
EMAIL, PW = ENV["SEED_ADMIN_EMAIL"], ENV["SEED_ADMIN_PASSWORD"]
problems = []

def mails():
    return json.load(urllib.request.urlopen("http://localhost:8025/api/v1/messages?limit=50"))["messages"]

def code_after(seen):
    for _ in range(60):
        for m in mails():
            if m["ID"] not in seen and any(t["Address"] == EMAIL for t in m["To"]):
                body = json.load(urllib.request.urlopen(f"http://localhost:8025/api/v1/message/{m['ID']}"))["Text"]
                c = re.search(r"\b(\d{6})\b", body)
                if c: return c.group(1)
        time.sleep(0.25)
    raise SystemExit("pas de code")

def seen(): return {m["ID"] for m in mails()}

def totp(secret, at=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    d = hmac.new(key, struct.pack(">Q", int((at or time.time()) // 30)), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"

with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900}, locale="fr-FR", color_scheme="dark")
    page = ctx.new_page()
    page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: problems.append(f"pageerror: {e}"))
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
             "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})

    def shot(name, full=True):
        page.wait_for_timeout(900)
        page.screenshot(path=str(OUT / f"{name}.png"), full_page=full)

    def login(with_face):
        page.goto(BASE + "/#/connexion"); page.wait_for_selector("input[type=email]")
        s0 = seen()
        page.fill("input[type=email]", EMAIL); page.fill("input[type=password]", PW)
        shot("01-connexion", False)
        page.click("button[type=submit]")
        page.wait_for_selector("input.otp")
        shot("02-code", False)
        page.fill("input.otp", code_after(s0)); page.click("button[type=submit]")
        if with_face:
            page.wait_for_selector("text=Vérifier mon visage")
            shot("03-visage", False)
            page.click("text=Vérifier mon visage")

    # 1) première connexion : pas encore de visage -> enregistrement
    login(False)
    page.wait_for_selector("text=Enregistrer mon visage")
    shot("04-enregistrer-visage", False)
    page.click("text=Enregistrer mon visage")
    page.wait_for_selector("text=Visage enregistré")
    page.wait_for_url(re.compile(r".*#/connexion"), timeout=15000)
    # 2) connexion complète : mot de passe + code + visage
    login(True)
    page.wait_for_selector("text=Bonjour")
    shot("05-accueil")
    for route, name, wait in [("#/reseau", "06-reseau", "Vue d'ensemble du réseau"), ("#/reseau/equipements", "07-equipements", "Équipements"),
                              ("#/reseau/topologie", "09-topologie", "Topologie"), ("#/reseau/alertes", "10-alertes", "Alertes"),
                              ("#/reseau/import", "11-import", "Import et balayage"), ("#/reseau/reglages", "12-reglages", "Réglages du réseau"),
                              ("#/sauvegardes", "13-sauvegardes", "Sauvegardes"), ("#/sauvegardes/conformite", "15-conformite", "Conformité"),
                              ("#/sauvegardes/deploiements", "16-deploiements", "Déploiements"), ("#/compte", "17-compte", "Mon compte"),
                              ("#/a-propos", "18-a-propos", "Glody-Claver")]:
        page.goto(BASE + "/" + route); page.wait_for_selector(f"text={wait}"); shot(name)
    # fiche d'un équipement + graphiques en direct
    page.goto(BASE + "/#/reseau/equipements"); page.wait_for_selector("text=sw-coeur"); page.click("text=sw-coeur")
    page.wait_for_selector("text=Latence (30 dernières minutes)"); page.wait_for_timeout(5500); shot("08-equipement")
    # assistant d'ajout : test + empreinte
    page.goto(BASE + "/#/reseau/equipements"); page.wait_for_selector("text=Ajouter un équipement")
    page.click("text=Ajouter un équipement")
    page.fill("dialog input >> nth=0", "sw-etage-3"); page.fill("dialog input >> nth=1", "10.99.0.15")
    page.click("text=Tester la connexion"); page.wait_for_selector("text=Empreinte SSH de l'équipement", timeout=30000); shot("07b-ajout-empreinte", False)
    page.check("#fpok"); s0 = seen(); page.click("text=Confirmer (code + visage)")
    page.wait_for_selector("input.otp")
    shot("07c-double-validation", False)
    page.fill("input.otp", code_after(s0))
    page.click("text=Valider avec mon visage")
    page.wait_for_selector("td >> text=sw-etage-3", timeout=20000)
    page.goto(BASE + "/#/reseau/equipements"); page.wait_for_selector("text=sw-etage-3"); shot("07d-equipements-apres-ajout")
    # sauvegardes : versions d'un équipement
    page.goto(BASE + "/#/sauvegardes"); page.wait_for_selector("text=sw-etage-2"); page.click("text=sw-etage-2")
    page.wait_for_selector("text=Historique"); shot("14-versions")
    # autres méthodes : application d'authentification + codes de secours
    page.goto(BASE + "/#/compte"); page.wait_for_selector("text=Méthodes de connexion")
    page.click("button:has-text('Configurer')"); page.wait_for_selector("text=Configurer l'application d'authentification")
    secret = page.locator("dialog .mono").inner_text().replace(" ", "")
    shot("25-totp-qr", False)
    page.fill("dialog input.otp", totp(secret)); s0 = seen(); page.click("dialog button:has-text('Activer')")
    page.wait_for_selector("text=Double validation"); page.fill("dialog >> nth=-1 >> input.otp", code_after(s0))
    page.click("text=Valider avec mon visage")
    page.wait_for_selector("text=Activée · méthode habituelle", timeout=20000)
    page.click("button:has-text('Créer mes codes')")
    page.wait_for_selector("text=Double validation")
    shot("26-double-validation-appli", False)                     # proposée avec l'appli maintenant
    time.sleep(31 - time.time() % 30)                             # nouveau code (le précédent ne peut pas resservir)
    page.fill("dialog >> nth=-1 >> input.otp", totp(secret)); page.click("text=Valider avec mon visage")
    page.wait_for_selector("text=Vos codes de secours"); shot("27-codes-secours", False)
    page.click("text=Je les ai notés"); page.wait_for_selector("text=10 code(s) restant(s)"); shot("28-compte-methodes")
    # reconnexion : l'appli est proposée d'abord, avec « Essayer une autre méthode »
    page.click("text=Se déconnecter"); page.wait_for_selector("input[type=email]")
    page.fill("input[type=email]", EMAIL); page.fill("input[type=password]", PW); page.click("button[type=submit]")
    page.wait_for_selector("text=Code de l'application")
    page.click("text=Essayer une autre méthode"); page.wait_for_timeout(300); shot("29-autre-methode", False)
    time.sleep(31 - time.time() % 30)
    page.fill("input.otp", totp(secret)); page.click("button[type=submit]")
    page.wait_for_selector("text=Vérifier mon visage"); page.click("text=Vérifier mon visage")
    page.wait_for_selector("text=Bonjour")
    # thème clair + mobile + tablette
    page.goto(BASE + "/#/"); page.wait_for_selector("text=Bonjour"); page.click("text=Thème clair / sombre"); shot("19-accueil-clair")
    page.goto(BASE + "/#/reseau/topologie"); page.wait_for_selector("text=Topologie"); shot("19b-topologie-clair")
    page.click("text=Thème clair / sombre")
    page.set_viewport_size({"width": 900, "height": 1100}); page.goto(BASE + "/#/reseau"); page.wait_for_selector("text=Vue d'ensemble du réseau"); shot("20-tablette")
    page.set_viewport_size({"width": 390, "height": 844}); page.goto(BASE + "/#/"); page.wait_for_selector("text=Bonjour"); shot("21-mobile")
    page.goto(BASE + "/#/reseau/alertes"); page.wait_for_selector("h1 >> text=Alertes"); shot("22-mobile-alertes")
    # espace d'administration (adresse dédiée)
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(BASE + ENV.get("ADMIN_PATH", "/console-ops") + "#/admin/utilisateurs"); page.wait_for_selector("text=Utilisateurs et rôles"); shot("23-admin-utilisateurs")
    page.goto(BASE + ENV.get("ADMIN_PATH", "/console-ops") + "#/admin/journal"); page.wait_for_selector("text=Journal d'audit"); shot("24-admin-journal")
    page.goto(BASE + "/#/admin/journal"); page.wait_for_selector("text=adresse dédiée"); 
    # en-têtes de sécurité de la page
    resp = page.goto(BASE + "/")
    hd = resp.headers
    for k in ("content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options"):
        if k not in hd: problems.append(f"en-tête absent : {k}")
    b.close()

print("CAPTURES :", len(list(OUT.glob("*.png"))))
print("PROBLÈMES :", len(problems))
for x in problems: print(" -", x[:300])
