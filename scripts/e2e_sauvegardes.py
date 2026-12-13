"""Vigil Sauvegardes · parcours complet de bout en bout, par HTTPS, avec DEUX administrateurs réels.

Usage (plateforme démarrée avec `make up`, sur une base neuve) :
    pip install httpx websockets cbor2 cryptography
    python scripts/e2e_sauvegardes.py
Le « visage » est un authentificateur FIDO2 logiciel qui produit de vraies signatures.
Le script modifie un équipement virtuel « à la main », restaure, déploie, puis provoque un déploiement
qui coupe la gestion pour montrer le retour automatique.
"""
import asyncio, json, pathlib, re, ssl, subprocess, sys, time
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "auth"))
import logging
import httpx, websockets
logging.getLogger("httpx").setLevel(logging.WARNING)
from tests.conftest import SoftAuthenticator

ENV = dict(l.split("=", 1) for l in open(ROOT / ".env").read().splitlines() if "=" in l and not l.startswith("#"))
BASE = f"https://localhost:{ENV.get('HTTPS_PORT', '8443')}"
MAIL = f"http://localhost:{ENV.get('MAILPIT_UI_PORT', '8025')}/api/v1"
ok = lambda m: print("  ✔", m)

def mails(to):
    msgs = httpx.get(f"{MAIL}/messages?limit=50").json()["messages"]
    return [m for m in msgs if any(t["Address"] == to for t in m["To"])]

def last_code(to, after):
    for _ in range(40):
        for m in mails(to):
            if m["ID"] not in after:
                body = httpx.get(f"{MAIL}/message/{m['ID']}").json()["Text"]
                code = re.search(r"\b(\d{6})\b", body)
                if code:
                    return code.group(1)
        time.sleep(0.25)
    raise SystemExit("pas de code reçu")

def seen(to): return {m["ID"] for m in mails(to)}

def compose(*a): return subprocess.run(["docker", "compose", *a], cwd=ROOT, capture_output=True, text=True)

def psql(sql, user="postgres", pw=None):
    net = ["-e", f"PGPASSWORD={pw}"] if pw else []
    host = ["-h", "127.0.0.1"] if pw else []
    return compose("exec", "-T", *net, "db", "psql", *host, "-U", user, "-d", "vigil", "-tAc", sql)



class Admin:
    def __init__(self, c, email, pw):
        self.c, self.email, self.pw, self.face, self.token = c, email, pw, SoftAuthenticator(), None

    @property
    def H(self): return {"Authorization": f"Bearer {self.token}"}

    async def login(self):
        before = seen(self.email)
        r = await self.c.post("/auth/login", json={"email": self.email, "password": self.pw}); assert r.status_code == 200, r.text
        r = await self.c.post("/auth/otp/verify", json={"flow_id": r.json()["flow_id"], "code": last_code(self.email, before)})
        assert r.status_code == 200, r.text
        data = r.json()
        if data.get("next") == "webauthn":
            o = (await self.c.post("/auth/webauthn/flow/options", json={"flow_id": data["flow_id"]})).json()
            r = await self.c.post("/auth/webauthn/flow/verify", json={"flow_id": data["flow_id"], "credential": self.face.assert_(o["options"])})
            assert r.status_code == 200, r.text
            data = r.json()
        self.token = data["access_token"]

    async def enroll_face(self):
        opts = (await self.c.post("/auth/webauthn/register/options", headers=self.H)).json()
        r = await self.c.post("/auth/webauthn/register/verify", headers=self.H, json={"credential": self.face.register(opts), "name": "Visage"})
        assert r.status_code == 201, r.text

    async def stepup(self, action, target):
        before = seen(self.email)
        r = await self.c.post("/auth/stepup/start", headers=self.H, json={"action": action, "target": target}); assert r.status_code == 200, r.text
        s = r.json()
        r = await self.c.post("/auth/stepup/verify", headers=self.H, json={"flow_id": s["flow_id"], "code": last_code(self.email, before),
                                                                           "credential": self.face.assert_(s["webauthn_options"])})
        assert r.status_code == 200, r.text
        return r.json()["step_up_token"]


def lab(device, cmd):
    r = compose("exec", "-T", device, "sh", "-c", cmd)
    return r.stdout


async def main():
    c = httpx.AsyncClient(base_url=BASE, verify=False, timeout=30)
    sa = Admin(c, ENV["SEED_ADMIN_EMAIL"], ENV["SEED_ADMIN_PASSWORD"])

    async def wait(path, H, done, tries=90, pause=1.0):
        for _ in range(tries):
            data = (await c.get(path, headers=H)).json()
            if done(data):
                return data
            await asyncio.sleep(pause)
        raise AssertionError(f"délai dépassé : {path}")

    print("1. Super-administrateur : mot de passe + code + visage")
    await sa.login(); await sa.enroll_face(); await sa.login()
    assert (await c.get("/sauvegardes/overview")).status_code == 401
    ok("connecté ; sans jeton, Vigil Sauvegardes répond 401")

    print("2. Sauvegardes automatiques des 4 équipements inscrits")
    devs = await wait("/sauvegardes/devices", sa.H, lambda d: sum(1 for x in d if x["last"]) >= 4)
    by = {d["name"]: d for d in devs}
    fails = {n: [f["id"] for f in d["last"]["compliance"]["failed"]] for n, d in by.items() if d["last"]}
    print("     non-conformités :", fails)
    assert fails["sw-etage-2"] == ["dai"] and fails["sw-coeur"] == [] and fails["routeur-core"] == []
    ok("sauvegardées sans intervention ; sw-etage-2 signalé : Dynamic ARP Inspection absente")

    print("3. Aucun secret lisible par l'API")
    v = (await c.get(f"/sauvegardes/versions/{by['sw-coeur']['last']['id']}", headers=sa.H)).json()
    raw = lab("lab-sw-coeur", "cat /etc/lab/running-config")
    secret = raw.split("auth sha256 ")[1].split()[0]
    assert secret not in v["config"] and "<masqué:" in v["config"] and "enable secret 9 <masqué:" in v["config"]
    ok(f"secret SNMP ({secret[:4]}…) et mots de passe remplacés par une empreinte")

    print("4. Modification faite en dehors de Vigil (sw-etage-1)")
    before_mail = seen("reseau@vigil-demo.fr")
    lab("lab-sw-etage-1", "sed -i 's/^no ip http server$/ip http server/' /etc/lab/running-config")
    sw1 = by["sw-etage-1"]["id"]
    job = (await c.post("/sauvegardes/run", headers=sa.H, json={"device_ids": [sw1]})).json()["job"]
    await wait(f"/sauvegardes/jobs/{job}", sa.H, lambda d: d["done"])
    vs = (await c.get(f"/sauvegardes/devices/{sw1}/versions", headers=sa.H)).json()
    assert len(vs) == 2 and vs[0]["outside_vigil"] and [f["id"] for f in vs[0]["compliance"]["failed"]] == ["http"]
    d = (await c.get(f"/sauvegardes/diff?a={vs[1]['id']}&b={vs[0]['id']}", headers=sa.H)).json()
    assert "-no ip http server" in d["unified"] and "+ip http server" in d["unified"] and d["added"] == 1
    for _ in range(20):
        subjects = [m["Subject"] for m in mails("reseau@vigil-demo.fr") if m["ID"] not in before_mail]
        if any("hors de Vigil" in s for s in subjects) and any("plus conforme" in s for s in subjects): break
        await asyncio.sleep(0.5)
    assert any("hors de Vigil" in s for s in subjects) and any("plus conforme" in s for s in subjects)
    ok("nouvelle version, différence « -no ip http server / +ip http server », 2 e-mails (modifié hors Vigil, non conforme)")

    print("5. Téléchargement : code + visage, version masquée uniquement")
    url = f"/sauvegardes/versions/{vs[0]['id']}/download"
    assert (await c.get(url, headers=sa.H)).status_code == 403
    r = await c.get(url, headers={**sa.H, "X-Step-Up": await sa.stepup("bak:download", f"version:{vs[0]['id']}")})
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and secret not in r.text
    ok(f"fichier {r.headers['content-disposition'].split('=')[1]} sans aucun secret")

    print("6. Restauration de la version précédente (compte de modification, minuteur, vérification)")
    body = {"device_id": sw1, "version_id": vs[1]["id"]}
    assert (await c.post("/sauvegardes/restores", headers=sa.H, json=body)).status_code == 403
    r = await c.post("/sauvegardes/restores", headers={**sa.H, "X-Step-Up": await sa.stepup("bak:restore", f"restore:{sw1}:{vs[1]['id']}")}, json=body)
    assert r.status_code == 202, r.text
    rs = await wait(f"/sauvegardes/restores/{r.json()['id']}", sa.H, lambda d: d["status"] in ("confirmed", "reverted", "failed"))
    print("     ", " → ".join(f"{x['step']}" for x in rs["log"]))
    assert rs["status"] == "confirmed"
    assert "no ip http server" in lab("lab-sw-etage-1", "cat /etc/lab/running-config") and not lab("lab-sw-etage-1", "ls /etc/lab/pending 2>/dev/null")
    vs = await wait(f"/sauvegardes/devices/{sw1}/versions", sa.H, lambda d: len(d) >= 3)
    assert vs[0]["trigger"] == "restauration" and vs[0]["compliance"]["failed"] == [] and not vs[0]["outside_vigil"]
    ok("appliquée, équipement vérifié (ping, SSH, SNMP), puis confirmée ; de nouveau conforme")

    print("7. Second administrateur (bob)")
    bob = Admin(c, "bob.martin@vigil-demo.fr", "Correct-Horse-Battery-Staple-42")
    assert (await c.post("/auth/register", json={"email": bob.email, "password": bob.pw, "display_name": "Bob Martin"})).status_code == 202
    await bob.login(); await bob.enroll_face()
    users = (await c.get("/auth/admin/users", headers=sa.H)).json()
    bob_id = next(u["id"] for u in (users if isinstance(users, list) else users["users"]) if u["email"] == bob.email)
    r = await c.put(f"/auth/admin/users/{bob_id}/roles", headers={**sa.H, "X-Step-Up": await sa.stepup("roles:write", bob_id)}, json={"roles": ["admin"]})
    assert r.status_code == 200, r.text
    await bob.login()
    ok("inscrit, visage enregistré, nommé administrateur par le super-admin (code + visage)")

    print("8. Déploiement : activer DAI sur sw-etage-2 (quatre yeux)")
    sw2 = by["sw-etage-2"]["id"]
    r = await c.post("/sauvegardes/deployments", headers=sa.H, json={"name": "Danger", "lines": ["write erase"], "device_ids": [sw2]})
    assert r.status_code == 422
    r = await c.post("/sauvegardes/deployments", headers=sa.H, json={"name": "Activer Dynamic ARP Inspection",
                                                                    "lines": ["ip arp inspection vlan 10,20"], "device_ids": [sw2, sw1]})
    assert r.status_code == 201, r.text
    dep = r.json()
    assert dep["preview"][sw2]["fixes"] == ["dai"] and dep["preview"][sw1]["added"] == 0
    did = dep["id"]
    r = await c.post(f"/sauvegardes/deployments/{did}/approve", headers=sa.H)
    assert r.status_code == 403
    r = await c.post(f"/sauvegardes/deployments/{did}/approve", headers={**bob.H, "X-Step-Up": await bob.stepup("bak:restore", f"deploy:{did}")})
    assert r.status_code == 202, r.text
    dep = await wait(f"/sauvegardes/deployments/{did}", sa.H, lambda d: d["status"] in ("done", "stopped", "cancelled"))
    print("     ", {v["name"]: v["status"] for v in dep["results"]["devices"].values()})
    assert dep["status"] == "done" and dep["approved_by"] == bob.email
    assert "ip arp inspection vlan 10,20" in lab("lab-sw-etage-2", "cat /etc/lab/running-config")
    comp = await wait("/sauvegardes/compliance", sa.H, lambda d: not next(x for x in d["devices"] if x["name"] == "sw-etage-2")["failed"])
    ok("refusé à son auteur, approuvé par bob (code + visage), appliqué et confirmé : sw-etage-2 conforme")

    print("9. Déploiement dangereux : la gestion est coupée → retour automatique")
    r = await c.put("/sauvegardes/settings", headers=sa.H, json={"interval_minutes": 60, "revert_timer_s": 60})
    assert r.json()["revert_timer_s"] == 60
    before_mail = seen("reseau@vigil-demo.fr")
    targets = [sw1, by["routeur-core"]["id"], by["sw-coeur"]["id"]]
    dep = (await c.post("/sauvegardes/deployments", headers=sa.H, json={"name": "Test : couper la gestion",
                                                                       "lines": ["shutdown management"], "device_ids": targets})).json()
    did = dep["id"]
    r = await c.post(f"/sauvegardes/deployments/{did}/approve", headers={**bob.H, "X-Step-Up": await bob.stepup("bak:restore", f"deploy:{did}")})
    assert r.status_code == 202
    dep = await wait(f"/sauvegardes/deployments/{did}", sa.H, lambda d: d["status"] in ("done", "stopped", "cancelled"))
    st = {v["name"]: v["status"] for v in dep["results"]["devices"].values()}
    print("     ", st)
    assert dep["status"] == "stopped" and st["sw-etage-1"].startswith("échec")
    assert st["routeur-core"].startswith("non lancé") and st["sw-coeur"].startswith("non lancé")
    assert "shutdown management" in lab("lab-sw-etage-1", "cat /etc/lab/running-config")
    ok("équipement test en échec de vérification : pas de confirmation, lots suivants jamais lancés")
    for _ in range(80):
        if "shutdown management" not in lab("lab-sw-etage-1", "cat /etc/lab/running-config"): break
        await asyncio.sleep(1)
    else:
        raise AssertionError("pas de retour automatique")
    assert "retour automatique" in lab("lab-sw-etage-1", "cat /etc/lab/events")
    assert any("arrêté" in m["Subject"] for m in mails("reseau@vigil-demo.fr") if m["ID"] not in before_mail)
    ok("au bout de 60 s, sw-etage-1 est revenu seul à sa configuration ; e-mail « déploiement arrêté »")

    print("10. Journal")
    acts = psql("select string_agg(distinct action, ', ') from reseau.audit_log where action like 'backup.%' or action like 'deploy.%'").stdout.strip()
    print("    ", acts)
    for a in ("backup.download", "backup.restore", "deploy.create", "deploy.approve", "deploy.refused"):
        assert a in acts, a
    ok("téléchargement, restauration, déploiements (et refus) inscrits avec leur auteur")
    print("\nTOUT EST VERT")

asyncio.run(main())
