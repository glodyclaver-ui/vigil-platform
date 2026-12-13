"""Vigil Réseau · parcours complet de bout en bout, par HTTPS (Caddy, TLS 1.3), comme un vrai utilisateur.

Usage (plateforme démarrée avec `make up`, sur une base neuve) :
    pip install httpx websockets cbor2 cryptography
    python scripts/e2e_reseau.py
Le « visage » est un authentificateur FIDO2 logiciel qui produit de vraies signatures.
Le script arrête puis redémarre l'équipement virtuel sw-etage-2 pour simuler une panne.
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

async def main():
    email, pw = ENV["SEED_ADMIN_EMAIL"], ENV["SEED_ADMIN_PASSWORD"]
    face = SoftAuthenticator()
    c = httpx.AsyncClient(base_url=BASE, verify=False, timeout=30)

    print("1. Sans jeton, tout est refusé")
    for path in ("/reseau/devices", "/reseau/overview", "/reseau/topology"):
        assert (await c.get(path)).status_code == 401
    ok("401 sur l'inventaire, la vue d'ensemble et la carte")

    async def login():
        before = seen(email)
        r = await c.post("/auth/login", json={"email": email, "password": pw}); assert r.status_code == 200, r.text
        flow = r.json()
        r = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": last_code(email, before)})
        assert r.status_code == 200, r.text
        data = r.json()
        if data.get("next") == "webauthn":
            o = (await c.post("/auth/webauthn/flow/options", json={"flow_id": data["flow_id"]})).json()
            r = await c.post("/auth/webauthn/flow/verify", json={"flow_id": data["flow_id"], "credential": face.assert_(o["options"])})
            assert r.status_code == 200, r.text
            data = r.json()
        return data["access_token"]

    print("2. Admin sans visage : aucun droit d'administration")
    tok = await login()
    r = await c.get("/reseau/devices", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403 and r.headers.get("x-passkey-required") == "1"
    ok("mot de passe + code e-mail ne suffisent pas pour un admin (403, Face ID exigé)")
    h = {"Authorization": f"Bearer {tok}"}
    opts = (await c.post("/auth/webauthn/register/options", headers=h)).json()
    r = await c.post("/auth/webauthn/register/verify", headers=h, json={"credential": face.register(opts), "name": "Téléphone démo"})
    assert r.status_code == 201, r.text
    tok = await login()
    H = {"Authorization": f"Bearer {tok}"}
    ok("Face ID enregistré, reconnexion mot de passe + code + visage")

    async def stepup(action, target):
        before = seen(email)
        r = await c.post("/auth/stepup/start", headers=H, json={"action": action, "target": target}); assert r.status_code == 200, r.text
        s = r.json()
        r = await c.post("/auth/stepup/verify", headers=H, json={"flow_id": s["flow_id"], "code": last_code(email, before),
                                                                 "credential": face.assert_(s["webauthn_options"])})
        assert r.status_code == 200, r.text
        return r.json()["step_up_token"]

    print("3. Supervision réelle des équipements virtuels")
    ov = (await c.get("/reseau/overview", headers=H)).json()
    assert ov["devices"] == 4 and ov["up"] == 4, ov
    devs = {d["name"]: d for d in (await c.get("/reseau/devices", headers=H)).json()}
    coeur = devs["sw-coeur"]
    m = (await c.get(f"/reseau/devices/{coeur['id']}/metrics?points=5", headers=H)).json()["points"]
    assert m and m[-1]["lat"] is not None and m[-1]["rx"]
    ok(f"4/4 en ligne · latence moyenne {ov['latency_avg_ms']} ms · sw-coeur reçoit {m[-1]['rx']/1000:.0f} kbit/s")

    print("4. Flux en direct (WebSocket, jeton dans le 1er message)")
    sslctx = ssl.create_default_context(); sslctx.check_hostname = False; sslctx.verify_mode = ssl.CERT_NONE
    async with websockets.connect(BASE.replace("https", "wss") + "/reseau/live", ssl=sslctx, origin=BASE) as ws:
        await ws.send(json.dumps({"token": tok}))
        assert json.loads(await ws.recv())["type"] == "hello"
        ev = json.loads(await asyncio.wait_for(ws.recv(), 15)); assert ev["type"] == "metrics"
    ok("mesure reçue en direct")
    try:
        async with websockets.connect(BASE.replace("https", "wss") + "/reseau/live", ssl=sslctx, origin="https://attaquant.example") as ws:
            await ws.recv(); raise AssertionError("origine étrangère acceptée")
    except (websockets.exceptions.InvalidStatus, websockets.exceptions.ConnectionClosed):
        ok("WebSocket depuis un autre site : refusé")

    print("5. Garde-fous d'adresse (SSRF)")
    prof = (await c.get("/reseau/profiles", headers=H)).json()[0]
    assert not {"snmp_secret", "ssh_key_secret"} & set(prof)
    for ip in ("127.0.0.1", "169.254.169.254", "172.16.5.2", "8.8.8.8"):
        assert (await c.post("/reseau/devices/test", headers=H, json={"ip": ip, "profile_id": prof["id"]})).status_code == 422
    ok("boucle locale, métadonnées cloud, hors plage, Internet : refusés avant toute connexion")

    print("6. Tester la connexion d'un équipement inconnu")
    t = (await c.post("/reseau/devices/test", headers=H, json={"ip": "10.99.0.15", "profile_id": prof["id"]})).json()
    assert t["ok"] and t["fingerprint"].startswith("SHA256:"), t
    ok(f"sw-etage-3 répond en SNMPv3 et SSH · empreinte {t['fingerprint'][:24]}…")

    print("7. Découverte par rebond LLDP depuis sw-coeur")
    r = await c.post("/reseau/discoveries", headers=H, json={"seed_device_id": coeur["id"], "depth": 2})
    assert r.status_code == 202, r.text
    did = r.json()["id"]
    for _ in range(60):
        d = (await c.get(f"/reseau/discoveries/{did}", headers=H)).json()
        if d["status"] in ("done", "failed"): break
        await asyncio.sleep(0.5)
    assert d["status"] == "done", d
    st = {n["name"]: n for n in d["result"]["nodes"]}
    summary = {k: v["status"] for k, v in st.items()}
    print("    ", summary)
    assert summary["sw-etage-3"] == "new" and summary["ap-hall"] == "addr_missing" and summary["sw-labo"] == "out_of_range"
    assert summary["sw-etage-1"] == "known" and summary["routeur-core"] == "known"
    assert summary["sw-ancien"] == "new" and st["sw-ancien"]["protocol"] == "cdp"     # vieux Cisco : vu en CDP seulement
    assert st["ap-hall"]["suspicious"] and "<img" not in json.dumps(st["ap-hall"].get("name", ""))
    assert st["sw-etage-3"]["fingerprint"] == t["fingerprint"]
    ok("nouveau / sans adresse / hors plage / connus ; sw-ancien trouvé par CDP à 2 sauts ; texte piégé de ap-hall signalé")

    print("8. Import : empreinte confirmée + double validation (code + visage)")
    ch = st["sw-etage-3"]["chassis"]
    body = {"chassis": [ch], "fingerprints": {ch: t["fingerprint"]}, "site": "Siège · étage 3"}
    r = await c.post(f"/reseau/discoveries/{did}/import", headers=H, json=body)
    assert r.status_code == 403 and r.headers["x-step-up-required"] == "net:config"
    bad = await stepup("net:config", "autre-chose")
    assert (await c.post(f"/reseau/discoveries/{did}/import", headers={**H, "X-Step-Up": bad}, json=body)).status_code == 403
    good = await stepup("net:config", f"discovery:{did}")
    r = await c.post(f"/reseau/discoveries/{did}/import", headers={**H, "X-Step-Up": good}, json=body)
    assert r.status_code == 201, r.text
    assert (await c.post(f"/reseau/discoveries/{did}/import", headers={**H, "X-Step-Up": good}, json=body)).status_code in (403, 409)
    ok("refusé sans validation, refusé avec une validation pour une autre cible, accepté, rejeu refusé")

    print("9. Carte topologique")
    await asyncio.sleep(7)
    topo = (await c.get("/reseau/topology", headers=H)).json()
    names = {n["id"]: n["name"] for n in topo["nodes"]}
    links = {tuple(sorted((names[l["a"]], names[l["b"]]))) for l in topo["links"]}
    print("    ", sorted(links))
    assert ("sw-coeur", "sw-etage-3") in links and ("routeur-core", "sw-coeur") in links
    ov = (await c.get("/reseau/overview", headers=H)).json(); assert ov["devices"] == 5
    ok(f"{len(topo['nodes'])} nœuds, {len(topo['links'])} liens ; sw-etage-3 supervisé ({ov['up']}/5 en ligne)")

    print("10. Panne simulée : arrêt de sw-etage-2")
    before = seen("reseau@vigil-demo.fr")
    compose("stop", "lab-sw-etage-2")
    alert = None
    for _ in range(60):
        al = (await c.get("/reseau/alerts", headers=H)).json()
        alert = next((a for a in al if a["device_name"] == "sw-etage-2" and a["kind"] == "down"), None)
        if alert: break
        await asyncio.sleep(1)
    assert alert, "pas d'alerte"
    for _ in range(20):
        new = [m for m in mails("reseau@vigil-demo.fr") if m["ID"] not in before]
        if new: break
        await asyncio.sleep(0.5)
    assert new and "sw-etage-2" in new[0]["Subject"]
    ok(f"alerte « {alert['message']} » + e-mail « {new[0]['Subject']} »")
    r = await c.post(f"/reseau/alerts/{alert['id']}/ack", headers=H); assert r.json()["acked_by"] == email
    ok("alerte prise en charge (nom inscrit)")
    compose("start", "lab-sw-etage-2")
    for _ in range(60):
        if not [a for a in (await c.get("/reseau/alerts", headers=H)).json() if a["device_name"] == "sw-etage-2"]: break
        await asyncio.sleep(1)
    else:
        raise AssertionError("alerte non refermée")
    ok("équipement revenu : alerte refermée automatiquement")

    print("11. Journal d'audit en ajout seul")
    acts = psql("select string_agg(action, ', ' order by id) from reseau.audit_log").stdout.strip()
    print("    ", acts)
    for a in ("discovery.start", "discovery.import", "alert.ack"): assert a in acts
    r = psql("update reseau.audit_log set action='x'", "reseau_runtime", ENV["DB_RESEAU_PASSWORD"])
    assert r.returncode != 0 and "permission denied" in r.stderr
    r = psql("delete from reseau.audit_log", "vigil_migrator", ENV["DB_MIGRATOR_PASSWORD"])
    assert r.returncode != 0 and "ajout seul" in r.stderr
    ok("modification refusée au service, suppression refusée même au propriétaire")
    r = psql("select count(*) from auth.users", "reseau_runtime", ENV["DB_RESEAU_PASSWORD"])
    assert r.returncode != 0
    ok("le module Réseau ne peut pas lire les comptes de Vigil Sécurité")

    print("12. Isolation réseau")
    r = compose("exec", "-T", "reseau", "python", "-c",
                "import socket;s=socket.socket();s.settimeout(2);s.connect(('10.99.0.12',22))")
    assert r.returncode != 0
    ok("l'API n'atteint pas les équipements (seul le collecteur est sur le réseau labo)")
    r = compose("exec", "-T", "lab-sw-coeur", "sh", "-c", "nc -w 2 -z db 5432 || nc -w 2 -z 1.1.1.1 443")
    assert r.returncode != 0
    ok("un équipement n'atteint ni la base ni Internet")

    async def wait_batch(bid):
        for _ in range(90):
            b = (await c.get(f"/reseau/batches/{bid}", headers=H)).json()
            if b["status"] != "testing":
                return b
            await asyncio.sleep(1)
        raise AssertionError("lot non terminé")

    print("13. Import CSV")
    r = await c.post("/reseau/imports/csv", headers=H, json={"csv": "nom,ip,mot_de_passe\nx,10.99.0.16,admin\n", "profile_id": prof["id"]})
    assert r.status_code == 422
    ok("colonne de mot de passe : fichier refusé (les identifiants passent par le coffre)")
    csv_text = ("nom;ip;type;site;criticite\nsw-ancien;10.99.0.16;switch;Siège · étage 3;normale\n"
                "routeur-core;10.99.0.11;routeur;;critique\nposte;8.8.8.8;autre;;\n=HYPERLINK(1);10.99.0.30;switch;;\n")
    r = await c.post("/reseau/imports/csv", headers=H, json={"csv": csv_text, "profile_id": prof["id"]}); assert r.status_code == 202, r.text
    b = await wait_batch(r.json()["id"])
    st = {row["ip"]: row["status"] for row in b["rows"]}
    print("    ", st)
    assert st == {"10.99.0.16": "ok", "10.99.0.11": "known", "8.8.8.8": "refused", "10.99.0.30": "refused"}
    row = next(x for x in b["rows"] if x["ip"] == "10.99.0.16")
    body = {"items": [{"ip": "10.99.0.16", "fingerprint": row["fingerprint"]}]}
    r = await c.post(f"/reseau/batches/{b['id']}/confirm", headers={**H, "X-Step-Up": await stepup("net:config", f"batch:{b['id']}")}, json=body)
    assert r.status_code == 201 and r.json()["created"][0]["name"] == "sw-ancien", r.text
    ok("1 testé et importé (code + visage), 1 déjà connu, 2 refusés (Internet, formule de tableur)")

    print("14. Balayage de 10.99.0.0/27")
    r = await c.post("/reseau/sweeps", headers=H, json={"cidr": "10.99.0.0/27", "profile_id": prof["id"]}); assert r.status_code == 202, r.text
    b = await wait_batch(r.json()["id"])
    st = {row["ip"]: row["status"] for row in b["rows"]}
    print("    ", st)
    assert all(st.get(f"10.99.0.{i}") == "known" for i in range(11, 17))
    assert "10.99.0.9" not in st and "10.99.0.10" not in st
    assert all(v == "no_snmp" for k, v in st.items() if k not in {f"10.99.0.{i}" for i in range(11, 17)})
    ok("6 équipements reconnus ; ce qui répond sans SNMP est signalé ; la sonde et le collecteur ne sont jamais sondés")

    print("15. Carte relue et comparée")
    snaps = (await c.get("/reseau/topology/snapshots", headers=H)).json()
    first = [x for x in snaps if x["kind"] == "planifié"][-1]
    assert (await c.post("/reseau/topology/refresh", headers=H)).status_code == 202
    for _ in range(60):
        latest = (await c.get("/reseau/topology/snapshots", headers=H)).json()[0]
        if latest["id"] != snaps[0]["id"] and latest["kind"] == "planifié": break
        await asyncio.sleep(1)
    d = (await c.get(f"/reseau/topology/diff?since={first['id']}", headers=H)).json()
    added = [x["name"] for x in d["devices_added"]]
    links = [sorted(x["between"]) for x in d["links_added"]]
    print("     apparus :", added, "· liens ajoutés :", links)
    assert "sw-ancien" in added and ["sw-ancien", "sw-etage-3"] in links
    topo = (await c.get("/reseau/topology", headers=H)).json()
    names = [n["name"] for n in topo["nodes"]]
    assert names.count("sw-ancien") == 1 and names.count("sw-etage-3") == 1
    ok("carte du jour comparée à celle du démarrage ; aucun équipement en double sur la carte")

    print("16. Boucle simulée sur sw-etage-1")
    compose("exec", "-T", "lab-sw-etage-1", "touch", "/tmp/lab-boucle")
    loop = None
    for _ in range(40):
        loop = next((a for a in (await c.get("/reseau/alerts", headers=H)).json() if a["kind"] == "loop"), None)
        if loop: break
        await asyncio.sleep(1)
    assert loop and loop["device_name"] == "sw-etage-1" and loop["severity"] == "crit"
    ok(f"« {loop['message']} »")
    compose("exec", "-T", "lab-sw-etage-1", "rm", "-f", "/tmp/lab-boucle")
    for _ in range(60):
        if not [a for a in (await c.get("/reseau/alerts", headers=H)).json() if a["kind"] == "loop"]: break
        await asyncio.sleep(1)
    else:
        raise AssertionError("boucle non refermée")
    ok("topologie stable : alerte refermée")

    print("17. Intrus : usurpation ARP de routeur-core + faux serveur DHCP")
    before = seen("reseau@vigil-demo.fr")
    compose("--profile", "intrusion", "up", "-d", "--no-build", "lab-intrus")
    try:
        kinds = {}
        for _ in range(60):
            dets = [x for x in (await c.get("/reseau/detections", headers=H)).json() if x["mac"] == "02:42:0a:63:00:66"]
            kinds = {x["kind"]: x for x in dets}
            if {"arp_spoof", "rogue_dhcp", "new_device"} <= set(kinds): break
            await asyncio.sleep(1)
        assert {"arp_spoof", "rogue_dhcp", "new_device"} <= set(kinds), kinds.keys()
        sp = kinds["arp_spoof"]
        assert sp["severity"] == "crit" and "routeur-core" in sp["summary"] and sp["mac"] == "02:42:0a:63:00:66"
        assert sp["switch"] == "sw-etage-2" and sp["port"] == "Gi1/0/17"
        ok(f"« {sp['summary']} » · localisé : {sp['switch']}, prise {sp['port']}")
        ok(f"« {kinds['rogue_dhcp']['summary']} »")
        subjects = []
        for _ in range(20):
            subjects = [m["Subject"] for m in mails("reseau@vigil-demo.fr") if m["ID"] not in before]
            if any("Usurpation" in x for x in subjects) and any("DHCP" in x for x in subjects): break
            await asyncio.sleep(0.5)
        assert any("Usurpation" in x for x in subjects) and any("DHCP" in x for x in subjects)
        ok("deux e-mails d'alerte envoyés")
        r = await c.post(f"/reseau/detections/{sp['id']}/ack", headers=H); assert r.json()["status"] == "acked"
        r = await c.post(f"/reseau/detections/{sp['id']}/known", headers={**H, "X-Step-Up": "x"})
        assert r.status_code in (403, 409)
        ok("prise en charge inscrite ; une usurpation ne peut pas être « marquée connue »")
        others = [x for x in (await c.get("/reseau/detections", headers=H)).json() if x["mac"] != "02:42:0a:63:00:66"]
        assert not others, others
        ok("aucune fausse alerte : les équipements ajoutés en cours de route ne sont plus « inconnus »")
    finally:
        compose("--profile", "intrusion", "rm", "-sf", "lab-intrus")
    print("\nTOUT EST VERT")

asyncio.run(main())
