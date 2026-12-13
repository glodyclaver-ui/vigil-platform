"""Import CSV, balayage, lots, détections, DHCP, modification d'équipement, comparaison de cartes."""
import json
from datetime import timedelta

from sqlalchemy import select

from app import csvimport
from app.models import Detection, Device, Discovery, ImportBatch, KnownMac, now_utc
from app.netguard import parse_ranges
from tests.conftest import H

CONF = {"net:read", "net:config", "net:alerts:ack"}
FP = "SHA256:eBTVKFciHK+pjVjV43E6lAwDFCS2IsQwpw41QNun3Cw"
ALLOWED = parse_ranges(["10.99.0.0/24"])


def test_csv_rules():
    ok = "nom;ip;type;site;criticite\nsw-a;10.99.0.20;switch;Siège;critique\n;10.99.0.21;;;\nsw-c;10.99.0.20;switch;;\n" \
         "sw-d;8.8.8.8;switch;;\nsw-e;10.99.0.12;switch;;\n=cmd|' /C calc'!A0;10.99.0.30;switch;;\nsw-g;10.99.0.31;imprimante;;\n"
    rows = csvimport.parse(ok, ALLOWED, {"10.99.0.12"}, set())
    st = [(r["ip"], r["status"]) for r in rows]
    assert st[0] == ("10.99.0.20", "pending") and rows[0]["criticality"] == "critique"
    assert st[1] == ("10.99.0.21", "pending") and rows[1]["kind"] == "switch"
    assert rows[2]["status"] == "refused" and "double" in rows[2]["error"]
    assert rows[3]["status"] == "refused" and "plages" in rows[3]["error"]
    assert rows[4]["status"] == "known"
    assert rows[5]["status"] == "refused" and "formule" in rows[5]["error"]
    assert rows[6]["status"] == "refused" and "Type" in rows[6]["error"]
    for bad in ("nom,ip,mot_de_passe\nx,10.99.0.1,secret\n", "nom,ip,community\nx,10.99.0.1,public\n", "nom,site\nx,y\n", "nom;ip\n"):
        try:
            csvimport.parse(bad, ALLOWED, set(), set())
            raise AssertionError(bad)
        except csvimport.CsvRefused:
            pass


async def test_csv_import_then_confirm_with_stepup(env):
    uid = env.auth.user(["admin"], CONF)
    tok = env.auth.token(uid)
    r = await env.client.post("/reseau/imports/csv", headers=H(tok),
                              json={"csv": "nom,ip,password\nx,10.99.0.20,abc\n", "profile_id": "p1"})
    assert r.status_code == 422 and "coffre" in r.json()["detail"]
    r = await env.client.post("/reseau/imports/csv", headers=H(tok),
                              json={"csv": "nom,ip,site\nsw-a,10.99.0.20,Siège\nsw-b,10.99.0.21,Siège\n", "profile_id": "p1"})
    assert r.status_code == 202
    bid = r.json()["id"]
    job = json.loads(await env.redis.lpop("reseau:jobs"))
    assert job["kind"] == "batch_test" and job["batch_id"] == bid
    # le collecteur a testé : sw-a OK, sw-b en échec
    async with env.svc.sessions() as s:
        b = await s.get(ImportBatch, bid)
        rows = [dict(r) for r in b.rows]
        rows[0].update(status="ok", fingerprint=FP)
        rows[1].update(status="failed", error="SNMPv3 sans réponse.")
        b.rows, b.status = rows, "ready"
        await s.commit()
    got = (await env.client.get(f"/reseau/batches/{bid}", headers=H(tok))).json()
    assert got["counts"] == {"ok": 1, "failed": 1}
    body = {"items": [{"ip": "10.99.0.21", "fingerprint": FP}]}
    assert (await env.client.post(f"/reseau/batches/{bid}/confirm", headers=H(tok), json=body)).status_code == 422
    body = {"items": [{"ip": "10.99.0.20", "fingerprint": FP.replace("e", "f")}]}
    assert (await env.client.post(f"/reseau/batches/{bid}/confirm", headers=H(tok), json=body)).status_code == 409
    body = {"items": [{"ip": "10.99.0.20", "fingerprint": FP}]}
    assert (await env.client.post(f"/reseau/batches/{bid}/confirm", headers=H(tok), json=body)).status_code == 403
    su = env.auth.stepup(uid, "net:config", f"batch:{bid}")
    r = await env.client.post(f"/reseau/batches/{bid}/confirm", headers=H(tok, su), json=body)
    assert r.status_code == 201 and r.json()["created"] == [{"name": "sw-a", "ip": "10.99.0.20"}]
    assert (await env.client.post(f"/reseau/batches/{bid}/confirm", headers=H(tok, su), json=body)).status_code == 409


async def test_sweep_guards(env):
    tech = env.auth.token(env.auth.user(["technicien"], CONF, amr=("pwd", "otp")))
    assert (await env.client.post("/reseau/sweeps", headers=H(tech), json={"cidr": "10.99.0.0/24", "profile_id": "p1"})).status_code == 403
    tok = env.auth.token(env.auth.user(["admin"], CONF))
    for cidr in ("10.99.0.0/16", "10.98.0.0/24", "0.0.0.0/0", "fe80::/120", "pas-une-plage"):
        r = await env.client.post("/reseau/sweeps", headers=H(tok), json={"cidr": cidr, "profile_id": "p1"})
        assert r.status_code == 422, cidr
    r = await env.client.post("/reseau/sweeps", headers=H(tok), json={"cidr": "10.99.0.0/28", "profile_id": "p1"})
    assert r.status_code == 202 and r.json()["params"]["cidr"] == "10.99.0.0/28"
    r = await env.client.post("/reseau/sweeps", headers=H(tok), json={"cidr": "10.99.0.16/28", "profile_id": "p1"})
    assert r.status_code == 409                                   # un seul balayage à la fois


async def test_detections_ack_and_known_rules(env):
    uid = env.auth.user(["admin"], CONF)
    tok = env.auth.token(uid)
    async with env.svc.sessions() as s:
        s.add_all([Detection(kind="new_device", severity="min", mac="02:42:0a:63:00:66", ip="10.99.0.102", summary="Nouvel appareil"),
                   Detection(kind="arp_spoof", severity="crit", mac="02:42:0a:63:00:66", ip="10.99.0.11", summary="Usurpation")])
        await s.commit()
    dets = (await env.client.get("/reseau/detections", headers=H(tok))).json()
    new = next(d for d in dets if d["kind"] == "new_device")
    spoof = next(d for d in dets if d["kind"] == "arp_spoof")
    r = await env.client.post(f"/reseau/detections/{spoof['id']}/known", headers=H(tok, env.auth.stepup(uid, "net:config", f"detection:{spoof['id']}")))
    assert r.status_code == 409
    assert (await env.client.post(f"/reseau/detections/{new['id']}/known", headers=H(tok))).status_code == 403
    r = await env.client.post(f"/reseau/detections/{new['id']}/known", headers=H(tok, env.auth.stepup(uid, "net:config", f"detection:{new['id']}")))
    assert r.status_code == 200 and r.json()["status"] == "known"
    async with env.svc.sessions() as s:
        assert await s.get(KnownMac, "02:42:0a:63:00:66") is not None
    r = await env.client.post(f"/reseau/detections/{spoof['id']}/ack", headers=H(tok))
    assert r.json()["status"] == "acked" and r.json()["handled_by"]
    reader = env.auth.token(env.auth.user(["lecteur"], {"net:read"}))
    assert (await env.client.post(f"/reseau/detections/{spoof['id']}/ack", headers=H(reader))).status_code == 403


async def test_dhcp_servers_need_stepup(env):
    uid = env.auth.user(["admin"], CONF)
    tok = env.auth.token(uid)
    assert (await env.client.put("/reseau/settings/dhcp", headers=H(tok), json={"servers": ["10.99.0.1"]})).status_code == 403
    assert (await env.client.put("/reseau/settings/dhcp", headers=H(tok, env.auth.stepup(uid, "net:config", "dhcp")),
                                 json={"servers": ["pas-une-ip"]})).status_code == 422
    r = await env.client.put("/reseau/settings/dhcp", headers=H(tok, env.auth.stepup(uid, "net:config", "dhcp")),
                             json={"servers": ["10.99.0.1"]})
    assert r.json() == {"servers": ["10.99.0.1"]}


async def test_patch_device_limited_fields(env):
    tok = env.auth.token(env.auth.user(["admin"], CONF))
    r = await env.client.patch("/reseau/devices/d1", headers=H(tok), json={"site": "Siège · baie B", "criticality": "critique"})
    assert r.status_code == 200 and r.json()["site"] == "Siège · baie B"
    assert (await env.client.patch("/reseau/devices/d1", headers=H(tok), json={"ip": "10.99.0.99"})).status_code == 422
    assert (await env.client.patch("/reseau/devices/d1", headers=H(tok), json={"name": "<b>"})).status_code == 422


async def test_topology_diff(env):
    tok = env.auth.token(env.auth.user(["admin"], CONF))
    def node(ch, name, ip): return {"chassis": ch, "name": name, "ip": ip, "status": "known"}
    old = {"nodes": [node("c", "sw-coeur", "10.99.0.12"), node("e1", "sw-etage-1", "10.99.0.13"), node("e2", "sw-etage-2", "10.99.0.14")],
           "links": [{"from": "c", "local_port": "Gi1/0/1", "to": "e1", "remote_port": "Gi1/0/48"},
                     {"from": "c", "local_port": "Gi1/0/2", "to": "e2", "remote_port": "Gi1/0/48"}]}
    new = {"nodes": [node("c", "sw-coeur", "10.99.0.12"), node("e1", "sw-etage-1", "10.99.0.13"), node("e3", "sw-etage-3", "10.99.0.15")],
           "links": [{"from": "c", "local_port": "Gi1/0/5", "to": "e1", "remote_port": "Gi1/0/48"},
                     {"from": "c", "local_port": "Gi1/0/3", "to": "e3", "remote_port": "Gi1/0/48"}]}
    async with env.svc.sessions() as s:
        a = Discovery(seed_device_id="d1", status="done", requested_by="planifié", result=old, finished_at=now_utc() - timedelta(days=7))
        b = Discovery(seed_device_id="d1", status="done", requested_by="planifié", result=new, finished_at=now_utc())
        s.add_all([a, b])
        await s.commit()
        aid = a.id
    d = (await env.client.get(f"/reseau/topology/diff?since={aid}", headers=H(tok))).json()
    assert [x["name"] for x in d["devices_added"]] == ["sw-etage-3"]
    assert [x["name"] for x in d["devices_removed"]] == ["sw-etage-2"]
    assert d["links_moved"][0]["before"]["sw-coeur"] == "Gi1/0/1" and d["links_moved"][0]["after"]["sw-coeur"] == "Gi1/0/5"
    assert len(d["links_added"]) == 1 and len(d["links_removed"]) == 1
    snaps = (await env.client.get("/reseau/topology/snapshots", headers=H(tok))).json()
    assert len(snaps) == 2 and snaps[0]["kind"] == "planifié"


async def test_module_audit_needs_audit_read_and_verifies(env):
    uid = env.auth.user(["admin"], CONF | {"audit:read"})
    tok = env.auth.token(uid)
    await env.client.patch("/reseau/devices/d1", headers=H(tok), json={"site": "B"})
    reader = env.auth.token(env.auth.user(["lecteur"], {"net:read"}))
    assert (await env.client.get("/reseau/audit", headers=H(reader))).status_code == 403
    log = (await env.client.get("/reseau/audit", headers=H(tok))).json()
    assert log[0]["action"] == "device.update" and log[0]["actor"]
    assert (await env.client.get("/reseau/audit/verify", headers=H(tok))).json()["intact"] is True
