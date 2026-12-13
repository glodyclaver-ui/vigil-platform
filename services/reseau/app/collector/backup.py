"""Vigil Sauvegardes, côté collecteur (seul composant qui touche les équipements).

- Sauvegarde : compte de LECTURE, « show running-config », clé d'hôte épinglée. Le texte complet est
  scellé dans le coffre ; seule la version masquée est lisible par l'API.
- Restauration et déploiement : compte de MODIFICATION (clé distincte). Toute modification est envoyée
  avec un minuteur de retour arrière côté équipement ; Vigil vérifie l'équipement (ping, SSH, SNMP) et
  ne confirme qu'ensuite. Si la vérification échoue, Vigil ne confirme pas : l'équipement revient seul.
- Déploiement : équipement test d'abord, puis lots de 5, arrêt à la première erreur.
"""
import asyncio
import hashlib
import logging
from datetime import datetime

from sqlalchemy import select

from ..models import AccessProfile, BackupVersion, ComplianceRule, Deployment, Device, Restore, Setting, new_id, now_utc
from ..sanitize import clean
from ..sauvegardes import texte
from . import probes

log = logging.getLogger("vigil.backup")
BATCH = 5


class BackupJobs:
    def mask_key(self) -> bytes:
        return hashlib.sha256(b"vigil-masque|" + self.s.audit_hmac_key.encode()).digest()

    async def backup_settings(self, session) -> dict:
        row = await session.get(Setting, "backup")
        return {"interval_minutes": 60, "revert_timer_s": 120, **((row.value or {}) if row else {})}

    async def rules(self, session) -> list[dict]:
        rows = (await session.execute(select(ComplianceRule).where(ComplianceRule.enabled.is_(True)))).scalars()
        return [{"id": r.id, "name": r.name, "kind": r.kind, "pattern": r.pattern, "severity": r.severity,
                 "advice": r.advice} for r in rows]

    def _key(self, prof: AccessProfile, write: bool) -> tuple[str, str]:
        if write:
            if not prof.ssh_write_key_secret:
                raise PermissionError("Ce profil n'a pas de compte de modification.")
            pem = self.vault.open(prof.ssh_write_key_secret, f"profile:{prof.id}:ssh-write")["private_key"]
            return prof.ssh_write_user, pem
        if not prof.ssh_key_secret:
            raise PermissionError("Ce profil n'a pas de clé SSH.")
        return prof.ssh_user, self.vault.open(prof.ssh_key_secret, f"profile:{prof.id}:ssh")["private_key"]

    async def _read_config(self, dev: Device, prof: AccessProfile) -> str:
        user, pem = self._key(prof, write=False)
        code, out = await probes.ssh_exec(dev.ip, user, pem, dev.ssh_hostkey_fp, "show running-config", timeout=15)
        if code != 0 or "hostname" not in out:
            raise RuntimeError("Lecture de la configuration refusée par l'équipement.")
        return out

    # ------------------------------------------------------------------ sauvegarde
    async def backup_device(self, device_id: str, trigger: str, by: str = "") -> dict:
        async with self.sessions() as session:
            dev = await session.get(Device, device_id)
            prof = await session.get(AccessProfile, dev.profile_id) if dev else None
            if dev is None or prof is None:
                return {"ok": False, "error": "Équipement introuvable."}
            try:
                raw = texte.normalize(await self._read_config(dev, prof))
            except Exception as e:
                await self.redis.hset(f"bk:{dev.id}", mapping={"last_try": now_utc().isoformat(), "error": type(e).__name__})
                return {"ok": False, "error": "Équipement injoignable ou lecture refusée."}
            digest = texte.sha256(raw)
            last = (await session.execute(select(BackupVersion).where(BackupVersion.device_id == dev.id)
                                          .order_by(BackupVersion.taken_at.desc()).limit(1))).scalar_one_or_none()
            await self.redis.hset(f"bk:{dev.id}", mapping={"last_try": now_utc().isoformat(), "error": ""})
            if last is not None and last.sha256 == digest:
                return {"ok": True, "changed": False, "version": last.id}
            vid = new_id()
            masked = texte.mask(raw, self.mask_key())
            result = texte.evaluate(raw, await self.rules(session))
            # changement constaté par une sauvegarde ordinaire = fait en dehors de Vigil (pas une restauration/un déploiement)
            outside = last is not None and trigger in ("planifiée", "manuelle")
            v = BackupVersion(id=vid, device_id=dev.id, sha256=digest, size=len(raw), lines=raw.count("\n"), masked=masked,
                              sealed_raw=self.vault.seal({"config": raw}, f"backup:{vid}"), trigger=trigger,
                              taken_by=by, compliance=result, outside_vigil=outside)
            session.add(v)
            await session.commit()
        new_fail = {f["id"] for f in result["failed"]} - {f["id"] for f in (last.compliance or {}).get("failed", [])} if last else set()
        await self.publish({"type": "backup", "device": dev.id, "version": vid, "changed": True, "outside": outside})
        if outside:
            await self.notifier.send(f"Configuration de {dev.name} modifiée hors de Vigil",
                                     f"Une nouvelle version a été sauvegardée ({result['passed']}/{result['total']} règles respectées).\n"
                                     "Comparez-la à la précédente dans Vigil Sauvegardes.")
        if new_fail:
            names = ", ".join(f["name"] for f in result["failed"] if f["id"] in new_fail)
            await self.notifier.send(f"{dev.name} n'est plus conforme", f"Règles non respectées : {names}")
        return {"ok": True, "changed": True, "version": vid}

    async def job_backup(self, job: dict) -> dict:
        ids = job.get("device_ids") or []
        if not ids:
            async with self.sessions() as session:
                ids = [d.id for d in (await session.execute(select(Device))).scalars()]
        sem = asyncio.Semaphore(8)

        async def one(i):
            async with sem:
                return await self.backup_device(i, job.get("trigger", "manuelle"), job.get("by", ""))

        res = await asyncio.gather(*[one(i) for i in ids])
        return {"ok": True, "done": sum(1 for r in res if r.get("ok")), "changed": sum(1 for r in res if r.get("changed")),
                "failed": sum(1 for r in res if not r.get("ok"))}

    async def backup_loop(self) -> None:
        await asyncio.sleep(15)
        while True:
            try:
                async with self.sessions() as session:
                    conf = await self.backup_settings(session)
                    devices = (await session.execute(select(Device).where(Device.ssh_hostkey_fp != ""))).scalars().all()
                due = []
                for d in devices:
                    last = await self.redis.hget(f"bk:{d.id}", "last_try")
                    if not last or (now_utc() - datetime.fromisoformat(last)).total_seconds() >= conf["interval_minutes"] * 60:
                        due.append(d.id)
                if due:
                    await self.job_backup({"device_ids": due, "trigger": "planifiée"})
            except Exception:
                log.exception("Sauvegarde planifiée en échec")
            await asyncio.sleep(30)

    # ------------------------------------------------------------------ modification provisoire + vérification
    async def _verify(self, dev: Device, prof: AccessProfile) -> tuple[bool, str]:
        """L'équipement répond-il toujours (ping, SSH lecture, SNMP) ? Sinon : pas de confirmation."""
        if await probes.ping(dev.ip, timeout=2.0) is None:
            return False, "ne répond plus au ping"
        try:
            user, pem = self._key(prof, write=False)
            code, out = await probes.ssh_exec(dev.ip, user, pem, dev.ssh_hostkey_fp, "show version", timeout=8)
            if code != 0:
                return False, clean(out.strip().splitlines()[0] if out.strip() else "SSH refusé", 120)[0]
        except Exception as e:
            return False, f"SSH : {type(e).__name__}"
        try:
            await asyncio.wait_for(self.snmp_for(prof).get(dev.ip, ["1.3.6.1.2.1.1.5.0"]), self.s.device_timeout_seconds)
        except Exception:
            return False, "SNMP ne répond plus"
        return True, "joignable (ping, SSH, SNMP)"

    async def _apply(self, dev: Device, prof: AccessProfile, command: str, payload: str, timer: int,
                     log_: list) -> bool:
        user, pem = self._key(prof, write=True)
        code, out = await probes.ssh_exec(dev.ip, user, pem, dev.ssh_hostkey_fp, f"{command} revert-timer {timer}",
                                          stdin=payload, timeout=20)
        log_.append({"at": now_utc().isoformat(), "step": "appliqué" if code == 0 else "refusé",
                     "detail": clean(out.strip()[:200], 200)[0]})
        if code != 0:
            return False
        await asyncio.sleep(2)
        ok, why = await self._verify(dev, prof)
        log_.append({"at": now_utc().isoformat(), "step": "vérification", "detail": why, "ok": ok})
        if not ok:
            log_.append({"at": now_utc().isoformat(), "step": "pas de confirmation",
                         "detail": f"l'équipement revient seul à la configuration précédente dans {timer} s"})
            return False
        code, out = await probes.ssh_exec(dev.ip, user, pem, dev.ssh_hostkey_fp, "configure confirm", timeout=10)
        log_.append({"at": now_utc().isoformat(), "step": "confirmé" if code == 0 else "confirmation refusée",
                     "detail": clean(out.strip()[:200], 200)[0]})
        return code == 0

    async def job_restore(self, job: dict) -> dict:
        async with self.sessions() as session:
            r = await session.get(Restore, job["restore_id"])
            dev = await session.get(Device, r.device_id) if r else None
            v = await session.get(BackupVersion, r.version_id) if r else None
            prof = await session.get(AccessProfile, dev.profile_id) if dev else None
            if not (r and dev and v and prof):
                return {"ok": False}
            r.status = "applying"
            await session.commit()
            steps: list = []
            try:
                raw = self.vault.open(v.sealed_raw, f"backup:{v.id}")["config"]
                ok = await self._apply(dev, prof, "configure replace terminal", raw, r.revert_timer_s, steps)
                r.status = "confirmed" if ok else "reverted"
            except PermissionError as e:
                steps.append({"at": now_utc().isoformat(), "step": "refusé", "detail": str(e)})
                r.status = "failed"
            except Exception as e:
                steps.append({"at": now_utc().isoformat(), "step": "erreur", "detail": type(e).__name__})
                r.status = "failed"
            r.log, r.finished_at = steps, now_utc()
            await session.commit()
            status, name = r.status, dev.name
        await self.publish({"type": "restore", "id": job["restore_id"], "status": status})
        if status == "confirmed":
            await self.backup_device(dev.id, "restauration", job.get("by", ""))
        else:
            await self.notifier.send(f"Restauration de {name} non confirmée",
                                     "Vigil n'a pas confirmé la modification ; l'équipement revient à sa configuration précédente.")
            asyncio.get_running_loop().call_later(r.revert_timer_s + 10, lambda: asyncio.ensure_future(
                self.backup_device(dev.id, "planifiée")))
        return {"ok": status == "confirmed"}

    async def job_deploy(self, job: dict) -> dict:
        did = job["deployment_id"]
        async with self.sessions() as session:
            d = await session.get(Deployment, did)
            if d is None or d.status != "running":
                return {"ok": False}
            devs = {x.id: x for x in (await session.execute(select(Device).where(Device.id.in_(d.device_ids)))).scalars()}
            profs = {p.id: p for p in (await session.execute(select(AccessProfile))).scalars()}
            order = [i for i in d.device_ids if i in devs]
            lines, timer = list(d.lines), d.revert_timer_s
        results = {i: {"name": devs[i].name, "status": "en attente", "log": []} for i in order}
        payload = "\n".join(lines) + "\n"

        async def save(final: str | None = None):
            async with self.sessions() as session:
                d = await session.get(Deployment, did)
                d.results = {"order": order, "devices": results}
                if final:
                    d.status, d.finished_at = final, now_utc()
                await session.commit()
            await self.publish({"type": "deployment", "id": did, "status": final or "running"})

        async def one(i):
            results[i]["status"] = "en cours"
            try:
                ok = await self._apply(devs[i], profs[devs[i].profile_id], "configure terminal", payload, timer, results[i]["log"])
            except Exception as e:
                results[i]["log"].append({"at": now_utc().isoformat(), "step": "erreur", "detail": type(e).__name__})
                ok = False
            results[i]["status"] = "appliqué" if ok else "échec (retour automatique)"
            if ok:
                await self.backup_device(i, "déploiement")
            return ok

        groups = [order[:1]] + [order[1:][k:k + BATCH] for k in range(0, len(order) - 1, BATCH)]
        for n, group in enumerate(g for g in groups if g):
            if await self.redis.get(f"deploy:{did}:cancel"):
                for i in order:
                    if results[i]["status"] == "en attente":
                        results[i]["status"] = "non lancé (annulé)"
                await save("cancelled")
                return {"ok": False}
            oks = await asyncio.gather(*[one(i) for i in group])
            await save()
            if not all(oks):
                for i in order:
                    if results[i]["status"] == "en attente":
                        results[i]["status"] = "non lancé (arrêt à la première erreur)"
                await save("stopped")
                await self.notifier.send(f"Déploiement « {d.name} » arrêté",
                                         "Un équipement n'a pas été vérifié après modification ; il revient seul à sa "
                                         "configuration précédente. Les lots suivants n'ont pas été lancés.")
                return {"ok": False}
        await save("done")
        return {"ok": True}
