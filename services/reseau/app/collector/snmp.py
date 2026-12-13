"""Client SNMPv3 (authPriv uniquement : SHA-256 + AES-128). Jamais de v1/v2c ni de communauté."""
from dataclasses import dataclass

from pysnmp.hlapi.v3arch.asyncio import (ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
                                         UsmUserData, bulk_walk_cmd, get_cmd, usmAesCfb128Protocol,
                                         usmHMAC192SHA256AuthProtocol)
from pysnmp.proto.rfc1902 import Counter32, Counter64, Gauge32, Integer, Integer32, OctetString, TimeTicks, Unsigned32

AUTH = {"SHA-256": usmHMAC192SHA256AuthProtocol}
PRIV = {"AES-128": usmAesCfb128Protocol}


class SnmpError(Exception):
    pass


def _value(v):
    if isinstance(v, OctetString):
        return bytes(v.asOctets())
    if isinstance(v, (Integer, Integer32, Counter32, Counter64, Gauge32, TimeTicks, Unsigned32)):
        return int(v)
    return v.prettyPrint()


@dataclass
class SnmpCredentials:
    user: str
    auth_key: str
    priv_key: str
    auth_proto: str = "SHA-256"
    priv_proto: str = "AES-128"


class SnmpClient:
    def __init__(self, creds: SnmpCredentials, timeout: float = 2.0, retries: int = 1):
        if creds.auth_proto not in AUTH or creds.priv_proto not in PRIV:
            raise SnmpError("Protocole SNMPv3 non autorisé.")
        self.engine = SnmpEngine()
        self.usm = UsmUserData(creds.user, creds.auth_key, creds.priv_key,
                               authProtocol=AUTH[creds.auth_proto], privProtocol=PRIV[creds.priv_proto])
        self.timeout, self.retries = timeout, retries

    async def _target(self, host: str):
        return await UdpTransportTarget.create((host, 161), timeout=self.timeout, retries=self.retries)

    async def _again(self, op, *args):
        """Un équipement redémarré change d'identité SNMPv3 (engineID, compteurs de démarrage) : le cache du
        moteur le rejette alors indéfiniment. En cas d'échec, on repart d'un moteur neuf et on réessaie une fois."""
        try:
            return await op(*args)
        except SnmpError:
            self.engine = SnmpEngine()
            return await op(*args)

    async def get(self, host: str, oids: list[str]) -> dict[str, object]:
        return await self._again(self._get, host, oids)

    async def walk(self, host: str, base: str, max_rows: int = 2000) -> list[tuple[str, object]]:
        return await self._again(self._walk, host, base, max_rows)

    async def _get(self, host: str, oids: list[str]) -> dict[str, object]:
        err, status, _, binds = await get_cmd(self.engine, self.usm, await self._target(host), ContextData(),
                                              *[ObjectType(ObjectIdentity(o)) for o in oids])
        if err or status:
            raise SnmpError(str(err or status.prettyPrint()))
        return {str(n): _value(v) for n, v in binds}

    async def _walk(self, host: str, base: str, max_rows: int) -> list[tuple[str, object]]:
        rows = []
        async for err, status, _, binds in bulk_walk_cmd(self.engine, self.usm, await self._target(host), ContextData(),
                                                         0, 25, ObjectType(ObjectIdentity(base)), lexicographicMode=False):
            if err or status:
                raise SnmpError(str(err or status.prettyPrint()))
            for n, v in binds:
                rows.append((str(n), _value(v)))
                if len(rows) >= max_rows:      # garde-fou : un équipement ne peut pas nous noyer
                    return rows
        return rows
