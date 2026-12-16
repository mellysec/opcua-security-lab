"""Veb dashboard (SCADA/HMI): su çəni prosesini OPC UA vasitəsilə göstərir və idarə edir.

Brauzer yalnız bu proqramla (HTTP, port 8080) danışır. Proqramın özü isə OPC UA serverinə
sertifikat + SignAndEncrypt + istifadəçi/parol ilə qoşulur (hər rol üçün ayrıca sessiya).
Beləliklə dashboard-dan edilən hər əməliyyat serverin təhlükəsizlik yoxlamasından keçir.
"""
import asyncio
import json
import time
from pathlib import Path

from aiohttp import web
from asyncua import ua
from cryptography import x509
from cryptography.hazmat.primitives import hashes

import common as C
import lab_client as L

TARGETS = {"secure": "opc.tcp://plc-secure:4840", "insecure": "opc.tcp://plc-insecure:4840"}
STATIC = Path(__file__).parent / "static"


class Hmi:
    def __init__(self):
        self.sessions = {}
        self.locks = {}
        self.endpoint_cache = (0.0, None)

    @staticmethod
    def key(target, role):
        return (target, role if target == "secure" else "anonim")

    async def session(self, target, role):
        key = self.key(target, role)
        lock = self.locks.setdefault(key, asyncio.Lock())
        async with lock:
            s = self.sessions.get(key)
            if s:
                return s
            if target == "secure":
                cl = await L.make_client(TARGETS[target], policy="Basic256Sha256", mode="SignAndEncrypt", user=role)
            else:
                cl = await L.make_client(TARGETS[target], policy="None")
            await asyncio.wait_for(cl.connect(), timeout=15)
            idx = await cl.get_namespace_index(C.NS_URI)
            s = {"client": cl, "idx": idx}
            self.sessions[key] = s
            return s

    async def drop(self, target, role):
        s = self.sessions.pop(self.key(target, role), None)
        if s:
            try:
                await asyncio.wait_for(s["client"].disconnect(), timeout=3)
            except BaseException:  # noqa: BLE001
                pass


hmi = Hmi()


def channel(target, role):
    if target == "secure":
        return {"secure": True, "policy": "Basic256Sha256", "mode": "SignAndEncrypt", "user": role,
                "role": C.ROLES[role], "server": "plc-secure"}
    return {"secure": False, "policy": "None", "mode": "None", "user": "anonim", "role": "(rol yoxdur)",
            "server": "plc-insecure"}


def params(request):
    target = request.query.get("target", "secure")
    role = request.query.get("role", "operator")
    if target not in TARGETS or role not in C.ROLES:
        raise web.HTTPBadRequest(text="yanlış target/role")
    return target, role


def jr(data):
    return web.json_response(data, headers={"Cache-Control": "no-store"})


def all_failed(values):
    """Sessiya server yenidən başlayandan sonra 'ölü' qala bilər: bütün dəyərlər xəta mətni olur."""
    return bool(values) and all(isinstance(v, str) and v.startswith("<") for v in values.values())


def dead(res):
    return "disconnected" in str(res) or "ConnectionError" in str(res) or "BadSessionIdInvalid" in str(res)


async def api_state(request):
    target, role = params(request)
    out = {"target": target, "channel": channel(target, role), "time": time.strftime("%H:%M:%S")}
    try:
        s = await hmi.session(target, role)
        values = await L.read_all(s["client"], s["idx"])
        if all_failed(values):  # server yenidən başlayıb -> sessiyanı yeniləyib bir daha cəhd et
            await hmi.drop(target, role)
            s = await hmi.session(target, role)
            values = await L.read_all(s["client"], s["idx"])
            if all_failed(values):
                raise ConnectionError("server cavab vermir")
        out.update(connected=True, values=values)
    except BaseException as exc:  # noqa: BLE001
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        await hmi.drop(target, role)
        out.update(connected=False, error=L.short_error(exc), values={})
    return jr(out)


async def write(request, node_id, value):
    body = await request.json()
    target, role = body.get("target", "secure"), body.get("role", "operator")
    if target not in TARGETS or role not in C.ROLES:
        raise web.HTTPBadRequest(text="yanlış target/role")
    res = "?"
    for attempt in range(2):  # ölü sessiya olarsa bir dəfə yenidən qoşulub təkrar cəhd edir
        try:
            s = await hmi.session(target, role)
            res = await L.write_node(s["client"], s["idx"], node_id, value(body))
        except BaseException as exc:  # noqa: BLE001
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            res = L.short_error(exc)
        if dead(res):
            await hmi.drop(target, role)
            continue
        if res != "OK" and "AccessDenied" not in res:
            await hmi.drop(target, role)
        break
    ok = res == "OK"
    who = channel(target, role)
    label = node_id.replace("Factory.", "")
    if ok:
        msg = f"{label} yazıldı. Server əməliyyatı qəbul etdi ({who['user']})."
    elif "AccessDenied" in res:
        msg = f"Server əməliyyatı RƏDD ETDİ ({res}): '{who['user']}' ({who['role']}) üçün {label} düyününə yazmaq icazəsi yoxdur."
    else:
        msg = f"Əməliyyat alınmadı: {res}"
    return jr({"ok": ok, "result": res, "message": msg})


async def api_pump(request):
    return await write(request, C.NODE_PUMP_START, lambda b: bool(b.get("start")))


async def api_limit(request):
    return await write(request, C.NODE_HIGH_LIMIT, lambda b: float(b.get("value")))


def tail_json(path, n):
    try:
        lines = path.read_text(encoding="utf-8").splitlines()[-n:]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def cert_info(path):
    try:
        data = path.read_bytes()
        cert = x509.load_pem_x509_certificate(data) if data.startswith(b"-----") else x509.load_der_x509_certificate(data)
        cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        return {"file": path.name, "cn": cn, "sha256": cert.fingerprint(hashes.SHA256()).hex().upper()[:23],
                "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%d")}
    except Exception:  # noqa: BLE001
        return {"file": path.name, "cn": "?", "sha256": "?", "not_after": "?"}


def cert_dir(path):
    return [cert_info(p) for p in sorted(path.glob("*")) if p.is_file()]


async def api_security(request):
    alerts = tail_json(C.ALERTS, 200)
    counts = {"INFO": 0, "MEDIUM": 0, "HIGH": 0}
    for a in alerts:
        counts[a.get("severity", "INFO")] = counts.get(a.get("severity", "INFO"), 0) + 1
    audit = tail_json(C.LOGS / "audit-plc-secure.log", 16)
    return jr({"alerts": alerts[-12:][::-1], "counts": counts, "audit": audit[::-1]})


async def api_tests(request):
    return jr({"redteam": C.load_json(C.RESULTS, []), "rbac": C.load_json(C.RBAC_RESULTS, None)})


async def endpoints_of(target):
    if target == "secure":
        cl = await L.make_client(TARGETS[target], policy="Basic256Sha256", mode="SignAndEncrypt")
    else:
        cl = await L.make_client(TARGETS[target], policy="None")
    eps = await cl.connect_and_get_server_endpoints()
    out = []
    for ep in sorted(eps, key=lambda e: e.SecurityLevel):
        toks = [t.TokenType.name for t in ep.UserIdentityTokens]
        out.append({"policy": ep.SecurityPolicyUri.split("#")[-1], "mode": ep.SecurityMode.name.rstrip("_"),
                    "tokens": toks, "level": ep.SecurityLevel})
    return out


async def api_certs(request):
    ts, cached = hmi.endpoint_cache
    if cached is None or time.time() - ts > 30:
        data = {}
        for target in TARGETS:
            try:
                data[target] = await endpoints_of(target)
            except BaseException as exc:  # noqa: BLE001
                if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                    raise
                data[target] = {"error": L.short_error(exc)}
        hmi.endpoint_cache = (time.time(), data)
        cached = data
    return jr({
        "endpoints": cached,
        "server_trusted": cert_dir(C.PKI / "plc-secure" / "trusted" / "certs"),
        "server_rejected": cert_dir(C.PKI / "plc-secure" / "rejected" / "certs"),
        "hmi_trusted": cert_dir(C.PKI / "client-hmi" / "trusted" / "certs"),
    })


async def index(request):
    return web.FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


def main():
    app = web.Application()
    app.add_routes([
        web.get("/", index),
        web.get("/api/state", api_state),
        web.post("/api/pump", api_pump),
        web.post("/api/limit", api_limit),
        web.get("/api/security", api_security),
        web.get("/api/tests", api_tests),
        web.get("/api/certs", api_certs),
    ])
    web.run_app(app, host="0.0.0.0", port=8080, print=lambda *_: C.say(C.cyan("HMI dashboard işləyir: http://localhost:8080")))


if __name__ == "__main__":
    main()
