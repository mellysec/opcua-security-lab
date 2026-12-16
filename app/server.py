"""OPC UA laboratoriya serveri: su çəni nəzarət sisteminin PLC-si (asyncua).

PROFILE mühit dəyişəni ilə üç rejim seçilir:
  insecure : SecurityPolicy=None, anonim giriş, rollar yoxdur   (zəif konfiqurasiya)
  secure   : sertifikat + Sign/SignAndEncrypt + istifadəçi/parol + rollar + audit
  rogue    : saxta server (etibar siyahısında olmayan sertifikat)

Proses: çəndəki su səviyyəsi nasos işləyəndə artır, işləməyəndə istehlak hesabına azalır.
PLC məntiqi: səviyyə yuxarı limitə çatanda nasos avtomatik dayandırılır.
"""
import asyncio
import hashlib
import hmac
import math
import os
import signal
import time

from asyncua import Server, ua
from asyncua.common.callback import CallbackType
from asyncua.common.utils import ServiceError
from asyncua.crypto.permission_rules import SimpleRoleRuleset, User, UserRole
from asyncua.crypto.truststore import TrustStore
from asyncua.crypto.validator import CertificateValidator, CertificateValidatorOptions
from asyncua.ua.ua_binary import struct_from_binary
from cryptography.hazmat.primitives import hashes, serialization

import common as C

PROFILE = os.environ.get("PROFILE", "insecure")
SERVER_NAME = {"insecure": "plc-insecure", "secure": "plc-secure", "rogue": "plc-rogue"}[PROFILE]
# Saxta server real serverin ApplicationUri-sini təqlid edir
APP_URI = {"insecure": "urn:opcua-lab:plc-insecure",
           "secure": "urn:opcua-lab:plc-secure",
           "rogue": "urn:opcua-lab:plc-secure"}[PROFILE]

LOW_LIMIT = 15.0
DEFAULT_HIGH_LIMIT = 90.0


def audit(category: str, **fields) -> None:
    C.audit(SERVER_NAME, category, **fields)


# --------------------------------------------------------------------------- #
#  İstifadəçilər (autentifikasiya) və rollar (avtorizasiya)
# --------------------------------------------------------------------------- #
class OpenUserManager:
    """ZƏİF: hamını qəbul edir və admin hüququ verir (nəzarət yoxdur)."""

    def get_user(self, iserver, username=None, password=None, certificate=None):
        who = username or "anonim"
        audit("authentication", user=who, result="OK (yoxlama aparılmır!)",
              note="parol şəbəkədə açıq mətnlə gəlir" if username else "anonim giriş")
        return User(role=UserRole.Admin, name=who)


class SecureUserManager:
    """TƏHLÜKƏSİZ: parollar yalnız hash şəklində saxlanılır, uğursuz cəhd gecikdirilir."""

    def __init__(self):
        # (istifadəçi, parol mühit dəyişəni, asyncua rolu). Parollar lab.env faylından gəlir.
        spec = [("observer", "LAB_PW_OBSERVER", UserRole.User),
                ("operator", "LAB_PW_OPERATOR", UserRole.User),
                ("admin", "LAB_PW_ADMIN", UserRole.Admin)]
        self.users = {}
        for name, env, role in spec:
            salt = os.urandom(16)
            digest = hashlib.pbkdf2_hmac("sha256", os.environ[env].encode(), salt, 200_000)
            self.users[name] = (salt, digest, role)

    async def get_user(self, iserver, username=None, password=None, certificate=None):
        rec = self.users.get(username or "")
        if rec is not None and password is not None:
            salt, digest, role = rec
            test = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
            if hmac.compare_digest(test, digest):
                audit("authentication", user=username, role=C.ROLES[username], result="OK",
                      note="yeni client sessiyası açıldı")
                return User(role=role, name=username)
        await asyncio.sleep(1.0)  # brute-force hücumunu yavaşladır
        audit("authentication", user=username or "anonim", result="DENIED",
              reason="BadUserAccessDenied: yanlış istifadəçi/parol")
        return None


_WRITE_REQ = ua.NodeId(ua.ObjectIds.WriteRequest_Encoding_DefaultBinary)
_READ_REQ = ua.NodeId(ua.ObjectIds.ReadRequest_Encoding_DefaultBinary)


class LabRuleset(SimpleRoleRuleset):
    """Rola əsaslanan avtorizasiya (RBAC): hər Write sorğusu düyün səviyyəsində yoxlanılır."""

    def check_validity(self, user, action_type_id, body):
        name = getattr(user, "name", None) or "anonim"
        if not super().check_validity(user, action_type_id, body):
            audit("authorization", user=name, action="sorğu", result="DENIED",
                  reason="BadUserAccessDenied: bu rola belə əməliyyat verilməyib")
            return False
        if action_type_id == _WRITE_REQ:
            params = struct_from_binary(ua.WriteParameters, body.copy())
            for item in params.NodesToWrite:
                node = str(item.NodeId.Identifier)
                if name not in C.WRITE_RIGHTS.get(node, set()):
                    audit("authorization", user=name, role=C.ROLES.get(name, "-"), action="Write",
                          node=node, result="DENIED",
                          reason="BadUserAccessDenied: bu rolun həmin düyünə yazmaq icazəsi yoxdur")
                    return False
        return True


# --------------------------------------------------------------------------- #
#  Sertifikat etibarı (trust list) - Part 2: Application Authentication
# --------------------------------------------------------------------------- #
class AuditedValidator:
    """Sertifikatı etibar siyahısı və qüvvədə olma müddəti ilə yoxlayır.
    Etibarsız sertifikat 'rejected' qovluğuna yazılır."""

    def __init__(self, base, peer_server=False):
        self.trusted = base / "trusted" / "certs"
        self.rejected = base / "rejected" / "certs"
        self.store = TrustStore([self.trusted], [])
        peer = CertificateValidatorOptions.PEER_SERVER if peer_server else CertificateValidatorOptions.PEER_CLIENT
        self.validator = CertificateValidator(CertificateValidatorOptions.TRUSTED_VALIDATION | peer, self.store)

    async def __call__(self, cert, app_description):
        await self.store.load()  # admin etibar siyahısını dəyişsə, dərhal qüvvəyə minir
        thumb = cert.fingerprint(hashes.SHA1()).hex().upper()
        app = app_description.ApplicationUri
        try:
            await self.validator.validate(cert, app_description)
        except ServiceError as exc:
            status = ua.StatusCode(exc.code).name
            audit("certificate", app=app, thumbprint=thumb[:16] + "...", result="DENIED", reason=status)
            if status == "BadCertificateUntrusted":
                self.rejected.mkdir(parents=True, exist_ok=True)
                (self.rejected / f"{thumb}.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
                audit("certificate", note="sertifikat 'rejected' qovluğuna yazıldı; admin yoxlayıb 'trusted'-a köçürə bilər")
            raise
        audit("certificate", app=app, thumbprint=thumb[:16] + "...", result="OK")


# --------------------------------------------------------------------------- #
#  Server qurulması
# --------------------------------------------------------------------------- #
async def build_server():
    user_manager = SecureUserManager() if PROFILE == "secure" else OpenUserManager()

    server = Server(user_manager=user_manager)
    await server.init()
    server.set_endpoint(f"opc.tcp://0.0.0.0:{C.PORT}")
    server.set_server_name(f"Su çəni PLC ({PROFILE})")
    server.set_match_discovery_client_ip(False)
    await server.set_application_uri(APP_URI)

    if PROFILE == "insecure":
        # SƏHV KONFİQURASİYA: şifrələmə yox, anonim və açıq mətn parol
        server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
        server.set_identity_tokens([ua.AnonymousIdentityToken, ua.UserNameIdentityToken])
    else:
        base = C.PKI / SERVER_NAME
        await server.load_certificate(base / "own" / "certs" / f"{SERVER_NAME}.pem")
        await server.load_private_key(base / "own" / "private" / f"{SERVER_NAME}.key.pem")
        policies = [
            ua.SecurityPolicyType.Basic256Sha256_Sign,
            ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt,
            ua.SecurityPolicyType.Aes128Sha256RsaOaep_SignAndEncrypt,
            ua.SecurityPolicyType.Aes256Sha256RsaPss_SignAndEncrypt,
        ]
        if PROFILE == "rogue":
            # Hücumçu server hər şeyi təklif edir (None daxil) ki, klient sertifikatını yükləsin
            policies.insert(0, ua.SecurityPolicyType.NoSecurity)
            server.set_security_policy(policies)
            server.set_identity_tokens([ua.AnonymousIdentityToken, ua.UserNameIdentityToken])
        else:
            # None YOXDUR, Basic128Rsa15/Basic256 (köhnəlmiş) YOXDUR, anonim YOXDUR
            server.set_security_policy(policies, permission_ruleset=LabRuleset())
            server.set_identity_tokens([ua.UserNameIdentityToken])
            server.set_certificate_validator(AuditedValidator(base))

    # --- Adres məkanı: Factory / Tank, Pump, Security ---
    idx = await server.register_namespace(C.NS_URI)
    factory = await server.nodes.objects.add_object(idx, "Factory")
    tank = await factory.add_object(idx, "Tank")
    pump = await factory.add_object(idx, "Pump")
    security = await factory.add_object(idx, "Security")

    async def var(parent, nid, name, value, vtype=ua.VariantType.Double, writable=False):
        node = await parent.add_variable(ua.NodeId(nid, idx), ua.QualifiedName(name, idx), value, vtype)
        if writable:
            await node.set_writable()
        return node

    nodes = {
        "level": await var(tank, C.NODE_LEVEL, "WaterLevel", 45.0),
        "temp": await var(tank, C.NODE_TEMP, "Temperature", 18.0),
        "level_alarm": await var(tank, C.NODE_LEVEL_ALARM, "LevelAlarm", "NORMAL", ua.VariantType.String),
        "status": await var(pump, C.NODE_PUMP_STATUS, "Status", "STOPPED", ua.VariantType.String),
        "start": await var(pump, C.NODE_PUMP_START, "Start", False, ua.VariantType.Boolean, writable=True),
        "sec_alarm": await var(security, C.NODE_SEC_ALARM, "Alarm", "OK", ua.VariantType.String),
        "accesslog": await var(security, C.NODE_ACCESSLOG, "AccessLog", "-", ua.VariantType.String),
        "limit": await var(security, C.NODE_HIGH_LIMIT, "HighLevelLimit", DEFAULT_HIGH_LIMIT, writable=True),
    }

    def on_pre_write(event, dispatcher):
        if not event.is_external:  # yalnız xarici klientlərin yazmalarını audit edirik
            return
        user = getattr(event.user, "name", None) or "anonim"
        for item in event.request_params.NodesToWrite:
            node = str(item.NodeId.Identifier)
            category = "config" if node == C.NODE_HIGH_LIMIT else "write"
            audit(category, user=user, node=node, value=str(item.Value.Value.Value), result="OK")

    server.subscribe_server_callback(CallbackType.PreWrite, on_pre_write)
    server._lab_nodes = nodes
    return server


async def simulate(nodes):
    """PLC proqramı: hər saniyə nasosun komandasına görə su səviyyəsini hesablayır."""
    # Zəif serverdə (və MITM təcrübəsində) səviyyə sabit saxlanılır ki, dəyişdirilən baytları izləmək asan olsun
    freeze = os.environ.get("FREEZE_LEVEL", "").strip()
    frozen = PROFILE == "insecure" or bool(freeze)
    frozen_value = float(freeze) if freeze else C.FROZEN_LEVEL
    level, t = 45.0, 0
    while True:
        t += 1
        start_cmd = bool(await nodes["start"].read_value())
        high = float(await nodes["limit"].read_value())
        if frozen:
            level, running = frozen_value, False
        else:
            if start_cmd and level >= high:
                start_cmd = False
                await nodes["start"].write_value(ua.Variant(False, ua.VariantType.Boolean))
                audit("process", event="PLC: yuxarı səviyyə limiti aşıldı, nasos avtomatik dayandırıldı",
                      level=round(level, 1), result="OK")
            running = start_cmd
            level += (3.0 if running else 0.0) - (0.3 + 0.05 * math.sin(t / 4))
            level = max(0.0, min(100.0, level))
        alarm = "HIGH_LEVEL" if level >= high else "LOW_LEVEL" if level <= LOW_LIMIT else "NORMAL"

        # təhlükəsizlik siqnalı: son 60 saniyədə rədd edilmiş cəhdlər
        now = time.time()
        denied = [r for ts, r in C.RECENT if now - ts < 60 and str(r.get("result", "")).startswith("DENIED")]
        if denied:
            last = denied[-1]
            sec = f"ALERT: {len(denied)} rədd edilmiş cəhd (son: {last.get('category')} / {last.get('user') or last.get('app', '-')})"
        else:
            sec = "OK"
        last_ev = C.RECENT[-1][1] if C.RECENT else None
        log_text = "-" if last_ev is None else (
            f"{last_ev['time'][11:19]} {last_ev['category']} {last_ev.get('user') or last_ev.get('app', '-')} "
            f"{str(last_ev.get('result', ''))[:12]}")

        await nodes["level"].write_value(round(level, 2))
        await nodes["temp"].write_value(round(18.0 + 0.6 * math.sin(t / 9), 2))
        await nodes["level_alarm"].write_value(alarm)
        await nodes["status"].write_value("RUNNING" if running else "STOPPED")
        await nodes["sec_alarm"].write_value(sec)
        await nodes["accesslog"].write_value(log_text)
        await asyncio.sleep(1)


async def main():
    server = await build_server()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        policies = sorted({f"{e.SecurityPolicyUri.split('#')[-1]}/{e.SecurityMode.name}"
                           for e in await server.get_endpoints()})
        audit("startup", rejim=PROFILE, application_uri=APP_URI, port=C.PORT, endpoints=",".join(policies))
        sim = asyncio.create_task(simulate(server._lab_nodes))
        await stop.wait()
        sim.cancel()


if __name__ == "__main__":
    asyncio.run(main())
