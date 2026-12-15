"""OPC UA laboratoriya serveri (asyncua).

PROFILE mühit dəyişəni ilə üç rejim seçilir:
  insecure : SecurityPolicy=None, anonim giriş, rollar yoxdur   (zəif konfiqurasiya)
  secure   : sertifikat + Sign/SignAndEncrypt + istifadəçi/parol + rollar + audit
  rogue    : saxta server (etibar siyahısında olmayan sertifikat)
"""
import asyncio
import hashlib
import hmac
import math
import os
import signal

from asyncua import Server, ua
from asyncua.common.callback import CallbackType
from asyncua.common.utils import ServiceError
from asyncua.crypto.permission_rules import SimpleRoleRuleset, User, UserRole
from asyncua.crypto.truststore import TrustStore
from asyncua.crypto.validator import CertificateValidator, CertificateValidatorOptions
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

import common as C

PROFILE = os.environ.get("PROFILE", "insecure")
SERVER_NAME = {"insecure": "plc-insecure", "secure": "plc-secure", "rogue": "plc-rogue"}[PROFILE]
# Saxta server real serverin ApplicationUri-sini təqlid edir
APP_URI = {"insecure": "urn:opcua-lab:plc-insecure",
           "secure": "urn:opcua-lab:plc-secure",
           "rogue": "urn:opcua-lab:plc-secure"}[PROFILE]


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
        # (istifadəçi, parol mühit dəyişəni, rol). Parollar lab.env faylından gəlir.
        spec = [("operator", "LAB_PW_OPERATOR", UserRole.User),
                ("engineer", "LAB_PW_ENGINEER", UserRole.User),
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
                audit("authentication", user=username, role=role.name, result="OK")
                return User(role=role, name=username)
        await asyncio.sleep(1.0)  # brute-force hücumunu yavaşladır
        audit("authentication", user=username or "anonim", result="DENIED", reason="yanlış istifadəçi/parol")
        return None


WRITERS = {"engineer"}  # operator yalnız oxuya bilər; engineer və admin yaza bilər
_WRITE_REQ = ua.NodeId(ua.ObjectIds.WriteRequest_Encoding_DefaultBinary)
_READ_REQ = ua.NodeId(ua.ObjectIds.ReadRequest_Encoding_DefaultBinary)


class LabRuleset(SimpleRoleRuleset):
    """Rola əsaslanan avtorizasiya: hər sorğu icazə siyahısı ilə yoxlanılır."""

    def check_validity(self, user, action_type_id, body):
        allowed = super().check_validity(user, action_type_id, body)
        name = getattr(user, "name", None) or "anonim"
        if allowed and action_type_id == _WRITE_REQ:
            allowed = user.role == UserRole.Admin or name in WRITERS
            if not allowed:
                audit("authorization", user=name, action="Write", result="DENIED",
                      reason="bu rol yalnız oxuya bilər (ən az imtiyaz prinsipi)")
        elif not allowed and action_type_id in (_READ_REQ, _WRITE_REQ):
            audit("authorization", user=name, action="Read/Write", result="DENIED")
        return allowed


# --------------------------------------------------------------------------- #
#  Sertifikat etibarı (trust list) - Part 2: Application Authentication
# --------------------------------------------------------------------------- #
class AuditedValidator:
    """Sertifikatı etibar siyahısı ilə yoxlayır. Etibarsız sertifikat 'rejected' qovluğuna yazılır."""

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
async def build_server() -> Server:
    if PROFILE == "insecure":
        user_manager = OpenUserManager()
    else:
        user_manager = SecureUserManager() if PROFILE == "secure" else OpenUserManager()

    server = Server(user_manager=user_manager)
    await server.init()
    server.set_endpoint(f"opc.tcp://0.0.0.0:{C.PORT}")
    server.set_server_name(f"Reaktor-1 PLC ({PROFILE})")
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

    # --- Proses modeli: Reaktor-1 ---
    idx = await server.register_namespace(C.NS_URI)
    reactor = await server.nodes.objects.add_object(idx, "Reaktor1")

    async def var(nid, name, value, vtype=ua.VariantType.Double, writable=False):
        node = await reactor.add_variable(ua.NodeId(nid, idx), ua.QualifiedName(name, idx), value, vtype)
        if writable:
            await node.set_writable()
        return node

    await var(C.NODE_TEMPERATURE, "Temperature", C.TEMPERATURE)
    pressure = await var(C.NODE_PRESSURE, "Pressure", 3.2)
    level = await var(C.NODE_LEVEL, "Level", 72.5)
    await var(C.NODE_SETPOINT, "SetpointTemperature", C.SETPOINT, writable=True)
    await var(C.NODE_VALVE, "ValveOpen", False, ua.VariantType.Boolean, writable=True)
    await var(C.NODE_MESSAGE, "OperatorMessage", "Reaktor-1: normal rejim", ua.VariantType.String)

    def on_pre_write(event, dispatcher):
        if not event.is_external:  # yalnız xarici klientlərin yazmalarını audit edirik
            return
        user = getattr(event.user, "name", None) or "anonim"
        for item in event.request_params.NodesToWrite:
            audit("write", user=user, node=item.NodeId.to_string(),
                  value=str(item.Value.Value.Value), result="OK")

    server.subscribe_server_callback(CallbackType.PreWrite, on_pre_write)
    server._lab_sim = (pressure, level)
    return server


async def simulate(pressure, level):
    t = 0
    while True:
        t += 1
        await pressure.write_value(round(3.2 + 0.05 * math.sin(t / 3), 3))
        await level.write_value(round(72.5 + 0.8 * math.sin(t / 7), 2))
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
        sim = asyncio.create_task(simulate(*server._lab_sim))
        await stop.wait()
        sim.cancel()


if __name__ == "__main__":
    asyncio.run(main())
