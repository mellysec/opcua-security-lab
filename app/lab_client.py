"""OPC UA klient alətləri (asyncua).

Kitabxana kimi (scenarios.py, discover.py, hmi_dashboard.py) və əmr sətri aləti kimi istifadə olunur:
  python lab_client.py --url opc.tcp://plc-secure:4840 --policy Basic256Sha256 --mode SignAndEncrypt \
         --client client-hmi --user operator --write-node pump --value true
"""
import argparse
import asyncio
import os
import sys

from asyncua import Client, ua
from asyncua.crypto import security_policies as sp
from asyncua.crypto.truststore import TrustStore
from asyncua.crypto.validator import CertificateValidator, CertificateValidatorOptions

import common as C

C.quiet_logging()

POLICIES = {
    "Basic128Rsa15": sp.SecurityPolicyBasic128Rsa15,        # köhnəlmiş
    "Basic256": sp.SecurityPolicyBasic256,                  # köhnəlmiş
    "Basic256Sha256": sp.SecurityPolicyBasic256Sha256,
    "Aes128_Sha256_RsaOaep": sp.SecurityPolicyAes128Sha256RsaOaep,
    "Aes256_Sha256_RsaPss": sp.SecurityPolicyAes256Sha256RsaPss,
}
MODES = {"Sign": ua.MessageSecurityMode.Sign, "SignAndEncrypt": ua.MessageSecurityMode.SignAndEncrypt}
DEFAULT_SERVER_CERT = C.PKI / "client-hmi" / "trusted" / "certs" / "plc-secure.pem"

# düyün adı (qısa) -> NodeId identifikatoru
NODES = {
    "WaterLevel": C.NODE_LEVEL,
    "Temperature": C.NODE_TEMP,
    "LevelAlarm": C.NODE_LEVEL_ALARM,
    "Pump.Status": C.NODE_PUMP_STATUS,
    "Pump.Start": C.NODE_PUMP_START,
    "HighLevelLimit": C.NODE_HIGH_LIMIT,
    "Security.Alarm": C.NODE_SEC_ALARM,
    "Security.AccessLog": C.NODE_ACCESSLOG,
}
SHORT = {"pump": C.NODE_PUMP_START, "limit": C.NODE_HIGH_LIMIT}


def password_from_env(env_name):
    return os.environ.get(env_name) if env_name else None


def short_error(exc: BaseException) -> str:
    name = type(exc).__name__
    text = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
    if name.startswith("Bad"):
        return name
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "TimeoutError (server bağlantını cavabsız saxladı/kəsdi - siyasət dəstəklənmir)"
    return f"{name}: {text}"[:110] if text else name


async def make_client(url, *, policy="None", mode="None", client="client-hmi", user=None, pw_env=None,
                      server_cert="pinned", timeout=8):
    """Klient yaradır. server_cert: 'pinned' (əvvəlcədən etibar edilmiş fayl), 'discover' (serverdən al) və ya fayl yolu."""
    cl = Client(url, timeout=timeout)
    cl.application_uri = f"urn:opcua-lab:{client}"
    cl.name = client
    cl.session_timeout = 600_000  # server maksimumu ilə üst-üstə düşür (xəbərdarlıq mesajı çıxmasın)
    if user:
        cl.set_user(user)
        cl.set_password(password_from_env(pw_env or f"LAB_PW_{user.upper()}") or "")
    if policy != "None":
        base = C.PKI / client
        cert = base / "own" / "certs" / f"{client}.pem"
        key = base / "own" / "private" / f"{client}.key.pem"
        if server_cert == "pinned":
            srv = str(DEFAULT_SERVER_CERT)
        elif server_cert == "discover":
            srv = None
        else:
            srv = str(server_cert)
        await cl.set_security(POLICIES[policy], str(cert), str(key), None, srv, MODES[mode])
        store = TrustStore([base / "trusted" / "certs"], [])
        await store.load()
        cl.certificate_validator = CertificateValidator(
            CertificateValidatorOptions.TRUSTED_VALIDATION | CertificateValidatorOptions.PEER_SERVER, store)
    return cl


async def read_all(cl, idx, names=None):
    """Düyünləri oxuyur. Hər düyün üçün ayrıca xəta tutulur (icazəsiz düyün bütün oxumanı pozmasın)."""
    out = {}
    for label in names or NODES:
        try:
            out[label] = await cl.get_node(ua.NodeId(NODES[label], idx)).read_value()
        except Exception as exc:  # noqa: BLE001
            out[label] = f"<{short_error(exc)}>"
    return out


async def write_node(cl, idx, node_id, value):
    """Düyünə yazır; müvəffəqiyyətli olsa 'OK', əks halda server xətasının adını qaytarır."""
    variant = ua.Variant(bool(value), ua.VariantType.Boolean) if node_id == C.NODE_PUMP_START \
        else ua.Variant(float(value), ua.VariantType.Double)
    try:
        await cl.get_node(ua.NodeId(node_id, idx)).write_value(ua.DataValue(variant))
        return "OK"
    except Exception as exc:  # noqa: BLE001
        return short_error(exc)


async def run_session(url, *, write=None, read_names=None, **kw):
    """Bağlanır, dəyərləri oxuyur, istəyə görə yazır. write=(node_id, dəyər). Nəticəni sözlük kimi qaytarır."""
    out = {"connected": False, "error": None, "values": {}, "write": None, "write_node": None}
    cl = None
    C.CAPTURE.clear()
    try:
        cl = await make_client(url, **kw)
        await asyncio.wait_for(cl.connect(), timeout=15)
        out["connected"] = True
        idx = await cl.get_namespace_index(C.NS_URI)
        out["values"] = await read_all(cl, idx, read_names)
        if write is not None:
            out["write_node"] = write[0]
            out["write"] = await write_node(cl, idx, write[0], write[1])
    except BaseException as exc:  # noqa: BLE001
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        out["error"] = short_error(exc)
    finally:
        if cl is not None:
            try:
                await asyncio.wait_for(cl.disconnect(), timeout=4)
            except BaseException:  # noqa: BLE001
                pass
    if "InvalidSignature" in C.CAPTURE.names:
        # mesajın imzası yanlışdır: kanalda saxtalaşdırma aşkarlandı, klient bağlantını kəsdi
        out["connected"] = False
        out["values"] = {}
        out["error"] = ("BÜTÖVLÜK POZUNTUSU: mesajın imzası yanlışdır (InvalidSignature) "
                        "-> saxtalaşdırma aşkarlandı, klient bağlantını kəsdi")
    return out


def print_result(res, *, title=None, show=("WaterLevel", "Temperature", "LevelAlarm", "Pump.Status")):
    if title:
        C.say(C.cyan(title))
    if not res["connected"]:
        C.say("  Bağlantı : " + C.red("UĞURSUZ") + f"  -> {res['error']}")
        return
    C.say("  Bağlantı : " + C.green("UĞURLU"))
    for k in show:
        if k in res["values"]:
            C.say(f"  Oxundu   : {k:<16} = {res['values'][k]}")
    if res["write"] is not None:
        label = res["write_node"].replace("Factory.", "")
        mark = C.green("UĞURLU (yazıldı)") if res["write"] == "OK" else C.red(f"RƏDD EDİLDİ -> {res['write']}")
        C.say(f"  Yazma    : {label:<16} -> {mark}")


def main():
    ap = argparse.ArgumentParser(description="OPC UA klient aləti")
    ap.add_argument("--url", required=True)
    ap.add_argument("--policy", default="None", choices=["None", *POLICIES])
    ap.add_argument("--mode", default="None", choices=["None", *MODES])
    ap.add_argument("--client", default="client-hmi", help="sertifikat qovluğu: client-hmi, client-rogue, client-expired")
    ap.add_argument("--user")
    ap.add_argument("--pw-env", help="parolun oxunduğu mühit dəyişəni (parol əmr sətrində yazılmır)")
    ap.add_argument("--server-cert", default="pinned", help="pinned | discover | fayl yolu")
    ap.add_argument("--write-node", choices=list(SHORT), help="pump (Pump.Start) və ya limit (HighLevelLimit)")
    ap.add_argument("--value", help="yazılacaq dəyər (pump üçün true/false, limit üçün ədəd)")
    a = ap.parse_args()
    write = None
    if a.write_node:
        raw = a.value or ""
        write = (SHORT[a.write_node], raw.lower() in ("1", "true", "yes") if a.write_node == "pump" else float(raw))
    res = asyncio.run(run_session(a.url, policy=a.policy, mode=a.mode, client=a.client, user=a.user,
                                  pw_env=a.pw_env, server_cert=a.server_cert, write=write))
    print_result(res, title=f"Klient: {a.url}  [{a.policy}/{a.mode}]  istifadəçi={a.user or 'anonim'}")
    sys.exit(0 if res["connected"] else 2)


if __name__ == "__main__":
    main()
