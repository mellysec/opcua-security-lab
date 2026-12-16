"""Blue Team: serverin audit jurnalını izləyən sadə aşkarlama (detection) mexanizmi.

Server hər autentifikasiya, sertifikat yoxlaması, icazə rədd etməsi və yazma əməliyyatını
/logs/audit-plc-secure.log faylına JSON sətri kimi yazır. Bu proqram həmin faylı oxuyur,
şübhəli hadisələri tapır, xəbərdarlıq (alert) verir və /logs/alerts.jsonl faylına yazır.
Dashboard-un "Təhlükəsizlik monitorinqi" səhifəsi də bu faylı göstərir.
"""
import json
import time
from collections import deque

import common as C

AUDIT_FILE = C.LOGS / "audit-plc-secure.log"
SUSPICIOUS_EVENTS = ("BadCertificateUntrusted", "BadCertificateTimeInvalid",
                     "BadUserAccessDenied", "BadIdentityTokenRejected")
failed_logins = deque(maxlen=20)


def detect_security_event(event: str) -> bool:
    """Hadisənin adı şübhəli siyahıdadırsa xəbərdarlıq verir (ilkin, sadə variant)."""
    if any(name in event for name in SUSPICIOUS_EVENTS):
        print("[!] SECURITY ALERT:", event, flush=True)
        return True
    return False


def classify(rec: dict):
    """Audit qeydini (severity, tip, mətn) üçlüyünə çevirir; maraqsız qeyd üçün None qaytarır."""
    cat, result = rec.get("category"), str(rec.get("result", ""))
    user, role = rec.get("user", "-"), rec.get("role", "")
    if cat == "authentication":
        if result.startswith("OK"):
            return "INFO", "NEW_CLIENT", f"Yeni client qoşuldu: {user} ({role})"
        failed_logins.append(time.time())
        recent = [t for t in failed_logins if time.time() - t < 60]
        if len(recent) >= 3:
            return "HIGH", "BRUTE_FORCE", f"Brute-force şübhəsi: 60 saniyədə {len(recent)} uğursuz giriş (son istifadəçi: {user})"
        return "MEDIUM", "AUTH_FAILURE", f"Uğursuz autentifikasiya cəhdi (BadUserAccessDenied): istifadəçi '{user}'"
    if cat == "certificate" and result.startswith("DENIED"):
        reason = rec.get("reason", "")
        if "Untrusted" in reason:
            return "HIGH", "BadCertificateUntrusted", f"Naməlum sertifikatla bağlantı cəhdi: {rec.get('app')} ({rec.get('thumbprint')})"
        if "TimeInvalid" in reason:
            return "MEDIUM", "BadCertificateTimeInvalid", f"Vaxtı bitmiş sertifikatla bağlantı cəhdi: {rec.get('app')}"
        return "MEDIUM", reason or "CERTIFICATE", f"Sertifikat yoxlaması uğursuz: {rec.get('app')}"
    if cat == "authorization" and result.startswith("DENIED"):
        return "HIGH", "BadUserAccessDenied", f"İcazəsiz əməliyyat: {user} ({role}) -> {rec.get('node', '-')}"
    if cat == "config":
        return "MEDIUM", "CONFIG_CHANGE", f"Administrator konfiqurasiyanı dəyişdi: {rec.get('node')} = {rec.get('value')} ({user})"
    if cat == "write":
        return "INFO", "PUMP_COMMAND", f"Nasos komandası: {user} -> Pump.Start = {rec.get('value')}"
    if cat == "process":
        return "INFO", "PLC_AUTOSTOP", f"{rec.get('event')} (səviyyə {rec.get('level')}%)"
    return None


def emit(sev, kind, msg, ts):
    entry = {"time": ts, "severity": sev, "type": kind, "message": msg}
    with open(C.ALERTS, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    if sev == "INFO":
        C.say(f"{C.dim(ts[11:19])} {C.cyan('[i] INFO    ')} {kind:<26} {msg}")
    else:
        colour = C.red if sev == "HIGH" else C.yellow
        C.say(f"{C.dim(ts[11:19])} {colour('[!] SECURITY ALERT')} {colour(sev):<4} {kind:<26} {msg}")


def main():
    C.LOGS.mkdir(parents=True, exist_ok=True)
    C.ALERTS.write_text("", encoding="utf-8")
    C.say(C.cyan(f"Blue Team monitorinq başladı: {AUDIT_FILE} izlənir"))
    pos = 0
    while True:
        if not AUDIT_FILE.exists():
            time.sleep(1)
            continue
        size = AUDIT_FILE.stat().st_size
        if size < pos:  # jurnal təmizlənib
            pos = 0
        with open(AUDIT_FILE, "r", encoding="utf-8") as f:
            f.seek(pos)
            for line in f:
                if not line.endswith("\n"):
                    break
                pos += len(line.encode("utf-8"))
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                hit = classify(rec)
                if hit:
                    emit(*hit, rec.get("time", ""))
        time.sleep(0.5)


if __name__ == "__main__":
    main()
