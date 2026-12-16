"""Server, klient, dashboard və monitorinq üçün ortaq köməkçi funksiyalar."""
import json
import os
import time
from collections import deque
from pathlib import Path

PKI = Path(os.environ.get("PKI_DIR", "/pki"))
LOGS = Path(os.environ.get("LOG_DIR", "/logs"))

NS_URI = "urn:opcua-lab:watertank"
PORT = 4840

# Adres məkanı (Address Space):
#   Factory
#    |-- Tank      : WaterLevel, Temperature, LevelAlarm
#    |-- Pump      : Status, Start
#    `-- Security  : Alarm, AccessLog, HighLevelLimit
NODE_LEVEL = "Factory.Tank.WaterLevel"
NODE_TEMP = "Factory.Tank.Temperature"
NODE_LEVEL_ALARM = "Factory.Tank.LevelAlarm"
NODE_PUMP_STATUS = "Factory.Pump.Status"
NODE_PUMP_START = "Factory.Pump.Start"
NODE_SEC_ALARM = "Factory.Security.Alarm"
NODE_ACCESSLOG = "Factory.Security.AccessLog"
NODE_HIGH_LIMIT = "Factory.Security.HighLevelLimit"

# İstifadəçilər və onların rolları (parollar lab.env faylından gəlir)
ROLES = {"observer": "Observer", "operator": "Operator", "admin": "Administrator"}

# Hansı istifadəçi hansı düyünə YAZA bilər (RBAC icazə matrisi). Oxumaq hamıya açıqdır.
WRITE_RIGHTS = {
    NODE_PUMP_START: {"operator", "admin"},
    NODE_HIGH_LIMIT: {"admin"},
}

# Zəif serverdə su səviyyəsi bilərəkdən sabit saxlanılır ki, MITM təcrübəsində
# dəyişdirilən baytları izləmək asan olsun.
FROZEN_LEVEL = 85.0

RESULTS = LOGS / "redteam.json"
RBAC_RESULTS = LOGS / "rbac.json"
ALERTS = LOGS / "alerts.jsonl"

# Son audit hadisələri (server bunları Security/AccessLog və Security/Alarm düyünlərinə yazır)
RECENT = deque(maxlen=50)

# Rənglər (terminalda oxunaqlı ekran görüntüləri üçün)
_NO_COLOR = bool(os.environ.get("NO_COLOR"))


def _c(code: str, text: str) -> str:
    return text if _NO_COLOR else f"\033[{code}m{text}\033[0m"


def green(t): return _c("1;32", t)
def red(t): return _c("1;31", t)
def yellow(t): return _c("1;33", t)
def cyan(t): return _c("1;36", t)
def dim(t): return _c("2", t)


def say(msg: str = "") -> None:
    print(msg, flush=True)


class _Capture:
    """Klient tərəfində asyncua xətalarının tiplərini səssiz yığır (məs. InvalidSignature)."""

    def __init__(self):
        import logging

        class _H(logging.Handler):
            def __init__(h):
                super().__init__(logging.ERROR)
                h.names = []

            def emit(h, record):
                if record.exc_info and record.exc_info[0]:
                    h.names = (h.names + [record.exc_info[0].__name__])[-50:]

        self.handler = _H()

    @property
    def names(self):
        return self.handler.names

    def clear(self):
        self.handler.names = []


CAPTURE = _Capture()


def quiet_logging() -> None:
    """asyncua kitabxanasının texniki jurnalını gizlədir (ekran görüntüləri səliqəli olsun).
    LAB_DEBUG=1 verilərsə, tam jurnal göstərilir."""
    import logging
    if os.environ.get("LAB_DEBUG"):
        return
    root = logging.getLogger()
    root.handlers = [CAPTURE.handler]
    root.setLevel(logging.ERROR)


def audit(profile: str, category: str, **fields) -> None:
    """Audit jurnalı: kim, nə vaxt, nə etdi, nəticə nə oldu (OPC UA Part 2: Auditability)."""
    rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()) + "Z",
           "server": profile, "category": category}
    rec.update(fields)
    try:
        LOGS.mkdir(parents=True, exist_ok=True)
        with open(LOGS / f"audit-{profile}.log", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass
    RECENT.append((time.time(), rec))
    result = str(fields.get("result", ""))
    colour = green if result.startswith("OK") else red if result.startswith("DENIED") else yellow
    body = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"{dim(rec['time'])} {cyan('AUDIT')} [{category}] {colour(body)}", flush=True)


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def save_json(path: Path, data) -> None:
    LOGS.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
