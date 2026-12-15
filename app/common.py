"""Server, klient və MITM üçün ortaq köməkçi funksiyalar."""
import json
import os
import sys
import time
from pathlib import Path

PKI = Path(os.environ.get("PKI_DIR", "/pki"))
LOGS = Path(os.environ.get("LOG_DIR", "/logs"))

NS_URI = "urn:opcua-lab:reaktor"
PORT = 4840

# Proses dəyərləri (server tərəfi). Temperature bilərəkdən sabit saxlanılır ki,
# MITM təcrübəsində dəyişdirilən bayt ardıcıllığını izləmək asan olsun.
TEMPERATURE = 95.0
SETPOINT = 90.0

NODE_TEMPERATURE = "Reaktor1.Temperature"
NODE_PRESSURE = "Reaktor1.Pressure"
NODE_LEVEL = "Reaktor1.Level"
NODE_SETPOINT = "Reaktor1.SetpointTemperature"
NODE_VALVE = "Reaktor1.ValveOpen"
NODE_MESSAGE = "Reaktor1.OperatorMessage"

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
    result = str(fields.get("result", ""))
    colour = green if result.startswith("OK") else red if result.startswith("DENIED") else yellow
    body = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"{dim(rec['time'])} {cyan('AUDIT')} [{category}] {colour(body)}", flush=True)
