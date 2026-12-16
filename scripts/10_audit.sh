#!/usr/bin/env bash
# ADDIM 10: Blue Team - audit jurnalı və aşkarlama (detection): kim, nə vaxt, nə etdi?
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 10a: Təhlükəsiz serverin audit jurnalı (logs/audit-plc-secure.log)"
note "Hər autentifikasiya, sertifikat yoxlaması, avtorizasiya rədd edilməsi və yazma əməliyyatı qeyd olunur."
cmd "python3 scripts/fmt_audit.py logs/audit-plc-secure.log 12"
python3 scripts/fmt_audit.py logs/audit-plc-secure.log 12
echo
note "Yalnız RƏDD EDİLMİŞ cəhdlər (hücum izləri):"
cmd "python3 scripts/fmt_audit.py logs/audit-plc-secure.log --denied 8"
python3 scripts/fmt_audit.py logs/audit-plc-secure.log --denied 8

banner "ADDIM 10b: Blue Team aşkarlama proqramı (soc-monitor) - audit jurnalını oxuyub xəbərdarlıq verir"
cmd "docker compose logs soc-monitor"
docker compose logs --no-log-prefix soc-monitor 2>&1 | grep -v "monitorinq başladı" | tail -n 16 | cut -c1-210
echo
note "Xəbərdarlıqların sayı (severity üzrə):"
cmd "python3 -c ... logs/alerts.jsonl"
python3 - <<'PY'
import json, collections
c = collections.Counter(json.loads(l)["severity"] for l in open("logs/alerts.jsonl", encoding="utf-8") if l.strip())
print("  YÜKSƏK (HIGH):", c.get("HIGH", 0), "   ORTA (MEDIUM):", c.get("MEDIUM", 0), "   MƏLUMAT (INFO):", c.get("INFO", 0))
PY
