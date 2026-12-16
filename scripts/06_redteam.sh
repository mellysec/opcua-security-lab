#!/usr/bin/env bash
# ADDIM 6: Red Team - öz qurduğumuz təhlükəsiz serverə qarşı hücum testləri (1-6, bonus 8)
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 6: Red Team - hücum testləri (Unauthorized Access, Spoofing, Write, Downgrade, Expired, Weak Auth)"
cmd "python scenarios.py redteam"
client scenarios.py redteam || true

banner "ADDIM 6b: Bonus test - saxta (rogue) OPC UA server"
docker compose --profile rogue up -d plc-rogue >/dev/null 2>&1
sleep 4
cmd "python scenarios.py rogue"
client scenarios.py rogue || true
docker compose --profile rogue stop plc-rogue >/dev/null 2>&1
docker compose --profile rogue rm -f plc-rogue >/dev/null 2>&1 || true
echo
cmd "python scenarios.py summary   # 7-ci test (trafik) 08_sniff.sh ilə əlavə olunur"
client scenarios.py summary || true
