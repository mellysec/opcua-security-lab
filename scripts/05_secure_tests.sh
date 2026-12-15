#!/usr/bin/env bash
# ADDIM 5: Təhlükəsiz serverin test matrisi (autentifikasiya, avtorizasiya, sertifikat etibarı)
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 5: TƏHLÜKƏSİZ server - təhlükəsizlik test matrisi"
cmd "python scenarios.py secure"
client scenarios.py secure || true

banner "ADDIM 5b: Saxta server (rogue) - klient serveri yoxlayır"
docker compose --profile rogue up -d plc-rogue >/dev/null 2>&1
sleep 4
cmd "python scenarios.py rogue"
client scenarios.py rogue || true
docker compose --profile rogue stop plc-rogue >/dev/null 2>&1
docker compose --profile rogue rm -f plc-rogue >/dev/null 2>&1 || true
