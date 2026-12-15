#!/usr/bin/env bash
# ADDIM 4: Zəif serverə hücum - heç bir sertifikat/parol olmadan oxuma və təhlükəli yazma
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 4: ZƏİF serverə hücum (anonim giriş, SecurityPolicy=None)"
note "Hücumçu yalnız şəbəkəyə çıxışı olan istənilən kompüterdir; sertifikat və parol lazım deyil."
cmd "python scenarios.py insecure"
client scenarios.py insecure || true
echo
note "Serverin audit jurnalı (zəif server heç nəyi yoxlamır, hər şeyi 'OK' qeyd edir):"
cmd "docker compose logs plc-insecure | grep AUDIT | tail"
docker compose logs --no-log-prefix plc-insecure 2>&1 | grep -E "AUDIT" | tail -n 8
