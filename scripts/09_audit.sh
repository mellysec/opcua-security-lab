#!/usr/bin/env bash
# ADDIM 9: Audit jurnalı - kim, nə vaxt, nə etdi? (Auditability)
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 9: Təhlükəsiz serverin audit jurnalı (logs/audit-plc-secure.log)"
note "Hər autentifikasiya, sertifikat yoxlaması, avtorizasiya rədd edilməsi və yazma əməliyyatı qeyd olunur."
cmd "python3 scripts/fmt_audit.py logs/audit-plc-secure.log 20"
python3 scripts/fmt_audit.py logs/audit-plc-secure.log 20
echo
note "Yalnız RƏDD EDİLMİŞ cəhdlər (hücum izləri):"
cmd "python3 scripts/fmt_audit.py logs/audit-plc-secure.log --denied"
python3 scripts/fmt_audit.py logs/audit-plc-secure.log --denied
echo
note "Xam jurnal faylı (JSON, SIEM sisteminə ötürmək üçün münasibdir):"
cmd "tail -n 2 logs/audit-plc-secure.log | cut -c1-180"
tail -n 2 logs/audit-plc-secure.log | cut -c1-180
