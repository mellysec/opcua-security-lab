#!/usr/bin/env bash
# Addımları ardıcıl işlədir; hər addımın çıxışını evidence/ qovluğuna (rəngsiz mətn) yazır.
# Rəngli (ANSI) nüsxə logs/raw/ qovluğuna düşür (ekran görüntüsü hazırlamaq üçün).
#   bash scripts/run_all.sh                  # hamısı
#   bash scripts/run_all.sh 05_rbac 06_redteam   # yalnız seçilən addımlar
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

mkdir -p evidence logs/raw
strip() { sed -r 's/\x1b\[[0-9;]*m//g'; }

STEPS=("$@")
if [ ${#STEPS[@]} -eq 0 ]; then
  STEPS=(00_env_check 01_make_pki 02_start 03_discover 04_insecure_attack 05_rbac 06_redteam \
         07_trust_demo 08_sniff 09_mitm 10_audit)
fi

for s in "${STEPS[@]}"; do
  echo ">>> $s"
  bash "scripts/$s.sh" 2>&1 | tee "logs/raw/$s.ansi" | strip > "evidence/$s.txt"
done
echo ">>> hazırdır. Nəticələr: evidence/   |   Dashboard: http://localhost:8080"
