#!/usr/bin/env bash
# Bütün addımları ardıcıl işlədir; hər addımın çıxışını evidence/ qovluğuna (rəngsiz mətn) yazır.
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

mkdir -p evidence
strip() { sed -r 's/\x1b\[[0-9;]*m//g'; }

for s in 00_env_check 01_make_pki 02_start 03_discover 04_insecure_attack 05_secure_tests \
         06_trust_demo 07_sniff 08_mitm 09_audit; do
  echo ">>> $s"
  bash "scripts/$s.sh" 2>&1 | tee >(strip > "evidence/$s.txt") >/dev/null
done
echo ">>> hazırdır. Nəticələr: evidence/"
ls -1 evidence
