#!/usr/bin/env bash
# Bütün skriptlər üçün ortaq funksiyalar
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB_DIR"
export LAB_UID="$(id -u)" LAB_GID="$(id -g)"
mkdir -p logs captures evidence pki

C='\033[1;36m'; G='\033[1;32m'; R='\033[1;31m'; Y='\033[1;33m'; D='\033[2m'; N='\033[0m'

banner() {
  echo
  echo -e "${C}══════════════════════════════════════════════════════════════════════════════${N}"
  echo -e "${C}  $*${N}"
  echo -e "${C}══════════════════════════════════════════════════════════════════════════════${N}"
}
note()  { echo -e "${Y}» $*${N}"; }
ok()    { echo -e "${G}✔ $*${N}"; }
fail()  { echo -e "${R}✘ $*${N}"; }
cmd()   { echo -e "${D}\$ $*${N}"; }

# klient konteynerində Python skripti işlədir (parollar lab.env-dən oxunur)
client() { docker compose run --rm -T client python "$@" 2>&1 | grep -v -E "^ *(Container|Network).*(Creating|Created|Starting|Started|Running)"; }

wait_ports() {
  # PLC serverlərinin qalxmasını gözləyir
  for i in $(seq 1 40); do
    if docker compose logs plc-insecure plc-secure 2>/dev/null | grep -c "AUDIT.*startup" | grep -q '^2$'; then return 0; fi
    sleep 1
  done
  return 1
}

wait_secure() {
  # yalnız plc-secure serverinin yenidən başlamasını gözləyir
  for i in $(seq 1 30); do
    if docker compose logs --since 20s plc-secure 2>/dev/null | grep -q "AUDIT.*startup"; then return 0; fi
    sleep 1
  done
  return 1
}

wait_dashboard() {
  for i in $(seq 1 30); do
    if docker compose logs hmi-web 2>/dev/null | grep -q "HMI dashboard işləyir"; then return 0; fi
    sleep 1
  done
  return 1
}
