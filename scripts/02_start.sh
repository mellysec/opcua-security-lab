#!/usr/bin/env bash
# ADDIM 2: Docker imiclərinin qurulması və iki serverin (zəif + təhlükəsiz) işə salınması
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 2: Docker imiclərinin qurulması və serverlərin işə salınması"
cmd "docker compose build"
docker compose --profile tools build 2>&1 | tail -n 4
cmd "docker compose up -d plc-insecure plc-secure"
docker compose up -d plc-insecure plc-secure 2>&1 | tail -n 6
wait_ports && ok "hər iki server işə düşdü" || { fail "server qalxmadı"; docker compose logs --tail 30; exit 1; }
echo
cmd "docker compose ps"
docker compose ps --format 'table {{.Name}}\t{{.Service}}\t{{.Status}}\t{{.Ports}}'
echo
cmd "docker compose logs (serverlərin başlanğıc audit qeydləri)"
docker compose logs --no-log-prefix --tail 4 plc-insecure plc-secure 2>&1 | grep -E "AUDIT|rror" || true
