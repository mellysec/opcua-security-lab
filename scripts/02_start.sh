#!/usr/bin/env bash
# ADDIM 2: Docker imiclərinin qurulması və sistemin işə salınması
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 2: Docker imiclərinin qurulması və sistemin işə salınması"
rm -f logs/*.log logs/*.jsonl logs/*.json 2>/dev/null || true
cmd "docker compose build"
docker compose --profile tools build 2>&1 | tail -n 4
cmd "docker compose up -d plc-insecure plc-secure soc-monitor hmi-web"
docker compose up -d plc-insecure plc-secure soc-monitor hmi-web 2>&1 | tail -n 8
wait_ports && ok "hər iki PLC işə düşdü" || { fail "server qalxmadı"; docker compose logs --tail 30; exit 1; }
wait_dashboard && ok "veb dashboard hazırdır:  http://localhost:8080" || { fail "dashboard qalxmadı"; exit 1; }
echo
cmd "docker compose ps"
docker compose ps --format 'table {{.Name}}\t{{.Service}}\t{{.Status}}\t{{.Ports}}'
echo
cmd "docker compose logs (başlanğıc audit qeydləri)"
docker compose logs --no-log-prefix --tail 4 plc-insecure plc-secure 2>&1 | grep -E "AUDIT|rror" || true
