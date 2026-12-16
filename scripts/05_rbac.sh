#!/usr/bin/env bash
# ADDIM 5: Rola əsaslanan giriş nəzarəti (RBAC) - Observer, Operator, Administrator
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 5: RBAC - hər rol üç əməliyyatı real olaraq sınayır"
note "Observer yalnız oxuya bilər, Operator nasosu idarə edə bilər, Administrator konfiqurasiyanı da dəyişə bilər."
cmd "python scenarios.py rbac"
client scenarios.py rbac || true
echo
note "Server rədd etdiyi əməliyyatları audit jurnalına yazıb (authorization):"
cmd "docker compose logs plc-secure | grep authorization"
docker compose logs --no-log-prefix plc-secure 2>&1 | grep -E "\[authorization\]" | tail -n 6 | cut -c1-200
