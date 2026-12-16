#!/usr/bin/env bash
# ADDIM 0: Mühitin yoxlanması və lab.env (test parolları) faylının yaradılması
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 0: Mühitin yoxlanması"
cmd "cat /etc/os-release | head -2"; head -2 /etc/os-release
cmd "docker --version && docker compose version"; docker --version; docker compose version
cmd "openssl version"; openssl version
cmd "docker info --format 'Server: {{.ServerVersion}}  OS: {{.OperatingSystem}}'"
docker info --format 'Server: {{.ServerVersion}}  OS: {{.OperatingSystem}}'

if [ ! -f lab.env ]; then
  note "lab.env yaradılır (təsadüfi test parolları; yalnız laboratoriya üçün)"
  {
    echo "LAB_PW_OBSERVER=Ob-$(openssl rand -hex 6)"
    echo "LAB_PW_OPERATOR=Op-$(openssl rand -hex 6)"
    echo "LAB_PW_ADMIN=Ad-$(openssl rand -hex 6)"
    echo "LAB_PW_INSECURE=admin"
  } > lab.env
  chmod 600 lab.env
fi
ok "lab.env hazırdır (parollar fayldan oxunur, əmr sətrində yazılmır)"

banner "ADDIM 0b: Laboratoriya layihəsinin strukturu"
cmd "ls -1"; ls -1
cmd "find app docker scripts docker-compose.yml -type f | sort"
find app docker scripts docker-compose.yml -type f | grep -v __pycache__ | sort
