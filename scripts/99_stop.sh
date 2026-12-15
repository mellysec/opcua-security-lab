#!/usr/bin/env bash
# Laboratoriyanı dayandırır və təmizləyir (yalnız opcua-lab konteynerləri; digər layihələrə toxunmur)
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"
banner "Laboratoriyanın dayandırılması"
docker compose --profile rogue --profile attack --profile tools down --remove-orphans
ok "opcua-lab konteynerləri və şəbəkəsi silindi (imiclər, pki/, logs/, captures/ saxlanıldı)"
