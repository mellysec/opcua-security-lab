#!/usr/bin/env bash
# ADDIM 1: Sertifikat infrastrukturu (PKI) - hər OPC UA tətbiqi üçün X.509 sertifikat və şəxsi açar
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 1: Sertifikatların (X.509) yaradılması və etibar siyahılarının qurulması"

rm -rf pki && mkdir -p pki

make_cert() {  # ad  ApplicationUri  DNS-adları  IP-lər  [əlavə openssl seçimləri]
  local name="$1" uri="$2" dns="$3" ips="$4" extra="${5:-}" d="pki/$1" san="URI:$2"
  mkdir -p "$d/own/certs" "$d/own/private" "$d/trusted/certs" "$d/rejected/certs"
  for h in $dns; do san="$san,DNS:$h"; done
  for i in $ips; do san="$san,IP:$i"; done
  # shellcheck disable=SC2086
  openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes $extra \
    -keyout "$d/own/private/$name.key.pem" -out "$d/own/certs/$name.pem" \
    -subj "/C=AZ/O=OPC UA Lab/CN=$name" \
    -addext "subjectAltName=$san" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign" \
    -addext "extendedKeyUsage=serverAuth,clientAuth" \
    -addext "subjectKeyIdentifier=hash" 2>/dev/null
  chmod 600 "$d/own/private/$name.key.pem"
  ok "$name  ->  ApplicationUri = $uri"
}

note "Hər tətbiq üçün 2048-bit RSA açar cütü + SHA-256 imzalı sertifikat (adi müddət: 365 gün):"
make_cert plc-secure    urn:opcua-lab:plc-secure    "plc-secure localhost"  "127.0.0.1"
make_cert plc-rogue     urn:opcua-lab:plc-secure    "plc-rogue"             ""
make_cert client-hmi    urn:opcua-lab:client-hmi    "hmi-client hmi-web"    ""
make_cert client-rogue  urn:opcua-lab:client-rogue  "hmi-client"            ""
note "Test üçün vaxtı bilərəkdən keçmiş sertifikat (2024-01-01 -> 2024-01-31):"
make_cert client-expired urn:opcua-lab:client-expired "hmi-client"          "" "-not_before 20240101000000Z -not_after 20240131000000Z"

note "Etibar (trust) siyahıları: yalnız admin tərəfindən təsdiq edilən sertifikatlar 'trusted' qovluğuna qoyulur:"
cp pki/client-hmi/own/certs/client-hmi.pem         pki/plc-secure/trusted/certs/client-hmi.pem
cp pki/client-expired/own/certs/client-expired.pem pki/plc-secure/trusted/certs/client-expired.pem
for c in client-hmi client-rogue client-expired; do
  cp pki/plc-secure/own/certs/plc-secure.pem "pki/$c/trusted/certs/plc-secure.pem"
done
ok "plc-secure  serveri   etibar edir -> client-hmi, client-expired   (client-rogue SİYAHIDA YOXDUR)"
ok "client-hmi  klienti   etibar edir -> plc-secure                   (plc-rogue    SİYAHIDA YOXDUR)"

echo
cmd "openssl x509 -in pki/plc-secure/own/certs/plc-secure.pem -noout -subject -issuer -dates -ext subjectAltName,keyUsage,extendedKeyUsage"
openssl x509 -in pki/plc-secure/own/certs/plc-secure.pem -noout -subject -issuer -dates -ext subjectAltName,keyUsage,extendedKeyUsage
echo
cmd "openssl x509 -noout -fingerprint -sha256 (hər sertifikat üçün)"
for n in plc-secure plc-rogue client-hmi client-rogue client-expired; do
  printf '%-15s' "$n"; openssl x509 -in "pki/$n/own/certs/$n.pem" -noout -fingerprint -sha256
done
echo
cmd "openssl x509 -in pki/client-expired/own/certs/client-expired.pem -noout -dates"
openssl x509 -in pki/client-expired/own/certs/client-expired.pem -noout -dates
echo
cmd "find pki -type f | sort"
find pki -type f | sort
