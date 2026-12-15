#!/usr/bin/env bash
# ADDIM 6: Sertifikat etibarı - naməlum klient rədd edilir, admin yoxlayıb təsdiq etdikdən sonra qəbul olunur
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

# təkrar işə salmaq üçün əvvəlki vəziyyəti təmizlə
rm -f pki/plc-secure/trusted/certs/client-rogue.der pki/plc-secure/rejected/certs/*.der

banner "ADDIM 6a: Etibar siyahısında olmayan klient sertifikatı (client-rogue)"
cmd "python scenarios.py trust"
client scenarios.py trust || true
echo
note "Server bu sertifikatı silmədi, 'rejected' qovluğuna yazdı ki, admin baxsın:"
cmd "ls -l pki/plc-secure/rejected/certs/"
ls -l pki/plc-secure/rejected/certs/

banner "ADDIM 6b: Admin sertifikatı yoxlayır (barmaq izi) və 'trusted' siyahısına köçürür"
REJ="$(ls pki/plc-secure/rejected/certs/*.der | head -n1)"
cmd "openssl x509 -inform der -in <rejected sertifikat> -noout -subject -fingerprint -sha256"
openssl x509 -inform der -in "$REJ" -noout -subject -fingerprint -sha256
note "Admin barmaq izini klient sahibi ilə (başqa kanaldan) müqayisə edir. Uyğundursa:"
cmd "cp <rejected sertifikat> pki/plc-secure/trusted/certs/client-rogue.der"
cp "$REJ" pki/plc-secure/trusted/certs/client-rogue.der
ls -l pki/plc-secure/trusted/certs/

banner "ADDIM 6c: Eyni klient indi qəbul olunur"
cmd "python scenarios.py trust-after"
client scenarios.py trust-after || true

# demo bitdi - vəziyyəti sıfırla
rm -f pki/plc-secure/trusted/certs/client-rogue.der pki/plc-secure/rejected/certs/*.der
