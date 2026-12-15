#!/usr/bin/env bash
# ADDIM 8: Man-in-the-Middle (MITM) - mesajın dəyişdirilməsi (message alteration)
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

start_mitm() {  # rejim  hədəf
  MITM_MODE="$1" MITM_TARGET="$2" docker compose --profile attack up -d --force-recreate mitm >/dev/null 2>&1
  for _ in $(seq 1 20); do
    docker compose logs mitm 2>/dev/null | grep -q "proksi işləyir" && return 0; sleep 0.5
  done
}
stop_mitm()  { docker compose --profile attack rm -sf mitm >/dev/null 2>&1 || true; }
show_mitm()  { sleep 1; docker compose logs --no-log-prefix mitm 2>&1 | grep -F '[MITM]' | grep -v "proksi işləyir" || true; }

banner "ADDIM 8: MITM hücumu - hücumçu klient ilə server arasında dayanır"
note "Hücumçu proksi (mitm:4840) real serverə yönələn trafiki ötürür və serverdən gələn cavabdakı temperatur dəyərini (95.0) saxta 25.0 ilə əvəz etməyə çalışır."
note "Məqsəd: operator ekranında reaktor 'normal' görünsün, əslində isə 95 °C-dir."

echo
banner "ADDIM 8a: ŞİFRƏSİZ kanal (None) - hücum"
cmd "klient birbaşa serverdən oxuyur (hücum yoxdur):"
client lab_client.py --url opc.tcp://plc-insecure:4840 | grep -E "Temperature|Bağlantı" || true
start_mitm tamper plc-insecure
cmd "klient eyni serverdən, lakin hücumçu proksi (mitm) vasitəsilə oxuyur:"
client lab_client.py --url opc.tcp://mitm:4840 | grep -E "Temperature|Bağlantı" || true
show_mitm
stop_mitm
echo -e "${R}   -> NƏTİCƏ: operator 25.0 görür, real dəyər isə 95.0. Heç bir xəta yoxdur - hücum KƏŞF EDİLMƏDİ.${N}"

banner "ADDIM 8b: SADƏCƏ İMZA (Basic256Sha256 / Sign) - dəyər görünür, lakin dəyişdirmə aşkarlanır"
start_mitm tamper plc-secure
cmd "klient (Sign rejimi, istifadəçi operator) proksi vasitəsilə qoşulur:"
client lab_client.py --url opc.tcp://mitm:4840 --policy Basic256Sha256 --mode Sign --user operator | grep -E "Temperature|Bağlantı" || true
show_mitm
stop_mitm
echo -e "${Y}   -> imza dəyişikliyi aşkar etdi: klient saxta mesajı RƏDD ETDİ. (Lakin Sign rejimində dəyərlər hələ də oxunur - məxfilik yoxdur.)${N}"

banner "ADDIM 8c: İMZA + ŞİFRƏLƏMƏ (SignAndEncrypt) - hücumçu dəyəri tapa bilmir"
start_mitm tamper plc-secure
cmd "klient (SignAndEncrypt, Basic256Sha256) proksi vasitəsilə qoşulur:"
client lab_client.py --url opc.tcp://mitm:4840 --policy Basic256Sha256 --mode SignAndEncrypt --user operator | grep -E "Temperature|Bağlantı" || true
show_mitm
stop_mitm
echo -e "${G}   -> hücumçu 95.0 dəyərini trafikdə TAPA BİLMƏDİ (şifrəli), dəyişdirmə baş vermədi; klient real dəyəri oxudu.${N}"

banner "ADDIM 8d: SignAndEncrypt - 'kor' dəyişdirmə (hücumçu oxumadan bayt pozur)"
start_mitm blind plc-secure
cmd "klient proksi vasitəsilə qoşulur:"
client lab_client.py --url opc.tcp://mitm:4840 --policy Basic256Sha256 --mode SignAndEncrypt --user operator | grep -E "Temperature|Bağlantı" || true
show_mitm
stop_mitm
echo -e "${G}   -> mesajın bütövlüyü pozuldu, klient mesajı RƏDD ETDİ. Bütövlük (integrity) qorunur.${N}"
