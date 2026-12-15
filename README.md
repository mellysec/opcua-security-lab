# OPC UA təhlükəsizlik laboratoriyası

Bu layihə "Sənaye idarəetmə sistemlərində təhlükəsizlik" fənni üzrə sərbəst işin praktiki hissəsidir.
Eyni OPC UA protokolu iki fərqli konfiqurasiya ilə qurulur və hücumlarla sınanır:

- **plc-insecure** — bilərəkdən zəif server (SecurityPolicy None, anonim giriş, açıq mətn parol, icazə yoxlaması yoxdur)
- **plc-secure** — təhlükəsiz server (X.509 sertifikat, SignAndEncrypt, parol, rollar, audit jurnalı)

> Yalnız öyrənmə məqsədi daşıyır. Bütün hücumlar yalnız bu layihənin öz Docker konteynerlərinə, təcrid olunmuş
> `opcua_lab_net` şəbəkəsində aparılır. Başqa sistemlərə qarşı istifadə etməyin.

## Tələblər

Windows 11 + WSL2 (Ubuntu) + Docker Desktop (WSL inteqrasiyası açıq). Yoxlamaq üçün `bash scripts/00_env_check.sh`.

## Sürətli başlanğıc

WSL terminalında:

```bash
cd ~/opcua-lab
bash scripts/run_all.sh        # 00-dan 09-a qədər bütün addımlar, nəticələr evidence/ qovluğuna yazılır
bash scripts/99_stop.sh        # konteynerləri dayandırır
```

Hər addımı ayrıca da işlətmək olar (ekran görüntüsü almaq üçün bu daha rahatdır).

## Addımlar və ekran görüntüləri

| Addım | Əmr | Nə göstərir | Şəkil |
|------|-----|-------------|-------|
| 0 | `bash scripts/00_env_check.sh` | Versiyalar, `lab.env`, layihə strukturu | 1, 2 |
| 1 | `bash scripts/01_make_pki.sh` | 4 sertifikat, etibar siyahıları, barmaq izləri | 3, 4 |
| 2 | `bash scripts/02_start.sh` | Docker imiclərinin qurulması, serverlərin işə düşməsi | 5 |
| 3 | `bash scripts/03_discover.sh` | İki serverin GetEndpoints nəticəsi | 6, 7 |
| 4 | `bash scripts/04_insecure_attack.sh` | Zəif serverə anonim hücum | 8 |
| 5 | `bash scripts/05_secure_tests.sh` | Təhlükəsiz serverin 7 testi və saxta server | 9, 10 |
| 6 | `bash scripts/06_trust_demo.sh` | Etibarsız sertifikat, `rejected`, admin təsdiqi | 11, 12 |
| 7 | `bash scripts/07_sniff.sh` | tcpdump/tshark ilə dinləmə (None və SignAndEncrypt) | 13, 14 |
| 8 | `bash scripts/08_mitm.sh` | MITM: 95.0 → 25.0 saxtalaşdırması | 15, 16 |
| 9 | `bash scripts/09_audit.sh` | Audit jurnalı | 17 |

## Qovluqlar

- `app/` — Python kodu: `server.py` (insecure/secure/rogue), `lab_client.py`, `discover.py`, `scenarios.py`, `mitm_proxy.py`, `common.py`
- `docker/` — `app.Dockerfile` (Python 3.12 + asyncua 2.2.0), `sniffer.Dockerfile` (tcpdump + tshark)
- `docker-compose.yml` — konteynerlərin və şəbəkənin təsviri
- `scripts/` — nömrələnmiş addım skriptləri
- `pki/` — sertifikatlar və etibar siyahıları (`01_make_pki.sh` yaradır)
- `logs/` — serverlərin audit jurnalları
- `captures/` — trafik qeydləri (`.pcap`)
- `evidence/` — `run_all.sh`-in rəngsiz mətn çıxışları

## Parollar

Test istifadəçilərinin (operator, engineer, admin) parolları `00_env_check.sh` tərəfindən təsadüfi yaradılır və `lab.env`
faylına yazılır. Skriptlər parolları bu fayldan oxuyur; əmr sətrində yazılmır. Təhlükəsiz serverdə parollar PBKDF2 ilə
hash olunmuş şəkildə saxlanılır. `lab.env` və `pki/` qovluğunu başqasına göndərməyin, onlar skriptlərlə yenidən yaradıla bilər.

## Təmizləmə

```bash
bash scripts/99_stop.sh
```
