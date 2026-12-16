# OPC UA təhlükəsizlik modelinin tətbiqi: su çəni laboratoriyası

Bu layihə "Sənaye idarəetmə sistemlərinin təhlükəsizliyi" fənni üzrə sərbəst işin praktiki hissəsidir.
Kiçik bir su çəni sistemi (səviyyə, temperatur, nasos) iki fərqli konfiqurasiya ilə qurulur, veb dashboard (SCADA/HMI)
ilə idarə olunur və hücumlarla sınanır:

- **plc-insecure** (port 4840) — bilərəkdən zəif server: SecurityPolicy None, anonim giriş, açıq mətn parol, rol yoxdur
- **plc-secure** (port 4841) — təhlükəsiz server: X.509 sertifikat, Sign/SignAndEncrypt, parol, üç rol (RBAC), audit jurnalı
- **hmi-web** (port 8080) — veb dashboard, hər rol üçün ayrıca OPC UA sessiyası açır
- **soc-monitor** — audit jurnalını oxuyub HIGH / MEDIUM / INFO xəbərdarlıqları yaradır (Blue Team)

> Yalnız öyrənmə məqsədi daşıyır. Bütün hücumlar yalnız bu layihənin öz Docker konteynerlərinə, təcrid olunmuş
> `opcua_lab_net` şəbəkəsində aparılır. Başqa sistemlərə qarşı istifadə etməyin.

## Tələblər

Windows 11 + WSL2 (Ubuntu) + Docker Desktop (WSL inteqrasiyası açıq). Yoxlamaq üçün `bash scripts/00_env_check.sh`.

## Sürətli başlanğıc

WSL terminalında:

```bash
cd ~/opcua-lab
bash scripts/run_all.sh        # 00-dan 10-a qədər bütün addımlar, nəticələr evidence/ qovluğuna yazılır
bash scripts/99_stop.sh        # konteynerləri dayandırır
```

Hər addımı ayrıca da işlətmək olar (ekran görüntüsü almaq üçün bu daha rahatdır). Konteynerlər işləyəndə dashboard
brauzerdə `http://localhost:8080` ünvanında açılır. Seçmək üçün: `?target=secure|insecure&role=observer|operator|admin&tab=...`.

## Beş mərhələ

| Mərhələ | Skript | Nə göstərir |
|---------|--------|-------------|
| Hazırlıq | `00_env_check.sh`, `01_make_pki.sh`, `02_start.sh`, `03_discover.sh` | Mühit, sertifikatlar və etibar siyahıları, konteynerlərin işə düşməsi, iki serverin endpoint-ləri |
| Zəif server | `04_insecure_attack.sh` | Anonim istifadəçinin parolsuz oxuması, nasosu idarə etməsi, limiti dəyişməsi |
| 3. Rollar (RBAC) | `05_rbac.sh` | Observer yalnız oxuyur, operator nasosu idarə edir, administrator limiti dəyişir; icazəsiz cəhd BadUserAccessDenied ilə rədd edilir |
| 4. Red Team | `06_redteam.sh` | 7 hücum testi və bonus saxta server testi, hər biri üçün gözlənilən nəticə |
| 1. X.509 / TrustList | `07_trust_demo.sh` | Etibarsız sertifikat `rejected` qovluğuna düşür, administrator təsdiqləyir |
| 2. Kanal qorunması | `08_sniff.sh`, `09_mitm.sh` | tcpdump/tshark ilə dinləmə, MITM: None kanalda dəyər dəyişdirilir, Sign aşkarlayır, SignAndEncrypt gizlədir |
| 5. Blue Team | `10_audit.sh` | Audit jurnalı və soc-monitor xəbərdarlıqları |

## Qovluqlar

- `app/` — Python kodu: `server.py` (insecure/secure/rogue), `lab_client.py`, `scenarios.py`, `browse.py`, `detector.py`,
  `mitm_proxy.py`, `hmi_dashboard.py` + `static/index.html` (dashboard), `common.py`
- `docker/` — `app.Dockerfile` (Python 3.12 + asyncua 2.2.0 + aiohttp), `sniffer.Dockerfile` (tcpdump + tshark)
- `docker-compose.yml` — konteynerlərin və şəbəkənin təsviri
- `scripts/` — nömrələnmiş addım skriptləri
- `evidence/` — `run_all.sh`-in rəngsiz mətn çıxışları (hər addımın real nəticəsi)
- `pki/`, `logs/`, `captures/`, `lab.env` — işləmə zamanı yaranır, repozitoriyada saxlanılmır

## OPC UA düyünləri

`Factory.Tank.WaterLevel`, `Factory.Tank.Temperature`, `Factory.Tank.LevelAlarm`, `Factory.Pump.Status`,
`Factory.Pump.Start`, `Factory.Security.Alarm`, `Factory.Security.AccessLog`, `Factory.Security.HighLevelLimit`.

## Parollar

Test istifadəçilərinin (observer, operator, admin) parolları `00_env_check.sh` tərəfindən təsadüfi yaradılır və `lab.env`
faylına yazılır. Skriptlər parolları bu fayldan oxuyur; əmr sətrində yazılmır. Təhlükəsiz serverdə parollar PBKDF2 ilə
hash olunmuş şəkildə saxlanılır. `lab.env` və `pki/` qovluğunu başqasına göndərməyin, onlar skriptlərlə yenidən yaradıla bilər.

## Təmizləmə

```bash
bash scripts/99_stop.sh
```
