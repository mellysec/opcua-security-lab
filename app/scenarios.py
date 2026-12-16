"""Təcrübə ssenariləri: hər bağlantı cəhdi üçün nəticə + gözlənilən davranış.

  python scenarios.py insecure    # zəif server: anonim hücum
  python scenarios.py rbac        # rol / icazə matrisi (Observer, Operator, Administrator)
  python scenarios.py redteam     # Red Team: 1-6 nömrəli təhlükəsizlik testləri
  python scenarios.py rogue       # saxta server (bonus test)
  python scenarios.py trust       # etibar edilməyən klient sertifikatı
  python scenarios.py trust-after # admin sertifikatı təsdiq etdikdən sonra
  python scenarios.py record 7 PASS "mətn"   # 7-ci test (trafikin dinlənməsi) nəticəsini yazır
"""
import asyncio
import sys
import time

import common as C
import lab_client as L

INSECURE = "opc.tcp://plc-insecure:4840"
SECURE = "opc.tcp://plc-secure:4840"
ROGUE = "opc.tcp://plc-rogue:4840"
B256 = dict(policy="Basic256Sha256", mode="SignAndEncrypt")

PUMP_ON = (C.NODE_PUMP_START, True)
PUMP_OFF = (C.NODE_PUMP_START, False)
LIMIT_SAME = (C.NODE_HIGH_LIMIT, 90.0)

# expect: reject | read | read_only | full | attack_ok
INSECURE_GROUP = [
    ("Anonim istifadəçi, şifrəsiz kanal (SecurityPolicy=None): oxuma + nasosu işə salmaq",
     INSECURE, dict(policy="None"), PUMP_ON, "attack_ok"),
    ("Zəif standart parol (admin/admin) ilə giriş, şifrəsiz kanal: limit dəyişdirmə",
     INSECURE, dict(policy="None", user="admin", pw_env="LAB_PW_INSECURE"), (C.NODE_HIGH_LIMIT, 120.0), "attack_ok"),
]

# Red Team testləri (7-ci test trafik təhlilidir, 08_sniff.sh yazır)
REDTEAM = [
    dict(id=1, name="Unauthorized Access", scenario="Anonim qoşulma cəhdi (SignAndEncrypt kanalında, istifadəçi adı yoxdur)",
         expected="Rədd edilməlidir", attempts=[(SECURE, dict(**B256), None, "reject")]),
    dict(id=2, name="Certificate Spoofing", scenario="TrustList-də olmayan (naməlum) client sertifikatı, düzgün parol",
         expected="Rədd edilməlidir",
         attempts=[(SECURE, dict(**B256, user="operator", client="client-rogue"), None, "reject")]),
    dict(id=3, name="Unauthorized Write", scenario="Observer hesabı ilə Pump.Start = True yazmaq",
         expected="Rədd edilməlidir", attempts=[(SECURE, dict(**B256, user="observer"), PUMP_ON, "read_only")]),
    dict(id=4, name="Security Downgrade", scenario="Zəif endpoint-ə keçmək: SecurityPolicy=None və köhnəlmiş Basic128Rsa15",
         expected="Bloklanmalıdır",
         attempts=[(SECURE, dict(policy="None", user="operator"), None, "reject"),
                   (SECURE, dict(policy="Basic128Rsa15", mode="SignAndEncrypt", user="operator"), None, "reject")]),
    dict(id=5, name="Expired Certificate", scenario="Vaxtı bitmiş client sertifikatı (TrustList-də var, lakin müddəti keçib)",
         expected="Rədd edilməlidir",
         attempts=[(SECURE, dict(**B256, user="operator", client="client-expired"), None, "reject")]),
    dict(id=6, name="Weak Authentication", scenario="Operator istifadəçisi üçün yanlış parol",
         expected="Rədd edilməlidir",
         attempts=[(SECURE, dict(**B256, user="operator", pw_env="LAB_PW_ADMIN"), None, "reject")]),
]
ROGUE_TEST = dict(id=8, name="Rogue Server (bonus)", scenario="Saxta server eyni ApplicationUri ilə özünü real PLC kimi təqdim edir",
                  expected="Klient qoşulmamalıdır", attempts=[(ROGUE, dict(**B256, user="operator", server_cert="discover"), None, "reject")])

TRUST = [("Etibar siyahısında OLMAYAN klient sertifikatı (client-rogue), düzgün istifadəçi/parol",
          SECURE, dict(**B256, user="operator", client="client-rogue"), None, "reject")]
TRUST_AFTER = [("Admin sertifikatı 'trusted' siyahısına əlavə etdikdən sonra eyni klient",
                SECURE, dict(**B256, user="operator", client="client-rogue"), None, "read")]
GROUPS = {"insecure": INSECURE_GROUP, "trust": TRUST, "trust-after": TRUST_AFTER}


def verdict(expect, res):
    """(təhlükəsizlik tələbi ödənildimi, izahat)"""
    conn, wr = res["connected"], res["write"]
    if expect == "reject":
        return (not conn), "server bağlantını rədd etməli idi"
    if expect == "read":
        return conn, "bağlantı qəbul olunmalı idi"
    if expect == "read_only":
        return conn and wr not in (None, "OK"), "oxuma icazəli, yazma qadağan olmalı idi"
    if expect == "full":
        return conn and wr == "OK", "oxuma və yazma icazəli olmalı idi"
    if expect == "attack_ok":  # zəif serverdə hücum UĞURLU olur = təhlükəsizlik tələbi ödənilmir
        return False, "zəif konfiqurasiya: nəzarət yoxdur, hücumçu hər şeyi edə bilir"
    return False, ""


def actual_text(res):
    if not res["connected"]:
        err = res["error"] or "bağlantı qurulmadı"
        if "No matching endpoints" in err:
            return "uyğun endpoint yoxdur (server None təklif etmir)"
        if err.startswith("TimeoutError"):
            return "server bağlantını kəsdi (siyasət dəstəklənmir)"
        return err
    if res["write"] not in (None, "OK"):
        return f"oxudu, yazma rədd edildi: {res['write']}"
    return "bağlandı" + (" və yazdı" if res["write"] == "OK" else "")


def save_result(rec):
    items = [r for r in C.load_json(C.RESULTS, []) if r.get("id") != rec["id"]]
    items.append(rec)
    items.sort(key=lambda r: r["id"])
    C.save_json(C.RESULTS, items)


async def run_group(items):
    failed = 0
    for title, url, kw, write, expect in items:
        C.say(C.cyan("─" * 78))
        C.say(C.cyan(title))
        res = await L.run_session(url, write=write, **dict(kw))
        L.print_result(res)
        ok, why = verdict(expect, res)
        if expect == "attack_ok":
            C.say("  Qiymət   : " + C.red("TƏHLÜKƏLİ! ") + why)
        elif ok:
            C.say("  Qiymət   : " + C.green("DÜZGÜN ") + f"({why})")
        else:
            C.say("  Qiymət   : " + C.red("GÖZLƏNİLMƏZ NƏTİCƏ ") + f"({why})")
            failed += 1
        await asyncio.sleep(0.3)
    C.say(C.cyan("─" * 78))
    return failed


async def run_tests(tests):
    """Red Team testlərini icra edir, nəticələri /logs/redteam.json faylına yazır və cədvəl çıxarır."""
    failed = 0
    for t in tests:
        C.say(C.cyan("─" * 78))
        C.say(C.cyan(f"Test {t['id']}: {t['name']}") + f"  |  {t['scenario']}")
        actuals, all_ok = [], True
        for url, kw, write, expect in t["attempts"]:
            res = await L.run_session(url, write=write, **dict(kw))
            L.print_result(res)
            ok, _ = verdict(expect, res)
            all_ok &= ok
            actuals.append(actual_text(res))
            await asyncio.sleep(0.3)
        status = "PASS" if all_ok else "FAIL"
        failed += (not all_ok)
        C.say("  Nəticə   : " + (C.green("KEÇDİ (müdafiə işlədi)") if all_ok else C.red("ZƏİFLİK (müdafiə işləmədi)")))
        save_result(dict(id=t["id"], name=t["name"], scenario=t["scenario"], expected=t["expected"],
                         actual=" | ".join(dict.fromkeys(actuals)), status=status,
                         time=time.strftime("%H:%M:%S")))
    C.say(C.cyan("─" * 78))
    return failed


def print_summary():
    C.say("")
    C.say(C.cyan(f"{'№':<3} {'Test':<22} {'Gözlənilən':<22} {'Real nəticə':<50} Status"))
    for r in C.load_json(C.RESULTS, []):
        mark = C.green("KEÇDİ") if r["status"] == "PASS" else C.red("ZƏİFLİK")
        C.say(f"{r['id']:<3} {r['name']:<22} {r['expected']:<22} {r['actual'][:48]:<50} {mark}")


async def rbac_matrix():
    """Hər rol üçün: oxuma, Pump.Start yazma, HighLevelLimit yazma. Real cəhd edilir, nəticə cədvələ yazılır."""
    expected = {"observer": (True, False, False), "operator": (True, True, False), "admin": (True, True, True)}
    cols = ["Read (WaterLevel)", "Write (Pump.Start)", "Write (HighLevelLimit)"]
    cells, bad = {}, 0
    C.say(C.cyan("RBAC icazə matrisi: hər rol real olaraq üç əməliyyatı sınayır"))
    C.say("")
    C.say(f"{'İstifadəçi (rol)':<26}" + "".join(f"{c:<26}" for c in cols))
    for user in ("observer", "operator", "admin"):
        row = []
        cl = await L.make_client(SECURE, **B256, user=user)
        try:
            await asyncio.wait_for(cl.connect(), timeout=15)
            idx = await cl.get_namespace_index(C.NS_URI)
            vals = await L.read_all(cl, idx, ["WaterLevel"])
            read_ok = not str(vals["WaterLevel"]).startswith("<")
            w1 = await L.write_node(cl, idx, C.NODE_PUMP_START, False)
            w2 = await L.write_node(cl, idx, C.NODE_HIGH_LIMIT, 90.0)
        finally:
            try:
                await asyncio.wait_for(cl.disconnect(), timeout=4)
            except BaseException:  # noqa: BLE001
                pass
        results = [("OK" if read_ok else "BadUserAccessDenied"), w1, w2]
        line = f"{user + ' (' + C.ROLES[user] + ')':<26}"
        cells[user] = {}
        for col, res, exp in zip(cols, results, expected[user]):
            allowed = res == "OK"
            good = allowed == exp
            bad += (not good)
            cells[user][col] = dict(result=res, allowed=allowed, expected=exp)
            text = ("İCAZƏ VERİLDİ" if allowed else "RƏDD (" + res.replace("BadUserAccessDenied", "AccessDenied") + ")")
            line += (C.green if allowed else C.red)(f"{text:<26}")
        C.say(line)
        await asyncio.sleep(0.3)
    C.save_json(C.RBAC_RESULTS, {"columns": cols, "cells": cells, "time": time.strftime("%H:%M:%S")})
    C.say("")
    C.say((C.green("Real nəticə gözlənilən icazə matrisi ilə TAM UYĞUNDUR") if not bad
           else C.red(f"{bad} xana gözlənilən matrislə uyğun gəlmir")))
    return bad


async def main(group, argv):
    if group == "rbac":
        sys.exit(1 if await rbac_matrix() else 0)
    if group == "redteam":
        failed = await run_tests(REDTEAM)
        print_summary()
        sys.exit(1 if failed else 0)
    if group == "rogue":
        failed = await run_tests([ROGUE_TEST])
        sys.exit(1 if failed else 0)
    if group == "summary":
        print_summary()
        return
    if group == "record":
        tid, status, text = int(argv[0]), argv[1], argv[2]
        names = {7: ("Information Disclosure", "Trafikdə məlumatların oxunması cəhdi (tcpdump + tshark)",
                     "Şifrələnmiş kanalda mümkün olmamalıdır")}
        n = names[tid]
        save_result(dict(id=tid, name=n[0], scenario=n[1], expected=n[2], actual=text, status=status,
                         time=time.strftime("%H:%M:%S")))
        return
    failed = await run_group(GROUPS[group])
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "redteam", sys.argv[2:]))
