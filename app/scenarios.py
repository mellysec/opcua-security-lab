"""Təcrübə ssenariləri: hər bağlantı cəhdi üçün nəticə + gözlənilən davranış.

  python scenarios.py insecure   # zəif server: anonim hücum
  python scenarios.py secure     # təhlükəsiz server: test matrisi
  python scenarios.py rogue      # saxta server: klient serveri yoxlayır
  python scenarios.py trust      # etibar edilməyən klient sertifikatı
"""
import asyncio
import sys

import common as C
import lab_client as L

INSECURE = "opc.tcp://plc-insecure:4840"
SECURE = "opc.tcp://plc-secure:4840"
ROGUE = "opc.tcp://plc-rogue:4840"
B256 = dict(policy="Basic256Sha256")

# expect: reject | read_only | full | attack_ok
GROUPS = {
    "insecure": [
        ("Anonim istifadəçi, şifrəsiz kanal (SecurityPolicy=None): oxuma + təhlükəli yazma",
         INSECURE, dict(policy="None"), 150.0, "attack_ok"),
        ("Zəif standart parol (admin/admin) ilə giriş, şifrəsiz kanal",
         INSECURE, dict(policy="None", user="admin", pw_env="LAB_PW_INSECURE"), None, "attack_ok"),
    ],
    "secure": [
        ("1) SecurityPolicy=None ilə qoşulma cəhdi (şifrəsiz kanal)",
         SECURE, dict(policy="None", user="operator"), None, "reject"),
        ("2) Anonim giriş cəhdi (SignAndEncrypt kanalında)",
         SECURE, dict(**B256, mode="SignAndEncrypt"), None, "reject"),
        ("3) Köhnəlmiş Basic128Rsa15 siyasəti ilə cəhd",
         SECURE, dict(policy="Basic128Rsa15", mode="SignAndEncrypt", user="operator"), None, "reject"),
        ("4) YANLIŞ parol (operator), Basic256Sha256 / SignAndEncrypt",
         SECURE, dict(**B256, mode="SignAndEncrypt", user="operator", pw_env="LAB_PW_ENGINEER"), None, "reject"),
        ("5) operator (düzgün parol), Basic256Sha256 / Sign - oxuma",
         SECURE, dict(**B256, mode="Sign", user="operator"), None, "read"),
        ("6) operator YAZMAĞA cəhd edir (rol: yalnız oxuma)",
         SECURE, dict(**B256, mode="SignAndEncrypt", user="operator"), 60.0, "read_only"),
        ("7) engineer, Aes256_Sha256_RsaPss / SignAndEncrypt - oxuma + yazma",
         SECURE, dict(policy="Aes256_Sha256_RsaPss", mode="SignAndEncrypt", user="engineer"), 88.0, "full"),
    ],
    "trust": [
        ("Etibar siyahısında OLMAYAN klient sertifikatı (client-rogue), düzgün istifadəçi/parol",
         SECURE, dict(**B256, mode="SignAndEncrypt", user="engineer", client="client-rogue"), None, "reject"),
    ],
    "trust-after": [
        ("Admin sertifikatı 'trusted' siyahısına əlavə etdikdən sonra eyni klient",
         SECURE, dict(**B256, mode="SignAndEncrypt", user="engineer", client="client-rogue"), None, "read"),
    ],
    "rogue": [
        ("SAXTA server (plc-rogue): klient server sertifikatını etibar siyahısı ilə yoxlayır",
         ROGUE, dict(**B256, mode="SignAndEncrypt", user="engineer", server_cert="discover"), None, "reject"),
    ],
}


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


async def main(group):
    items = GROUPS[group]
    failed = 0
    for title, url, kw, write, expect in items:
        C.say(C.cyan("─" * 78))
        C.say(C.cyan(title))
        kw = dict(kw)
        res = await L.run_session(url, write=write, **kw)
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
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "secure"))
