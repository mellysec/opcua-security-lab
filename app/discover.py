"""GetEndpoints: serverin təklif etdiyi təhlükəsizlik siyasətlərini, rejimləri və giriş növlərini göstərir.

  python discover.py --url opc.tcp://plc-insecure:4840
  python discover.py --url opc.tcp://plc-secure:4840 --secure
"""
import argparse
import asyncio

from asyncua import ua

import common as C
import lab_client as L

DEPRECATED = ("Basic128Rsa15", "Basic256#")


def rate(ep) -> list[str]:
    """Endpoint-in təhlükəsizlik qüsurlarını sadalayır."""
    problems = []
    policy = ep.SecurityPolicyUri.split("#")[-1]
    if policy == "None":
        problems.append("şifrələmə və imza YOXDUR")
    if policy in ("Basic128Rsa15", "Basic256"):
        problems.append("köhnəlmiş alqoritm")
    for tok in ep.UserIdentityTokens:
        if tok.TokenType == ua.UserTokenType.Anonymous:
            problems.append("anonim giriş icazəlidir")
        if tok.TokenType == ua.UserTokenType.UserName and (tok.SecurityPolicyUri or "").endswith("#None"):
            problems.append("parol AÇIQ MƏTNLƏ göndərilir")
    return problems


async def main(url, secure):
    kw = dict(policy="Basic256Sha256", mode="SignAndEncrypt", server_cert="pinned") if secure else {}
    cl = await L.make_client(url, **kw)
    eps = await cl.connect_and_get_server_endpoints()
    C.say(C.cyan(f"Server: {url}  ->  {len(eps)} endpoint tapıldı"))
    C.say("")
    for i, ep in enumerate(sorted(eps, key=lambda e: e.SecurityLevel), 1):
        policy = ep.SecurityPolicyUri.split("#")[-1]
        tokens = []
        for t in ep.UserIdentityTokens:
            via = (t.SecurityPolicyUri or "None").split("#")[-1]
            tokens.append(f"{t.TokenType.name}({via})")
        mode = ep.SecurityMode.name.rstrip("_")
        C.say(f"Endpoint {i}: SecurityPolicy = {policy:<22} SecurityMode = {mode:<15} SecurityLevel = {ep.SecurityLevel}")
        C.say(f"            Giriş növləri (UserTokenPolicy): {', '.join(tokens)}")
        bad = rate(ep)
        if bad:
            verdict = C.red("ZƏİF -> " + "; ".join(bad))
        elif mode == "Sign":
            verdict = C.yellow("ORTA -> bütövlük (imza) var, lakin məxfilik (şifrələmə) yoxdur")
        else:
            verdict = C.green("TƏHLÜKƏSİZ (müasir alqoritm, imza + şifrələmə, istifadəçi doğrulaması tələb olunur)")
        C.say("            Qiymət: " + verdict)
        C.say("")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--secure", action="store_true", help="təhlükəsiz kanal ilə sorğu (sertifikat tələb olunur)")
    a = ap.parse_args()
    asyncio.run(main(a.url, a.secure))
