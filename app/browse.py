"""Serverin Address Space (adres məkanı) ağacını çıxarır: hansı düyünlər var, tipi nədir, yazıla bilərmi.

  python browse.py --url opc.tcp://plc-secure:4840 --user observer
"""
import argparse
import asyncio

from asyncua import ua

import common as C
import lab_client as L


async def walk(node, idx, prefix, last, out):
    children = [c for c in await node.get_children() if c.nodeid.NamespaceIndex == idx]
    for i, child in enumerate(children):
        is_last = i == len(children) - 1
        name = (await child.read_browse_name()).Name
        branch = "└─ " if is_last else "├─ "
        cls = await child.read_node_class()
        if cls == ua.NodeClass.Variable:
            value = await child.read_value()
            vtype = (await child.read_data_type_as_variant_type()).name
            writable = ua.AccessLevel.CurrentWrite in await child.get_access_level()
            tag = C.yellow("yazıla bilər") if writable else C.dim("yalnız oxuma")
            shown = f"{value!r}" if isinstance(value, str) else str(value)
            C.say(f"{prefix}{branch}{name:<16} = {shown[:26]:<28} {vtype:<8} [{tag}]")
        else:
            C.say(f"{prefix}{branch}{C.cyan(name)}")
            await walk(child, idx, prefix + ("   " if is_last else "│  "), is_last, out)


async def main(url, user):
    cl = await L.make_client(url, policy="Basic256Sha256", mode="SignAndEncrypt", user=user)
    await cl.connect()
    try:
        idx = await cl.get_namespace_index(C.NS_URI)
        C.say(C.cyan(f"Address Space: {url}  (istifadəçi: {user}, namespace index = {idx})"))
        C.say("Objects")
        await walk(cl.nodes.objects, idx, "", True, [])
    finally:
        await cl.disconnect()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", default="observer")
    a = ap.parse_args()
    asyncio.run(main(a.url, a.user))
