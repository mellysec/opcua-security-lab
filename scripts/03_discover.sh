#!/usr/bin/env bash
# ADDIM 3: Kəşf (GetEndpoints) - server hansı təhlükəsizlik rejimlərini təklif edir?
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

banner "ADDIM 3a: ZƏİF server (plc-insecure) - GetEndpoints"
cmd "python discover.py --url opc.tcp://plc-insecure:4840"
client discover.py --url opc.tcp://plc-insecure:4840

banner "ADDIM 3b: TƏHLÜKƏSİZ server (plc-secure) - GetEndpoints (təhlükəsiz kanal üzərindən)"
cmd "python discover.py --url opc.tcp://plc-secure:4840 --secure"
client discover.py --url opc.tcp://plc-secure:4840 --secure

banner "ADDIM 3c: Address Space - Factory / Tank, Pump, Security (observer hesabı ilə)"
cmd "python browse.py --url opc.tcp://plc-secure:4840 --user observer"
client browse.py --url opc.tcp://plc-secure:4840 --user observer
