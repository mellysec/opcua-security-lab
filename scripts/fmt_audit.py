#!/usr/bin/env python3
"""Audit jurnalını (JSON sətirləri) oxunaqlı cədvəl kimi göstərir.
İstifadə: fmt_audit.py FAYL [son_N_sətir] [--denied]
"""
import json
import sys

RED, GRN, YEL, DIM, CYN, N = "\033[1;31m", "\033[1;32m", "\033[1;33m", "\033[2m", "\033[1;36m", "\033[0m"

path = sys.argv[1]
denied_only = "--denied" in sys.argv
limit = next((int(a) for a in sys.argv[2:] if a.isdigit()), 0)

rows = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
if denied_only:
    rows = [r for r in rows if str(r.get("result", "")).startswith("DENIED")]
if limit:
    rows = rows[-limit:]

print(f"{CYN}{'VAXT (UTC)':<20} {'KATEQORİYA':<15} {'İSTİFADƏÇİ / TƏTBİQ':<28} {'NƏTİCƏ':<8} İZAHAT{N}")
for r in rows:
    who = r.get("user") or r.get("app") or "-"
    if r.get("role"):
        who += f" ({r['role']})"
    res = str(r.get("result", "-"))
    colour = GRN if res.startswith("OK") else RED if res.startswith("DENIED") else YEL
    extra = r.get("reason") or r.get("note") or ""
    if r.get("node"):
        extra = f"{r['node'].split(';s=')[-1]} = {r.get('value')}"
    if r.get("action"):
        extra = f"{r['action']}: {extra}"
    if r.get("category") == "startup":
        extra = f"endpoint-lər: {r.get('endpoints', '')}"
    print(f"{DIM}{r['time'][:19]:<20}{N} {r['category']:<15} {who[:27]:<28} {colour}{res.split()[0][:8]:<8}{N} {extra}")
