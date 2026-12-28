#!/usr/bin/env python3
"""measure.py - what avadhi finds in the KEV catalog, and whether it repeats.

1. The catalog.  1867 entries from the pinned snapshot; the report carries the
                 snapshot's sha256 so every figure names the bytes it came from.
2. Determinism.  The report is built twice and the two report hashes compared.
3. Interop.      The MISP export is written, read back and checked.

    python3 measure.py [--out results/measurement.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import avadhi  # noqa: E402

SNAPSHOT = os.path.join(HERE, "data", "kev-2026.12.23.json")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results", "measurement.json"))
    ap.add_argument("--misp-out", default=os.path.join(HERE, "results", "misp-event.json"))
    ap.add_argument("--misp-summary", default=os.path.join(HERE, "results", "misp.json"))
    args = ap.parse_args()

    started = time.time()
    first = avadhi.build_report(SNAPSHOT)
    second = avadhi.build_report(SNAPSHOT)
    doc = avadhi.load_snapshot(SNAPSHOT)
    rows = avadhi.entries(doc)

    event = avadhi.to_misp(first, rows, limit=50)
    os.makedirs(os.path.dirname(args.misp_out), exist_ok=True)
    with open(args.misp_out, "w", encoding="utf-8") as fh:
        json.dump(event, fh, indent=2)
        fh.write("\n")
    back = json.load(open(args.misp_out, encoding="utf-8"))
    checks = avadhi.verify_misp(back)
    attrs = back["Event"]["Attribute"]
    misp = {
        "event_info": back["Event"]["info"],
        "attributes": len(attrs),
        "attributes_by_type": {t: sum(1 for a in attrs if a["type"] == t) for t in sorted({a["type"] for a in attrs})},
        "checks": [{"check": name, "ok": ok} for name, ok in checks],
        "checks_passed": sum(1 for _, ok in checks if ok),
        "checks_total": len(checks),
    }
    with open(args.misp_summary, "w", encoding="utf-8") as fh:
        json.dump(misp, fh, indent=2)
        fh.write("\n")

    first["measurement"] = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "determinism": {
            "runs": 2,
            "first_hash": first["report_sha256"],
            "second_hash": second["report_sha256"],
            "identical": first["report_sha256"] == second["report_sha256"],
        },
        "misp": misp,
        "elapsed_s": round(time.time() - started, 2),
        "entries_scanned": len(rows),
    }
    first["report_sha256"] = avadhi.report_hash(first)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(first, fh, indent=2)
        fh.write("\n")

    w = first["window"]
    print(f"entries: {len(rows)} from catalog {first['catalog']['version']} ({first['snapshot']['sha256'][:16]}...)")
    print(f"windows: " + ", ".join(f"{b['days']}d:{b['count']}" for b in w["distribution"][:5]))
    print(f"median {w['median_days']} days; regimes: " + "; ".join(f"{r['days']}d {r['from_month']}..{r['to_month']}" for r in first["regimes_over_time"]))
    print(f"policy changes: " + "; ".join(f"{c['month']} {c['from_days']}->{c['to_days']}" for c in first["policy_changes"]))
    print(f"ransomware: {first['ransomware']['known']} ({first['ransomware']['known_share']*100:.1f}%)")
    print(f"determinism: identical={first['measurement']['determinism']['identical']}")
    print(f"misp: {misp['checks_passed']}/{misp['checks_total']} checks, {misp['attributes']} attributes")
    print(f"engine fingerprint: {first['engine']['sha256'][:16]}... (as of {first['engine']['as_of']})")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
