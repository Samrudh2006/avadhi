#!/usr/bin/env python3
"""Cut the 2026-only extract that the page uses as a second input.

    python3 data/make-extract.py

It keeps every entry whose dateAdded falls in 2026 and drops the rest, changing
nothing else. The result is committed as data/kev-2026-only.json so a reader can
open the file, count the entries, and check the page's second set of numbers
against it without running anything.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "kev-2026.12.23.json")
OUT = os.path.join(HERE, "kev-2026-only.json")

doc = json.load(open(SRC, encoding="utf-8"))
kept = [v for v in doc["vulnerabilities"] if str(v["dateAdded"])[:4] == "2026"]
out = dict(doc)
out["vulnerabilities"] = kept
out["count"] = len(kept)
out["catalogVersion"] = "2026-only extract of 2026.12.23"
out["extract"] = {
    "from": "kev-2026.12.23.json",
    "rule": "keep entries whose dateAdded year is 2026, drop everything else, change nothing else",
    "entries_kept": len(kept),
    "entries_dropped": len(doc["vulnerabilities"]) - len(kept),
}
with open(OUT, "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=2)
    fh.write("\n")
print(f"{OUT}: {len(kept)} entries kept, {out['extract']['entries_dropped']} dropped")
