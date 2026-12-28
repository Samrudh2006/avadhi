#!/usr/bin/env python3
"""audit.py - how the engine behaves when the catalog is large, and when it is wrong.

Two questions, both answered with numbers rather than adjectives.

1. Scale.   The real catalog is 1867 entries. How long does the engine take on
            1867, 10,000 and 50,000? Measured in both engines - the Python one and
            the JavaScript one the page runs - because they are supposed to be one
            engine in two languages, and only one of them is fast enough to sit in
            front of a visitor.

2. Hostile. A catalog is an outside file. What happens when it is malformed: a
            missing date, a due date before the date added, a duplicate CVE, an
            entry that is a string, a document with no list at all? The rule the
            tool has to hold is accounting, not robustness for its own sake: every
            entry seen is either measured or refused with a reason, so
            seen == accepted + rejected and a count of "1867 entries" means 1867
            entries were looked at.

    python3 audit.py            # writes results/bench.json and results/hostile.json
    python3 audit.py --check    # exits non-zero if the accounting invariant fails
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import avadhi  # noqa: E402

SNAPSHOT = os.path.join(HERE, "data", "kev-2026.12.23.json")
ENGINE = os.path.join(HERE, "engine.js")
AS_OF = dt.date(2026, 12, 28)
RUNS = 5

# All the browser-side work happens in one node process, on files written for it:
# the sandbox here refuses a rapid series of spawns, and one process is also a
# fairer way to time a browser engine that a visitor runs once.
NODE_BATCH = r"""
const fs = require("fs");
const engine = require(process.argv[1]);
const payload = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const out = { bench: [], cases: [] };
(payload.bench || []).forEach(function (job) {
  const doc = JSON.parse(fs.readFileSync(job.path, "utf8"));
  const ms = [];
  let last = null;
  for (let i = 0; i < job.runs; i++) {
    const t0 = process.hrtime.bigint();
    last = engine.engineFigures(doc, payload.as_of);
    const t1 = process.hrtime.bigint();
    ms.push(Number(t1 - t0) / 1e6);
  }
  out.bench.push({ entries: job.entries, ms: ms, catalog: last.catalog });
});
(payload.cases || []).forEach(function (doc) {
  try {
    const split = engine.classifyCatalog(doc);
    const figures = engine.engineFigures(doc, payload.as_of);
    out.cases.push({
      accepted: split.rows.length,
      rejected: split.rejected.length,
      reasons: Array.from(new Set(split.rejected.map(function (r) { return r.reason; }))).sort(),
      catalog: figures.catalog
    });
  } catch (err) {
    out.cases.push({ error: String(err.message) });
  }
});
process.stdout.write(JSON.stringify(out));
"""


def run_node(jobs, cases):
    """One node process for every browser-side measurement in this run."""
    if not shutil.which("node"):
        return None
    tmp = []
    try:
        bench = []
        for entries, doc in jobs:
            fh = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
            json.dump(doc, fh)
            fh.close()
            tmp.append(fh.name)
            bench.append({"entries": entries, "path": fh.name, "runs": RUNS})
        fh = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        json.dump({"bench": bench, "cases": cases, "as_of": AS_OF.isoformat()}, fh)
        fh.close()
        tmp.append(fh.name)
        out = subprocess.run(["node", "-e", NODE_BATCH, ENGINE, fh.name],
                             capture_output=True, text=True, check=True)
        return json.loads(out.stdout)
    finally:
        for path in tmp:
            os.unlink(path)


# ---------------------------------------------------------------------------
# 1. scale
# ---------------------------------------------------------------------------


def grow(doc, target):
    """The real catalog, repeated until it has `target` entries.

    Copies keep their vendor, window length and ransomware flag, and get a unique
    CVE id and a date shifted by the copy number, so the document is a valid
    catalog of the requested size rather than 50,000 copies of one row.
    """
    base = doc["vulnerabilities"]
    out = {"catalogVersion": doc.get("catalogVersion"), "count": target, "vulnerabilities": []}
    i = 0
    while len(out["vulnerabilities"]) < target:
        for v in base:
            if len(out["vulnerabilities"]) >= target:
                break
            copy = dict(v)
            copy["cveID"] = "CVE-2026-%06d" % i
            if i >= len(base):
                shift = dt.timedelta(days=(i // len(base)) % 900)
                copy["dateAdded"] = (dt.date.fromisoformat(v["dateAdded"][:10]) + shift).isoformat()
                copy["dueDate"] = (dt.date.fromisoformat(v["dueDate"][:10]) + shift).isoformat()
            out["vulnerabilities"].append(copy)
            i += 1
    return out


def time_python(doc, runs=RUNS):
    rows, rejected = avadhi.classify(doc)
    times = []
    figures = None
    for _ in range(runs):
        t0 = time.perf_counter()
        figures = avadhi.engine_figures(rows, doc, AS_OF, len(rejected))
        times.append((time.perf_counter() - t0) * 1000)
    return times, figures


def bench(node):
    doc = avadhi.load_snapshot(SNAPSHOT)
    sizes = [1867, 10000, 50000]
    docs = [(n, grow(doc, n) if n != 1867 else doc) for n in sizes]
    js = {r["entries"]: r for r in (node or {}).get("bench", [])}
    rows = []
    for n, big in docs:
        py_ms, _ = time_python(big)
        js_ms = js.get(n, {}).get("ms")
        rows.append({
            "entries": n,
            "bytes": len(json.dumps(big)),
            "python_ms": round(statistics.median(py_ms), 2),
            "python_ms_runs": [round(x, 2) for x in py_ms],
            "browser_ms": round(statistics.median(js_ms), 2) if js_ms else None,
            "browser_ms_runs": [round(x, 2) for x in js_ms] if js_ms else None,
        })
    return {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": ("engine_figures() timed in-process with time.perf_counter for the Python engine, and "
                   "inside node with process.hrtime.bigint for the browser engine, on the same parsed "
                   "document, median of %d runs. The document is the pinned catalog for 1867 entries and the "
                   "pinned catalog repeated with unique CVE ids and shifted dates for the larger sizes." % RUNS),
        "runs": RUNS,
        "as_of": AS_OF.isoformat(),
        "rows": rows,
    }


# ---------------------------------------------------------------------------
# 2. hostile input
# ---------------------------------------------------------------------------


def good(cve="CVE-2026-0001", added="2026-01-05", due="2026-01-08", **extra):
    v = {"cveID": cve, "vendorProject": "Example", "product": "Thing",
         "dateAdded": added, "dueDate": due, "knownRansomwareCampaignUse": "Unknown"}
    v.update(extra)
    return v


CASES = [
    ("clean", "three good entries, nothing wrong",
     {"catalogVersion": "t", "count": 3, "vulnerabilities": [
         good("CVE-2026-0001"), good("CVE-2026-0002"), good("CVE-2026-0003")]}),
    ("missing due date", "one entry has no dueDate; the other two must still be measured",
     {"catalogVersion": "t", "count": 3, "vulnerabilities": [
         good("CVE-2026-0001"), {"cveID": "CVE-2026-0002", "dateAdded": "2026-01-05"}, good("CVE-2026-0003")]}),
    ("due before added", "a window of minus four days is not a window",
     {"catalogVersion": "t", "count": 1, "vulnerabilities": [
         good("CVE-2026-0001", added="2026-01-09", due="2026-01-05")]}),
    ("duplicate cveID", "the same CVE twice would double its weight in every share",
     {"catalogVersion": "t", "count": 2, "vulnerabilities": [
         good("CVE-2026-0001"), good("CVE-2026-0001")]}),
    ("date not ISO", "05/01/2026 is a date to a person and a refusal to this parser",
     {"catalogVersion": "t", "count": 1, "vulnerabilities": [
         good("CVE-2026-0001", added="05/01/2026")]}),
    ("entry is a string", "the list holds something that is not an object",
     {"catalogVersion": "t", "count": 2, "vulnerabilities": [good("CVE-2026-0001"), "CVE-2026-0002"]}),
    ("entry is null", "the list holds a null",
     {"catalogVersion": "t", "count": 2, "vulnerabilities": [good("CVE-2026-0001"), None]}),
    ("missing cveID", "an entry with no id cannot be cited, so it is not counted",
     {"catalogVersion": "t", "count": 2, "vulnerabilities": [
         good("CVE-2026-0001"), {"dateAdded": "2026-01-05", "dueDate": "2026-01-08"}]}),
    ("declared count lies", "count says 99999 and the list holds 2: the tool counts the list",
     {"catalogVersion": "t", "count": 99999, "vulnerabilities": [good("CVE-2026-0001"), good("CVE-2026-0002")]}),
    ("empty catalog", "an empty list is not an error, it is an empty answer",
     {"catalogVersion": "t", "count": 0, "vulnerabilities": []}),
    ("no list at all", "the document is not a catalog; both engines must refuse it",
     {"catalogVersion": "t", "count": 0}),
    ("long strings", "a 200 KB vendor name must not break anything",
     {"catalogVersion": "t", "count": 1, "vulnerabilities": [
         good("CVE-2026-0001", vendorProject="V" * 200000)]}),
    ("non-ASCII vendor", "vendors are not all ASCII",
     {"catalogVersion": "t", "count": 1, "vulnerabilities": [
         good("CVE-2026-0001", vendorProject="\u0c35\u0c3f\u0c02\u0c21\u0c4b \u2014 \u00fcml\u00e4ut")]}),
]


def python_case(doc):
    try:
        rows, rejected = avadhi.classify(doc)
    except ValueError as exc:
        return {"error": str(exc), "accepted": None, "rejected": None, "reasons": []}
    t0 = time.perf_counter()
    avadhi.engine_figures(rows, doc, AS_OF, len(rejected))
    ms = (time.perf_counter() - t0) * 1000
    return {
        "accepted": len(rows),
        "rejected": len(rejected),
        "reasons": sorted({r["reason"] for r in rejected}),
        "ms": round(ms, 2),
    }


def hostile(node):
    js_cases = (node or {}).get("cases", [])
    cases = []
    for i, (name, note, doc) in enumerate(CASES):
        py = python_case(doc)
        js = js_cases[i] if i < len(js_cases) else None
        agree = None
        if js is not None:
            agree = (py.get("accepted") == js.get("accepted")
                     and py.get("rejected") == js.get("rejected")
                     and bool(py.get("error")) == bool(js.get("error")))
        listed = len(doc.get("vulnerabilities", [])) if isinstance(doc.get("vulnerabilities"), list) else None
        accounted = None
        if listed is not None and py.get("accepted") is not None:
            accounted = (py["accepted"] + py["rejected"]) == listed
        cases.append({
            "case": name,
            "note": note,
            "entries_in_file": listed,
            "declared_count": doc.get("count"),
            "python": py,
            "browser": js,
            "engines_agree": agree,
            "accounted": accounted,
        })
    return {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": ("Every case is a catalog document built in audit.py and run through both engines: "
                   "avadhi.classify for Python, engine.classifyCatalog in node for the browser. "
                   "accounted means accepted + rejected equals the number of entries in the file. "
                   "engines_agree means the two produced the same accepted and rejected counts."),
        "cases": cases,
        "all_accounted": all(c["accounted"] is not False for c in cases),
        "all_agree": all(c["engines_agree"] is not False for c in cases),
    }


# ---------------------------------------------------------------------------


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="exit non-zero if the accounting invariant fails")
    ap.add_argument("--out-dir", default=os.path.join(HERE, "results"))
    args = ap.parse_args(argv)

    os.makedirs(args.out_dir, exist_ok=True)
    docs = [(n, grow(avadhi.load_snapshot(SNAPSHOT), n) if n != 1867 else avadhi.load_snapshot(SNAPSHOT))
            for n in (1867, 10000, 50000)]
    node = run_node(docs, [doc for _, _, doc in CASES])
    b = bench(node)
    h = hostile(node)

    with open(os.path.join(args.out_dir, "bench.json"), "w", encoding="utf-8") as fh:
        json.dump(b, fh, indent=2)
        fh.write("\n")
    with open(os.path.join(args.out_dir, "hostile.json"), "w", encoding="utf-8") as fh:
        json.dump(h, fh, indent=2)
        fh.write("\n")

    for r in b["rows"]:
        print(f"{r['entries']:>6} entries  python {r['python_ms']:>7.2f} ms   browser "
              + (f"{r['browser_ms']:>7.2f} ms" if r["browser_ms"] is not None else "   not measured"))
    bad = 0
    for c in h["cases"]:
        py = c["python"]
        if c["accounted"] is False:
            bad += 1
        print(f"{c['case']:<20} in file {str(c['entries_in_file']):>5}  accepted {str(py.get('accepted')):>4}  "
              f"rejected {str(py.get('rejected')):>3}  accounted {c['accounted']}  agree {c['engines_agree']}"
              + (f"  error: {py['error']}" if py.get("error") else ""))
    print(f"accounting holds in {sum(1 for c in h['cases'] if c['accounted'] is not False)}/{len(h['cases'])} cases; "
          f"engines agree in {sum(1 for c in h['cases'] if c['engines_agree'] is not False)}/{len(h['cases'])}")
    if args.check and bad:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
