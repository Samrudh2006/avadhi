#!/usr/bin/env python3
"""avadhi - how much time CISA actually gives you.

The Known Exploited Vulnerabilities catalog is usually read as a list: these CVEs
are exploited, patch them. This tool reads the same catalog as a record of
deadlines. Every entry carries the day it was added and the day it is due, so
the difference between them is the window CISA granted, and the catalog becomes
a history of how that window has changed.

Standard library only. The catalog is a public JSON file, pinned by sha256 in
every report so a number can always be traced back to the exact bytes it came
from.

    python3 avadhi.py report --snapshot data/kev-2026.12.23.json
    python3 avadhi.py windows --snapshot data/kev-2026.12.23.json
    python3 avadhi.py vendors --snapshot data/kev-2026.12.23.json
    python3 avadhi.py replay --report results/measurement.json --snapshot data/kev-2026.12.23.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys

VERSION = "1.0.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


# ---------------------------------------------------------------------------
# Loading and the one derived value this tool is about
# ---------------------------------------------------------------------------


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_snapshot(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def parse_date(value):
    return dt.date.fromisoformat(str(value)[:10])


def iso_day(value):
    """A date field, or ValueError naming what is wrong with it."""
    # one message for every way a date can be wrong, and the same words the
    # browser engine uses: the two engines have to refuse the same entries for
    # the same stated reason, not merely refuse the same number of them
    if not isinstance(value, str):
        raise ValueError("date field is not an ISO date")
    text = value[:10]
    if len(text) != 10 or text[4] != "-" or text[7] != "-":
        raise ValueError("date field is not an ISO date")
    return dt.date.fromisoformat(text)


def classify(doc):
    """Every entry in the document, split into the ones this tool can measure and
    the ones it cannot, each with the reason it was refused.

    The invariant this exists to hold: seen == accepted + rejected, always. A
    catalog with one broken entry used to abort the whole run, which is worse
    than dropping it, and dropping it quietly is worse still - a count that says
    "1867 entries" has to mean 1867 entries were looked at.
    """
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(vulns, list):
        raise ValueError("catalog has no vulnerabilities list")
    rows, rejected, seen_cves = [], [], {}
    for index, v in enumerate(vulns):
        cve = v.get("cveID") if isinstance(v, dict) else None
        try:
            if not isinstance(v, dict):
                raise ValueError("entry is not an object")
            if not isinstance(cve, str) or not cve.strip():
                raise ValueError("missing cveID")
            added = iso_day(v.get("dateAdded"))
            due = iso_day(v.get("dueDate"))
            if due < added:
                raise ValueError("due date is before the date added")
            if cve in seen_cves:
                raise ValueError("duplicate cveID")
        except ValueError as exc:
            rejected.append({"index": index, "cve": cve if isinstance(cve, str) else None, "reason": str(exc)})
            continue
        seen_cves[cve] = True
        rows.append({
            "cve": cve,
            "vendor": v.get("vendorProject", "") if isinstance(v.get("vendorProject"), str) else "",
            "product": v.get("product", "") if isinstance(v.get("product"), str) else "",
            "added": added,
            "due": due,
            "window_days": (due - added).days,
            "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
            "cwes": v.get("cwes") if isinstance(v.get("cwes"), list) else [],
        })
    return rows, rejected


def entries(doc):
    """Every catalog entry this tool can measure, with the window it was granted."""
    return classify(doc)[0]


def median(values):
    values = sorted(values)
    if not values:
        return None
    mid = len(values) // 2
    if len(values) % 2:
        return values[mid]
    return (values[mid - 1] + values[mid]) / 2


# ---------------------------------------------------------------------------
# The measurements
# ---------------------------------------------------------------------------


def window_distribution(rows):
    counts = {}
    for r in rows:
        counts[r["window_days"]] = counts.get(r["window_days"], 0) + 1
    total = len(rows) or 1
    return [
        # Six decimals, because rounding a share to four and then printing it to
        # one made 238/1867 show as 12.8% when it is 12.7%. Counts are exact;
        # the share is only for reading.
        {"days": days, "count": n, "share": round(n / total, 6)}
        for days, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]


def regimes(rows, min_entries=100):
    """A regime is a window length used by at least min_entries entries, dated."""
    by_days = {}
    for r in rows:
        by_days.setdefault(r["window_days"], []).append(r["added"])
    out = []
    for days, dates in by_days.items():
        if len(dates) < min_entries:
            continue
        dates = sorted(dates)
        out.append({
            "days": days,
            "entries": len(dates),
            "first_added": dates[0].isoformat(),
            "last_added": dates[-1].isoformat(),
            "span_days": (dates[-1] - dates[0]).days,
        })
    return sorted(out, key=lambda x: -x["entries"])


# The month the three-day window became the dominant one, which the regime runs
# in this same report show. Kept as a constant so the vendor column and the
# regime table cannot drift apart.
CURRENT_REGIME_FROM = dt.date(2026, 6, 1)


def since_current_regime(rows):
    """What the window looks like once the three-day regime took over."""
    recent = [r for r in rows if r["added"] >= CURRENT_REGIME_FROM]
    counts = {}
    for r in recent:
        counts[r["window_days"]] = counts.get(r["window_days"], 0) + 1
    return {
        "from": CURRENT_REGIME_FROM.isoformat(),
        "entries": len(recent),
        "by_days": dict(sorted(counts.items())),
        "three_day": counts.get(3, 0),
        "fourteen_day": counts.get(14, 0),
        "twenty_one_day": counts.get(21, 0),
    }


def vendor_stats(rows, min_entries=10):
    by_vendor = {}
    for r in rows:
        by_vendor.setdefault(r["vendor"], []).append(r)
    out = []
    for vendor, items in by_vendor.items():
        if len(items) < min_entries:
            continue
        recent = [i for i in items if i["added"] >= CURRENT_REGIME_FROM]
        three = sum(1 for i in recent if i["window_days"] == 3)
        out.append({
            "vendor": vendor,
            "entries": len(items),
            "median_window": median([i["window_days"] for i in items]),
            "ransomware": sum(1 for i in items if i["ransomware"]),
            "first_added": min(i["added"] for i in items).isoformat(),
            "last_added": max(i["added"] for i in items).isoformat(),
            "since_regime": len(recent),
            "since_three_day": three,
            "since_share_three_day": round(three / len(recent), 6) if recent else None,
        })
    return sorted(out, key=lambda x: (-x["entries"], x["vendor"]))


def monthly_regime(rows):
    """Per month of addition, the window length most entries were given.

    This is what turns the distribution into a dated story: a policy change
    shows up as a month where the dominant window moves.
    """
    by_month = {}
    for r in rows:
        key = r["added"].strftime("%Y-%m")
        by_month.setdefault(key, []).append(r)
    out = []
    for month in sorted(by_month):
        items = by_month[month]
        counts = {}
        for i in items:
            counts[i["window_days"]] = counts.get(i["window_days"], 0) + 1
        dominant, n = max(counts.items(), key=lambda kv: (kv[1], kv[0]))
        out.append({
            "month": month,
            "entries": len(items),
            "dominant_days": dominant,
            "dominant_share": round(n / len(items), 3),
        })
    return out


def transitions(rows, from_days, to_days):
    """The last entry added under one window and the first under another."""
    a = sorted([r for r in rows if r["window_days"] == from_days], key=lambda r: r["added"])
    b = sorted([r for r in rows if r["window_days"] == to_days], key=lambda r: r["added"])
    return {
        "from_days": from_days,
        "to_days": to_days,
        "last_from": a[-1]["added"].isoformat() if a else None,
        "first_to": b[0]["added"].isoformat() if b else None,
    }


def regime_runs(monthly, min_months=2):
    """Collapse the monthly series into runs of a stable dominant window.

    A single month where the dominant length differs from both neighbours is
    treated as noise and absorbed, because one busy day can flip a month without
    the policy having moved.
    """
    values = [m["dominant_days"] for m in monthly]
    smoothed = list(values)
    for i in range(1, len(values) - 1):
        if values[i] != values[i - 1] and values[i] != values[i + 1] and values[i - 1] == values[i + 1]:
            smoothed[i] = values[i - 1]
    runs = []
    for month, days in zip(monthly, smoothed):
        if runs and runs[-1]["days"] == days:
            runs[-1]["to_month"] = month["month"]
            runs[-1]["months"] += 1
            runs[-1]["entries"] += month["entries"]
        else:
            runs.append({"days": days, "from_month": month["month"], "to_month": month["month"], "months": 1, "entries": month["entries"]})
    return [r for r in runs if r["months"] >= min_months]


def policy_changes(runs):
    return [
        {"month": cur["from_month"], "from_days": prev["days"], "to_days": cur["days"], "entries": cur["entries"]}
        for prev, cur in zip(runs, runs[1:])
    ]


def ransomware_split(rows):
    known = [r for r in rows if r["ransomware"]]
    rest = [r for r in rows if not r["ransomware"]]
    return {
        "known": len(known),
        "known_share": round(len(known) / (len(rows) or 1), 4),
        "known_median_window": median([r["window_days"] for r in known]),
        "other_median_window": median([r["window_days"] for r in rest]),
        "known_by_year": {y: sum(1 for r in known if r["added"].year == y) for y in sorted({r["added"].year for r in known})},
    }


def deadline_status(rows, as_of):
    past = [r for r in rows if r["due"] < as_of]
    future = [r for r in rows if r["due"] >= as_of]
    return {
        "as_of": as_of.isoformat(),
        "deadlines_passed": len(past),
        "deadlines_ahead": len(future),
        "next_due": min((r["due"] for r in future), default=None).isoformat() if future else None,
    }


def build_report(path, as_of=None):
    doc = load_snapshot(path)
    rows, rejected = classify(doc)
    as_of = as_of or dt.date.today()
    by_reason = {}
    for r in rejected:
        by_reason[r["reason"]] = by_reason.get(r["reason"], 0) + 1
    report = {
        "tool": {"name": "avadhi", "version": VERSION},
        "catalog": {
            "version": doc.get("catalogVersion"),
            "released": doc.get("dateReleased"),
            "count": doc.get("count"),
            "entries_read": len(rows),
            "entries_seen": len(rows) + len(rejected),
            "rejected": len(rejected),
            "rejected_by_reason": by_reason,
        },
        "snapshot": {
            "file": os.path.basename(path),
            "sha256": sha256_file(path),
            "bytes": os.path.getsize(path),
            "source": KEV_URL,
        },
        "window": {
            "distribution": window_distribution(rows),
            "regimes": regimes(rows),
            "median_days": median([r["window_days"] for r in rows]),
            "min_days": min((r["window_days"] for r in rows), default=None),
            "max_days": max((r["window_days"] for r in rows), default=None),
        },
        "monthly": monthly_regime(rows),
        "regimes_over_time": regime_runs(monthly_regime(rows)),
        "policy_changes": policy_changes(regime_runs(monthly_regime(rows))),
        "since_regime": since_current_regime(rows),
        "vendors": vendor_stats(rows),
        "vendors_total": len({r["vendor"] for r in rows}),
        "ransomware": ransomware_split(rows),
        "deadlines": deadline_status(rows, as_of),
        "years": {str(y): sum(1 for r in rows if r["added"].year == y) for y in sorted({r["added"].year for r in rows})},
    }
    report["engine"] = {
        "sha256": engine_sha256(rows, doc, as_of, len(rejected)),
        "as_of": as_of.isoformat(),
        "note": "sha256 of the canonical integer-only figures, so a second implementation can prove it computed the same numbers",
    }
    report["report_sha256"] = report_hash(report)
    return report


def engine_figures(rows, catalog, as_of=None, rejected=0):
    """The figures a second implementation has to reproduce.

    Integers only, on purpose: shares in millionths and medians in half-days, so
    a JavaScript engine and this one cannot disagree over how a float prints.
    The page hashes this structure and compares it with the hash stored in
    results/measurement.json, which is the check that the two engines are one.
    """
    total = len(rows) or 1
    dist = window_distribution(rows)
    med = median([r["window_days"] for r in rows])
    runs = regime_runs(monthly_regime(rows))
    changes = policy_changes(runs)
    since = since_current_regime(rows)
    rw = ransomware_split(rows)
    vend = vendor_stats(rows)
    return {
        "catalog": [catalog.get("catalogVersion") or catalog.get("version"), catalog.get("count"), len(rows), rejected or 0],
        "window": {
            "distribution": [[b["days"], b["count"], round(b["count"] * 1000000 / total)] for b in dist],
            "median_x2": int(round((med or 0) * 2)),
            # zero rather than null when there is nothing to measure: the browser
            # engine has no null, and the two have to agree on the hash
            "min": min((r["window_days"] for r in rows), default=0),
            "max": max((r["window_days"] for r in rows), default=0),
        },
        "regimes": [[r["days"], r["from_month"], r["to_month"], r["months"], r["entries"]] for r in runs],
        "changes": [[c["month"], c["from_days"], c["to_days"], c["entries"]] for c in changes],
        "since": {
            "from": since["from"],
            "entries": since["entries"],
            "by_days": [[d, n] for d, n in sorted(since["by_days"].items())],
            "three_day": since["three_day"],
            "fourteen_day": since["fourteen_day"],
            "twenty_one_day": since["twenty_one_day"],
        },
        "ransomware": {
            "known": rw["known"],
            "share_ppm": round(rw["known"] * 1000000 / total),
            "known_median_x2": int(round((rw["known_median_window"] or 0) * 2)),
            "other_median_x2": int(round((rw["other_median_window"] or 0) * 2)),
            "by_year": [[int(y), n] for y, n in sorted(rw["known_by_year"].items())],
        },
        "deadlines": [len([r for r in rows if r["due"] < (as_of or dt.date(2026, 12, 28))]),
                      len([r for r in rows if r["due"] >= (as_of or dt.date(2026, 12, 28))])],
        "vendors": [[v["vendor"], v["entries"], int(round((v["median_window"] or 0) * 2)), v["since_regime"], v["since_three_day"],
                     -1 if v["since_share_three_day"] is None else round(v["since_share_three_day"] * 1000000)] for v in vend],
    }


def engine_sha256(rows, catalog, as_of=None, rejected=0):
    canon = json.dumps(engine_figures(rows, catalog, as_of, rejected), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def report_hash(report):
    """A hash over the figures, so a replay can prove it recomputed them."""
    # The hash covers the figures only: the measurement block records how they
    # were produced, so including it would make a replay of the same data
    # disagree with the stored report. CI caught exactly that.
    body = {k: v for k, v in report.items() if k not in ("report_sha256", "measurement")}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


# ---------------------------------------------------------------------------
# MISP export: a vulnerability attribute per entry, tagged by window length
# ---------------------------------------------------------------------------

MISP_ATTR_TYPES = {"vulnerability", "text"}


def to_misp(report, rows=None, limit=50):
    import uuid as _uuid

    attrs = []
    dist = report["window"]["distribution"][:3]
    for bucket in dist:
        attrs.append({
            "uuid": str(_uuid.uuid4()),
            "category": "Vulnerability",
            "type": "text",
            "value": f"KEV window {bucket['days']} days on {bucket['count']} entries",
            "to_ids": False,
            "comment": f"avadhi, catalog {report['catalog']['version']}",
            "Tag": [{"name": "tlp:white"}, {"name": f"avadhi:window-{bucket['days']}d"}],
        })
    if rows:
        for r in rows[:limit]:
            attrs.append({
                "uuid": str(_uuid.uuid4()),
                "category": "Vulnerability",
                "type": "vulnerability",
                "value": r["cve"],
                "to_ids": False,
                "comment": f"{r['vendor']} {r['product']}, added {r['added'].isoformat()}, due {r['due'].isoformat()} ({r['window_days']} days)",
                "Tag": [{"name": "kev"}, {"name": f"avadhi:window-{r['window_days']}d"}],
            })
    return {
        "Event": {
            "uuid": str(_uuid.uuid4()),
            "info": f"avadhi KEV patch windows, catalog {report['catalog']['version']}",
            "distribution": "0",
            "threat_level_id": "3",
            "analysis": "2",
            "Attribute": attrs,
            "Tag": [{"name": "tlp:white"}, {"name": "avadhi"}],
        }
    }


def verify_misp(event):
    checks = []
    ev = (event or {}).get("Event") or {}
    attrs = ev.get("Attribute") or []
    checks.append(("event has uuid", bool(ev.get("uuid"))))
    checks.append(("event has info", bool(ev.get("info"))))
    checks.append(("attributes present", len(attrs) > 0))
    checks.append(("every attribute has a uuid", all(a.get("uuid") for a in attrs)))
    checks.append(("types are MISP types", all(a.get("type") in MISP_ATTR_TYPES for a in attrs)))
    checks.append(("values are non-empty", all(str(a.get("value", "")).strip() for a in attrs)))
    cves = [a["value"] for a in attrs if a.get("type") == "vulnerability"]
    checks.append(("CVE ids look like CVE ids", all(v.startswith("CVE-") and v.count("-") == 2 for v in cves)))
    checks.append(("every attribute carries a tag", all(a.get("Tag") for a in attrs)))
    return checks


# ---------------------------------------------------------------------------
# Text rendering
# ---------------------------------------------------------------------------


def render_report(report, stream=sys.stdout):
    c = report["catalog"]
    w = report["window"]
    stream.write(f"\navadhi {VERSION} - KEV patch windows\n")
    stream.write(f"catalog {c['version']} released {c['released']}, {c['entries_read']} entries\n")
    stream.write(f"snapshot {report['snapshot']['file']} sha256 {report['snapshot']['sha256'][:16]}...\n\n")
    stream.write("window length (due date minus the day it was added)\n")
    total = c["entries_read"] or 1
    for bucket in w["distribution"][:6]:
        bar = "#" * max(1, round(bucket["share"] * 60))
        stream.write(f"  {bucket['days']:>4} days  {bucket['count']:>5}  {bucket['share'] * 100:5.1f}%  {bar}\n")
    stream.write(f"\n  median {w['median_days']} days, range {w['min_days']} to {w['max_days']}\n")
    stream.write("\nregimes (window lengths used by 100 or more entries, dated)\n")
    for r in w["regimes"]:
        stream.write(f"  {r['days']:>4} days  {r['entries']:>5} entries  {r['first_added']} to {r['last_added']}\n")
    d = report["deadlines"]
    stream.write(f"\ndeadlines as of {d['as_of']}: {d['deadlines_passed']} passed, {d['deadlines_ahead']} ahead\n")
    rs = report["ransomware"]
    stream.write(f"ransomware-linked: {rs['known']} ({rs['known_share'] * 100:.1f}%), median window {rs['known_median_window']} days\n")
    stream.write(f"vendors: {report['vendors_total']}, {len(report['vendors'])} with at least 10 entries\n")
    stream.write(f"report sha256 {report['report_sha256']}\n")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="avadhi", description="Read the KEV catalog as a record of patch deadlines.")
    ap.add_argument("--version", action="version", version=f"avadhi {VERSION}")
    sub = ap.add_subparsers(dest="command")

    default_snapshot = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "kev-2026.12.23.json")

    r = sub.add_parser("report", help="the full measurement")
    r.add_argument("--snapshot", default=default_snapshot)
    r.add_argument("--as-of", default=None)
    r.add_argument("--json", action="store_true")
    r.add_argument("--out", default=None)

    w = sub.add_parser("windows", help="the window distribution")
    w.add_argument("--snapshot", default=default_snapshot)

    v = sub.add_parser("vendors", help="per-vendor windows")
    v.add_argument("--snapshot", default=default_snapshot)
    v.add_argument("--min-entries", type=int, default=10)
    v.add_argument("--limit", type=int, default=15)

    m = sub.add_parser("misp", help="export the report as a MISP event and read it back")
    m.add_argument("--report", default="results/measurement.json")
    m.add_argument("--out", default="results/misp-event.json")
    m.add_argument("--summary", default=None)
    m.add_argument("--limit", type=int, default=50)

    p = sub.add_parser("replay", help="recompute the figures from the pinned snapshot and compare")
    p.add_argument("--report", default="results/measurement.json")
    p.add_argument("--snapshot", default=default_snapshot)

    s = sub.add_parser("selftest", help="check the arithmetic on synthetic entries")

    args = ap.parse_args(argv)
    if not getattr(args, "command", None):
        ap.print_help()
        return 2
    return globals()[f"cmd_{args.command}"](args)


def cmd_report(args):
    as_of = parse_date(args.as_of) if args.as_of else None
    report = build_report(args.snapshot, as_of)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
            fh.write("\n")
    if args.json:
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        render_report(report)
    return 0


def cmd_windows(args):
    report = build_report(args.snapshot)
    for bucket in report["window"]["distribution"]:
        print(f"{bucket['days']:>4} days  {bucket['count']:>5}  {bucket['share'] * 100:5.1f}%")
    print(f"median {report['window']['median_days']} days")
    return 0


def cmd_vendors(args):
    report = build_report(args.snapshot)
    rows = [v for v in report["vendors"] if v["entries"] >= args.min_entries][: args.limit]
    for v in rows:
        print(f"{v['vendor']:<24} {v['entries']:>4} entries  median {v['median_window']} days  ransomware {v['ransomware']}")
    print(f"{len(rows)} shown, {report['vendors_total']} vendors in the catalog")
    return 0


def cmd_misp(args):
    with open(args.report, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    doc = load_snapshot(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "kev-2026.12.23.json"))
    rows = entries(doc)
    event = to_misp(report, rows, args.limit)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(event, fh, indent=2)
        fh.write("\n")
    back = json.load(open(args.out, encoding="utf-8"))
    checks = verify_misp(back)
    passed = sum(1 for _, ok in checks if ok)
    attrs = back["Event"]["Attribute"]
    summary = {
        "event_info": back["Event"]["info"],
        "attributes": len(attrs),
        "attributes_by_type": {t: sum(1 for a in attrs if a["type"] == t) for t in sorted({a["type"] for a in attrs})},
        "checks": [{"check": name, "ok": ok} for name, ok in checks],
        "checks_passed": passed,
        "checks_total": len(checks),
    }
    if args.summary:
        with open(args.summary, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
            fh.write("\n")
    for name, ok in checks:
        print(("ok   " if ok else "FAIL ") + name)
    print(f"{passed}/{len(checks)} checks, {len(attrs)} attributes")
    return 0 if passed == len(checks) else 1


def cmd_replay(args):
    with open(args.report, "r", encoding="utf-8") as fh:
        stored = json.load(fh)
    fresh = build_report(args.snapshot, parse_date(stored["deadlines"]["as_of"]))
    same_snapshot = fresh["snapshot"]["sha256"] == stored["snapshot"]["sha256"]
    same_report = fresh["report_sha256"] == stored["report_sha256"]
    print(f"snapshot sha256 {'matches' if same_snapshot else 'DIFFERS'}: {fresh['snapshot']['sha256'][:16]}...")
    print(f"report sha256   {'matches' if same_report else 'DIFFERS'}: {fresh['report_sha256'][:16]}...")
    print(f"entries read    {fresh['catalog']['entries_read']}")
    if not same_snapshot:
        print("the snapshot on disk is not the one the report was built from", file=sys.stderr)
    return 0 if (same_snapshot and same_report) else 1


SELFTEST_CASES = [
    # (added, due, expected window)
    ("2021-11-03", "2021-11-17", 14),
    ("2022-04-01", "2022-04-22", 21),
    ("2023-03-07", "2023-03-10", 3),
    ("2021-12-10", "2022-06-09", 181),
]


def cmd_selftest(args):
    failures = 0
    for added, due, want in SELFTEST_CASES:
        got = (parse_date(due) - parse_date(added)).days
        ok = got == want
        failures += 0 if ok else 1
        print(("ok   " if ok else "FAIL ") + f"{added} -> {due} = {got} days" + ("" if ok else f" (wanted {want})"))
    med = median([3, 14, 21, 181])
    ok = med == 17.5
    failures += 0 if ok else 1
    print(("ok   " if ok else "FAIL ") + f"median of 3, 14, 21, 181 = {med}")
    print(f"{len(SELFTEST_CASES) + 1 - failures}/{len(SELFTEST_CASES) + 1} cases pass")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
