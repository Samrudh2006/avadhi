# FACTS

Every number on the page, with the command that reproduces it. The snapshot is the
KEV catalog published 2026-12-23, saved at `data/kev-2026.12.23.json`, 2,012,516
bytes, sha256 `a3f9e35384b410faf0a31248ec922163be10495022af76ba2086c2890a20ca4b`.

## The catalog

1867 entries, catalog version 2026.12.23, released 2026-12-23T17:48:01.4745Z.

```
python3 avadhi.py report
jq '.catalog, .snapshot' results/measurement.json
```

## The window

Due date minus the day the entry was added, for every entry.

| window | entries | share |
| --- | --- | --- |
| 21 days | 1025 | 54.9% |
| 14 days | 305 | 16.3% |
| 181 days | 238 | 12.7% |
| 3 days | 230 | 12.3% |
| 7 days | 20 | 1.1% |
| 182 days | 11 | 0.6% |

Median 21 days, range 1 to 184.

```
python3 avadhi.py windows
jq '.window.distribution, .window.median_days' results/measurement.json
```

## The regimes, dated

The dominant window per month of additions, collapsed into runs of two months or
more, with a single month that differs from both neighbours absorbed as noise.

| window | from | to | months | entries |
| --- | --- | --- | --- | --- |
| 181 days | 2021-11 | 2022-02 | 4 | 383 |
| 21 days | 2022-03 | 2026-02 | 48 | 1146 |
| 14 days | 2026-03 | 2026-05 | 3 | 78 |
| 3 days | 2026-06 | 2026-12 | 7 | 260 |

Three changes: 2022-03 from 181 to 21 days, 2026-03 from 21 to 14, 2026-06 from 14
to 3.

```
jq '.regimes_over_time, .policy_changes' results/measurement.json
```

What the file says is when the window changed, not why. avadhi reports a change in
the catalog, not a CISA announcement, and the two are not the same thing: an
announcement could have come months before the entries show it.

The noise rule matters: 2021-12 was dominated by 182-day entries and 2022-01 by
181-day entries. Without the smoothing that pair would read as a policy change that
never happened.

```
jq '.monthly[] | select(.month >= "2021-11" and .month <= "2022-04")' results/measurement.json
```

## Since the three-day regime began

From 2026-06-01, the month the three-day window became dominant: 260 entries, 204
at 3 days, 56 at 14 days, none at 21. So the current window is either 3 or 14 days,
never 21, and three days is the majority rather than the rule for every entry.

```
jq '.since_regime' results/measurement.json
```

## Deadlines

As of 2026-12-28: 1861 deadlines passed, 6 ahead, the next on 2026-12-30. The
catalog is a history of windows, not a live countdown.

```
jq '.deadlines' results/measurement.json
```

## Ransomware-linked entries

366 of 1867 (19.6%) are flagged as used in known ransomware campaigns. Their median
window is 21 days; everything else is also 21 days.

```
jq '.ransomware' results/measurement.json
```

By year added: 2021 84, 2022 132, 2023 44, 2024 44, 2025 32, 2026 30.

## Vendors

312 vendors in the catalog, 29 with ten or more entries. Microsoft 396, Cisco 106,
Apple 99, Adobe 84, Google 78, Oracle 46. Overall medians are mostly 21 days and say
little, because they average four years of policy together.

The window that matters now is the one since 2026-06. Of the 29 vendors with ten or
more entries, 21 added something after that date and 8 added nothing:

| vendor | entries since 2026-06 | at 3 days | share |
| --- | --- | --- | --- |
| Microsoft | 19 | 14 | 73.7% |
| Cisco | 16 | 13 | 81.3% |
| Mitel | 13 | 12 | 92.3% |
| Linux | 8 | 8 | 100% |
| Fortinet | 8 | 7 | 87.5% |
| Google | 7 | 1 | 14.3% |
| Apple | 6 | 4 | 66.7% |
| Oracle | 4 | 4 | 100% |

Of those 21 vendors, exactly one added something since June and got no three-day
window at all: SolarWinds. The other 8 of the 29 added nothing in that period.
Google is the clearest case of a large vendor still receiving 14 days: 6 of its 7
entries since June carry the longer window.

Every figure above comes from `results/measurement.json`, whose vendor list is
limited to vendors with ten or more entries. A count over the remaining 283 vendors
would not be traceable to that file, so it is not stated.

```
python3 avadhi.py vendors --min-entries 10
jq '[.vendors[] | select(.since_regime > 0)] | length' results/measurement.json
jq '[.vendors[] | select(.since_regime > 0 and .since_three_day == 0)]' results/measurement.json
jq '.vendors[] | select(.vendor == "Google")' results/measurement.json
```

## The two engines

Every figure is computed twice: once by `avadhi.py` when the report is built, and
once by `engine.js` in the browser when the page loads. Both write the figures as
integers only (shares in millionths, medians in half-days) and hash the canonical
form, so a float printing differently cannot make them disagree.

Both hashes are printed on the page, pass or fail. The current pair:

The two hashes are not typed here. The page prints them at load and
`results/measurement.json` carries the value they must equal, so there is one copy of
the number and it is the generated one:

```
python3 engine_check.py                 # prints both, and fails when they differ
jq -r '.engine.sha256' results/measurement.json
```

```
python3 engine_check.py          # the same comparison from the command line
jq '.engine' results/measurement.json
```

That check earned its place immediately: the first run of it printed two different
hashes, because the Python read the catalog version from a key the file does not
use and hashed `null` where the browser hashed `"2026.12.23"`. One field, and the
whole page would have been quietly claiming agreement it did not have.

## A second input

`data/kev-2026-only.json` is a real second input, cut from the pinned catalog by
`data/make-extract.py`: every entry whose date added falls in 2026 (383 of 1867),
nothing else changed. The page runs the engine on it and shows both results side by
side, so the numbers are demonstrably computed rather than stored:

| figure | pinned catalog | 2026-only extract |
| --- | --- | --- |
| entries | 1867 | 383 |
| median window | 21 days | 3 days |
| regimes | 4 | 3 |
| fingerprint | from `.engine.sha256` | from the extract's own run |

```
python3 data/make-extract.py
python3 avadhi.py report --snapshot data/kev-2026-only.json
```

## Under load

`audit.py` times the engine on the pinned catalog and on copies of it grown to
10,000 and 50,000 entries, in both engines, median of five runs. The document is
parsed before the clock starts, so the number is the analysis and not the JSON
parse.

| entries | document | python | browser | browser runs, ms |
| --- | --- | --- | --- | --- |
| 1,867 | 1.6 MB | 3.24 ms | 4.34 ms | 8.77, 10.90, 4.34, 2.80, 2.51 |
| 10,000 | 8.6 MB | 18.01 ms | 14.17 ms | 39.45, 14.17, 14.42, 13.10, 13.35 |
| 50,000 | 41.9 MB | 107.71 ms | 79.61 ms | 122.13, 77.87, 81.77, 77.36, 79.61 |

The first browser run of each size is slower than the rest: that is the JIT
warming up on a code path it has not run yet, which is why the table prints every
run and not only the median. On the real catalog the whole computation is under
5 ms, which is why the workspace can time it in the page and print "under 1 ms"
when the clock cannot resolve it.

```
python3 audit.py
jq '.rows' results/bench.json
```

## Under abuse

A catalog is an outside file, so the parser's job is accounting: every entry in
the document is either measured or refused with a reason, and seen = measured +
refused in every case. Thirteen deliberately broken catalogs, run through both
engines:

| case | in file | measured | refused | accounted | both engines |
| --- | --- | --- | --- | --- | --- |
| clean | 3 | 3 | 0 | yes | yes |
| missing due date | 3 | 2 | 1 | yes | yes |
| due before added | 1 | 0 | 1 | yes | yes |
| duplicate cveID | 2 | 1 | 1 | yes | yes |
| date not ISO | 1 | 0 | 1 | yes | yes |
| entry is a string | 2 | 1 | 1 | yes | yes |
| entry is null | 2 | 1 | 1 | yes | yes |
| missing cveID | 2 | 1 | 1 | yes | yes |
| declared count lies (says 99999) | 2 | 2 | 0 | yes | yes |
| empty catalog | 0 | 0 | 0 | yes | yes |
| no list at all | none | refused | - | n/a | yes |
| long strings (200 KB vendor) | 1 | 1 | 0 | yes | yes |
| non-ASCII vendor | 1 | 1 | 0 | yes | yes |

Two defects came out of this, both fixed the same day rather than described:

1. **One bad entry aborted the whole run.** `entries()` read `v["dateAdded"]`
   directly, so a single entry without a due date raised `KeyError` and a 1,867
   entry catalog produced nothing. It now refuses that entry, counts it, and
   measures the rest.
2. **The browser engine counted garbage as data.** It took
   `String(v.dateAdded).slice(0, 10)`, so a missing date became the string
   "undefined", `Date.parse` returned NaN, and the row entered the distribution
   with a NaN window. It now refuses the same entries the Python refuses, with the
   same stated reason, and the audit fails when the two counts differ.

The page's own-catalog box reports how many entries it refused and why, so a
visitor who drops a broken file sees the count instead of a quietly smaller
answer.

```
python3 audit.py --check          # exits non-zero if any case fails to account
jq '.cases[] | {case, accounted, engines_agree}' results/hostile.json
```

## Asset stamps

Every script and stylesheet the page loads carries the first eight characters of its
own sha256 in the URL, written by `tools/stamp.py`. GitHub Pages caches by URL, and on
2026-12-28 the edge served a fixed index.html alongside a cached old app.js, so a
mixed-file test kept reproducing a bug that was already gone. A content hash in the
URL makes a new file a new fetch. CI runs `python3 tools/stamp.py --check` so a
forgotten stamp fails the build instead of hiding.

```
python3 tools/stamp.py
python3 tools/stamp.py --check
```

## Your own catalog

The page takes a KEV-format JSON file by drop or paste and computes the same figures
from it in the browser. Nothing is uploaded: the file is read with `FileReader` and
never leaves the page. The CISA feed cannot be fetched by a browser at all, because
it is served without an `Access-Control-Allow-Origin` header; the page says so and
gives the curl line instead of a button that would fail quietly.

```
curl -O https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
python3 avadhi.py report --snapshot known_exploited_vulnerabilities.json
```

## Determinism and replay

The report is built twice in `measure.py`; the two report hashes match. The report
hash covers every figure in the file, so a replay that recomputes them and gets a
different hash has found a change in the data or in the arithmetic.

```
python3 avadhi.py replay
jq '.measurement.determinism' results/measurement.json
```

The first CI run failed here, and the failure was real. `measure.py` stamps a
measurement block onto the report after the figures are built, the stored hash
covered that block, and so a replay of the same data recomputed a different hash.
The hash now covers the figures only. This is the one number in the tool that was
wrong when it was first published, and the check that caught it runs on every push.

## Interop

The MISP export carries 53 attributes (3 `text` for the top window lengths, 50
`vulnerability` for the largest CVEs by window) and passes 8 of 8 structural
read-back checks.

```
python3 avadhi.py misp
jq '.attributes, .checks_passed, .checks_total' results/misp.json
```

Sigma is not claimed. A deadline catalog produces no log line for a rule to match,
so there is nothing honest to emit.
