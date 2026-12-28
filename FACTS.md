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
Apple 99, Adobe 84, Google 78, Oracle 46. Microsoft, Apple, Adobe, Google, Oracle
and Apache all carry a median window of 21 days; Cisco's is 17.5 because it has a
mix of the 14-day and 21-day entries.

```
python3 avadhi.py vendors --min-entries 10
jq '.vendors[0:8], .vendors_total' results/measurement.json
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
