![avadhi](docs/banner.svg)

# avadhi

**The KEV catalog read as deadlines, not as a list.**

1867 entries · 4 regimes · 3 dated changes · 2 engines that agree · 0 entries unaccounted for

[Use it now](https://samrudh2006.github.io/avadhi/workspace.html?run=pinned) · [The page](https://samrudh2006.github.io/avadhi/) · [FACTS](FACTS.md)

---

## About

CISA's Known Exploited Vulnerabilities catalog is usually read as a list: these CVEs are being exploited, patch them.
Every entry also carries the day it was added and the day it is due, and the gap between those two dates is the window
CISA granted. Read all 1867 entries that way and the catalog stops being a feed and becomes a record of policy.

avadhi computes that window for every entry, groups the entries by the window they were given, and dates the months
where the dominant window moved:

| window | entries | when it was the dominant length |
| --- | --- | --- |
| 181 days | 383 | 2021-11 to 2022-02 |
| 21 days | 1,146 | 2022-03 to 2026-02 |
| 14 days | 78 | 2026-03 to 2026-05 |
| 3 days | 260 | 2026-06 to 2026-12 |

Since June 2026 no entry has been given twenty-one days: 204 got three days and 56 got fourteen. That is the finding,
and it is checkable against the file, not against a blog post.

## Use it now

| where | what it does |
| --- | --- |
| [workspace](https://samrudh2006.github.io/avadhi/workspace.html?run=pinned) | opens with the pinned catalog already computed. Drop your own KEV-format file, paste one, or pick a preset; every run is kept in a strip you can click back through |
| [the page](https://samrudh2006.github.io/avadhi/) | the argument: the four mechanisms, the measurement, the regimes, the vendor table, and both engines' hashes printed side by side |
| [FACTS](FACTS.md) | every number with the command that reproduces it |

Nothing is uploaded. The file is read with `FileReader` and the arithmetic runs in the page.

## Screenshots

![the landing page](docs/landing.png)

*The landing page: the headline, the four regimes with the entries behind each, and the one call to action.*

![the workspace](docs/workspace.png)

*The workspace after "Use now": 1,867 entries, median 21 days, every window length in the catalog, the regimes, and
the fingerprint of that computation. Runs stay in the strip at the bottom.*

## How it works

```
                    data/kev-2026.12.23.json  (2,012,516 bytes, sha256 a3f9e353…)
                                   |
              +--------------------+--------------------+
              |                                         |
        avadhi.py                                  engine.js
   windows, regimes, replay,                 the same arithmetic for
   vendor stats, MISP export                  the browser, integers only
              |                                         |
        results/measurement.json  --------------------  hashed and compared
              |                                         |
     index.html + app.js                        workspace.html + workspace.js
```

- **`avadhi.py`** is the tool: it reads a catalog, computes the window for every entry, collapses the months into
  regimes, dates the moves, exports MISP, and can replay the whole report from a pinned file with no network.
- **`engine.js`** is the same arithmetic written a second time for the browser. Shares are held in millionths and
  medians in half-days, so the two implementations cannot disagree over how a float prints. Both hash the canonical
  figures; the page prints the two hashes whether they match or not, and `engine_check.py` fails CI when they drift.
- **`measure.py`** builds the report twice, compares the two hashes, exports MISP and reads it back, and writes
  `results/measurement.json`, which is the only source the page renders from.
- **`audit.py`** times the engine at 1,867, 10,000 and 50,000 entries in both implementations, and runs thirteen
  deliberately broken catalogs through both to prove the accounting rule: seen = measured + refused. Two real defects
  came out of it, both fixed and written up in FACTS.
- **`tools/stamp.py`** puts each asset's own hash in its URL, so a deploy cannot serve new HTML with a cached old
  script. That failure happened once here and is written up in FACTS.

## Commands

```bash
git clone https://github.com/Samrudh2006/avadhi && cd avadhi

python3 avadhi.py report                     # the full measurement
python3 avadhi.py windows                    # just the window distribution
python3 avadhi.py vendors --min-entries 10   # per-vendor windows since 2026-06
python3 avadhi.py replay                     # recompute from the pinned file, compare hashes
python3 avadhi.py misp                       # export to MISP and read it back
python3 avadhi.py selftest                   # the date arithmetic, offline
python3 engine_check.py                      # Python vs browser engine
python3 measure.py                           # regenerate results/
python3 audit.py --check                     # scale timings and thirteen broken catalogs
python3 tools/stamp.py                       # restamp the page assets
```

Standard library only, Python 3.9+. The catalog is a public file: no key, no account, no service to pay for.

## Measured

Every figure below comes from `results/measurement.json`, produced by `measure.py` against the catalog published
2026-12-23 (2,012,516 bytes, sha256 `a3f9e35384b410faf0a31248ec922163be10495022af76ba2086c2890a20ca4b`).

| number | value | method |
| --- | --- | --- |
| entries read | 1,867 | every entry in the catalog, none skipped; the parser also reports entries it refuses, so the count cannot hide one |
| median window | 21 days | `dueDate - dateAdded`, median over all entries |
| window 21 / 14 / 181 / 3 days | 1,025 / 305 / 238 / 230 | count per window length |
| regimes | 4, three moves | dominant window per month, runs of two months or more, single-month blips absorbed |
| entries since 2026-06 | 260 (204 at 3 days, 56 at 14, 0 at 21) | entries whose date added is on or after 2026-06-01 |
| deadlines passed | 1,861 of 1,867 as of 2026-12-28 | due date before the run date |
| ransomware-linked | 366 (19.6%), median window 21 | the catalog's own `knownRansomwareCampaignUse` flag |
| vendors | 312, 29 with ten or more entries | distinct `vendorProject` |
| MISP export | 53 attributes, 8/8 read-back checks | export written, parsed back, checked structurally |
| report determinism | 2 builds, same hash | `measure.py` builds twice and compares |
| engine agreement | Python and browser, same hash | `engine_check.py`, and printed on the page |

## Tests

| check | what it proves | result |
| --- | --- | --- |
| `avadhi.py selftest` | date arithmetic and the median, on known inputs | 5/5 |
| `avadhi.py replay` | the report recomputes from the pinned file | snapshot and report hashes match |
| `engine_check.py` | the browser engine computes the same figures as the Python | same sha256 |
| `measure.py` | two builds agree; MISP export parses back | identical; 8/8 |
| `tools/stamp.py --check` | the pages carry the current asset hashes | current |

CI runs five of those steps on Python 3.9 and 3.12 (`.github/workflows/ci.yml`). The engine check needs node, which
the runner has; if node is missing the check exits 2 rather than passing quietly.

## Limits, stated rather than buried

- **`dueDate - dateAdded` is the deadline CISA published**, not the time an organisation actually had. An entry can be
  added months after a vulnerability became public, and the catalog does not record when exploitation began.
- **A regime is a change in the file, not a CISA announcement.** The tool dates where the dominant window moved. It
  cannot tell you when or whether CISA said so.
- **The CISA feed cannot be fetched by a browser.** It is served without an `Access-Control-Allow-Origin` header, which
  was tested rather than assumed. The workspace takes a file or a paste and says why.
- **Sigma is not emitted.** A catalog of deadlines produces no log line for a rule to match.

## What next

- The landing page still uses the old dark card layout while the workspace uses paper and ink. They should share one
  theme, and that theme should not be the one the other cyber tools use.
- A per-vendor view of the current regime only (three-day share since 2026-06), as a table with the counts behind each
  percentage rather than a chart.
- Watch mode: keep the last two catalog snapshots in `data/` and report what changed between them, entry by entry.
- The deadline arithmetic on other feeds with a published due date, if one exists, to test whether the regime idea
  generalises or is specific to KEV.

## Licence

MIT. See [LICENSE](LICENSE). Catalog data: CISA, public domain.
