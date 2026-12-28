# avadhi

How much time CISA actually gives you, read out of the KEV catalog as a record of
deadlines rather than a list.

Every entry in the Known Exploited Vulnerabilities catalog carries the day it was
added and the day it is due. The difference between them is the window CISA
granted. Read all 1867 entries that way and the catalog becomes a dated history of
policy: about six months when it started, twenty-one days for four years, fourteen
days for a quarter, and three days since June 2026.

Standard library only. Python 3.9+. The catalog is a public JSON file, no key and
no account.

## What it does not share with a KEV dashboard

- **It measures the deadline, not the list.** Dashboards tell you what is on the
  catalog and how many. avadhi computes `dueDate - dateAdded` for every entry, so
  the catalog answers a question about CISA's policy instead of about the CVE feed.
- **Every figure names the bytes it came from.** The report carries the snapshot's
  sha256, its byte size and the catalog version, and `avadhi replay` rebuilds the
  whole report from that file with no network and compares the hash. A number here
  can be checked instead of believed.
- **The vendor question is asked of the current window, not the average.** A median
  over four years of policy hides the change; the table reports each vendor's
  entries since June 2026 and how many of those got three days, which is where the
  differences actually are.
- **The regimes are dated, and noise is absorbed.** A month whose dominant window
  differs from both neighbours is treated as noise, so only a move that stuck is
  reported as a change. That is how 182-day and 181-day entries in 2021 do not turn
  into a fake policy change.

## Install

```
git clone https://github.com/Samrudh2006/avadhi
cd avadhi
python3 avadhi.py --version
```

## Use

```
# the whole measurement
python3 avadhi.py report

# just the window distribution
python3 avadhi.py windows

# per-vendor windows, ten entries or more
python3 avadhi.py vendors --min-entries 10

# recompute every figure from the pinned snapshot and compare
python3 avadhi.py replay

# MISP export, read back
python3 avadhi.py misp
```

Output starts like this:

```
$ python3 avadhi.py report

avadhi 1.0.0 - KEV patch windows
catalog 2026.12.23 released 2026-12-23T17:48:01.4745Z, 1867 entries
snapshot kev-2026.12.23.json sha256 a3f9e35384b410fa...

window length (due date minus the day it was added)
    21 days   1025   54.9%  #################################
    14 days    305   16.3%  ##########
   181 days    238   12.7%  ########
     3 days    230   12.3%  #######
```

`--snapshot` takes any other copy of the catalog, so the same tool works on
tomorrow's file and on an archived one.

## Two engines, one set of numbers

The page does not display stored figures. It runs the same arithmetic in the browser
(`engine.js`) from the catalog file and prints its canonical hash next to the hash
`avadhi.py` wrote when the report was built. Both are on the page whether they agree
or not, and `python3 engine_check.py` runs the same comparison in CI. The figures are
integers only (shares in millionths, medians in half-days) so the two cannot fall out
over how a float prints.

A second input ships with the tool, `data/kev-2026-only.json`, cut from the pinned
catalog by `data/make-extract.py`. Loading it on the page gives 383 entries and a
median of 3 days against 1867 and 21, which is the proof that the numbers are computed.

## Measured

From `measure.py` against the catalog published 2026-12-23 (2,012,516 bytes,
sha256 `a3f9e35384b410faf0a31248ec922163be10495022af76ba2086c2890a20ca4b`):

- 1867 entries; windows of 21 days on 1025 (54.9%), 14 on 305, 181 on 238, 3 on 230
- median window 21 days, range 1 to 184
- four regimes, three dated changes: 181 days 2021-11 to 2022-02, 21 days 2022-03 to
  2026-02, 14 days 2026-03 to 2026-05, 3 days 2026-06 to 2026-12
- 1861 of 1867 deadlines have passed as of 2026-12-28; six are ahead, the next on
  2026-12-30
- 366 entries (19.6%) are flagged as used in ransomware campaigns, and their median
  window is 21 days, the same as everything else
- 312 vendors; 29 have ten or more entries, and Microsoft alone has 396
- since the three-day regime began in June 2026: 260 entries, 204 at 3 days and 56 at
  14, none at 21; of the 21 large vendors active in that period only SolarWinds got
  no three-day window, and Google took 14 days on 6 of its 7
- the report built twice produces the same hash; the MISP export carries 53
  attributes and passes 8 of 8 read-back checks

The same numbers with the commands that reproduce them are in [FACTS.md](FACTS.md).

## A caveat worth knowing before quoting a window

`dueDate - dateAdded` is the deadline CISA published, not the time an organisation
actually had. An entry can be added months after a vulnerability became public, and
the catalog does not record when exploitation started. A short window here means
CISA gave little time from the day it acted, which is not the same as the exposure
having been short.

## Your own catalog

The page accepts a KEV-format JSON file by drop or paste and runs the engine on it in
the browser, with no upload. A browser cannot fetch the CISA feed directly (the feed
carries no CORS header), so the page says that plainly and points at the file route
rather than offering a button that fails quietly.

## Interop

The report exports to a MISP event: one `text` attribute per top window length and
one `vulnerability` attribute per CVE, each tagged `avadhi:window-<n>d` so an
analyst can pivot by the deadline an entry carried. The export is parsed back and
structurally checked before its count is published.

Sigma is not emitted. A catalog of deadlines produces no log line for a rule to
match, so a Sigma rule here would be a claim the tool cannot support.

## Layout

```
avadhi.py      the tool: window arithmetic, regimes, replay, MISP export
engine.js      the same arithmetic for the browser, hashed and compared with the Python
engine_check.py runs that comparison on the command line, for CI
data/make-extract.py  cuts the 2026-only extract the page uses as a second input
measure.py     the measurement behind the published numbers
data/          the pinned catalog snapshot (kev-2026.12.23.json)
results/       measurement.json, misp-event.json, misp.json (the page reads these)
index.html     the page
app.js         renders every figure from results/
FACTS.md       the numbers with reproducing commands
```

## Licence

MIT. See [LICENSE](LICENSE).
