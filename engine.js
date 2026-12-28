/* avadhi's engine, shared by the page and the tests.
 * Pure functions over a KEV catalog document: no DOM, no fetch.
 */
"use strict";

// ---------------------------------------------------------------------
// The engine, in the browser. Same arithmetic as avadhi.py, on integers
// only (shares in millionths, medians in half-days), so the two cannot
// disagree over how a float prints. Its hash is compared with the one the
// Python wrote into results/measurement.json: that comparison is proof A.
// ---------------------------------------------------------------------

var REGIME_FROM = "2026-06-01";

function dayDiff(a, b) {
  return Math.round((Date.parse(b) - Date.parse(a)) / 86400000);
}

function medianX2(values) {
  var v = values.slice().sort(function (x, y) { return x - y; });
  if (!v.length) return 0;
  var mid = Math.floor(v.length / 2);
  return v.length % 2 ? 2 * v[mid] : v[mid - 1] + v[mid];
}

function countBy(list, key) {
  var out = {};
  list.forEach(function (item) { var k = key(item); out[k] = (out[k] || 0) + 1; });
  return out;
}

// A date field, or null when it is not an ISO day. Same rule as avadhi.iso_day:
// the two engines have to refuse the same entries or their hashes drift.
function isoDay(value) {
  if (typeof value !== "string") return null;
  var s = value.slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  return isNaN(Date.parse(s + "T00:00:00Z")) ? null : s;
}

// Every entry in the document, split into the ones this engine can measure and
// the ones it cannot, each with the reason. seen === rows + rejected, always: a
// catalog with one broken entry must not take the page down, and must not have
// that entry vanish from the count either.
function classifyCatalog(doc) {
  if (!doc || typeof doc !== "object" || !Array.isArray(doc.vulnerabilities)) {
    // same refusal, same words, as avadhi.classify: the audit compares the two
    throw new Error("catalog has no vulnerabilities list");
  }
  var list = doc.vulnerabilities;
  var rows = [], rejected = [], seen = {};
  list.forEach(function (v, index) {
    var cve = (v && typeof v === "object") ? v.cveID : null;
    var reason = null, added = null, due = null;
    if (!v || typeof v !== "object") reason = "entry is not an object";
    else if (typeof cve !== "string" || !cve.trim()) reason = "missing cveID";
    else {
      added = isoDay(v.dateAdded);
      due = isoDay(v.dueDate);
      if (!added) reason = "date field is not an ISO date";
      else if (!due) reason = "date field is not an ISO date";
      else if (Date.parse(due) < Date.parse(added)) reason = "due date is before the date added";
      else if (seen[cve]) reason = "duplicate cveID";
    }
    if (reason) {
      rejected.push({ index: index, cve: typeof cve === "string" ? cve : null, reason: reason });
      return;
    }
    seen[cve] = true;
    rows.push({
      vendor: typeof v.vendorProject === "string" ? v.vendorProject : "",
      added: added,
      due: due,
      days: dayDiff(added, due),
      ransomware: v.knownRansomwareCampaignUse === "Known"
    });
  });
  return { rows: rows, rejected: rejected, seen: list.length };
}

function rowsFromCatalog(doc) {
  return classifyCatalog(doc).rows;
}

function dominantByMonth(rows) {
  var byMonth = {};
  rows.forEach(function (r) {
    var m = r.added.slice(0, 7);
    (byMonth[m] = byMonth[m] || []).push(r.days);
  });
  return Object.keys(byMonth).sort().map(function (m) {
    var counts = countBy(byMonth[m], function (d) { return d; });
    var best = null;
    Object.keys(counts).forEach(function (d) {
      var cand = [counts[d], Number(d)];
      if (!best || cand[0] > best[0] || (cand[0] === best[0] && cand[1] > best[1])) { best = cand; }
    });
    return { month: m, entries: byMonth[m].length, days: best[1] };
  });
}

function regimeRuns(monthly) {
  var values = monthly.map(function (m) { return m.days; });
  var smooth = values.slice();
  for (var i = 1; i < values.length - 1; i++) {
    if (values[i] !== values[i - 1] && values[i] !== values[i + 1] && values[i - 1] === values[i + 1]) {
      smooth[i] = values[i - 1];
    }
  }
  var runs = [];
  monthly.forEach(function (m, idx) {
    var d = smooth[idx];
    if (runs.length && runs[runs.length - 1].days === d) {
      runs[runs.length - 1].to = m.month;
      runs[runs.length - 1].months += 1;
      runs[runs.length - 1].entries += m.entries;
    } else {
      runs.push({ days: d, from: m.month, to: m.month, months: 1, entries: m.entries });
    }
  });
  return runs.filter(function (r) { return r.months >= 2; });
}

function engineFigures(doc, asOf) {
  var split = classifyCatalog(doc);
  var rows = split.rows;
  var total = rows.length || 1;
  var counts = countBy(rows, function (r) { return r.days; });
  var dist = Object.keys(counts).map(function (d) {
    return [Number(d), counts[d], Math.round(counts[d] * 1000000 / total)];
  }).sort(function (a, b) { return b[1] - a[1] || a[0] - b[0]; });

  var runs = regimeRuns(dominantByMonth(rows));
  var changes = [];
  for (var i = 1; i < runs.length; i++) {
    changes.push([runs[i].from, runs[i - 1].days, runs[i].days, runs[i].entries]);
  }

  var recent = rows.filter(function (r) { return r.added >= REGIME_FROM; });
  var recentCounts = countBy(recent, function (r) { return r.days; });

  var known = rows.filter(function (r) { return r.ransomware; });
  var other = rows.filter(function (r) { return !r.ransomware; });
  var knownYears = countBy(known, function (r) { return r.added.slice(0, 4); });

  var byVendor = {};
  rows.forEach(function (r) { (byVendor[r.vendor] = byVendor[r.vendor] || []).push(r); });
  var vendors = Object.keys(byVendor).filter(function (v) { return byVendor[v].length >= 10; }).map(function (v) {
    var items = byVendor[v];
    var rec = items.filter(function (r) { return r.added >= REGIME_FROM; });
    var three = rec.filter(function (r) { return r.days === 3; }).length;
    return [v, items.length, medianX2(items.map(function (r) { return r.days; })), rec.length, three,
            rec.length ? Math.round(three * 1000000 / rec.length) : -1];
  }).sort(function (a, b) { return b[1] - a[1] || (a[0] < b[0] ? -1 : 1); });

  return {
    catalog: [doc.catalogVersion, doc.count, rows.length, split.rejected.length],
    window: {
      distribution: dist,
      median_x2: medianX2(rows.map(function (r) { return r.days; })),
      min: rows.length ? Math.min.apply(null, rows.map(function (r) { return r.days; })) : 0,
      max: rows.length ? Math.max.apply(null, rows.map(function (r) { return r.days; })) : 0
    },
    regimes: runs.map(function (r) { return [r.days, r.from, r.to, r.months, r.entries]; }),
    changes: changes,
    since: {
      from: REGIME_FROM,
      entries: recent.length,
      by_days: Object.keys(recentCounts).map(Number).sort(function (a, b) { return a - b; })
        .map(function (d) { return [d, recentCounts[d]]; }),
      three_day: recentCounts[3] || 0,
      fourteen_day: recentCounts[14] || 0,
      twenty_one_day: recentCounts[21] || 0
    },
    ransomware: {
      known: known.length,
      share_ppm: Math.round(known.length * 1000000 / total),
      known_median_x2: medianX2(known.map(function (r) { return r.days; })),
      other_median_x2: medianX2(other.map(function (r) { return r.days; })),
      by_year: Object.keys(knownYears).map(Number).sort(function (a, b) { return a - b; })
        .map(function (y) { return [y, knownYears[y]]; })
    },
    deadlines: [
      rows.filter(function (r) { return r.due < asOf; }).length,
      rows.filter(function (r) { return r.due >= asOf; }).length
    ],
    vendors: vendors
  };
}

function canonical(value) {
  if (Array.isArray(value)) {
    return "[" + value.map(canonical).join(",") + "]";
  }
  if (value && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(function (k) {
      return JSON.stringify(k) + ":" + canonical(value[k]);
    }).join(",") + "}";
  }
  return JSON.stringify(value);
}


if (typeof module !== "undefined" && module.exports) {
  module.exports = { engineFigures: engineFigures, canonical: canonical, rowsFromCatalog: rowsFromCatalog, classifyCatalog: classifyCatalog, medianX2: medianX2 };
}
