/* avadhi site: renders the mechanism cards, the measurement, the window
 * distribution, the regimes, the vendor table and the MISP read-back.
 * Every number comes from a file in results/. Nothing is hardcoded here. */
(function () {
  "use strict";

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function stat(n, label) {
    return '<div class="stat"><div class="n">' + n + '</div><div class="l">' + esc(label) + "</div></div>";
  }

  // The bytes this page was built against. Fetching through a query string made
  // from the expected hash means a fresh app.js always asks the CDN for a
  // different object, and the hash check proves the object it got is the one
  // that belongs to this build. On 2026-12-28 the edge served the previous
  // deploy's results for about a minute while the page was already new.
  var BUILD = "114f91e";
  var DATA_SHA256 = "c0f5980158310cb35bf81ed3b7b574ed94712f5416222fdbe49156f3b4791444";
  var MISP_SHA256 = "f146e1f37e83d2cd6686dcda1271fa5599cdf0502600c8a078f9885be9948d83";

  function sha256Hex(text) {
    var bytes = new TextEncoder().encode(text);
    return crypto.subtle.digest("SHA-256", bytes).then(function (buf) {
      return Array.prototype.map.call(new Uint8Array(buf), function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("");
    });
  }

  function getVerified(path, expected) {
    return fetch(path + "?v=" + expected.slice(0, 12), { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error(path + " " + r.status);
      return r.text();
    }).then(function (body) {
      return sha256Hex(body).then(function (actual) {
        return { body: JSON.parse(body), actual: actual, expected: expected, ok: actual === expected };
      });
    });
  }

  function renderProvenance(data, misp) {
    var el = document.getElementById("provenance");
    if (!el) { return; }
    var ok = data.ok && misp.ok;
    el.className = "provenance" + (ok ? "" : " provenance-bad");
    el.innerHTML =
      "<span>build <code>" + esc(BUILD) + "</code></span>" +
      "<span>data <code>" + esc(data.actual.slice(0, 16)) + "…</code> " +
      (data.ok ? "matches this build" : "does NOT match this build, the edge is serving older data") + "</span>" +
      "<span>misp <code>" + esc(misp.actual.slice(0, 16)) + "…</code> " + (misp.ok ? "matches" : "does NOT match") + "</span>" +
      "<span>report <code>" + esc(String(data.body.report_sha256 || "").slice(0, 16)) + "…</code></span>";
  }

  function renderStats(m) {
    var changes = m.policy_changes.length;
    var rw = m.ransomware;
    document.getElementById("stats").innerHTML = [
      stat(m.catalog.entries_read.toLocaleString(), "entries read from catalog " + m.catalog.version),
      stat(changes, "dated moves in the window since the catalog began"),
      stat(m.deadlines.deadlines_ahead, "deadlines still ahead as of " + m.deadlines.as_of),
      stat((rw.known_share * 100).toFixed(1) + "%", "flagged as used in ransomware (" + rw.known + " entries)"),
    ].join("");

    document.getElementById("method").innerHTML =
      "Catalog " + esc(m.catalog.version) + ", released " + esc(m.catalog.released) + ", " +
      m.snapshot.bytes.toLocaleString() + " bytes, sha256 <code>" + esc(m.snapshot.sha256.slice(0, 16)) +
      "…</code>. The report was built twice; the two report hashes " +
      (m.measurement.determinism.identical ? "match" : "DIFFER") + ". " +
      "Median window " + m.window.median_days + " days, range " + m.window.min_days + " to " + m.window.max_days +
      ". " + m.vendors_total + " vendors, " + m.vendors.length + " with at least ten entries.";
  }

  function renderRegimeStrip(m) {
    var runs = m.regimes_over_time.slice().sort(function (a, b) {
      return a.from_month < b.from_month ? -1 : 1; // oldest first reads as a sequence
    });
    var latest = runs.reduce(function (acc, r) { return r.to_month > acc ? r.to_month : acc; }, "");
    var chips = runs.map(function (r) {
      var current = r.to_month === latest;
      return '<div class="chip' + (current ? " chip-now" : "") + '">' +
        '<div class="chip-days">' + r.days + " days</div>" +
        '<div class="chip-entries">' + r.entries.toLocaleString() + " entries</div>" +
        '<div class="chip-when">' + esc(r.from_month) + " to " + esc(r.to_month) + "</div>" +
        (current ? '<div class="chip-tag">current</div>' : "") +
        "</div>";
    }).join("");
    document.getElementById("regime-strip").innerHTML =
      '<p class="strip-cap">The headline is a sequence, not a single rule. Each window, with the entries behind it:</p>' +
      '<div class="chips">' + chips + "</div>";
  }

  function renderMechanisms(m) {
    document.getElementById("mech-snapshot").innerHTML =
      "<p class='mech-eq'><code>" + esc(m.snapshot.sha256.slice(0, 24)) + "…</code></p>" +
      "<p class='mech-note'>" + esc(m.snapshot.file) + ", " + m.snapshot.bytes.toLocaleString() + " bytes, catalog " +
      esc(m.catalog.version) + ", " + m.catalog.entries_read + " entries. Source: <code>results/measurement.json</code>.</p>";

    var top = m.window.distribution.slice(0, 4);
    document.getElementById("mech-window").innerHTML =
      "<p class='reads'>" + top.map(function (b) {
        return "<span class='read'><b>" + b.count + "</b> at " + b.days + " days</span>";
      }).join("") + "</p>" +
      "<p class='mech-note'>" + (top.reduce(function (a, b) { return a + b.count; }, 0)) + " of " +
      m.catalog.entries_read + " entries sit in those four lengths. Source: <code>results/measurement.json</code>.</p>";

    document.getElementById("mech-regimes").innerHTML =
      "<table class='mini'><tr><th>Window</th><th>From</th><th>To</th><th>Months</th></tr>" +
      m.regimes_over_time.map(function (r) {
        return "<tr><td class='id'>" + r.days + " days</td><td>" + esc(r.from_month) + "</td><td>" + esc(r.to_month) +
          "</td><td class='num'>" + r.months + "</td></tr>";
      }).join("") + "</table>" +
      "<p class='mech-note'>Four runs, three changes. Source: <code>results/measurement.json</code>.</p>";

    var d = m.measurement.determinism;
    document.getElementById("mech-replay").innerHTML =
      "<p class='mech-eq'><code>python3 avadhi.py replay</code></p>" +
      "<p class='reads'><span class='read'><b>" + (d.identical ? "match" : "differ") + "</b> across two builds</span>" +
      "<span class='read'>report <b>" + esc(d.first_hash.slice(0, 10)) + "…</b></span></p>" +
      "<p class='mech-note'>The replay rebuilds the report from the pinned file with no network and compares the hash. " +
      "Source: <code>results/measurement.json</code>.</p>";
  }

  function renderWindows(m) {
    var dist = m.window.distribution.slice(0, 8);
    var max = Math.max.apply(null, dist.map(function (b) { return b.count; }));
    document.getElementById("windows").innerHTML = dist.map(function (b) {
      var w = Math.max(2, Math.round((b.count / max) * 100));
      return '<div class="bar-row"><div class="bar-label">' + b.days + 'd</div>' +
        '<div class="bar-track"><div class="bar-fill" style="width:' + w + '%"></div></div>' +
        '<div class="bar-num">' + b.count + "</div></div>";
    }).join("");
  }

  function renderRegimes(m) {
    var rows = m.regimes_over_time.map(function (r) {
      return "<tr><td class='id'>" + r.days + " days</td><td>" + esc(r.from_month) + " to " + esc(r.to_month) +
        "</td><td class='num'>" + r.months + "</td><td class='num'>" + r.entries + "</td></tr>";
    }).join("");
    var changes = m.policy_changes.map(function (c) {
      return "<tr><td class='id'>change</td><td>" + esc(c.month) + ": " + c.from_days + " days to " + c.to_days +
        " days</td><td class='num'></td><td class='num'>" + c.entries + "</td></tr>";
    }).join("");
    document.getElementById("regimes-table").innerHTML =
      "<tr><th>Window</th><th>When it was the dominant length</th><th class='num'>Months</th><th class='num'>Entries</th></tr>" +
      rows + changes;
  }

  function renderVendors(m) {
    var sorted = m.vendors.slice().sort(function (a, b) {
      if (b.since_three_day !== a.since_three_day) return b.since_three_day - a.since_three_day;
      return b.entries - a.entries;
    });
    var rows = sorted.slice(0, 16).map(function (v) {
      var share = v.since_share_three_day === null ? "-" : (v.since_share_three_day * 100).toFixed(1) + "%";
      return "<tr><td class='id'>" + esc(v.vendor) + "</td><td class='num'>" + v.entries + "</td><td class='num'>" +
        v.median_window + "</td><td class='num'>" + v.since_regime + "</td><td class='num'>" + v.since_three_day +
        "</td><td class='num'>" + share + "</td></tr>";
    }).join("");
    var none = m.vendors.filter(function (v) { return v.since_regime > 0 && v.since_three_day === 0; }).length;
    var quiet = m.vendors.filter(function (v) { return v.since_regime === 0; }).length;
    document.getElementById("vendor-table").innerHTML =
      "<tr><th>Vendor</th><th class='num'>Entries</th><th class='num'>Median window</th><th class='num'>Since " +
      esc(m.since_regime.from.slice(0, 7)) + "</th><th class='num'>Of those, 3 days</th><th class='num'>3-day share</th></tr>" +
      rows + "<tr><td colspan='6' class='mech-note'>Sorted by three-day entries since " + esc(m.since_regime.from.slice(0, 7)) +
      ". " + none + " of the " + m.vendors.length + " vendors with ten or more entries added something since then and got no " +
      "three-day window at all; " + quiet + " added nothing in that period. Out of " + m.vendors_total +
      " vendors in the catalog.</td></tr>";
  }

  function renderRansomware(m) {
    var r = m.ransomware;
    var years = Object.keys(r.known_by_year).map(function (y) {
      return y + ": " + r.known_by_year[y];
    }).join(", ");
    document.getElementById("ransomware").innerHTML =
      "<p class='mech-eq'>" + r.known + " of " + m.catalog.entries_read + " entries are flagged (" +
      (r.known_share * 100).toFixed(1) + "%).</p>" +
      "<p class='mech-note'>Median window for those entries: <b>" + r.known_median_window + " days</b>. For everything else: <b>" +
      r.other_median_window + " days</b>. By year added: " + esc(years) + ".</p>";
  }

  function renderMisp(misp) {
    var rows = misp.checks.map(function (c) {
      return "<tr><td class='id'>" + esc(c.check) + "</td><td class='num'>" + (c.ok ? "ok" : "fail") + "</td></tr>";
    }).join("");
    var types = Object.keys(misp.attributes_by_type).map(function (t) {
      return t + " " + misp.attributes_by_type[t];
    }).join(", ");
    document.getElementById("misp-table").innerHTML =
      "<tr><th>Read-back check</th><th class='num'>Result</th></tr>" +
      "<tr><td class='id'>attributes</td><td class='num'>" + misp.attributes + " (" + esc(types) + ")</td></tr>" +
      rows;
  }

  var loaded = {};

  getVerified("results/measurement.json", DATA_SHA256)
    .then(function (data) {
      var m = data.body;
      loaded.data = data;
      renderStats(m);
      renderRegimeStrip(m);
      renderMechanisms(m);
      renderWindows(m);
      renderRegimes(m);
      renderVendors(m);
      renderRansomware(m);
      return getVerified("results/misp.json", MISP_SHA256);
    })
    .then(function (misp) {
      loaded.misp = misp;
      renderMisp(misp.body);
      renderProvenance(loaded.data, misp);
    })
    .catch(function (err) {
      document.getElementById("stats").innerHTML =
        '<div class="stat"><div class="n">!</div><div class="l">could not load results: ' + esc(err.message) + "</div></div>";
    });
})();
