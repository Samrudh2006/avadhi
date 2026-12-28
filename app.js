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

  function getJSON(path) {
    return fetch(path, { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error(path + " " + r.status);
      return r.json();
    });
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
    var rows = m.vendors.slice(0, 14).map(function (v) {
      return "<tr><td class='id'>" + esc(v.vendor) + "</td><td class='num'>" + v.entries + "</td><td class='num'>" +
        v.median_window + "</td><td class='num'>" + v.ransomware + "</td><td>" + esc(v.first_added.slice(0, 7)) +
        " to " + esc(v.last_added.slice(0, 7)) + "</td></tr>";
    }).join("");
    document.getElementById("vendor-table").innerHTML =
      "<tr><th>Vendor</th><th class='num'>Entries</th><th class='num'>Median window</th><th class='num'>Ransomware</th><th>In the catalog</th></tr>" +
      rows + "<tr><td colspan='5' class='mech-note'>Showing the 14 largest of " + m.vendors.length +
      " vendors with ten or more entries, out of " + m.vendors_total + " in the catalog.</td></tr>";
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

  getJSON("results/measurement.json")
    .then(function (m) {
      renderStats(m);
      renderMechanisms(m);
      renderWindows(m);
      renderRegimes(m);
      renderVendors(m);
      renderRansomware(m);
      return getJSON("results/misp.json");
    })
    .then(renderMisp)
    .catch(function (err) {
      document.getElementById("stats").innerHTML =
        '<div class="stat"><div class="n">!</div><div class="l">could not load results: ' + esc(err.message) + "</div></div>";
    });
})();
