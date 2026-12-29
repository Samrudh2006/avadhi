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
  var DATA_SHA256 = "dc1c5247c76eec48506c516236abbc7c21269fc3c9289a0073347f2f1bdbf5a3";
  var BENCH_SHA256 = "ebb93bfe6d2ef2883364e5e75b7d5c7acabf31aee19e14efb4209dbd07e6fa47";
  var HOSTILE_SHA256 = "57bff9e44e9cf684176e3701bfdc305c96d702b5c577d326bf78ebf7e7c9c527";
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

  /* The build this page is: build.json at the site root, filled into the meta tag so
   * a reader can check the page and the file against each other with one request. */
  function renderBuild() {
    return fetch("build.json", { cache: "no-store" }).then(function (r) {
      if (!r.ok) { throw new Error("build.json " + r.status); }
      return r.json();
    }).then(function (build) {
      var meta = document.querySelector('meta[name="build"]');
      if (meta) { meta.setAttribute("content", build.sha); }
      var el = document.getElementById("build-line");
      if (el) {
        el.innerHTML = "build <code>" + esc(String(build.short || build.sha).slice(0, 7)) + "</code> generated " +
          esc(String(build.generated || "")) + ", " + Object.keys(build.files || {}).length + " files hashed";
      }
      return build;
    }).catch(function (err) {
      var el = document.getElementById("build-line");
      if (el) { el.textContent = "build.json did not load: " + err.message; }
      return null;
    });
  }

  function renderProvenance(data, misp) {
    var el = document.getElementById("provenance");
    if (!el) { return; }
    var ok = data.ok && misp.ok;
    el.className = "provenance" + (ok ? "" : " provenance-bad");
    el.innerHTML =
      "<span>data generated <code>" + esc(String(data.body.measurement && data.body.measurement.generated || "")) + "</code></span>" +
      "<span>data <code>" + esc(data.actual.slice(0, 16)) + "…</code> " +
      (data.ok ? "matches this build" : "does NOT match this build, the edge is serving older data") + "</span>" +
      "<span>misp <code>" + esc(misp.actual.slice(0, 16)) + "…</code> " + (misp.ok ? "matches" : "does NOT match") + "</span>" +
      "<span>report <code>" + esc(String(data.body.report_sha256 || "").slice(0, 16)) + "…</code></span>";
  }

  function renderProofA(m, doc, browserHash, figures) {
    var el = document.getElementById("proof-a");
    if (!el) { return; }
    var expected = m.engine.sha256;
    var ok = browserHash === expected;
    el.innerHTML =
      "<p class='proof-line'><span class='proof-label'>python</span><code>" + esc(expected) + "</code></p>" +
      "<p class='proof-line'><span class='proof-label'>browser</span><code>" + esc(browserHash) + "</code></p>" +
      "<p class='proof-verdict " + (ok ? "proof-ok" : "proof-bad") + "'>" +
      (ok ? "the two engines agree" : "the two engines DISAGREE, the page's numbers are not the ones the report published") +
      "</p>" +
      "<p class='mech-note'>Computed from <code>data/" + esc(m.snapshot.file) + "</code> at load: " +
      figures.catalog[2] + " entries, " + figures.window.distribution.length + " distinct window lengths, " +
      figures.vendors.length + " vendors with ten or more entries, deadlines counted as of " + esc(m.engine.as_of) + ".</p>";
  }

  function checkEngine(m) {
    return fetch("data/" + m.snapshot.file + "?v=" + m.snapshot.sha256.slice(0, 12), { cache: "no-store" })
      .then(function (r) {
        if (!r.ok) throw new Error("catalog " + r.status);
        return r.text();
      })
      .then(function (body) {
        return sha256Hex(body).then(function (catalogHash) {
          var doc = JSON.parse(body);
          var figures = engineFigures(doc, m.engine.as_of);
          return sha256Hex(canonical(figures)).then(function (browserHash) {
            return { figures: figures, browserHash: browserHash, catalogHash: catalogHash };
          });
        });
      });
  }

  function renderProofB(base, figures, hash) {
    var el = document.getElementById("proof-b");
    var baseMed = base.window.median_x2 / 2;
    var med = figures.window.median_x2 / 2;
    var rows = [
      ["entries", base.catalog[2], figures.catalog[2]],
      ["median window", baseMed + " days", med + " days"],
      ["regimes", base.regimes.length, figures.regimes.length],
      ["3-day entries", base.since.three_day, figures.since.three_day],
      ["fingerprint", base.__hash, hash]
    ].map(function (r) {
      return "<tr><td class='id'>" + esc(r[0]) + "</td><td class='num'>" + esc(String(r[1]).slice(0, 24)) +
        "</td><td class='num'>" + esc(String(r[2]).slice(0, 24)) + "</td></tr>";
    }).join("");
    var differs = hash !== base.__hash;
    el.innerHTML =
      "<table class='mini'><tr><th>Figure</th><th>pinned catalog</th><th>2026-only extract</th></tr>" + rows + "</table>" +
      "<p class='proof-verdict " + (differs ? "proof-ok" : "proof-bad") + "'>" +
      (differs ? "two inputs, two different results, nothing precomputed" : "the two inputs produced the same fingerprint, which would mean the engine is not reading the data") +
      "</p>";
  }

  function runExtract(base, baseFigures) {
    var btn = document.getElementById("run-extract");
    btn.disabled = true;
    btn.textContent = "computing…";
    return fetch("data/kev-2026-only.json?v=" + Date.now(), { cache: "no-store" })
      .then(function (r) { if (!r.ok) throw new Error("extract " + r.status); return r.text(); })
      .then(function (body) {
        var doc = JSON.parse(body);
        var figures = engineFigures(doc, base.__asOf);
        return sha256Hex(canonical(figures)).then(function (hash) {
          renderProofB(base, figures, hash);
          btn.textContent = "run it again";
          btn.disabled = false;
        });
      })
      .catch(function (err) {
        document.getElementById("proof-b").innerHTML = "<p class='proof-bad'>could not compute: " + esc(err.message) + "</p>";
        btn.disabled = false;
      });
  }

  function cleanCatalog(doc) {
    // Entries without a usable dateAdded and dueDate cannot carry a window, so
    // they are dropped before anything is computed. Saying "skipped" while still
    // counting them is how a median becomes NaN, which this did until a mixed
    // file was run through it.
    if (!doc || typeof doc !== "object") { return { error: "that is not a JSON object" }; }
    if (!Array.isArray(doc.vulnerabilities)) { return { error: "no vulnerabilities array, so it is not a KEV catalog" }; }
    var split;
    try {
      split = classifyCatalog(doc);
    } catch (err) {
      return { error: err.message };
    }
    if (!split.rows.length) {
      return { error: split.rejected.length
        ? "no usable entries: " + split.rejected.length + " refused, first reason: " + split.rejected[0].reason
        : "the catalog is empty" };
    }
    return { doc: doc, rejected: split.rejected };
  }

  function reasonsOf(rejected) {
    var counts = {};
    rejected.forEach(function (r) { counts[r.reason] = (counts[r.reason] || 0) + 1; });
    return Object.keys(counts).map(function (k) { return k + " (" + counts[k] + ")"; }).join(", ");
  }

  function renderOwn(doc, figures, warning, rejected) {
    var el = document.getElementById("own-result");
    var dist = figures.window.distribution.slice(0, 5).map(function (b) {
      return b[0] + "d " + b[1] + " (" + (b[2] / 10000).toFixed(1) + "%)";
    }).join(" · ");
    var regimes = figures.regimes.map(function (r) {
      return r[0] + " days " + r[1] + " to " + r[2];
    }).join(" · ") || "no regime lasted two months in this file";
    el.innerHTML =
      "<p class='proof-verdict proof-ok'>computed from your file: " + figures.catalog[2] + " entries" +
      (doc.catalogVersion ? ", catalog " + esc(String(doc.catalogVersion)) : "") + "</p>" +
      "<p class='proof-line'><span class='proof-label'>median</span><code>" + (figures.window.median_x2 / 2) + " days</code></p>" +
      "<p class='proof-line'><span class='proof-label'>windows</span><code>" + esc(dist) + "</code></p>" +
      "<p class='proof-line'><span class='proof-label'>regimes</span><code>" + esc(regimes) + "</code></p>" +
      "<p class='proof-line'><span class='proof-label'>since 2026-06</span><code>" + figures.since.entries + " entries, " +
      figures.since.three_day + " at 3 days</code></p>" +
      "<p class='proof-line'><span class='proof-label'>fingerprint</span><code>" + esc(figures.__hash || "") + "</code></p>" +
      (rejected && rejected.length
        ? "<p class='proof-line'><span class='proof-label'>refused</span><code>" + rejected.length + " entries, in no figure above: " +
          esc(reasonsOf(rejected)) + "</code></p>"
        : "") +
      (warning ? "<p class='mech-note'>" + esc(warning) + "</p>" : "") +
      "<p class='mech-note'>Computed in this page. Your file was not uploaded anywhere.</p>";
  }

  function computeOwn(text, label) {
    var el = document.getElementById("own-result");
    var doc;
    try {
      doc = JSON.parse(text);
    } catch (err) {
      el.innerHTML = "<p class='proof-bad'>that is not valid JSON: " + esc(err.message) + "</p>";
      return Promise.resolve();
    }
    var clean = cleanCatalog(doc);
    if (clean.error) {
      el.innerHTML = "<p class='proof-bad'>" + esc(clean.error) + "</p>";
      return Promise.resolve();
    }
    var warning = null;
    var today = new Date().toISOString().slice(0, 10);
    var figures = engineFigures(clean.doc, today);
    return sha256Hex(canonical(figures)).then(function (hash) {
      figures.__hash = hash;
      renderOwn(clean.doc, figures, warning, clean.rejected);
    });
  }

  function wireOwnCatalog() {
    var file = document.getElementById("file");
    var paste = document.getElementById("paste");
    var btn = document.getElementById("compute");
    var extract = document.getElementById("use-extract");
    if (!file || !btn) { return; }
    file.addEventListener("change", function () {
      var f = file.files && file.files[0];
      if (!f) { return; }
      var reader = new FileReader();
      reader.onload = function () { computeOwn(String(reader.result), f.name); };
      reader.readAsText(f);
    });
    btn.addEventListener("click", function () {
      if (!paste.value.trim()) {
        document.getElementById("own-result").innerHTML =
          "<p class='proof-bad'>nothing to compute: drop a file or paste its contents first</p>";
        return;
      }
      computeOwn(paste.value, "pasted");
    });
    extract.addEventListener("click", function () {
      fetch("data/kev-2026-only.json?v=" + Date.now(), { cache: "no-store" })
        .then(function (r) { return r.text(); })
        .then(function (t) { return computeOwn(t, "extract"); });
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


  function renderBench(b) {
    var el = document.getElementById("bench");
    if (!el) { return; }
    var rows = b.rows.map(function (r) {
      return "<tr><td class='id'>" + r.entries.toLocaleString() + "</td>" +
        "<td class='num'>" + (r.bytes / 1048576).toFixed(1) + " MB</td>" +
        "<td class='num'>" + r.python_ms.toFixed(2) + " ms</td>" +
        "<td class='num'>" + (r.browser_ms == null ? "not measured" : r.browser_ms.toFixed(2) + " ms") + "</td>" +
        "<td class='num'>" + (r.browser_ms_runs ? r.browser_ms_runs.map(function (x) { return x.toFixed(1); }).join(", ") : "") + "</td></tr>";
    }).join("");
    el.innerHTML = "<tr><th>Entries</th><th class='num'>Document</th><th class='num'>Python</th>" +
      "<th class='num'>Browser</th><th class='num'>Browser runs, ms</th></tr>" + rows;
    var note = document.getElementById("bench-note");
    if (note) {
      note.innerHTML = esc(b.method) + " Timed " + esc(b.generated) + " on this machine, not on yours: " +
        "your browser will differ by whatever your processor is.";
    }
  }

  function renderHostile(h) {
    var el = document.getElementById("hostile");
    if (!el) { return; }
    var rows = h.cases.map(function (c) {
      var py = c.python || {};
      return "<tr><td class='id'>" + esc(c.case) + "</td>" +
        "<td>" + esc(c.note) + "</td>" +
        "<td class='num'>" + (c.entries_in_file == null ? "no list" : c.entries_in_file) + "</td>" +
        "<td class='num'>" + (py.error ? "refused" : py.accepted) + "</td>" +
        "<td class='num'>" + (py.error ? "-" : py.rejected) + "</td>" +
        "<td class='num'>" + (c.accounted === null ? "-" : (c.accounted ? "yes" : "NO")) + "</td>" +
        "<td class='num'>" + (c.engines_agree === null ? "-" : (c.engines_agree ? "yes" : "NO")) + "</td></tr>";
    }).join("");
    el.innerHTML = "<tr><th>Case</th><th>What it tests</th><th class='num'>In file</th><th class='num'>Measured</th>" +
      "<th class='num'>Refused</th><th class='num'>Accounted</th><th class='num'>Both engines</th></tr>" + rows;
    var note = document.getElementById("hostile-note");
    if (note) {
      var withList = h.cases.filter(function (c) { return c.entries_in_file !== null; });
      var accounted = withList.filter(function (c) { return c.accounted === true; }).length;
      var agree = h.cases.filter(function (c) { return c.engines_agree === true; }).length;
      note.innerHTML = "Every entry is accounted for in " + accounted + " of " + withList.length +
        " catalogs that have a list; the one document with no list at all is refused outright by both engines. " +
        "The two engines produce the same counts in " + agree + " of " + h.cases.length + " cases. " + esc(h.method);
    }
  }

  getVerified("results/bench.json", BENCH_SHA256)
    .then(function (b) { renderBench(b.body); })
    .catch(function (err) {
      var el = document.getElementById("bench");
      if (el) { el.innerHTML = "<tr><td>could not load results/bench.json: " + esc(err.message) + "</td></tr>"; }
    });

  getVerified("results/hostile.json", HOSTILE_SHA256)
    .then(function (h) { renderHostile(h.body); })
    .catch(function (err) {
      var el = document.getElementById("hostile");
      if (el) { el.innerHTML = "<tr><td>could not load results/hostile.json: " + esc(err.message) + "</td></tr>"; }
    });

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
      renderBuild();
      return checkEngine(loaded.data.body).then(function (engine) {
        loaded.engine = engine;
        var m = loaded.data.body;
        renderProofA(m, null, engine.browserHash, engine.figures);
        engine.figures.__hash = engine.browserHash;
        engine.figures.__asOf = m.engine.as_of;
        wireOwnCatalog();
        var btn = document.getElementById("run-extract");
        if (btn) {
          btn.addEventListener("click", function () { runExtract(engine.figures, null); });
          // #extract is a link that lands on the second input's result.
          if (location.hash === "#extract") { runExtract(engine.figures, null); }
        }
      });
    })
    .catch(function (err) {
      document.getElementById("stats").innerHTML =
        '<div class="stat"><div class="n">!</div><div class="l">could not load results: ' + esc(err.message) + "</div></div>";
    });
})();
