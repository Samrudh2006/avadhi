/* avadhi workspace: light, paper, one accent. Runs the engine, keeps every
 * result the visitor produces, and never uploads anything. */
(function () {
  "use strict";

  var runs = [];
  var loaded = null; // { label, text, doc }

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function sha256Hex(text) {
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(function (buf) {
      return Array.prototype.map.call(new Uint8Array(buf), function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("");
    });
  }

  function setStatus(text, bad) {
    var el = document.getElementById("status");
    el.textContent = text;
    el.className = "status" + (bad ? " status-bad" : "");
  }

  function cleanCatalog(doc) {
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

  function accept(text, label) {
    var doc;
    try {
      doc = JSON.parse(text);
    } catch (err) {
      setStatus(label + ": that is not valid JSON (" + err.message + ")", true);
      document.getElementById("run").disabled = true;
      return;
    }
    var clean = cleanCatalog(doc);
    if (clean.error) {
      setStatus(label + ": " + clean.error, true);
      document.getElementById("run").disabled = true;
      return;
    }
    loaded = { label: label, doc: clean.doc, rejected: clean.rejected, bytes: text.length };
    setStatus(label + " loaded · " + (clean.doc.vulnerabilities.length - clean.rejected.length) + " usable entries" +
      (clean.rejected.length ? " · " + clean.rejected.length + " refused (" + clean.rejected[0].reason + ")" : ""), false);
    document.getElementById("run").disabled = false;
  }

  function readFile(file) {
    var reader = new FileReader();
    reader.onload = function () { accept(String(reader.result), file.name); };
    reader.readAsText(file);
  }

  function reasons(rejected) {
    var counts = {};
    rejected.forEach(function (r) { counts[r.reason] = (counts[r.reason] || 0) + 1; });
    return Object.keys(counts).map(function (k) { return k + " (" + counts[k] + ")"; }).join(", ");
  }

  function fmt(n) {
    return n.toLocaleString();
  }

  function renderRun(run) {
    var f = run.figures;
    var dist = f.window.distribution.map(function (b) {
      return "<tr><td class='num'>" + b[0] + " days</td><td class='num'>" + fmt(b[1]) + "</td><td class='num'>" +
        (b[2] / 10000).toFixed(2) + "%</td></tr>";
    }).join("");
    var regimes = f.regimes.map(function (r) {
      return "<tr><td class='num'>" + r[0] + " days</td><td>" + esc(r[1]) + " to " + esc(r[2]) + "</td><td class='num'>" +
        r[3] + " months</td><td class='num'>" + fmt(r[4]) + "</td></tr>";
    }).join("") || "<tr><td colspan='4' class='muted'>no window lasted two consecutive months in this catalog</td></tr>";
    document.getElementById("result").innerHTML =
      "<div class='figures'>" +
        "<div class='fig'><div class='fig-n'>" + fmt(f.catalog[2]) + "</div><div class='fig-l'>entries</div></div>" +
        "<div class='fig'><div class='fig-n'>" + (f.window.median_x2 / 2) + "</div><div class='fig-l'>median window, days</div></div>" +
        "<div class='fig'><div class='fig-n'>" + f.regimes.length + "</div><div class='fig-l'>regimes</div></div>" +
        "<div class='fig'><div class='fig-n'>" + f.since.three_day + "</div><div class='fig-l'>three-day entries since " +
          esc(f.since.from.slice(0, 7)) + "</div></div>" +
      "</div>" +
      "<h3>Every window length in this catalog</h3>" +
      "<table class='t'><thead><tr><th class='num'>window</th><th class='num'>entries</th><th class='num'>share</th></tr></thead><tbody>" +
        dist + "</tbody></table>" +
      "<h3>Regimes</h3>" +
      "<table class='t'><thead><tr><th class='num'>window</th><th>dominant from</th><th class='num'>months</th><th class='num'>entries</th></tr></thead><tbody>" +
        regimes + "</tbody></table>" +
      (run.rejected && run.rejected.length
        ? "<p class='note note-refused'>" + run.rejected.length + " entries in this file were refused, so they are in no figure above: " +
          esc(reasons(run.rejected)) + "</p>"
        : "") +
      "<p class='finger'>fingerprint <code>" + esc(run.hash) + "</code></p>" +
      "<p class='note'>Computed in this browser from " + esc(run.label) + " at " + esc(run.at) +
        ". Nothing was uploaded.</p>";
    document.getElementById("result-meta").textContent =
      run.label + " · " + fmt(f.catalog[2]) + " entries · " + esc(run.at);
  }

  function renderHistory() {
    var el = document.getElementById("history");
    if (!runs.length) {
      el.innerHTML = "<p class='empty'>Nothing yet. The first run appears here with its numbers and its fingerprint.</p>";
      return;
    }
    el.innerHTML = runs.map(function (run, i) {
      return "<button class='run-chip' type='button' data-i='" + i + "'>" +
        "<span class='run-label'>" + esc(run.label) + "</span>" +
        "<span class='run-num'>" + fmt(run.figures.catalog[2]) + " entries · median " +
          (run.figures.window.median_x2 / 2) + " days</span>" +
        "<span class='run-fp'>" + esc(run.hash.slice(0, 10)) + "…</span>" +
        "</button>";
    }).join("");
    Array.prototype.forEach.call(el.querySelectorAll(".run-chip"), function (btn) {
      btn.addEventListener("click", function () {
        var run = runs[Number(btn.dataset.i)];
        renderRun(run);
      });
    });
  }

  function doRun() {
    if (!loaded) { return; }
    var btn = document.getElementById("run");
    btn.disabled = true;
    btn.textContent = "running…";
    var started = performance.now();
    var today = new Date().toISOString().slice(0, 10);
    var figures = engineFigures(loaded.doc, today);
    var elapsed = performance.now() - started;
    var elapsedLabel = elapsed < 1 ? "under 1 ms" : Math.round(elapsed) + " ms";
    sha256Hex(canonical(figures)).then(function (hash) {
      var run = {
        label: loaded.label,
        figures: figures,
        hash: hash,
        at: new Date().toISOString().replace("T", " ").slice(0, 19) + "Z",
        ms: elapsedLabel,
        rejected: loaded.rejected || []
      };
      runs.unshift(run);
      if (runs.length > 8) { runs.pop(); }
      renderRun(run);
      renderHistory();
      btn.disabled = false;
      btn.textContent = "run the engine";
      document.getElementById("result-meta").textContent =
        run.label + " · " + fmt(figures.catalog[2]) + " entries · " + elapsedLabel;
    });
  }

  document.getElementById("file").addEventListener("change", function (e) {
    var f = e.target.files && e.target.files[0];
    if (f) { readFile(f); }
  });

  document.getElementById("use-paste").addEventListener("click", function () {
    var text = document.getElementById("paste").value.trim();
    if (!text) { setStatus("the paste box is empty", true); return; }
    accept(text, "pasted catalog");
  });

  function loadPreset(path, label) {
    setStatus("loading " + label + "…", false);
    fetch(path + "?v=" + Date.now(), { cache: "no-store" })
      .then(function (r) { if (!r.ok) throw new Error(path + " " + r.status); return r.text(); })
      .then(function (text) { accept(text, label); })
      .catch(function (err) { setStatus("could not load " + label + ": " + err.message, true); });
  }

  document.getElementById("preset-pinned").addEventListener("click", function () {
    loadPreset("data/kev-2026.12.23.json", "pinned catalog");
  });
  document.getElementById("preset-extract").addEventListener("click", function () {
    loadPreset("data/kev-2026-only.json", "2026-only extract");
  });

  document.getElementById("run").addEventListener("click", doRun);

  document.getElementById("clear").addEventListener("click", function () {
    runs = [];
    renderHistory();
  });

  // ?run=pinned runs the pinned catalog on load, so a "use now" link lands on a
  // real result rather than an empty panel.
  var params = new URLSearchParams(location.search);
  if (params.get("run") === "pinned") {
    loadPreset("data/kev-2026.12.23.json", "pinned catalog");
    var wait = setInterval(function () {
      if (loaded) {
        clearInterval(wait);
        doRun();
      }
    }, 100);
  }
})();
