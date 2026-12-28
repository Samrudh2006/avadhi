#!/usr/bin/env python3
"""engine_check.py - do the Python and the browser engines agree?

The page computes every figure a second time in JavaScript and prints both
hashes. This runs the same comparison on the command line, so CI fails when the
two drift instead of a reader noticing on the page.

    python3 engine_check.py

Needs node on PATH (it is on GitHub's ubuntu runners). If node is missing the
check exits 2 rather than pretending to have passed.
"""

import datetime as dt
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import avadhi  # noqa: E402

SNAPSHOT = os.path.join(HERE, "data", "kev-2026.12.23.json")
ENGINE = os.path.join(HERE, "engine.js")

NODE = r"""
const fs = require("fs");
const crypto = require("crypto");
const engine = require(process.argv[1]);
const doc = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const figures = engine.engineFigures(doc, process.argv[3]);
process.stdout.write(crypto.createHash("sha256").update(engine.canonical(figures), "utf8").digest("hex"));
"""


def main():
    if not shutil.which("node"):
        print("node is not on PATH, so the browser engine was not checked", file=sys.stderr)
        return 2

    doc = avadhi.load_snapshot(SNAPSHOT)
    rows = avadhi.entries(doc)
    as_of = dt.date.today()
    py = avadhi.engine_sha256(rows, doc, as_of)
    js = subprocess.run(["node", "-e", NODE, ENGINE, SNAPSHOT, as_of.isoformat()],
                        capture_output=True, text=True, check=True).stdout.strip()

    print(f"python  {py}")
    print(f"browser {js}")
    if py != js:
        print("the two engines DISAGREE", file=sys.stderr)
        return 1
    print("the two engines agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
