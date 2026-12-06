"""Check every corpus label by timing its hand-written probe against CPython's re.

Independent of the analyzer: the probe (prefix + pump * k + suffix) is written by hand next
to each pattern, and the growth class comes only from wall-clock time in a killable child
process. Slow (a few minutes); not part of the test suite. Writes a JSON summary.

    python tools/verify_corpus.py docs/data/verify.json
"""

from __future__ import annotations

import json
import math
import platform
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from regex_race.analyze import Attack  # noqa: E402
from regex_race.confirm import run_once  # noqa: E402
from regex_race.corpus import load  # noqa: E402
from regex_race.rewrite import py_flags  # noqa: E402

EXP = (8, 12, 16, 20, 24, 28)
POLY = (500, 1000, 2000, 4000, 8000, 16000, 32000)


def measure(entry: dict) -> dict:
    atk = Attack(entry["probe"]["prefix"], [(entry["probe"]["pump"], "")],
                 entry["probe"]["suffix"])
    flags = py_flags(entry["flags"])
    exp_pts = []
    for k in EXP:
        ms = run_once(entry["pattern"], flags, atk.build(k), timeout=3.0, repeat=1)
        exp_pts.append((k, ms))
        if ms is None or ms > 300:
            break
    good = [(k, ms) for k, ms in exp_pts if ms is not None and ms >= 2.0]
    if exp_pts[-1][1] is None or (len(good) >= 2 and (good[-1][1] / good[-2][1])
                                  ** (1 / (good[-1][0] - good[-2][0])) >= 1.3):
        return {"growth": "exponential", "degree": None, "points": exp_pts}
    pts = []
    for k in POLY:
        ms = run_once(entry["pattern"], flags, atk.build(k), timeout=3.0, repeat=2)
        pts.append((k, ms))
        if ms is None or ms > 250:
            break
    good = [(k, ms) for k, ms in pts if ms is not None and ms >= 1.0]
    if len(good) < 2:
        return {"growth": "linear", "degree": 1, "points": pts}
    (k1, a), (k2, b) = good[-2], good[-1]
    slope = math.log(b / a) / math.log(k2 / k1)
    degree = 1 if slope < 1.5 else 2 if slope < 2.5 else 3
    return {"growth": "linear" if degree == 1 else "polynomial", "degree": degree,
            "slope": round(slope, 2), "points": pts}


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    rows = []
    bad = 0
    for e in load():
        try:
            m = measure(e)
        except RuntimeError as err:
            m = {"growth": "error", "degree": None, "error": str(err)}
        want = (e["expect"], e["degree"] if e["expect"] == "polynomial" else None)
        got = ("exponential", None) if m["growth"] == "exponential" else \
            ("polynomial", m["degree"]) if m["growth"] == "polynomial" else ("safe", None)
        ok = want == got
        bad += not ok
        rows.append({"id": e["id"], "ok": ok, "measured": m})
        print(f"{'ok ' if ok else 'BAD'} {e['id']:9} {e['pattern']:40} {got} {m.get('slope', '')}",
              flush=True)
    summary = {"python": platform.python_version(), "entries": len(rows), "mismatches": bad,
               "rows": rows}
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(rows) - bad} of {len(rows)} labels confirmed by timing")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
