"""Write the files the JavaScript side reads, from the Python analyzer.

    python tools/make_fixtures.py

tests/js/fixtures/python_reports.json  every corpus pattern, both flavors, for the parity test
docs/data/corpus.json                  the corpus with Python verdicts, for the playground

tests/test_fixtures.py fails when either file is stale.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from regex_race.analyze import analyze  # noqa: E402
from regex_race.corpus import evaluate, load  # noqa: E402


def reports() -> dict:
    out = {}
    for e in load():
        out[e["id"]] = {flavor: analyze(e["pattern"], e["flags"], rewrites=True,
                                        flavor=flavor).to_dict()
                        for flavor in ("python", "generic")}
    return out


def corpus_page() -> dict:
    score = evaluate()
    rows = []
    for e, r in score.rows:
        rows.append({"id": e["id"], "pattern": e["pattern"], "flags": e["flags"],
                     "expect": e["expect"], "degree": e["degree"], "family": e["family"],
                     "note": e["note"], "verdict": r.verdict, "got_degree": r.degree,
                     "proven": r.proven})
    return {"score": score.to_dict(), "rows": rows}


def dump(obj: dict) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True) + "\n"


OUTPUTS = {"tests/js/fixtures/python_reports.json": reports,
           "docs/data/corpus.json": corpus_page}


def main() -> None:
    for rel, build in OUTPUTS.items():
        (ROOT / rel).write_text(dump(build()), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
