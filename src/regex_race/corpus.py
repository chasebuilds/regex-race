"""The bundled synthetic corpus and the static analyzer's score on it.

Each entry has a hand-assigned label (exponential, polynomial with a degree, or safe) that
was checked by timing a hand-written probe against CPython's re (tools/verify_corpus.py).
"Positive" means vulnerable: exponential or polynomial.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from .analyze import Report, analyze


def load(path: Path | None = None) -> list[dict]:
    """Corpus entries in file order. Defaults to the bundled data/corpus.jsonl."""
    if path is None:
        text = resources.files("regex_race").joinpath("data/corpus.jsonl").read_text("utf-8")
    else:
        text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def label(verdict: str, degree: int | None) -> str:
    if verdict == "polynomial":
        return f"polynomial-{degree}"
    return verdict


@dataclass
class Score:
    rows: list[tuple[dict, Report]] = field(default_factory=list)

    def _counts(self) -> tuple[int, int, int, int]:
        tp = fp = fn = tn = 0
        for e, r in self.rows:
            want = e["expect"] != "safe"
            got = r.verdict in ("exponential", "polynomial")
            tp += want and got
            fp += got and not want
            fn += want and not got
            tn += not want and not got
        return tp, fp, fn, tn

    @property
    def precision(self) -> float:
        tp, fp, _, _ = self._counts()
        return tp / (tp + fp) if tp + fp else 1.0

    @property
    def recall(self) -> float:
        tp, _, fn, _ = self._counts()
        return tp / (tp + fn) if tp + fn else 1.0

    @property
    def exact(self) -> int:
        """Entries where verdict and degree both match the label."""
        return sum(label(r.verdict, r.degree) == label(e["expect"], e["degree"])
                   for e, r in self.rows)

    def misses(self) -> list[tuple[dict, Report]]:
        return [(e, r) for e, r in self.rows
                if label(r.verdict, r.degree) != label(e["expect"], e["degree"])]

    def confusion(self) -> dict[str, int]:
        tp, fp, fn, tn = self._counts()
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}

    def to_dict(self) -> dict:
        return {
            "entries": len(self.rows),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "exact": self.exact,
            "confusion": self.confusion(),
            "misses": [{"id": e["id"], "pattern": e["pattern"], "expect":
                        label(e["expect"], e["degree"]), "got": label(r.verdict, r.degree),
                        "proven": r.proven} for e, r in self.misses()],
        }


def evaluate(entries: list[dict] | None = None) -> Score:
    entries = load() if entries is None else entries
    return Score([(e, analyze(e["pattern"], e["flags"])) for e in entries])
