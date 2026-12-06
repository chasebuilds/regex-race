"""The labelled corpus: schema, per-entry verdicts, hand probes and the published score."""

import json
import re
from collections import Counter
from pathlib import Path

import pytest

from regex_race import corpus
from regex_race.analyze import analyze, rejects
from regex_race.nfa import NFA
from regex_race.parser import parse

ROOT = Path(__file__).resolve().parents[1]
ENTRIES = corpus.load()
IDS = [e["id"] for e in ENTRIES]
VULNERABLE = [e for e in ENTRIES if e["expect"] != "safe"]

# The five entries the analyzer gets wrong, and what it says instead. Listed here so a
# change in either direction shows up as a test failure, not a silent score drift.
KNOWN_MISSES = {
    "exp-035": "safe",  # lookahead wraps the nested loop; lookaround is not modeled
    "exp-036": "safe",  # same, negative lookahead
    "safe-070": "polynomial-2",  # lookbehind would stop the retry; treated as always true
    "safe-124": "polynomial-2",  # same, negative lookbehind
    "safe-125": "polynomial-2",  # {1,100} is above the repeat cap, so it is a loop here
}


def test_schema():
    fields = {"id", "pattern", "flags", "expect", "degree", "family", "probe", "note"}
    for e in ENTRIES:
        assert set(e) == fields, e["id"]
        assert e["expect"] in ("exponential", "polynomial", "safe")
        assert (e["degree"] is None) == (e["expect"] == "exponential")
        assert e["expect"] != "polynomial" or e["degree"] >= 2
        assert e["expect"] != "safe" or e["degree"] == 1
        assert set(e["probe"]) == {"prefix", "pump", "suffix"} and e["probe"]["pump"]
        assert e["note"] and e["family"]
        assert re.fullmatch(r"(exp|poly|safe)-\d{3}", e["id"])


def test_ids_are_unique_and_sorted_by_number():
    assert len(set(IDS)) == len(IDS)
    nums = [int(i.split("-")[1]) for i in IDS]
    assert nums == sorted(nums)


def test_patterns_are_unique():
    keys = [(e["pattern"], e["flags"]) for e in ENTRIES]
    assert len(set(keys)) == len(keys)


def test_size_and_balance():
    c = Counter(e["expect"] for e in ENTRIES)
    assert len(ENTRIES) == 129
    assert c == {"exponential": 45, "polynomial": 33, "safe": 51}


@pytest.mark.parametrize("entry", ENTRIES, ids=IDS)
def test_pattern_compiles_in_python(entry):
    from regex_race.rewrite import py_flags

    re.compile(entry["pattern"], py_flags(entry["flags"]))


@pytest.mark.parametrize("entry", ENTRIES, ids=IDS)
def test_verdict_matches_label(entry):
    r = analyze(entry["pattern"], entry["flags"])
    got = corpus.label(r.verdict, r.degree)
    want = corpus.label(entry["expect"], entry["degree"])
    if entry["id"] in KNOWN_MISSES:
        assert got == KNOWN_MISSES[entry["id"]] != want
    else:
        assert got == want


@pytest.mark.parametrize("entry", VULNERABLE, ids=[e["id"] for e in VULNERABLE])
def test_hand_probe_is_a_failing_input(entry):
    """The probe used to time the label must make every start offset fail; that is what
    makes the engine do the work. Checked with the linear-time simulator."""
    rx = parse(entry["pattern"], entry["flags"])
    nfa = NFA(rx)
    p = entry["probe"]
    for k in (3, 8, 15):
        text = p["prefix"] + p["pump"] * k + p["suffix"]
        if nfa.lossy:  # lookaround: the simulator over-approximates, so ask re (k is small)
            from regex_race.rewrite import py_flags

            m = re.search(entry["pattern"], text, py_flags(entry["flags"]))
            if "(?!" in entry["pattern"]:  # the slow body fails, so the negation succeeds
                assert m is not None and m.span() == (0, 0)
            else:
                assert m is None
        else:
            assert nfa.first_start(text, len(text) - len(p["suffix"])) is None, (k, text)


FLAGGED = [e for e in ENTRIES if analyze(e["pattern"], e["flags"]).attack is not None]


@pytest.mark.parametrize("entry", FLAGGED, ids=[e["id"] for e in FLAGGED])
def test_synthesized_attack_is_rejected(entry):
    r = analyze(entry["pattern"], entry["flags"])
    assert rejects(NFA(parse(entry["pattern"], entry["flags"])), r.attack)
    assert len(r.attack.build(1)) <= 16


def test_score(score):
    assert score.confusion() == {"tp": 76, "fp": 3, "fn": 2, "tn": 48}
    assert round(score.precision * 100, 1) == 96.2
    assert round(score.recall * 100, 1) == 97.4
    assert score.exact == 124
    assert {e["id"] for e, _ in score.misses()} == set(KNOWN_MISSES)


def test_every_miss_but_one_is_unproven(score):
    unproven = {e["id"] for e, r in score.misses() if not r.proven}
    assert unproven == set(KNOWN_MISSES) - {"safe-125"}


def test_score_dict(score):
    d = score.to_dict()
    assert d["entries"] == 129 and d["exact"] == 124
    assert json.loads(json.dumps(d)) == d


def test_empty_score_is_defined():
    s = corpus.Score([])
    assert s.precision == 1.0 and s.recall == 1.0 and s.exact == 0


def test_load_from_a_file(tmp_path):
    p = tmp_path / "c.jsonl"
    p.write_text(json.dumps(ENTRIES[0]) + "\n\n" + json.dumps(ENTRIES[1]) + "\n",
                 encoding="utf-8")
    assert corpus.load(p) == ENTRIES[:2]


def test_timing_verification_covers_every_label():
    """tools/verify_corpus.py timed every hand probe against CPython; the committed result
    must cover the current corpus and agree with every label."""
    v = json.loads((ROOT / "docs/data/verify.json").read_text(encoding="utf-8"))
    assert v["entries"] == len(ENTRIES) and v["mismatches"] == 0
    rows = {r["id"]: r for r in v["rows"]}
    assert set(rows) == set(IDS)
    for e in ENTRIES:
        row = rows[e["id"]]
        assert row["ok"] is True
        growth = row["measured"]["growth"]
        assert growth == ("linear" if e["expect"] == "safe" else e["expect"]), e["id"]
