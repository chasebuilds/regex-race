"""Rewrites: each suggestion is lower risk and accepts exactly the same strings."""

import re
import time

import pytest

from regex_race import corpus
from regex_race.analyze import SEVERITY_RANK, analyze
from regex_race.nfa import NFA
from regex_race.parser import parse
from regex_race.rewrite import SAMPLES, SEED, SPAN_RULES, candidates, py_flags, samples

VULNERABLE = [e for e in corpus.load() if e["expect"] != "safe"]
WITH_REWRITES = []
for _e in VULNERABLE:
    _r = analyze(_e["pattern"], _e["flags"], rewrites=True)
    for _i, _w in enumerate(_r.rewrites):
        WITH_REWRITES.append((_e, _r, _w))
RW_IDS = [f"{e['id']}-{i}" for e, _, w in WITH_REWRITES for i in [w["rule"]]]


def test_most_vulnerable_entries_get_a_rewrite():
    covered = {e["id"] for e, _, _ in WITH_REWRITES}
    assert len(covered) == 59 and len(VULNERABLE) == 78


@pytest.mark.parametrize("entry,rep,rw", WITH_REWRITES, ids=RW_IDS)
def test_rewrite_is_lower_risk(entry, rep, rw):
    after = analyze(rw["pattern"], entry["flags"])
    assert after.proven
    assert SEVERITY_RANK[after.severity] < SEVERITY_RANK[rep.severity]
    assert rw["complexity"] == after.complexity
    assert rw["checked"] == SAMPLES + 7


@pytest.mark.parametrize("entry,rep,rw", WITH_REWRITES, ids=RW_IDS)
def test_rewrite_accepts_the_same_strings_in_re(entry, rep, rw):
    """An independent check with re on both sides, on short strings only (the original is
    slow by design) drawn with a different seed than the one the suggester used."""
    flags = py_flags(entry["flags"])
    old, new = re.compile(entry["pattern"], flags), re.compile(rw["pattern"], flags)
    rx = parse(entry["pattern"], entry["flags"])
    n = 0
    for s in samples(rx, NFA(rx), [], seed=SEED + 1, count=120):
        if len(s) <= 10:
            assert (old.search(s) is None) == (new.search(s) is None), s
            n += 1
    assert n >= 20


@pytest.mark.parametrize("entry,rep,rw", WITH_REWRITES, ids=RW_IDS)
def test_rewrite_is_fast_on_the_attack(entry, rep, rw):
    new = re.compile(rw["pattern"], py_flags(entry["flags"]))
    text = rep.attack.build(2000 if rep.verdict == "polynomial" else 40)
    t0 = time.perf_counter()
    new.search(text)
    assert time.perf_counter() - t0 < 0.5


def test_rewrite_rules_cover_the_main_shapes():
    assert {w["rule"] for _, _, w in WITH_REWRITES} == {
        "possessive-quantifier", "flatten-nested-quantifier", "drop-leading-loop",
        "merge-alternation"}


@pytest.mark.parametrize("pattern,rule,expected", [
    (r"(a+)+b", "flatten-nested-quantifier", "(a+)b"),
    (r"^(\d*)*$", "flatten-nested-quantifier", r"^(\d*)$"),
    (r"(a+)+b", "possessive-quantifier", "(a+)++b"),
    (r"\s+$", "drop-leading-loop", r"\s$"),
    (r"^(a|b|c)+x$", "merge-alternation", r"^([a-c])+x$"),
    (r"^(ab|ab)*$", "remove-duplicate-branch", r"^(ab)*$"),
    (r"^(ab|ac)*$", "factor-common-prefix", r"^(a(?:b|c))*$"),
])
def test_candidate_texts(pattern, rule, expected):
    rep = analyze(pattern, flavor="generic")
    rx = parse(pattern)
    kind = rep.kind or "nested-quantifier"
    culprit = rep.culprit if rep.culprit >= 0 else next(
        n.id for n in rx.nodes if n.kind == "repeat")
    got = {r: p for p, r, _ in candidates(rx, culprit, rep.loops or [culprit], kind)}
    assert got.get(rule) == expected, got


def test_possessive_note_mentions_javascript():
    rep = analyze(r"(a+)+b", rewrites=True)
    poss = [w for w in rep.rewrites if w["rule"] == "possessive-quantifier"]
    assert poss and "not JavaScript" in poss[0]["why"]


def test_at_most_two_rewrites():
    for _, rep, _ in WITH_REWRITES:
        assert len(rep.rewrites) <= 2


def test_samples_are_seeded_and_stable():
    rx = parse(r"^(\w+\s?)*$")
    nfa = NFA(rx)
    a = samples(rx, nfa, ["x"])
    assert a == samples(rx, nfa, ["x"])
    assert a[0] == "x" and len(a) == SAMPLES + 1
    assert a != samples(rx, nfa, ["x"], seed=SEED + 1)
    assert any(nfa.matches(s) for s in a) and any(not nfa.matches(s) for s in a)


@pytest.mark.parametrize("flags,value", [
    ("", 0), ("i", re.I), ("is", re.I | re.S), ("mx", re.M | re.X), ("gu", 0),
])
def test_py_flags(flags, value):
    assert py_flags(flags) == value


def test_safe_patterns_get_no_rewrites():
    assert analyze(r"^\d+$", rewrites=True).rewrites == []


def test_possessive_can_be_left_out_for_javascript():
    with_p = analyze(r"^(\w+\s?)*$", rewrites=True)
    without = analyze(r"^(\w+\s?)*$", rewrites=True, possessive=False)
    assert any(w["rule"] == "possessive-quantifier" for w in with_p.rewrites)
    assert all(w["rule"] != "possessive-quantifier" for w in without.rewrites)
    flat = analyze(r"(a+)+b", rewrites=True, possessive=False)
    assert [w["rule"] for w in flat.rewrites] == ["flatten-nested-quantifier"]


def test_factor_common_prefix_keeps_the_branch_order():
    """(x|xy) prefers the shorter branch, so the factored form must be lazy: x(?:y)??."""
    rx = parse(r"(x|xy)*z")
    rep = analyze(r"(x|xy)*z")
    got = {rule: pat for pat, rule, _ in candidates(rx, rep.culprit, rep.loops, rep.kind)}
    assert got["factor-common-prefix"] == "(x(?:y)??)*z"
    for s in ["xyz", "xxyz", "xz", "xyxz"]:
        old = re.search(r"(x|xy)*z", s)
        new = re.search(got["factor-common-prefix"], s)
        assert old.span() == new.span() and old.groups() == new.groups(), s


def test_span_changing_rewrites_say_so_and_can_be_left_out():
    rep = analyze(r"\s+$", rewrites=True)
    drop = [w for w in rep.rewrites if w["rule"] == "drop-leading-loop"]
    assert drop and "shorter" in drop[0]["why"] and "sub, split" in drop[0]["why"]
    kept = analyze(r"\s+$", rewrites=True, spans=True)
    assert all(w["rule"] not in SPAN_RULES for w in kept.rewrites)


def test_flatten_warns_about_capture_groups_only_when_there_is_one():
    grouped = analyze(r"^(a+)*$", rewrites=True).rewrites[0]
    plain = analyze(r"^(?:a+)*$", rewrites=True).rewrites[0]
    assert grouped["rule"] == plain["rule"] == "flatten-nested-quantifier"
    assert "capture group" in grouped["why"] and "capture group" not in plain["why"]
