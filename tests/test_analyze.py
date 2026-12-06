"""Static analysis: verdict, degree, culprit span, explanation and the synthesized attack."""

import json

import pytest

from regex_race.analyze import (
    CHECK_PUMPS,
    SEVERITY_RANK,
    Attack,
    Report,
    analyze,
    rejects,
    worst,
)
from regex_race.nfa import NFA
from regex_race.parser import parse

# pattern, verdict, degree, kind, culprit text
CASES = [
    (r"(a+)+b", "exponential", None, "nested-quantifier", "(a+)+"),
    (r"^(\d+)*$", "exponential", None, "nested-quantifier", r"(\d+)*"),
    (r"^(x+x+)+y$", "exponential", None, "nested-quantifier", "(x+x+)+"),
    (r"(a|a)*b", "exponential", None, "overlapping-alternation", "(a|a)*"),
    (r"^(a|b|ab)*c$", "exponential", None, "overlapping-alternation", "(a|b|ab)*"),
    (r"(a|ab)*c", "polynomial", 2, "search-retry", "(a|ab)*"),
    (r"\s+$", "polynomial", 2, "search-retry", r"\s+"),
    (r"a*a*b", "polynomial", 3, "search-retry", "a*a*"),
    (r"^a*a*b", "polynomial", 2, "adjacent-loops", "a*a*"),
    (r"\d+\.?\d+x", "polynomial", 3, "search-retry", r"\d+\.?\d+"),
    (r".*.*=", "polynomial", 3, "search-retry", ".*.*"),
    (r"^\w+\s*\w+\s*\w+$", "polynomial", 3, "adjacent-loops", r"\w+\s*\w+\s*\w+"),
    (r"[a-z]+[0-9]+[a-z]+!", "polynomial", 2, "search-retry", "[a-z]+"),
    (r"a{1,40}a{1,40}b", "polynomial", 3, "search-retry", "a{1,40}a{1,40}"),
    (r"(?>a+)+b", "polynomial", 2, "search-retry", "(?>a+)+"),
    (r"(a++)+b", "polynomial", 2, "search-retry", "(a++)+"),
    (r"\w+\s*\w+\s*\w+x", "polynomial", 4, "search-retry", r"\w+\s*\w+\s*\w+"),
]

SAFE = [r"^\d+$", r"^[a-z]+@[a-z]+\.com$", r"(?:a*)*", r"^(a+)+", r"abc", r"^(ab)+$",
        r"^[^,]*,[^,]*$", r"^a{3,5}$", r"\bcat\b", r"^\s*\S+\s*$", r"^(?>a+)b",
        r"^(?:a|b)*c$", r"^[0-9a-f]{32}$", r"^https?://[^/\s]+/"]


@pytest.mark.parametrize("pattern,verdict,degree,kind,culprit", CASES,
                         ids=[c[0] for c in CASES])
def test_vulnerable_verdicts(pattern, verdict, degree, kind, culprit):
    r = analyze(pattern)
    assert (r.verdict, r.degree, r.kind) == (verdict, degree, kind)
    assert pattern[r.span[0]:r.span[1]] == culprit
    assert r.proven and r.attack is not None


@pytest.mark.parametrize("pattern", [c[0] for c in CASES])
def test_attack_makes_every_start_fail(pattern):
    r = analyze(pattern)
    nfa = NFA(parse(pattern))
    assert rejects(nfa, r.attack)
    for k in (5, 9, 13):
        text = r.attack.build(k)
        assert nfa.first_start(text, len(text) - len(r.attack.suffix)) is None


@pytest.mark.parametrize("pattern", [c[0] for c in CASES])
def test_explanation_names_the_culprit(pattern):
    r = analyze(pattern)
    assert r.explain
    assert "`" in r.explain
    if r.verdict == "polynomial":
        assert f"O(n^{r.degree})" in r.explain


@pytest.mark.parametrize("pattern", SAFE)
def test_safe_patterns(pattern):
    r = analyze(pattern)
    assert r.verdict == "safe" and r.degree == 1 and r.attack is None
    assert r.severity == "none" and r.complexity == "O(n)"
    assert "linearly" in r.explain


def test_flavor_changes_folded_alternation():
    assert analyze(r"(\w|\d)+$", flavor="python").verdict == "polynomial"
    assert analyze(r"(\w|\d)+$", flavor="generic").verdict == "exponential"
    assert analyze(r"^(a|A)+$", "i", flavor="python").verdict == "safe"
    assert analyze(r"^(a|A)+$", "i", flavor="generic").verdict == "exponential"


def test_identical_branches_stay_ambiguous_in_python():
    assert analyze(r"^(a|a)+$", flavor="python").verdict == "exponential"


@pytest.mark.parametrize("pattern,mode,verdict", [
    (r"(a+)+", "fullmatch", "exponential"), (r"(a+)+", "match", "safe"),
    (r"(a+)+", "search", "safe"), (r"\s+$", "match", "safe"), (r"\s+$", "search", "polynomial"),
    (r"\d+\s*\d+$", "match", "polynomial"),
])
def test_modes(pattern, mode, verdict):
    assert analyze(pattern, mode=mode).verdict == verdict


def test_ambiguous_loop_that_always_matches_gets_a_note():
    r = analyze(r"^(a+)+")
    assert r.verdict == "safe"
    assert any("every pumped input matched" in n for n in r.notes)


@pytest.mark.parametrize("pattern", [r"^(?=(a+)+$)", r"(a)\1", r"(?<=x)\s+$"])
def test_lookaround_and_backrefs_are_unproven(pattern):
    r = analyze(pattern)
    assert not r.proven
    assert any("not proven" in n for n in r.notes)


def test_unproven_verdicts_get_no_rewrites():
    r = analyze(r"(?<=\d)\s+$", rewrites=True)
    assert r.verdict == "polynomial" and r.rewrites == []


@pytest.mark.parametrize("pattern,msg", [
    ("(", "missing )"), ("a{3,1}", "min repeat greater than max repeat"), ("[b-a]", "range"),
])
def test_parse_errors_become_error_reports(pattern, msg):
    r = analyze(pattern)
    assert r.verdict == "error" and msg in r.error
    assert r.complexity == "?" and r.severity == "none"


@pytest.mark.parametrize("verdict,degree,severity,complexity", [
    ("exponential", None, "high", "O(2^n)"), ("polynomial", 2, "low", "O(n^2)"),
    ("polynomial", 3, "medium", "O(n^3)"), ("polynomial", 5, "medium", "O(n^5)"),
    ("safe", 1, "none", "O(n)"),
])
def test_severity_and_complexity(verdict, degree, severity, complexity):
    r = Report("x", verdict=verdict, degree=degree)
    assert r.severity == severity and r.complexity == complexity


def test_worst():
    reps = [Report("a"), Report("b", verdict="polynomial", degree=2),
            Report("c", verdict="exponential", degree=None)]
    assert worst(reps) == "high"
    assert worst(reps[:2]) == "low"
    assert worst([]) == "none"
    assert list(SEVERITY_RANK) == ["none", "low", "medium", "high"]


def test_attack_build_and_round_trip():
    atk = Attack("p", [("ab", "-"), ("c", "")], "!")
    assert atk.build(0) == "p-!"
    assert atk.build(2) == "pabab-cc!"
    assert Attack.from_dict(atk.to_dict()) == atk
    assert json.loads(json.dumps(atk.to_dict())) == atk.to_dict()


def test_report_dict_is_json_and_complete():
    d = analyze(r"(a+)+b", rewrites=True).to_dict()
    assert set(d) >= {"pattern", "flags", "flavor", "verdict", "degree", "complexity",
                      "severity", "kind", "span", "explain", "attack", "proven", "notes",
                      "rewrites", "error"}
    assert json.loads(json.dumps(d)) == d


def test_check_pumps_cover_small_and_odd_sizes():
    assert CHECK_PUMPS[0] == 1 and any(k % 2 for k in CHECK_PUMPS) and max(CHECK_PUMPS) >= 7


def test_attack_strings_are_short_and_printable():
    for pattern, *_ in CASES:
        atk = analyze(pattern).attack
        s = atk.build(1)
        assert len(s) <= 12 and s.isprintable(), (pattern, s)


def test_analysis_is_deterministic():
    a = [analyze(p, rewrites=True).to_dict() for p, *_ in CASES]
    b = [analyze(p, rewrites=True).to_dict() for p, *_ in CASES]
    assert a == b


def test_budget_cut_is_reported_not_silent():
    """A loop too large for the product check must not come out as a plain, proven safe."""
    r = analyze(r"^(?:a{30}b{30}c{30}d{30}e{30}f{30})*$")
    assert r.verdict == "safe" and not r.proven
    assert any("analysis budget reached" in n for n in r.notes)
    assert analyze(r"^(?:ab)*$").proven
