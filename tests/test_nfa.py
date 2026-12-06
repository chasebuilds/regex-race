"""The NFA simulator must agree with CPython's re, since attacks are checked against it."""

import re

import pytest

from regex_race import corpus
from regex_race.nfa import NFA, REPEAT_CAP, SEARCH_LOOP, anchored, holds
from regex_race.parser import parse
from regex_race.rewrite import py_flags, samples

# Short inputs only: some of these patterns are exponential in re, and 12 characters keep
# the worst case under a few thousand steps.
MAX_LEN = 12

PATTERNS = [
    r"abc", r"a|b", r"(a|b)*c", r"a+b+", r"^a*$", r"\d{2,4}-\d+", r"[^,]*,", r"x?y?z",
    r"\bfoo\b", r"\Bo", r"^(ab|a)c$", r"(?>a+)b", r"(?:a|ab)(?:c|bcd)", r"\w+@\w+",
    r"^\s*#", r"colou?r", r"a{2}b{,2}c{1,}", r"(?i)AbC", r"(?m)^b", r"(?s)a.b", r"a.b",
    r"[a-c]+?d", r"^$", r"(a)(b)?c", r"x*", r"(?:)", r"a|", r"\Aab\Z", r"(?m)a$",
]


def agree(pattern, flags=""):
    rx = parse(pattern, flags)
    nfa = NFA(rx)
    compiled = re.compile(pattern, py_flags(flags) | re.ASCII)
    checked = 0
    for s in samples(rx, nfa, ["", "a", "ab", "\n", "a\n", "aaab"]):
        if len(s) > MAX_LEN:
            continue
        assert nfa.matches(s) == (compiled.search(s) is not None), (pattern, s)
        for i in range(len(s) + 1):
            assert nfa.match_from(s, i) == (compiled.match(s, i) is not None), (pattern, s, i)
        checked += 1
    return checked


@pytest.mark.parametrize("pattern", PATTERNS)
def test_simulator_agrees_with_re(pattern):
    assert agree(pattern) > 40


LOSSLESS = [e for e in corpus.load() if not re.search(r"\(\?<?[=!]|\\[1-9]|\(\?P=|\\k<",
                                                       e["pattern"])]


@pytest.mark.parametrize("entry", LOSSLESS, ids=[e["id"] for e in LOSSLESS])
def test_simulator_agrees_with_re_on_corpus(entry):
    assert agree(entry["pattern"], entry["flags"]) > 20


def test_search_loop_only_when_unanchored():
    assert NFA(parse("abc")).search_loop >= 0
    assert NFA(parse("^abc")).search_loop < 0
    assert NFA(parse(r"\Aabc")).search_loop < 0
    assert NFA(parse("abc"), search=False).search_loop < 0
    assert NFA(parse("(?m)^abc")).search_loop >= 0  # multiline ^ can match after any newline


def test_search_loop_edge_is_tagged():
    nfa = NFA(parse("ab"))
    loop = nfa.states[nfa.search_loop]
    assert loop.repeats == (SEARCH_LOOP,)
    assert any(e.tag == SEARCH_LOOP and e.target == nfa.search_loop for e in loop.edges)


@pytest.mark.parametrize("pattern,expected", [
    ("^a|^b", True), ("^a|b", False), (r"\Aa", True), ("(^a)", True), ("a^", False),
    ("(?:^a)*", False),
])
def test_anchored(pattern, expected):
    assert anchored(parse(pattern).root) is expected


def test_fullmatch_mode_requires_the_end():
    nfa = NFA(parse("a+"), search=False, full=True)
    assert nfa.matches("aaa") and not nfa.matches("aab") and not nfa.matches("baa")
    nfa = NFA(parse("a+"), search=False)
    assert nfa.matches("aab") and not nfa.matches("baa")


def test_first_start_is_the_leftmost_match():
    nfa = NFA(parse("ab"))
    assert nfa.first_start("xxabab", 6) == 2
    assert nfa.first_start("xxabab", 2) is None
    assert NFA(parse("^ab")).first_start("xab", 3) is None


@pytest.mark.parametrize("akind,text,pos,expected", [
    ("bol", "ab", 0, True), ("bol", "ab", 1, False), ("mbol", "a\nb", 2, True),
    ("eol", "ab", 2, True), ("eol", "ab\n", 2, True), ("eol", "ab", 1, False),
    ("meol", "a\nb", 1, True), ("end", "ab\n", 2, False), ("end", "ab", 2, True),
    ("wordb", "a b", 1, True), ("wordb", "ab", 1, False), ("nwordb", "ab", 1, True),
    ("start", "ab", 0, True), ("start", "ab", 1, False),
])
def test_assertions_hold_like_re(akind, text, pos, expected):
    assert holds(akind, text, pos) is expected


def test_counted_repeat_expands_and_large_counts_become_loops():
    small = NFA(parse("a{3}"), search=False)
    assert small.matches("aaa") and not small.matches("aa")
    big = NFA(parse(f"a{{1,{REPEAT_CAP + 10}}}"), search=False)
    assert big.matches("a" * (REPEAT_CAP + 10))
    assert len(big.states) < 4 * REPEAT_CAP


def test_eps_free_multiplicity_marks_parallel_paths():
    trans = NFA(parse("(a*)*b"), search=False).eps_free()
    assert any(t.mult >= 2 for t in trans)
    trans = NFA(parse("a*b"), search=False).eps_free()
    assert all(t.mult == 1 for t in trans)


def test_lossy_constructs_are_flagged():
    assert NFA(parse("(?=a)a")).lossy
    assert NFA(parse(r"(a)\1")).lossy
    assert not NFA(parse("(a)b")).lossy


def test_flavor_controls_alternation_merging():
    # CPython folds (\w|\d) into one class [\w\d]; other engines keep two branches.
    py = NFA(parse(r"(\w|\d)"), search=False, flavor="python")
    gen = NFA(parse(r"(\w|\d)"), search=False, flavor="generic")
    assert len(gen.states) > len(py.states)
    same = NFA(parse("(a|a)"), search=False, flavor="python")
    assert len(same.states) == len(NFA(parse("(a|a)"), search=False, flavor="generic").states)


def test_atomic_groups_are_simulated_as_plain_groups():
    # The simulator decides the regular language; an atomic group can only shrink it, so
    # a*+a (never matches in re) is a match here. Atomicity matters to the ambiguity
    # pass instead, which treats atomic states as unable to backtrack.
    assert NFA(parse("a*+a")).matches("aa")
    assert re.search("a*+a", "aa") is None
