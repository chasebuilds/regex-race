"""CharSet: range algebra, representatives and the regex text it prints back."""

import random
import re

import pytest

from regex_race.charset import (
    DIGIT,
    DOT,
    MAX_CP,
    NAMED,
    ORDERS,
    SPACE,
    WORD,
    CharSet,
    escape_char,
)


def members(cs, limit=256):
    return {chr(c) for c in range(limit) if cs.contains(chr(c))}


def test_ranges_are_merged_and_sorted():
    cs = CharSet([(10, 20), (0, 5), (6, 9), (30, 40), (35, 50)])
    assert cs.ranges == ((0, 20), (30, 50))


def test_of_and_range():
    assert CharSet.of("cab").ranges == ((97, 99),)
    assert CharSet.range("0", "9") == DIGIT
    assert CharSet.of("").empty()


def test_any_covers_every_code_point():
    a = CharSet.any()
    assert a.size() == MAX_CP + 1
    assert a.contains("\x00") and a.contains(chr(MAX_CP))


def test_negate_is_an_involution():
    rng = random.Random(7)
    for _ in range(50):
        ranges = []
        for _ in range(rng.randrange(1, 5)):
            lo = rng.randrange(0, 300)
            ranges.append((lo, lo + rng.randrange(0, 20)))
        cs = CharSet(ranges)
        assert cs.negate().negate() == cs
        assert cs.intersect(cs.negate()).empty()
        assert cs.union(cs.negate()) == CharSet.any()


def test_negate_edges():
    assert CharSet().negate() == CharSet.any()
    assert CharSet.any().negate().empty()
    assert CharSet([(0, 0)]).negate().ranges == ((1, MAX_CP),)
    assert CharSet([(MAX_CP, MAX_CP)]).negate().ranges == ((0, MAX_CP - 1),)


def test_intersect_matches_set_semantics():
    rng = random.Random(11)
    for _ in range(60):
        a = CharSet([(lo, lo + rng.randrange(8)) for lo in rng.sample(range(120), 4)])
        b = CharSet([(lo, lo + rng.randrange(8)) for lo in rng.sample(range(120), 4)])
        assert members(a.intersect(b)) == members(a) & members(b)
        assert members(a.union(b)) == members(a) | members(b)
        assert a.overlaps(b) == bool(members(a) & members(b))


def test_size():
    assert DIGIT.size() == 10
    assert WORD.size() == 63
    assert SPACE.size() == 6


@pytest.mark.parametrize("name,sample,expected", [
    ("\\d", "7", True), ("\\d", "a", False), ("\\w", "_", True), ("\\w", "-", False),
    ("\\s", "\t", True), ("\\s", "x", False), (".", "\n", False), (".", "x", True),
    ("\\D", "a", True), ("\\W", " ", True), ("\\S", " ", False),
])
def test_named_classes_agree_with_re_on_ascii(name, sample, expected):
    assert NAMED[name].contains(sample) is expected
    assert bool(re.fullmatch(name, sample, re.ASCII)) is expected


@pytest.mark.parametrize("cs,order,expected", [
    (WORD, 0, "a"), (WORD, 1, "_"), (WORD, 2, "0"), (DIGIT, 0, "0"), (SPACE, 0, " "),
    (DOT, 1, "!"), (CharSet.of("Z"), 0, "Z"), (CharSet.of("\x01"), 0, "\x01"),
])
def test_pick_is_deterministic_and_prefers_printables(cs, order, expected):
    assert cs.pick(order) == expected
    assert cs.contains(cs.pick(order))


def test_pick_outside_the_preferred_alphabet():
    cs = CharSet.of("é")
    assert cs.pick() == "é"
    assert CharSet([(0x3000, 0x3010)]).pick(2) == "　"


def test_orders_are_permutations_of_one_alphabet():
    assert all(set(o) == set(ORDERS[0]) for o in ORDERS)
    assert all(len(o) == len(set(o)) for o in ORDERS)


def test_casefold_closes_ascii_letters_only():
    cs = CharSet.of("aZ5").casefold()
    assert members(cs) == {"a", "A", "z", "Z", "5"}
    assert CharSet.range("a", "c").casefold() == CharSet([(65, 67), (97, 99)])


@pytest.mark.parametrize("cs,text", [
    (DIGIT, "\\d"), (WORD, "\\w"), (SPACE, "\\s"), (DOT, "."), (CharSet.any(), "[\\s\\S]"),
    (DIGIT.negate(), "\\D"), (CharSet.of("a"), "a"), (CharSet.of("."), "\\."),
    (CharSet.of("ab"), "[ab]"), (CharSet.range("a", "f"), "[a-f]"),
    (CharSet.of("a").negate(), "[^a]"), (CharSet.of("-]"), "[\\-\\]]"),
])
def test_describe(cs, text):
    assert cs.describe() == text


@pytest.mark.parametrize("cs", [DIGIT, WORD, SPACE, CharSet.of("a-]^\\"),
                                CharSet.of(",;").negate(), CharSet.range("\x00", "\x1f")])
def test_describe_round_trips_through_re(cs):
    pat = re.compile(cs.describe(), re.ASCII)  # the model is ASCII for \w and \s
    for c in range(200):
        assert bool(pat.fullmatch(chr(c))) == cs.contains(chr(c)), chr(c)


@pytest.mark.parametrize("ch,in_class,out", [
    ("\n", False, "\\n"), ("*", False, "\\*"), ("*", True, "*"), ("]", True, "\\]"),
    ("-", True, "\\-"), ("-", False, "-"), ("\x7f", False, "\\x7f"), ("é", False, "\\u00e9"),
    ("\U0001f600", False, "\\U0001f600"),
])
def test_escape_char(ch, in_class, out):
    assert escape_char(ch, in_class) == out
    probe = f"[{out}]" if in_class else out
    assert re.fullmatch(probe, ch)
