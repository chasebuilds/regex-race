"""Parser: node kinds, source spans, flags, and the errors it raises."""

import re

import pytest

from regex_race.charset import DIGIT, WORD, CharSet
from regex_race.parser import Flags, ParseError, parse


def kinds(n):
    return [d.kind for d in n.walk()]


VALID = [
    r"a", r"abc", r"a|b|c", r"(a)(b)", r"(?:a)", r"(?P<n>a)(?P=n)", r"(a)\1", r"a*", r"a+?",
    r"a{2}", r"a{2,}", r"a{,3}", r"a{2,3}?", r"[a-z0-9_]", r"[^\s]", r"[]a]", r"[a-]",
    r"\d\w\s\D\W\S", r"\bword\B", r"^a$", r"\Aa\Z", r"(?=a)(?!b)(?<=c)(?<!d)", r"(?>a+)b",
    r"a*+b++c?+", r"(?i)abc", r"(?i:a)b", r"(?x) a b  # comment", r"\.\*\+\?\(\)\[\]\{\}",
    r"\n\t\r\f\v", r"\x41B", r"[\x00-\x1f]", r".", r"a{2,3}", r"x{,}",
]


@pytest.mark.parametrize("pattern", VALID)
def test_valid_patterns_parse_and_compile_in_python(pattern):
    rx = parse(pattern)
    assert rx.source == pattern
    assert 0 <= rx.root.start <= rx.root.end <= len(pattern)
    re.compile(pattern)  # every pattern here is also valid for CPython


INVALID = [
    ("(", "missing )"), ("a)", "unbalanced parenthesis"), ("[a", "unterminated character set"),
    ("a{3,1}", "min repeat greater than max repeat"), ("*a", "nothing to repeat"),
    ("a**", "multiple repeat"), ("[z-a]", "bad character range"),
    ("(?P<1>a)", "bad character in group name"),
    ("(?P=x)", "unknown group"), ("\\", "bad escape (end of pattern)"), (r"(a)\2", "invalid group"),
    ("(?<", "unknown extension"), ("(?Q)", "unknown extension"),
]


@pytest.mark.parametrize("pattern,msg", INVALID)
def test_invalid_patterns_raise_with_an_offset(pattern, msg):
    with pytest.raises(ParseError) as err:
        parse(pattern)
    assert msg in str(err.value)
    assert 0 <= err.value.pos <= len(pattern)
    with pytest.raises(re.error):
        re.compile(pattern)


def test_spans_cover_the_source_text():
    rx = parse(r"^(\w+\s?)*$")
    texts = {}
    for n in rx.root.walk():
        texts.setdefault(n.kind, rx.source[n.start:n.end])
    assert texts["repeat"] == r"(\w+\s?)*"
    assert texts["group"] == r"(\w+\s?)"
    assert texts["seq"] == rx.source


def test_every_node_has_a_unique_id_and_lookup():
    rx = parse(r"(a|b)*c{2,3}(?=d)")
    ids = [n.id for n in rx.nodes]
    assert len(ids) == len(set(ids))
    for n in rx.nodes:
        assert rx.node(n.id) is n


def test_repeat_bounds_and_modes():
    rx = parse(r"a*b+?c{2,}d{,4}e{3}f?+")
    reps = [n for n in rx.root.walk() if n.kind == "repeat"]
    got = [(n.min, n.max, n.mode) for n in reps]
    assert got == [(0, None, "greedy"), (1, None, "lazy"), (2, None, "greedy"),
                   (0, 4, "greedy"), (3, 3, "greedy"), (0, 1, "possessive")]


def test_brace_that_is_not_a_quantifier_is_a_literal():
    rx = parse(r"a{x}")
    assert "repeat" not in kinds(rx.root)
    assert re.fullmatch(r"a{x}", "a{x}")


def test_groups_and_names():
    rx = parse(r"(?P<year>\d{4})-(\d\d)(?:x)")
    assert rx.groups == 2
    assert rx.names == {"year": 1}
    g = [n for n in rx.root.walk() if n.kind == "group" and n.index]
    assert [n.index for n in g] == [1, 2]


def test_js_style_named_groups_and_backrefs():
    rx = parse(r"(?<w>a)\k<w>")
    assert rx.names == {"w": 1}
    assert [n.ref for n in rx.root.walk() if n.kind == "backref"] == [1]


def test_backref_by_name_and_number():
    for p in (r"(?P<x>a)(?P=x)", r"(a)\1"):
        rx = parse(p)
        assert rx.uses("backref")


def test_lookaround_fields():
    rx = parse(r"(?=a)(?!b)(?<=c)(?<!d)")
    looks = [(n.behind, n.negate) for n in rx.root.walk() if n.kind == "look"]
    assert looks == [(False, False), (False, True), (True, False), (True, True)]
    assert rx.uses("look") and not rx.uses("backref")


@pytest.mark.parametrize("pattern,akind", [
    ("^", "bol"), ("$", "eol"), (r"\A", "start"), (r"\Z", "end"), (r"\b", "wordb"),
    (r"\B", "nwordb"),
])
def test_assertions(pattern, akind):
    assert parse(pattern).root.akind == akind


def test_multiline_changes_anchor_kinds():
    assert parse("^", "m").root.akind == "mbol"
    assert parse("$", "m").root.akind == "meol"


def test_atomic_group():
    rx = parse(r"(?>ab|a)c")
    assert "atomic" in kinds(rx.root)


@pytest.mark.parametrize("pattern,flags,inside,outside", [
    ("a", "i", "A", "b"), ("(?i)a", "", "A", "b"), ("(?i:a)", "", "A", "b"),
    ("[a-c]", "i", "B", "d"), ("[^a]", "i", "b", "A"), (r"[^a-c\s]", "i", "D", "C"),
])
def test_ignore_case(pattern, flags, inside, outside):
    rx = parse(pattern, flags)
    char = next(n for n in rx.root.walk() if n.kind == "char")
    assert char.cs.contains(inside) and not char.cs.contains(outside)
    f = re.IGNORECASE if "i" in flags else 0
    assert re.fullmatch(pattern, inside, f) and not re.fullmatch(pattern, outside, f)


def test_scoped_flag_does_not_leak():
    rx = parse("(?i:a)b")
    chars = [n.cs for n in rx.root.walk() if n.kind == "char"]
    assert chars[0].contains("A") and not chars[1].contains("B")


def test_dotall_flag():
    assert not parse(".").root.cs.contains("\n")
    assert parse(".", "s").root.cs.contains("\n")
    assert parse("(?s).").root.cs.contains("\n")


def test_verbose_mode_skips_space_and_comments():
    rx = parse("(?x) a b  # trailing comment\n c")
    chars = [rx.source[n.start:n.end] for n in rx.root.walk() if n.kind == "char"]
    assert chars == ["a", "b", "c"]
    assert parse(r"(?x) a\ b").root.walk()[2].cs == CharSet.of(" ")


def test_inline_comment_group():
    rx = parse("a(?#note)b")
    assert [rx.source[n.start:n.end] for n in rx.root.walk() if n.kind == "char"] == ["a", "b"]


def test_classes():
    rx = parse(r"[\d_a-f]")
    assert rx.root.cs == DIGIT.union(CharSet.of("_")).union(CharSet.range("a", "f"))
    assert parse(r"[\w]").root.cs == WORD
    assert parse("[]a]").root.cs == CharSet.of("]a")
    assert parse("[a-]").root.cs == CharSet.of("a-")


def test_dot_and_negated_classes_are_not_merge_candidates():
    assert parse(".").root.merge is False
    assert parse("[^a]").root.merge is False
    assert parse("[ab]").root.merge is True


@pytest.mark.parametrize("text,expected", [
    ("", ""), ("i", "i"), ("mi", "im"), ("smix", "imsx"), ("gu", ""), ("iy", "i"),
])
def test_flags_parse_and_print(text, expected):
    assert Flags.parse(text).text() == expected


def test_unknown_flag():
    with pytest.raises(ParseError):
        Flags.parse("q")


def test_escapes_decode():
    rx = parse(r"\x41é\n\.")
    cs = [n.cs for n in rx.root.walk() if n.kind == "char"]
    assert cs == [CharSet.of("A"), CharSet.of("é"), CharSet.of("\n"), CharSet.of(".")]


def test_empty_pattern_and_empty_branch():
    assert parse("").root.kind in ("seq", "empty")
    rx = parse("a|")
    assert rx.root.kind == "alt" and len(rx.root.items) == 2


def test_repeat_counts_are_capped_lower_than_python():
    # CPython accepts {1001}; the parser refuses counts above 1000 to bound the NFA size.
    with pytest.raises(ParseError, match="repeat count too large"):
        parse("a{1001}")
    re.compile("a{1001}")
