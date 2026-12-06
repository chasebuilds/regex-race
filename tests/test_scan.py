"""Extracting regex literals from Python, JavaScript, TypeScript, Go, Java and Ruby."""

from pathlib import Path

import pytest

from regex_race.scan import (
    LANGS,
    extract,
    extract_go,
    extract_java,
    extract_js,
    extract_python,
    line_col,
    scan_paths,
    unescape_string,
    walk,
)


def pats(lits):
    return [(lit.pattern, lit.flags) for lit in lits]


# ---- Python ----------------------------------------------------------------------------

def test_python_calls_and_flags():
    src = (
        "import re\n"
        "A = re.compile(r'(a+)+b')\n"
        "re.search('\\\\d+', s, re.I | re.M)\n"
        "re.sub(r'x', '', s, 0, re.DOTALL)\n"
        "re.findall(pattern=r'y', string=s)\n"
        "re.match(r'z', s, flags=re.VERBOSE)\n"
    )
    assert pats(extract_python(src)) == [("(a+)+b", ""), ("\\d+", "im"), ("x", "s"),
                                         ("z", "x")]


def test_python_match_and_fullmatch_modes():
    src = "re.match(r'a', s)\nre.fullmatch(r'b', s)\nre.search(r'c', s)\nre.compile(r'd')\n"
    assert [lit.mode for lit in extract_python(src)] == ["match", "fullmatch", "search",
                                                         "search"]


def test_python_positions_are_one_based():
    lit = extract_python("x = 1\ny = re.compile('a')\n")[0]
    assert (lit.line, lit.col) == (2, 16)


def test_python_ignores_non_literals_and_other_modules():
    src = "re.compile(p)\nfoo.compile('a')\nre.escape('b')\nregex.compile('c')\n"
    assert pats(extract_python(src)) == [("c", "")]


def test_python_bytes_and_syntax_errors():
    assert pats(extract_python("re.compile(b'\\\\w+')")) == [("\\w+", "")]
    assert extract_python("def broken(:\n") == []


# ---- JavaScript, TypeScript, Ruby -------------------------------------------------------

@pytest.mark.parametrize("src,expected", [
    ("const r = /a+b/g;", [("a+b", "")]),
    ("x.match(/^\\s+$/im)", [("^\\s+$", "im")]),
    ("if (/[/]x/.test(s)) {}", [("[/]x", "")]),
    ("return /a\\/b/", [("a\\/b", "")]),
    ("const r = new RegExp('(a|a)*', 'i')", [("(a|a)*", "i")]),
    ("RegExp(\"\\\\d+\")", [("\\d+", "")]),
    ("const s = 'not /a regex/';", []),
    ("a = b / c / d;", []),
    ("// comment /x+/\n/* block /y+/ */ z = /k/", [("k", "")]),
    ("const t = `a ${ /in/.source } /b/`;", []),
    ("const t = `${x}` + /after/u", [("after", "")]),
    ("const h = `<li>${f(`<b>${y}</b>`)}</li>`; r = /n+/", [("n+", "")]),
    ("arr.map(x => x)\n/z/.test(s)", []),
])
def test_js_lexer(src, expected):
    assert pats(extract_js(src)) == expected


def test_js_positions():
    lit = extract_js("let a = 1;\n  s.replace(/x+/g, '')")[0]
    assert (lit.line, lit.col) == (2, 13)


def test_typescript_uses_the_js_lexer():
    lits = extract("const r: RegExp = /^(a+)+$/;", "a.ts", ".ts")
    assert pats(lits) == [("^(a+)+$", "")] and lits[0].lang == "typescript"


@pytest.mark.parametrize("src,expected", [
    ("x =~ /a+b/i", [("a+b", "i")]),
    ("r = %r{(a+)+}m", [("(a+)+", "m")]),
    ("Regexp.new('\\\\d+')", [("\\d+", "")]),
    ("# comment /x/\ny = 1", []),
    ("puts `ls`\nz = /q/", [("q", "")]),
])
def test_ruby(src, expected):
    assert pats(extract_js(src, lang="ruby")) == expected


# ---- Go and Java ------------------------------------------------------------------------

def test_go_raw_and_interpreted_strings():
    src = 'a := regexp.MustCompile(`(a+)+$`)\nb, _ := regexp.Compile("\\\\d+\\\\.")\n'
    lits = extract_go(src)
    assert pats(lits) == [("(a+)+$", ""), ("\\d+\\.", "")]
    assert {lit.engine for lit in lits} == {"re2"}


def test_java_calls_and_flags():
    src = ('Pattern p = Pattern.compile("(a|a)*\\\\d", Pattern.CASE_INSENSITIVE);\n'
           's.matches("x+y");\ns.replaceAll("\\\\s+$", "");\n')
    assert pats(extract_java(src)) == [("(a|a)*\\d", "i"), ("x+y", ""), ("\\s+$", "")]


@pytest.mark.parametrize("body,out", [
    ("a\\nb", "a\nb"), ("\\x41", "A"), ("\\u00e9", "é"), ("\\\\d", "\\d"), ("\\'", "'"),
    ("\\q", "q"), ("plain", "plain"),
])
def test_unescape_string(body, out):
    assert unescape_string(body) == out


def test_line_col():
    assert line_col("ab\ncd", 0) == (1, 1)
    assert line_col("ab\ncd", 4) == (2, 2)


@pytest.mark.parametrize("suffix", sorted(LANGS))
def test_every_language_routes_to_an_extractor(suffix):
    sample = {
        "python": "re.compile('a+')", "go": "regexp.MustCompile(`a+`)",
        "java": 'Pattern.compile("a+")',
    }.get(LANGS[suffix], "x = /a+/")
    assert pats(extract(sample, "f" + suffix, suffix)) == [("a+", "")]


def test_unknown_suffix():
    assert extract("/a/", "f.txt", ".txt") == []


# ---- walking a tree ----------------------------------------------------------------------

def make_tree(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("import re\nre.compile(r'(a+)+b')\n", "utf-8")
    (tmp_path / "src" / "b.js").write_text("const r = /\\s+$/;\n", "utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "c.js").write_text("const r = /x/;\n", "utf-8")
    (tmp_path / "notes.txt").write_text("/y/\n", "utf-8")
    (tmp_path / "gen").mkdir()
    (tmp_path / "gen" / "d.js").write_text("const r = /z/;\n", "utf-8")
    return tmp_path


def test_walk_skips_vendored_dirs_and_other_files(tmp_path):
    root = make_tree(tmp_path)
    shown = [s for _, s in walk([root])]
    assert shown == ["gen/d.js", "src/a.py", "src/b.js"]


def test_walk_exclude_globs(tmp_path):
    root = make_tree(tmp_path)
    assert [s for _, s in walk([root], ["gen/*"])] == ["src/a.py", "src/b.js"]


def test_walk_accepts_a_single_file(tmp_path):
    root = make_tree(tmp_path)
    assert len(walk([root / "src" / "a.py"])) == 1


def test_scan_paths(tmp_path):
    root = make_tree(tmp_path)
    lits = scan_paths([root])
    assert [(lit.path, lit.pattern) for lit in lits] == [
        ("gen/d.js", "z"), ("src/a.py", "(a+)+b"), ("src/b.js", "\\s+$")]


def test_scan_survives_undecodable_files(tmp_path):
    (tmp_path / "bad.js").write_bytes(b"\xff\xfe /a/ \x00")
    (tmp_path / "ok.js").write_text("x = /b/", "utf-8")
    assert [lit.pattern for lit in scan_paths([tmp_path])][-1] == "b"


def test_walk_reports_paths_relative_to_the_working_directory(tmp_path, monkeypatch):
    """`scan src` must report src/a.py, not a.py, or SARIF locations point at nothing."""
    make_tree(tmp_path)
    monkeypatch.chdir(tmp_path)
    assert [s for _, s in walk([Path("src")])] == ["src/a.py", "src/b.js"]
    assert [s for _, s in walk([tmp_path / "src"])] == ["src/a.py", "src/b.js"]
    assert [s for _, s in walk([Path("src")], ["a.py"])] == ["src/b.js"]


def test_python_calls_that_use_the_matched_text_are_marked():
    src = "import re\nre.sub(r'\\s+$', '', s)\nre.search(r'\\s+$', s)\nre.findall(r'x+y', s)\n"
    assert [lit.spans for lit in extract_python(src)] == [True, False, True]
