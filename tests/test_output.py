"""Text, JSON and SARIF output, the summary line, and the --fail-on gate."""

import json

import pytest

from regex_race import __version__
from regex_race.analyze import analyze
from regex_race.confirm import Point, Timing
from regex_race.output import (
    LEVEL,
    RULES,
    SARIF_SCHEMA,
    Finding,
    attack_text,
    should_fail,
    summary,
    text_check,
    text_scan,
    to_json,
    to_sarif,
)
from regex_race.scan import Literal


def finding(pattern, path="a.py", engine="backtracking", line=3, col=5):
    lit = Literal(path, line, col, "python", pattern, "", engine)
    return Finding(analyze(pattern, rewrites=True), lit)


FINDINGS = [finding(r"(a+)+b"), finding(r"\w+\s*\w+\s*\w+x", "b.js"), finding(r"\s+$"),
            finding(r"^\d+$"), finding("("), finding(r"(a|a)*b", "c.go", "re2")]


def test_attack_text():
    assert attack_text(analyze(r"(a+)+b")) == '"aa" + "a" * n'
    assert attack_text(analyze(r"\s+$")) == '" " * n + "a"'
    assert attack_text(analyze(r"^\d+$")) == ""


def test_check_text_has_caret_under_the_span():
    out = text_check(Finding(analyze(r"^(\w+\s?)*$", rewrites=True)))
    lines = out.splitlines()
    assert lines[0] == f"regex-race {__version__}: /^(\\w+\\s?)*$/"
    where = next(i for i, ln in enumerate(lines) if ln.strip().startswith("where"))
    pat_line, caret = lines[where], lines[where + 1]
    start = pat_line.index("^(\\w")
    assert caret[start + 1:start + 1 + len("(\\w+\\s?)*")] == "^" * len("(\\w+\\s?)*")
    assert "EXPONENTIAL" in out and "rewrite" in out


def test_check_text_safe_and_error():
    assert "SAFE" in text_check(Finding(analyze(r"^\d+$")))
    assert "error" in text_check(Finding(analyze("(")))


def test_color_only_when_asked():
    f = Finding(analyze(r"(a+)+b"))
    assert "\x1b[" not in text_check(f)
    assert "\x1b[" in text_check(f, color=True)


def test_summary_buckets():
    s = summary(FINDINGS)
    assert s == {"regexes": 6, "files": 3, "high": 1, "medium": 1, "low": 1, "safe": 1,
                 "unparsed": 1, "linear_engine": 1}


def test_text_scan_lists_vulnerable_and_errors_only_by_default():
    out = text_scan(FINDINGS)
    assert "a.py:3:5  /(a+)+b/" in out and "/^\\d+$/" not in out
    assert "error" in out
    assert out.rstrip().endswith("6 regexes in 3 files: 1 high, 1 medium, 1 low, 1 safe, "
                                 "1 not parsed, 1 only on a linear-time engine")
    assert "/^\\d+$/" in text_scan(FINDINGS, show_safe=True)


def test_json_round_trip():
    doc = json.loads(to_json(FINDINGS))
    assert doc["tool"] == "regex-race" and doc["version"] == __version__
    assert doc["summary"] == summary(FINDINGS)
    first = doc["findings"][0]
    assert (first["file"], first["line"], first["column"]) == ("a.py", 3, 5)
    assert first["verdict"] == "exponential" and first["attack"]["pumps"][0]["pump"] == "a"


def test_json_includes_timing():
    f = finding(r"(a+)+b")
    f.timing = Timing([Point(4, 6, 0.1), Point(8, 10, None)], "superlinear", "killed", True)
    d = json.loads(to_json([f]))["findings"][0]
    assert d["timing"]["killed"] is True and d["timing"]["points"][1]["ms"] is None


def sarif():
    return json.loads(to_sarif(FINDINGS))


def test_sarif_envelope():
    doc = sarif()
    assert doc["$schema"] == SARIF_SCHEMA and doc["version"] == "2.1.0"
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "regex-race" and driver["version"] == __version__
    assert driver["informationUri"].startswith("https://github.com/chasebuilds/regex-race")
    assert [r["id"] for r in driver["rules"]] == sorted(RULES)


def test_sarif_rules_carry_security_severity():
    for rule in sarif()["runs"][0]["tool"]["driver"]["rules"]:
        assert float(rule["properties"]["security-severity"]) > 0
        assert "security" in rule["properties"]["tags"]
        assert rule["shortDescription"]["text"] and rule["fullDescription"]["text"]


def test_sarif_results_only_for_backtracking_findings():
    results = sarif()["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["redos-exponential", "redos-polynomial",
                                              "redos-polynomial"]
    assert [r["level"] for r in results] == ["error", "warning", "note"]
    loc = results[0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "a.py"
    assert loc["region"] == {"startLine": 3, "startColumn": 5}
    assert "Attack:" in results[0]["message"]["text"]
    assert "Safe rewrite:" in results[0]["message"]["text"]


def test_sarif_uris_use_forward_slashes():
    for r in sarif()["runs"][0]["results"]:
        assert "\\" not in r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_levels():
    assert LEVEL == {"high": "error", "medium": "warning", "low": "note"}


@pytest.mark.parametrize("fail_on,expected", [
    ("never", False), ("high", True), ("medium", True), ("low", True),
])
def test_should_fail(fail_on, expected):
    assert should_fail(FINDINGS, fail_on) is expected


@pytest.mark.parametrize("fail_on,expected", [("high", False), ("medium", False), ("low", True)])
def test_should_fail_threshold(fail_on, expected):
    assert should_fail([finding(r"\s+$")], fail_on) is expected


def test_re2_findings_never_fail_the_build():
    assert not should_fail([finding(r"(a+)+b", engine="re2")], "low")
    assert not Finding(analyze(r"(a+)+b"), Literal("x.go", 1, 1, "go", "(a+)+b", "",
                                                   "re2")).counts
