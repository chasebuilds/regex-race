"""The command line: exit codes, formats and files, run in process and as a module."""

import json
import subprocess
import sys

import pytest

from regex_race import __version__
from regex_race.cli import build_parser, main


def run(capsys, *argv):
    code = main(list(argv))
    return code, capsys.readouterr().out


@pytest.mark.parametrize("pattern,code", [
    (r"(a+)+b", 1), (r"\s+$", 1), (r"^\d+$", 0), ("(", 2), (r"^(a+)+", 0),
])
def test_check_exit_codes(capsys, pattern, code):
    assert run(capsys, "check", pattern)[0] == code


def test_check_text(capsys):
    _, out = run(capsys, "check", r"^(\w+\s?)*$")
    assert out.startswith(f"regex-race {__version__}: /^(\\w+\\s?)*$/")
    assert "EXPONENTIAL" in out and "attack" in out and "rewrite" in out


def test_check_json(capsys):
    code, out = run(capsys, "check", r"(a+)+b", "--format", "json")
    doc = json.loads(out)
    assert code == 1 and doc["findings"][0]["verdict"] == "exponential"
    assert doc["findings"][0]["rewrites"]


def test_check_no_rewrite(capsys):
    _, out = run(capsys, "check", r"(a+)+b", "--format", "json", "--no-rewrite")
    assert json.loads(out)["findings"][0]["rewrites"] == []


def test_check_flags_and_flavor(capsys):
    assert run(capsys, "check", r"^(a|A)+$", "--flags", "i")[0] == 0
    assert run(capsys, "check", r"^(a|A)+$", "--flags", "i", "--flavor", "generic")[0] == 1


def test_check_mode(capsys):
    assert run(capsys, "check", r"(a+)+", "--mode", "fullmatch")[0] == 1
    assert run(capsys, "check", r"(a+)+", "--mode", "match")[0] == 0


def test_check_confirm(capsys):
    code, out = run(capsys, "check", r"\s+$", "--confirm", "--cap", "1", "--format", "json")
    timing = json.loads(out)["findings"][0]["timing"]
    assert code == 1 and timing["growth"] == "polynomial" and len(timing["points"]) >= 2


def write_tree(tmp_path):
    (tmp_path / "app.py").write_text("import re\nA = re.compile(r'^(a+)+$')\n", "utf-8")
    (tmp_path / "ui.js").write_text("const r = /\\s+$/;\n", "utf-8")
    (tmp_path / "ok.go").write_text("var r = regexp.MustCompile(`(a|a)*b`)\n", "utf-8")
    return tmp_path


def test_scan_text_and_gate(capsys, tmp_path):
    root = write_tree(tmp_path)
    code, out = run(capsys, "scan", str(root))
    assert code == 1
    assert "app.py:2:16" in out and "ui.js:1:11" in out
    assert "3 regexes in 3 files: 1 high, 0 medium, 1 low" in out


@pytest.mark.parametrize("fail_on,code", [("never", 0), ("high", 1), ("medium", 1), ("low", 1)])
def test_scan_fail_on(capsys, tmp_path, fail_on, code):
    assert run(capsys, "scan", str(write_tree(tmp_path)), "--fail-on", fail_on)[0] == code


def test_scan_exclude(capsys, tmp_path):
    root = write_tree(tmp_path)
    code, out = run(capsys, "scan", str(root), "--exclude", "app.py")
    assert code == 0 and "app.py" not in out


def test_scan_sarif_to_file(capsys, tmp_path):
    root = write_tree(tmp_path)
    out_file = tmp_path / "out" / "r.sarif"
    out_file.parent.mkdir()
    code, out = run(capsys, "scan", str(root), "--format", "sarif", "--output", str(out_file))
    assert code == 1 and out == ""
    doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert {r["ruleId"] for r in doc["runs"][0]["results"]} == {"redos-exponential",
                                                                "redos-polynomial"}


def test_scan_json_flavor_auto(capsys, tmp_path):
    root = write_tree(tmp_path)
    _, out = run(capsys, "scan", str(root), "--format", "json", "--fail-on", "never")
    flavors = {f["file"]: f["flavor"] for f in json.loads(out)["findings"]}
    assert flavors == {"app.py": "python", "ui.js": "generic", "ok.go": "generic"}


def test_scan_missing_path(capsys, tmp_path):
    code = main(["scan", str(tmp_path / "nope")])
    assert code == 2 and "no such path" in capsys.readouterr().err


def test_corpus_text(capsys):
    code, out = run(capsys, "corpus")
    assert code == 0
    assert "precision  96.2%  (76 of 79 flagged are vulnerable)" in out
    assert "recall     97.4%  (76 of 78 vulnerable are flagged)" in out
    assert "exact      124 of 129" in out


def test_corpus_json_and_file(capsys, tmp_path):
    p = tmp_path / "c.jsonl"
    p.write_text(json.dumps({"id": "exp-001", "pattern": "(a+)+b", "flags": "",
                             "expect": "exponential", "degree": None, "family": "x",
                             "probe": {"prefix": "", "pump": "a", "suffix": ""},
                             "note": "n"}) + "\n", encoding="utf-8")
    code, out = run(capsys, "corpus", "--file", str(p), "--format", "json")
    assert code == 0 and json.loads(out)["exact"] == 1


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0 and capsys.readouterr().out.strip() == f"regex-race {__version__}"


def test_subcommand_required(capsys):
    with pytest.raises(SystemExit) as e:
        main([])
    assert e.value.code == 2


def test_every_option_has_help():
    p = build_parser()
    sub = next(a for a in p._actions if a.dest == "cmd")
    for name, sp in sub.choices.items():
        for a in sp._actions:
            if a.option_strings and a.dest not in ("help", "format", "cap"):
                assert a.help, (name, a.dest)


def test_module_entry_point():
    import os
    from pathlib import Path

    src = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": src + os.pathsep + os.environ.get("PYTHONPATH", "")}
    done = subprocess.run([sys.executable, "-m", "regex_race", "check", r"^\d+$"],
                          capture_output=True, text=True, timeout=60, env=env)
    assert done.returncode == 0 and "SAFE" in done.stdout


def test_scan_offers_no_possessive_rewrite_to_javascript(capsys, tmp_path):
    (tmp_path / "a.js").write_text("const r = /(a+)+b/;\n", "utf-8")
    (tmp_path / "a.py").write_text("import re\nre.compile(r'(a+)+b')\n", "utf-8")
    _, out = run(capsys, "scan", str(tmp_path), "--format", "json")
    rules = {f["file"]: [w["rule"] for w in f["rewrites"]]
             for f in json.loads(out)["findings"]}
    assert "possessive-quantifier" not in rules["a.js"]
    assert "possessive-quantifier" in rules["a.py"]
