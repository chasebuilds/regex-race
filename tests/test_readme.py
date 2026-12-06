"""The README states facts the code, the corpus and the CLI must back up."""

import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from regex_race import corpus
from regex_race.analyze import analyze
from regex_race.cli import build_parser, main
from regex_race.rewrite import SAMPLES

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
FLAT = " ".join(README.split())


def stated_test_count():
    m = re.search(r"The suite has \*\*(\d+)\*\* tests", README)
    assert m, "README states the test count"
    return int(m.group(1))


def test_collected_at_least_the_stated_count(request):
    assert len(request.session.items) >= stated_test_count()


def test_breakdown_adds_up_to_the_stated_count():
    rows = re.findall(r"^\| `(test_\w+\.py)` \| (\d+) \|", README, re.M)
    assert sum(int(n) for _, n in rows) == stated_test_count()
    assert {f for f, _ in rows} == {p.name for p in (ROOT / "tests").glob("test_*.py")}


@pytest.mark.parametrize("name", sorted(p.name for p in (ROOT / "tests").glob("test_*.py")))
def test_breakdown_row_matches_collection(name):
    m = re.search(rf"^\| `{name}` \| (\d+) \|", README, re.M)
    done = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q",
                           str(ROOT / "tests" / name)], capture_output=True, text=True,
                          cwd=ROOT, timeout=120)
    got = re.search(r"(\d+) tests? collected", done.stdout)
    assert m and got and int(m.group(1)) == int(got.group(1)), (name, done.stdout[-200:])


def test_js_test_count():
    files = sorted((ROOT / "tests/js").glob("*.test.mjs"))
    assert files
    m = re.search(r"plus (\d+)\s+`node --test` tests", README)
    assert m
    entries = len(corpus.load())
    lossless = [e for e in corpus.load() if not re.search(r"\(\?<?[=!]|\\[1-9]|\(\?P=|\\k<",
                                                          e["pattern"])]
    body = "".join(f.read_text("utf-8") for f in files)
    singles = len(re.findall(r"^test\(", body, re.M))
    assert int(m.group(1)) == entries + len(lossless) + singles


def test_corpus_numbers(score):
    c = Counter(e["expect"] for e in corpus.load())
    assert f"**129 hand-written patterns** ({c['exponential']} exponential, " \
        f"{c['polynomial']} polynomial, {c['safe']} safe)" in FLAT
    assert f"**{score.precision:.1%}** (76 of 79 flagged patterns are slow)" in FLAT
    assert f"**{score.recall:.1%}** (76 of 78 slow patterns are flagged)" in FLAT
    assert f"**{score.exact} of 129**" in FLAT


def test_every_miss_is_named(score):
    for e, _ in score.misses():
        assert f"`{e['pattern']}`" in README, e["id"]


def test_rewrite_coverage_number():
    vulnerable = [e for e in corpus.load() if e["expect"] != "safe"]
    covered = sum(bool(analyze(e["pattern"], e["flags"], rewrites=True).rewrites)
                  for e in vulnerable)
    assert f"**{covered} of {len(vulnerable)}**" in FLAT


def test_sample_count():
    assert f"{SAMPLES} seeded samples plus 7 attack strings" in FLAT
    assert f"same match or no match as the original on {SAMPLES + 7} strings" in README


def test_check_example_is_real_output(capsys):
    block = re.search(r"```text\n(regex-race 0\.1\.0: /\^\(\\w\+\\s\?\)\*\$/.*?)```", README,
                      re.S).group(1)
    main(["check", r"^(\w+\s?)*$"])
    out = capsys.readouterr().out
    shown = [ln for ln in block.splitlines()]
    i = next(k for k, ln in enumerate(shown) if ln.strip().startswith("measured"))
    j = next(k for k, ln in enumerate(shown) if ln.strip().startswith("rewrite"))
    without_timing = shown[:i] + shown[j:]  # timings vary run to run
    assert out.splitlines() == without_timing


def option_strings(sub):
    parser = build_parser()
    action = next(a for a in parser._actions if a.dest == "cmd")
    return {o for a in action.choices[sub]._actions for o in a.option_strings}


KNOWN = option_strings("check") | option_strings("scan") | option_strings("corpus")


@pytest.mark.parametrize("flag", sorted(set(re.findall(r"(?<![\w-])(--[a-z][a-z-]+)", README))))
def test_flags_in_readme_exist(flag):
    assert flag in KNOWN | {"--version", "--test"}, flag  # --test is node's


@pytest.mark.parametrize("sub", ["check", "scan", "corpus"])
def test_every_option_is_documented(sub):
    for opt in option_strings(sub) - {"-h", "--help"}:
        assert f"`{opt}" in README, (sub, opt)


@pytest.mark.parametrize("cmd", ["check", "scan", "corpus"])
def test_commands_are_documented(cmd):
    assert f"regex-race {cmd}" in README


def test_scanned_extensions_match_the_code():
    from regex_race.scan import LANGS

    for ext in LANGS:
        assert f"`{ext}`" in README, ext


def actions_snippet():
    return re.search(r"```yaml\n(name: redos\n.*?)```", README, re.S).group(1)


def test_actions_snippet_structure():
    y = actions_snippet()
    assert "permissions:\n  contents: read\n  security-events: write\n" in y
    assert "uses: github/codeql-action/upload-sarif@v4" in y
    assert "sarif_file: regex-race.sarif" in y and "if: always()" in y
    assert "\t" not in y
    for line in y.splitlines():
        assert (len(line) - len(line.lstrip(" "))) % 2 == 0, line


def test_actions_snippet_parses_as_yaml():
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(actions_snippet())
    job = doc["jobs"]["regex-race"]
    assert job["runs-on"] == "ubuntu-latest"
    runs = [s["run"] for s in job["steps"] if "run" in s]
    assert runs[-1].startswith("regex-race scan")
    upload = job["steps"][-1]
    assert upload["with"]["sarif_file"] in runs[-1]


def test_actions_snippet_commands_parse():
    for line in actions_snippet().splitlines():
        m = re.match(r"\s+- run: regex-race (.*)$", line)
        if m:
            args = build_parser().parse_args(m.group(1).split())
            assert args.format == "sarif" and args.fail_on == "high"
            assert str(args.output) == "regex-race.sarif"


def test_dogfood_job_runs_the_readme_scan_shape():
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "--fail-on high --format sarif --output regex-race.sarif" in ci


def test_relative_links_exist():
    for target in re.findall(r"\]\(([^)#]+)\)", README):
        if not target.startswith("http"):
            assert (ROOT / target).exists(), target


def test_every_screenshot_is_linked():
    for p in (ROOT / "docs/media").glob("*.png"):
        if p.name != "og.png":
            assert f"docs/media/{p.name}" in README, p.name
    assert "docs/media/hero.gif" in README


def test_limitations_cover_the_unproven_constructs():
    section = README.split("## Limitations", 1)[1].split("\n## ", 1)[0]
    for word in ("Lookaround", "backreferences", "not proven", "32", "ASCII", "fold"):
        assert word in section, word


def test_synthetic_note_and_no_published_package_claim():
    assert "**All data in this repo is synthetic.**" in README
    assert "pip install regex-race" not in README
