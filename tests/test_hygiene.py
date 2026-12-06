"""Repository hygiene: what a public repo must not contain, and what it must."""

import ast
import re
import sys
import tomllib
from pathlib import Path

import pytest

from regex_race import __version__

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".venv", "venv", ".git", ".pytest_cache", ".ruff_cache", "__pycache__", "build",
             "dist", "node_modules", "frames"}
TEXT = {".py", ".md", ".toml", ".yml", ".yaml", ".json", ".jsonl", ".csv", ".html", ".css",
        ".js", ".mjs", ".svg", ".txt", ""}
BINARY = {".png", ".gif"}
ALLOWED_URLS = ("https://github.com/chasebuilds/", "https://chasebuilds.github.io/",
                "https://img.shields.io/", "https://json.schemastore.org/",
                "http://www.w3.org/2000/svg", "http://localhost",
                "https://localhost", "http://127.0.0.1", "https://127.0.0.1")
AUTHOR = "Chase " + "Cai" + "cedo"
AUTHOR_FILES = {"LICENSE", "pyproject.toml", "README.md"}


def repo_files():
    out = []
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT)
        if p.is_file() and not (set(rel.parts) & SKIP_DIRS) and not any(
                part.endswith(".egg-info") for part in rel.parts):
            out.append(p)
    return sorted(out)


FILES = repo_files()
TEXT_FILES = [p for p in FILES if p.suffix in TEXT]
PY_FILES = [p for p in FILES if p.suffix == ".py"]
SRC_FILES = sorted((ROOT / "src" / "regex_race").glob("*.py"))
IDS = [p.relative_to(ROOT).as_posix() for p in TEXT_FILES]


def text(p):
    return p.read_text(encoding="utf-8")


def test_inventory():
    names = {p.relative_to(ROOT).as_posix() for p in FILES}
    for need in ("README.md", "LICENSE", "pyproject.toml", ".gitignore", ".gitattributes",
                 ".github/workflows/ci.yml", "docs/index.html", "docs/favicon.svg",
                 "docs/media/og.png", "docs/media/hero.gif", "docs/style.css", "docs/js/app.js",
                 "docs/js/worker.js", "docs/data/corpus.json", "docs/data/verify.json",
                 "tools/capture.mjs", "tools/make_fixtures.py", "tools/verify_corpus.py",
                 "src/regex_race/data/corpus.jsonl", "tests/js/fixtures/python_reports.json"):
        assert need in names, need
    assert {p.suffix for p in FILES} <= TEXT | BINARY


@pytest.mark.parametrize("path", TEXT_FILES, ids=IDS)
def test_text_file_is_clean(path):
    raw = path.read_bytes()
    body = raw.decode("utf-8")  # every text file is UTF-8
    assert chr(0x2014) not in body, "em dash"
    assert b"\r" not in raw, "CR line ending"
    assert not raw.startswith(b"\xef\xbb\xbf"), "byte order mark"
    ctrl = [c for c in body if ord(c) < 32 and c not in "\n\t"]
    assert ctrl == [], "control characters"
    assert raw.endswith(b"\n") or not raw, "missing final newline"


@pytest.mark.parametrize("path", TEXT_FILES, ids=IDS)
def test_no_local_paths_or_personal_info(path):
    body = text(path)
    assert not re.search(r"(?<![A-Za-z])[A-Za-z]:[\\/](?![\\/])", body), "drive-letter path"
    assert not re.search(r"(?<![\w.])/(Users|home)/[A-Za-z][\w.-]+/", body)
    for word in ("App" + "Data", "One" + "Drive", "Desk" + "top/", "Desk" + "top\\"):
        assert word not in body
    home = Path.home().name
    if len(home) >= 4:
        assert home.lower() not in body.lower()
    emails = re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", body)
    assert [e for e in emails if not e.endswith(("example.org", "example.com"))] == []
    if path.relative_to(ROOT).as_posix() not in AUTHOR_FILES:
        assert AUTHOR.split()[1] not in body


@pytest.mark.parametrize("path", TEXT_FILES, ids=IDS)
def test_urls_are_allowlisted(path):
    urls = re.findall(r"https?://[^\s\"'<>)\]`,;]+", text(path))
    assert [u for u in urls if not u.startswith(ALLOWED_URLS)] == []


# A secret scanner flags long hex and base64 runs; generated data stays below these lengths.
HEX_RUN = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])")
B64_RUN = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")


@pytest.mark.parametrize("path", TEXT_FILES, ids=IDS)
def test_no_secret_like_literals(path):
    body = text(path)
    assert [r for r in HEX_RUN.findall(body) if len(set(r.lower())) >= 6] == []
    runs = [r for r in B64_RUN.findall(body) if len(set(r)) >= 16]
    assert runs == []


@pytest.mark.parametrize("path", PY_FILES, ids=[p.relative_to(ROOT).as_posix() for p in PY_FILES])
def test_no_builtin_hash_or_global_random(path):
    tree = ast.parse(text(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            assert not (isinstance(f, ast.Name) and f.id == "hash"), "hash() is salted per run"
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) \
                    and f.value.id == "random":
                assert f.attr == "Random", f"module-level random.{f.attr}()"


@pytest.mark.parametrize("path", SRC_FILES, ids=[p.name for p in SRC_FILES])
def test_source_module_rules(path):
    tree = ast.parse(text(path))
    assert ast.get_docstring(tree) or path.name in ("__init__.py", "__main__.py")
    if path.name not in ("__init__.py", "__main__.py"):
        future = [n for n in tree.body if isinstance(n, ast.ImportFrom)
                  and n.module == "__future__"]
        assert future, "from __future__ import annotations"
    for node in ast.walk(tree):
        mods = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            mods = [node.module]
        for m in mods:
            top = m.split(".")[0]
            assert top in sys.stdlib_module_names or top == "regex_race", m


@pytest.mark.parametrize("path", SRC_FILES, ids=[p.name for p in SRC_FILES])
def test_public_functions_are_typed(path):
    tree = ast.parse(text(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
            args = [a for a in node.args.args if a.arg not in ("self", "cls")]
            assert all(a.annotation is not None for a in args), (path.name, node.name)
            assert node.returns is not None, (path.name, node.name)


def test_samples_use_a_seeded_rng():
    body = text(ROOT / "src/regex_race/rewrite.py")
    assert "random.Random(seed)" in body
    assert "random.seed(" not in body
    js = text(ROOT / "docs/js/rewrite.js")
    assert "Math.random" not in js and "export const SEED = 20260;" in js
    assert "Math.random" not in text(ROOT / "docs/js/app.js")


def test_no_network_in_the_package():
    for p in SRC_FILES:
        body = text(p)
        assert "urllib" not in body and "socket" not in body and "http.client" not in body


def test_only_confirm_starts_processes():
    for p in SRC_FILES:
        if p.name != "confirm.py":
            assert "subprocess" not in text(p), p.name
    body = text(ROOT / "src/regex_race/confirm.py")
    assert "timeout=" in body and "Popen" not in body


def test_pyproject_identity():
    meta = tomllib.loads(text(ROOT / "pyproject.toml"))
    proj = meta["project"]
    assert proj["name"] == "regex-race"
    assert proj["version"] == __version__
    assert proj["requires-python"] == ">=3.11"
    assert proj["license"] == "MIT"
    assert proj["authors"] == [{"name": AUTHOR}]
    assert proj.get("dependencies", []) == []
    assert proj["scripts"] == {"regex-race": "regex_race.cli:main"}
    dev = proj["optional-dependencies"]["dev"]
    assert all(any(d.startswith(n) for d in dev) for n in ("pytest", "ruff"))
    assert meta["tool"]["ruff"]["target-version"] == "py311"
    assert proj["urls"]["Homepage"] == "https://github.com/chasebuilds/regex-race"
    assert meta["tool"]["setuptools"]["package-data"]["regex_race"] == ["data/*"]


def test_license_text():
    lic = text(ROOT / "LICENSE")
    assert lic.startswith(f"MIT License\n\nCopyright (c) 2026 {AUTHOR}\n")
    assert "WITHOUT WARRANTY OF ANY KIND" in lic


def test_ci_workflow():
    ci = text(ROOT / ".github/workflows/ci.yml")
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert 'python: ["3.11", "3.14"]' in ci
    assert "ruff check ." in ci and "python -m pytest" in ci
    assert "permissions:\n  contents: read" in ci
    assert 'node: ["20", "22"]' in ci and "node --test tests/js/*.test.mjs" in ci
    assert "regex-race scan" in ci and "regex-race corpus" in ci
    assert "pip install -e \".[dev]\"" in ci


def test_gitignore():
    ignored = set(text(ROOT / ".gitignore").split())
    assert {".venv/", "__pycache__/", ".pytest_cache/", ".ruff_cache/", "*.egg-info/",
            "node_modules/", "*.sarif", "frames/"} <= ignored


def test_gitattributes_pins_line_endings():
    attrs = text(ROOT / ".gitattributes")
    assert attrs.startswith("* text=auto eol=lf\n")
    assert "*.png binary" in attrs and "*.gif binary" in attrs and "*.jsonl text eol=lf" in attrs


def test_media_sizes():
    import struct

    og = (ROOT / "docs/media/og.png").read_bytes()
    assert og[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", og[16:24]) == (1200, 630)
    gif = (ROOT / "docs/media/hero.gif").read_bytes()
    assert gif[:6] in (b"GIF89a", b"GIF87a")
    assert len(gif) < 6_000_000


def test_pages_head_uses_absolute_urls():
    page = text(ROOT / "docs/index.html")
    for prop in ("og:image", "og:url", "twitter:image"):
        m = re.search(rf'(?:property|name)="{prop}" content="([^"]+)"', page)
        assert m and m.group(1).startswith("https://chasebuilds.github.io/regex-race/"), prop
    assert 'content="https://chasebuilds.github.io/regex-race/media/og.png"' in page
    assert '<link rel="icon" type="image/svg+xml" href="favicon.svg">' in page


def test_pages_load_nothing_from_other_hosts():
    page = text(ROOT / "docs/index.html")
    assert not re.search(r'src="https?://', page)
    assert not re.search(r'rel="stylesheet" href="https?://', page)
    for js in (ROOT / "docs/js").glob("*.js"):
        assert "fetch('http" not in text(js) and 'fetch("http' not in text(js)
