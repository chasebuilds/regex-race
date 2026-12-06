"""Command line: ``regex-race check``, ``regex-race scan`` and ``regex-race corpus``."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .analyze import Report, analyze
from .confirm import confirm
from .corpus import evaluate, label, load
from .output import Finding, should_fail, text_check, text_scan, to_json, to_sarif
from .rewrite import py_flags
from .scan import scan_paths


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="regex-race", description="Find catastrophic backtracking "
                                "(ReDoS) in regular expressions.")
    p.add_argument("--version", action="version", version=f"regex-race {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="analyze one pattern")
    c.add_argument("pattern")
    c.add_argument("--flags", default="", help="regex flags: any of i, s, m, x")
    c.add_argument("--flavor", choices=["python", "generic"], default="python",
                   help="engine to model: python (CPython re, the default) or generic "
                        "(JavaScript, Java, Ruby, PCRE)")
    c.add_argument("--mode", choices=["search", "match", "fullmatch"], default="search",
                   help="how the pattern is applied: search tries every start offset (the "
                        "default), match only the first, fullmatch the whole string")
    c.add_argument("--confirm", action="store_true",
                   help="time the attack against Python's re in a child process that is "
                        "killed at the cap")
    c.add_argument("--cap", type=float, default=2.0, help="seconds before a timed run is killed")
    c.add_argument("--format", choices=["text", "json"], default="text")
    c.add_argument("--no-rewrite", action="store_true", help="skip rewrite suggestions")

    s = sub.add_parser("scan", help="find regex literals in a source tree and analyze them")
    s.add_argument("paths", nargs="+", type=Path)
    s.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    s.add_argument("--output", type=Path, help="write the report here instead of stdout")
    s.add_argument("--fail-on", choices=["never", "low", "medium", "high"], default="high",
                   help="exit 1 if a finding is at least this severe (default: high)")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip files whose path matches GLOB (repeatable)")
    s.add_argument("--confirm", action="store_true", help="time every vulnerable pattern")
    s.add_argument("--cap", type=float, default=2.0)
    s.add_argument("--show-safe", action="store_true", help="list safe patterns too (text)")
    s.add_argument("--flavor", choices=["auto", "python", "generic"], default="auto",
                   help="engine to model; auto picks python for .py files, generic otherwise")

    k = sub.add_parser("corpus", help="score the static analyzer on the bundled corpus")
    k.add_argument("--format", choices=["text", "json"], default="text")
    k.add_argument("--file", type=Path, help="a corpus JSONL file instead of the bundled one")
    return p


def _color() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def _timed(f: Finding, cap: float, mode: str) -> None:
    r = f.report
    if r.attack and r.verdict in ("exponential", "polynomial"):
        f.timing = confirm(r.pattern, py_flags(r.flags), r.attack, r.verdict == "exponential",
                           cap_s=cap, mode=mode)


def cmd_check(a: argparse.Namespace) -> int:
    f = Finding(analyze(a.pattern, a.flags, rewrites=not a.no_rewrite, flavor=a.flavor,
                        mode=a.mode))
    if a.confirm:
        _timed(f, a.cap, a.mode)
    if a.format == "json":
        sys.stdout.write(to_json([f]))
    else:
        sys.stdout.write(text_check(f, _color()))
    if f.report.verdict == "error":
        return 2
    return 1 if f.report.severity != "none" else 0


def cmd_scan(a: argparse.Namespace) -> int:
    missing = [str(p) for p in a.paths if not p.exists()]
    if missing:
        print(f"regex-race: no such path: {', '.join(missing)}", file=sys.stderr)
        return 2
    cache: dict[tuple[str, str, str, str, bool, bool], Report] = {}
    findings: list[Finding] = []
    for lit in scan_paths(a.paths, a.exclude):
        flavor = a.flavor if a.flavor != "auto" else (
            "python" if lit.lang == "python" else "generic")
        js = lit.lang in ("javascript", "typescript")
        key = (lit.pattern, lit.flags, flavor, lit.mode, js, lit.spans)
        if key not in cache:
            cache[key] = analyze(lit.pattern, lit.flags, rewrites=True, flavor=flavor,
                                 mode=lit.mode, possessive=not js, spans=lit.spans)
        f = Finding(cache[key], lit)
        if a.confirm and f.counts:
            _timed(f, a.cap, lit.mode)
        findings.append(f)
    if a.format == "json":
        body = to_json(findings)
    elif a.format == "sarif":
        body = to_sarif(findings)
    else:
        body = text_scan(findings, _color() and a.output is None, a.show_safe)
    if a.output:
        a.output.write_text(body, encoding="utf-8")
    else:
        sys.stdout.write(body)
    return 1 if should_fail(findings, a.fail_on) else 0


def cmd_corpus(a: argparse.Namespace) -> int:
    entries = load(a.file)
    score = evaluate(entries)
    if a.format == "json":
        import json

        sys.stdout.write(json.dumps(score.to_dict(), indent=2) + "\n")
        return 0
    c = score.confusion()
    lines = [
        f"regex-race {__version__}: corpus of {len(entries)} patterns",
        f"  precision  {score.precision:.1%}  ({c['tp']} of {c['tp'] + c['fp']} flagged are "
        "vulnerable)",
        f"  recall     {score.recall:.1%}  ({c['tp']} of {c['tp'] + c['fn']} vulnerable are "
        "flagged)",
        f"  exact      {score.exact} of {len(entries)} (verdict and degree both right)",
    ]
    misses = score.misses()
    if misses:
        lines.append("  wrong:")
        for e, r in misses:
            tag = "" if r.proven else "  (unproven: lookaround or backreference)"
            lines.append(f"    {e['id']:9} /{e['pattern']}/  expected "
                         f"{label(e['expect'], e['degree'])}, got {label(r.verdict, r.degree)}"
                         f"{tag}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    return {"check": cmd_check, "scan": cmd_scan, "corpus": cmd_corpus}[a.cmd](a)
