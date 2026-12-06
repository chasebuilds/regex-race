"""Text, JSON and SARIF 2.1.0 output for single checks and source scans."""

from __future__ import annotations

import json
import textwrap
from dataclasses import dataclass

from . import __version__
from .analyze import SEVERITY_RANK, Report, _show
from .confirm import Timing
from .scan import Literal

HOME = "https://github.com/chasebuilds/regex-race"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"high": "error", "medium": "warning", "low": "note"}
RULES = {
    "redos-exponential": ("Exponential backtracking (ReDoS)",
                          "A loop in the pattern can read the same text along two paths, so a "
                          "failing input of length n costs about 2^n steps.", "7.5"),
    "redos-polynomial": ("Polynomial backtracking (ReDoS)",
                         "Two loops, or a loop and re.search's retry at every offset, can "
                         "divide the same text in many ways: n^2 or n^3 steps on a failing "
                         "input.", "5.3"),
}


@dataclass
class Finding:
    """A report tied to where the pattern came from (None for a single check)."""

    report: Report
    literal: Literal | None = None
    timing: Timing | None = None

    @property
    def counts(self) -> bool:
        """Whether this finding can fail a CI run: vulnerable and a backtracking engine."""
        return self.report.severity != "none" and (
            self.literal is None or self.literal.engine == "backtracking")

    @property
    def rule(self) -> str:
        return "redos-exponential" if self.report.verdict == "exponential" else "redos-polynomial"

    def to_dict(self) -> dict:
        d: dict = {}
        if self.literal:
            lit = self.literal
            d.update(file=lit.path, line=lit.line, column=lit.col, language=lit.lang,
                     engine=lit.engine)
        d.update(self.report.to_dict())
        if self.timing:
            d["timing"] = self.timing.to_dict()
        return d


def attack_text(r: Report) -> str:
    if not r.attack:
        return ""
    parts = [_show(r.attack.prefix)] if r.attack.prefix else []
    for pump, glue in r.attack.pumps:
        parts.append(f"{_show(pump)} * n")
        if glue:
            parts.append(_show(glue))
    if r.attack.suffix:
        parts.append(_show(r.attack.suffix))
    return " + ".join(parts)


def _wrap(label: str, text: str, width: int = 92) -> list[str]:
    lines = textwrap.wrap(text, width - 12) or [""]
    return [f"  {label:<9} {lines[0]}"] + [f"  {'':<9} {ln}" for ln in lines[1:]]


def report_lines(f: Finding, color: bool = False) -> list[str]:
    r = f.report

    def paint(s: str, code: str) -> str:
        return f"\x1b[{code}m{s}\x1b[0m" if color else s

    sev = r.severity
    tone = {"high": "31;1", "medium": "33;1", "low": "33", "none": "32"}[sev]
    out: list[str] = []
    if r.verdict == "error":
        return [f"  {'error':<9} {r.error}"]
    head = {"exponential": "EXPONENTIAL", "polynomial": "POLYNOMIAL", "safe": "SAFE"}[r.verdict]
    verdict = f"{head} {r.complexity}"
    if sev != "none":
        verdict += f", severity {sev}"
    if f.literal and f.literal.engine == "re2":
        verdict += " (Go regexp is RE2: linear time, not exploitable there)"
    out.append(f"  {'verdict':<9} {paint(verdict, tone)}")
    if r.span:
        s, e = r.span
        out.append(f"  {'where':<9} {r.pattern}")
        out.append(f"  {'':<9} {' ' * s}{paint('^' * max(1, e - s), tone)}")
    out.extend(_wrap("why", r.explain))
    if r.attack:
        out.extend(_wrap("attack", attack_text(r)))
    if f.timing:
        pts = ", ".join(f"n={p.length}: " + ("killed" if p.ms is None else f"{p.ms:.1f} ms")
                        for p in f.timing.points)
        out.extend(_wrap("measured", f"{pts}. {f.timing.growth}, {f.timing.detail}"))
    for rw in r.rewrites:
        out.extend(_wrap("rewrite", f"{rw['pattern']}   {rw['complexity']}, {rw['why']}; "
                                    "same match or no match as the original on "
                                    f"{rw['checked']} strings"))
    if r.verdict != "safe" and not r.rewrites and r.proven and sev != "none":
        out.extend(_wrap("rewrite", "none of the known rewrites passed verification"))
    for n in r.notes:
        out.extend(_wrap("note", n))
    return out


def text_check(f: Finding, color: bool = False) -> str:
    return "\n".join([f"regex-race {__version__}: /{f.report.pattern}/{f.report.flags}",
                      *report_lines(f, color)]) + "\n"


def summary(findings: list[Finding]) -> dict:
    by = {"high": 0, "medium": 0, "low": 0}
    safe = errors = linear_engine = 0
    for f in findings:
        if f.report.verdict == "error":
            errors += 1
        elif not f.counts and f.report.severity != "none":
            linear_engine += 1
        elif f.report.severity == "none":
            safe += 1
        else:
            by[f.report.severity] += 1
    files = len({f.literal.path for f in findings if f.literal})
    return {"regexes": len(findings), "files": files, **by, "safe": safe,
            "unparsed": errors, "linear_engine": linear_engine}


def text_scan(findings: list[Finding], color: bool = False, show_safe: bool = False) -> str:
    out = [f"regex-race {__version__}: scan"]
    for f in findings:
        if f.report.severity == "none" and f.report.verdict != "error" and not show_safe \
                and not (f.literal and f.literal.engine == "re2" and f.report.verdict != "safe"):
            continue
        lit = f.literal
        assert lit is not None
        out.append("")
        out.append(f"{lit.path}:{lit.line}:{lit.col}  /{f.report.pattern}/{f.report.flags}")
        out.extend(report_lines(f, color))
    s = summary(findings)
    out.append("")
    out.append(f"{s['regexes']} regexes in {s['files']} files: {s['high']} high, {s['medium']} "
               f"medium, {s['low']} low, {s['safe']} safe, {s['unparsed']} not parsed"
               + (f", {s['linear_engine']} only on a linear-time engine"
                  if s["linear_engine"] else ""))
    return "\n".join(out) + "\n"


def to_json(findings: list[Finding]) -> str:
    return json.dumps({"tool": "regex-race", "version": __version__,
                       "summary": summary(findings),
                       "findings": [f.to_dict() for f in findings]}, indent=2,
                      ensure_ascii=False) + "\n"


def to_sarif(findings: list[Finding]) -> str:
    results = []
    used: list[str] = []
    for f in findings:
        if not f.counts or f.literal is None:
            continue
        r = f.report
        if f.rule not in used:
            used.append(f.rule)
        parts = [f"{r.complexity} backtracking in /{r.pattern}/: {r.explain}"]
        if r.attack:
            parts.append(f"Attack: {attack_text(r)}.")
        if r.rewrites:
            parts.append(f"Safe rewrite: {r.rewrites[0]['pattern']}")
        results.append({
            "ruleId": f.rule,
            "level": LEVEL[r.severity],
            "message": {"text": " ".join(parts)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.literal.path},
                "region": {"startLine": f.literal.line, "startColumn": f.literal.col},
            }}],
            "properties": {"severity": r.severity, "complexity": r.complexity,
                           "proven": r.proven},
        })
    rules = []
    for rid in sorted(RULES):
        name, text, score = RULES[rid]
        rules.append({"id": rid, "name": name.replace(" ", "").replace("(ReDoS)", ""),
                      "shortDescription": {"text": name},
                      "fullDescription": {"text": text},
                      "helpUri": HOME + "#what-it-finds",
                      "properties": {"tags": ["security", "redos"], "security-severity": score}})
    doc = {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "regex-race", "version": __version__,
                            "informationUri": HOME, "rules": rules}},
        "results": results,
    }]}
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def should_fail(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "never":
        return False
    need = SEVERITY_RANK[fail_on]
    return any(f.counts and SEVERITY_RANK[f.report.severity] >= need for f in findings)
