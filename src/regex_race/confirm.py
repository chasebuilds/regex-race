"""Timed confirmation: run the attack against Python's re in a child process, kill on timeout.

Each input size runs the same call the pattern was analyzed for (``search``, ``match``
or ``fullmatch``) in its own short-lived ``python -I -S`` child through
``subprocess.run(timeout=...)``, which kills the child when the timeout expires. The
parent never executes the vulnerable pattern itself, so a catastrophic case costs at
most the time cap.
"""

from __future__ import annotations

import json
import math
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field
from itertools import combinations

from .analyze import Attack

CHILD = r"""
import json, re, sys, time
job = json.loads(sys.stdin.read())
rx = re.compile(job["pattern"], job["flags"])
run = getattr(rx, job["mode"])
text = job["text"]
best = None
for _ in range(job["repeat"]):
    t0 = time.perf_counter()
    run(text)
    dt = (time.perf_counter() - t0) * 1000.0
    best = dt if best is None else min(best, dt)
print(json.dumps({"ms": best}))
"""

EXP_PUMPS = (4, 8, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32)
POLY_PUMPS = (250, 500, 1000, 2000, 4000, 8000, 16000, 32000)


@dataclass
class Point:
    pumps: int
    length: int
    ms: float | None  # None: killed at the cap

    def to_dict(self) -> dict:
        return {"pumps": self.pumps, "length": self.length,
                "ms": None if self.ms is None else round(self.ms, 3)}


@dataclass
class Timing:
    points: list[Point] = field(default_factory=list)
    growth: str = "linear"
    detail: str = ""
    killed: bool = False

    def to_dict(self) -> dict:
        return {"points": [p.to_dict() for p in self.points], "growth": self.growth,
                "detail": self.detail, "killed": self.killed}


def run_once(pattern: str, flags: int, text: str, timeout: float, repeat: int = 1,
             mode: str = "search") -> float | None:
    """Milliseconds for one re.search (or re.match, re.fullmatch: mode) in a child process,
    or None if it hit the timeout."""
    if mode not in ("search", "match", "fullmatch"):
        raise ValueError(f"unknown mode {mode!r}")
    job = json.dumps({"pattern": pattern, "flags": flags, "text": text, "repeat": repeat,
                      "mode": mode})
    try:
        done = subprocess.run([sys.executable, "-I", "-S", "-c", CHILD], input=job,
                              capture_output=True, text=True, timeout=timeout,
                              encoding="utf-8")
    except subprocess.TimeoutExpired:
        return None
    if done.returncode != 0:
        raise RuntimeError(done.stderr.strip().splitlines()[-1] if done.stderr else "child failed")
    return float(json.loads(done.stdout)["ms"])


def confirm(pattern: str, flags: int, attack: Attack, exponential: bool,
            cap_s: float = 2.0, budget_s: float = 10.0, stop_ms: float = 400.0,
            mode: str = "search") -> Timing:
    """Time the attack at growing pump counts until a run passes stop_ms, hits the cap,
    or the total budget runs out; then classify the growth."""
    pumps = EXP_PUMPS if exponential else POLY_PUMPS
    timing = Timing()
    deadline = time.monotonic() + budget_s
    for k in pumps:
        left = deadline - time.monotonic()
        if left <= 0.2:
            break
        text = attack.build(k)
        ms = run_once(pattern, flags, text, timeout=min(cap_s, left) + 0.5, repeat=2, mode=mode)
        timing.points.append(Point(k, len(text), ms))
        if ms is None:
            timing.killed = True
            break
        if ms > stop_ms:
            break
    timing.growth, timing.detail = fit(timing.points, exponential)
    return timing


def fit(points: list[Point], exponential: bool) -> tuple[str, str]:
    """Classify measured growth from (pumps, ms) points above the noise floor.

    Takes the median slope over every pair of the last four such points, so one run
    slowed by a busy machine does not decide the answer.
    """
    usable = [p for p in points if p.ms is not None and p.ms >= 0.5]
    killed = any(p.ms is None for p in points)
    if len(usable) < 2:
        if killed:
            return "superlinear", "killed at the time cap before a fit was possible"
        return "linear", "too fast to measure: under 0.5 ms at every size"
    pairs = [(a, b, math.log((b.ms or 1.0) / (a.ms or 1.0)))
             for a, b in combinations(usable[-4:], 2)]
    if exponential:
        per = math.exp(statistics.median(d / max(1, b.pumps - a.pumps) for a, b, d in pairs))
        if per >= 1.15:
            note = ", then killed at the cap" if killed else ""
            return "exponential", f"x{per:.2f} per extra pump{note}"
    slope = statistics.median(d / math.log(b.length / a.length) for a, b, d in pairs)
    if slope >= 1.5:
        return "polynomial", f"about n^{slope:.1f}" + (", then killed at the cap" if killed else "")
    return "linear", f"about n^{slope:.1f}"
