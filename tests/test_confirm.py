"""Timed confirmation: child processes, the kill at the cap, and the growth fit."""

import time

import pytest

from regex_race.analyze import Attack, analyze
from regex_race.confirm import EXP_PUMPS, POLY_PUMPS, Point, confirm, fit, run_once


def test_run_once_times_a_fast_search():
    ms = run_once(r"^\d+$", 0, "123", timeout=10)
    assert ms is not None and 0 <= ms < 50


def test_run_once_kills_a_runaway_child():
    t0 = time.monotonic()
    ms = run_once(r"^(a+)+$", 0, "a" * 40 + "!", timeout=0.8)
    assert ms is None
    assert time.monotonic() - t0 < 5  # the child was killed, not waited for


def test_run_once_reports_child_errors():
    with pytest.raises(RuntimeError):
        run_once("(", 0, "x", timeout=10)


def test_confirm_exponential_stops_at_the_cap_or_the_stop_line():
    rep = analyze(r"^(a+)+$")
    t = confirm(rep.pattern, 0, rep.attack, True, cap_s=0.6, budget_s=6, stop_ms=60)
    assert t.growth in ("exponential", "superlinear")
    assert t.points and t.points[-1].ms is None or t.points[-1].ms > 60
    assert [p.pumps for p in t.points] == list(EXP_PUMPS[: len(t.points)])


def test_confirm_polynomial():
    rep = analyze(r"\s+$")
    t = confirm(rep.pattern, 0, rep.attack, False, cap_s=1.5, budget_s=8, stop_ms=40)
    assert t.growth == "polynomial", t.to_dict()
    assert [p.pumps for p in t.points] == list(POLY_PUMPS[: len(t.points)])


def test_confirm_budget_bounds_total_time():
    rep = analyze(r"\s+$")
    t0 = time.monotonic()
    confirm(rep.pattern, 0, rep.attack, False, cap_s=0.5, budget_s=1.0, stop_ms=10_000)
    assert time.monotonic() - t0 < 4


def pts(pairs):
    return [Point(k, n, ms) for k, n, ms in pairs]


@pytest.mark.parametrize("points,exp,growth,detail", [
    (pts([(16, 17, 1.0), (20, 21, 16.0)]), True, "exponential", "x2.00 per extra pump"),
    (pts([(16, 17, 1.0), (20, 21, None)]), True, "superlinear", "killed"),
    (pts([(16, 17, 1.0), (18, 19, 4.0), (20, 21, None)]), True, "exponential",
     "then killed at the cap"),
    (pts([(1000, 1000, 1.0), (2000, 2000, 4.0)]), False, "polynomial", "n^2.0"),
    (pts([(1000, 1000, 1.0), (2000, 2000, 8.0)]), False, "polynomial", "n^3.0"),
    (pts([(1000, 1000, 1.0), (2000, 2000, 2.0)]), False, "linear", "n^1.0"),
    (pts([(1000, 1000, 0.1), (2000, 2000, 0.2)]), False, "linear", "too fast"),
    (pts([]), False, "linear", "too fast"),
])
def test_fit(points, exp, growth, detail):
    g, d = fit(points, exp)
    assert g == growth and detail in d


def test_fit_survives_one_slow_sample():
    # modeled on a failed CI run: n^2 timings with the 2000 run slowed about 1.6 times.
    noisy = pts([(250, 251, 0.231), (500, 501, 0.913), (1000, 1001, 3.65),
                 (2000, 2001, 23.767), (4000, 4001, 57.75)])
    assert fit(noisy, False)[0] == "polynomial"
    # x2 per pump, with the second to last run slowed 3 times.
    g, d = fit(pts([(16, 17, 1.0), (18, 19, 4.0), (20, 21, 48.0), (22, 23, 64.0)]), True)
    assert g == "exponential" and "x2." in d


def test_fit_does_not_call_slow_growth_exponential():
    # x1.09 per pump is under the 1.15 line, so the slope decides: about n^1.0.
    g, d = fit(pts([(16, 1000, 1.0), (24, 2000, 2.0)]), True)
    assert g == "linear" and "n^1.0" in d


def test_attack_lengths_grow_with_pumps():
    atk = Attack("x", [("ab", "")], "!")
    assert [len(atk.build(k)) for k in (4, 8)] == [10, 18]


def test_confirm_times_the_call_that_was_analyzed():
    """Under fullmatch the attack fails as a whole and blows up; under search the same text
    matches its run of "a" at once, so timing the wrong call would report it as fast."""
    rep = analyze(r"(a+)+", mode="fullmatch")
    t = confirm(rep.pattern, 0, rep.attack, True, cap_s=0.6, budget_s=6, stop_ms=60,
                mode="fullmatch")
    assert t.growth in ("exponential", "superlinear"), t.to_dict()
    fast = run_once(rep.pattern, 0, rep.attack.build(32), timeout=5, mode="search")
    assert fast is not None and fast < 50


def test_run_once_rejects_an_unknown_mode():
    with pytest.raises(ValueError):
        run_once("a", 0, "a", timeout=5, mode="findall")
