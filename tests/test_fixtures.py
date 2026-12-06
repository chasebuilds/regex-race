"""Generated files the browser and the JS tests read must match the current Python code."""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("make_fixtures", ROOT / "tools/make_fixtures.py")
make_fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_fixtures)


@pytest.mark.parametrize("rel", sorted(make_fixtures.OUTPUTS))
def test_generated_file_is_fresh(rel):
    want = make_fixtures.dump(make_fixtures.OUTPUTS[rel]())
    have = (ROOT / rel).read_text(encoding="utf-8")
    assert have == want, f"{rel} is stale: run python tools/make_fixtures.py"


def test_parity_fixture_covers_both_flavors():
    data = json.loads((ROOT / "tests/js/fixtures/python_reports.json").read_text("utf-8"))
    assert len(data) == 129
    assert all(set(v) == {"python", "generic"} for v in data.values())
    differ = [k for k, v in data.items() if v["python"]["verdict"] != v["generic"]["verdict"]]
    assert len(differ) >= 7  # the folded-alternation family


def test_corpus_page_score_matches(score):
    page = json.loads((ROOT / "docs/data/corpus.json").read_text("utf-8"))
    assert page["score"] == score.to_dict()
    assert [r["id"] for r in page["rows"]] == [e["id"] for e, _ in score.rows]
