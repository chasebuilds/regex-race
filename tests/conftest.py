"""Shared fixtures: the bundled corpus and its score, computed once per session."""

import pytest

from regex_race import corpus


@pytest.fixture(scope="session")
def entries():
    return corpus.load()


@pytest.fixture(scope="session")
def score(entries):
    return corpus.evaluate(entries)
