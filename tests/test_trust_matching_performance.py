"""Regression tests for indexed dependency instance matching."""
from gatekeeper_cli.benchmarks.performance import make_pair
from gatekeeper_cli.trust import _match_group, compare_trust_snapshots
import pytest


@pytest.mark.parametrize("shape", ["distinct", "duplicate", "relocated"])
def test_large_group_matches_without_drift(shape):
    before, after = make_pair(2000, shape)
    result = compare_trust_snapshots(before, after)
    assert not result["added"] and not result["removed"]
    assert not result["changed"] and not result["risk_events"]


def test_ambiguous_fingerprints_are_not_guessed():
    old = [{"version": "1", "locator": f"old/{i}"} for i in range(2)]
    new = [{"version": "1", "locator": f"new/{i}"} for i in range(2)]
    pairs, removed, added = _match_group(old, new)
    assert not pairs
    assert removed == old and added == new


def test_locator_precedence_and_singleton_upgrade():
    old = [{"version": "1", "locator": "a"}, {"version": "2", "locator": "b"}]
    new = [{"version": "2", "locator": "a"}, {"version": "3", "locator": "c"}]
    pairs, removed, added = _match_group(old, new)
    assert pairs == list(zip(old, new))
    assert not removed and not added
