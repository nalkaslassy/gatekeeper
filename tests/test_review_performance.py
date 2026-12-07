"""Small smoke tests for full offline CLI profiling."""
import pytest

from gatekeeper_cli.benchmarks.performance import profile_review


@pytest.mark.parametrize("scenario,expected", [("upgrade", "pass"), ("install-script", "block")])
def test_review_profile_exercises_real_cli(scenario, expected):
    result = profile_review(5, scenario, trials=1)
    assert result["decision"] == expected
    assert result["packages"] == 5
    assert len(result["samples_seconds"]) == 1
    assert result["peak_inprocess_traced_bytes"] > 0
