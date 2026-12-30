"""Preserve the standalone comparator's synthetic cases without requiring npm in CI."""
import importlib.util
import json
from pathlib import Path

from gatekeeper_cli.review import review_repository
from gatekeeper_cli.trust import write_trust_snapshot


def test_controlled_gatekeeper_outcomes_match_archived_comparison(tmp_path):
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "compare_lockfile_lint", root / "scripts" / "compare_lockfile_lint.py"
    )
    comparator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(comparator)
    archived = json.loads(
        (root / "benchmarks/comparisons/lockfile-lint-5.1.2.json").read_text()
    )
    expected = {row["case"]: row for row in archived["cases"]}
    assert len(expected) == 9
    assert archived["comparator"] == f"lockfile-lint@{comparator.COMPARATOR_VERSION}"
    assert set(expected) == {name for name, _, _ in comparator.cases()}
    for name, before, after in comparator.cases():
        old, new = tmp_path / f"{name}-old", tmp_path / f"{name}-new"
        comparator.write_fixture(old, before)
        comparator.write_fixture(new, after)
        trusted = write_trust_snapshot(old)
        review = review_repository(new, baseline_path=trusted)
        assert review["decision"].upper() == expected[name]["gatekeeper"], name
        assert [event["rule"] for event in review["events"]] == expected[name]["gatekeeper_rules"]
        assert all(event["next_step"] for event in review["events"])
        assert review["summary"]["content_checks"] == 0
