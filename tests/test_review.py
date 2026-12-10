from __future__ import annotations

import json

import pytest

from gatekeeper_cli.review import review_repository
from gatekeeper_cli.trust import build_trust_snapshot, write_trust_snapshot


def test_review_passes_when_trusted_state_is_unchanged(fixture_repo):
    repo = fixture_repo("clean")
    write_trust_snapshot(repo)

    result = review_repository(repo)

    assert result["decision"] == "pass"
    assert result["mode"] == "offline"
    assert result["summary"]["risk_events"] == 0


def test_review_marks_medium_dependency_edge_drift_for_review(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"parent": "1.0.0"}
    }))
    old_lock = {
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo"},
            "node_modules/parent": {
                "version": "1.0.0",
                "dependencies": {},
            },
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(old_lock))
    write_trust_snapshot(tmp_path)

    new_lock = {
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo"},
            "node_modules/parent": {
                "version": "1.1.0",
                "dependencies": {"child": "1.0.0"},
            },
            "node_modules/child": {
                "version": "1.0.0",
            },
        },
    }
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"parent": "1.1.0", "child": "1.0.0"}
    }))
    (tmp_path / "package-lock.json").write_text(json.dumps(new_lock))

    result = review_repository(tmp_path)

    assert result["decision"] == "review"
    assert "required-dependency-added" in {e["rule"] for e in result["events"]}


def test_review_passes_transitive_dependency_edge_churn_but_keeps_event(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"top": "1.0.0"}
    }))
    old_lock = {
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo"},
            "node_modules/top": {
                "version": "1.0.0",
                "dependencies": {"parent": "1.0.0"},
            },
            "node_modules/parent": {
                "version": "1.0.0",
                "dependencies": {},
            },
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(old_lock))
    write_trust_snapshot(tmp_path)

    new_lock = json.loads(json.dumps(old_lock))
    new_lock["packages"]["node_modules/parent"] = {
        "version": "1.1.0",
        "dependencies": {"child": "1.0.0"},
    }
    new_lock["packages"]["node_modules/child"] = {"version": "1.0.0"}
    (tmp_path / "package-lock.json").write_text(json.dumps(new_lock))

    result = review_repository(tmp_path)

    assert result["decision"] == "pass"
    event = next(
        e for e in result["events"] if e["rule"] == "required-dependency-added"
    )
    assert event["severity"] == "info"
    assert event["package"] == "parent"


def test_review_blocks_high_trust_drift(fixture_repo):
    repo = fixture_repo("clean")
    write_trust_snapshot(repo)

    lock = repo / "package-lock.json"
    data = json.loads(lock.read_text())
    data["packages"]["node_modules/left-pad"]["hasInstallScript"] = True
    lock.write_text(json.dumps(data))

    result = review_repository(repo)

    assert result["decision"] == "block"
    assert "install-script-added" in {e["rule"] for e in result["events"]}


def test_online_content_reviews_changed_npm_version(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"demo": "1.0.0"}
    }))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "x",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "x"},
            "node_modules/demo": {"version": "1.0.0", "integrity": "sha512-old"},
        },
    }))
    write_trust_snapshot(tmp_path)

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "x",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "x"},
            "node_modules/demo": {"version": "1.1.0", "integrity": "sha512-new"},
        },
    }))

    calls = []

    def fake_inspector(package, baseline_version, candidate_version, registry,
                       baseline_integrity, candidate_integrity):
        assert baseline_integrity == "sha512-old"
        assert candidate_integrity == "sha512-new"
        calls.append((package, baseline_version, candidate_version, registry))
        return {
            "diff": {
                "risk_events": [{
                    "severity": "high",
                    "rule": "content-subprocess-execution",
                    "message": "New subprocess capability.",
                }]
            }
        }

    result = review_repository(
        tmp_path,
        online_content=True,
        npm_inspector=fake_inspector,
    )

    assert calls == [
        ("demo", "1.0.0", "1.1.0", "https://registry.npmjs.org")
    ]
    assert result["summary"]["content_checks"] == 1
    assert result["packages"][0]["locator"] == "node_modules/demo"
    content_event = next(
        e for e in result["events"]
        if e["rule"] == "content-subprocess-execution"
    )
    assert content_event["locator"] == "node_modules/demo"
    assert result["decision"] == "block"
    assert "content-subprocess-execution" in {
        e["rule"] for e in result["events"]
    }


def test_online_content_failure_fails_closed(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"demo": "1.0.0"}
    }))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "x",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "x"},
            "node_modules/demo": {"version": "1.0.0", "integrity": "sha512-old"},
        },
    }))
    write_trust_snapshot(tmp_path)
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "x",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "x"},
            "node_modules/demo": {"version": "1.1.0", "integrity": "sha512-new"},
        },
    }))

    def fail(*args, **kwargs):
        raise ValueError("registry unavailable")

    with pytest.raises(ValueError, match="online content inspection failed"):
        review_repository(
            tmp_path,
            online_content=True,
            npm_inspector=fail,
        )


def test_explicit_trusted_baseline_ignores_candidate_snapshot_tampering(fixture_repo, tmp_path):
    repo = fixture_repo("clean")
    trusted = tmp_path / "trusted-main.json"
    trusted.write_text(json.dumps(build_trust_snapshot(repo)))

    lock_path = repo / "package-lock.json"
    lock = json.loads(lock_path.read_text())
    lock["packages"]["node_modules/left-pad"]["hasInstallScript"] = True
    lock_path.write_text(json.dumps(lock))

    # Simulate a candidate PR rewriting its own snapshot to approve the new state.
    write_trust_snapshot(repo)
    local_result = review_repository(repo)
    assert local_result["decision"] == "pass"

    trusted_result = review_repository(repo, baseline_path=trusted)
    assert trusted_result["decision"] == "block"
    assert trusted_result["baseline"] == str(trusted.resolve())
    assert "install-script-added" in {
        event["rule"] for event in trusted_result["events"]
    }


def test_online_content_skips_nonregistry_version_transition(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"demo": "file:../demo"}
    }))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "x",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "x"},
            "node_modules/demo": {
                "version": "1.0.0",
                "resolved": "file:../demo",
            },
        },
    }))
    write_trust_snapshot(tmp_path)

    data = json.loads((tmp_path / "package-lock.json").read_text())
    data["packages"]["node_modules/demo"]["version"] = "1.1.0"
    (tmp_path / "package-lock.json").write_text(json.dumps(data))

    def should_not_run(*args, **kwargs):
        raise AssertionError("registry inspector should not run for local sources")

    result = review_repository(
        tmp_path,
        online_content=True,
        npm_inspector=should_not_run,
    )
    assert result["summary"]["content_checks"] == 0


def test_online_content_missing_lockfile_digest_fails_before_network(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/demo": {"version": "1"},
    }}))
    write_trust_snapshot(tmp_path)
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/demo": {"version": "2"},
    }}))
    def never(*args, **kwargs):
        pytest.fail("must not inspect without trusted and candidate integrity")
    with pytest.raises(ValueError, match="both trusted and candidate lockfile integrity"):
        review_repository(tmp_path, online_content=True, npm_inspector=never)
