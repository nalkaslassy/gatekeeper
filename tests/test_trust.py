from __future__ import annotations

import base64
import hashlib
import json

import pytest

from gatekeeper_cli.trust import (
    TRUST_FILENAME,
    build_trust_snapshot,
    compare_repo_to_baseline,
    compare_trust_snapshots,
    write_trust_snapshot,
)


def _pkg(snapshot, ecosystem, name):
    return next(
        p for p in snapshot["packages"]
        if p["ecosystem"] == ecosystem and p["name"] == name
    )


def test_snapshot_records_npm_install_script_and_directness(fixture_repo):
    repo = fixture_repo("npm_install_script")
    snap = build_trust_snapshot(repo)
    shady = _pkg(snap, "npm", "shady-pkg")
    assert shady["version"] == "1.0.0"
    assert shady["direct"] is True
    assert shady["install_script"] is True


def test_snapshot_records_python_exact_pins(fixture_repo):
    repo = fixture_repo("clean")
    snap = build_trust_snapshot(repo)
    assert _pkg(snap, "pypi", "numpy")["version"] == "1.26.0"
    assert _pkg(snap, "pypi", "requests")["version"] == "2.31.0"


def test_write_and_compare_trust_baseline_detects_new_install_script(fixture_repo):
    repo = fixture_repo("clean")
    write_trust_snapshot(repo)
    assert (repo / TRUST_FILENAME).exists()

    lock = repo / "package-lock.json"
    data = json.loads(lock.read_text())
    data["packages"]["node_modules/left-pad"]["hasInstallScript"] = True
    lock.write_text(json.dumps(data))

    diff = compare_repo_to_baseline(repo)
    rules = {event["rule"] for event in diff["risk_events"]}
    assert "install-script-added" in rules


def test_same_version_integrity_change_is_critical():
    old = {
        "schema_version": 1,
        "generated_at": "old",
        "summary": {"package_count": 1},
        "packages": [{
            "ecosystem": "npm", "name": "x", "version": "1.0.0",
            "direct": True, "source": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
            "source_kind": "registry", "integrity": "sha512-old",
            "install_script": False, "dependency_count": 0,
        }],
    }
    new = json.loads(json.dumps(old))
    new["generated_at"] = "new"
    new["packages"][0]["integrity"] = "sha512-new"

    diff = compare_trust_snapshots(old, new)
    event = next(e for e in diff["risk_events"] if e["rule"] == "integrity-changed-same-version")
    assert event["severity"] == "critical"


def test_new_direct_git_dependency_is_high_risk(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"internal-lib": "git+https://github.com/acme/internal-lib.git"}
    }))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo"},
            "node_modules/internal-lib": {
                "version": "1.0.0",
                "resolved": "git+https://github.com/acme/internal-lib.git",
            },
        },
    }))

    empty = {
        "schema_version": 1,
        "generated_at": "old",
        "summary": {"package_count": 0},
        "packages": [],
    }
    diff = compare_trust_snapshots(empty, build_trust_snapshot(tmp_path))
    event = next(e for e in diff["risk_events"] if e["rule"] == "new-direct-nonregistry-source")
    assert event["severity"] == "high"


def test_required_dependency_edge_addition_is_medium_risk():
    old = {
        "schema_version": 1,
        "generated_at": "old",
        "summary": {"package_count": 1},
        "packages": [{
            "ecosystem": "npm", "name": "event-stream", "version": "3.3.4",
            "direct": True, "source": None, "source_kind": "registry",
            "integrity": None, "install_script": False,
            "dependency_count": 7,
            "required_dependencies": ["through", "split"],
        }],
    }
    new = {
        "schema_version": 1,
        "generated_at": "new",
        "summary": {"package_count": 2},
        "packages": [{
            "ecosystem": "npm", "name": "event-stream", "version": "3.3.6",
            "direct": True, "source": None, "source_kind": "registry",
            "integrity": None, "install_script": False,
            "dependency_count": 8,
            "required_dependencies": ["through", "split", "flatmap-stream"],
        }, {
            "ecosystem": "npm", "name": "flatmap-stream", "version": "0.1.1",
            "direct": False, "source": None, "source_kind": "registry",
            "integrity": None, "install_script": False,
            "dependency_count": 0,
            "required_dependencies": [],
        }],
    }

    diff = compare_trust_snapshots(old, new)
    event = next(
        e for e in diff["risk_events"] if e["rule"] == "required-dependency-added"
    )
    assert event["severity"] == "medium"
    assert event["package"] == "event-stream"
    assert "flatmap-stream" in event["message"]


def test_transitive_required_dependency_edge_addition_is_informational():
    old = {
        "schema_version": 1,
        "generated_at": "old",
        "summary": {"package_count": 1},
        "packages": [{
            "ecosystem": "npm", "name": "flat-cache", "version": "5.0.0",
            "direct": False, "source": None, "source_kind": "registry",
            "integrity": None, "install_script": False,
            "dependency_count": 1,
            "required_dependencies": ["flatted"],
        }],
    }
    new = json.loads(json.dumps(old))
    new["generated_at"] = "new"
    new["packages"][0]["version"] = "5.1.0"
    new["packages"][0]["dependency_count"] = 2
    new["packages"][0]["required_dependencies"] = ["flatted", "keyv"]

    diff = compare_trust_snapshots(old, new)
    event = next(
        e for e in diff["risk_events"] if e["rule"] == "required-dependency-added"
    )
    assert event["severity"] == "info"
    assert event["package"] == "flat-cache"
    assert "keyv" in event["message"]


def test_old_snapshots_without_required_dependencies_remain_compatible():
    old = {
        "schema_version": 1,
        "generated_at": "old",
        "summary": {"package_count": 1},
        "packages": [{
            "ecosystem": "npm", "name": "x", "version": "1.0.0",
            "direct": True, "source": None, "source_kind": "registry",
            "integrity": None, "install_script": False, "dependency_count": 0,
        }],
    }
    new = {
        "schema_version": 1,
        "generated_at": "new",
        "summary": {"package_count": 1},
        "packages": [{
            "ecosystem": "npm", "name": "x", "version": "1.1.0",
            "direct": True, "source": None, "source_kind": "registry",
            "integrity": None, "install_script": False, "dependency_count": 1,
            "required_dependencies": ["y"],
        }],
    }

    diff = compare_trust_snapshots(old, new)
    assert "required-dependency-added" not in {
        e["rule"] for e in diff["risk_events"]
    }


def test_duplicate_npm_package_instances_are_not_collapsed(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"foo": "1.0.0", "parent": "1.0.0"}
    }))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo"},
            "node_modules/foo": {
                "version": "1.0.0",
                "integrity": "sha512-root",
            },
            "node_modules/parent": {
                "version": "1.0.0",
                "dependencies": {"foo": "2.0.0"},
            },
            "node_modules/parent/node_modules/foo": {
                "version": "2.0.0",
                "integrity": "sha512-nested",
            },
        },
    }))

    baseline = build_trust_snapshot(tmp_path)
    foo_instances = [
        p for p in baseline["packages"]
        if p["ecosystem"] == "npm" and p["name"] == "foo"
    ]
    assert len(foo_instances) == 2
    assert {p["locator"] for p in foo_instances} == {
        "node_modules/foo",
        "node_modules/parent/node_modules/foo",
    }

    data = json.loads((tmp_path / "package-lock.json").read_text())
    data["packages"]["node_modules/parent/node_modules/foo"]["hasInstallScript"] = True
    (tmp_path / "package-lock.json").write_text(json.dumps(data))

    current = build_trust_snapshot(tmp_path)
    diff = compare_trust_snapshots(baseline, current)

    events = [
        e for e in diff["risk_events"]
        if e["rule"] == "install-script-added"
    ]
    assert len(events) == 1
    assert events[0]["locator"] == "node_modules/parent/node_modules/foo"
    assert diff["summary"]["package_count_before"] == 3
    assert diff["summary"]["package_count_after"] == 3


def test_duplicate_package_version_change_matches_by_locator(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"foo": "1.0.0", "parent": "1.0.0"}
    }))
    lock = {
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo"},
            "node_modules/foo": {"version": "1.0.0"},
            "node_modules/parent": {
                "version": "1.0.0",
                "dependencies": {"foo": "2.0.0"},
            },
            "node_modules/parent/node_modules/foo": {"version": "2.0.0"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    baseline = build_trust_snapshot(tmp_path)

    lock["packages"]["node_modules/foo"]["version"] = "1.1.0"
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    current = build_trust_snapshot(tmp_path)

    diff = compare_trust_snapshots(baseline, current)
    foo_changes = [
        change for change in diff["changed"]
        if change["name"] == "foo"
    ]
    assert len(foo_changes) == 1
    assert foo_changes[0]["locator"] == "node_modules/foo"
    assert foo_changes[0]["before_version"] == "1.0.0"
    assert foo_changes[0]["after_version"] == "1.1.0"


def test_legacy_singleton_snapshot_without_locator_still_matches():
    old = {
        "schema_version": 1,
        "generated_at": "old",
        "summary": {"package_count": 1},
        "packages": [{
            "ecosystem": "npm", "name": "x", "version": "1.0.0",
            "direct": True, "source": None, "source_kind": "registry",
            "integrity": None, "install_script": False,
            "dependency_count": 0, "required_dependencies": [],
        }],
    }
    new = json.loads(json.dumps(old))
    new["generated_at"] = "new"
    new["packages"][0]["locator"] = "node_modules/x"
    new["packages"][0]["version"] = "1.1.0"

    diff = compare_trust_snapshots(old, new)
    assert len(diff["changed"]) == 1
    assert diff["changed"][0]["before_version"] == "1.0.0"
    assert diff["changed"][0]["after_version"] == "1.1.0"


def test_npm_v1_nested_duplicate_is_not_marked_direct(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"parent": "1.0.0"}
    }))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "demo",
        "lockfileVersion": 1,
        "dependencies": {
            "parent": {
                "version": "1.0.0",
                "dependencies": {
                    "foo": {"version": "2.0.0"}
                },
            }
        },
    }))

    snap = build_trust_snapshot(tmp_path)
    parent = _pkg(snap, "npm", "parent")
    foo = _pkg(snap, "npm", "foo")
    assert parent["direct"] is True
    assert foo["direct"] is False
    assert foo["locator"] == "node_modules/parent/node_modules/foo"


def test_same_version_integrity_removal_is_critical():
    old = {
        "schema_version": 1,
        "generated_at": "old",
        "summary": {"package_count": 1},
        "packages": [{
            "ecosystem": "npm", "name": "x", "locator": "node_modules/x",
            "version": "1.0.0", "direct": True,
            "source": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
            "source_kind": "registry", "integrity": "sha512-known",
            "install_script": False, "dependency_count": 0,
            "required_dependencies": [],
        }],
    }
    new = json.loads(json.dumps(old))
    new["generated_at"] = "new"
    new["packages"][0]["integrity"] = None

    diff = compare_trust_snapshots(old, new)
    event = next(
        e for e in diff["risk_events"]
        if e["rule"] == "integrity-removed-same-version"
    )
    assert event["severity"] == "critical"


def test_same_version_source_appearance_and_disappearance_are_high():
    old = {
        "schema_version": 1,
        "generated_at": "old",
        "summary": {"package_count": 1},
        "packages": [{
            "ecosystem": "npm", "name": "x", "locator": "node_modules/x",
            "version": "1.0.0", "direct": True,
            "source": None, "source_kind": "registry",
            "integrity": None, "install_script": False,
            "dependency_count": 0, "required_dependencies": [],
        }],
    }
    with_source = json.loads(json.dumps(old))
    with_source["generated_at"] = "new"
    with_source["packages"][0]["source"] = (
        "https://registry.npmjs.org/x/-/x-1.0.0.tgz"
    )

    appeared = compare_trust_snapshots(old, with_source)
    appeared_event = next(
        e for e in appeared["risk_events"]
        if e["rule"] == "source-changed-same-version"
    )
    assert appeared_event["severity"] == "high"

    disappeared = compare_trust_snapshots(with_source, old)
    disappeared_event = next(
        e for e in disappeared["risk_events"]
        if e["rule"] == "source-changed-same-version"
    )
    assert disappeared_event["severity"] == "high"


def test_npm_local_link_and_workspace_sources_are_classified(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {
            "local-lib": "file:../local-lib",
            "linked-lib": "file:packages/linked",
            "workspace-lib": "workspace:*",
        }
    }))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo"},
            "node_modules/local-lib": {
                "version": "1.0.0",
                "resolved": "file:../local-lib",
            },
            "node_modules/linked-lib": {
                "resolved": "packages/linked",
                "link": True,
            },
            "node_modules/workspace-lib": {
                "version": "workspace:*",
            },
        },
    }))

    snap = build_trust_snapshot(tmp_path)
    assert _pkg(snap, "npm", "local-lib")["source_kind"] == "local"
    linked = _pkg(snap, "npm", "linked-lib")
    assert linked["source_kind"] == "link"
    assert linked["version"] == "linked"
    assert _pkg(snap, "npm", "workspace-lib")["source_kind"] == "workspace"


@pytest.mark.parametrize("old_algorithm,new_algorithm,severity", [
    ("sha1", "sha512", "high"),
    ("sha256", "sha384", "high"),
    ("sha512", "sha1", "critical"),
    ("sha384", "sha256", "critical"),
])
def test_integrity_algorithm_transition_stays_blocking(old_algorithm, new_algorithm, severity):
    from gatekeeper_cli.review import _decision

    def sri(algorithm):
        return algorithm + "-" + base64.b64encode(
            hashlib.new(algorithm, b"same synthetic artifact").digest()
        ).decode("ascii")

    package = {"ecosystem": "npm", "name": "demo", "version": "1.0.0",
               "locator": "node_modules/demo", "direct": False,
               "source_kind": "registry", "source": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
               "integrity": sri(old_algorithm)}
    result = compare_trust_snapshots(
        {"packages": [package]},
        {"packages": [{**package, "integrity": sri(new_algorithm)}]},
    )
    events = result["risk_events"]
    assert len(events) == 1
    assert events[0]["rule"] == "integrity-algorithm-changed-same-version"
    assert events[0]["severity"] == severity
    assert "cannot establish whether the bytes changed" in events[0]["message"]
    assert _decision(events) == "block"


@pytest.mark.parametrize("new_integrity", [
    "sha512-invalid", "sha999-unknown", "sha512-invalid sha1-invalid",
    "sha512-" + base64.b64encode(hashlib.sha512(b"different bytes").digest()).decode("ascii"),
])
def test_unrecognized_or_same_algorithm_integrity_change_remains_critical(new_integrity):
    old = {"ecosystem": "npm", "name": "demo", "version": "1",
           "direct": False, "source_kind": "registry",
           "integrity": "sha512-" + base64.b64encode(hashlib.sha512(b"old bytes").digest()).decode("ascii")}
    result = compare_trust_snapshots({"packages": [old]},
        {"packages": [{**old, "integrity": new_integrity}]})
    event = result["risk_events"][0]
    assert event["rule"] == "integrity-changed-same-version"
    assert event["severity"] == "critical"
    assert "does not verify package contents" in event["message"]


def test_observed_highlightjs_integrity_transition_preserves_block():
    from gatekeeper_cli.review import _decision

    old = {"ecosystem": "npm", "name": "require-directory", "version": "2.1.1",
           "locator": "node_modules/require-directory", "direct": False,
           "source_kind": "registry",
           "source": "https://registry.npmjs.org/require-directory/-/require-directory-2.1.1.tgz",
           "integrity": "sha1-jGStX9MNqxyXbiNE/+f3kqam30I="}
    new = {**old, "integrity": (
        "sha512-fGxEI7+wsG9xrvdjsrlmL22OMTTiHRwAMroiEeMgq8gzoLC/PQr7RsRDSTLUg/bZAZtF+TVIkHc6/4RIKrui+Q=="
    )}
    result = compare_trust_snapshots({"packages": [old]}, {"packages": [new]})
    assert result["risk_events"][0]["rule"] == "integrity-algorithm-changed-same-version"
    assert _decision(result["risk_events"]) == "block"
