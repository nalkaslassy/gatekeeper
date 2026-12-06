"""Regression tests for explicit HTTP(S) dependency-edge origin drift."""
import json

import pytest

from gatekeeper_cli.trust import build_trust_snapshot, compare_trust_snapshots


def snapshot(repo, spec, *, version=3, package_version="1", section="dependencies"):
    meta = {"version": package_version}
    meta["requires" if version == 1 else section] = {"child": spec}
    doc = {"lockfileVersion": version}
    if version == 1:
        doc["dependencies"] = {"parent": meta}
    else:
        doc["packages"] = {"": {}, "node_modules/parent": meta}
    (repo / "package-lock.json").write_text(json.dumps(doc))
    return build_trust_snapshot(repo)


def rules(old, new):
    return {event["rule"] for event in compare_trust_snapshots(old, new)["risk_events"]}


@pytest.mark.parametrize("version,section", [(1, "dependencies"), (2, "dependencies"),
    (3, "dependencies"), (3, "optionalDependencies"), (3, "peerDependencies")])
def test_external_edge_origin_added(tmp_path, version, section):
    old = snapshot(tmp_path, "^1", version=version, section=section)
    new = snapshot(tmp_path, "https://example.invalid/child.tgz", version=version, section=section)
    assert "external-dependency-edge-added" in rules(old, new)
    assert "external-dependency-edge-added" in rules({"packages": []}, new)
    assert not rules(new, new)


def test_existing_external_origin_changes(tmp_path):
    old = snapshot(tmp_path, "https://example.invalid/child-1.tgz")
    same = snapshot(tmp_path, "https://example.invalid/child-2.tgz", package_version="2")
    new = snapshot(tmp_path, "https://other.invalid/child.tgz", package_version="2")
    assert not rules(old, same)
    assert "external-dependency-edge-added" in rules(old, new)


def test_registry_url_not_external_and_no_secret_in_edge_metadata(tmp_path):
    old = snapshot(tmp_path, "^1")
    registry = snapshot(tmp_path, "https://registry.npmjs.org/child/-/child-1.tgz")
    assert not rules(old, registry)
    new = snapshot(tmp_path, "https://user:secret@example.invalid/child.tgz?token=secret")
    assert new["packages"][0]["external_edge_origins"] == {"child": ["https://example.invalid:443"]}
    assert "secret" not in json.dumps(new)


def test_legacy_baseline_does_not_claim_new_edge(tmp_path):
    old = snapshot(tmp_path, "^1")
    del old["packages"][0]["external_edge_origins"]
    new = snapshot(tmp_path, "https://example.invalid/child.tgz")
    assert "external-dependency-edge-added" not in rules(old, new)


@pytest.mark.parametrize("version", [1, 2, 3])
def test_advisory_reconstruction_offline_review(tmp_path, version):
    """MAL-2026-15533: self-named dependency with an external HTTPS source.

    Reconstructed from the public advisory; not the original artifact.
    A reserved hostname replaces the live origin. No fetching or execution.
    """
    from gatekeeper_cli.review import review_repository
    from gatekeeper_cli.trust import write_trust_snapshot

    lock = {"lockfileVersion": version}
    if version == 1:
        lock["dependencies"] = {}
    else:
        lock["packages"] = {"": {}}
    path = tmp_path / "package-lock.json"
    path.write_text(json.dumps(lock))
    write_trust_snapshot(tmp_path)
    meta = {"version": "45.0.0"}
    meta["requires" if version == 1 else "dependencies"] = {
        "data-value": "https://example.invalid/data-value",
    }
    if version == 1:
        lock["dependencies"]["data-value"] = meta
    else:
        lock["packages"]["node_modules/data-value"] = meta
    path.write_text(json.dumps(lock))

    def no_network(*args, **kwargs):
        pytest.fail("offline review must not invoke npm inspection")

    result = review_repository(tmp_path, npm_inspector=no_network)
    assert result["decision"] == "block"
    assert any(e["rule"] == "external-dependency-edge-added"
               and e["package"] == "data-value" for e in result["events"])
    assert result["summary"]["content_checks"] == 0

    # Negative control: same name and version, ordinary registry range.
    meta["requires" if version == 1 else "dependencies"]["data-value"] = "^1.0.0"
    path.write_text(json.dumps(lock))
    result = review_repository(tmp_path, npm_inspector=no_network)
    assert result["decision"] == "pass"
    assert not result["events"]


@pytest.mark.parametrize("spec", ["^2.0.0", "~2.1.0", "latest", "npm:other@^2",
    "https://registry.npmjs.org/child/-/child-2.tgz"])
def test_benign_edge_upgrade_no_external_alert(tmp_path, spec):
    old = snapshot(tmp_path, "^1")
    new = snapshot(tmp_path, spec, package_version="2")
    assert not rules(old, new)
