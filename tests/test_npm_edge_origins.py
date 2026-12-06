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
