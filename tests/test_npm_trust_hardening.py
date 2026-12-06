"""Regression coverage for npm trust parsing and cross-version drift."""
import json
import pytest

from gatekeeper_cli.trust import build_trust_snapshot, compare_trust_snapshots
from gatekeeper_cli.trust_adapters.common import _source_kind


def write_lock(repo, data):
    (repo / "package-lock.json").write_text(json.dumps(data))


@pytest.mark.parametrize("raw", ["{", "[]", "{}", '{"lockfileVersion":3,"packages":[]}', '{"lockfileVersion":99}'])
def test_bad_lockfile_is_not_empty_success(tmp_path, raw):
    (tmp_path / "package-lock.json").write_text(raw)
    with pytest.raises(ValueError):
        build_trust_snapshot(tmp_path)


def test_nested_duplicate_not_direct(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies":{"foo":"1"}}')
    write_lock(tmp_path, {"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/foo": {"version": "1"},
        "node_modules/parent/node_modules/foo": {"version": "2"},
    }})
    packages = {p["locator"]: p for p in build_trust_snapshot(tmp_path)["packages"]}
    assert packages["node_modules/foo"]["direct"]
    assert not packages["node_modules/parent/node_modules/foo"]["direct"]


def test_v1_hoisted_required_edges(tmp_path):
    write_lock(tmp_path, {"lockfileVersion": 1, "dependencies": {
        "parent": {"version": "1", "requires": {"hoisted": "^1"}},
        "hoisted": {"version": "1"},
    }})
    parent = next(p for p in build_trust_snapshot(tmp_path)["packages"] if p["name"] == "parent")
    assert parent["required_dependencies"] == ["hoisted"]
    assert parent["dependency_count"] == 1


@pytest.mark.parametrize("url", [
    "https://registry.npmjs.org.example.invalid/a.tgz",
    "https://example.invalid/registry.npmjs.org/a.tgz",
    "https://registry.npmjs.org@example.invalid/a.tgz",
    "http://registry.npmjs.org/a.tgz",
])
def test_registry_hostname_not_substring(url):
    assert _source_kind(url, "npm") == "url"


@pytest.mark.parametrize("source,integrity,expected", [
    ("https://mirror-b.example.invalid/x-2.tgz", "sha512-new", {"source-origin-changed"}),
    ("https://mirror-a.example.invalid/x-2.tgz", None, {"integrity-removed-on-upgrade"}),
    ("https://mirror-a.example.invalid/x-2.tgz", "sha512-new", set()),
])
def test_cross_version_drift(tmp_path, source, integrity, expected):
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/x": {
        "version": "1", "resolved": "https://mirror-a.example.invalid/x-1.tgz",
        "integrity": "sha512-old",
    }}}
    write_lock(tmp_path, lock)
    old = build_trust_snapshot(tmp_path)
    lock["packages"]["node_modules/x"].update(version="2", resolved=source, integrity=integrity)
    write_lock(tmp_path, lock)
    new = build_trust_snapshot(tmp_path)
    assert {e["rule"] for e in compare_trust_snapshots(old, new)["risk_events"]} == expected


@pytest.mark.parametrize("meta", [
    [], {"version": []}, {"version": "1", "resolved": 42},
    {"version": "1", "integrity": {}}, {"version": "1", "hasInstallScript": "false"},
    {"version": "1", "dependencies": []}, {"version": "1", "dependencies": {"x": []}},
])
def test_malformed_nested_package_metadata(tmp_path, meta):
    write_lock(tmp_path, {"lockfileVersion": 3, "packages": {"": {}, "node_modules/x": meta}})
    with pytest.raises(ValueError):
        build_trust_snapshot(tmp_path)


@pytest.mark.parametrize("meta", [
    [], {"version": "1", "requires": []}, {"version": "1", "dependencies": []},
])
def test_malformed_v1_package_metadata(tmp_path, meta):
    write_lock(tmp_path, {"lockfileVersion": 1, "dependencies": {"x": meta}})
    with pytest.raises(ValueError):
        build_trust_snapshot(tmp_path)


@pytest.mark.parametrize("manifest", ["{", "[]", '{"dependencies":[]}', '{"dependencies":{"x":42}}'])
def test_invalid_manifest_does_not_silently_lose_directness(tmp_path, manifest):
    (tmp_path / "package.json").write_text(manifest)
    write_lock(tmp_path, {"lockfileVersion": 3, "packages": {"node_modules/x": {"version": "1"}}})
    with pytest.raises(ValueError):
        build_trust_snapshot(tmp_path)


@pytest.mark.parametrize("version", [True, 3.0])
def test_invalid_lockfile_version_type(tmp_path, version):
    write_lock(tmp_path, {"lockfileVersion": version, "packages": {}})
    with pytest.raises(ValueError):
        build_trust_snapshot(tmp_path)


def test_invalid_metadata_fails_offline_review(tmp_path):
    from gatekeeper_cli.review import review_repository
    from gatekeeper_cli.trust import write_trust_snapshot

    write_lock(tmp_path, {"lockfileVersion": 3, "packages": {"": {}}})
    write_trust_snapshot(tmp_path)
    write_lock(tmp_path, {"lockfileVersion": 3, "packages": {"node_modules/x": {"version": "1", "resolved": []}}})
    with pytest.raises(ValueError):
        review_repository(tmp_path)
