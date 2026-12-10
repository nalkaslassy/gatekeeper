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


@pytest.mark.parametrize("version", [1, 2, 3])
def test_declared_required_package_must_have_root_record(tmp_path, version):
    from gatekeeper_cli.review import review_repository
    from gatekeeper_cli.trust import write_trust_snapshot

    (tmp_path / "package.json").write_text('{"dependencies":{"demo":"1"}}')
    lock = {"lockfileVersion": version}
    if version == 1:
        lock["dependencies"] = {"demo": {"version": "1"}}
    else:
        lock["packages"] = {"": {}, "node_modules/demo": {"version": "1"}}
    write_lock(tmp_path, lock)
    path = write_trust_snapshot(tmp_path)
    baseline = path.read_bytes()
    if version == 1:
        lock["dependencies"] = {}
    else:
        lock["packages"] = {"": {}}
    write_lock(tmp_path, lock)
    with pytest.raises(ValueError, match="missing root lockfile records"):
        review_repository(tmp_path)
    with pytest.raises(ValueError, match="missing root lockfile records"):
        write_trust_snapshot(tmp_path)
    assert path.read_bytes() == baseline


@pytest.mark.parametrize("version", [1, 2, 3])
@pytest.mark.parametrize("meta", [{}, {"version": ""}, {"version": "  "}])
def test_missing_or_blank_package_version_rejected(tmp_path, version, meta):
    lock = {"lockfileVersion": version}
    if version == 1:
        lock["dependencies"] = {"demo": meta}
    else:
        lock["packages"] = {"": {}, "node_modules/demo": meta}
    write_lock(tmp_path, lock)
    with pytest.raises(ValueError, match="Missing npm package version"):
        build_trust_snapshot(tmp_path)


def test_lock_root_spec_disagreement_rejected(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies":{"demo":"^2"}}')
    write_lock(tmp_path, {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"demo": "^1"}}, "node_modules/demo": {"version": "1"},
    }})
    with pytest.raises(ValueError, match="root dependencies disagree"):
        build_trust_snapshot(tmp_path)


def test_optional_and_peer_records_can_be_absent(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"optional": "1"}, "optionalDependencies": {"optional": "1"},
        "peerDependencies": {"peer": "1"},
    }))
    write_lock(tmp_path, {"lockfileVersion": 3, "packages": {"": {}}})
    assert build_trust_snapshot(tmp_path)["packages"] == []


def test_link_requires_target(tmp_path):
    write_lock(tmp_path, {"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/demo": {"link": True},
    }})
    with pytest.raises(ValueError, match="Missing npm link target"):
        build_trust_snapshot(tmp_path)


@pytest.mark.parametrize("url,ecosystem,expected", [
    ("https://registry.npmjs.org:0/demo.tgz", "npm", "url"),
    ("https://registry.npmjs.org:443/demo.tgz", "npm", "registry"),
    ("https://pypi.org.example.invalid/demo", "pypi", "url"),
    ("https://example.invalid/files.pythonhosted.org/demo", "pypi", "url"),
    ("http://pypi.org/demo", "pypi", "url"),
    ("https://files.pythonhosted.org/demo", "pypi", "registry"),
    ("https://pypi.org:0/demo", "pypi", "url"),
])
def test_exact_registry_origin(url, ecosystem, expected):
    assert _source_kind(url, ecosystem) == expected
