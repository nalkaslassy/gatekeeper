"""Compatibility contract for ecosystem adapters and schema-v1 baselines."""
import json

from gatekeeper_cli.trust import build_trust_snapshot, compare_trust_snapshots
from gatekeeper_cli.trust_adapters import ADAPTERS


def test_adapters_preserve_mixed_repository_schema(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"demo": "1.0.0"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"": {}, "node_modules/demo": {
            "version": "1.0.0", "integrity": "sha512-example",
            "resolved": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
            "dependencies": {"child": "^1.0.0"},
        }},
    }))
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    expected = [
        {"ecosystem": "npm", "name": "demo", "locator": "node_modules/demo",
         "version": "1.0.0", "direct": True,
         "source": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
         "source_kind": "registry", "integrity": "sha512-example",
         "install_script": False, "dependency_count": 1,
         "required_dependencies": ["child"], "external_edge_origins": {},
         "dev_only": False, "in_bundle": False},
        {"ecosystem": "pypi", "name": "requests", "locator": "requests",
         "version": "2.31.0", "direct": True, "source": None,
         "source_kind": "registry", "integrity": None, "install_script": None,
         "dependency_count": None, "required_dependencies": None},
    ]
    current = build_trust_snapshot(tmp_path)
    assert current["schema_version"] == 1
    assert current["packages"] == expected
    assert current["summary"] == {
        "package_count": 2, "direct_count": 2, "transitive_count": 0,
    }
    old = {"schema_version": 1, "packages": expected, "summary": current["summary"]}
    assert compare_trust_snapshots(old, current)["risk_events"] == []
    # Pre-context schema-v1 records remain usable and preserve verdicts.
    legacy = json.loads(json.dumps(old))
    for package in legacy["packages"]:
        package.pop("dev_only", None)
        package.pop("in_bundle", None)
    assert compare_trust_snapshots(legacy, current)["risk_events"] == []
    assert [p for adapter in ADAPTERS for p in adapter(tmp_path)] == expected


def test_empty_repository_adapters(tmp_path):
    assert all(adapter(tmp_path) == [] for adapter in ADAPTERS)
    assert build_trust_snapshot(tmp_path)["packages"] == []
