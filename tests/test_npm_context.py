"""Context-only npm provenance regressions; no change in gate decisions."""
import json

import pytest

from gatekeeper_cli.review import review_repository
from gatekeeper_cli.trust import build_trust_snapshot, load_trust_snapshot, write_trust_snapshot


def _lock(repo, locator, meta, *, version=3):
    data = {"lockfileVersion": version, "packages": {"": {}, locator: meta}}
    (repo / "package-lock.json").write_text(json.dumps(data))


@pytest.mark.parametrize("version", [2, 3])
def test_bundle_to_registry_relocation_stays_blocking(tmp_path, version):
    before = {"version": "4.1.1", "dev": True, "inBundle": True}
    _lock(tmp_path, "node_modules/npm/node_modules/object-assign", before, version=version)
    write_trust_snapshot(tmp_path)
    after = {"version": "4.1.1", "dev": True,
             "resolved": "https://registry.npmjs.org/object-assign/-/object-assign-4.1.1.tgz",
             "integrity": "sha512-fixture"}
    _lock(tmp_path, "node_modules/object-assign", after, version=version)
    result = review_repository(tmp_path)
    event = next(e for e in result["events"] if e["rule"] == "source-changed-same-version")
    assert result["decision"] == "block"
    assert event["severity"] == "high"
    assert event["dev_only"] is True
    assert event["in_bundle"] is False
    assert "Previously bundled" in event["message"]
    assert "Locator changed" in event["message"]
    assert "may still execute in CI" in event["message"]


@pytest.mark.parametrize("dev", [True, False])
def test_install_script_context_does_not_change_decision(tmp_path, dev):
    _lock(tmp_path, "node_modules/demo", {"version": "1", "dev": dev})
    write_trust_snapshot(tmp_path)
    _lock(tmp_path, "node_modules/demo", {"version": "1", "dev": dev, "hasInstallScript": True})
    result = review_repository(tmp_path)
    event = next(e for e in result["events"] if e["rule"] == "install-script-added")
    assert result["decision"] == "block"
    assert event["dev_only"] is dev
    assert ("development-only" in event["message"]) is dev


def test_legacy_snapshot_remains_readable_without_inventing_bundle_history(tmp_path):
    _lock(tmp_path, "node_modules/demo", {"version": "1", "dev": True})
    path = write_trust_snapshot(tmp_path)
    baseline = json.loads(path.read_text())
    del baseline["packages"][0]["dev_only"]
    del baseline["packages"][0]["in_bundle"]
    path.write_text(json.dumps(baseline))
    assert load_trust_snapshot(path)["packages"] == baseline["packages"]
    assert review_repository(tmp_path)["decision"] == "pass"


@pytest.mark.parametrize("field", ["dev", "inBundle"])
def test_invalid_context_lock_metadata_rejected(tmp_path, field):
    _lock(tmp_path, "node_modules/demo", {"version": "1", field: "true"})
    with pytest.raises(ValueError, match=field):
        build_trust_snapshot(tmp_path)


@pytest.mark.parametrize("field", ["dev_only", "in_bundle"])
def test_invalid_persisted_context_rejected(tmp_path, field):
    _lock(tmp_path, "node_modules/demo", {"version": "1"})
    path = write_trust_snapshot(tmp_path)
    baseline = json.loads(path.read_text())
    baseline["packages"][0][field] = "true"
    path.write_text(json.dumps(baseline))
    with pytest.raises(ValueError, match=field):
        load_trust_snapshot(path)


def test_context_only_change_does_not_generate_alert(tmp_path):
    _lock(tmp_path, "node_modules/demo", {"version": "1", "dev": True})
    write_trust_snapshot(tmp_path)
    _lock(tmp_path, "node_modules/demo", {"version": "1", "dev": False})
    result = review_repository(tmp_path)
    assert result["decision"] == "pass"
    assert not result["events"]
