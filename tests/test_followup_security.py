"""Synthetic end-to-end regressions for the trust gate's input and drift boundaries."""
import base64
import hashlib
import json

import pytest
from typer.testing import CliRunner
from gatekeeper_cli.main import app
from gatekeeper_cli.review import review_repository
from gatekeeper_cli.trust import write_trust_snapshot


def sri(algorithm, content):
    return algorithm + "-" + base64.b64encode(hashlib.new(algorithm, content).digest()).decode()


def lock(repo, *, version="1.0.0", integrity=None, script=False, lock_version=3):
    entry = {"version": version, "resolved": f"https://registry.npmjs.org/demo/-/demo-{version}.tgz"}
    if integrity is not None:
        entry["integrity"] = integrity
    if lock_version == 1:
        data = {"lockfileVersion": 1, "dependencies": {"demo": entry}}
    else:
        entry["hasInstallScript"] = script
        data = {"lockfileVersion": lock_version, "packages": {"": {}, "node_modules/demo": entry}}
    (repo / "package-lock.json").write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize("candidate,decision,rule", [
    (sri("sha1", b"new"), "block", "integrity-algorithm-weakened-on-upgrade"),
    ("sha512-invalid", "block", "integrity-unrecognized-on-upgrade"),
    (sri("sha256", b"new") + " " + sri("sha512", b"new"), "pass", None),
    (sri("sha512", b"new"), "pass", None),
])
def test_valid_integrity_strength_during_version_upgrade(tmp_path, candidate, decision, rule):
    lock(tmp_path, integrity=sri("sha512", b"old"))
    write_trust_snapshot(tmp_path)
    lock(tmp_path, version="1.1.0", integrity=candidate)
    result = review_repository(tmp_path)
    assert result["decision"] == decision
    if rule:
        assert rule in {event["rule"] for event in result["events"]}


@pytest.mark.parametrize("before,after,script,rule", [
    (1, 3, True, "install-script-state-newly-visible"),
    (3, 1, False, "install-script-visibility-lost"),
])
def test_lifecycle_visibility_transition_requires_review(tmp_path, before, after, script, rule):
    lock(tmp_path, lock_version=before, script=False)
    write_trust_snapshot(tmp_path)
    lock(tmp_path, lock_version=after, script=script)
    result = review_repository(tmp_path)
    assert result["decision"] == "review"
    assert rule in {event["rule"] for event in result["events"]}


def test_lifecycle_visibility_gain_without_script_passes(tmp_path):
    lock(tmp_path, lock_version=1)
    write_trust_snapshot(tmp_path)
    lock(tmp_path, lock_version=3, script=False)
    assert review_repository(tmp_path)["decision"] == "pass"


def test_v1_with_conflicting_modern_package_table_fails_closed(tmp_path):
    lock(tmp_path, lock_version=1)
    write_trust_snapshot(tmp_path)
    path = tmp_path / "package-lock.json"
    data = json.loads(path.read_text())
    data["packages"] = {"": {}}
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="lockfileVersion 1"):
        review_repository(tmp_path)


def test_explicit_snapshot_output_does_not_follow_symlink(tmp_path):
    target = tmp_path / "target.txt"
    target.write_bytes(b"original")
    link = tmp_path / "explicit.json"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    result = CliRunner().invoke(app, ["trust", "snapshot", str(tmp_path), "--output", str(link)])
    assert result.exit_code == 2
    assert target.read_bytes() == b"original"
    assert link.is_symlink()


def test_explicit_snapshot_output_respects_size_limit(tmp_path, monkeypatch):
    from gatekeeper_cli import trust
    output = tmp_path / "explicit.json"
    output.write_bytes(b"original")
    monkeypatch.setattr(trust, "MAX_SNAPSHOT_BYTES", 10)
    result = CliRunner().invoke(app, ["trust", "snapshot", str(tmp_path), "--output", str(output)])
    assert result.exit_code == 2
    assert output.read_bytes() == b"original"


def test_explicit_snapshot_output_is_valid(tmp_path):
    output = tmp_path / "explicit.json"
    result = CliRunner().invoke(app, ["trust", "snapshot", str(tmp_path), "--output", str(output)])
    assert result.exit_code == 0
    assert json.loads(output.read_text())["schema_version"] == 1


def test_snapshot_write_failure_preserves_baseline_and_cleans_temp(tmp_path, monkeypatch):
    path = write_trust_snapshot(tmp_path)
    before = path.read_bytes()
    lock(tmp_path)

    def failed_replace(source, destination):
        assert source.parent == destination.parent
        raise OSError("simulated write failure")

    from gatekeeper_cli import trust_inputs
    monkeypatch.setattr(trust_inputs.os, "replace", failed_replace)
    with pytest.raises(OSError, match="simulated write failure"):
        write_trust_snapshot(tmp_path)
    assert path.read_bytes() == before
    assert not list(tmp_path.glob(".gatekeeper-snapshot-*"))


def test_unstatable_input_is_not_treated_as_missing(tmp_path, monkeypatch):
    from gatekeeper_cli import trust_inputs
    path = tmp_path / "package-lock.json"
    original = type(path).lstat

    def denied(self, *args, **kwargs):
        if self == path:
            raise PermissionError("simulated metadata access failure")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(type(path), "lstat", denied)
    with pytest.raises(ValueError, match="cannot determine"):
        trust_inputs.input_present(path)
