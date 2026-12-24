from __future__ import annotations

import json

import pytest

from typer.testing import CliRunner

from gatekeeper_cli.main import app

runner = CliRunner()


def test_scan_clean_fixture_exits_zero(fixture_repo):
    repo = fixture_repo("clean")
    result = runner.invoke(app, ["scan", str(repo)])
    assert result.exit_code == 0, result.output


def test_scan_bad_fixture_exits_one(fixture_repo):
    repo = fixture_repo("bad_typosquat")
    result = runner.invoke(app, ["scan", str(repo)])
    assert result.exit_code == 1, result.output


def test_scan_invalid_policy_exits_two(fixture_repo):
    repo = fixture_repo("invalid_policy")
    result = runner.invoke(app, ["scan", str(repo)])
    assert result.exit_code == 2


def test_scan_json_format_parses(fixture_repo):
    repo = fixture_repo("clean")
    result = runner.invoke(app, ["scan", str(repo), "--format", "json"])
    data = json.loads(result.output)
    assert data["verdict"] == "passed"
    assert "findings" in data


def test_scan_sarif_format_has_valid_basic_shape(fixture_repo):
    repo = fixture_repo("bad_typosquat")
    result = runner.invoke(app, ["scan", str(repo), "--format", "sarif"])
    data = json.loads(result.output)
    assert data["version"] == "2.1.0"
    assert "$schema" in data
    assert len(data["runs"]) == 1
    run = data["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Gatekeeper"
    assert driver["informationUri"] == "https://github.com/nalkaslassy/gatekeeper"
    assert "version" in driver and driver["version"]
    assert isinstance(run["results"], list)
    assert len(run["results"]) > 0
    for entry in run["results"]:
        assert "ruleId" in entry
        assert "level" in entry
        assert "message" in entry and "text" in entry["message"]
        assert "gatekeeperFingerprint/v1" in entry["partialFingerprints"]

    rule_ids_in_results = {entry["ruleId"] for entry in run["results"]}
    rule_ids_in_catalog = {rule["id"] for rule in driver["rules"]}
    assert rule_ids_in_results <= rule_ids_in_catalog
    for rule in driver["rules"]:
        assert "shortDescription" in rule and rule["shortDescription"]["text"]


def test_scan_fail_on_override(fixture_repo):
    repo = fixture_repo("bad_typosquat")
    # bad_typosquat's finding is HIGH severity; overriding to critical should pass
    result = runner.invoke(app, ["scan", str(repo), "--fail-on", "critical"])
    assert result.exit_code == 0, result.output


def test_scan_analyzers_subset(fixture_repo):
    repo = fixture_repo("bad_typosquat")
    result = runner.invoke(
        app, ["scan", str(repo), "--format", "json", "--analyzers", "lockfile"]
    )
    data = json.loads(result.output)
    names = {a["analyzer"] for a in data["analyzers"]}
    assert names == {"lockfile"}


def test_baseline_then_scan_passes(fixture_repo):
    repo = fixture_repo("bad_typosquat")
    baseline_result = runner.invoke(app, ["baseline", str(repo)])
    assert baseline_result.exit_code == 0, baseline_result.output
    assert (repo / ".gatekeeper-baseline.json").exists()

    scan_result = runner.invoke(app, ["scan", str(repo)])
    assert scan_result.exit_code == 0, scan_result.output


def test_policy_init_writes_starter(tmp_path):
    result = runner.invoke(app, ["policy", "init", str(tmp_path)])
    assert result.exit_code == 0
    assert (tmp_path / "gatekeeper.yaml").exists()


def test_policy_init_refuses_to_overwrite(tmp_path):
    (tmp_path / "gatekeeper.yaml").write_text("version: 1\n")
    result = runner.invoke(app, ["policy", "init", str(tmp_path)])
    assert result.exit_code == 2


def test_policy_validate_ok(fixture_repo):
    repo = fixture_repo("clean")
    result = runner.invoke(app, ["policy", "validate", str(repo)])
    assert result.exit_code == 0
    assert "Policy OK" in result.output


def test_policy_validate_invalid(fixture_repo):
    repo = fixture_repo("invalid_policy")
    result = runner.invoke(app, ["policy", "validate", str(repo)])
    assert result.exit_code == 2


def test_version_command():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "gatekeeper " in result.output


def test_trust_snapshot_and_diff_cli(fixture_repo):
    repo = fixture_repo("clean")

    snap = runner.invoke(app, ["trust", "snapshot", str(repo)])
    assert snap.exit_code == 0, snap.output
    assert (repo / ".gatekeeper-trust.json").exists()

    clean_diff = runner.invoke(app, ["trust", "diff", str(repo), "--format", "json"])
    assert clean_diff.exit_code == 0, clean_diff.output
    assert json.loads(clean_diff.output)["risk_events"] == []

    lock_path = repo / "package-lock.json"
    lock = json.loads(lock_path.read_text())
    lock["packages"]["node_modules/left-pad"]["hasInstallScript"] = True
    lock_path.write_text(json.dumps(lock))

    risky_diff = runner.invoke(app, ["trust", "diff", str(repo), "--format", "json"])
    assert risky_diff.exit_code == 1
    rules = {e["rule"] for e in json.loads(risky_diff.output)["risk_events"]}
    assert "install-script-added" in rules


def test_trust_diff_without_snapshot_exits_two(fixture_repo):
    repo = fixture_repo("clean")
    result = runner.invoke(app, ["trust", "diff", str(repo)])
    assert result.exit_code == 2


def test_content_snapshot_and_diff_cli(tmp_path):
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    (before / "index.js").write_text("module.exports = 1;\n")
    (after / "index.js").write_text(
        "module.exports = 1;\nfor (let i = 0; i < Infinity; i++) {}\n"
    )

    baseline = tmp_path / "content.json"
    snap = runner.invoke(
        app, ["content", "snapshot", str(before), "--output", str(baseline)]
    )
    assert snap.exit_code == 0, snap.output
    assert baseline.exists()

    diff = runner.invoke(
        app,
        [
            "content", "diff", str(after),
            "--baseline", str(baseline),
            "--format", "json",
        ],
    )
    assert diff.exit_code == 1
    rules = {e["rule"] for e in json.loads(diff.output)["risk_events"]}
    assert "content-infinite-loop" in rules


def test_inspect_npm_cli_uses_online_inspector(monkeypatch):
    from gatekeeper_cli import main as main_module

    monkeypatch.setattr(
        main_module,
        "inspect_npm_versions",
        lambda package, baseline_version, candidate_version, registry: {
            "package": package,
            "baseline_version": baseline_version,
            "candidate_version": candidate_version,
            "registry": registry,
            "baseline": {},
            "candidate": {},
            "diff": {
                "summary": {
                    "added_files": 0,
                    "removed_files": 0,
                    "changed_files": 1,
                    "new_capabilities": 1,
                    "risk_events": 1,
                },
                "added_files": [],
                "removed_files": [],
                "changed_files": ["lib/index.js"],
                "new_capabilities": ["infinite-loop"],
                "risk_events": [{
                    "severity": "high",
                    "rule": "content-infinite-loop",
                    "message": "New static content capability/pattern: infinite-loop.",
                }],
            },
        },
    )

    result = runner.invoke(
        app,
        [
            "inspect", "npm", "colors",
            "--baseline", "1.4.0",
            "--candidate", "1.4.1",
            "--format", "json",
        ],
    )
    assert result.exit_code == 1
    payload = json.loads(result.output)
    assert payload["package"] == "colors"
    assert payload["diff"]["risk_events"][0]["rule"] == "content-infinite-loop"


def test_inspect_npm_cli_network_error_exits_two(monkeypatch):
    from gatekeeper_cli import main as main_module

    def fail(*args, **kwargs):
        raise ValueError("network request failed")

    monkeypatch.setattr(main_module, "inspect_npm_versions", fail)
    result = runner.invoke(
        app,
        [
            "inspect", "npm", "colors",
            "--baseline", "1.4.0",
            "--candidate", "1.4.1",
        ],
    )
    assert result.exit_code == 2


def test_review_cli_passes_unchanged_repo(fixture_repo):
    repo = fixture_repo("clean")
    snap = runner.invoke(app, ["trust", "snapshot", str(repo)])
    assert snap.exit_code == 0

    result = runner.invoke(app, ["review", str(repo), "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["decision"] == "pass"


def test_review_cli_blocks_high_trust_drift(fixture_repo):
    repo = fixture_repo("clean")
    snap = runner.invoke(app, ["trust", "snapshot", str(repo)])
    assert snap.exit_code == 0

    lock_path = repo / "package-lock.json"
    lock = json.loads(lock_path.read_text())
    lock["packages"]["node_modules/left-pad"]["hasInstallScript"] = True
    lock_path.write_text(json.dumps(lock))

    result = runner.invoke(app, ["review", str(repo), "--format", "json"])
    assert result.exit_code == 1
    payload = json.loads(result.output)
    assert payload["decision"] == "block"


def test_review_cli_without_snapshot_exits_two(fixture_repo):
    repo = fixture_repo("clean")
    result = runner.invoke(app, ["review", str(repo)])
    assert result.exit_code == 2


def test_review_cli_accepts_explicit_trusted_baseline(fixture_repo, tmp_path):
    from gatekeeper_cli.trust import build_trust_snapshot

    repo = fixture_repo("clean")
    trusted = tmp_path / "trusted.json"
    trusted.write_text(json.dumps(build_trust_snapshot(repo)))

    lock_path = repo / "package-lock.json"
    lock = json.loads(lock_path.read_text())
    lock["packages"]["node_modules/left-pad"]["hasInstallScript"] = True
    lock_path.write_text(json.dumps(lock))
    runner.invoke(app, ["trust", "snapshot", str(repo)])

    result = runner.invoke(
        app,
        [
            "review", str(repo),
            "--baseline", str(trusted),
            "--format", "json",
        ],
    )
    assert result.exit_code == 1
    assert json.loads(result.output)["decision"] == "block"


def test_invalid_lockfile_snapshot_exits_two_and_preserves_baseline(tmp_path):
    baseline = tmp_path / ".gatekeeper-trust.json"
    baseline.write_text("previous baseline")
    (tmp_path / "package-lock.json").write_text("{")
    result = runner.invoke(app, ["trust", "snapshot", str(tmp_path)])
    assert result.exit_code == 2, result.output
    assert "Invalid npm package-lock.json" in result.output
    assert baseline.read_text() == "previous baseline"
    assert "Traceback" not in result.output


@pytest.mark.parametrize("filename", ["pnpm-lock.yaml", "yarn.lock", "npm-shrinkwrap.json", "bun.lock", "bun.lockb"])
def test_unsupported_js_lockfile_cannot_pass_trust_review(tmp_path, filename):
    (tmp_path / ".gatekeeper-trust.json").write_text(json.dumps({
        "schema_version": 1, "packages": [],
    }))
    (tmp_path / filename).write_text("")
    # A mixed Python repository must not hide the unsupported JS coverage.
    (tmp_path / "requirements.txt").write_text("requests==2.32.0\n")
    for args in (["trust", "snapshot"], ["trust", "diff"], ["review"]):
        result = runner.invoke(app, [*args, str(tmp_path)])
        assert result.exit_code == 2, result.output
        assert "Unsupported JavaScript lockfile" in result.output


@pytest.mark.parametrize("version", [1, 2, 3])
def test_shrinkwrap_cannot_override_reviewed_package_lock(tmp_path, version):
    locked = {"lockfileVersion": version}
    if version == 1:
        locked["dependencies"] = {"demo": {"version": "1"}}
    else:
        locked["packages"] = {"": {}, "node_modules/demo": {"version": "1"}}
    (tmp_path / "package-lock.json").write_text(json.dumps(locked))
    assert runner.invoke(app, ["trust", "snapshot", str(tmp_path)]).exit_code == 0
    baseline = tmp_path / ".gatekeeper-trust.json"
    before = baseline.read_bytes()
    (tmp_path / "npm-shrinkwrap.json").write_text(json.dumps(locked))
    for args in (["review"], ["trust", "diff"], ["trust", "snapshot"]):
        result = runner.invoke(app, [*args, str(tmp_path)])
        assert result.exit_code == 2, result.output
        assert "npm-shrinkwrap.json" in result.output
    assert baseline.read_bytes() == before


def test_missing_lockfile_for_declared_dependencies_fails_snapshot(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies":{"demo":"1"}}')
    result = runner.invoke(app, ["trust", "snapshot", str(tmp_path)])
    assert result.exit_code == 2, result.output
    assert "Missing package-lock.json" in result.output


def test_previously_reviewed_lockfile_removal_fails_closed(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/demo": {"version": "1"},
    }}))
    assert runner.invoke(app, ["trust", "snapshot", str(tmp_path)]).exit_code == 0
    lock.unlink()
    for args in (["trust", "diff"], ["review"]):
        result = runner.invoke(app, [*args, str(tmp_path)])
        assert result.exit_code == 2, result.output
        assert "Previously reviewed npm lockfile is missing" in result.output


def test_legitimate_removal_of_all_npm_dependencies_passes(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/demo": {"version": "1"},
    }}))
    assert runner.invoke(app, ["trust", "snapshot", str(tmp_path)]).exit_code == 0
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {"": {}}}))
    result = runner.invoke(app, ["review", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["decision"] == "pass"


def test_python_only_trust_review_still_passes(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.32.0\n")
    assert runner.invoke(app, ["trust", "snapshot", str(tmp_path)]).exit_code == 0
    assert runner.invoke(app, ["review", str(tmp_path)]).exit_code == 0


@pytest.mark.parametrize("change", [
    None, {"ecosystem": "unknown"}, {"name": []}, {"version": None},
    {"source_kind": []}, {"direct": "false"}, {"locator": []},
    {"source": {}}, {"integrity": []}, {"install_script": 1},
    {"dependency_count": -1}, {"required_dependencies": [{}]},
    {"external_edge_origins": {"child": "https://example.invalid"}},
])
def test_invalid_persisted_baseline_returns_execution_error(tmp_path, change):
    pkg = {"ecosystem": "npm", "name": "demo", "version": "1", "source_kind": "registry",
           "direct": True, "locator": "node_modules/demo"}
    lock = {"lockfileVersion": 3, "packages": {"node_modules/demo": {"version": "1"}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    baseline = {"schema_version": 1, "packages": [None if change is None else {**pkg, **change}]}
    (tmp_path / ".gatekeeper-trust.json").write_text(json.dumps(baseline))
    for args in (["review"], ["trust", "diff"]):
        result = runner.invoke(app, [*args, str(tmp_path)])
        assert result.exit_code == 2, result.output
        assert "Invalid trust snapshot" in result.output


@pytest.mark.parametrize("summary", [{"package_count": 99}, {"direct_count": True}, []])
def test_inconsistent_persisted_summary_returns_execution_error(tmp_path, summary):
    baseline = {"schema_version": 1, "packages": [], "summary": summary}
    (tmp_path / ".gatekeeper-trust.json").write_text(json.dumps(baseline))
    result = runner.invoke(app, ["review", str(tmp_path)])
    assert result.exit_code == 2, result.output
    assert "inconsistent summary" in result.output


def test_duplicate_baseline_locator_returns_execution_error(tmp_path):
    pkg = {"ecosystem": "npm", "name": "demo", "version": "1", "source_kind": "registry",
           "direct": True, "locator": "node_modules/demo"}
    (tmp_path / ".gatekeeper-trust.json").write_text(json.dumps({
        "schema_version": 1, "packages": [pkg, {**pkg, "version": "2"}],
    }))
    result = runner.invoke(app, ["review", str(tmp_path)])
    assert result.exit_code == 2, result.output
    assert "duplicate" in result.output


def test_legacy_baseline_without_optional_fields_remains_readable(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3, "packages": {"node_modules/demo": {"version": "1"}},
    }))
    (tmp_path / ".gatekeeper-trust.json").write_text(json.dumps({
        "schema_version": 1, "packages": [{
            "ecosystem": "npm", "name": "demo", "version": "1",
            "source_kind": "registry", "direct": False,
        }],
    }))
    result = runner.invoke(app, ["review", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["decision"] == "pass"


def test_graph_expansion_uses_package_records_not_summary():
    from gatekeeper_cli.trust import compare_trust_snapshots
    packages = [{"ecosystem": "npm", "name": f"pkg-{i}", "version": "1",
                 "source_kind": "registry", "direct": False} for i in range(50)]
    diff = compare_trust_snapshots({"packages": [], "summary": {"package_count": 50}},
                                  {"packages": packages, "summary": {"package_count": 0}})
    assert diff["summary"]["package_count_before"] == 0
    assert diff["summary"]["package_count_after"] == 50
    assert any(e["rule"] == "dependency-graph-expansion" for e in diff["risk_events"])
