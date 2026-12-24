"""Regression tests for opt-in enforcement and explicit coverage boundaries."""
import json
from pathlib import Path
import os
import subprocess
import shutil

import pytest
import yaml
from typer.testing import CliRunner
from gatekeeper_cli.main import app
from gatekeeper_cli.review import review_repository
from gatekeeper_cli.trust import build_trust_snapshot, write_trust_snapshot

def npm_lock(repo, requires_child=False):
    root = {"version": "1"}
    if requires_child:
        root["dependencies"] = {"child": "1"}
    packages = {"": {}, "node_modules/demo": root}
    if requires_child:
        packages["node_modules/child"] = {"version": "1"}
    (repo / "package.json").write_text('{"dependencies":{"demo":"1"}}')
    (repo / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))

def test_opt_in_strict_cli_preserves_review_decision(tmp_path):
    npm_lock(tmp_path)
    write_trust_snapshot(tmp_path)
    npm_lock(tmp_path, requires_child=True)
    runner = CliRunner()
    args = ["review", str(tmp_path), "--format", "json"]
    ordinary = runner.invoke(app, args)
    strict = runner.invoke(app, [*args, "--fail-on-review"])
    assert ordinary.exit_code == 0
    assert strict.exit_code == 1
    assert json.loads(ordinary.stdout)["decision"] == json.loads(strict.stdout)["decision"] == "review"

@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
@pytest.mark.parametrize("decision,strict,exit_code,expected", [
    ("review", "true", 1, 1),
    ("review", "false", 0, 0),
    ("review", "true", 0, 2), # inconsistent CLI exit cannot be accepted
    ("pass", "true", 0, 0),
    ("block", "true", 1, 1),
    ("pass", "invalid", 0, 2),
])
def test_action_optional_strict_gate(tmp_path, decision, strict, exit_code, expected):
    action = yaml.safe_load(Path("action.yml").read_text())
    assert action["inputs"]["fail-on-review"]["default"] == "false"
    step = next(s for s in action["runs"]["steps"] if s.get("id") == "review")
    assert step["env"]["GATEKEEPER_FAIL_ON_REVIEW"] == "${{ inputs.fail-on-review }}"
    cli = tmp_path / "gatekeeper" / "bin" / "gatekeeper"
    cli.parent.mkdir(parents=True)
    cli.write_text(
        '#!/bin/bash\n'
        'if [[ "$STRICT" == true ]]; then [[ " $* " == *" --fail-on-review "* ]] || exit 99; fi\n'
        'echo \'{"decision":"\'"$DECISION"\'","summary":{"packages_changed":0,"packages_added":0,"packages_removed":0,"risk_events":0,"content_checks":0},"events":[]}\'\n'
        'exit "$EXIT_CODE"\n'
    )
    cli.chmod(0o755)
    env = {**os.environ, "RUNNER_TEMP": str(tmp_path), "GITHUB_BASE_REF": "",
           "GATEKEEPER_PATH": ".", "GATEKEEPER_ONLINE_CONTENT": "false",
           "GATEKEEPER_FAIL_ON_REVIEW": strict, "STRICT": strict,
           "DECISION": decision, "EXIT_CODE": str(exit_code),
           "GITHUB_OUTPUT": str(tmp_path / "output"), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True,
                            text=True, timeout=15)
    assert result.returncode == expected, result.stderr
    if strict in {"true", "false"} and not (decision == "review" and strict == "true" and exit_code == 0):
        assert f"decision={decision}" in (tmp_path / "output").read_text()
    else:
        assert not (tmp_path / "output").exists()

@pytest.mark.parametrize("manager", ["pnpm@9.0.0", "yarn@4.0.0", "bun@1.0.0", "", [], "npm"])
def test_explicit_unsupported_package_manager_cannot_pass(tmp_path, manager):
    npm_lock(tmp_path)
    write_trust_snapshot(tmp_path)
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"demo": "1"}, "packageManager": manager}))
    with pytest.raises(ValueError, match="packageManager"):
        review_repository(tmp_path)

def test_explicit_npm_package_manager_passes(tmp_path):
    npm_lock(tmp_path)
    write_trust_snapshot(tmp_path)
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"demo": "1"}, "packageManager": "npm@11.0.0"}))
    assert review_repository(tmp_path)["decision"] == "pass"

def test_pyproject_simple_exact_pins_and_extras_are_recorded(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["demo[extra]==1.2.3", "other==2.0; python_version >= \'3.10\'", "floating>=1"]\n')
    records = {p["name"]: p["version"] for p in build_trust_snapshot(tmp_path)["packages"]}
    assert records == {"demo": "1.2.3", "other": "2.0"}

@pytest.mark.parametrize("name,content", [
    ("requirements.txt", "demo==1.0\ndemo==2.0\n"),
    ("requirements.txt", "-r omitted.txt\n"),
    ("requirements.txt", "--constraint=constraints.txt\n"),
    ("requirements.txt", "-e ./local\n"),
    ("requirements.txt", "https://example.invalid/demo.whl\n"),
    ("requirements.txt", "./local.whl\n"),
    ("requirements.txt", "demo @ https://example.invalid/demo.whl\n"),
    ("pyproject.toml", '[project]\ndependencies = ["demo @ https://example.invalid/demo.whl"]\n'),
    ("uv.lock", '[[package]]\nname = "demo"\nversion = "1.0"\n[[package]]\nname = "demo"\nversion = "2.0"\n'),
])
def test_unsupported_or_ambiguous_python_input_fails_closed(tmp_path, name, content):
    write_trust_snapshot(tmp_path)
    (tmp_path / name).write_text(content)
    with pytest.raises(ValueError, match="Python"):
        review_repository(tmp_path)

def test_conflicting_python_lockfiles_do_not_select_arbitrary_winner(tmp_path):
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "demo"\nversion = "1.0"\n')
    write_trust_snapshot(tmp_path)
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "demo"\nversion = "2.0"\n')
    with pytest.raises(ValueError, match="Python"):
        review_repository(tmp_path)

def test_matching_python_lockfiles_are_supported(tmp_path):
    for name in ("uv.lock", "poetry.lock"):
        (tmp_path / name).write_text('[[package]]\nname = "demo"\nversion = "1.0"\n')
    assert [p["version"] for p in build_trust_snapshot(tmp_path)["packages"]] == ["1.0"]

def test_conflicting_exact_pin_and_lock_fails_closed(tmp_path):
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "demo"\nversion = "1.0"\n')
    (tmp_path / "requirements.txt").write_text("demo==2.0\n")
    with pytest.raises(ValueError, match="Python"):
        build_trust_snapshot(tmp_path)


def test_resolved_python_reference_source_change_is_visible(tmp_path):
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "demo"\nversion = "1.0"\n')
    req = tmp_path / "requirements.txt"
    req.write_text("demo @ https://old.example.invalid/demo.whl\n")
    write_trust_snapshot(tmp_path)
    req.write_text("demo @ https://new.example.invalid/demo.whl\n")
    assert review_repository(tmp_path)["decision"] == "block"
