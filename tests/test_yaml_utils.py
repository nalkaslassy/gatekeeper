import subprocess
import sys

import pytest
import yaml

from gatekeeper_cli import yaml_utils
from gatekeeper_cli.analyzers import run_lockfile
from gatekeeper_cli.policy import Policy, load_policy


def test_normal_yaml(tmp_path):
    path = tmp_path / "input.yaml"
    path.write_text("version: 1\nenabled: true\nname: example\n")
    assert yaml_utils.load_yaml_file(path) == {
        "version": 1, "enabled": True, "name": "example"
    }


def test_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(yaml_utils, "MAX_YAML_BYTES", 8)
    path = tmp_path / "input.yaml"
    path.write_text("name: example")
    with pytest.raises(yaml.YAMLError, match="size"):
        yaml_utils._load_yaml_file_local(path)


def test_integer_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(yaml_utils, "MAX_INTEGER_CHARS", 3)
    path = tmp_path / "input.yaml"
    path.write_text("number: 1234")
    with pytest.raises(yaml.YAMLError, match="length"):
        yaml_utils._load_yaml_file_local(path)


def test_invalid_policy(tmp_path):
    (tmp_path / "gatekeeper.yaml").write_text("invalid: [")
    with pytest.raises(ValueError, match="Invalid YAML"):
        load_policy(tmp_path)


@pytest.mark.parametrize("content", ["packages: [", "packages: [1]", "[]"])
def test_invalid_pnpm_is_error(tmp_path, content):
    (tmp_path / "pnpm-lock.yaml").write_text(content)
    result = run_lockfile(tmp_path, Policy())
    assert not result.ok


def test_normal_merge(tmp_path):
    path = tmp_path / "input.yaml"
    path.write_text("defaults: &defaults {enabled: true}\nconfig: {<<: *defaults, required: false}\n")
    assert yaml_utils.load_yaml_file(path)["config"] == {
        "enabled": True, "required": False
    }


@pytest.mark.parametrize(
    "limit, maximum, content, message",
    [
        ("MAX_YAML_DEPTH", 2, "name: [one, two]", "nesting"),
        ("MAX_YAML_NODES", 2, "name: example", "node"),
        ("MAX_YAML_ALIASES", 0, "a: &a 1\nb: *a", "alias"),
        ("MAX_YAML_MERGE_ENTRIES", 0, "a: &a {x: 1}\nb: {<<: *a}", "merge"),
        ("YAML_PARSE_SECONDS", 0, "name: example", "deadline"),
    ],
)
def test_resource_budget(tmp_path, monkeypatch, limit, maximum, content, message):
    monkeypatch.setattr(yaml_utils, limit, maximum)
    path = tmp_path / "input.yaml"
    path.write_text(content)
    with pytest.raises(yaml.YAMLError, match=message):
        yaml_utils._load_yaml_file_local(path)


def test_unknown_tag_rejected(tmp_path):
    path = tmp_path / "input.yaml"
    path.write_text("name: !unsupported example")
    with pytest.raises(yaml.YAMLError):
        yaml_utils._load_yaml_file_local(path)


@pytest.mark.parametrize("content", ["false", "[]", "supply_chain: []", "analyzers: {ruff: true}"])
def test_invalid_policy_structure(tmp_path, content):
    (tmp_path / "gatekeeper.yaml").write_text(content)
    with pytest.raises(ValueError):
        load_policy(tmp_path)


def test_pnpm_valid_install_script(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\npackages:\n  example@1.0.0:\n    requiresBuild: true\n"
    )
    result = run_lockfile(tmp_path, Policy())
    assert result.ok
    assert any(f.rule_id == "gk:npm-install-script" for f in result.findings)


def test_pnpm_non_string_key(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text("packages: {123: {requiresBuild: true}}")
    assert not run_lockfile(tmp_path, Policy()).ok


def test_worker_timeout_kills_process(tmp_path, monkeypatch):
    path = tmp_path / "input.yaml"
    path.write_text("name: example")
    original_run = subprocess.run

    def slow_worker(command, **kwargs):
        assert "-I" in command
        # Deliberate delay in trusted test code, not a malicious YAML payload.
        return original_run(
            [sys.executable, "-I", "-c", "import time; time.sleep(60)"],
            **kwargs,
        )

    monkeypatch.setattr(yaml_utils.subprocess, "run", slow_worker)
    monkeypatch.setattr(yaml_utils, "YAML_WORKER_SECONDS", 0.1)
    with pytest.raises(yaml.YAMLError, match="hard timeout"):
        yaml_utils.load_yaml_file(path)


def test_worker_rejects_invalid_response(tmp_path, monkeypatch):
    path = tmp_path / "input.yaml"
    path.write_text("name: example")

    def invalid_worker(command, **kwargs):
        kwargs["stdout"].write(b"not-json")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(yaml_utils.subprocess, "run", invalid_worker)
    with pytest.raises(yaml.YAMLError, match="worker response"):
        yaml_utils.load_yaml_file(path)


def test_worker_failure_does_not_fall_back(tmp_path, monkeypatch):
    path = tmp_path / "input.yaml"
    path.write_text("name: example")

    def failed_worker(command, **kwargs):
        return subprocess.CompletedProcess(command, 2)

    monkeypatch.setattr(yaml_utils.subprocess, "run", failed_worker)
    with pytest.raises(yaml.YAMLError, match="worker failed"):
        yaml_utils.load_yaml_file(path)


def test_worker_normal_alias(tmp_path):
    path = tmp_path / "input.yaml"
    path.write_text("a: &a {name: example}\nb: *a\n")
    assert yaml_utils.load_yaml_file(path) == {
        "a": {"name": "example"}, "b": {"name": "example"}
    }


def test_worker_unsupported_type(tmp_path):
    path = tmp_path / "input.yaml"
    path.write_text("value: 2026-01-01\n")
    with pytest.raises(yaml.YAMLError, match="unsupported"):
        yaml_utils.load_yaml_file(path)


def test_worker_result_limit(tmp_path, monkeypatch):
    path = tmp_path / "input.yaml"
    path.write_text("name: example")

    def oversized_worker(command, **kwargs):
        kwargs["stdout"].write(b"x" * 9)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(yaml_utils.subprocess, "run", oversized_worker)
    monkeypatch.setattr(yaml_utils, "MAX_YAML_RESULT_BYTES", 8)
    with pytest.raises(yaml.YAMLError, match="size limit"):
        yaml_utils.load_yaml_file(path)


def test_worker_enforces_integer_boundary(tmp_path):
    path = tmp_path / "input.yaml"
    limit = yaml_utils.MAX_INTEGER_CHARS
    path.write_text("number: " + "1" * limit + "\n")
    assert yaml_utils.load_yaml_file(path)["number"] == int("1" * limit)
    path.write_text("number: " + "1" * (limit + 1) + "\n")
    with pytest.raises(yaml.YAMLError):
        yaml_utils.load_yaml_file(path)


def test_integer_limit_propagates_through_yaml_consumers(tmp_path):
    number = "1" * (yaml_utils.MAX_INTEGER_CHARS + 1)
    policy_path = tmp_path / "gatekeeper.yaml"
    policy_path.write_text("version: " + number + "\n")
    with pytest.raises(ValueError, match="Invalid YAML"):
        load_policy(tmp_path)
    policy_path.unlink()
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\npackages:\n  example@1.0.0:\n    size: "
        + number + "\n"
    )
    assert not run_lockfile(tmp_path, Policy()).ok


def test_worker_large_pnpm_lockfile_preserves_findings(tmp_path):
    # Synthetic v9-shaped package and snapshot records; no network or install.
    count = 3000
    flagged = {17, 1530, 2999}
    lines = ["lockfileVersion: '9.0'", "packages:"]
    for i in range(count):
        lines.extend([
            f"  package-{i}@1.0.0:",
            "    resolution: {integrity: sha512-example}",
        ])
        if i in flagged:
            lines.append("    requiresBuild: true")
    lines.append("snapshots:")
    for i in range(count):
        lines.append(f"  package-{i}@1.0.0: {{}}")
    path = tmp_path / "pnpm-lock.yaml"
    path.write_text("\n".join(lines) + "\n")
    parsed = yaml_utils.load_yaml_file(path)
    assert len(parsed["packages"]) == count
    assert len(parsed["snapshots"]) == count
    result = run_lockfile(tmp_path, Policy())
    assert result.ok, result.error
    actual = {
        f.detail["package"]
        for f in result.findings
        if f.rule_id == "gk:npm-install-script"
    }
    assert actual == {f"package-{i}" for i in flagged}
