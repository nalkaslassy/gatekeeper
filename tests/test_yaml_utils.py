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
        yaml_utils.load_yaml_file(path)


def test_integer_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(yaml_utils, "MAX_INTEGER_CHARS", 3)
    path = tmp_path / "input.yaml"
    path.write_text("number: 1234")
    with pytest.raises(yaml.YAMLError, match="length"):
        yaml_utils.load_yaml_file(path)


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
        yaml_utils.load_yaml_file(path)


def test_unknown_tag_rejected(tmp_path):
    path = tmp_path / "input.yaml"
    path.write_text("name: !unsupported example")
    with pytest.raises(yaml.YAMLError):
        yaml_utils.load_yaml_file(path)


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
