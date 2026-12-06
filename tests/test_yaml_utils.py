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
