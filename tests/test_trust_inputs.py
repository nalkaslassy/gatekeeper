"""Regression coverage for the offline trust-review input boundary."""
import json

import pytest

from gatekeeper_cli import trust_inputs
from gatekeeper_cli.review import review_repository
from gatekeeper_cli.trust import build_trust_snapshot, load_trust_snapshot, write_trust_snapshot


@pytest.mark.parametrize("raw", [
    '{"a": 1, "a": 2}',
    '{"a": NaN}',
    '{"a": Infinity}',
    '{"a": 1e999}',
])
def test_reject_ambiguous_json(tmp_path, raw):
    path = tmp_path / "test.json"
    path.write_text(raw)
    with pytest.raises(ValueError):
        trust_inputs.read_json(path, 1024)


def test_size_boundary(tmp_path):
    path = tmp_path / "test.json"
    path.write_bytes(b'{"a":1}')
    assert trust_inputs.read_json(path, 7) == {"a": 1}
    with pytest.raises(ValueError, match="size limit"):
        trust_inputs.read_json(path, 6)


@pytest.mark.parametrize("limit,raw", [
    ("MAX_JSON_DEPTH", "[[[1]]]"),
    ("MAX_JSON_NODES", '{"a": [1, 2, 3]}'),
    ("MAX_JSON_INTEGER_CHARS", '{"a": 1234}'),
])
def test_structure_limits(tmp_path, monkeypatch, limit, raw):
    monkeypatch.setattr(trust_inputs, limit, 2)
    path = tmp_path / "test.json"
    path.write_text(raw)
    with pytest.raises(ValueError, match="limit"):
        trust_inputs.read_json(path, 1024)


@pytest.mark.parametrize("name,raw", [
    ("package.json", '{"dependencies": {}, "dependencies": {}}'),
    ("package-lock.json", '{"lockfileVersion": 3, "packages": {}, "packages": {}}'),
    ("pyproject.toml", "[project"),
    ("pyproject.toml", "[project]\ndependencies = [1]"),
    ("uv.lock", "[[package"),
    ("poetry.lock", "[[package]]\nname = 'demo'"),
])
def test_present_invalid_input_fails_closed(tmp_path, name, raw):
    baseline = write_trust_snapshot(tmp_path)
    before = baseline.read_bytes()
    (tmp_path / name).write_text(raw)
    with pytest.raises(ValueError):
        review_repository(tmp_path)
    with pytest.raises(ValueError):
        write_trust_snapshot(tmp_path)
    assert baseline.read_bytes() == before


def test_duplicate_snapshot_key_rejected(tmp_path):
    path = tmp_path / ".gatekeeper-trust.json"
    path.write_text('{"schema_version": 1, "packages": [], "packages": []}')
    with pytest.raises(ValueError, match="Duplicate JSON"):
        load_trust_snapshot(path)


@pytest.mark.parametrize("name", ["package.json", "package-lock.json", "requirements.txt", "uv.lock"])
def test_symlinked_trust_input_rejected(tmp_path, name):
    path = tmp_path / name
    target = tmp_path / "metadata"
    target.write_text("{}")
    try:
        path.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="non-symlink"):
        build_trust_snapshot(tmp_path)


def test_large_ordinary_npm_graph_still_supported(tmp_path):
    packages = {"": {}}
    packages.update({f"node_modules/pkg-{i}": {"version": "1.0.0"} for i in range(10000)})
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))
    write_trust_snapshot(tmp_path)
    assert review_repository(tmp_path)["decision"] == "pass"


def test_explicit_symlinked_baseline_rejected(tmp_path):
    original = write_trust_snapshot(tmp_path)
    link = tmp_path / "baseline.json"
    try:
        link.symlink_to(original)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="non-symlink"):
        review_repository(tmp_path, baseline_path=link)
