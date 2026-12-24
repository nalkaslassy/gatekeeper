"""Local content inspection must not silently omit or read unsafe inputs."""
import json

import pytest
from typer.testing import CliRunner
from gatekeeper_cli import content
from gatekeeper_cli.main import app

def test_content_tree_rejects_symlinked_files(tmp_path):
    root = tmp_path / "package"
    root.mkdir()
    outside = tmp_path / "outside.js"
    outside.write_bytes(b"fixture")
    try:
        (root / "linked.js").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="symlink"):
        content.scan_content_tree(root)

def test_content_tree_rejects_symlinked_directories(tmp_path):
    root = tmp_path / "package"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "fixture.js").write_text("fixture")
    try:
        (root / "linked").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="symlink"):
        content.scan_content_tree(root)

@pytest.mark.parametrize("limit,files", [
    ("MAX_LOCAL_CONTENT_FILE_BYTES", {"big.js": b"a"*9}),
    ("MAX_LOCAL_CONTENT_BYTES", {"a": b"x"*5, "b": b"y"*5}),
    ("MAX_LOCAL_CONTENT_FILES", {"a": b"x", "b": b"y", "c": b"z", "d": b"w", "e": b"q", "f": b"r", "g": b"s", "h": b"t", "i": b"u"}),
])
def test_local_content_limits(tmp_path, monkeypatch, limit, files):
    monkeypatch.setattr(content, limit, 8, raising=False)
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    with pytest.raises(ValueError, match="limit"):
        content.scan_content_tree(tmp_path)

def test_local_content_entry_count_includes_directories(tmp_path, monkeypatch):
    monkeypatch.setattr(content, "MAX_LOCAL_CONTENT_ENTRIES", 2, raising=False)
    for name in ("a", "b", "c"):
        (tmp_path / name).mkdir()
    with pytest.raises(ValueError, match="limit"):
        content.scan_content_tree(tmp_path)

def test_unreadable_file_fails_closed(tmp_path, monkeypatch):
    path = tmp_path / "demo.js"
    path.write_bytes(b"fixture")
    from gatekeeper_cli.trust_inputs import read_bounded
    old_read = type(path).read_bytes
    def denied(p):
        if p == path:
            raise PermissionError("simulated read failure")
        return old_read(p)
    def denied_bounded(p, limit):
        if p == path:
            raise PermissionError("simulated read failure")
        return read_bounded(p, limit)
    monkeypatch.setattr(type(path), "read_bytes", denied)
    monkeypatch.setattr(content, "read_bounded", denied_bounded, raising=False)
    with pytest.raises(ValueError, match="read|scan"):
        content.scan_content_tree(tmp_path)

@pytest.mark.parametrize("raw", [
    '{"schema_version":1}',
    '{"schema_version":1,"schema_version":1,"summary":{},"files":[],"native_files":[],"capabilities":[],"pattern_hits":[]}',
    '{"schema_version":99,"summary":{},"files":[],"native_files":[],"capabilities":[],"pattern_hits":[]}',
    '{"schema_version":1,"summary":{"file_count":1,"code_bytes":0,"native_file_count":0},"files":[],"native_files":[],"capabilities":[],"pattern_hits":[]}',
])
def test_malformed_content_baseline_never_passes(tmp_path, raw):
    root = tmp_path / "package"
    root.mkdir()
    baseline = tmp_path / "baseline.json"
    baseline.write_text(raw)
    result = CliRunner().invoke(app, ["content", "diff", str(root), "--baseline", str(baseline), "--format", "json"])
    assert result.exit_code == 2

def test_content_output_does_not_overwrite_symlink_target(tmp_path):
    root = tmp_path / "package"
    root.mkdir()
    target = tmp_path / "existing"
    target.write_bytes(b"original")
    output = tmp_path / "content.json"
    try:
        output.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    result = CliRunner().invoke(app, ["content", "snapshot", str(root), "--output", str(output)])
    assert result.exit_code == 2
    assert target.read_bytes() == b"original"
    assert output.is_symlink()

def test_content_baseline_rejects_duplicate_paths(tmp_path):
    root = tmp_path / "package"
    root.mkdir()
    (root / "demo.js").write_text("const x = 1;")
    snap = content.scan_content_tree(root)
    snap["files"].append(snap["files"][0])
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(snap))
    result = CliRunner().invoke(app, ["content", "diff", str(root), "--baseline", str(baseline), "--format", "json"])
    assert result.exit_code == 2

def test_existing_capability_in_new_file_is_visible(tmp_path):
    before = content.scan_content_files({"old.js": "const value = process.env.EXAMPLE;"})
    after = content.scan_content_files({"old.js": "const value = process.env.EXAMPLE;",
                                        "new.js": "const value = process.env.EXAMPLE;"})
    diff = content.compare_content_snapshots(before, after)
    assert any(e["rule"] == "content-pattern-new-file" and e["severity"] == "medium" for e in diff["risk_events"])

def test_same_pattern_in_same_file_no_extra_review():
    before = content.scan_content_files({"old.js": "const value = process.env.EXAMPLE;"})
    after = content.scan_content_files({"old.js": "const value = process.env.EXAMPLE; // changed"})
    assert content.compare_content_snapshots(before, after)["risk_events"] == []

def test_content_tree_rejects_special_file(tmp_path):
    import os
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs unavailable")
    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(ValueError, match="nonregular"):
        content.scan_content_tree(tmp_path)


def test_content_snapshot_output_limit_preserves_old_file(tmp_path, monkeypatch):
    output = tmp_path / "baseline.json"
    output.write_bytes(b"old baseline")
    monkeypatch.setattr(content, "MAX_SNAPSHOT_BYTES", 10)
    snapshot = content.scan_content_files({"index.js": "const x = 1;"})
    with pytest.raises(ValueError, match="size limit"):
        content.write_content_snapshot(output, snapshot)
    assert output.read_bytes() == b"old baseline"


def test_content_baseline_rejects_inconsistent_pattern_evidence():
    snapshot = content.scan_content_files({"index.js": "const value = process.env.EXAMPLE;"})
    assert snapshot["pattern_hits"]
    snapshot["capabilities"] = []
    with pytest.raises(ValueError, match="capabilities"):
        content.compare_content_snapshots(snapshot, content.scan_content_files({}))


def test_invalid_local_scan_does_not_replace_snapshot(tmp_path, monkeypatch):
    root = tmp_path / "package"
    root.mkdir()
    (root / "index.js").write_bytes(b"long file")
    output = tmp_path / "baseline.json"
    output.write_bytes(b"old baseline")
    monkeypatch.setattr(content, "MAX_LOCAL_CONTENT_FILE_BYTES", 2)
    result = CliRunner().invoke(app, ["content", "snapshot", str(root), "--output", str(output)])
    assert result.exit_code == 2
    assert output.read_bytes() == b"old baseline"
