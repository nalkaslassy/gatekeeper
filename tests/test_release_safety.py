"""Release safety: protect real user files and refuse false clean scans."""
import json
import shutil

import pytest
from typer.testing import CliRunner

from gatekeeper_cli.analyzers import run_ruff
from gatekeeper_cli.analyzers import osv
from gatekeeper_cli.main import app
from gatekeeper_cli.models import AnalyzerResult, Finding, Severity
from gatekeeper_cli.policy import Policy
from gatekeeper_cli.runner import run_scan, write_baseline, BASELINE_FILENAME


def npm_lock(repo, packages):
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3, "packages": {"": {}, **packages}
    }))


@pytest.mark.parametrize("config", ["fix = true", "fix-only = true"])
def test_ruff_never_fixes_or_creates_cache(tmp_path, config):
    if not shutil.which("ruff"):
        pytest.skip("Ruff not installed")
    (tmp_path / "pyproject.toml").write_text(f"[tool.ruff]\n{config}\n")
    source = tmp_path / "sample.py"
    source.write_text("import os\n")
    result = run_ruff(tmp_path, Policy())
    assert result.ok and result.findings
    assert source.read_text() == "import os\n"
    assert not (tmp_path / ".ruff_cache").exists()


@pytest.mark.parametrize("response", [
    {}, {"results": []}, {"results": [{}]}, {"results": [{}, {}, {}]},
    {"results": [{}, {"error": "bad query"}]},
    {"results": [{}, {"vulns": [{"id": None}]}]},
    {"results": [{"vulns": {}}, {}]},
    {"results": [{"next_page_token": 5}, {}]},
])
def test_incomplete_or_malformed_advisories_never_pass(tmp_path, monkeypatch, response):
    npm_lock(tmp_path, {"node_modules/a": {"version": "1.0.0"},
                        "node_modules/b": {"version": "2.0.0"}})
    monkeypatch.setattr(osv, "_post_json", lambda *_: response)
    result = osv.run_osv(tmp_path, Policy())
    assert not result.ok
    assert result.error


def test_osv_v1_nested_and_alias_identity(tmp_path, monkeypatch):
    data = {"lockfileVersion": 1, "dependencies": {
        "alias": {"version": "npm:@scope/real@1.0.0", "dependencies": {
            "nested": {"version": "2.0.0"}
        }},
        "url": {"version": "https://example.invalid/private.tgz"}
    }}
    (tmp_path / "package-lock.json").write_text(json.dumps(data))
    queries = []
    def post(url, payload):
        queries.extend(payload["queries"])
        return {"results": [{} for _ in payload["queries"]]}
    monkeypatch.setattr(osv, "_post_json", post)
    assert osv.run_osv(tmp_path, Policy()).ok
    assert {(q["package"]["name"], q["version"]) for q in queries} == {
        ("@scope/real", "1.0.0"), ("nested", "2.0.0")
    }


def test_osv_modern_alias_uses_real_name(tmp_path, monkeypatch):
    npm_lock(tmp_path, {"node_modules/alias": {"name": "real-name", "version": "1.0.0"}})
    def post(url, payload):
        assert payload["queries"][0]["package"]["name"] == "real-name"
        return {"results": [{"vulns": [{"id": "MAL-fixture"}]}]}
    monkeypatch.setattr(osv, "_post_json", post)
    monkeypatch.setattr(osv, "_get_json", lambda *_: {})
    result = osv.run_osv(tmp_path, Policy())
    assert result.ok
    assert result.findings[0].severity == Severity.CRITICAL


def test_osv_pagination_limit_keeps_findings_but_fails(tmp_path, monkeypatch):
    npm_lock(tmp_path, {"node_modules/a": {"version": "1.0.0"}})
    monkeypatch.setattr(osv, "MAX_QUERYBATCH_PAGES", 2)
    monkeypatch.setattr(osv, "_post_json", lambda *_: {"results": [{
        "vulns": [{"id": "MAL-fixture"}], "next_page_token": "repeat"
    }]})
    monkeypatch.setattr(osv, "_get_json", lambda *_: {})
    result = run_scan(tmp_path, Policy(analyzers={"osv": {"enabled": True}}), only=["osv"])
    assert result["verdict"] == "failed"
    assert sum(f["rule_id"] == "gk:osv-malicious-package" for f in result["findings"]) == 1
    assert any(f["category"] == "error" for f in result["findings"])


def test_crashing_analyzer_cannot_discard_other_findings(tmp_path, monkeypatch):
    from gatekeeper_cli import runner
    def crash(*_):
        raise RuntimeError("analyzer crash")
    monkeypatch.setitem(runner.ALL_ANALYZERS, "ruff", crash)
    monkeypatch.setitem(runner.ALL_ANALYZERS, "bandit", lambda *_: AnalyzerResult(
        "bandit", True, [Finding("sast", "test:fixture", Severity.HIGH, "fixture", analyzer="bandit")]
    ))
    result = run_scan(tmp_path, Policy(), only=["ruff", "bandit"])
    assert result["verdict"] == "failed"
    assert {f["category"] for f in result["findings"]} == {"error", "sast"}


def test_baseline_symlink_is_not_overwritten(tmp_path):
    target = tmp_path / "important.txt"
    target.write_text("original")
    try:
        (tmp_path / BASELINE_FILENAME).symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError):
        write_baseline(tmp_path, {"findings": []})
    assert target.read_text() == "original"


@pytest.mark.parametrize("command", ["scan", "sbom"])
def test_output_symlink_not_overwritten(tmp_path, command):
    repo = tmp_path / "repo"
    repo.mkdir()
    target = tmp_path / "important.txt"
    target.write_text("original")
    output = tmp_path / "symlink.json"
    try:
        output.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    args = [command, str(repo), "--output", str(output)]
    if command == "scan":
        args += ["--analyzers", "lockfile", "--format", "json"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    assert target.read_text() == "original"


def test_policy_init_refuses_dangling_symlink(tmp_path):
    target = tmp_path / "outside"
    try:
        (tmp_path / "gatekeeper.yaml").symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    result = CliRunner().invoke(app, ["policy", "init", str(tmp_path)])
    assert result.exit_code == 2
    assert not target.exists()


def test_text_report_is_not_empty(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "report.txt"
    result = CliRunner().invoke(app, ["scan", str(repo), "--analyzers", "lockfile",
                                      "--output", str(report)])
    assert result.exit_code == 0
    assert "Gatekeeper scan" in report.read_text()


def test_incomplete_scan_cannot_replace_baseline(tmp_path, monkeypatch):
    from gatekeeper_cli import runner
    monkeypatch.setitem(runner.ALL_ANALYZERS, "ruff", lambda *_: AnalyzerResult(
        "ruff", False, [], error="simulated failure"))
    baseline = tmp_path / BASELINE_FILENAME
    baseline.write_text("previous trusted baseline")
    result = CliRunner().invoke(app, ["baseline", str(tmp_path)])
    assert result.exit_code == 2
    assert baseline.read_text() == "previous trusted baseline"


def test_unknown_analyzer_is_an_execution_error(tmp_path):
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--analyzers", "lockfle"])
    assert result.exit_code == 2
    assert "Unknown analyzer" in result.output
