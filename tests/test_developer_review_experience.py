"""Developer-facing improvements must not relax trust decisions or write baselines."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml
from typer.testing import CliRunner

from gatekeeper_cli.main import app
from gatekeeper_cli.review import review_repository
from gatekeeper_cli.review_guidance import next_step
from gatekeeper_cli.trust import write_trust_snapshot


def update_lock(repo, **fields):
    path = repo / "package-lock.json"
    data = json.loads(path.read_text())
    data["packages"]["node_modules/left-pad"].update(fields)
    path.write_text(json.dumps(data))


def test_guidance_is_additive_and_json_complete(fixture_repo):
    repo = fixture_repo("clean")
    write_trust_snapshot(repo)
    update_lock(repo, hasInstallScript=True)
    result = review_repository(repo)
    assert result["decision"] == "block"
    event = next(e for e in result["events"] if e["rule"] == "install-script-added")
    assert "statically" in event["next_step"]
    assert result["summary"]["severity_counts"]["high"] >= 1
    assert sum(result["summary"]["severity_counts"].values()) == len(result["events"])
    cli = CliRunner().invoke(app, ["review", str(repo), "--format", "json"])
    assert cli.exit_code == 1
    assert json.loads(cli.stdout)["events"] == result["events"]
    assert "Inspect" in next_step({"rule": "future-rule"})


def test_status_read_only_for_equal_and_ordinary_stale_metadata(fixture_repo):
    repo = fixture_repo("clean")
    baseline = write_trust_snapshot(repo)
    frozen = baseline.read_bytes()
    runner = CliRunner()
    args = ["trust", "status", str(repo)]
    initial = runner.invoke(app, args)
    assert initial.exit_code == 0
    assert "does not establish trust" in initial.stdout
    assert baseline.read_bytes() == frozen
    update_lock(repo, version="1.3.1")
    stale = runner.invoke(app, args)
    assert stale.exit_code == 1
    assert "refresh only from an approved state" in stale.stdout
    assert baseline.read_bytes() == frozen
    # A freshness check is separate from a trust decision: normal upgrades
    # may be safely reviewed without the snapshot being byte-for-byte current.
    assert review_repository(repo)["decision"] == "pass"


def test_status_fails_closed_without_valid_snapshot_or_lockfile(fixture_repo):
    repo = fixture_repo("clean")
    runner = CliRunner()
    args = ["trust", "status", str(repo)]
    assert runner.invoke(app, args).exit_code == 2
    baseline = write_trust_snapshot(repo)
    frozen = baseline.read_bytes()
    (repo / "package-lock.json").unlink()
    assert runner.invoke(app, args).exit_code == 2
    assert baseline.read_bytes() == frozen
    baseline.write_text("invalid")
    assert runner.invoke(app, args).exit_code == 2
    assert baseline.read_text() == "invalid"


def test_text_summary_omits_only_display_events(monkeypatch, tmp_path):
    events = [
        {"severity": "high", "rule": "install-script-added", "ecosystem": "npm",
         "package": "target", "message": "Changed", "next_step": "Review script"},
        *[{"severity": "info", "rule": "required-dependency-added", "package": f"extra-{i}",
           "message": "Informational", "next_step": "Review if relevant"} for i in range(25)],
    ]
    result = {"summary": {"packages_changed": 1, "packages_added": 25, "packages_removed": 0,
                          "content_checks": 0, "severity_counts":
                          {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 25}},
              "mode": "offline", "events": events, "decision": "block"}
    monkeypatch.setattr("gatekeeper_cli.main.review_repository", lambda *a, **kw: result)
    runner = CliRunner()
    args = ["review", str(tmp_path)]
    short = runner.invoke(app, args, env={"COLUMNS": "150"})
    full = runner.invoke(app, [*args, "--all-events"], env={"COLUMNS": "150"})
    assert short.exit_code == full.exit_code == 1
    assert "25 additional event(s)" in short.stdout
    assert "extra-24" not in short.stdout
    assert "extra-24" in full.stdout
    assert "additional event(s)" not in full.stdout
    assert "Review script" in short.stdout
    assert len(json.loads(runner.invoke(app, [*args, "--format", "json"]).stdout)["events"]) == 26


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
def test_action_summary_prioritizes_blocks_and_escapes_candidate_text(tmp_path):
    action = yaml.safe_load(Path("action.yml").read_text())
    script = next(s["run"] for s in action["runs"]["steps"] if s.get("id") == "review")
    cli = tmp_path / "gatekeeper" / "bin" / "gatekeeper"
    cli.parent.mkdir(parents=True)
    events = [{"severity": "info", "package": "quiet"} for _ in range(25)]
    events.append({"severity": "high", "package": "[untrusted](https://example.invalid)",
                   "rule": "install-script-added", "message": "<tag>|\nheader",
                   "next_step": "Inspect the script statically"})
    report = {"decision": "block", "summary": {"packages_changed": 1, "packages_added": 0,
              "packages_removed": 0, "risk_events": 26, "content_checks": 0}, "events": events}
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps(report))
    cli.write_text('#!/bin/bash\ncat "$FIXTURE_REPORT"\nexit 1\n')
    cli.chmod(0o755)
    env = {**os.environ, "RUNNER_TEMP": str(tmp_path), "GITHUB_BASE_REF": "",
           "GATEKEEPER_PATH": ".", "GATEKEEPER_ONLINE_CONTENT": "false",
           "GATEKEEPER_FAIL_ON_REVIEW": "false", "FIXTURE_REPORT": str(fixture),
           "GITHUB_OUTPUT": str(tmp_path / "output"), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}
    proc = subprocess.run(["bash", "-e", "-c", script], env=env, cwd=tmp_path,
                          capture_output=True, text=True, timeout=20)
    assert proc.returncode == 1, proc.stderr
    summary = (tmp_path / "summary").read_text()
    assert "1 high" in summary and "25 info" in summary
    assert "Inspect the script statically" in summary
    assert "25 additional event(s)" in summary
    assert "<tag>" not in summary and "&lt;tag&gt;&#124;" in summary
    assert "[untrusted]" not in summary
    assert "quiet" not in summary
    assert "decision=block" in (tmp_path / "output").read_text()
