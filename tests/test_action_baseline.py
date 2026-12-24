"""Exercise the composite review shell step with isolated, deterministic fixtures."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
ACTION = Path(__file__).resolve().parents[1] / "action.yml"


@pytest.mark.parametrize(
    "base_sha,fetch_status,online,cli_status,expected",
    [
        ("a" * 40, 0, "false", 0, 0),
        ("a" * 40, 0, "true", 1, 2),
        ("a" * 40, 0, "false", 1, 1),
        ("a" * 40, 1, "false", 0, 2),
        ("", 0, "false", 0, 2),
        ("a" * 40, 0, "invalid", 0, 2),
        ("a" * 40, 0, "false", 127, 2),
    ],
)
def test_review_step(tmp_path, base_sha, fetch_status, online, cli_status, expected):
    steps = yaml.safe_load(ACTION.read_text())["runs"]["steps"]
    script = next(step["run"] for step in steps if step.get("id") == "review")
    bin_dir = tmp_path / "gatekeeper" / "bin"
    bin_dir.mkdir(parents=True)
    git = bin_dir / "git"
    git.write_text(
        '#!/bin/bash\n'
        'case "$1" in\n'
        'fetch) [[ "${@: -1}" == "$GATEKEEPER_BASE_SHA" ]] || exit 99; '
        'exit "$FETCH_STATUS";;\n'
        'show) [[ "$2" == "$GATEKEEPER_BASE_SHA:.gatekeeper-trust.json" ]] '
        '|| exit 99; echo "{}";;\n'
        '*) exit 99;;\nesac\n'
    )
    cli = bin_dir / "gatekeeper"
    cli.write_text(
        '#!/bin/bash\n'
        'touch "$RUNNER_TEMP/review-called"\n'
        'if [[ "$CLI_STATUS" == 1 ]]; then decision=block; else decision=pass; fi\n'
        'echo \'{"decision":"\'"$decision"\'","summary":{"packages_changed":0,'
        '"packages_added":0,"packages_removed":0,"risk_events":0,'
        '"content_checks":0},"events":[]}\'\n'
        'exit "$CLI_STATUS"\n'
    )
    for executable in (git, cli):
        executable.chmod(0o755)
    env = {
        **os.environ,
        "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_BASE_REF": "main",
        "GATEKEEPER_BASE_SHA": base_sha,
        "GATEKEEPER_PATH": ".",
        "GATEKEEPER_ONLINE_CONTENT": online,
        "FETCH_STATUS": str(fetch_status),
        "CLI_STATUS": str(cli_status),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    (tmp_path / "json.py").write_text("raise AssertionError('candidate module imported')\n")
    (tmp_path / "gatekeeper-review.json").write_text("candidate file")
    result = subprocess.run(
        ["bash", "-e", "-c", script], cwd=tmp_path, env=env,
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == expected, result.stderr
    if not base_sha or fetch_status or online in {"invalid", "true"}:
        assert not (tmp_path / "review-called").exists()
    if expected == 2:
        assert not (tmp_path / "output").exists()
    else:
        output = (tmp_path / "output").read_text()
        assert f"decision={'block' if cli_status == 1 else 'pass'}" in output
        report = Path(next(line.split("=", 1)[1] for line in output.splitlines() if line.startswith("report_file=")))
        assert report.is_file() and report.parent != tmp_path
    assert (tmp_path / "gatekeeper-review.json").read_text() == "candidate file"


@pytest.mark.skipif(shutil.which("git") is None, reason="git required")
@pytest.mark.parametrize("relative_path,symlinked", [
    (".", False), ("packages/demo", False), ("packages/demo", True),
])
def test_review_fetches_event_commit_from_real_git_repository(tmp_path, relative_path, symlinked):
    """A moving base branch and a candidate snapshot must not change the baseline."""
    import json

    def git(cwd, *args):
        return subprocess.check_output(
            ["git", *args], cwd=cwd, text=True, stderr=subprocess.PIPE,
        ).strip()

    origin = tmp_path / "origin"
    origin.mkdir()
    git(origin, "init", "-b", "main")
    git(origin, "config", "user.email", "fixture@example.invalid")
    git(origin, "config", "user.name", "Fixture")
    snapshot = origin / relative_path / ".gatekeeper-trust.json"
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text('{"fixture":"trusted"}')
    git(origin, "add", ".")
    git(origin, "commit", "-m", "trusted event baseline")
    base_sha = git(origin, "rev-parse", "HEAD")
    snapshot.write_text('{"fixture":"newer base"}')
    git(origin, "commit", "-am", "advance base branch")
    checkout = tmp_path / "checkout"
    git(tmp_path, "clone", "--depth=1", origin.as_uri(), str(checkout))
    (checkout / relative_path / ".gatekeeper-trust.json").write_text(
        '{"fixture":"candidate"}'
    )
    if symlinked:
        outside = tmp_path / "outside"
        (checkout / relative_path).rename(outside)
        try:
            (checkout / relative_path).symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("directory symlinks unavailable")
    runtime = tmp_path / "runtime"
    bin_dir = runtime / "gatekeeper" / "bin"
    bin_dir.mkdir(parents=True)
    cli = bin_dir / "gatekeeper"
    cli.write_text(
        '#!/bin/bash\n'
        'while [[ "$#" -gt 0 ]]; do\n'
        '  if [[ "$1" == "--baseline" ]]; then\n'
        '    cp "$2" "$RUNNER_TEMP/observed.json" || exit 2; shift;\n'
        '  fi; shift;\n'
        'done\n'
        'echo \'{"decision":"pass","summary":{"packages_changed":0,'
        '"packages_added":0,"packages_removed":0,"risk_events":0,'
        '"content_checks":0},"events":[]}\'\n'
    )
    cli.chmod(0o755)
    script = next(
        step["run"] for step in yaml.safe_load(ACTION.read_text())["runs"]["steps"]
        if step.get("id") == "review"
    )
    env = {
        **os.environ,
        "RUNNER_TEMP": str(runtime),
        "GITHUB_BASE_REF": "main",
        "GATEKEEPER_BASE_SHA": base_sha,
        "GATEKEEPER_PATH": relative_path,
        "GATEKEEPER_ONLINE_CONTENT": "false",
        "GITHUB_OUTPUT": str(runtime / "output"),
        "GITHUB_STEP_SUMMARY": str(runtime / "summary"),
    }
    result = subprocess.run(
        ["bash", "-e", "-c", script], cwd=checkout, env=env,
        capture_output=True, text=True, timeout=30,
    )
    if symlinked:
        assert result.returncode == 2, result.stderr
        assert not (runtime / "observed.json").exists()
        assert not (runtime / "output").exists()
        return
    assert result.returncode == 0, result.stderr
    assert json.loads((runtime / "observed.json").read_text()) == {"fixture": "trusted"}
    assert "decision=pass" in (runtime / "output").read_text()
