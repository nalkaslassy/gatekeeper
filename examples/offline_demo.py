"""Reproducible Gatekeeper demo: synthetic lockfiles, no npm install or network."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


NAME = "gatekeeper-demo-fixture"


def write_lock(repo: Path, version: str, *, install_script: bool = False) -> None:
    digest = base64.b64encode(hashlib.sha512(version.encode()).digest()).decode("ascii")
    lock = {
        "name": "gatekeeper-demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {NAME: "^1.0.0"}},
            f"node_modules/{NAME}": {
                "version": version,
                "resolved": f"https://registry.npmjs.org/{NAME}/-/{NAME}-{version}.tgz",
                "integrity": "sha512-" + digest,
                "hasInstallScript": install_script,
            },
        },
    }
    (repo / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "gatekeeper_cli.main", *args],
        capture_output=True, text=True, timeout=30, check=False,
    )


def check_review(repo: Path, expected: str, expected_exit: int) -> dict:
    result = run_cli("review", str(repo), "--format", "json")
    if result.returncode != expected_exit:
        raise RuntimeError(f"Unexpected CLI exit {result.returncode}: {result.stderr}")
    report = json.loads(result.stdout)
    if report["decision"] != expected or report["summary"]["content_checks"] != 0:
        raise RuntimeError("Unexpected review decision or content inspection")
    return report


def main() -> None:
    with TemporaryDirectory(prefix="gatekeeper-demo-") as directory:
        repo = Path(directory)
        (repo / "package.json").write_text(
            json.dumps({"name": "gatekeeper-demo", "dependencies": {NAME: "^1.0.0"}}),
            encoding="utf-8",
        )
        write_lock(repo, "1.0.0")
        baseline = run_cli("trust", "snapshot", str(repo))
        if baseline.returncode != 0:
            raise RuntimeError(f"Snapshot failed: {baseline.stderr}")
        write_lock(repo, "1.0.1")
        check_review(repo, "pass", 0)
        print("PASS: ordinary version upgrade (exit 0)")
        write_lock(repo, "1.0.1", install_script=True)
        report = check_review(repo, "block", 1)
        events = [e for e in report["events"] if e["rule"] == "install-script-added"]
        if not events or events[0]["severity"] != "high":
            raise RuntimeError("Expected high-severity install-script finding")
        print("BLOCK: new lifecycle script (exit 1)")
        print("Rule: install-script-added (high)")
        print("No target package was downloaded, installed or executed.")


if __name__ == "__main__":
    main()
