"""Offline regression tests for the maintenance audit's evidence checks."""
import json
from pathlib import Path
import runpy

import pytest


audit_main = runpy.run_path(str(Path("scripts/validate_dependency_audit.py")))["main"]


@pytest.fixture
def audit_dir(tmp_path):
    (tmp_path / "resolved.txt").write_text(
        "Gatekeeper_Trust_Drift==0.1.2\nPyYAML==6.0.4\n", encoding="utf-8"
    )
    report = {"dependencies": [
        {"name": "gatekeeper-trust-drift", "version": "0.1.2", "vulns": []},
        {"name": "pyyaml", "version": "6.0.4", "vulns": []},
    ], "fixes": []}
    for service in ("osv", "pypi"):
        (tmp_path / f"{service}.json").write_text(json.dumps(report), encoding="utf-8")
    return tmp_path


def test_complete_clean_audit(audit_dir):
    assert audit_main(audit_dir, "0.1.2") == 0


def test_findings_fail_audit(audit_dir):
    path = audit_dir / "osv.json"
    report = json.loads(path.read_text())
    report["dependencies"][1]["vulns"] = [{"id": "TEST-ADVISORY"}]
    path.write_text(json.dumps(report))
    assert audit_main(audit_dir, "0.1.2") == 1


@pytest.mark.parametrize("case", [
    "missing-file", "invalid-json", "empty", "missing", "duplicate", "extra",
    "wrong-version", "skipped", "missing-vulns", "invalid-vuln",
])
def test_incomplete_audit_fails(audit_dir, case):
    path = audit_dir / "pypi.json"
    report = json.loads(path.read_text())
    deps = report["dependencies"]
    if case == "missing-file":
        path.unlink()
    elif case == "invalid-json":
        path.write_text("{")
    else:
        if case == "empty":
            deps.clear()
        elif case == "missing":
            deps.pop()
        elif case == "duplicate":
            deps.append(dict(deps[1]))
        elif case == "extra":
            deps.append({"name": "extra", "version": "1", "vulns": []})
        elif case == "wrong-version":
            deps[1]["version"] = "6.0.3"
        elif case == "skipped":
            deps[1] = {"name": "pyyaml", "skip_reason": "unavailable"}
        elif case == "missing-vulns":
            del deps[1]["vulns"]
        elif case == "invalid-vuln":
            deps[1]["vulns"] = [{}]
        path.write_text(json.dumps(report))
    assert audit_main(audit_dir, "0.1.2") == 2


def test_stale_release_fails(audit_dir):
    assert audit_main(audit_dir, "0.1.3") == 2


def test_duplicate_resolved_name_fails(audit_dir):
    with (audit_dir / "resolved.txt").open("a") as stream:
        stream.write("pyyaml==6.0.4\n")
    assert audit_main(audit_dir, "0.1.2") == 2
