"""Check pinned dependency-audit reports for complete coverage and findings."""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys

from packaging.version import Version


def normalized_name(name: str) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise ValueError("Invalid distribution name")
    return re.sub(r"[-_.]+", "-", name).lower()


def expected_pins(path: Path, release: str) -> dict[str, Version]:
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        name, version = line.split("==", 1)
        key = normalized_name(name)
        if key in pins:
            raise ValueError(f"Duplicate resolved distribution: {key}")
        pins[key] = Version(version)
    if pins.get("gatekeeper-trust-drift") != Version(release):
        raise ValueError("Requested Gatekeeper release missing or mismatched")
    return pins


def report_findings(path: Path, expected: dict[str, Version]) -> int:
    report = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("dependencies"), list):
        raise ValueError(f"{path.name}: invalid dependency report")
    seen = {}
    findings = 0
    for dep in report["dependencies"]:
        if not isinstance(dep, dict) or "skip_reason" in dep:
            raise ValueError(f"{path.name}: skipped or invalid dependency")
        key = normalized_name(dep.get("name"))
        if key in seen:
            raise ValueError(f"{path.name}: duplicate distribution {key}")
        seen[key] = Version(dep["version"])
        vulns = dep.get("vulns")
        if not isinstance(vulns, list):
            raise ValueError(f"{path.name}: missing vulnerability results for {key}")
        if any(not isinstance(v, dict) or not isinstance(v.get("id"), str)
               or not v["id"].strip() for v in vulns):
            raise ValueError(f"{path.name}: invalid vulnerability entry for {key}")
        findings += len(vulns)
    if seen != expected:
        missing = sorted(expected.keys() - seen.keys())
        extra = sorted(seen.keys() - expected.keys())
        mismatched = sorted(k for k in seen.keys() & expected.keys() if seen[k] != expected[k])
        raise ValueError(
            f"{path.name}: incomplete coverage; missing={missing}, extra={extra}, "
            f"version_mismatch={mismatched}"
        )
    return findings


def main(directory: Path, release: str) -> int:
    try:
        expected = expected_pins(directory / "resolved.txt", release)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"AUDIT_INCOMPLETE: {exc}", file=sys.stderr)
        return 2
    total = 0
    incomplete = False
    for service in ("osv", "pypi"):
        try:
            findings = report_findings(directory / f"{service}.json", expected)
            total += findings
            print(f"AUDIT_COVERAGE {service}: {len(expected)} distributions, {findings} findings")
        except (OSError, ValueError, TypeError, KeyError) as exc:
            incomplete = True
            print(f"AUDIT_INCOMPLETE: {exc}", file=sys.stderr)
    if incomplete:
        return 2
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2]))
