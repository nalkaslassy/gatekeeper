"""Bounded comparison against a pinned lockfile-lint executable.

All lockfiles are synthetic; no target package is downloaded or executed.
Install the comparator separately and pass its executable path explicitly.
This is a policy/mechanism comparison, not a malware detection benchmark.
"""
from __future__ import annotations

import argparse
import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from gatekeeper_cli.review import review_repository
from gatekeeper_cli.trust import write_trust_snapshot

COMPARATOR_VERSION = "5.1.2"


def digest(label: str, algorithm: str = "sha512") -> str:
    return algorithm + "-" + base64.b64encode(hashlib.new(algorithm, label.encode()).digest()).decode()


def record(name: str, version: str) -> dict:
    return {
        "version": version,
        "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz",
        "integrity": digest(f"synthetic {name} {version}"),
    }


def lockfile(records: dict, direct: dict) -> dict:
    return {
        "name": "gatekeeper-comparison-fixture",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {"": {"name": "gatekeeper-comparison-fixture", "version": "1.0.0",
                          "dependencies": direct}, **records},
    }


def cases():
    base = lockfile({"node_modules/demo": record("demo", "1.0.0")}, {"demo": "^1.0.0"})

    def with_record(**updates):
        candidate = deepcopy(base)
        candidate["packages"]["node_modules/demo"].update(updates)
        return candidate

    upgraded = with_record(**record("demo", "1.1.0"))
    changed_origin = with_record(**record("demo", "1.1.0"))
    changed_origin["packages"]["node_modules/demo"]["resolved"] = (
        "https://registry.example.invalid/demo/-/demo-1.1.0.tgz"
    )
    removed_integrity = deepcopy(base)
    del removed_integrity["packages"]["node_modules/demo"]["integrity"]
    added_edge = with_record(**record("demo", "1.1.0"), dependencies={"child": "^1.0.0"})
    added_edge["packages"]["node_modules/child"] = record("child", "1.0.0")
    known_script = with_record(hasInstallScript=True)
    known_script_upgrade = deepcopy(known_script)
    known_script_upgrade["packages"]["node_modules/demo"].update(record("demo", "1.1.0"))
    old_algorithm = with_record(integrity=digest("synthetic demo 1.0.0", "sha1"))
    return [
        ("unchanged", base, base),
        ("ordinary-upgrade", base, upgraded),
        ("same-version-integrity-change", base, with_record(integrity=digest("different synthetic bytes"))),
        ("new-install-script", base, with_record(hasInstallScript=True)),
        ("download-origin-change", base, changed_origin),
        ("integrity-removed", base, removed_integrity),
        ("new-required-edge", base, added_edge),
        ("already-recorded-install-script", known_script, known_script_upgrade),
        ("integrity-algorithm-migration", old_algorithm, base),
    ]


def write_fixture(root: Path, lock: dict) -> None:
    root.mkdir()
    (root / "package.json").write_text(json.dumps(lock["packages"][""]), encoding="utf-8")
    (root / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")


def run(executable: Path) -> dict:
    version = subprocess.run([str(executable), "--version"], capture_output=True, text=True, timeout=30, check=True)
    if version.stdout.strip() != COMPARATOR_VERSION:
        raise ValueError(f"Expected lockfile-lint {COMPARATOR_VERSION}, got {version.stdout.strip()}")
    flags = ["--type", "npm", "--allowed-hosts", "npm", "--validate-https",
             "--validate-package-names", "--validate-integrity-strict", "--format", "plain"]
    rows = []
    with tempfile.TemporaryDirectory(prefix="gatekeeper-comparison-") as temp:
        for name, baseline, candidate in cases():
            before = Path(temp) / f"{name}-before"
            after = Path(temp) / f"{name}-after"
            write_fixture(before, baseline)
            write_fixture(after, candidate)
            trusted = write_trust_snapshot(before)
            review = review_repository(after, baseline_path=trusted)
            lint = subprocess.run(
                [str(executable), "--path", str(after / "package-lock.json"), *flags],
                capture_output=True, text=True, timeout=30,
            )
            # A parser/runtime failure must not be counted as a policy finding.
            output = (lint.stdout + lint.stderr).replace(str(after), "<candidate>")
            if ((lint.returncode == 0 and "No issues detected" not in output)
                    or (lint.returncode == 1 and "security issues detected" not in output)
                    or lint.returncode not in (0, 1)):
                raise RuntimeError(f"Unexpected comparator result {lint.returncode}: {output}")
            rows.append({
                "case": name,
                "gatekeeper": review["decision"].upper(),
                "gatekeeper_rules": [event["rule"] for event in review["events"]],
                "lockfile_lint_exit": lint.returncode,
                "lockfile_lint_output": output.strip(),
            })
    return {
        "comparator": f"lockfile-lint@{COMPARATOR_VERSION}",
        "comparator_flags": flags,
        "fixture_scope": "synthetic candidate lockfile metadata; no dependency execution",
        "cases": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lockfile-lint", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.lockfile_lint.absolute()), indent=2))


if __name__ == "__main__":
    main()
