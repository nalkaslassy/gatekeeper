"""Deterministic generated input tests; no network or target-code execution.

Each generated case has an asserted outcome; this is not a measurement of
real-world detection rates. Seeds and case indices identify failures.
"""
import base64
import hashlib
import json
import random

import pytest

from gatekeeper_cli.review import review_repository
from gatekeeper_cli.trust import write_trust_snapshot


def _write_lock(repo, lock_version, record):
    if lock_version == 1:
        data = {"lockfileVersion": 1, "dependencies": {"demo": record}}
    else:
        data = {"lockfileVersion": lock_version, "packages": {"": {}, "node_modules/demo": record}}
    (repo / "package-lock.json").write_text(json.dumps(data), encoding="utf-8")


def _sri(algorithm, data):
    return algorithm + "-" + base64.b64encode(hashlib.new(algorithm, data).digest()).decode()


@pytest.mark.parametrize("seed", [1729, 31201, 4681])
def test_generated_invalid_fields_fail_closed(tmp_path, seed):
    rng = random.Random(seed)
    invalid = {
        "version": [None, "", "  ", [], {}, 3, False],
        "resolved": [[], {}, 3, False],
        "integrity": [[], {}, 3, False],
        "link": [None, [], {}, "true", 1],
        "dev": [None, [], {}, "false", 0],
        "inBundle": [None, [], {}, "true", 1],
        "hasInstallScript": [None, [], {}, "true", 1],
    }
    for lock_version in (1, 2, 3):
        record = {"version": "1.0.0", "integrity": _sri("sha512", b"old")}
        _write_lock(tmp_path, lock_version, record)
        baseline = write_trust_snapshot(tmp_path)
        initial = baseline.read_bytes()
        choices = dict(invalid)
        choices["requires" if lock_version == 1 else "dependencies"] = [[], 3, False, {"child": []}]
        for case in range(100):
            field = rng.choice(list(choices))
            value = rng.choice(choices[field])
            bad = {**record, field: value}
            _write_lock(tmp_path, lock_version, bad)
            with pytest.raises(ValueError, match="Invalid npm|Missing npm"):
                review_repository(tmp_path)
            assert baseline.read_bytes() == initial, (seed, lock_version, case)


@pytest.mark.parametrize("seed", [9109, 31183, 51319])
def test_generated_known_drift_and_routine_updates(tmp_path, seed):
    rng = random.Random(seed)
    variants = ["routine", "script", "weakened", "source"]
    before = {"version": "1.0.0", "integrity": _sri("sha512", b"old"),
              "resolved": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
              "hasInstallScript": False}
    _write_lock(tmp_path, 3, before)
    baseline = write_trust_snapshot(tmp_path)
    initial = baseline.read_bytes()
    for case in range(100):
        version = f"2.{case}.{rng.randrange(1000)}"
        changed = {**before, "version": version, "integrity": _sri("sha512", version.encode()),
                   "resolved": f"https://registry.npmjs.org/demo/-/demo-{version}.tgz"}
        scenario = variants[case % len(variants)]
        if scenario == "script":
            changed["hasInstallScript"] = True
        elif scenario == "weakened":
            changed["integrity"] = _sri("sha1", version.encode())
        elif scenario == "source":
            changed["resolved"] = f"https://fixture.invalid/demo-{version}.tgz"
        _write_lock(tmp_path, 3, changed)
        result = review_repository(tmp_path)
        expected = "pass" if scenario == "routine" else "block"
        assert result["decision"] == expected, (seed, case, scenario)
        assert baseline.read_bytes() == initial
