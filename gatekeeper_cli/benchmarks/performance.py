"""Synthetic offline trust comparison and CLI review profiling."""
import argparse
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc

from pathlib import Path

from gatekeeper_cli.review import review_repository
from gatekeeper_cli.trust import compare_trust_snapshots, write_trust_snapshot


def make_pair(size, shape):
    before = []
    after = []
    for i in range(size):
        name = f"pkg-{i}" if shape == "distinct" else "shared"
        item = {"ecosystem": "npm", "name": name, "version": str(i),
                "locator": f"before/{i}", "direct": False, "source_kind": "registry",
                "integrity": f"sha512-fixture-{i}", "install_script": False}
        before.append(item)
        after.append({**item, "locator": f"after/{i}" if shape == "relocated" else item["locator"]})
    return {"packages": before}, {"packages": after}


def profile(size, shape):
    before, after = make_pair(size, shape)
    samples = []
    for _ in range(3):
        start = time.perf_counter()
        result = compare_trust_snapshots(before, after)
        samples.append(time.perf_counter() - start)
        assert not result["risk_events"]
        assert not result["added"] and not result["removed"]
    tracemalloc.start()
    try:
        compare_trust_snapshots(before, after)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return {"packages": size, "shape": shape,
            "median_seconds": round(statistics.median(samples), 6),
            "peak_traced_bytes": peak}


def _lockfile(size, *, upgraded=False, blocked=False):
    version = "1.0.1" if upgraded else "1.0.0"
    packages = {"": {"dependencies": {"pkg-0": "^1"}}}
    for i in range(size):
        name = f"pkg-{i}"
        meta = {
            "version": version,
            "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz",
            "integrity": f"sha512-fixture-{i}-{version}",
        }
        if i + 1 < size:
            meta["dependencies"] = {f"pkg-{i + 1}": "^1"}
        if blocked and i == size - 1:
            meta["hasInstallScript"] = True
        packages[f"node_modules/{name}"] = meta
    return {"lockfileVersion": 3, "packages": packages}


def profile_review(size, scenario, trials=3):
    """Measure CLI process wall time; separately trace in-process allocations."""
    if size < 1 or trials < 1 or scenario not in {"upgrade", "install-script"}:
        raise ValueError("Invalid review profiling parameters")
    blocked = scenario == "install-script"
    expected = "block" if blocked else "pass"
    expected_exit = 1 if blocked else 0
    with tempfile.TemporaryDirectory(prefix="gatekeeper-perf-") as directory:
        repo = Path(directory)
        lock = repo / "package-lock.json"
        (repo / "package.json").write_text(json.dumps({"dependencies": {"pkg-0": "^1"}}))
        lock.write_text(json.dumps(_lockfile(size)))
        write_trust_snapshot(repo)
        lock.write_text(json.dumps(_lockfile(size, upgraded=True, blocked=blocked)))
        samples = []
        for _ in range(trials):
            start = time.perf_counter()
            result = subprocess.run(
                [sys.executable, "-m", "gatekeeper_cli.main", "review", str(repo), "--format", "json"],
                capture_output=True, text=True, timeout=120, check=False,
            )
            samples.append(time.perf_counter() - start)
            if result.returncode != expected_exit:
                raise RuntimeError(f"Unexpected CLI exit {result.returncode}: {result.stderr[:500]}")
            payload = json.loads(result.stdout)
            if (payload["decision"] != expected
                    or payload["summary"]["packages_changed"] != size
                    or payload["summary"]["content_checks"] != 0):
                raise RuntimeError("Unexpected review result")
        tracemalloc.start()
        try:
            json.dumps(review_repository(repo), indent=2)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    return {"packages": size, "scenario": scenario, "decision": expected,
            "trials": trials, "median_seconds": round(statistics.median(samples), 6),
            "samples_seconds": [round(s, 6) for s in samples],
            "peak_inprocess_traced_bytes": peak}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", action="store_true", help="Profile complete offline CLI review")
    args = parser.parse_args()
    sizes = (100, 1000, 5000, 10000)
    results = ([profile_review(n, scenario) for n in sizes
                for scenario in ("upgrade", "install-script")] if args.review else
               [profile(n, shape) for n in sizes
                for shape in ("distinct", "duplicate", "relocated")])
    print(json.dumps({"python": platform.python_version(), "platform": platform.platform(),
                      "mode": "offline-cli-review" if args.review else "comparison",
                      "results": results}, indent=2))


if __name__ == "__main__":
    main()
