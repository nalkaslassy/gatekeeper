"""Synthetic offline trust comparison profiling (no network or package execution)."""
import json
import platform
import statistics
import time
import tracemalloc

from gatekeeper_cli.trust import compare_trust_snapshots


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


def main():
    print(json.dumps({"python": platform.python_version(), "platform": platform.platform(),
                      "results": [profile(n, shape) for n in (100, 1000, 5000, 10000)
                                  for shape in ("distinct", "duplicate", "relocated")]}, indent=2))


if __name__ == "__main__":
    main()
