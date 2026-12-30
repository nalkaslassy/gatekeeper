# Comparative policy evaluation: lockfile-lint

**2026-12-29 — maintainer-controlled source candidate, not independent adoption.**

Gatekeeper and lockfile-lint serve overlapping but different purposes.
Gatekeeper compares a trusted state against a proposed state; lockfile-lint
validates the candidate lockfile against an explicit policy. We executed both
on the same nine synthetic npm v3 candidate lockfiles, with Gatekeeper receiving
the corresponding baseline. No target package was downloaded, installed, or
executed. All package names, origins and digests in the fixtures are illustrative.

## Results

| Case | Gatekeeper | lockfile-lint | Interpretation |
|---|---|---|---|
| Unchanged | PASS | No issues | Both accept the modeled state |
| Ordinary upgrade | PASS | No issues | Both allow a normal update |
| Same-version integrity change | BLOCK | No issues | Gatekeeper compares old/new recorded digests |
| New installation script | BLOCK | No issues | Gatekeeper compares script metadata |
| Download origin change | BLOCK | Reject | Overlapping policy signal |
| Integrity removed | BLOCK | Reject | Overlapping policy signal |
| New required edge | REVIEW | No issues | Gatekeeper surfaces additional graph context |
| Already recorded install script, ordinary upgrade | PASS | No issues | Gatekeeper does not establish script contents are unchanged |
| Hash algorithm migration (SHA-1 to SHA-512) | BLOCK | No issues | Conservative review cost; verify both digests |

These observed results are archived in
[raw JSON](../benchmarks/comparisons/lockfile-lint-5.1.2.json). In particular,
the stronger algorithm migration intentionally uses two hashes of the same
synthetic bytes; a BLOCK is expected under current conservative policy and is
not evidence of tampering. Retain the result rather than tuning it away.

## Reproduce

From a reviewed checkout with Gatekeeper installed in a Python environment
and Node/npm available, install the explicitly versioned comparator separately
from the target package fixtures. Never install the candidate fixtures.

```bash
python -m pip install -e .
npm install --ignore-scripts --no-audit --no-fund --prefix /tmp/gatekeeper-comparator lockfile-lint@5.1.2
python scripts/compare_lockfile_lint.py --lockfile-lint /tmp/gatekeeper-comparator/node_modules/.bin/lockfile-lint
```

The observed run used Python 3.12.16, Node 24.24.0, npm 11.21.3, and
[lockfile-lint 5.1.2](https://www.npmjs.com/package/lockfile-lint/v/5.1.2).
The script checks the comparator version, limits per-case runtime, verifies
exit/report consistency, and uses its HTTPS, npm-host, package-name and strict
SHA-512 integrity policies. Transitive comparator install dependencies are
resolved by npm and may drift; capture their resolution for a future fully
pinned replication.

## Limits and developer decision

This is a controlled mechanism/policy comparison, not comparative malware
detection accuracy, a false-positive rate, or a claim of superiority. A
candidate-only policy and a baseline-aware comparison deliberately have
different inputs. We did not test all lockfile-lint options, other tools, or
real-world malicious artifacts. Native npm script policy and services such as
Socket have overlapping capabilities and were not executed in this comparison.
The fixture construction has maintainer selection bias.

The additional evidence justifies piloting Gatekeeper alongside existing
controls, especially for developers who need local change-aware review. It also
demonstrates why a conservative BLOCK must be explainable and explicitly
reviewable. An independent field trial is still needed to determine whether the
additional signals are helpful in ordinary dependency updates.
