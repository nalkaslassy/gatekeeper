# Gatekeeper benchmark corpus

This directory contains Gatekeeper's deterministic evaluation corpus. Its purpose
is to make security and usability claims reproducible instead of anecdotal.

Run it locally with:

```bash
python -m gatekeeper_cli.benchmarks.run
```

The runner emits JSON and exits nonzero if an expected case changes.

## Current corpus

The corpus contains **40 cases**:

- **25 benign transitions**
  - 2 compact reproductions of public repository lockfile transitions
    (`npm/cli` and `axios/axios`);
  - 23 minimal package-level models of verified public release pairs across
    npm, Axios, Prettier, ESLint, Vite, Express, webpack, Zod, Fastify, and
    Commander.
- **5 controlled security-drift mutations** derived from public npm/cli data.
- **10 historical npm supply-chain incidents** reconstructed from public
  advisories and incident reports.

The package-level benign cases are intentionally limited: they establish that an
ordinary registry version change does not itself create a Gatekeeper alert. They
are **not substitutes for full lockfile transitions** and are reported separately
by the benchmark runner.

## Historical incident corpus

| Incident | Expected Gatekeeper outcome | Primary modeled signal |
|---|---|---|
| `eslint-scope@3.7.2` | detected / BLOCK | install script appeared |
| `ua-parser-js@0.7.29` | detected / BLOCK | install-time execution appeared |
| `event-stream@3.3.6` | detected / REVIEW | required dependency edge to `flatmap-stream` |
| `colors@1.4.1` | detected / BLOCK | new infinite-loop content pattern |
| `coa@2.0.3` | detected / BLOCK | malicious preinstall appeared |
| `rc@1.2.9` | detected / BLOCK | malicious install-time execution appeared |
| `node-ipc@10.1.1` | detected / REVIEW | new network + filesystem-write capabilities |
| `browserift@16.3.3` | detected / REVIEW | new package with malicious preinstall |
| `common-array-token@1.0.0` | detected / REVIEW | new package with postinstall execution |
| `data-value@45.0.0` | **documented miss / PASS** | original frozen fixture omits dependency-edge origin metadata |

The historical corpus deliberately includes the `data-value` miss. The benchmark
must document limitations rather than be tuned until every historical case is
green.

## Post-baseline stabilization evaluation

The original 40-case corpus remains unchanged for longitudinal comparison.
The newer npm detector records explicit external HTTP(S) edge origins.
A separate advisory-derived regression in `tests/test_npm_edge_origins.py`
reconstructs the self-named external dependency described in
[MAL-2026-15533](https://github.com/ossf/malicious-packages/blob/d75ebb673b0185a99abe46e9e4a60aaa467fa7d8/osv/malicious/npm/data-value/MAL-2026-15533.json)
and [GHSA-rv73-wgh6-57xc](https://github.com/advisories/GHSA-rv73-wgh6-57xc).
The records share the Amazon Inspector source. The fixture uses a reserved
hostname, tests npm lockfile formats 1–3 through offline repository review,
and includes an ordinary registry-range negative control. It is a mechanism
reconstruction, not a recovered artifact or independent holdout incident.
Passing this regression does not revise the original 90% historical score.
Existing baselines without edge metadata must be reviewed and refreshed before
matched-package edge-origin changes can be assessed. Same-origin path changes,
non-HTTP(S) edge specs and package manifests absent from the lockfile are outside
this detector's scope.

Evidence URLs and the exact reconstruction basis for every case live beside the
case in `gatekeeper_cli/benchmarks/cases.py`.

## Metrics

The runner reports:

- benign PASS / REVIEW / BLOCK counts;
- benign alert rate and block rate;
- controlled-case detection;
- historical incidents detected and missed;
- historical PASS / REVIEW / BLOCK counts;
- historical block rate;
- corpus scope counts separating lockfile evidence from package-level release
  sanity cases.

A legacy `case_precision` field remains for compatibility. It is only a
controlled-vs-benign corpus proxy and must **not** be described as population
precision.

## Interpretation limits

This corpus cannot establish a universal detection rate or false-positive rate.
In particular:

- most benign cases are package-level release transitions, not complete
  dependency graphs;
- historical cases are compact reconstructions from public evidence rather than
  archived compromised environments;
- content fixtures encode documented capabilities without reproducing malicious
  payloads verbatim;
- Gatekeeper is static-first and will miss attack classes that do not change a
  modeled trust field or introduce a detectable content capability.

The next evaluation milestone is to increase **full public lockfile transitions**
from 2 toward 25, then continue toward 50+, while growing the historical corpus
from 10 toward 20 and retaining all misses.

## Local performance profiling

Run `python -m gatekeeper_cli.benchmarks.performance` to report offline snapshot
comparison time and peak traced Python allocations for distinct packages and
worst-case same-name groups (including relocated instances). The input is
synthetic; results are not end-to-end lockfile or process-RSS measurements.
Timing is informational, not a CI pass/fail threshold. Run on comparable hardware
and interpreter versions when comparing results.

Run `python -m gatekeeper_cli.benchmarks.performance --review` for complete
synthetic offline CLI review wall time (including process startup, reading and
validating a persisted baseline, parsing npm lockfile metadata, comparison,
JSON rendering and captured output). At each size, test an ordinary version
upgrade (PASS) and one newly introduced install-script flag (BLOCK). Fixture
creation and baseline generation are excluded. Three trials are recorded;
peak traced Python allocations are measured in a separate in-process review
including JSON serialization, not subprocess RSS. CI on Python 3.12 uploads
`gatekeeper-review-performance` with environment details and raw samples.
Decision correctness is checked; timing remains informational rather than a
flaky hard gate. These synthetic graphs do not represent all real repositories.

### Recorded stabilization performance (2026-12-07)

[PR #39 CI](https://github.com/nalkaslassy/gatekeeper/actions/runs/47836763554),
Python 3.12.16 on Linux x86_64, measured median end-to-end offline review times
for 100 / 1,000 / 5,000 / 10,000 synthetic packages of 0.171 / 0.205 / 0.404 /
0.685 seconds for ordinary upgrades, and 0.172 / 0.208 / 0.378 / 0.663 seconds
for new install-script metadata. All 24 trial decisions matched expectations.
At 10,000 packages peak separately traced Python allocations were about 76 MiB.
These are synthetic observations on a single runner, not general latency or RSS guarantees.
