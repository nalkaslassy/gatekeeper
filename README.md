# Gatekeeper

[![CI](https://github.com/nalkaslassy/gatekeeper/actions/workflows/ci.yml/badge.svg)](https://github.com/nalkaslassy/gatekeeper/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/gatekeeper-trust-drift)](https://pypi.org/project/gatekeeper-trust-drift/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Detect security-relevant dependency trust drift before merge.**

Gatekeeper compares a previously reviewed dependency state with a proposed update
and highlights changes to integrity, package sources, install behavior and
dependency relationships. It complements vulnerability scanners by asking what
became less trustworthy, not just what has a known advisory.

Reviews are offline by default. Optional npm package-content inspection verifies
registry integrity and compares static capabilities without executing package code.

## Try the offline demo

In a checkout of this repository, with Python 3.10+:

```bash
python -m pip install .
python examples/offline_demo.py
```

The demo creates temporary synthetic npm lockfiles, snapshots a trusted state,
and checks an ordinary update (PASS) and an added install script (BLOCK).
It runs the actual CLI, checks exit codes and cleans up its temporary files.
No target npm package is downloaded, installed or executed. The synthetic
integrity values are not evidence about any real registry artifact.
The initial Python package installation may require network access. For the released package instead of a source install, use the pinned PyPI command in Quickstart and run the demo from the matching release checkout.

## Quickstart

Requires Python 3.10 or later. These instructions target v0.1.2 once published; see [releases](https://github.com/nalkaslassy/gatekeeper/releases) for availability. From your repository:

```bash
python -m pip install "gatekeeper-trust-drift==0.1.2"
gatekeeper trust snapshot .
git add .gatekeeper-trust.json
```

Review and commit the initial snapshot only after establishing a trusted
dependency state. After a dependency update, run:

```bash
gatekeeper review .
```

| Decision | Meaning |
|---|---|
| PASS | No modeled trust drift requiring review |
| REVIEW | Non-blocking changes deserve human attention |
| BLOCK | High or critical trust drift should fail the gate |

Exit codes: 0 = passed (including REVIEW), 1 = blocked, 2 = execution or configuration error.

## GitHub Actions

Commit the reviewed snapshot to your base branch, then create
`.github/workflows/gatekeeper.yml`:

```yaml
name: Dependency trust review
on: pull_request
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: nalkaslassy/gatekeeper@v0.1.2
```

The Action reads the snapshot from the exact pull request event base commit,
not the candidate snapshot. Missing or inaccessible trusted baselines fail
closed. Results appear in the job summary and a JSON report.

Use a protected workflow and reviewed immutable Action SHAs where your security
policy requires them. See the [complete workflow example](action/example-workflow.yml).

## Capabilities and limits

- Detect package source and integrity changes, new install scripts, graph
  expansion and required dependency-edge changes.
- In a trusted local environment, optionally inspect static npm package-content
  drift with `gatekeeper review . --online-content`. Both lockfile integrity
  values must be present and verifiable; redirects and cross-origin tarballs
  are rejected. The PR Action stays offline.
- Supporting controls include lockfile and dependency-confusion checks,
  baseline-aware static analysis, optional OSV lookup and CycloneDX SBOMs.

Gatekeeper does not execute dependency code or replace vulnerability scanners.
Trust-drift coverage is strongest for npm lockfiles; see the
[coverage matrix and known limitations](docs/reference.md#supply-chain-coverage).
Explicit external HTTP(S) edge origins are modeled in npm lockfiles; see the
[stabilization evaluation](benchmarks/README.md#post-baseline-stabilization-evaluation)
for limitations. pnpm and Yarn do not yet have trust snapshot adapters.
Root JavaScript projects with declared dependencies but no package-lock.json,
or only an unsupported lockfile, return an execution error. Missing required
root dependency records, incomplete package versions and conflicting root
dependency specifications also fail review. These checks do not replace npm's
own manifest/lockfile consistency validation. Review scope is
the selected directory; nested projects require separate reviews.

### Upgrading from v0.1.1

Review the dependency state at a trusted commit and regenerate its snapshot
with v0.1.2 before enabling the upgraded gate. Legacy snapshots remain readable,
but missing edge-origin metadata limits matched-package edge comparisons.
Do not regenerate a baseline from an unreviewed candidate change.

## Evaluation

The documented deterministic corpus contains 25 benign transitions, five
controlled mutations and ten reconstructed historical incidents. Nine of ten
historical reconstructions were surfaced (five BLOCK, four REVIEW); one miss is
retained. A separate external evaluation covers 15 pinned release pairs across 13 public repositories: four fixed PASS regressions, ten prospective trust comparisons, and one independently confirmed manifest/lockfile specification mismatch rejected before baseline creation. The original five-case comparison evidence remains documented. The observations exposed integrity-algorithm and bundled-dependency context issues; see the [results and evidence](benchmarks/README.md). These curated samples are not universal detection or false-positive rates. Performance profiling measured approximately 0.69 seconds for a 10,000-package synthetic offline review on one CI runner; this is not a latency guarantee.

```bash
pip install -e ".[analyzers,dev]"
python -m gatekeeper_cli.benchmarks.run
```

## Documentation

| Guide | Purpose |
|---|---|
| [CLI, configuration and coverage](docs/reference.md) | Detailed user reference and limitations |
| [Architecture](docs/design.md) | Design and threat model |
| [Evaluation methodology](docs/evaluation.md) | Reproduction and interpretation |
| [Evaluation case study](docs/case-study-v0.1-evaluation.md) | Results, calibration and documented miss |
| [Benchmark corpus](benchmarks/README.md) | Case inventory |
| [Independent evaluation](docs/independent-evaluation.md) | Voluntary reviewer protocol |
| [Contributing](CONTRIBUTING.md) | Development and testing |
| [Security policy](SECURITY.md) | Private vulnerability reporting |
| [Changelog](CHANGELOG.md) | Release history |

Bug reports and reproducible detection gaps are welcome through
[GitHub Issues](https://github.com/nalkaslassy/gatekeeper/issues).
Please report unpatched vulnerabilities privately as described in the security policy.

Tried Gatekeeper? [Share early adopter feedback](https://github.com/nalkaslassy/gatekeeper/issues/new?template=early_adopter.yml), even if setup failed or you decided not to keep using it. Feedback is voluntary; do not include private repository data.

Released under the [MIT license](LICENSE).
