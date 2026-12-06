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

## Quickstart

Requires Python 3.10 or later. From your repository:

```bash
pip install "gatekeeper-trust-drift[analyzers]==0.1.1"
gatekeeper policy init .
gatekeeper trust snapshot .
git add gatekeeper.yaml .gatekeeper-trust.json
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
      - uses: nalkaslassy/gatekeeper@v0.1.1
```

The Action reads the snapshot from the exact pull request event base commit,
not the candidate snapshot. Missing or inaccessible trusted baselines fail
closed. Results appear in the job summary and a JSON report.

Use a protected workflow and reviewed immutable Action SHAs where your security
policy requires them. See the [complete workflow example](action/example-workflow.yml).

## Capabilities and limits

- Detect package source and integrity changes, new install scripts, graph
  expansion and required dependency-edge changes.
- Optionally inspect static npm package-content drift with
  `gatekeeper review . --online-content`.
- Supporting controls include lockfile and dependency-confusion checks,
  baseline-aware static analysis, optional OSV lookup and CycloneDX SBOMs.

Gatekeeper does not execute dependency code or replace vulnerability scanners.
Trust-drift coverage is strongest for npm lockfiles; see the
[coverage matrix and known limitations](docs/reference.md#supply-chain-coverage).
The released v0.1.1 does not model off-registry dependency-edge source specifications. The development branch adds explicit HTTP(S) edge-origin checks; see the [stabilization evaluation](benchmarks/README.md#post-baseline-stabilization-evaluation) for scope and migration limits. pnpm and Yarn do not yet have trust snapshot adapters. In the development branch, a root JavaScript project with declared dependencies but no package-lock.json, or with only an unsupported JavaScript lockfile, returns an execution error rather than a misleading PASS. Review scope is the selected directory; nested projects require separate reviews.

## Evaluation

The documented deterministic corpus contains 25 benign transitions, five
controlled mutations and ten reconstructed historical incidents. Nine of ten
historical reconstructions were surfaced (five BLOCK, four REVIEW); one miss is
retained. A separate five-case full-lockfile evaluation informed noise
calibration. These small, curated samples are not universal detection or
false-positive rates.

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
| [Contributing](CONTRIBUTING.md) | Development and testing |
| [Security policy](SECURITY.md) | Private vulnerability reporting |
| [Changelog](CHANGELOG.md) | Release history |

Bug reports and reproducible detection gaps are welcome through
[GitHub Issues](https://github.com/nalkaslassy/gatekeeper/issues).
Please report unpatched vulnerabilities privately as described in the security policy.

Tried Gatekeeper? [Share early adopter feedback](https://github.com/nalkaslassy/gatekeeper/issues/new?template=early_adopter.yml), even if setup failed or you decided not to keep using it. Feedback is voluntary; do not include private repository data.

Released under the [MIT license](LICENSE).
