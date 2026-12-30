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
registry and lockfile integrity and compares static capabilities without executing
package code. The main trust-review workflow is npm-first (package-lock v1–v3,
with limited v1 lifecycle metadata). Python coverage is limited to pinned
dependency metadata. **Early release:** PASS is not proof that dependencies are safe.

```mermaid
flowchart LR
    A[Reviewed base commit] --> B[Trusted snapshot]
    C[Proposed dependency update] --> D[Current lockfile snapshot]
    B --> E[Offline trust comparison]
    D --> E
    E --> F[PASS / REVIEW / BLOCK]
```

## Try the published offline demo

If browsing `main` during a release transition, use the instructions at the
[latest published release](https://github.com/nalkaslassy/gatekeeper/releases/latest)
until the new tag and distribution are available.

With Python 3.10+ and Git, run from a scratch directory, preferably in a fresh
virtual environment with Python on your PATH:

```bash
git clone --depth 1 --branch v0.1.3 https://github.com/nalkaslassy/gatekeeper.git gatekeeper-demo
python -m pip install "gatekeeper-trust-drift==0.1.3"
gatekeeper version
python gatekeeper-demo/examples/offline_demo.py
```

Run the last command from the parent directory of the checkout so the demo
uses the installed package instead of the source tree. Expected output,
checked by the public-release smoke workflow:

```text
gatekeeper 0.1.3
PASS: ordinary version upgrade (exit 0)
BLOCK: new lifecycle script (exit 1)
Rule: install-script-added (high)
No target package was downloaded, installed or executed.
```

The demo creates temporary synthetic npm lockfiles, snapshots a trusted state,
and checks an ordinary update (PASS) and an added install script (BLOCK).
It runs the actual CLI, checks exit codes and cleans up its temporary files.
No target npm package is downloaded, installed or executed. The synthetic
integrity values are not evidence about any real registry artifact.
The initial Git clone and Python package installation require network access;
the review itself does not.

## Quickstart

Requires Python 3.10 or later. From your repository, using the versioned
[v0.1.3 release](https://github.com/nalkaslassy/gatekeeper/releases/tag/v0.1.3) when available
(use the latest published release during a release transition):

```bash
python -m pip install "gatekeeper-trust-drift==0.1.3"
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

Exit codes: 0 = passed (including REVIEW by default), 1 = blocked, 2 = execution or configuration error. Use `gatekeeper review . --fail-on-review` to make REVIEW fail the check as well without changing the reported decision.

The v0.1.3 review summary prioritizes actionable findings and includes suggested
verification steps. Use `gatekeeper review . --all-events` or `--format json`
for complete evidence. Check baseline freshness without writing anything with
`gatekeeper trust status .`. A current snapshot is not proof of trust; never
refresh one to silence an unreviewed finding. See the
[developer pilot guide](docs/developer-pilot.md).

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
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: nalkaslassy/gatekeeper@v0.1.3
```

The Action reads the snapshot from the exact pull request event base commit,
not the candidate snapshot. Missing or inaccessible trusted baselines fail
closed. Results appear in the job summary and a JSON report; the Action's
`report-file` output gives its runner-temporary path. Use a trusted runner
and workflow; the example uses Linux.

Start with a non-required review job to measure review burden. Keep verdicts
visible (do not ignore errors) and run it before any candidate dependency
installation; a merge gate alone cannot protect earlier installs. Once ready
to enforce BLOCK (or REVIEW as well, with the Action input
`fail-on-review: 'true'`), configure the review job as a required status check on your
protected base branch. Protect the workflow and require review of baseline
changes; a passing job alone does not enforce merge protection. Use reviewed
immutable Action SHAs where your security policy requires them. After accepting
a dependency update, refresh the snapshot only from the reviewed trusted state
through your normal protected review process. See the
[complete workflow example](action/example-workflow.yml) and the
[v0.1.2 published Action acceptance evidence](docs/release-acceptance-v0.1.2.md).

## Capabilities and limits

- Detect package source and integrity changes, new install scripts, graph
  expansion and required dependency-edge changes.
- In a trusted local environment, optionally inspect static npm package-content
  drift with `gatekeeper review . --online-content`. Both lockfile integrity
  values must be present and verifiable; redirects and cross-origin tarballs
  are rejected. The PR Action stays offline.
- Local `content snapshot` / `content diff` reject invalid snapshots,
  symlinked entries, unreadable files and oversized trees rather than reporting
  a partial comparison. See the [local content limits](docs/reference.md#local-content-inspection).
- Supporting controls include lockfile and dependency-confusion checks,
  baseline-aware static analysis, optional OSV lookup and CycloneDX SBOMs.

Gatekeeper does not execute dependency code or replace vulnerability scanners.
The default `review` command and PR Action detect trust drift, not known-CVE
coverage. Pair them with your usual vulnerability scanner. The optional
`scan` OSV analyzer queries known advisories and malicious-package records
for supported exact package versions; enable it only if sending dependency
names and versions to OSV.dev is acceptable. v0.1.3 adds [process-isolated YAML parsing](docs/yaml-worker.md) with a hard worker timeout; this is defense in depth, not a memory sandbox. The package also requires PyYAML 6.0.5 or newer, which includes the upstream fix for CVE-2026-142207.
Trust-drift coverage is strongest for npm lockfiles; see the
[coverage matrix and known limitations](docs/reference.md#supply-chain-coverage).
Explicit external HTTP(S) edge origins are modeled in npm lockfiles; see the
[stabilization evaluation](benchmarks/README.md#post-baseline-stabilization-evaluation)
for limitations. pnpm and Yarn do not yet have trust snapshot adapters.
Root JavaScript projects with declared dependencies but no package-lock.json,
or only an unsupported lockfile, return an execution error. A root
`npm-shrinkwrap.json` is also rejected when package-lock coexists because npm
uses shrinkwrap in preference to package-lock. Missing required
root dependency records, incomplete package versions and conflicting root
dependency specifications also fail review. These checks do not replace npm's
own manifest/lockfile consistency validation. Review scope is
the selected directory; nested projects require separate reviews.

### Upgrading from v0.1.1

Review the dependency state at a trusted commit and regenerate its snapshot
with v0.1.3 before enabling the upgraded gate. Legacy snapshots remain readable,
but missing edge-origin metadata limits matched-package edge comparisons.
Do not regenerate a baseline from an unreviewed candidate change.

## How it fits alongside other security tools

Gatekeeper is a local, baseline-aware metadata comparison gate, not a replacement
for advisory scanning or broader package-behavior analysis. For example,
[OSV-Scanner](https://google.github.io/osv-scanner/usage/scan-source) scans
dependencies for known vulnerabilities, [GitHub dependency review](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review)
evaluates dependency changes and vulnerability/license policy, and
[Socket](https://docs.socket.dev/docs/socket-for-github) analyzes package risks
on pull requests. Their capabilities overlap with Gatekeeper. A
[bounded policy comparison against lockfile-lint](docs/comparative-evaluation.md)
shows extra change-aware signals as well as overlapping checks and a
conservative BLOCK on a hash-algorithm migration. It is not a general malware
detection comparison, and we make no superiority claim.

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
