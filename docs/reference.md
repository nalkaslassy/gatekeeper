# Gatekeeper reference

[Back to README](../README.md)

## Commands

| Command | Purpose |
|---|---|
| `gatekeeper review [PATH]` | Unified dependency trust decision: PASS / REVIEW / BLOCK |
| `gatekeeper review [PATH] --fail-on-review` | Fail the check on REVIEW as well as BLOCK, preserving the decision |
| `gatekeeper review [PATH] --baseline FILE` | Review against an explicit trusted snapshot (used by PR base-branch gating) |
| `gatekeeper review [PATH] --online-content` | Also fetch/verify changed npm releases and include content drift |
| `gatekeeper review [PATH] --all-events` | Show every event in the text report rather than the focused view |
| `gatekeeper scan [PATH]` | Run supporting analyzers, print report, exit 0/1/2 |
| `gatekeeper scan --format json\|sarif --output FILE` | Machine-readable reports |
| `gatekeeper scan --fail-on medium` | Override the policy threshold |
| `gatekeeper scan --analyzers lockfile,bandit` | Run a subset |
| `gatekeeper baseline [PATH]` | Record current findings as accepted baseline |
| `gatekeeper sbom [PATH] --output bom.cdx.json` | Generate a static CycloneDX 1.6 SBOM |
| `gatekeeper trust snapshot [PATH]` | Record the dependency posture you currently trust |
| `gatekeeper trust status [PATH] [--baseline FILE]` | Check whether the saved snapshot matches current modeled metadata, without modifying it |
| `gatekeeper trust diff [PATH]` | Compare current dependencies to the committed trust snapshot |
| `gatekeeper content snapshot PATH --output FILE` | Fingerprint an extracted package directory without executing it |
| `gatekeeper content diff PATH --baseline FILE` | Compare extracted package content to a trusted snapshot |
| `gatekeeper inspect npm PACKAGE --baseline VERSION --candidate VERSION` | Opt-in: fetch, verify, and statically compare two npm releases |
| `gatekeeper policy init` / `policy validate` | Create / check `gatekeeper.yaml` |

Exit codes: `0` passed · `1` blocking findings · `2` execution/config error.
A crashed or missing *required* analyzer is a failure — Gatekeeper fails
closed, never open. An enabled analyzer's incomplete scan is an error, and
an incomplete scan cannot refresh the findings baseline. Ruff is run without
automatic fixes or a repository cache, even when project settings enable them.
Explicit report, SBOM, and baseline writes use bounded atomic replacement of
regular files; symlinks and special files are refused. Choose output paths
carefully because an existing explicitly selected regular file is replaced.

## Local content inspection

Use `content snapshot` on a reviewed, extracted package directory and save its
output **outside** the directory being inspected. Then use `content diff` on
another extracted version with that trusted snapshot as the baseline.

Local scans skip `.git` and `__pycache__` entries and allow at most 32 MiB per
file, 100 MiB of total file data, 20,000 files, and 40,000 directory entries.
Unreadable entries, symlinks, reparse points, special files, and limit violations
produce exit 2 rather than a partial scan. The selected root itself may resolve
to a directory elsewhere; inspect only a stable directory that you control.
These limits are not a memory sandbox or protection against concurrent
filesystem changes.

Content snapshots use strict, bounded JSON (128 MiB maximum); inconsistent
file records, pattern hits, counts, or schema versions are rejected. Output
replaces a regular file atomically and refuses symlinked output. Validation
checks structure, not authenticity: keep trusted snapshots under your control.

In addition to newly seen capabilities, a known static pattern appearing in a
new file is a medium-severity review signal (it can be a legitimate refactor).
Local `content diff` continues to block high/critical events only; the online
trust review can surface medium findings as REVIEW. Static patterns do not
prove malicious behavior or detect every change in behavior.

## Policy (`gatekeeper.yaml`)

```yaml
version: 1
fail_on: high              # min severity of a NEW finding that blocks
new_findings_only: true

analyzers:
  ruff:      { enabled: true }
  bandit:    { enabled: true }
  gitleaks:  { enabled: true, required: false }
  lockfile:  { enabled: true }
  dependency_confusion: { enabled: true }
  trust_drift: { enabled: true }
  typosquat: { enabled: true }
  osv:       { enabled: false, required: false }  # opt-in, makes network calls

supply_chain:
  require_lockfile: high       # manifest with no lockfile at all
  install_scripts: warn        # allow | warn | block
  unpinned_python_deps: medium # requirements.txt/pyproject.toml entries
                                # without '==', unless a poetry.lock/uv.lock
                                # resolves them
  typosquat: high               # bundled popular-package list, no network
  typosquat_allow: []           # known-good near-misses, suppressed by exact name

  dependency_confusion: high
  internal_npm_scopes: []       # e.g. ["@yourcompany"]
  internal_npm_packages: []     # private unscoped npm names
  internal_pypi_packages: []    # private Python distribution names
```

Policy lives in the repo, so loosening it is itself a reviewable diff.

## Trust drift

Gatekeeper can record the dependency posture a team explicitly reviewed and then
flag security-relevant changes on later upgrades. This is intentionally different
from a CVE-only scanner: the question is not merely whether the candidate version
has a published advisory, but whether it became materially more dangerous than
the version already trusted.

Create and commit a baseline:

```bash
gatekeeper trust snapshot .
git add .gatekeeper-trust.json
```

Then use the unified review workflow:

```bash
gatekeeper review .
```

`review` automatically compares the committed trust snapshot with the current
dependency state and produces one decision:

- **PASS** — no security-relevant trust drift.
- **REVIEW** — low/medium trust changes deserve human attention (nonblocking by default; opt in to failure with `--fail-on-review` or the Action input `fail-on-review: 'true'`).
- **BLOCK** — high/critical trust drift should fail the gate.

The text review and Action summary display at most 20 non-informational findings
by severity, including verification guidance and counts for all events. The CLI
`--all-events` option and JSON report retain complete evidence. Guidance does
not change the decision. Reports are advisory evidence of modeled trust drift,
not proof of maliciousness or safety.

`trust status` uses the same validated input model: exit 0 means the modeled
package records match (ignoring the timestamp), exit 1 means they differ, and
exit 2 means a missing/invalid baseline or incomplete input. Legacy records
may differ even if versions have not changed. It never writes a baseline and
does not authorize a refresh or override a BLOCK. Use it on a reviewed state to
avoid needless refresh commits; see [developer pilot](developer-pilot.md).

In a trusted local environment, add `--online-content` for changed registry-backed
npm versions. This fetches both tarballs over HTTPS from the configured registry
origin, verifies the strongest supported modern digest in registry metadata
and independently verifies the corresponding trusted and candidate lockfile
integrity values before static content comparison. Missing or unverifiable
integrity fails the online review. Redirects and cross-origin tarball URLs
are rejected; some registries that use CDNs are therefore unsupported.
Archive processing bounds total decompressed bytes (128 MiB), including
headers and padding, regular-file payloads (100 MiB), and member count
(40,000 including non-file entries); truncated gzip streams are rejected.
Use only an explicitly trusted registry and an isolated analysis environment;
this is not a general network sandbox. Standalone `inspect npm` verifies
registry metadata, not a repository lockfile. The composite Action rejects
online-content mode on pull requests. Normal review remains offline.

The current engine records package identity/version, direct-vs-transitive status,
source type/URL (including registry, Git, URL, local, link, and workspace
sources), integrity hash when the lockfile provides one, install-script state,
dependency-count metadata, required dependency edges, and a stable npm lockfile
locator so multiple installed versions of the same package are compared
independently. High-signal drift includes:

- integrity changing or disappearing without a version change (normally critical); a recognized single-digest npm integrity algorithm change in v0.1.2 is reported separately (high for stronger algorithms, critical for weaker algorithms, both BLOCK). Verify both digests against a trusted artifact before approving; offline comparisons do not verify package bytes.
- package source/source type appearing, disappearing, or changing,
- a lifecycle install script appearing where none existed before,
- a new direct Git/URL dependency, and
- large dependency-graph expansion, and
- a direct dependency adding new required dependency edges (REVIEW); transitive
  required-edge churn remains visible as informational evidence without forcing
  human review.

When a committed snapshot exists, the normal `gatekeeper scan` command runs the
`trust_drift` analyzer automatically and emits these events as standard findings,
so the existing policy threshold can block the PR.

See [evaluation methodology](evaluation.md) and the [v0.1 case study](case-study-v0.1-evaluation.md) for benchmark evidence and limitations.

### Trust review coverage safeguards (v0.1.2)

The npm trust adapter reviews `package-lock.json` at the selected project root.
Without it, declared JavaScript dependencies or an unsupported root lockfile
(pnpm, Yarn, npm shrinkwrap or Bun) cause an execution error (exit 2), even
when Python dependencies are present. If a trusted baseline contained npm
packages, removal of its lockfile also causes an error; intentionally removing
that project requires a separately reviewed baseline refresh. Removing all
packages while retaining a valid empty npm lockfile remains supported.
If a root `npm-shrinkwrap.json` is present, review fails even when
`package-lock.json` also exists, because npm gives shrinkwrap precedence.
An explicit package.json packageManager declaration must identify npm: a
non-npm or malformed declaration returns an execution error even when a
package-lock coexists. This is an intent check, not proof of the installer
actually used. Other lockfiles that coexist with package-lock are not reviewed
by the npm adapter: use this gate only for the supported npm installation workflow.
Required root production/development dependencies must have root
lockfile records; optional and peer dependencies may be absent. When v2/v3
root dependency specifications are present they must agree with the manifest.
Non-link dependency records require nonblank versions, and links require
targets. These are structural checks, not full npm resolution validation:
they do not verify semver satisfaction, workspace graphs, every transitive
edge, or omitted root specification metadata. Version 1 lockfiles must not
contain the modern packages table. For version 2, the modern packages table
is reviewed, not the separate compatibility representation used by older npm
clients. Use a compatible modern npm installation workflow. Independently review
package-manager configuration such as .npmrc, registry and install flags;
Gatekeeper does not resolve those settings. Run separate reviews per project root.

Persisted trust snapshots are validated before review. Invalid record types, duplicate
explicit package locators, unsupported ecosystems or inconsistent summary counts
return an execution error. Legacy schema-v1 snapshots may omit optional fields
such as locators and edge origins. Summary counts are derived from package records
for graph-expansion decisions. Validation checks structure, not authenticity;
continue to use a reviewed baseline from a trusted commit. Both default and
explicit snapshot output paths use a bounded writer that refuses nonregular or
symlink targets and atomically replaces the file only after a completed write.

### Offline trust input limits (v0.1.3)

The trust-review path bounds npm manifests and requirements files (8 MiB),
npm and Python lockfiles (64 MiB), and saved trust snapshots (128 MiB).
JSON inputs reject duplicate object keys, nonstandard numeric constants,
overlong integer tokens, excessive depth and node count. Reviewed metadata
files must be regular files rather than symlinks. Malformed present Python
TOML metadata fails the trust review instead of silently becoming empty.
Failure to establish whether a metadata path exists is an execution error, not
an empty input. Explicit online npm metadata uses the same strict bounded JSON
parser, requires matching package name and version, and rejects malformed
download metadata before fetching a tarball.

When a previously recognizable npm integrity hash is weakened or becomes
unrecognized during a version change, the decision is BLOCK. Multiple supported
digest tokens are considered at their strongest advertised algorithm; this is
syntax and strength validation, not artifact verification. Legacy unrecognized
integrity strings cannot establish an algorithm-strength baseline.
A migration from unknown lifecycle state to a visible install script, or from
known state to unknown, produces REVIEW, not a claim that the script was newly
added. REVIEW remains nonblocking by default; strict gate mode makes all REVIEW
decisions fail the check without relabeling them BLOCK.

These are input limits, not a hard operating-system memory or CPU sandbox;
limits are evaluated partly after parsing. Use a bounded, ephemeral CI runner.
The requirements file is read once with the bounded UTF-8 reader.
The PR Action also requires a relative, nonsymlinked directory path within
the checkout, so the selected candidate project corresponds to the trusted
baseline's path.
Python dependency interpretation remains partial. The trust-review path records
simple exact pins from requirements.txt and project.dependencies, including extras;
rejects conflicting recorded versions rather than selecting an arbitrary
winner; rejects unmodeled requirements directives and unresolved named direct
references. Environment markers are not evaluated; alternative versions for the
same normalized package name must be reviewed separately. Hash verification,
installer configuration, lockfile source metadata and complete environment
resolution remain outside this adapter. Supporting analyzers retain their
existing independent behavior.
This applies to the trust snapshot/review path, not every supporting analyzer.

## Supply-chain coverage

What's covered today, and what still requires a human or a heavier tool:

| Signal | Analyzer | Network? | Covered? |
|---|---|---|---|
| Missing lockfile (npm/yarn/pnpm) | `lockfile` | no | ✅ |
| Install/postinstall scripts in `package-lock.json` | `lockfile` | no | ✅ |
| Install/build scripts in `pnpm-lock.yaml` (`requiresBuild`) | `lockfile` | no | ✅ (best-effort — pnpm's lockfile schema has shifted across versions) |
| Install scripts in `yarn.lock`-only projects | — | — | ❌ classic `yarn.lock` carries no script metadata at all; detecting it needs a registry lookup, which this analyzer deliberately doesn't do |
| npm `lockfileVersion: 1` (pre-npm-7) lockfiles | `lockfile` | no | ✅ flagged at low severity — v1 has no per-package metadata, so install-script detection is silently blind on it; upgrading the lockfile format is the fix |
| Unpinned `requirements.txt` entries | `lockfile` | no | ✅ |
| Unpinned `pyproject.toml` `[project.dependencies]` | `lockfile` | no | ✅ on Python 3.10+ (tomli backport on 3.10), suppressed when a `poetry.lock`/`uv.lock` resolves the dependency to an exact version regardless of the range in the manifest |
| Typosquat package names (`expres` vs `express`) | `typosquat` | no | ✅ edit-distance ≤2 against a bundled, curated (not download-ranked) list — expect false negatives for anything not on the list, and treat hits as "look closer," not proof. Also checks `pyproject.toml` deps, and scoped npm packages both by their unscoped part (`@myorg/expres`) and by scope lookalike (`@type/x` vs the real `@types/x`). Suppressible per-name via `supply_chain.typosquat_allow` |
| Known CVEs/advisories for pinned versions | `osv` (opt-in) | **yes**, OSV.dev | ✅ when enabled — npm package-lock v1–v3 exact registry versions (including aliases), `requirements.txt`/`pyproject.toml` exact pins and `poetry.lock`/`uv.lock`; not arbitrary source URLs or every ecosystem |
| Known-malicious package versions | `osv` (opt-in) | **yes**, OSV.dev | ✅ when enabled — OSV ingests the OpenSSF malicious-packages feed as `MAL-*` advisories |
| CycloneDX SBOM from supported lockfiles/manifests | `gatekeeper sbom` | no | ✅ npm package-lock (v1-v3), exact requirements.txt pins, poetry.lock, uv.lock |
| Dependency-confusion exposure for configured internal names/scopes | `dependency_confusion` | no | ✅ verifies repo config binds private npm/PyPI names to private registries; does not claim a public-name collision without an online check |
| Runtime/dynamic execution of dependency code | — | — | ❌ deliberately out of scope for the current product; Gatekeeper stays static-first |
| Trust drift vs a previously reviewed dependency posture | `trust_drift` | no | ✅ source/integrity/install-script/direct-source/dependency-edge/dependency-expansion changes |
| Static package-content drift | `content` / `inspect npm` | local: no; registry inspect: **yes** | ✅ file/hash/capability/native-binary comparison; registry mode verifies tarball integrity and never executes package code |
| In-place compromise of an *already-baselined* dependency | `lockfile` | no | ✅ partial — the install-script finding's fingerprint includes the version, so a version bump resurfaces for review even if an older version was already accepted. This only fires when `hasInstallScript`/`requiresBuild` is the signal; a compromise that doesn't touch that flag (e.g. malicious code with no new lifecycle script) won't be caught by static lockfile parsing — `osv` may catch it if the compromised version gets a published advisory |

**Python 3.10 support:** `pyproject.toml`/`poetry.lock`/`uv.lock` parsing uses
the standard-library `tomllib` on Python 3.11+ and the conditional `tomli`
backport on Python 3.10, so manifest and lockfile coverage is consistent across
all supported Python versions.

**Judgment call worth knowing about:** flagging a bare `dependencies =
["typer>=0.12", ...]` in `pyproject.toml` as "unpinned" (when there's no
`poetry.lock`/`uv.lock`) is debatable for a redistributable library — range
specifiers there are normal, PyPA-recommended practice, not a supply-chain
gap the way an unpinned `requirements.txt` (meant for reproducible installs)
is. This repo's own `pyproject.toml` gets flagged by its own rule as a result.
For library projects, adjust `supply_chain.unpinned_python_deps` if this check is too noisy.

`osv` is opt-in and off by default because it makes network requests. It
sends dependency names and exact versions to OSV.dev; do not enable it for
confidential package inventories unless that disclosure is authorized.
Incomplete/malformed responses, request failures, and query/pagination limits
produce analyzer errors; already collected advisories remain visible. Missing
advisory detail alone retains a conservative high-severity finding. This is not
an assurance that an advisory database is complete. The offline PR gate is a
trust-drift check, not a known-vulnerability lookup. `gatekeeper review --online-content` is the other explicit networked path. Normal `review`, trust snapshots, lockfile analysis, dependency-confusion checks, and local content analysis remain offline.

## Design principles

- **Fail closed.** Tool crash or missing required analyzer ⇒ scan fails.
- **Structured output only.** Analyzers are parsed from JSON, never scraped.
- **Static-first supply chain.** Lockfile checks execute nothing and need no
  network; reading `package-lock.json` is safe, running `npm install` is not.
  The one documented exception is the opt-in `osv` analyzer, which is
  disabled by default precisely because it breaks this rule.
- **Baseline, don't bankrupt.** Legacy debt is recorded and visible; only
  regressions block.
- **Minimal runtime surface.** Typer, Rich, and PyYAML are the primary runtime dependencies; analyzer tools are optional extras.

## Development

```bash
git clone https://github.com/nalkaslassy/gatekeeper.git
cd gatekeeper
pip install -e ".[analyzers,dev]"   # editable install + ruff/bandit + pytest

pytest -q            # run the test suite
ruff check .          # lint
gatekeeper scan .     # dogfood: this repo scans itself
```

CI (`.github/workflows/ci.yml`) runs the same test/lint/benchmark checks on
Python 3.10, 3.12, and 3.15 on every push/PR, plus uploads a SARIF report from
the Python 3.12 job to the repo's Security → Code scanning tab.

**Releasing:** `.github/workflows/release.yml` builds and publishes to PyPI
via [Trusted Publishing](https://docs.pypi.org/trusted-publishers/) (OIDC —
no API token stored in the repo) whenever a matching `v*` tag is pushed.
The workflow validates the tag/package version, wheel, and source distribution
before publishing and creates the corresponding GitHub Release only after PyPI
publication succeeds. The release pipeline then verifies the public PyPI installation
and the composite Action from the same tagged commit. For manual smoke verification,
select a published version tag rather than main.

## Near-term roadmap

Gatekeeper is intentionally feature-frozen around dependency trust drift while the
project validates real-world usefulness. Near-term work is limited to:

- expand the benign-upgrade benchmark and measure alert/false-positive rates;
- reconstruct more historical supply-chain incidents, including misses;
- improve npm/pnpm/Yarn coverage only when real users request it;
- gather external adoption evidence, issues, and independent reviews;
- evaluate publisher/provenance drift only if it strengthens the same trust model.

General-purpose dashboards, license platforms, broad CVE replacement, dynamic
malware sandboxes, and large DevSecOps control planes are out of scope for now.

See [design.md](design.md) for the focused architecture and scope.


### npm finding context (v0.1.2)

For npm lockfile versions 2 and 3, snapshot records include the lockfile's
`dev` and `inBundle` flags as `dev_only` and `in_bundle`. Events carry
these fields when available, and text reports explain development-only and
bundled status. A matched same-version source change can identify relocation
and a previously bundled package. This is descriptive lockfile evidence, not
verified runtime reachability or proof of identical package bytes. Missing
flags in legacy snapshots and npm v1 are not assumed to establish history.
Context is not a new detection rule: neither a development-only label nor
bundle status lowers severity, and context-only changes do not trigger alerts.
