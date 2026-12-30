# Changelog

All notable changes to Gatekeeper are documented here.

The project follows semantic versioning for published releases.

## [Unreleased]

## [0.1.3] - pending publication

### Developer experience
- Add per-rule verification guidance, full severity counts, and a prioritized text/Action summary with explicit omission counts; preserve all JSON events and existing trust decisions.
- Add a read-only trust snapshot freshness check with explicit current/stale/error exit codes.
- Install only core dependencies for the focused trust-review Action.
- Add a developer pilot guide and a reproducible nine-case policy comparison against lockfile-lint, including a conservative algorithm-migration BLOCK.

### Security
- Force Ruff to operate without auto-fixes, fix-only mode, or a repository cache; protect scan reports, SBOMs, and findings baselines from symlink writes and preserve the baseline after incomplete scans.
- Make enabled OSV lookups fail explicitly on incomplete queries, malformed batches and pagination limits while retaining collected advisories. Bound JSON response sizes and refuse redirects; query npm v1–v3 exact versions with real alias identities.
- Reject unknown analyzer selections and preserve other analyzer evidence on unexpected analyzer errors.
- Bound local content inspection by file size, total bytes, file and entry counts; reject unreadable entries, symlinks and special files rather than silently scanning a partial tree.
- Validate and atomically persist content snapshots, rejecting duplicate JSON fields, inconsistent summaries and invalid file records. Flag existing static patterns appearing in new files as medium-severity evidence.
- Fail closed on unsupported or malformed packageManager declarations and conflicting Python version evidence; record simple exact pyproject pins and reject unsupported requirements directives and unresolved direct references.
- Add opt-in strict REVIEW enforcement in the CLI and GitHub Action, preserving the decision and default behavior.
- Block observed weakening or malformed replacement of recognizable npm integrity metadata during version upgrades; REVIEW newly visible lifecycle execution or lost lifecycle-script coverage.
- Reject ambiguous version-1 npm lockfiles with a modern packages table and incomplete or ambiguous registry metadata.
- Use one bounded, atomic trust-snapshot writer for default and explicit output paths; refuse symlink and nonregular targets and distinguish unreadable metadata from absent inputs.
- Require PyYAML 6.0.5 or newer, incorporating the upstream fix for CVE-2026-142207 while retaining isolated and bounded YAML processing.
- Reject root npm shrinkwrap files even when package-lock.json coexists; review only the supported active lockfile.
- Reject symlinked or out-of-checkout pull request review directories, reuse one bounded requirements.txt read, and bound total npm archive expansion and member counts while rejecting truncated gzip streams.
- Bound offline trust metadata reads; reject ambiguous JSON, nonregular inputs and malformed present Python TOML in the trust-review path.
- Parse repository YAML in an isolated Python worker with a process-level deadline, bounded JSON response and fail-closed errors. Retain cooperative parsing limits. This mitigates parser resource exhaustion; it is not an upstream PyYAML fix or a hard memory sandbox.
- Reject unsupported transport types and recursive aliases; see docs/yaml-worker.md for compatibility boundaries.

### Validation and maintenance
- Run 1,200 deterministic generated malformed-input and expected-decision cases in the regular test suite.
- Separate scheduled published dependency audits from release candidates; audit the exact new release after publication and require successful main CI for the tagged commit.
- Isolate Action Python helpers and reports from candidate repository files and verify decision/exit consistency.
- Add integer boundary, error propagation, timeout and 3,000-package synthetic pnpm regression tests; verify installed-wheel YAML processing on Windows and macOS.
- Add published v0.1.2 clean-install and external Axios acceptance evidence; keep independent adoption claims separate.
- Audit resolved runtime and optional dependency profiles against OSV and PyPI, and track public advisories missing from package-index queries.

## [0.1.2] - 2026-12-10

### Added
- Record npm v2/v3 development-only and bundled flags as contextual evidence; clarify matched same-version source changes involving relocation and previously bundled packages. Preserve severity and gate decisions.
- Add a reproducible offline PASS/BLOCK demo and independent evaluation protocol.
- Add isolated wheel installation and offline demonstration jobs on Windows and macOS.
- Detect newly introduced explicit external HTTP(S) dependency-edge origins in npm lockfiles. Existing baselines remain readable; review and refresh them to enable matched-package edge-origin comparisons.
- Advisory-derived offline review regression for the documented data-value mechanism, with negative controls. Preserve the original historical benchmark and its recorded miss.
- Reproducible full offline CLI review profiling through 10,000 synthetic dependencies, with CI evidence.
- Voluntary early adopter feedback with privacy guidance.

### Changed
- Separate npm and Python trust snapshot adapters from the comparison engine without changing the snapshot schema.
- Index dependency instance matching by locator and fingerprint instead of repeatedly scanning lists.
- Restrict optional online content inspection to trusted environments; the composite Action rejects it on pull requests.
- Align package, Action and installation examples; verify the tagged release's public PyPI package and composite Action in the publishing pipeline.

### Fixed
- Reject registry redirects before following them and reject tarball URLs outside the configured HTTPS registry origin. Verify the strongest supported integrity algorithm and bind online trust reviews to both recorded lockfile digests.
- Reject missing required npm root records, blank/missing versions, incomplete links and conflicting recorded root specifications; correct explicit port-zero and Python registry classification.
- Distinguish valid single-digest npm integrity algorithm transitions from other same-version integrity changes; correct unsupported claims of byte changes. Stronger algorithm transitions remain BLOCK (high), weaker transitions remain critical/BLOCK. Other integrity changes remain critical.
- Apply bounded safe YAML parsing to policies and pnpm lockfiles, including resource and integer scalar limits.
- Reject malformed npm manifests, lockfiles and nested metadata; report snapshot generation errors without silently replacing the baseline.
- Reject missing or unsupported root JavaScript lockfiles during trust review and snapshot creation; reject disappearance of a previously reviewed npm lockfile.
- Validate persisted trust snapshot records and summary counts while retaining legacy optional fields; calculate graph expansion from package records.
- Correct root versus nested npm dependency classification and legacy v1 required edges.
- Detect npm integrity removal and HTTP origin changes across version upgrades; classify the public npm registry by exact HTTPS origin.
- Run external integration evaluations for adapter changes and require actual nonempty npm snapshots.
- Make wheel smoke verification follow the package version.

## [0.1.1] - 2026-12-04

### Fixed
- Composite Action passes inputs through environment variables instead of direct shell interpolation.
- Pull request reviews retrieve the exact event base commit, fail closed on retrieval errors, and reject invalid online-content settings and unexpected CLI exit codes.
- Added eight isolated regression and real Git integration cases, including shallow clones and nested project paths.

## [0.1.0] - 2026-12-03

### Added
- Public v0.1 evaluation case study documenting full-lockfile benign results, evidence-driven noise calibration, historical detections, and the retained `data-value` miss.
- Networked end-to-end evaluation workflow that runs Gatekeeper over full commit-pinned public package-lock transitions from five external projects.
- Expanded deterministic evaluation corpus: 25 benign transitions, 5 controlled security-drift cases, and 10 historical npm incidents, including a retained documented miss.
- Evaluation methodology documentation and CI-uploaded benchmark JSON artifacts.
- Unified `gatekeeper review` workflow that combines trust drift and optional npm content drift into one PASS / REVIEW / BLOCK decision.
- Root GitHub Action focused on dependency trust review and GitHub job summaries.
- Opt-in `gatekeeper inspect npm` registry workflow that verifies modern integrity, safely parses tarballs in memory, and runs static content drift without installing or executing package code.
- Static package-content fingerprinting and drift detection for high-signal capability changes and newly introduced native binaries.
- Required dependency-edge drift detection.
- Historical supply-chain incident benchmark covering eslint-scope, ua-parser-js, event-stream, and colors.
- Deterministic trust-drift benchmark corpus with benign public-release transitions and controlled security-drift cases.
- Change-aware dependency trust snapshots with `gatekeeper trust snapshot`.
- CycloneDX 1.6 SBOM generation with `gatekeeper sbom`.
- Contributor, security-reporting, issue, pull-request, and public-launch documentation.
- Release workflow that validates distributions, publishes through PyPI Trusted Publishing, and creates a GitHub Release.

### Changed
- CI now validates Python 3.10, 3.12, and 3.15; release artifacts are checked with Twine and clean-environment wheel/sdist install smoke tests, and release tags must match the package version before publishing.
- Opt-in npm downloads reject HTTPS-to-HTTP redirect downgrades and duplicate normalized archive paths before static analysis.
- Required dependency-edge additions remain medium/REVIEW for direct dependencies but are informational for transitive packages, based on full-lockfile evidence showing routine transitive edge churn caused review fatigue.
- Benchmark output now reports PASS / REVIEW / BLOCK decision distributions, benign alert/block rates, historical detection/block rates, and separates full lockfile evidence from package-level release sanity cases.
- Executable GitHub Actions dependencies are upgraded and pinned to immutable commit SHAs; Dependabot now proposes weekly GitHub Actions and Python development-tool updates.
- GitHub Action summaries include lockfile locators so duplicate package instances are unambiguous.
- Pull-request reviews now fetch and use the base branch trust snapshot, preventing candidate changes from redefining their own trusted baseline.
- Same-version integrity removal is a critical trust-drift event, and same-version source appearance/disappearance is detected.
- npm registry, URL, Git, local, link, and workspace sources are classified separately; registry-backed content inspection is limited to registry-to-registry version transitions.
- Python distribution renamed from the unavailable `gatekeeper-cli` name to `gatekeeper-trust-drift`; the executable remains `gatekeeper`.
- Trust snapshots now preserve npm lockfile locators so multiple installed versions/instances of the same package are compared independently instead of being collapsed by package name.
- README and design documentation now center the dependency trust-delta model and explicitly keep broad DevSecOps/platform features out of near-term scope.
- CI now builds and smoke-tests the release wheel before launch.

### Initial implementation
- Policy-driven CLI scans with baseline-aware pass/fail behavior.
- Ruff, Bandit, and optional gitleaks analyzers.
- Static npm/pnpm/Python lockfile and manifest analysis.
- Install-script, missing-lockfile, unpinned-dependency, typosquat, and dependency-confusion checks.
- Optional OSV vulnerability and known-malicious-package lookup.
- JSON and SARIF output for supporting GitHub Code Scanning workflows.
- Self-scanning CI on Python 3.10 and 3.12.
