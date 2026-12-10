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

## Prospective full-lockfile evaluation expansion

The original five full-lockfile integration cases retain their fixed regression
expectations. The following four additional public release pairs were selected
before observing Gatekeeper's verdict, based on root npm v3 lockfiles and actual
package version differences (including added/removed locators). They are
observational cases, not independently labeled benign or malicious examples.

| Release pair | Baseline commit | Candidate commit | Version differences by locator |
|---|---|---|---:|
| jquery-4.0.0-to-4.1.0 | [4f2fae0](https://github.com/jquery/jquery/tree/4f2fae08f23b54ce09322e62e73cce6161b8d3cb) | [d81ebb2](https://github.com/jquery/jquery/tree/d81ebb2fb820cd15a3c195af5e0ca658eb1cee7c) | 528 |
| uuid-14.0.2-to-14.0.3 | [fd59f02](https://github.com/uuidjs/uuid/tree/fd59f0277549d22cc7ec00a7b3b5c9bccb4d3c1d) | [993ff7b](https://github.com/uuidjs/uuid/tree/993ff7b64a289ef7f921ccafc8bb98ef9461d214) | 347 |
| jsdom-30.1.3-to-31.0.0 | [058c0f5](https://github.com/jsdom/jsdom/tree/058c0f55f369a70bcb113d660ae562b9066f2d44) | [825fa8e](https://github.com/jsdom/jsdom/tree/825fa8efc1e29ec19e4c17a59d28abfb4aa3dc8e) | 67 |
| marked-18.2.1-to-18.3.0 | [73d5116](https://github.com/markedjs/marked/tree/73d5116de4e183be2fc59ca45f567da0bfca41a3) | [5c0869f](https://github.com/markedjs/marked/tree/5c0869f8ab352219eef03202b31a2fba6d957efc) | 52 |

The workflow retains PASS, REVIEW and BLOCK outcomes without forcing a preferred
verdict for these four observations. It checks successful execution, valid
exit-code/decision agreement and nonzero modeled package changes. Review each
alert against the upstream change evidence before labeling false positives or
useful findings. Do not include these four observations in benign accuracy
statistics until adjudicated. Selection is purposive, not a random sample;
unsupported lockfile-only projects and pairs with no package changes were excluded.
No dependency installation or execution is required. This evaluation expansion
does not alter the v0.1.2 production code or the original 40-case corpus.


### First prospective observations — 2026-12-07

[Evaluation run 47845149795](https://github.com/nalkaslassy/gatekeeper/actions/runs/47845149795)
completed all nine jobs successfully. The four new observations are retained
as follows (not a labeled benign test set):

| Release pair | Added | Removed | Changed | Medium | Info | Decision |
|---|---:|---:|---:|---:|---:|---|
| jQuery 4.0.0 → 4.1.0 | 78 | 122 | 320 | 8 | 31 | REVIEW |
| UUID 14.0.2 → 14.0.3 | 60 | 69 | 209 | 3 | 17 | REVIEW |
| jsdom 30.1.3 → 31.0.0 | 8 | 18 | 41 | 1 | 0 | REVIEW |
| Marked 18.2.1 → 18.3.0 | 0 | 4 | 39 | 0 | 1 | PASS |

No high or critical events were emitted. Offline content checks were zero.
A subsequent inspection of the pinned candidate manifests and old/new lockfiles
confirmed all 12 medium events: 11 direct development dependencies acquired
required dependency names during version changes, and one newly present
transitive development dependency (`@parcel/watcher@2.6.0` in UUID) carried
`hasInstallScript: true`. Each of the 12 candidate records was marked
`dev: true` and resolved to the public npm registry.

| Project | Medium-event packages | Verified metadata |
|---|---|---|
| jQuery | @babel/cli, @babel/core, @prantlf/jsonlint, archiver, eslint, jsdom, release-it, webpack | Direct devDependencies; new required edges |
| jsdom | wireit | Direct devDependency; new glob-parent and picomatch edges |
| UUID | @commitlint/cli, release-please | Direct devDependencies; new required edges |
| UUID | @parcel/watcher | New transitive dev dependency; install-script flag |

All medium events were consistent with lockfile evidence. This does not establish
that the packages are safe, that the updates are malicious, or that developers
would find all alerts actionable. Development dependencies can execute in CI
and release workflows, so suppressing their warnings wholesale would be unsound.
The observed pattern motivates evaluating whether report context (development
versus runtime dependency) and grouping repetitive edge alerts would improve
review usability. No detector threshold or production code was changed.
An independent reviewer should assess usefulness before these cases are assigned
benign labels or used in accuracy calculations.

### Second prospective batch — selected before review

Four additional npm v3 lockfile transitions were inspected for actual version
changes before running Gatekeeper. They add two new repositories and two further
transitions from existing repositories. The Undici baseline is the candidate
commit from an existing regression; shared projects and commits are not
independent samples.

| Release pair | Baseline commit | Candidate commit | Version differences by locator |
|---|---|---|---:|
| cheerio-1.1.2-to-1.2.0 | [6364a47](https://github.com/cheeriojs/cheerio/tree/6364a47674088c416bcd64afcf8b8b2f75d586fb) | [e3c7aaf](https://github.com/cheeriojs/cheerio/tree/e3c7aaf9ed64fe3cb9a181e58a41c0fdd6dbfbfc) | 317 |
| axios-1.21.1-to-1.22.0 | [335e2f8](https://github.com/axios/axios/tree/335e2f8464f58a3ab485486b8d6964fea3e3f30a) | [c3ce6ee](https://github.com/axios/axios/tree/c3ce6ee3de8fe82bed2141f14846e2722021865a) | 70 |
| nodemon-3.1.11-to-3.1.13 | [8d927f1](https://github.com/remy/nodemon/tree/8d927f105eca3d5db96b19cdbe0c6a6d8cfb9a5f) | [5c03715](https://github.com/remy/nodemon/tree/5c0371583925dc2c153ca6f23d886f3e7b109d41) | 526 |
| undici-8.12.3-to-8.14.1 | [ff9cc5e](https://github.com/nodejs/undici/tree/ff9cc5e8556f488c045c884b4de367c5faed8522) | [25e65a1](https://github.com/nodejs/undici/tree/25e65a1af44afaa2e1d4c616a5f66b0ed758145f) | 16 |

The matrix now contains 13 transitions from 11 repositories (five fixed
regressions and eight prospective observations). No benign labels or desired decisions were assigned before evaluation. Compact
severity counts and non-informational events are written to job logs for triage;
complete JSON reports remain available as artifacts. No production behavior or
release candidate has changed.


### Second prospective observations — 2026-12-07

[Evaluation run 47859012332](https://github.com/nalkaslassy/gatekeeper/actions/runs/47859012332)
completed all 13 jobs successfully. The four new outcomes are:

| Release pair | Added | Removed | Changed | High | Medium | Info | Decision |
|---|---:|---:|---:|---:|---:|---:|---|
| Cheerio 1.1.2 → 1.2.0 | 41 | 76 | 200 | 0 | 8 | 12 | REVIEW |
| Axios 1.21.1 → 1.22.0 | 2 | 2 | 66 | 0 | 0 | 1 | PASS |
| Nodemon 3.1.11 → 3.1.13 | 174 | 170 | 179 | 1 | 1 | 42 | BLOCK |
| Undici 8.12.3 → 8.14.1 | 3 | 1 | 12 | 0 | 0 | 0 | PASS |

The nine medium findings were verified against the commit-pinned lockfiles and
candidate manifests: Cheerio's eight direct development dependencies
(@eslint/compat, @vitest/coverage-v8, @vitest/eslint-plugin, eslint-plugin-jsdoc,
eslint-plugin-n, eslint-plugin-unicorn, jsdom, vitest) and Nodemon's
semantic-release acquired required dependency names during version changes.
All nine candidate records were marked dev and resolved to the public registry.

#### Nodemon blocking finding: bundled-to-registry relocation

The old lockfile has exactly one object-assign@4.1.1 instance, at
`node_modules/npm/node_modules/object-assign`, marked `inBundle: true`
and `dev: true`, with neither resolved URL nor integrity. The candidate has
exactly one instance at `node_modules/object-assign`, marked `dev: true`
with a public npm registry tarball URL and SHA-512 integrity. Its requiring
parents also changed: the old instance was required by packages bundled
inside npm, whereas the candidate root instance is required by mz.
See the [baseline lockfile](https://github.com/remy/nodemon/blob/8d927f105eca3d5db96b19cdbe0c6a6d8cfb9a5f/package-lock.json)
and [candidate lockfile](https://github.com/remy/nodemon/blob/5c0371583925dc2c153ca6f23d886f3e7b109d41/package-lock.json).

The engine's same-name singleton fallback pairs these remaining instances
despite their distinct locators. The resulting `source-changed-same-version`
event is consistent with a source-field change, but the current snapshot does
not capture bundle membership or parent provenance, so the explanation lacks
important context. This is a plausible ordinary dependency graph restructuring,
not evidence of a malicious replacement. Conversely the old bytes cannot be
verified against the new integrity from these records alone. Retain the BLOCK
and classify its practical usefulness as unresolved pending independent review.
Do not weaken the rule or rewrite the recorded outcome.

Across the eight prospective observations, outcomes are 3 PASS, 4 REVIEW,
1 BLOCK, with 126 total events (1 high, 21 medium, 104 informational).
All 21 medium findings concern development dependencies. These purposively
selected transitions are not a labeled benign dataset, so these counts do not
establish false-positive rates. Prioritize clearer provenance and dependency
context in report usability work, then evaluate whether that changes reviewer
effort; preserve security decisions until evidence supports recalibration.

No production code or release version was changed.

### Third prospective batch — selected 2026-12-09

Two previously unrepresented public repositories were selected before
observing review verdicts. Highlight.js expands the prospective sample to
npm lockfile version 2. Both transitions contain actual package-version
differences (including additions and removals), not just root release metadata.

| Release pair | Baseline commit | Candidate commit | Lockfile version | Version differences by locator |
|---|---|---|---:|---:|
| highlightjs-11.11.2-to-11.12.0 | [f273f00](https://github.com/highlightjs/highlight.js/tree/f273f007f85e2096de41c42bf40b870dcb5a5a05) | [f7f7d38](https://github.com/highlightjs/highlight.js/tree/f7f7d3803bd898e37c017ffb881317f0cde04a70) | 2 | 95 |
| pdfjs-6.4.299-to-6.5.438 | [d0991a0](https://github.com/mozilla/pdf.js/tree/d0991a0d53f3bb3a7307e3b83f279c1d117aafb3) | [0a41533](https://github.com/mozilla/pdf.js/tree/0a4153349dc473ba950fc17941c5ca7eda43c1de) | 3 | 231 |

The expanded matrix contains 15 transitions across 13 repositories, including
five fixed regression expectations and ten prospective observations. The two new outcomes are recorded below. The selection is purposive, not a random
sample. See [independent review protocol](../docs/independent-evaluation.md)
for how to assess findings without labeling a release safe solely because
it was published by an established project.


### Third prospective observations — 2026-12-09

[Evaluation run 48306535108](https://github.com/nalkaslassy/gatekeeper/actions/runs/48306535108)
completed all 15 external integration jobs successfully.

| Release pair | Added | Removed | Changed | Critical | Medium | Info | Decision |
|---|---:|---:|---:|---:|---:|---:|---|
| Highlight.js 11.11.2 → 11.12.0 | 20 | 9 | 67 | 1 | 2 | 5 | BLOCK |
| PDF.js 6.4.299 → 6.5.438 | 87 | 68 | 77 | 0 | 1 | 1 | REVIEW |

The three medium findings were confirmed in the pinned manifests and lockfiles:
Highlight.js upgraded del and mocha, adding required edges; PDF.js upgraded
eslint-plugin-jsdoc, adding @es-joy/escodegen. All three are direct development
dependencies marked dev in the candidate lockfile.

#### Highlight.js integrity algorithm transition

The old and new records for require-directory@2.1.1 have the same locator
(node_modules/require-directory), version and canonical npm tarball URL.
The old integrity is SHA-1 (sha1-jGStX9MNqxyXbiNE/+f3kqam30I=);
the new integrity is SHA-512
(sha512-fGxEI7+wsG9xrvdjsrlmL22OMTTiHRwAMroiEeMgq8gzoLC/PQr7RsRDSTLUg/bZAZtF+TVIkHc6/4RIKrui+Q==).
See [old lockfile](https://github.com/highlightjs/highlight.js/blob/f273f007f85e2096de41c42bf40b870dcb5a5a05/package-lock.json)
and [new lockfile](https://github.com/highlightjs/highlight.js/blob/f7f7d3803bd898e37c017ffb881317f0cde04a70/package-lock.json).

This is a confirmed explanation defect: a difference between hashes using
different algorithms does not prove that bytes differ. The existing rule's
wording overstates what the offline evidence establishes. The observed BLOCK
is retained. The package bytes have not yet been independently verified.
A separate bounded verification step in this workflow will hash the same
public tarball using both algorithms without extracting or executing it.
A match to both recorded values would support algorithm migration for the
currently served artifact; it cannot independently establish historical
registry behavior. Network or verification failures are reported rather
than interpreted as proof of equivalence.

Across ten prospective observations, outcomes are 3 PASS, 5 REVIEW, 2 BLOCK;
136 events (1 critical, 1 high, 24 medium, 110 informational). All 24 medium
events involve development dependencies. These are descriptive results,
not false-positive estimates. Prioritize algorithm-aware integrity reporting
and bundle/relocation context in the next production release; never assume
that a stronger algorithm alone proves unchanged contents.

No production code or frozen benchmark expectations were changed.

### Verified integrity evidence — 2026-12-09

[Verification job 148437952667](https://github.com/nalkaslassy/gatekeeper/actions/runs/48341789964/job/148437952667)
retrieved 4,372 bytes from the pinned public registry URL and independently
computed SHA-1 and SHA-512. Both calculated digests matched the respective
old/new lockfile records exactly. No extraction or execution occurred. This
supports a hash-algorithm migration for the currently served artifact, not a
proof of historical registry behavior. The original prospective BLOCK and
critical finding are retained as observed. The subsequent development correction
separates recognized algorithm transitions from other integrity changes while
retaining BLOCK. The frozen 40-case benchmark remains unchanged.

### Final offline hardening: verified root specification mismatch — 2026-12-10

The stricter structural checks in PR #48 ran on the same pinned matrix.
[Run 48575965088](https://github.com/nalkaslassy/gatekeeper/actions/runs/48575965088)
completed 14 review jobs successfully; the Cookie case failed at baseline
creation. Direct comparison of both pinned Cookie package.json and lockfile
root records confirms that top-sites is pinned to `1.1.225` in the manifest,
but recorded as `^1.1.225` in the lockfile root devDependencies at both commits.
The mismatch is not evidence of malicious code or necessarily an npm install
failure. It is a conservative exact-specification consistency rejection.
Keep the prior PASS observation as historical evidence; the current matrix
expects exit 2 before a snapshot is written for both pinned releases, checks
the exact mismatch, and persists a distinct coverage-error report. Do not
count this as a successful trust comparison or as a BLOCK detection. Four
fixed PASS regressions and ten prospective comparisons remain unchanged.
The frozen 40-case benchmark is not relabeled.
