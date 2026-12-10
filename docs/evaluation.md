# Gatekeeper evaluation methodology

Gatekeeper is designed to answer a narrow review question:

> **What became less trustworthy in this dependency update?**

Evaluation therefore needs to test both sides of that question:

1. **benign noise** — ordinary upgrades should usually remain PASS;
2. **security sensitivity** — meaningful trust changes should surface as REVIEW
   or BLOCK;
3. **review usefulness** — the event should explain what changed rather than
   merely label a package as risky.

## Corpus layers

### 1. Public lockfile transitions

The frozen deterministic corpus contains two compact reproductions of public
lockfile transitions (`npm/cli` and `axios/axios`). These are separate from
the full-lockfile CI matrix described below; do not combine their counts.

### 2. Public package release transitions

These verify that ordinary registry version movement is not itself treated as a
security event. The current corpus contains 23 package-level release pairs across
10 public projects.

These are useful sanity checks, but they do not exercise graph churn,
hoisting/rehoisting, optional dependency changes, or package-manager-specific
lockfile behavior.

### 3. Controlled trust mutations

Five deterministic cases isolate the rules Gatekeeper intentionally implements:

- same-version integrity mutation;
- install script added;
- registry-to-Git source change;
- new direct Git dependency;
- large dependency-graph expansion.

Controlled cases test rule correctness. They are not historical compromises.

### 4. Historical incident reconstructions

Ten public npm incidents are represented using only facts supported by public
incident evidence and only fields/capabilities Gatekeeper understands.

The original frozen corpus retains one miss: `data-value@45.0.0`, whose
fixture omitted the external dependency-edge source metadata. The v0.1.2
release candidate adds a separate advisory-derived regression for explicit
HTTP(S) edge origins. See the [benchmark documentation](../benchmarks/README.md#post-baseline-stabilization-evaluation)
for scope, migration limits and the distinction between the frozen score
and the newer mechanism reconstruction.

## Decision metrics

For each case the runner derives the same severity model used by review:

- **PASS** — no modeled security-relevant drift;
- **REVIEW** — low/medium signal requiring human attention;
- **BLOCK** — high/critical trust drift.

The key usability metrics are:

- benign alert rate;
- benign block rate;
- historical detection rate;
- historical block rate;
- counts of historical REVIEW outcomes versus BLOCK outcomes.

A security tool that detects incidents but reviews every ordinary upgrade is not
useful. Conversely, a tool that always passes is quiet but not useful. Gatekeeper
needs evidence on both dimensions.

## Networked end-to-end evaluation

A separate `.github/workflows/real-world-eval.yml` workflow validates the actual
CLI against full `package-lock.json` graphs from public projects. It is kept
separate from deterministic CI because it depends on GitHub/network availability.

The initial matrix pins both the baseline and candidate releases to immutable
commit SHAs for:

- `npm/cli`;
- `axios/axios`;
- `nodejs/undici`;
- `jshttp/cookie`;
- `tj/commander.js`.

For each matrix entry the workflow:

1. checks out the old release;
2. runs `gatekeeper trust snapshot` to create the trusted state;
3. checks out the newer release independently;
4. runs `gatekeeper review --baseline ... --format json`;
5. uploads the complete JSON result.

This evaluates the real CLI, parser, snapshot builder, duplicate-instance
matching, and review decision over full public lockfiles without vendoring those
large lockfiles into Gatekeeper.

### Noise calibration from the first full-lockfile run

The first five-project run produced **2 PASS / 3 REVIEW / 0 BLOCK** on ordinary
upgrades. Every REVIEW came from `required-dependency-added` events on
**transitive** packages (for example `flat-cache`, `keyv`, and ESLint tooling);
none of the parent packages generating those events were direct dependencies.

Gatekeeper therefore keeps required-edge additions at **medium / REVIEW** when
the changed parent is a direct dependency, but records the same change as
**info** when the parent is transitive. The event remains visible in JSON/text
output without turning routine transitive graph churn into human-review work.

The historical `event-stream@3.3.6` reconstruction remains a REVIEW because
`event-stream` is the direct dependency whose required edge changed. The original real-world matrix expected all five ordinary upgrades to PASS.
The final structural coverage checks identify an exact root specification
disagreement in both pinned Cookie releases; that case now explicitly tests
exit 2 before baseline creation rather than counting it as a successful trust
comparison. Four fixed PASS cases remain. See the benchmark inventory for
the original results and evidence.

### Prospective observations and reviewer assessment

The fixed five-case matrix serves as a regression guard, not a holdout.
Additional prospective release pairs are selected before observing decisions,
require meaningful package changes, and retain PASS, REVIEW and BLOCK
outcomes without forcing a preferred answer. See the
[case inventory and observed results](../benchmarks/README.md).
Use the [independent evaluation protocol](independent-evaluation.md) to
assess usability and evidence support separately. Public release status is
not proof of benignness; do not derive a false-positive rate from unlabeled
observations.

## What the current corpus can support

It can support statements such as:

- the deterministic corpus contains 25 benign, 5 controlled, and 10 historical
  cases;
- the benchmark explicitly distinguishes package-level release sanity cases from
  lockfile-transition evidence;
- known misses remain visible in CI;
- every benchmark result is reproducible from checked-in fixtures.

It **cannot** support claims such as:

- universal 90% historical attack detection;
- a population false-positive rate;
- broad npm ecosystem coverage;
- superiority over other supply-chain scanners.

## Next evidence milestone

Before making stronger adoption/performance claims:

1. grow full public lockfile transitions in the external matrix to at least 25,
   preserving the distinction between fixed regressions, observations and
   independently adjudicated cases;
2. grow historical reconstructions from 10 to at least 20;
3. include pnpm and Yarn transitions where the available metadata permits a fair
   comparison;
4. preserve misses and unsupported cases;
5. publish a case study that shows both detections and misses.

The benchmark should improve because the evidence improves, not because the
expected labels are changed to make Gatekeeper look better.
