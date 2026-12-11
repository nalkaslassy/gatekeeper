# Public launch checklist

This document tracks the small set of launch tasks that are intentionally not
new product features.

## Automated in the repository

- [x] focused `gatekeeper review` PASS / REVIEW / BLOCK workflow
- [x] duplicate npm package instances preserved by lockfile locator
- [x] pull requests use the trusted base-branch snapshot rather than the candidate snapshot
- [x] same-version integrity removal and complete source drift are detected
- [x] npm local/link/workspace sources are classified separately
- [x] root GitHub Action for trust review
- [x] release workflow builds, validates, publishes to PyPI, and creates a GitHub Release
- [x] security policy and contribution templates
- [x] deterministic benchmark in CI
- [x] executable GitHub Actions dependencies pinned to immutable commit SHAs
- [x] Dependabot monitors GitHub Actions and Python development tooling weekly
- [x] Action summaries show lockfile locators for duplicate package instances
- [x] separate end-to-end workflow validates the CLI against full commit-pinned public lockfile transitions
- [x] CI validates wheel + sdist metadata/installability before release
- [x] release workflow rejects tag/package-version mismatches

## One-time external setup

Before tagging `v0.1.0`:

- [x] Create/claim the PyPI project **gatekeeper-trust-drift** through Trusted Publishing.
- [x] Configure the PyPI trusted publisher:
  - owner: `nalkaslassy`
  - repository: `gatekeeper`
  - workflow: `release.yml`
  - environment: `pypi`
- [ ] Add GitHub repository description:
  `Change-aware dependency security gate that detects trust drift before merge.`
- [ ] Add repository topics:
  `software-supply-chain`, `supply-chain-security`, `dependency-security`,
  `trust-drift`, `devsecops`, `npm`, `security`, `sarif`, `sbom`,
  `cyclonedx`, `github-actions`.
- [ ] Optional: enable GitHub Discussions if Issues are insufficient.
- [ ] Enable GitHub private vulnerability reporting if available.

## Release

- [x] Confirm `main` CI is green.
- [x] Confirm README install command uses `gatekeeper-trust-drift`.
- [x] Confirm the PyPI project is owned/published as `gatekeeper-trust-drift`.
- [x] Tag `v0.1.0`.
- [x] Verify PyPI installation in a clean environment.
- [x] Verify `nalkaslassy/gatekeeper@v0.1.0` in a public GitHub Actions smoke workflow.

## Adoption evidence

After launch, prioritize evidence over feature count:

- [ ] 10 external installs/users
- [ ] first independent issue or PR
- [ ] first public repository using the Action
- [x] 25 benign benchmark transitions (2 compact public lockfile transitions + 23 package-level public release pairs)
- [x] 10 historical incident reconstructions (including a retained documented miss)
- [x] publish a technical case study with both detections and misses (`docs/case-study-v0.1-evaluation.md`)


## Next early-adopter outreach (Reddit, HN, developer communities)

The initial release checklist above records historical v0.1.0 work. The
following is a bounded go/no-go checklist for inviting early adopters to the
next release. It is not a claim of enterprise readiness.

- [x] v0.1.2 stabilization candidate passed CI; offline performance measured
  on synthetic graphs up to 10,000 packages.
- [x] Fifteen external release pairs evaluated; retain unfavorable observations and
  interpretation limits. Final coverage checks include 14 comparisons and one
  independently confirmed metadata rejection, not 15 successful comparisons.
- [x] Integrity algorithm reporting corrected in development; gate decisions
  remain conservative.
- [x] Finish and validate the targeted npm finding context improvement (PR #45).
- [x] Validate the self-contained offline demo in source CI (PR #46).
- [x] Offline coverage and registry-origin hardening validated on the PR branch (#48).
- [x] Online inspection constraints, lockfile integrity verification and Windows/macOS
  isolated wheel demonstrations validated on the PR branch (#49).
- [x] Verify all changes together on the exact final release commit ([CI](https://github.com/nalkaslassy/gatekeeper/actions/runs/48653339015)).
- [x] Verify the demo against the final published package in a clean environment ([release run](https://github.com/nalkaslassy/gatekeeper/actions/runs/48660327142)).
- [x] Consolidate the intended launch release notes and synchronize the package,
  Action and examples. Final release commit verification remains separate.
- [x] Publish v0.1.2 and verify public PyPI installation, Action behavior and
  PASS/BLOCK smoke tests ([release run](https://github.com/nalkaslassy/gatekeeper/actions/runs/48660327142)).
- [x] Verify the published Action in actual maintainer-controlled PRs, including
  baseline replacement resistance ([acceptance evidence](release-acceptance-v0.1.2.md)).
  Branch-protection settings and independent customer adoption were not verified.
- [ ] Verify repository description, topics and private reporting route;
  optional Discussions should not block outreach if Issues support feedback.
- [ ] Prepare a concise, factual post with the working demo, limitations,
  disclosed maintainer relationship and specific feedback request.
- [ ] Check each community's current rules before posting; ask for feedback,
  not upvotes, and avoid repetitive or unsolicited promotion.

Proceed with early-adopter outreach after these product/communication gates
are satisfied. Five independent reviewers, 25 full-lockfile evaluations,
20 historical reconstructions and competitor comparisons are longer-term
evaluation goals, not prerequisites for soliciting feedback. Do not imply
that completed CI jobs are independent users or that reconstructed incidents
establish a population detection rate. Do not claim unimplemented pnpm/Yarn
trust adapters or general AI-supply-chain coverage. Log genuine feedback and
installation failures; do not create synthetic adoption evidence.
