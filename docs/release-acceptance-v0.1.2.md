# Published v0.1.2 acceptance evidence

Date: 2026-12-11. Release commit: `7563e041f0c3f246f3e80934cd31854699c63a5e`.

This is maintainer-controlled acceptance testing, not independent adoption,
a penetration test, or a production security certification.

## Release and platform evidence

- [Final CI](https://github.com/nalkaslassy/gatekeeper/actions/runs/48653339015):
  341 tests, Python 3.10/3.12/3.15, isolated Linux wheel/sdist demos and
  Windows/macOS wheel smoke tests.
- [Release workflow](https://github.com/nalkaslassy/gatekeeper/actions/runs/48660327142):
  public PyPI install, tagged Action, and expected PASS/BLOCK demonstrations.
- [Release artifacts](https://github.com/nalkaslassy/gatekeeper/releases/tag/v0.1.2).

## Actual pull-request events

An isolated base branch, `acceptance/v0.1.2`, at commit
`85acd5a20f8902d644c8c526b58a50cfae8e800c` contains a synthetic npm fixture and
a dedicated pull_request workflow. Each run installed the public package,
regenerated the trusted base snapshot from the event base commit and checked
all fields except its generation timestamp against the committed fixture.
Then it invoked `nalkaslassy/gatekeeper@v0.1.2` with the nested project path.
No target package was downloaded, installed, or executed.

| Case | Actual decision | Action outcome | Assertion | Evidence |
|---|---|---|---|---|
| Ordinary version upgrade | PASS | Success | Passed | [PR 51](https://github.com/nalkaslassy/gatekeeper/pull/51), [run](https://github.com/nalkaslassy/gatekeeper/actions/runs/48786662538) |
| New lifecycle-script metadata | BLOCK | Failure (exit 1) | Passed | [PR 52](https://github.com/nalkaslassy/gatekeeper/pull/52), [run](https://github.com/nalkaslassy/gatekeeper/actions/runs/48786679050) |
| Same change plus candidate snapshot rewritten to approve it | BLOCK | Failure (exit 1) | Passed | [PR 53](https://github.com/nalkaslassy/gatekeeper/pull/53), [run](https://github.com/nalkaslassy/gatekeeper/actions/runs/48786698631) |

All three jobs confirmed that the published CLI reproduced the trusted fixture.
All three emitted ACCEPTANCE_RESULT with content_checks=0. The two BLOCK
cases asserted the install-script-added rule and deliberately retained failed
job status; their evidence assertions passed and the JSON reports were uploaded.
The test branches are not release code and must not be merged.

The Action's failure is the expected input to GitHub required status checks.
We did not configure or verify branch protection, test administrator bypass,
or test in a separate independently owned repository. The fixture uses
synthetic integrity strings, not genuine tarball digests. This is proof of
the exercised workflow, not proof that all dangerous dependency changes
will be detected.

## Remaining operational checks

Repository owner: verify private reporting, review repository security alerts,
protect workflows and baselines, and configure required checks for your use.
An independent developer should follow the README and give feedback; see
[independent evaluation](independent-evaluation.md). No external reviewer
or integration is claimed by this evidence.
