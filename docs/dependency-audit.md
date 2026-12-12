# Resolved dependency audit

The separate networked dependency audit resolves a published Gatekeeper release
daily and on demand. It does not change the offline review engine or install
the target package and its dependencies.

- Runtime, analyzer-only (the published Action's extra), and combined
  analyzer/development profiles are resolved separately for Python 3.10,
  3.12 and 3.15 on Linux. This is nine profiles and 18 advisory queries.
- Resolution uses public PyPI, wheel-only candidates and pip's dry-run report.
  Exact resolved versions are audited by pip-audit using both OSV and PyPI.
- An isolated Python 3.12 virtual environment runs the pinned audit tool.
  Target packages are not installed, imported or executed by the workflow.
- The workflow preserves the original pip resolution report (including available
  artifact hashes, URLs and environment metadata), exact version list, and
  available JSON advisory results for 30 days. Both reports must cover exactly
  the resolved distributions, with no skipped, missing or duplicate entries.
  Findings and incomplete checks fail the job; no vulnerability IDs are ignored
  and no automatic fix is attempted. Networked PR validation is limited to
  same-repository branches; the daily and manual audit run independently of CI.

## Review procedure

Inspect each matrix job and its artifacts. Distinguish a complete report
containing advisories from a resolution, tooling or network failure. Deduplicate
advisories by their aliases and affected package/version. Assess whether the
affected functionality is reachable and document any mitigation separately
from an upstream fix. Do not disclose private vulnerability details publicly.

A clean result covers known advisories for the resolved versions at the time
of the check, not all possible installations. The combined extras profile
does not guarantee the same versions as the dev-only extra (not audited).
Other operating systems, source-only distributions, build-isolation tools,
and different Python versions are outside this workflow's resolution scope.
The audit tool and its dependencies are themselves a separate trust surface.

## Release maintenance

Update RELEASE_VERSION in the dependency audit workflow when preparing the
next release; deterministic metadata tests require it to match pyproject.toml
and the Action default. A new version not yet published will fail resolution,
not fall back to an older version. Before relying on results, verify that the
selected release is published and all matrix jobs produced complete evidence.
Keep this networked workflow separate from deterministic core CI.
