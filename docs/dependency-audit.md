# Resolved dependency audit

The separate networked dependency audit resolves a published Gatekeeper release
daily and on demand. It does not change the offline review engine or install
the target package and its dependencies.

- Runtime and combined analyzer/development profiles are resolved separately
  for Python 3.10, 3.12 and 3.15 on Linux.
- Resolution uses public PyPI, wheel-only candidates and pip's dry-run report.
  Exact resolved versions are audited by pip-audit using both OSV and PyPI.
- A separate Python 3.12 environment runs the pinned audit tool. The target
  packages are not imported or executed by the workflow.
- The workflow preserves the resolved version list and available JSON results
  for 30 days. Findings and incomplete checks must not be interpreted as PASS.
  No vulnerability IDs are ignored and no automatic fix is attempted.

## Review procedure

Inspect each matrix job and its artifacts. Distinguish a complete report
containing advisories from a resolution, tooling or network failure. Deduplicate
advisories by their aliases and affected package/version. Assess whether the
affected functionality is reachable and document any mitigation separately
from an upstream fix. Do not disclose private vulnerability details publicly.

A clean result covers known advisories for the resolved versions at the time
of the check, not all possible installations. The combined extras profile
does not guarantee the same versions as every individually selected extra.
Other operating systems, source-only distributions, build-isolation tools,
and different Python versions are outside this workflow's resolution scope.
The audit tool and its dependencies are themselves a separate trust surface.

## Release maintenance

Update RELEASE_VERSION in the dependency audit workflow when preparing the
next release. Before relying on the results, verify that the selected release
is published and that all matrix jobs produced complete evidence. Keep this
networked workflow separate from deterministic core CI.
