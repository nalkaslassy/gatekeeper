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

Scheduled and PR-triggered audits select the latest stable GitHub release,
not the version in the working tree. Manual runs may request a specific stable
published tag. Selection verifies the release exists and is neither draft nor
prerelease. The release workflow separately invokes the audit after publication
and public smoke checks, explicitly requesting its own tag. A requested version
that cannot be resolved on PyPI fails; it never silently falls back.
Artifacts identify the resolved version and each matrix profile.
The PR audit describes the currently published release, not the candidate
distribution; candidate wheel/sdist checks remain in core CI. Review all
post-publication audit profiles before recommending a new release.

## Separately tracked advisory — reviewed 2026-12-23

CVE-2026-142207 affects upstream PyYAML through 6.0.4 (medium severity,
CVSS 4.0 6.9). The OSV record currently maps the affected project to a Git
repository, not a PyPI ecosystem package. The successful package-query audit
run 48978012747 resolved PyYAML 6.0.4 on Python 3.12 yet reported zero findings
from both services. Package-query success therefore must not be interpreted as
absence of this known advisory.

Gatekeeper 0.1.2 uses application-level bounded YAML loading. This is a
mitigation, not an upstream dependency fix. PyYAML 6.0.5 was released on
2026-12-15; its upstream release notes explicitly identify the fix for
CVE-2026-142207. On 2026-12-23 the published 0.1.2 runtime audit for Python
3.12 resolved PyYAML 6.0.5, but 0.1.2 still permits older installations.
Gatekeeper 0.1.3 raises the runtime minimum to 6.0.5 and retains its independent
parser limits. The audit always records the resolved version in
tracked-advisories.json and warns when below the verified fixed version,
even if package-query reports have no findings. Versions at or above 6.0.5
are outside the known affected range for this specific advisory, not a
guarantee against other vulnerabilities.

Evidence:
- https://osv.dev/vulnerability/CVE-2026-142207
- https://pypi.org/project/PyYAML/
- https://github.com/yaml/pyyaml/releases/tag/6.0.5
- https://github.com/nalkaslassy/gatekeeper/actions/runs/51320501556
- https://github.com/nalkaslassy/gatekeeper/actions/runs/48978012747

Review upstream changes before upgrading or closing this advisory. Do not
report an application-level exploit or full remediation without evidence.
