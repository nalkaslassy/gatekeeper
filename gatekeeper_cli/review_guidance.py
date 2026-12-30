"""Developer-facing guidance. Advice never changes the detector's decisions."""

from __future__ import annotations

_GUIDANCE = {
    "integrity-algorithm-changed-same-version": (
        "Verify both recorded digests against the same trusted artifact; "
        "check whether the lockfile tooling intentionally migrated algorithms."
    ),
    "integrity-changed-same-version": (
        "Compare the recorded digests with a previously trusted artifact and confirm "
        "the package identity. Do not accept a rewritten lockfile as proof."
    ),
    "integrity-removed-same-version": (
        "Investigate why integrity metadata disappeared; verify the trusted artifact "
        "or restore the expected lockfile entry."
    ),
    "integrity-removed-on-upgrade": (
        "Confirm that the new source provides verifiable integrity; investigate the "
        "lockfile generator and restore missing metadata before accepting."
    ),
    "integrity-unrecognized-on-upgrade": (
        "Check the lockfile generator and validate the replacement integrity format "
        "against a trusted artifact."
    ),
    "integrity-algorithm-weakened-on-upgrade": (
        "Confirm the reason for the downgrade; retain a supported strong digest "
        "verified against a trusted artifact."
    ),
    "source-kind-changed": (
        "Verify the new source, its ownership and the intended dependency reference. "
        "Check that the registry or repository is approved."
    ),
    "source-changed-same-version": (
        "Compare old and new provenance and lockfile locators, including bundle "
        "membership. Independently verify artifact identity where possible."
    ),
    "source-origin-changed": (
        "Confirm the new download origin is expected and approved; verify its "
        "artifact against trusted integrity metadata."
    ),
    "install-script-added": (
        "Review the candidate package's lifecycle script and referenced files "
        "statically before allowing install-time execution."
    ),
    "install-script-state-newly-visible": (
        "Check the old lockfile format and both package manifests. Determine whether "
        "the execution is new or merely newly recorded."
    ),
    "install-script-visibility-lost": (
        "Confirm why lifecycle metadata disappeared; use a supported lockfile "
        "format and review the package manifest."
    ),
    "external-dependency-edge-added": (
        "Inspect the changed dependency specification and confirm the external "
        "origin is approved and the referenced artifact is verifiable."
    ),
    "required-dependency-added": (
        "Check the upstream release notes and added dependency names. Review the "
        "new packages' source and install behavior, including CI-only dependencies."
    ),
    "package-dependency-expansion": (
        "Inspect the package's dependency additions and upstream release notes; "
        "confirm the expanded dependency tree is expected."
    ),
    "new-direct-nonregistry-source": (
        "Confirm the direct source is intentionally approved and pinned to a "
        "reviewed immutable artifact or revision."
    ),
    "new-package-with-install-script": (
        "Review the package's lifecycle script and referenced files before "
        "allowing the new dependency to execute during installation."
    ),
    "dependency-graph-expansion": (
        "Review which direct upgrades caused the graph growth and prioritize "
        "unexpected newly introduced packages."
    ),
    "content-native-binary-added": (
        "Verify the native artifact's provenance and expected purpose; do not "
        "execute it as part of the review."
    ),
    "content-code-growth": (
        "Compare published source and release notes to explain the increase in "
        "code footprint before accepting."
    ),
    "content-pattern-new-file": (
        "Review the reported files for an expected refactor versus expanded "
        "behavior; a static match alone does not establish maliciousness."
    ),
}


def next_step(event: dict) -> str:
    rule = event.get("rule", "")
    if rule in _GUIDANCE:
        return _GUIDANCE[rule]
    if isinstance(rule, str) and rule.startswith("content-"):
        return (
            "Inspect the changed package files statically and verify whether the "
            "new capability is needed. A pattern is not proof of maliciousness."
        )
    return "Inspect the underlying dependency change and verify the evidence before accepting it."


def severity_counts(events: list[dict]) -> dict[str, int]:
    counts = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
    for event in events:
        severity = event.get("severity")
        if severity in counts:
            counts[severity] += 1
    return counts
