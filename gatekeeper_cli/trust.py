"""Change-aware dependency trust snapshots and drift analysis.

Trust snapshots are static and deterministic aside from generated_at: they read
manifests/lockfiles only, execute no target code, and make no network requests.
A committed .gatekeeper-trust.json records the dependency posture a team
reviewed. Later scans compare the current posture and surface security-relevant
changes ("trust drift") rather than treating every version bump as equally risky.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .trust_inputs import MAX_SNAPSHOT_BYTES, input_present, read_json
from .trust_adapters import ADAPTERS
from .trust_adapters.common import _http_origin

TRUST_FILENAME = ".gatekeeper-trust.json"
TRUST_SCHEMA_VERSION = 1

def build_trust_snapshot(repo: Path, *, baseline: dict[str, Any] | None = None) -> dict[str, Any]:
    if baseline is not None and not input_present(repo / "package-lock.json"):
        if any(isinstance(p, dict) and p.get("ecosystem") == "npm" for p in baseline.get("packages", [])):
            raise ValueError("Previously reviewed npm lockfile is missing; review the removal before refreshing the baseline")
    packages = [package for adapter in ADAPTERS for package in adapter(repo)]
    packages.sort(
        key=lambda p: (
            p["ecosystem"], p["name"], str(p.get("locator") or ""), p["version"]
        )
    )
    direct_count = sum(1 for p in packages if p["direct"])
    return {
        "schema_version": TRUST_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "package_count": len(packages),
            "direct_count": direct_count,
            "transitive_count": len(packages) - direct_count,
        },
        "packages": packages,
    }


def write_trust_snapshot(
    repo: Path,
    snapshot: dict[str, Any] | None = None,
    *,
    output: Path | None = None,
) -> Path:
    """Use the same bounded, non-symlink, atomic writer for every output path."""
    path = output if output is not None else repo / TRUST_FILENAME
    doc = snapshot if snapshot is not None else build_trust_snapshot(repo)
    rendered = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    if len(rendered) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Generated trust snapshot exceeds size limit")
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        mode = None
    if mode is not None and not stat.S_ISREG(mode):
        raise ValueError("Refusing to replace a nonregular or symlinked trust snapshot")
    # A failed write must leave an existing trusted baseline intact. Replace
    # the directory entry, not the contents of any symlink or hardlink target.
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=path.parent, prefix=".gatekeeper-snapshot-", delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
        if mode is not None:
            temporary.chmod(stat.S_IMODE(mode) & 0o777)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return path


def load_trust_snapshot(path: Path) -> dict[str, Any]:
    try:
        doc = read_json(path, MAX_SNAPSHOT_BYTES)
    except (ValueError, OSError, RecursionError) as exc:
        raise ValueError(f"Invalid trust snapshot {path}: could not read JSON: {exc}") from exc
    if (not isinstance(doc, dict) or type(doc.get("schema_version")) is not int
            or doc["schema_version"] != TRUST_SCHEMA_VERSION):
        raise ValueError(
            f"Unsupported trust snapshot schema in {path}; "
            f"expected schema_version={TRUST_SCHEMA_VERSION}"
        )
    if not isinstance(doc.get("packages"), list):
        raise ValueError(f"Invalid trust snapshot {path}: packages must be a list")
    _validate_baseline_packages(doc["packages"], path)
    if "summary" in doc:
        summary = doc["summary"]
        direct_count = sum(p["direct"] for p in doc["packages"])
        expected = {
            "package_count": len(doc["packages"]),
            "direct_count": direct_count,
            "transitive_count": len(doc["packages"]) - direct_count,
        }
        if not isinstance(summary, dict) or any(
            key in summary and (type(summary[key]) is not int or summary[key] != value)
            for key, value in expected.items()
        ):
            raise ValueError(f"Invalid trust snapshot {path}: inconsistent summary")
    return doc


def _validate_baseline_packages(packages: list, path: Path) -> None:
    """Reject corrupt persisted records; keep optional legacy fields readable."""
    seen: set[tuple[str, str]] = set()
    for index, package in enumerate(packages):
        def invalid(field: str) -> ValueError:
            return ValueError(f"Invalid trust snapshot {path}: package {index} has invalid {field}")

        if not isinstance(package, dict):
            raise invalid("record")
        for field in ("ecosystem", "name", "version", "source_kind"):
            value = package.get(field)
            if not isinstance(value, str) or not value.strip():
                raise invalid(field)
        if package["ecosystem"] not in {"npm", "pypi"}:
            raise invalid("ecosystem")
        if type(package.get("direct")) is not bool:
            raise invalid("direct")
        for field in ("locator", "source", "integrity"):
            value = package.get(field)
            if value is not None and not isinstance(value, str):
                raise invalid(field)
        locator = package.get("locator")
        if locator is not None:
            key = (package["ecosystem"], locator)
            if not locator.strip() or key in seen:
                raise invalid("locator (empty or duplicate)")
            seen.add(key)
        for field in ("install_script", "dev_only", "in_bundle"):
            value = package.get(field)
            if value is not None and type(value) is not bool:
                raise invalid(field)
        value = package.get("dependency_count")
        if value is not None and (type(value) is not int or value < 0):
            raise invalid("dependency_count")
        required = package.get("required_dependencies")
        if required is not None and (
            not isinstance(required, list) or any(not isinstance(n, str) for n in required)
        ):
            raise invalid("required_dependencies")
        edges = package.get("external_edge_origins")
        if "external_edge_origins" in package and (
            not isinstance(edges, dict) or any(
                not isinstance(origins, list) or any(not isinstance(o, str) for o in origins)
                for origins in edges.values()
            )
        ):
            raise invalid("external_edge_origins")


def _groups(
    snapshot: dict[str, Any],
) -> dict[tuple[str, str], list[dict[str, Any]]]:
    out: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for package in snapshot.get("packages", []):
        if not isinstance(package, dict):
            continue
        ecosystem = package.get("ecosystem")
        name = package.get("name")
        if ecosystem and name:
            out.setdefault((str(ecosystem), str(name)), []).append(package)
    for packages in out.values():
        packages.sort(
            key=lambda p: (
                str(p.get("locator") or ""),
                str(p.get("version") or ""),
                str(p.get("source") or ""),
            )
        )
    return out


def _same_package_fingerprint(package: dict[str, Any]) -> tuple[Any, ...]:
    return (
        package.get("version"),
        package.get("source_kind"),
        package.get("source"),
        package.get("integrity"),
        package.get("direct"),
    )


def _match_group(
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
) -> tuple[
    list[tuple[dict[str, Any], dict[str, Any]]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    """Match duplicate package instances without collapsing them by name.

    Prefer exact lockfile locators, then unchanged package fingerprints. A
    single remaining before/after instance is paired for normal version bumps.
    Ambiguous leftovers are reported as removed/added instead of guessing.
    """
    # Index positions rather than repeatedly searching and removing dictionaries.
    # Insertion order preserves the previous deterministic traversal order.
    old = dict(enumerate(before))
    new = dict(enumerate(after))
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []

    new_by_locator = {
        str(pkg["locator"]): index
        for index, pkg in new.items()
        if pkg.get("locator") is not None
    }
    for index, pkg in list(old.items()):
        locator = pkg.get("locator")
        if locator is None:
            continue
        match = new_by_locator.get(str(locator))
        if match is not None and match in new:
            pairs.append((old.pop(index), new.pop(match)))

    # Index remaining fingerprints once, then consume unique candidates.
    # Malformed, unhashable fingerprint fields are invalid snapshot data.
    by_fingerprint: dict[tuple[Any, ...], set[int]] = {}
    try:
        for index, pkg in new.items():
            by_fingerprint.setdefault(_same_package_fingerprint(pkg), set()).add(index)
        for index, pkg in list(old.items()):
            matches = by_fingerprint.get(_same_package_fingerprint(pkg))
            if matches is not None and len(matches) == 1:
                match = matches.pop()
                pairs.append((old.pop(index), new.pop(match)))
    except TypeError as exc:
        raise ValueError("Invalid trust snapshot package fingerprint") from exc

    if len(old) == 1 and len(new) == 1:
        pairs.append((old.popitem()[1], new.popitem()[1]))

    return pairs, list(old.values()), list(new.values())


def _new_external_edges(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    old = before.get("external_edge_origins")
    new = after.get("external_edge_origins")
    if not isinstance(old, dict) or not isinstance(new, dict):
        return []  # Older baselines did not record edge origins.
    return sorted(name for name, origins in new.items()
                  if isinstance(origins, list) and origins
                  and (not isinstance(old.get(name), list)
                       or any(origin not in old[name] for origin in origins)))


def _single_sri_algorithm(value: str) -> str | None:
    """Recognize a single, well-formed npm SRI digest conservatively."""
    sizes = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}
    algorithm, separator, encoded = value.partition("-")
    if not separator or algorithm not in sizes:
        return None
    try:
        digest = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(digest) != sizes[algorithm]:
        return None
    return algorithm


_SRI_STRENGTHS = {"sha1": 1, "sha256": 2, "sha384": 3, "sha512": 4}


def _strongest_sri_algorithm(value: str) -> str | None:
    """Return the strongest advertised supported algorithm if it has a valid digest.

    Do not fall back to weaker data when the strongest recognized token is malformed.
    This checks recorded syntax and strength, not whether the artifact matches.
    """
    tokens = value.split()
    advertised = {token.partition("-")[0] for token in tokens} & _SRI_STRENGTHS.keys()
    if not advertised:
        return None
    strongest = max(advertised, key=_SRI_STRENGTHS.__getitem__)
    return strongest if any(_single_sri_algorithm(token) == strongest for token in tokens) else None


def compare_trust_snapshots(
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> dict[str, Any]:
    old = _groups(baseline)
    new = _groups(current)
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    matched: list[
        tuple[tuple[str, str], dict[str, Any], dict[str, Any]]
    ] = []

    for key in sorted(old.keys() | new.keys()):
        pairs, old_unmatched, new_unmatched = _match_group(
            old.get(key, []), new.get(key, [])
        )
        matched.extend((key, before, after) for before, after in pairs)
        removed.extend(old_unmatched)
        added.extend(new_unmatched)

    changed: list[dict[str, Any]] = []
    risk_events: list[dict[str, Any]] = []

    for key, before, after in matched:
        fields: dict[str, dict[str, Any]] = {}
        for field in (
            "version", "source", "source_kind", "integrity",
            "install_script", "dependency_count", "required_dependencies", "direct",
        ):
            if before.get(field) != after.get(field):
                fields[field] = {"before": before.get(field), "after": after.get(field)}
        if key[0] == "npm":
            old_edges = before.get("external_edge_origins")
            new_edges = after.get("external_edge_origins")
            if isinstance(old_edges, dict) and isinstance(new_edges, dict) and old_edges != new_edges:
                fields["external_edge_origins"] = {"before": old_edges, "after": new_edges}
        if not fields:
            continue
        entry = {
            "ecosystem": key[0],
            "name": key[1],
            "locator": after.get("locator") or before.get("locator"),
            "before_locator": before.get("locator"),
            "after_locator": after.get("locator"),
            "before_version": before.get("version"),
            "after_version": after.get("version"),
            "before_source_kind": before.get("source_kind"),
            "after_source_kind": after.get("source_kind"),
            "before_integrity": before.get("integrity"),
            "after_integrity": after.get("integrity"),
            "changes": fields,
        }
        changed.append(entry)

        if (
            "integrity" in fields
            and before.get("version") == after.get("version")
            and before.get("integrity")
            and after.get("integrity")
        ):
            old_algorithm = _single_sri_algorithm(before["integrity"]) if key[0] == "npm" else None
            new_algorithm = _single_sri_algorithm(after["integrity"]) if key[0] == "npm" else None
            if old_algorithm and new_algorithm and old_algorithm != new_algorithm:
                # Different hash algorithms cannot establish byte equality or
                # inequality offline. Never silently accept a migration.
                severity = "high" if _SRI_STRENGTHS[new_algorithm] > _SRI_STRENGTHS[old_algorithm] else "critical"
                risk_events.append(_event(
                    severity, "integrity-algorithm-changed-same-version", after,
                    f"Integrity algorithm changed from {old_algorithm} to {new_algorithm} "
                    "without a version change. Verify both recorded digests against "
                    "the same trusted artifact before approving; offline comparison "
                    "cannot establish whether the bytes changed.",
                ))
            else:
                risk_events.append(_event(
                    "critical", "integrity-changed-same-version", after,
                    "Recorded integrity changed without a version change. "
                    "Verify the recorded digests and trusted artifact before approving; "
                    "offline comparison does not verify package contents.",
                ))
        elif (
            "integrity" in fields
            and before.get("version") == after.get("version")
            and before.get("integrity")
            and not after.get("integrity")
        ):
            risk_events.append(_event(
                "critical", "integrity-removed-same-version", after,
                "Integrity verification data disappeared without a version change.",
            ))
        elif (
            key[0] == "npm" and "integrity" in fields
            and before.get("integrity") and not after.get("integrity")
            and after.get("source_kind") in {"registry", "url"}
        ):
            risk_events.append(_event(
                "high", "integrity-removed-on-upgrade", after,
                "Integrity verification data disappeared during a version change.",
            ))
        elif (
            key[0] == "npm" and "integrity" in fields
            and before.get("version") != after.get("version")
            and before.get("integrity") and after.get("integrity")
            and after.get("source_kind") in {"registry", "url"}
        ):
            old_algorithm = _strongest_sri_algorithm(before["integrity"])
            new_algorithm = _strongest_sri_algorithm(after["integrity"])
            if old_algorithm and new_algorithm is None:
                risk_events.append(_event(
                    "high", "integrity-unrecognized-on-upgrade", after,
                    "Previously recognizable integrity data became unrecognized or malformed during a version change.",
                ))
            elif old_algorithm and new_algorithm and _SRI_STRENGTHS[new_algorithm] < _SRI_STRENGTHS[old_algorithm]:
                risk_events.append(_event(
                    "high", "integrity-algorithm-weakened-on-upgrade", after,
                    f"Recorded integrity algorithm weakened from {old_algorithm} to {new_algorithm} during a version change.",
                ))
        if "source_kind" in fields:
            risk_events.append(_event(
                "high", "source-kind-changed", after,
                f"Package source changed from {before.get('source_kind')} "
                f"to {after.get('source_kind')}.",
            ))
        elif (
            "source" in fields
            and before.get("version") == after.get("version")
        ):
            message = (
                "Package source changed without a version change "
                f"({before.get('source')!r} -> {after.get('source')!r})."
            )
            if (key[0] == "npm" and before.get("in_bundle") is True
                    and after.get("in_bundle") is False):
                message += " Previously bundled; now recorded as separately resolved."
            if before.get("locator") and after.get("locator") and before["locator"] != after["locator"]:
                message += (
                    f" Locator changed ({before['locator']!r} -> {after['locator']!r}); "
                    "matched by package identity, not proof of identical bytes."
                )
            risk_events.append(_event("high", "source-changed-same-version", after, message))
        elif key[0] == "npm" and "source" in fields:
            old_origin = _http_origin(before.get("source"))
            new_origin = _http_origin(after.get("source"))
            if old_origin and new_origin and old_origin != new_origin:
                risk_events.append(_event(
                    "high", "source-origin-changed", after,
                    "Package download origin changed during a version change.",
                ))
        if before.get("install_script") is False and after.get("install_script") is True:
            risk_events.append(_event(
                "high", "install-script-added", after,
                "A lifecycle install script appeared in a dependency that previously "
                "did not require install-time code execution.",
            ))

        elif key[0] == "npm" and before.get("install_script") is None and after.get("install_script") is True:
            risk_events.append(_event(
                "medium", "install-script-state-newly-visible", after,
                "An install script is recorded, but the trusted lockfile did not record lifecycle state. "
                "This is not proof of a newly added script; review the now-visible execution risk.",
            ))
        elif key[0] == "npm" and type(before.get("install_script")) is bool and after.get("install_script") is None:
            risk_events.append(_event(
                "medium", "install-script-visibility-lost", after,
                "The candidate lockfile no longer records lifecycle script state. Review the loss of coverage.",
            ))

        if key[0] == "npm":
            edges = _new_external_edges(before, after)
            if edges:
                risk_events.append(_event(
                    "high", "external-dependency-edge-added", after,
                    "Dependency declares a new external HTTP(S) origin: " + ", ".join(edges[:5]),
                ))

        before_required = before.get("required_dependencies")
        after_required = after.get("required_dependencies")
        if isinstance(before_required, list) and isinstance(after_required, list):
            added_required = sorted(set(after_required) - set(before_required))
            if added_required:
                # Direct-package graph changes deserve human review. The same
                # edge churn is common in transitive tooling upgrades, so keep
                # it visible without turning routine dependency movement into
                # review fatigue.
                edge_severity = "medium" if after.get("direct") else "info"
                risk_events.append(_event(
                    edge_severity, "required-dependency-added", after,
                    "Package added required dependency edge(s): "
                    + ", ".join(added_required[:5])
                    + (" ..." if len(added_required) > 5 else ""),
                ))

        old_count = before.get("dependency_count")
        new_count = after.get("dependency_count")
        if isinstance(old_count, int) and isinstance(new_count, int):
            delta = new_count - old_count
            if delta >= 20:
                risk_events.append(_event(
                    "high" if delta >= 50 else "medium",
                    "package-dependency-expansion", after,
                    f"Package dependency metadata expanded by {delta} entries "
                    f"({old_count} -> {new_count}).",
                ))

    for package in added:
        if package.get("ecosystem") == "npm":
            edges = _new_external_edges({"external_edge_origins": {}}, package)
            if edges:
                risk_events.append(_event(
                    "high", "external-dependency-edge-added", package,
                    "New dependency declares an external HTTP(S) origin: " + ", ".join(edges[:5]),
                ))
        if package.get("direct") and package.get("source_kind") in {"git", "url", "other"}:
            risk_events.append(_event(
                "high", "new-direct-nonregistry-source", package,
                f"New direct dependency comes from a {package.get('source_kind')} "
                "source instead of the package registry.",
            ))
        if package.get("install_script") is True:
            risk_events.append(_event(
                "medium", "new-package-with-install-script", package,
                "New dependency executes lifecycle code during installation.",
            ))

    # Package records, not caller-provided summary counts, are authoritative.
    old_total = len(baseline.get("packages", []))
    new_total = len(current.get("packages", []))
    total_delta = new_total - old_total
    if total_delta >= 20:
        risk_events.append({
            "severity": "high" if total_delta >= 50 else "medium",
            "rule": "dependency-graph-expansion",
            "ecosystem": None,
            "package": None,
            "version": None,
            "message": f"Overall resolved dependency graph grew by {total_delta} "
                       f"packages ({old_total} -> {new_total}).",
        })

    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    risk_events.sort(
        key=lambda event: (
            -severity_order.get(event["severity"], 0),
            event.get("ecosystem") or "",
            event.get("package") or "",
            event["rule"],
        )
    )

    return {
        "baseline_generated_at": baseline.get("generated_at"),
        "current_generated_at": current.get("generated_at"),
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "risk_events": len(risk_events),
            "package_count_before": old_total,
            "package_count_after": new_total,
        },
        "added": added,
        "removed": removed,
        "changed": changed,
        "risk_events": risk_events,
    }


def _event(
    severity: str,
    rule: str,
    package: dict[str, Any],
    message: str,
) -> dict[str, Any]:
    event = {
        "severity": severity,
        "rule": rule,
        "ecosystem": package.get("ecosystem"),
        "package": package.get("name"),
        "locator": package.get("locator"),
        "version": package.get("version"),
        "message": message,
    }
    if package.get("ecosystem") == "npm":
        for field in ("dev_only", "in_bundle"):
            if type(package.get(field)) is bool:
                event[field] = package[field]
        if package.get("dev_only") is True:
            event["message"] += " Lockfile marks this dependency development-only; it may still execute in CI."
        if package.get("in_bundle") is True:
            event["message"] += " Lockfile marks this dependency as bundled."
    return event


def compare_repo_to_baseline(repo: Path) -> dict[str, Any] | None:
    path = repo / TRUST_FILENAME
    if not path.exists():
        return None
    baseline = load_trust_snapshot(path)
    current = build_trust_snapshot(repo, baseline=baseline)
    return compare_trust_snapshots(baseline, current)
