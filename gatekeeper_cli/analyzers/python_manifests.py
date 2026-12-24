"""Shared parsing for Python dependency manifests beyond requirements.txt:
pyproject.toml's [project.dependencies], poetry.lock, and uv.lock.

Python 3.11+ uses the standard-library tomllib module. Python 3.10 uses
the small conditional tomli backport so manifest and lockfile coverage is
consistent across every Python version Gatekeeper supports.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..trust_inputs import MAX_LOCKFILE_BYTES, MAX_MANIFEST_BYTES, input_present, read_bounded

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib

_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalize_pypi_name(name: str) -> str:
    """PEP 503 normalization: lowercase, runs of -_. collapsed to a single -."""
    return re.sub(r"[-_.]+", "-", name.lower())


def pep508_name(spec: str) -> str:
    """Extract the bare package name from a PEP 508 dependency string like
    "typer[all]>=0.12; python_version >= '3.10'"."""
    m = _PEP508_NAME_RE.match(spec)
    return m.group(1) if m else spec.strip()


def requirement_line_name(line: str) -> str:
    """Extract the bare package name from a requirements.txt line."""
    m = _REQ_NAME_RE.match(line)
    return m.group(1) if m else line.strip()


def _load_toml(path: Path, *, strict: bool = False) -> dict:
    if not input_present(path):
        return {}
    try:
        if strict:
            limit = MAX_MANIFEST_BYTES if path.name == "pyproject.toml" else MAX_LOCKFILE_BYTES
            return tomllib.loads(read_bounded(path, limit).decode("utf-8"))
        with path.open("rb") as f:
            return tomllib.load(f)
    except (ValueError, OSError, RecursionError) as exc:
        if strict:
            raise ValueError(f"Invalid Python dependency metadata: {path.name}: {exc}") from exc
        return {}


def parse_pyproject_dependencies(repo: Path, *, strict: bool = False) -> list[str]:
    """Return raw PEP 508 dependency strings from [project.dependencies]."""
    data = _load_toml(repo / "pyproject.toml", strict=strict)
    project = data.get("project", {})
    if strict and not isinstance(project, dict):
        raise ValueError("Invalid Python dependency metadata: project must be a table")
    deps = (project or {}).get("dependencies")
    if strict and deps is not None and (not isinstance(deps, list) or any(not isinstance(d, str) or not d.strip() for d in deps)):
        raise ValueError("Invalid Python dependency metadata: project.dependencies must contain strings")
    return list(deps) if isinstance(deps, list) else []


def _parse_lock_packages(path: Path, *, strict: bool = False) -> dict[str, str]:
    """poetry.lock and uv.lock share the same top-level shape for this
    purpose: a TOML array of tables under `package`, each with `name` and
    `version`. Returns normalized-name -> resolved version."""
    data = _load_toml(path, strict=strict)
    out: dict[str, str] = {}
    packages = data.get("package", [])
    if strict and not isinstance(packages, list):
        raise ValueError(f"Invalid Python dependency metadata: {path.name}: package must be an array")
    for pkg in packages or []:
        if not isinstance(pkg, dict):
            if strict:
                raise ValueError(f"Invalid Python dependency metadata: {path.name}: package must be a table")
            continue
        name, version = pkg.get("name"), pkg.get("version")
        if strict and (not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip()):
            raise ValueError(f"Invalid Python dependency metadata: {path.name}: missing name or version")
        if name and version:
            normalized = normalize_pypi_name(name)
            if strict and normalized in out and out[normalized] != version:
                raise ValueError(f"Ambiguous Python dependency versions in {path.name}: {normalized}")
            out[normalized] = version
    return out


def resolved_versions(repo: Path, *, strict: bool = False) -> dict[str, str]:
    """Merge poetry.lock and uv.lock resolved versions (normalized name ->
    version). If both exist, uv.lock wins on conflict — it's the more
    recently-introduced tool and the one more likely to be the actively
    used one when both files are present. Strict trust review rejects conflicting
    versions instead of guessing which recorded environment is active."""
    merged = _parse_lock_packages(repo / "poetry.lock", strict=strict)
    uv = _parse_lock_packages(repo / "uv.lock", strict=strict)
    if strict and any(merged[name] != version for name, version in uv.items() if name in merged):
        raise ValueError("Conflicting Python dependency versions between poetry.lock and uv.lock")
    merged.update(uv)
    return merged
