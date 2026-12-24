"""Python pinned dependency adapter; not a complete environment resolver."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import re

from ..analyzers.python_manifests import (
    normalize_pypi_name,
    parse_pyproject_dependencies,
    pep508_name,
    resolved_versions,
)
from .common import _source_kind
from ..trust_inputs import MAX_MANIFEST_BYTES, input_present, read_bounded

# Conservative lexical matching of simple exact pins (including extras).
# Compound specifiers and ranges are not represented as resolved versions.
_NAME_AND_EXTRAS = r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]\r\n]+\])?"
_REQ_PIN_RE = re.compile(r"^\s*" + _NAME_AND_EXTRAS + r"\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*(?=$|;|--hash=|\\$)")
_REQ_DIRECT_RE = re.compile(r"^\s*" + _NAME_AND_EXTRAS + r"\s*@\s*(\S+)")


def _requirements_lines(repo: Path) -> list[str]:
    req = repo / "requirements.txt"
    if not input_present(req):
        return []
    try:
        lines = read_bounded(req, MAX_MANIFEST_BYTES).decode("utf-8").splitlines()
    except (OSError, ValueError) as exc:
        raise ValueError(f"Invalid Python requirements.txt: {exc}") from exc
    cleaned = [re.split(r"^#|\s+#", raw, maxsplit=1)[0].strip() for raw in lines]
    out = []
    for line in cleaned:
        if not line or line == "--require-hashes" or line.startswith("--hash="):
            continue
        if line.startswith("-"):
            raise ValueError("Unsupported Python requirements directive; review included files and installer options separately")
        # pip accepts bare archive URLs, VCS references and local paths, but
        # this adapter requires a named reference plus a resolved version.
        if (re.match(r"(?i)^(?:[a-z][a-z0-9+.-]*:|[/\\]|(?:\.{1,2}|~)[/\\])", line)
                or (not _REQ_DIRECT_RE.match(line) and re.search(r"(?i)\.(?:whl|zip|tar\.gz)(?:\s|$)", line))):
            raise ValueError("Unsupported Python bare dependency reference; use a named, resolved reference")
        out.append(line)
    return out


def snapshot(repo: Path) -> list[dict[str, Any]]:
    # Reuse a single bounded read of each manifest. A name-based mapping
    # cannot represent alternative environment versions: fail on conflicts.
    requirements = _requirements_lines(repo)
    specs = requirements + parse_pyproject_dependencies(repo, strict=True)
    versions = dict(resolved_versions(repo, strict=True))
    direct: set[str] = set()
    sources: dict[str, str] = {}
    for spec in specs:
        name = normalize_pypi_name(pep508_name(spec))
        direct.add(name)
        match = _REQ_PIN_RE.match(spec)
        if match:
            pin_name, version = normalize_pypi_name(match.group(1)), match.group(2)
            if pin_name in versions and versions[pin_name] != version:
                raise ValueError(f"Conflicting Python dependency versions: {pin_name}")
            versions[pin_name] = version
        reference = _REQ_DIRECT_RE.match(spec)
        if reference:
            source_name = normalize_pypi_name(reference.group(1))
            source = reference.group(2)
            if source_name in sources and sources[source_name] != source:
                raise ValueError(f"Conflicting Python direct references: {source_name}")
            sources[source_name] = source

    if any(name not in versions for name in sources):
        raise ValueError("Unresolved Python direct reference; a resolved version is required for trust review")

    out: list[dict[str, Any]] = []
    for name, version in versions.items():
        source = sources.get(name)
        out.append({
            "ecosystem": "pypi",
            "name": name,
            "locator": name,
            "version": str(version),
            "direct": name in direct,
            "source": source,
            "source_kind": _source_kind(source, "pypi"),
            "integrity": None,
            "install_script": None,
            "dependency_count": None,
            "required_dependencies": None,
        })
    return out
