"""Python pinned dependency adapter."""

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

_REQ_PIN_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)")
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _python_direct_and_sources(repo: Path) -> tuple[set[str], dict[str, str]]:
    direct: set[str] = set()
    sources: dict[str, str] = {}

    req = repo / "requirements.txt"
    if input_present(req):
        try:
            lines = read_bounded(req, MAX_MANIFEST_BYTES).decode('utf-8').splitlines()
        except (OSError, ValueError) as exc:
            raise ValueError(f'Invalid Python requirements.txt: {exc}') from exc
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "--")):
                continue
            match = _REQ_NAME_RE.match(line)
            if not match:
                continue
            name = normalize_pypi_name(match.group(1))
            direct.add(name)
            if " @ " in line:
                sources[name] = line.split(" @ ", 1)[1].strip()

    for spec in parse_pyproject_dependencies(repo, strict=True):
        name = normalize_pypi_name(pep508_name(spec))
        direct.add(name)
        if " @ " in spec:
            sources[name] = spec.split(" @ ", 1)[1].split(";", 1)[0].strip()

    return direct, sources


def snapshot(repo: Path) -> list[dict[str, Any]]:
    direct, sources = _python_direct_and_sources(repo)
    versions = dict(resolved_versions(repo, strict=True))

    req = repo / "requirements.txt"
    if req.exists():
        try:
            lines = req.read_text().splitlines()
        except OSError:
            lines = []
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "--")):
                continue
            match = _REQ_PIN_RE.match(line)
            if match:
                versions.setdefault(
                    normalize_pypi_name(match.group(1)), match.group(2)
                )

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
