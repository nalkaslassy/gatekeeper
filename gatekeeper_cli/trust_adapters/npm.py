"""npm package-lock adapter (v1 through v3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import json

from .common import _source_kind


def _npm_direct_names(repo: Path) -> set[str]:
    path = repo / "package.json"
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return set()
    if not isinstance(data, dict):
        return set()
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        section = data.get(key)
        if isinstance(section, dict):
            names.update(str(name) for name in section)
    return names


def snapshot(repo: Path) -> list[dict[str, Any]]:
    lock = repo / "package-lock.json"
    if not lock.exists():
        return []
    try:
        data = json.loads(lock.read_text())
    except (json.JSONDecodeError, OSError):
        return []

    direct = _npm_direct_names(repo)
    packages = data.get("packages")
    out: list[dict[str, Any]] = []

    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict) or "node_modules/" not in pkg_path:
                continue
            version = meta.get("version")
            if version is None and meta.get("link") is True:
                # package-lock link entries can omit a semver. Keep the linked
                # dependency in the trust graph; source drift carries the path.
                version = "linked"
            if version is None:
                continue
            name = pkg_path.rsplit("node_modules/", 1)[-1]
            source = meta.get("resolved")
            deps = meta.get("dependencies")
            optional = meta.get("optionalDependencies")
            peer = meta.get("peerDependencies")
            required_dependencies = sorted(deps) if isinstance(deps, dict) else []
            dep_count = sum(
                len(section) for section in (deps, optional, peer)
                if isinstance(section, dict)
            )
            out.append({
                "ecosystem": "npm",
                "name": name,
                "locator": str(pkg_path),
                "version": str(version),
                "direct": name in direct,
                "source": source,
                "source_kind": _source_kind(
                    source,
                    "npm",
                    link=bool(meta.get("link", False)),
                    version=str(version),
                ),
                "integrity": meta.get("integrity"),
                "install_script": bool(meta.get("hasInstallScript", False)),
                "dependency_count": dep_count,
                "required_dependencies": required_dependencies,
            })
        return out

    # npm lockfileVersion 1 fallback.
    def walk(
        deps: dict[str, Any],
        *,
        parent_locator: str = "",
        top_level: bool = False,
    ) -> None:
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            locator = (
                f"{parent_locator}/node_modules/{name}"
                if parent_locator else f"node_modules/{name}"
            )
            if version is not None:
                source = meta.get("resolved")
                child = meta.get("dependencies")
                out.append({
                    "ecosystem": "npm",
                    "name": name,
                    "locator": locator,
                    "version": str(version),
                    "direct": top_level and name in direct,
                    "source": source,
                    "source_kind": _source_kind(
                        source,
                        "npm",
                        link=bool(meta.get("link", False)),
                        version=str(version),
                    ),
                    "integrity": meta.get("integrity"),
                    "install_script": None,
                    "dependency_count": len(child) if isinstance(child, dict) else 0,
                    "required_dependencies": sorted(child) if isinstance(child, dict) else [],
                })
            child = meta.get("dependencies")
            if isinstance(child, dict):
                walk(child, parent_locator=locator)

    deps = data.get("dependencies")
    if isinstance(deps, dict):
        walk(deps, top_level=True)
    return out
