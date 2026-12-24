"""npm package-lock adapter (v1 through v3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from ..trust_inputs import MAX_LOCKFILE_BYTES, MAX_MANIFEST_BYTES, input_present, read_json

from .common import _http_origin, _source_kind


def _external_edge_origins(*sections: Any) -> dict[str, list[str]]:
    """Record explicit non-public-registry HTTP(S) edge origins, not URLs."""
    origins: dict[str, set[str]] = {}
    for section in sections:
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            origin = _http_origin(spec)
            if origin is None or origin == ("https", "registry.npmjs.org", 443):
                continue
            scheme, host, port = origin
            origins.setdefault(name, set()).add(f"{scheme}://{host}:{port}")
    return {name: sorted(values) for name, values in sorted(origins.items())}


def _dependency_specs(value: Any, field: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or any(not isinstance(spec, str) for spec in value.values()):
        raise ValueError(f"Invalid npm dependency metadata: {field} must map names to strings")
    return value


def _validate_package(meta: Any) -> None:
    if not isinstance(meta, dict):
        raise ValueError("Invalid npm lockfile package entry: expected an object")
    for field in ("version", "resolved", "integrity"):
        value = meta.get(field)
        if value is not None and not isinstance(value, str):
            raise ValueError(f"Invalid npm lockfile package entry: {field} must be a string")
    for field in ("link", "hasInstallScript", "dev", "inBundle"):
        if field in meta and not isinstance(meta[field], bool):
            raise ValueError(f"Invalid npm lockfile package entry: {field} must be a boolean")


_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _npm_manifest(repo: Path) -> dict[str, dict[str, str]] | None:
    path = repo / "package.json"
    if not input_present(path):
        return None
    try:
        data = read_json(path, MAX_MANIFEST_BYTES)
    except (ValueError, OSError, RecursionError) as exc:
        raise ValueError(f"Invalid npm package.json: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Invalid npm package.json: expected an object")
    if "packageManager" in data:
        declaration = data["packageManager"]
        if not isinstance(declaration, str):
            raise ValueError("Invalid npm packageManager declaration")
        manager, separator, version = declaration.partition("@")
        if not separator or not version.strip() or not manager:
            raise ValueError("Invalid npm packageManager declaration")
        if manager != "npm":
            raise ValueError("Unsupported packageManager declaration for npm trust review")
    return {key: _dependency_specs(data.get(key), key) for key in _SECTIONS}


def _check_root_coverage(manifest: dict[str, dict[str, str]] | None,
                         packages: list[dict[str, Any]]) -> None:
    if manifest is None:
        return
    required = (set(manifest["dependencies"]) | set(manifest["devDependencies"])) - set(manifest["optionalDependencies"])
    present = {p["name"] for p in packages if p["locator"] == f"node_modules/{p['name']}"}
    missing = sorted(required - present)
    if missing:
        raise ValueError("npm manifest dependencies missing root lockfile records: " + ", ".join(missing[:10]))


def snapshot(repo: Path) -> list[dict[str, Any]]:
    # npm gives shrinkwrap precedence even when package-lock.json coexists.
    # Until a shrinkwrap adapter is supported, never review the inactive lock.
    if input_present(repo / "npm-shrinkwrap.json"):
        raise ValueError(
            "Unsupported JavaScript lockfile for trust review: npm-shrinkwrap.json "
            "takes precedence over package-lock.json"
        )
    manifest = _npm_manifest(repo)
    direct = {name for section in (manifest or {}).values() for name in section}
    lock = repo / "package-lock.json"
    if not input_present(lock):
        if any(input_present(repo / name) for name in ("pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")):
            raise ValueError("Unsupported JavaScript lockfile for trust review; package-lock.json is required")
        if direct:
            raise ValueError("Missing package-lock.json for declared JavaScript dependencies")
        return []
    try:
        data = read_json(lock, MAX_LOCKFILE_BYTES)
    except (ValueError, OSError, RecursionError) as exc:
        raise ValueError(f"Invalid npm package-lock.json: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Invalid npm package-lock.json: expected an object")
    if type(data.get("lockfileVersion")) is not int or data["lockfileVersion"] not in (1, 2, 3):
        raise ValueError("Unsupported npm lockfileVersion")
    if data.get("lockfileVersion") in (2, 3) and not isinstance(data.get("packages"), dict):
        raise ValueError("Invalid npm package-lock.json: missing packages object")

    if data["lockfileVersion"] == 1 and "packages" in data:
        raise ValueError("Invalid npm lockfileVersion 1: unexpected modern packages table")
    packages = data.get("packages")
    out: list[dict[str, Any]] = []

    if isinstance(packages, dict):
        root = packages.get("")
        if root is not None:
            _validate_package(root)
            # Real npm v2/v3 root records declare their dependency specs.
            # Older/minimal lockfiles may omit root specs entirely.
            if manifest is not None and any(key in root for key in _SECTIONS):
                for key in _SECTIONS:
                    if _dependency_specs(root.get(key), key) != manifest[key]:
                        raise ValueError(f"npm manifest and lockfile root {key} disagree")
        for pkg_path, meta in packages.items():
            if not pkg_path or "node_modules/" not in pkg_path:
                continue
            _validate_package(meta)
            version = meta.get("version")
            if version is None and meta.get("link") is True:
                # package-lock link entries can omit a semver. Keep the linked
                # dependency in the trust graph; source drift carries the path.
                version = "linked"
            if not isinstance(version, str) or not version.strip():
                raise ValueError(f"Missing npm package version at {pkg_path!r}")
            if meta.get("link") is True and not meta.get("resolved"):
                raise ValueError(f"Missing npm link target at {pkg_path!r}")
            name = pkg_path.rsplit("node_modules/", 1)[-1]
            source = meta.get("resolved")
            deps = _dependency_specs(meta.get("dependencies"), "dependencies")
            optional = _dependency_specs(meta.get("optionalDependencies"), "optionalDependencies")
            peer = _dependency_specs(meta.get("peerDependencies"), "peerDependencies")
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
                "direct": pkg_path == f"node_modules/{name}" and name in direct,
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
                "external_edge_origins": _external_edge_origins(deps, optional, peer),
                "dev_only": meta.get("dev", False),
                "in_bundle": meta.get("inBundle", False),
            })
        _check_root_coverage(manifest, out)
        return out

    # npm lockfileVersion 1 fallback.
    def walk(
        deps: dict[str, Any],
        *,
        parent_locator: str = "",
        top_level: bool = False,
    ) -> None:
        for name, meta in deps.items():
            _validate_package(meta)
            version = meta.get("version")
            locator = (
                f"{parent_locator}/node_modules/{name}"
                if parent_locator else f"node_modules/{name}"
            )
            if not isinstance(version, str) or not version.strip():
                raise ValueError(f"Missing npm package version at {locator!r}")
            if version is not None:
                source = meta.get("resolved")
                requires = _dependency_specs(meta.get("requires"), "requires")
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
                    "dependency_count": len(requires) if isinstance(requires, dict) else 0,
                    "required_dependencies": sorted(requires) if isinstance(requires, dict) else [],
                    "external_edge_origins": _external_edge_origins(requires),
                })
            child = meta.get("dependencies")
            if child is not None and not isinstance(child, dict):
                raise ValueError("Invalid npm lockfile nested dependencies: expected an object")
            if isinstance(child, dict):
                walk(child, parent_locator=locator)

    deps = data.get("dependencies")
    if deps is not None and not isinstance(deps, dict):
        raise ValueError("Invalid npm package-lock.json: dependencies must be an object")
    if isinstance(deps, dict):
        try:
            walk(deps, top_level=True)
        except RecursionError as exc:
            raise ValueError("npm dependency tree is too deeply nested") from exc
    _check_root_coverage(manifest, out)
    return out
