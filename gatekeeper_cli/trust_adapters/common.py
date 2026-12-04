"""Shared source classification for dependency trust snapshots."""

from __future__ import annotations


def _source_kind(
    source: str | None,
    ecosystem: str,
    *,
    link: bool = False,
    version: str | None = None,
) -> str:
    if ecosystem == "npm":
        version_value = (version or "").lower()
        if version_value.startswith("workspace:"):
            return "workspace"
        if link:
            return "link"

    if not source:
        return "registry"

    value = source.lower()
    if value.startswith(("git+", "git://", "git@", "github:", "gitlab:", "bitbucket:")):
        return "git"
    if ecosystem == "npm" and "registry.npmjs.org" in value:
        return "registry"
    if ecosystem == "pypi" and ("pypi.org" in value or "pythonhosted.org" in value):
        return "registry"
    if value.startswith(("file:", "../", "./", "/")):
        return "local"
    if value.startswith(("http://", "https://")):
        return "url"
    return "other"
