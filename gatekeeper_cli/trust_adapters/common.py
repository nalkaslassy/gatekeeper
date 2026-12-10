"""Shared source classification for dependency trust snapshots."""

from __future__ import annotations

from urllib.parse import urlsplit


def _http_origin(source: str | None) -> tuple[str, str, int] | None:
    if not isinstance(source, str):
        return None
    try:
        parsed = urlsplit(source)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        scheme = parsed.scheme.lower()
        port = parsed.port
        return scheme, parsed.hostname.lower(), port if port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        return None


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
    if ecosystem == "npm" and _http_origin(source) == ("https", "registry.npmjs.org", 443):
        return "registry"
    if ecosystem == "pypi" and _http_origin(source) in {
        ("https", "pypi.org", 443), ("https", "files.pythonhosted.org", 443),
    }:
        return "registry"
    if value.startswith(("file:", "../", "./", "/")):
        return "local"
    if value.startswith(("http://", "https://")):
        return "url"
    return "other"
