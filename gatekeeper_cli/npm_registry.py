"""Optional npm registry package inspection.

This module is deliberately networked and opt-in. It fetches npm version
metadata and tarballs, verifies registry-provided integrity, parses archives
in memory, and feeds package contents into Gatekeeper's static content engine.

It never runs npm install, lifecycle scripts, package executables, or extracted
files.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import hmac
import io
import posixpath
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, replace
from typing import Any

from .content import compare_content_snapshots, scan_content_files
from .trust_adapters.common import _http_origin
from .trust_inputs import parse_json_bytes

DEFAULT_REGISTRY = "https://registry.npmjs.org"
DEFAULT_TIMEOUT_SECONDS = 20
MAX_METADATA_BYTES = 2 * 1024 * 1024
MAX_TARBALL_BYTES = 25 * 1024 * 1024
MAX_EXTRACTED_BYTES = 100 * 1024 * 1024
MAX_FILES = 20_000
# Include tar headers, metadata records, non-file members and padding in the
# expansion budget, not only regular file payloads.
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 40_000


@dataclass(frozen=True)
class NpmVersionMetadata:
    name: str
    version: str
    tarball_url: str
    integrity: str | None


def _read_limited(response: Any, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(min(64 * 1024, limit + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            raise ValueError(f"download exceeds safety limit of {limit} bytes")
    return b"".join(chunks)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("refusing registry redirect before following it")


def _https_origin(url: str) -> tuple[str, str, int]:
    origin = _http_origin(url)
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise ValueError("refusing non-HTTPS or invalid registry URL") from exc
    if (origin is None or origin[0] != "https" or not origin[2]
            or parsed.username is not None or parsed.password is not None):
        raise ValueError("refusing non-HTTPS or invalid registry URL")
    return origin


def _open(url: str, *, timeout: int) -> Any:
    _https_origin(url)
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json, application/octet-stream",
            "User-Agent": "gatekeeper-trust-drift",
        },
    )
    try:
        response = urllib.request.build_opener(_NoRedirect()).open(request, timeout=timeout)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValueError(f"network request failed for {url}: {exc}") from exc

    # Defense in depth: redirects are disabled before requests are sent.
    if response.geturl() != url:
        response.close()
        raise ValueError("refusing unexpected registry response URL")
    return response


def _encoded_package_name(name: str) -> str:
    # npm's registry endpoint expects @scope/name as @scope%2Fname.
    return urllib.parse.quote(name, safe="@")


def fetch_npm_version_metadata(
    package: str,
    version: str,
    *,
    registry: str = DEFAULT_REGISTRY,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> NpmVersionMetadata:
    origin = _https_origin(registry)
    parsed = urllib.parse.urlsplit(registry)
    if parsed.query or parsed.fragment:
        raise ValueError("registry base URL must not contain a query or fragment")
    base = registry.rstrip("/")
    url = f"{base}/{_encoded_package_name(package)}/{urllib.parse.quote(version, safe='')}"
    with _open(url, timeout=timeout) as response:
        raw = _read_limited(response, MAX_METADATA_BYTES)
    try:
        doc = parse_json_bytes(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid npm registry metadata for {package}@{version}") from exc

    if not isinstance(doc, dict) or doc.get("name") != package or doc.get("version") != version:
        raise ValueError(f"registry returned missing or unexpected package identity for {package}@{version}")
    dist = doc.get("dist")
    if not isinstance(dist, dict) or not isinstance(dist.get("tarball"), str) or not dist["tarball"]:
        raise ValueError(f"npm metadata for {package}@{version} has no valid dist.tarball")
    if "integrity" in dist and (not isinstance(dist["integrity"], str) or not dist["integrity"].strip()):
        raise ValueError(f"npm metadata for {package}@{version} has invalid integrity")

    tarball_url = dist["tarball"]
    if _https_origin(tarball_url) != origin:
        raise ValueError("npm tarball URL does not match configured registry origin")
    return NpmVersionMetadata(
        name=package,
        version=version,
        tarball_url=tarball_url,
        integrity=dist.get("integrity"),
    )


def _verify_integrity(data: bytes, metadata: NpmVersionMetadata) -> str:
    strengths = {"sha256": 1, "sha384": 2, "sha512": 3}
    tokens = [token.split("-", 1) for token in (metadata.integrity or "").split()
              if "-" in token and token.split("-", 1)[0] in strengths]
    if not tokens:
        raise ValueError(
            f"registry metadata for {metadata.name}@{metadata.version} has no supported "
            "modern integrity hash"
        )
    strongest = max((algorithm for algorithm, _ in tokens), key=strengths.__getitem__)
    actual = hashlib.new(strongest, data).digest()
    for algorithm, encoded in tokens:
        if algorithm != strongest:
            continue
        try:
            expected = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            continue
        if hmac.compare_digest(actual, expected):
            return strongest
    raise ValueError(f"integrity verification failed for {metadata.name}@{metadata.version}")


def _safe_member_path(name: str) -> str | None:
    normalized = posixpath.normpath(name.replace("\\", "/"))
    if normalized in {"", "."}:
        return None
    if normalized.startswith("/") or normalized == ".." or normalized.startswith("../"):
        raise ValueError(f"unsafe archive path: {name!r}")

    # npm tarballs normally use a package/ prefix. Remove only that conventional
    # top-level directory so snapshots compare package-relative paths.
    if normalized.startswith("package/"):
        normalized = normalized[len("package/"):]
    if not normalized:
        return None
    return normalized


def files_from_npm_tarball(data: bytes) -> dict[str, bytes]:
    try:
        # Bound total decompression before tar parsing and require gzip EOF,
        # including trailer validation. Never write archive contents to disk.
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
            expanded = stream.read(MAX_ARCHIVE_BYTES + 1)
        if len(expanded) > MAX_ARCHIVE_BYTES:
            raise ValueError("archive expansion exceeds safety limit")
        with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
            return _files_from_archive(archive)
    except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
        raise ValueError(f"invalid npm tarball: {exc}") from exc


def _files_from_archive(archive: tarfile.TarFile) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    extracted_bytes = 0
    for index, member in enumerate(archive, start=1):
        if index > MAX_ARCHIVE_MEMBERS:
            raise ValueError("archive member count exceeds safety limit")
        if member.issym() or member.islnk():
            # Static analysis does not need links, and ignoring them prevents
            # link-target/path traversal concerns.
            continue
        if not member.isfile():
            continue
        rel = _safe_member_path(member.name)
        if rel is None:
            continue
        if rel in files:
            raise ValueError(f"duplicate archive path after normalization: {rel!r}")
        if len(files) >= MAX_FILES:
            raise ValueError(f"archive exceeds safety limit of {MAX_FILES} files")
        if member.size < 0:
            raise ValueError(f"invalid archive member size for {member.name!r}")
        extracted_bytes += member.size
        if extracted_bytes > MAX_EXTRACTED_BYTES:
            raise ValueError(
                f"archive expands beyond safety limit of {MAX_EXTRACTED_BYTES} bytes"
            )
        stream = archive.extractfile(member)
        if stream is None:
            raise ValueError(f"could not read archive member: {member.name!r}")
        with stream:
            content = stream.read(member.size + 1)
        if len(content) != member.size:
            raise ValueError(f"truncated archive member: {member.name!r}")
        files[rel] = content
    return files


def fetch_npm_content_snapshot(
    package: str,
    version: str,
    *,
    registry: str = DEFAULT_REGISTRY,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    expected_integrity: str | None = None,
) -> dict[str, Any]:
    metadata = fetch_npm_version_metadata(
        package, version, registry=registry, timeout=timeout
    )
    with _open(metadata.tarball_url, timeout=timeout) as response:
        tarball = _read_limited(response, MAX_TARBALL_BYTES)
    verified_with = _verify_integrity(tarball, metadata)
    if expected_integrity is not None:
        try:
            _verify_integrity(tarball, replace(metadata, integrity=expected_integrity))
        except ValueError as exc:
            raise ValueError(f"lockfile integrity verification failed for {package}@{version}") from exc
    files = files_from_npm_tarball(tarball)
    snapshot = scan_content_files(files)
    snapshot["package"] = {
        "ecosystem": "npm",
        "name": package,
        "version": version,
        "registry": registry.rstrip("/"),
        "tarball_url": metadata.tarball_url,
        "verified_with": verified_with,
    }
    return snapshot


def inspect_npm_versions(
    package: str,
    baseline_version: str,
    candidate_version: str,
    *,
    registry: str = DEFAULT_REGISTRY,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    baseline_integrity: str | None = None,
    candidate_integrity: str | None = None,
) -> dict[str, Any]:
    baseline = fetch_npm_content_snapshot(
        package, baseline_version, registry=registry, timeout=timeout,
        expected_integrity=baseline_integrity,
    )
    candidate = fetch_npm_content_snapshot(
        package, candidate_version, registry=registry, timeout=timeout,
        expected_integrity=candidate_integrity,
    )
    diff = compare_content_snapshots(baseline, candidate)
    return {
        "package": package,
        "baseline_version": baseline_version,
        "candidate_version": candidate_version,
        "registry": registry.rstrip("/"),
        "baseline": baseline,
        "candidate": candidate,
        "diff": diff,
    }
