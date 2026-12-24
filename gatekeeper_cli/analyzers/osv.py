"""osv — opt-in known-vulnerability and known-malicious-package lookup via
OSV.dev (https://osv.dev).

Unlike every other analyzer in this package, this one makes network calls.
It is disabled by default (see policy.DEFAULT_DISABLED_ANALYZERS) and must
be explicitly turned on:

    analyzers:
      osv: { enabled: true, required: false }

OSV is opt-in. An incomplete advisory query is an analyzer error, even
if the API supplied some findings. Missing detail enrichment retains
the advisory with a conservative severity.

OSV ingests the OpenSSF "malicious packages" feed as ordinary advisories
whose id/alias is prefixed "MAL-"; a hit there is reported as a critical
supply_chain finding instead of an ordinary vuln finding.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import quote

from ..trust_inputs import MAX_LOCKFILE_BYTES, input_present, parse_json_bytes, read_json

from ..models import AnalyzerResult, Finding, Severity
from ..policy import Policy
from .python_manifests import (
    normalize_pypi_name,
    parse_pyproject_dependencies,
    pep508_name,
    resolved_versions,
)

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
OSV_TIMEOUT_SECONDS = 15
OSV_BATCH_SIZE = 500

# Detail fetches (one GET per distinct vuln id) are the expensive part of a
# scan with many hits. Cap how many we ever fetch; ids beyond the cap still
# produce a finding (never silently dropped), just without the enriched
# summary/severity from the detail endpoint.
MAX_DETAIL_FETCHES = 200
DETAIL_FETCH_WORKERS = 8

# OSV paginates a query's vulns via `next_page_token` when a single package
# matches an unusually large number of advisories. Bounded defensively so a
# misbehaving server can't make this loop forever.
MAX_QUERYBATCH_PAGES = 10
MAX_OSV_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_OSV_QUERIES = 20_000

_NETWORK_ERRORS = (urllib.error.URLError, TimeoutError, ValueError, OSError, RecursionError)

_DB_SEVERITY_MAP = {
    "LOW": Severity.LOW,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}


def _require_https(url: str) -> None:
    # Both URLs here are built from hardcoded https:// prefixes, so this
    # can't actually fail today — it's a guard against a future edit
    # accidentally turning a formatted-in value into a scheme change
    # (e.g. a vuln id containing "file://"), which urlopen would otherwise
    # follow without complaint.
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-https URL: {url!r}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("OSV redirect refused")


def _request_json(req: urllib.request.Request) -> dict:
    _require_https(req.full_url)
    with urllib.request.build_opener(_NoRedirect()).open(req, timeout=OSV_TIMEOUT_SECONDS) as resp:
        raw = resp.read(MAX_OSV_RESPONSE_BYTES + 1)
    if len(raw) > MAX_OSV_RESPONSE_BYTES:
        raise ValueError("OSV response exceeds size limit")
    doc = parse_json_bytes(raw)
    if not isinstance(doc, dict):
        raise ValueError("Invalid OSV response object")
    return doc


def _post_json(url: str, payload: dict) -> dict:
    _require_https(url)
    data = json.dumps(payload).encode()
    return _request_json(urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    ))


def _get_json(url: str) -> dict:
    _require_https(url)
    return _request_json(urllib.request.Request(url, method="GET"))


_NPM_NAME = re.compile(r"(?:@[a-zA-Z0-9._~-]+/)?[a-zA-Z0-9._~-]+")
_NPM_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


def _npm_packages(repo: Path) -> list[tuple[str, str]]:
    # Read the lockfile that npm actually uses. Shrinkwrap is not a supported
    # OSV input; a misleading clean result against the inactive lock is worse
    # than an explicit unsupported-input error.
    if input_present(repo / "npm-shrinkwrap.json"):
        raise ValueError("OSV does not support npm-shrinkwrap.json")
    lock = repo / "package-lock.json"
    if not input_present(lock):
        return []
    data = read_json(lock, MAX_LOCKFILE_BYTES)
    if not isinstance(data, dict) or type(data.get("lockfileVersion")) is not int:
        raise ValueError("Invalid npm lockfile for OSV lookup")
    out: list[tuple[str, str]] = []

    def add(name, meta):
        if not isinstance(meta, dict) or not isinstance(name, str):
            raise ValueError("Invalid npm package record for OSV lookup")
        if meta.get("link") is True:
            return
        version = meta.get("version")
        actual = meta.get("name", name)
        if not isinstance(actual, str) or not isinstance(version, str) or not version:
            raise ValueError("Missing npm package identity/version for OSV lookup")
        # npm v1 records aliases as npm:actual-name@version; v2/v3 use
        # the real package name in the entry's name field.
        if version.startswith("npm:"):
            actual, sep, version = version[4:].rpartition("@")
            if not sep or not actual:
                raise ValueError("Invalid npm alias for OSV lookup")
        if not _NPM_NAME.fullmatch(actual):
            raise ValueError("Invalid npm package name for OSV lookup")
        # URL/git/file specs are not exact published versions. Never send
        # those potentially credential-bearing strings to the advisory API.
        if _NPM_VERSION.fullmatch(version):
            out.append((actual, version))

    if data["lockfileVersion"] in (2, 3):
        packages = data.get("packages")
        if not isinstance(packages, dict):
            raise ValueError("Missing npm packages table for OSV lookup")
        for path, meta in packages.items():
            if "node_modules/" in path:
                add(path.rsplit("node_modules/", 1)[-1], meta)
    elif data["lockfileVersion"] == 1:
        pending = [data.get("dependencies", {})]
        while pending:
            deps = pending.pop()
            if not isinstance(deps, dict):
                raise ValueError("Invalid npm dependencies table for OSV lookup")
            for name, meta in deps.items():
                add(name, meta)
                if "dependencies" in meta:
                    pending.append(meta["dependencies"])
    else:
        raise ValueError("Unsupported npm lockfile version for OSV lookup")
    return out


def _pypi_packages(repo: Path) -> list[tuple[str, str]]:
    """Merge (in increasing precedence) exact '==' pins from
    requirements.txt, exact '==' pins from pyproject.toml's
    [project.dependencies], and poetry.lock/uv.lock resolved versions —
    the lockfile wins on conflict, since it reflects what actually gets
    installed rather than what the manifest merely permits."""
    versions: dict[str, str] = {}       # normalized name -> version
    display_names: dict[str, str] = {}  # normalized name -> name as written

    req = repo / "requirements.txt"
    if req.exists():
        try:
            lines = req.read_text().splitlines()
        except OSError:
            lines = []
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "--")) or "==" not in line:
                continue  # only exactly-pinned deps have a version to look up
            pkg_name, _, version = line.partition("==")
            pkg_name = pkg_name.strip()
            key = normalize_pypi_name(pkg_name)
            versions[key] = version.strip()
            display_names[key] = pkg_name

    for raw_spec in parse_pyproject_dependencies(repo):
        pkg_name = pep508_name(raw_spec)
        key = normalize_pypi_name(pkg_name)
        display_names.setdefault(key, pkg_name)
        spec_no_marker = raw_spec.split(";", 1)[0]
        if "==" in spec_no_marker:
            _, _, version = spec_no_marker.partition("==")
            versions[key] = re.split(r"[,\s\[]", version.strip())[0]

    for key, version in resolved_versions(repo).items():
        versions[key] = version
        display_names.setdefault(key, key)

    return [(display_names[key], version) for key, version in versions.items()]


def _severity_from_osv(vuln: dict) -> Severity:
    db_sev = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(db_sev, str) and db_sev.upper() in _DB_SEVERITY_MAP:
        return _DB_SEVERITY_MAP[db_sev.upper()]
    # OSV's `severity` field is usually a raw CVSS vector string, not a score
    # we can bucket without a CVSS parser we don't want to add as a
    # dependency. Treat any advisory without a parseable severity as HIGH
    # rather than silently under-reporting it.
    return Severity.HIGH


def _querybatch_page(queries: list[dict]) -> list[dict]:
    results: list[dict] = []
    for i in range(0, len(queries), OSV_BATCH_SIZE):
        chunk = queries[i:i + OSV_BATCH_SIZE]
        resp = _post_json(OSV_QUERYBATCH_URL, {"queries": chunk})
        page = resp.get("results") if isinstance(resp, dict) else None
        if not isinstance(page, list) or len(page) != len(chunk):
            raise ValueError("OSV returned an incomplete or mismatched batch")
        for result in page:
            if not isinstance(result, dict) or "error" in result:
                raise ValueError("Invalid OSV query result")
            vulns = result.get("vulns", [])
            if not isinstance(vulns, list) or any(
                not isinstance(v, dict) or not isinstance(v.get("id"), str)
                or not v["id"].strip() for v in vulns
            ):
                raise ValueError("Invalid OSV advisory records")
            if "next_page_token" in result and not isinstance(result["next_page_token"], str):
                raise ValueError("Invalid OSV pagination token")
        results.extend(page)
    return results


def _collect_vulns(queries: list[dict]) -> tuple[list[list[dict]], str | None]:
    """Keep completed page findings but never report incomplete coverage as OK."""
    aggregated: list[list[dict]] = [[] for _ in queries]
    pending_indexes = list(range(len(queries)))
    current_queries = list(queries)

    for _ in range(MAX_QUERYBATCH_PAGES):
        if not pending_indexes:
            return aggregated, None
        try:
            results = _querybatch_page(current_queries)
        except _NETWORK_ERRORS as exc:
            return aggregated, f"OSV.dev query incomplete: {exc}"

        next_queries: list[dict] = []
        next_indexes: list[int] = []
        for idx, result in zip(pending_indexes, results):
            known = {v["id"] for v in aggregated[idx]}
            for vuln in result.get("vulns", []):
                if vuln["id"] not in known:
                    aggregated[idx].append(vuln)
                    known.add(vuln["id"])
            token = result.get("next_page_token")
            if token:
                q = dict(queries[idx])
                q["page_token"] = token
                next_queries.append(q)
                next_indexes.append(idx)
        current_queries = next_queries
        pending_indexes = next_indexes

    error = "OSV.dev query incomplete: pagination limit reached" if pending_indexes else None
    return aggregated, error


def _fetch_detail_safe(vuln_id: str) -> dict:
    try:
        detail = _get_json(OSV_VULN_URL.format(id=quote(vuln_id, safe="")))
        if not isinstance(detail, dict) or detail.get("id") != vuln_id:
            return {}
        aliases = detail.get("aliases", [])
        db = detail.get("database_specific", {})
        if not isinstance(aliases, list) or any(not isinstance(a, str) for a in aliases):
            return {}
        if not isinstance(db, dict):
            return {}
        if any(k in detail and not isinstance(detail[k], str) for k in ("summary", "details")):
            return {}
        return detail
    except _NETWORK_ERRORS:
        return {}


def _fetch_details(vuln_ids: list[str]) -> dict[str, dict]:
    """Fetch full detail for up to MAX_DETAIL_FETCHES distinct ids,
    concurrently. IDs beyond the cap simply aren't enriched — callers fall
    back to defaults built from the brief (id-only) querybatch result, so a
    known vulnerability is never dropped just because of the cap."""
    capped = vuln_ids[:MAX_DETAIL_FETCHES]
    if not capped:
        return {}
    details: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=DETAIL_FETCH_WORKERS) as pool:
        future_to_id = {pool.submit(_fetch_detail_safe, vid): vid for vid in capped}
        for future in as_completed(future_to_id):
            details[future_to_id[future]] = future.result()
    return details


def run_osv(repo: Path, policy: Policy) -> AnalyzerResult:
    analyzer_name = "osv"
    try:
        raw_packages: list[tuple[str, str, str]] = (
            [("npm", n, v) for n, v in _npm_packages(repo)]
            + [("PyPI", n, v) for n, v in _pypi_packages(repo)]
        )
    except (ValueError, OSError, RecursionError) as exc:
        return AnalyzerResult(analyzer_name, ok=False, findings=[],
                              error=f"Invalid dependency input for OSV: {exc}")
    if not raw_packages:
        return AnalyzerResult(analyzer_name, ok=True, findings=[])

    # Dedupe (ecosystem, name, version) triples: the same pinned version can
    # appear at multiple lockfile paths (hoisting, nested duplicates), and
    # each one would otherwise cost its own querybatch entry + detail fetch
    # for an identical result.
    seen_pkgs: set[tuple[str, str, str]] = set()
    packages: list[tuple[str, str, str]] = []
    for pkg in raw_packages:
        if pkg not in seen_pkgs:
            seen_pkgs.add(pkg)
            packages.append(pkg)

    queries = [
        {"package": {"name": n, "ecosystem": eco}, "version": v}
        for eco, n, v in packages
    ]

    if len(queries) > MAX_OSV_QUERIES:
        return AnalyzerResult(analyzer_name, ok=False, findings=[],
                              error="OSV package query count exceeds safety limit")
    vulns_per_package, query_error = _collect_vulns(queries)

    all_ids: list[str] = []
    seen_ids: set[str] = set()
    for vulns in vulns_per_package:
        for brief in vulns:
            vid = brief.get("id", "unknown")
            if vid not in seen_ids:
                seen_ids.add(vid)
                all_ids.append(vid)
    details = _fetch_details(all_ids)

    findings: list[Finding] = []
    for (eco, pkg_name, version), vulns in zip(packages, vulns_per_package):
        for brief in vulns:
            vuln_id = brief.get("id", "unknown")
            vuln = details.get(vuln_id, {})

            is_malicious = vuln_id.startswith("MAL-") or any(
                a.startswith("MAL-") for a in (vuln.get("aliases") or [])
            )
            file_path = "package-lock.json" if eco == "npm" else "requirements.txt"
            context = f"{pkg_name}@{version}:{vuln_id}"

            if is_malicious:
                findings.append(Finding(
                    category="supply_chain",
                    rule_id="gk:osv-malicious-package",
                    severity=Severity.CRITICAL,
                    title=f"'{pkg_name}@{version}' ({eco}) is flagged as a "
                          f"MALICIOUS package by OSV ({vuln_id})",
                    file_path=file_path,
                    detail={"package": pkg_name, "version": version,
                            "osv_id": vuln_id, "context": context},
                    analyzer=analyzer_name,
                ))
            else:
                summary = vuln.get("summary") or (vuln.get("details") or "")[:200] \
                    or "no summary available"
                findings.append(Finding(
                    category="vuln",
                    rule_id=f"osv:{vuln_id}",
                    severity=_severity_from_osv(vuln),
                    title=f"'{pkg_name}@{version}' ({eco}) has known advisory "
                          f"{vuln_id}: {summary}",
                    file_path=file_path,
                    detail={"package": pkg_name, "version": version,
                            "osv_id": vuln_id, "context": context},
                    analyzer=analyzer_name,
                ))

    return AnalyzerResult(analyzer_name, ok=query_error is None, findings=findings, error=query_error)
