"""Static package-content fingerprinting and drift detection.

This module never executes target code and never performs network access. It scans
an already-available package directory (for example, an extracted npm tarball or
a package under node_modules) and records file inventory plus high-signal static
capabilities/patterns.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from .trust_inputs import MAX_SNAPSHOT_BYTES, read_bounded, read_json, write_bounded_json

CONTENT_SCHEMA_VERSION = 1
MAX_LOCAL_CONTENT_FILE_BYTES = 32 * 1024 * 1024
MAX_LOCAL_CONTENT_BYTES = 100 * 1024 * 1024
MAX_LOCAL_CONTENT_FILES = 20_000
MAX_LOCAL_CONTENT_ENTRIES = 40_000

_TEXT_SUFFIXES = {
    ".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".json", ".py", ".sh",
}
_NATIVE_SUFFIXES = {".node", ".so", ".dll", ".dylib", ".exe"}

_PATTERNS: dict[str, tuple[re.Pattern[str], str]] = {
    "infinite-loop": (
        re.compile(
            r"(for\s*\([^;]*;\s*[^;]*(?:<|<=)\s*Infinity[^;]*;[^)]*\)"
            r"|while\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\))"
        ),
        "high",
    ),
    "dynamic-code-execution": (
        re.compile(r"\beval\s*\(|\bnew\s+Function\s*\("),
        "high",
    ),
    "subprocess-execution": (
        re.compile(
            r"(?:require\s*\(\s*['\"]child_process['\"]\s*\)"
            r"|from\s+['\"]child_process['\"]"
            r"|\b(?:exec|execFile|spawn|fork)\s*\()"
        ),
        "high",
    ),
    "environment-access": (
        re.compile(r"\bprocess\.env\b|\bos\.environ\b"),
        "medium",
    ),
    "network-access": (
        re.compile(
            r"(?:require\s*\(\s*['\"](?:http|https|net|tls|dns)['\"]\s*\)"
            r"|\bfetch\s*\(|\baxios\s*\.)"
        ),
        "medium",
    ),
    "filesystem-write": (
        re.compile(
            r"\b(?:writeFile|writeFileSync|appendFile|appendFileSync|"
            r"createWriteStream|unlink|unlinkSync|rm|rmSync)\s*\("
        ),
        "medium",
    ),
    "long-encoded-blob": (
        re.compile(r"['\"][A-Za-z0-9+/]{200,}={0,2}['\"]"),
        "medium",
    ),
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scan_content_files(files_by_path: dict[str, bytes | str]) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    capabilities: set[str] = set()
    pattern_hits: list[dict[str, Any]] = []
    native_files: list[str] = []
    code_bytes = 0

    for rel in sorted(files_by_path):
        raw = files_by_path[rel]
        data = raw.encode() if isinstance(raw, str) else raw
        suffix = PurePosixPath(rel).suffix.lower()

        files.append({
            "path": rel,
            "size": len(data),
            "sha256": _sha256(data),
        })

        if suffix in _NATIVE_SUFFIXES:
            native_files.append(rel)

        if suffix not in _TEXT_SUFFIXES:
            continue

        code_bytes += len(data)
        text = data.decode("utf-8", errors="ignore")
        for name, (pattern, severity) in _PATTERNS.items():
            if pattern.search(text):
                capabilities.add(name)
                pattern_hits.append({
                    "rule": name,
                    "severity": severity,
                    "file": rel,
                })

    return {
        "schema_version": CONTENT_SCHEMA_VERSION,
        "summary": {
            "file_count": len(files),
            "code_bytes": code_bytes,
            "native_file_count": len(native_files),
        },
        "files": files,
        "native_files": sorted(native_files),
        "capabilities": sorted(capabilities),
        "pattern_hits": sorted(
            pattern_hits, key=lambda hit: (hit["rule"], hit["file"])
        ),
    }


def scan_content_tree(root: Path) -> dict[str, Any]:
    """Read a bounded static directory, never silently omit unreadable entries."""
    root = root.resolve()
    data: dict[str, bytes] = {}
    pending = [root]
    total_bytes = entries = 0
    try:
        while pending:
            directory = pending.pop()
            with os.scandir(directory) as children:
                for entry in children:
                    entries += 1
                    if entries > MAX_LOCAL_CONTENT_ENTRIES:
                        raise ValueError("Local content tree exceeds entry count limit")
                    if entry.name in {".git", "__pycache__"}:
                        continue
                    path = Path(entry.path)
                    meta = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(meta.st_mode) or (
                        getattr(meta, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                    ):
                        raise ValueError("Local content tree contains a symlink or reparse point")
                    if stat.S_ISDIR(meta.st_mode):
                        pending.append(path)
                        continue
                    if not stat.S_ISREG(meta.st_mode):
                        raise ValueError("Local content tree contains a nonregular entry")
                    if len(data) >= MAX_LOCAL_CONTENT_FILES:
                        raise ValueError("Local content tree exceeds file count limit")
                    limit = min(MAX_LOCAL_CONTENT_FILE_BYTES, MAX_LOCAL_CONTENT_BYTES - total_bytes)
                    if meta.st_size > limit:
                        raise ValueError("Local content tree exceeds file or total byte limit")
                    raw = read_bounded(path, limit)
                    total_bytes += len(raw)
                    data[path.relative_to(root).as_posix()] = raw
    except OSError as exc:
        raise ValueError("Could not read or scan local content tree") from exc
    return scan_content_files(data)


def _validate_content_snapshot(doc: Any) -> None:
    def invalid(field: str) -> ValueError:
        return ValueError(f"Invalid content snapshot: {field}")

    if (not isinstance(doc, dict) or type(doc.get("schema_version")) is not int
            or doc["schema_version"] != CONTENT_SCHEMA_VERSION):
        raise invalid("unsupported schema")
    files = doc.get("files")
    if not isinstance(files, list):
        raise invalid("files")
    by_path: dict[str, int] = {}
    for entry in files:
        if not isinstance(entry, dict):
            raise invalid("file record")
        path, size, digest = entry.get("path"), entry.get("size"), entry.get("sha256")
        if (not isinstance(path, str) or not path or "\x00" in path
                or path in by_path or PurePosixPath(path).is_absolute()
                or ".." in PurePosixPath(path).parts
                or PurePosixPath(path).as_posix() != path or path == "."):
            raise invalid("file path or duplicate")
        if type(size) is not int or size < 0 or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise invalid("file size or digest")
        by_path[path] = size

    native = doc.get("native_files")
    expected_native = sorted(p for p in by_path if PurePosixPath(p).suffix.lower() in _NATIVE_SUFFIXES)
    if not isinstance(native, list) or any(not isinstance(p, str) for p in native) or sorted(native) != expected_native:
        raise invalid("native files")

    hits = doc.get("pattern_hits")
    if not isinstance(hits, list):
        raise invalid("pattern hits")
    seen: set[tuple[str, str]] = set()
    for hit in hits:
        if not isinstance(hit, dict):
            raise invalid("pattern hit")
        rule, path = hit.get("rule"), hit.get("file")
        if (not isinstance(rule, str) or rule not in _PATTERNS
                or not isinstance(path, str) or path not in by_path
                or PurePosixPath(path).suffix.lower() not in _TEXT_SUFFIXES
                or hit.get("severity") != _PATTERNS[rule][1] or (rule, path) in seen):
            raise invalid("pattern hit identity or severity")
        seen.add((rule, path))
    capabilities = doc.get("capabilities")
    if (not isinstance(capabilities, list) or any(not isinstance(c, str) for c in capabilities)
            or sorted(capabilities) != sorted({rule for rule, _ in seen})):
        raise invalid("capabilities")
    summary = doc.get("summary")
    expected = {"file_count": len(by_path), "native_file_count": len(expected_native),
                "code_bytes": sum(size for p, size in by_path.items()
                                  if PurePosixPath(p).suffix.lower() in _TEXT_SUFFIXES)}
    if not isinstance(summary, dict) or any(
        type(summary.get(k)) is not int or summary[k] != v for k, v in expected.items()
    ):
        raise invalid("inconsistent summary")


def load_content_snapshot(path: Path) -> dict[str, Any]:
    doc = read_json(path, MAX_SNAPSHOT_BYTES)
    _validate_content_snapshot(doc)
    return doc


def write_content_snapshot(path: Path, snapshot: dict[str, Any]) -> Path:
    _validate_content_snapshot(snapshot)
    return write_bounded_json(path, snapshot, MAX_SNAPSHOT_BYTES, label="content snapshot")


def compare_content_snapshots(
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> dict[str, Any]:
    _validate_content_snapshot(baseline)
    _validate_content_snapshot(current)
    before_caps = set(baseline.get("capabilities") or [])
    after_caps = set(current.get("capabilities") or [])
    new_caps = sorted(after_caps - before_caps)

    before_native = set(baseline.get("native_files") or [])
    after_native = set(current.get("native_files") or [])
    new_native = sorted(after_native - before_native)

    before_files = {
        item.get("path"): item for item in baseline.get("files", [])
        if isinstance(item, dict) and item.get("path")
    }
    after_files = {
        item.get("path"): item for item in current.get("files", [])
        if isinstance(item, dict) and item.get("path")
    }

    added_files = sorted(after_files.keys() - before_files.keys())
    removed_files = sorted(before_files.keys() - after_files.keys())
    changed_files = sorted(
        path for path in before_files.keys() & after_files.keys()
        if before_files[path].get("sha256") != after_files[path].get("sha256")
    )

    risk_events: list[dict[str, Any]] = []
    severity_for = {name: severity for name, (_, severity) in _PATTERNS.items()}
    for capability in new_caps:
        risk_events.append({
            "severity": severity_for.get(capability, "medium"),
            "rule": f"content-{capability}",
            "message": f"New static content capability/pattern: {capability}.",
        })

    # A package-wide capability set misses relocation or expansion of an
    # already-known pattern. Report new file-level occurrences separately,
    # without claiming a newly introduced capability or malicious behavior.
    old_hits = {(hit["rule"], hit["file"]) for hit in baseline["pattern_hits"]}
    new_hits = {(hit["rule"], hit["file"]) for hit in current["pattern_hits"]}
    spread = sorted((rule, path) for rule, path in new_hits - old_hits if rule in before_caps)
    if spread:
        risk_events.append({
            "severity": "medium",
            "rule": "content-pattern-new-file",
            "message": f"Existing static pattern(s) appeared in {len(spread)} new pattern/file pair(s); review for refactoring or expanded behavior.",
            "pattern_files": [{"rule": rule, "file": path} for rule, path in spread[:20]],
        })

    for path in new_native:
        risk_events.append({
            "severity": "high",
            "rule": "content-native-binary-added",
            "message": f"New native/executable artifact: {path}.",
        })

    before_bytes = int((baseline.get("summary") or {}).get("code_bytes", 0))
    after_bytes = int((current.get("summary") or {}).get("code_bytes", 0))
    if before_bytes >= 1024 and after_bytes >= before_bytes * 2:
        risk_events.append({
            "severity": "medium",
            "rule": "content-code-growth",
            "message": f"Text/code footprint grew from {before_bytes} to {after_bytes} bytes.",
        })

    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    risk_events.sort(key=lambda e: (-order.get(e["severity"], 0), e["rule"]))

    return {
        "summary": {
            "added_files": len(added_files),
            "removed_files": len(removed_files),
            "changed_files": len(changed_files),
            "new_capabilities": len(new_caps),
            "risk_events": len(risk_events),
        },
        "added_files": added_files,
        "removed_files": removed_files,
        "changed_files": changed_files,
        "new_capabilities": new_caps,
        "risk_events": risk_events,
    }
