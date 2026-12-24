"""Bounded, strict input readers for the offline trust-review path.

Limits are intentionally conservative. They are not a process memory sandbox.
"""
from __future__ import annotations

import json
import math
import os
import tempfile
import stat
from pathlib import Path
from typing import Any

MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_LOCKFILE_BYTES = 64 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024
MAX_JSON_DEPTH = 128
MAX_JSON_NODES = 2_000_000
MAX_JSON_INTEGER_CHARS = 1024


def input_present(path: Path) -> bool:
    # Unlike exists()/is_symlink(), lstat distinguishes absence from errors
    # across supported Python versions and recognizes dangling symlinks.
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ValueError(f"{path.name}: cannot determine input presence: {exc}") from exc
    return True


def read_bounded(path: Path, limit: int) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"{path.name}: expected a regular non-symlink file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"{path.name}: input exceeds size limit")
    return raw


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key")
        result[key] = value
    return result


def _bounded_integer(value):
    if len(value) > MAX_JSON_INTEGER_CHARS:
        raise ValueError("JSON integer exceeds length limit")
    return int(value)


def _finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("JSON float exceeds finite range")
    return result


def _reject_constant(value):
    raise ValueError("Nonstandard JSON numeric constant")


def _validate_structure(root: Any) -> None:
    # Count both mapping keys and values without constructing a second tree.
    count = 0
    stack = [(iter((root,)), 0)]
    while stack:
        iterator, depth = stack[-1]
        try:
            value = next(iterator)
        except StopIteration:
            stack.pop()
            continue
        count += 1
        if count > MAX_JSON_NODES or depth > MAX_JSON_DEPTH:
            raise ValueError("JSON structure exceeds node or depth limit")
        if isinstance(value, dict):
            count += len(value)
            if count > MAX_JSON_NODES:
                raise ValueError("JSON structure exceeds node limit")
            stack.append((iter(value.values()), depth + 1))
        elif isinstance(value, list):
            stack.append((iter(value), depth + 1))


def parse_json_bytes(raw: bytes) -> Any:
    """Strict UTF-8 parser for already size-bounded local or network inputs."""
    result = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_int=_bounded_integer,
        parse_float=_finite_float,
        parse_constant=_reject_constant,
    )
    _validate_structure(result)
    return result


def read_json(path: Path, limit: int) -> Any:
    try:
        return parse_json_bytes(read_bounded(path, limit))
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"{path.name}: invalid or over-limit JSON: {exc}") from exc


def write_bounded_json(path: Path, doc: Any, limit: int, *, label: str) -> Path:
    """Bound and atomically replace a regular JSON output, without following links."""
    return write_bounded_text(path, json.dumps(doc, indent=2) + "\n", limit, label=label)


def write_bounded_text(path: Path, text: str, limit: int, *, label: str) -> Path:
    """Atomically write an explicitly requested regular output file."""
    rendered = text.encode("utf-8")
    if len(rendered) > limit:
        raise ValueError(f"Generated {label} exceeds size limit")
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        mode = None
    if mode is not None and not stat.S_ISREG(mode):
        raise ValueError(f"Refusing to replace a nonregular or symlinked {label}")
    # A failed write must leave an existing trusted baseline intact. Replace
    # the directory entry, not the contents of any symlink or hardlink target.
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=path.parent, prefix=".gatekeeper-snapshot-", delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
        if mode is not None:
            temporary.chmod(stat.S_IMODE(mode) & 0o777)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return path
