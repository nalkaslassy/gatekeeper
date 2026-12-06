"""Static ecosystem adapters producing schema-v1 trust package records."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

from .npm import snapshot as npm_snapshot
from .python import snapshot as python_snapshot

SnapshotAdapter = Callable[[Path], list[dict[str, Any]]]
ADAPTERS: tuple[SnapshotAdapter, ...] = (npm_snapshot, python_snapshot)
