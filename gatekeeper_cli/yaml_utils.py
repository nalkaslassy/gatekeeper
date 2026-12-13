"""Resource-limited loading of repository YAML files using SafeLoader."""
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, SequenceNode

MAX_YAML_BYTES = 32 * 1024 * 1024
MAX_INTEGER_CHARS = 1024
MAX_YAML_DEPTH = 64
MAX_YAML_NODES = 500_000
MAX_YAML_ALIASES = 1_000
MAX_YAML_MERGE_ENTRIES = 500_000
YAML_PARSE_SECONDS = 30
YAML_WORKER_SECONDS = 35
MAX_YAML_RESULT_BYTES = 64 * 1024 * 1024


class BoundedSafeLoader(yaml.SafeLoader):
    """Safe constructors with cooperative parsing and expansion budgets."""

    def __init__(self, stream):
        self.deadline = time.monotonic() + YAML_PARSE_SECONDS
        self.depth = self.nodes = self.aliases = self.merge_entries = 0
        self.active_merges = set()
        super().__init__(stream)

    def check_budget(self):
        if time.monotonic() >= self.deadline:
            raise yaml.YAMLError("YAML parsing deadline exceeded")

    def fetch_more_tokens(self):
        self.check_budget()
        return super().fetch_more_tokens()

    def compose_node(self, parent, index):
        self.check_budget()
        self.nodes += 1
        if self.nodes > MAX_YAML_NODES:
            raise yaml.YAMLError("YAML node limit exceeded")
        if self.check_event(AliasEvent):
            self.aliases += 1
            if self.aliases > MAX_YAML_ALIASES:
                raise yaml.YAMLError("YAML alias limit exceeded")
        self.depth += 1
        try:
            if self.depth > MAX_YAML_DEPTH:
                raise yaml.YAMLError("YAML nesting limit exceeded")
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_object(self, node, deep=False):
        self.check_budget()
        return super().construct_object(node, deep=deep)

    def flatten_mapping(self, node):
        # Preserve normal YAML merge semantics while bounding total expansion.
        self.check_budget()
        if node in self.active_merges or len(self.active_merges) >= MAX_YAML_DEPTH:
            raise yaml.YAMLError("YAML merge nesting limit exceeded")
        self.active_merges.add(node)
        try:
            merge = []
            remaining = []
            for key, value in node.value:
                self.check_budget()
                if key.tag != "tag:yaml.org,2002:merge":
                    if key.tag == "tag:yaml.org,2002:value":
                        key.tag = "tag:yaml.org,2002:str"
                    remaining.append((key, value))
                    continue
                if isinstance(value, MappingNode):
                    sources = [value]
                elif isinstance(value, SequenceNode):
                    sources = reversed(value.value)
                else:
                    raise yaml.YAMLError("YAML merge requires a mapping")
                for source in sources:
                    if not isinstance(source, MappingNode):
                        raise yaml.YAMLError("YAML merge requires mappings")
                    self.flatten_mapping(source)
                    self.merge_entries += len(source.value)
                    if self.merge_entries > MAX_YAML_MERGE_ENTRIES:
                        raise yaml.YAMLError("YAML merge expansion limit exceeded")
                    merge.extend(source.value)
            node.value = merge + remaining
        finally:
            self.active_merges.remove(node)


def _bounded_int(loader, node):
    if len(node.value) > MAX_INTEGER_CHARS:
        raise yaml.YAMLError("YAML integer exceeds supported length")
    return yaml.SafeLoader.construct_yaml_int(loader, node)


BoundedSafeLoader.add_constructor("tag:yaml.org,2002:int", _bounded_int)


def _load_yaml_file_local(path: Path):
    """Parse in the worker with cooperative resource budgets."""
    if not stat.S_ISREG(path.stat().st_mode):
        raise yaml.YAMLError("YAML input must be a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_YAML_BYTES + 1)
    if len(data) > MAX_YAML_BYTES:
        raise yaml.YAMLError("YAML file exceeds supported size")
    try:
        loader = BoundedSafeLoader(data)
        try:
            result = loader.get_single_data()
            loader.check_budget()
            return result
        finally:
            loader.dispose()
    except (RecursionError, ValueError, OverflowError) as exc:
        raise yaml.YAMLError("YAML construction failed") from exc


def _validate_transport(value):
    """Bound expanded aliases and reject types that cannot round-trip in JSON."""
    active = set()
    count = 0

    def walk(item, depth):
        nonlocal count
        count += 1
        if count > MAX_YAML_NODES or depth > MAX_YAML_DEPTH:
            raise yaml.YAMLError("YAML result exceeds transport budget")
        if isinstance(item, (list, dict)):
            identity = id(item)
            if identity in active:
                raise yaml.YAMLError("Recursive YAML aliases are unsupported")
            active.add(identity)
            try:
                if isinstance(item, dict):
                    for key, child in item.items():
                        if not isinstance(key, str):
                            raise yaml.YAMLError("YAML mapping keys must be strings")
                        walk(key, depth + 1)
                        walk(child, depth + 1)
                else:
                    for child in item:
                        walk(child, depth + 1)
            finally:
                active.remove(identity)
        elif item is not None and not isinstance(item, (str, bool, int, float)):
            raise yaml.YAMLError("Unsupported YAML scalar or collection type")

    walk(value, 0)


def _write_response(response):
    """Do not allow the worker to write an unbounded result to disk."""
    encoder = json.JSONEncoder(ensure_ascii=True, allow_nan=False)
    size = 0
    for chunk in encoder.iterencode(response):
        data = chunk.encode("ascii")
        size += len(data)
        if size > MAX_YAML_RESULT_BYTES:
            raise yaml.YAMLError("YAML result exceeds size limit")
        sys.stdout.buffer.write(data)


def _worker_main():
    try:
        value = _load_yaml_file_local(Path(sys.argv[1]))
        _validate_transport(value)
    except (yaml.YAMLError, OSError, ValueError) as exc:
        # Do not include source snippets, file contents or credentials.
        _write_response({"ok": False, "error": type(exc).__name__})
        return 0
    try:
        _write_response({"ok": True, "data": value})
    except (yaml.YAMLError, ValueError, OverflowError, RecursionError):
        return 2
    return 0


def load_yaml_file(path: Path):
    """Load a repository YAML file in a killable, isolated Python worker.

    The worker keeps the existing parser budgets and transfers only bounded
    JSON data, never pickle. Ordinary string-keyed mappings, lists and JSON
    scalars round-trip; unsupported types fail closed.
    """
    worker = Path(__file__).resolve()
    # Reuse the already imported PyYAML installation, including --user installs.
    yaml_parent = Path(yaml.__file__).resolve().parent.parent
    bootstrap = (
        "import runpy, sys; "
        "sys.path.insert(0, sys.argv.pop(1)); "
        "runpy.run_path(sys.argv.pop(1), run_name='__main__')"
    )
    try:
        with tempfile.TemporaryDirectory(prefix="gatekeeper-yaml-") as directory:
            # Neither imports nor output files are rooted in the scanned repo.
            with tempfile.TemporaryFile(dir=directory) as output:
                proc = subprocess.run(
                    [
                        sys.executable, "-I", "-c", bootstrap,
                        str(yaml_parent), str(worker), str(path.absolute()),
                    ],
                    cwd=directory,
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.DEVNULL,
                    timeout=YAML_WORKER_SECONDS,
                    check=False,
                )
                if proc.returncode != 0:
                    raise yaml.YAMLError("YAML worker failed or exceeded result budget")
                output.seek(0)
                raw = output.read(MAX_YAML_RESULT_BYTES + 1)
                if len(raw) > MAX_YAML_RESULT_BYTES:
                    raise yaml.YAMLError("YAML worker result exceeds size limit")
    except subprocess.TimeoutExpired as exc:
        raise yaml.YAMLError("YAML worker exceeded hard timeout") from exc
    except OSError as exc:
        raise yaml.YAMLError("YAML worker could not run") from exc
    try:
        response = json.loads(raw)
        if not isinstance(response, dict) or response.get("ok") is not True:
            raise yaml.YAMLError("Invalid YAML or unsupported input in worker")
        if "data" not in response:
            raise yaml.YAMLError("YAML worker returned no data")
        return response["data"]
    except (ValueError, RecursionError) as exc:
        raise yaml.YAMLError("Invalid YAML worker response") from exc


if __name__ == "__main__":
    sys.exit(_worker_main())
