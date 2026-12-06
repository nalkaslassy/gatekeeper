"""Resource-limited loading of repository YAML files using SafeLoader."""
from pathlib import Path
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


def load_yaml_file(path: Path):
    """Read bounded input; parse using safe constructors and resource budgets."""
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
