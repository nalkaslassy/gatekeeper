"""Bounded loading of repository YAML files using SafeLoader."""
from pathlib import Path

import yaml

MAX_YAML_BYTES = 32 * 1024 * 1024
MAX_INTEGER_CHARS = 1024


class BoundedSafeLoader(yaml.SafeLoader):
    """Keep safe construction while limiting integer conversion work."""


def _bounded_int(loader, node):
    if len(node.value) > MAX_INTEGER_CHARS:
        raise yaml.YAMLError("YAML integer exceeds supported length")
    return yaml.SafeLoader.construct_yaml_int(loader, node)


BoundedSafeLoader.add_constructor("tag:yaml.org,2002:int", _bounded_int)


def load_yaml_file(path: Path):
    """Read at most the configured byte limit before safe construction."""
    with path.open("rb") as stream:
        data = stream.read(MAX_YAML_BYTES + 1)
    if len(data) > MAX_YAML_BYTES:
        raise yaml.YAMLError("YAML file exceeds supported size")
    loader = BoundedSafeLoader(data)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()
