"""File loading helpers for AppSec rules pack validation.

Rule packs are untrusted input: they arrive in pull requests and are validated by CI.
The loader therefore narrows YAML to what a rules pack needs. It refuses aliases,
because alias expansion turns a few hundred bytes into millions of nodes (CWE-776) and
lets a pack refer to itself. It refuses duplicate mapping keys, because PyYAML keeps
the last value silently, so a reviewer could read one value while another one wins.
It also refuses files larger than ``MAX_RULES_FILE_BYTES`` before parsing them, and
reports an unquoted date that is not a real day as a YAML error instead of letting
PyYAML's ValueError escape.

Parsing uses libyaml when PyYAML was built with it, which is about twenty times faster
on large packs. libyaml has its own nesting limit and keeps an alias as a shared node
instead of expanding it. A file it rejects, or one with an alias, is parsed again with
the pure-Python loader, so every error keeps the same message and position whichever
parser is installed.
"""

from pathlib import Path
from typing import Any

import yaml
from yaml.composer import ComposerError
from yaml.constructor import ConstructorError, SafeConstructor
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

MAX_RULES_FILE_BYTES = 10 * 1024 * 1024


class RulesFileTooLargeError(yaml.MarkedYAMLError):
    """Raised when a rules file exceeds ``MAX_RULES_FILE_BYTES``."""


class _RulesPackConstruction(SafeConstructor):
    """Constructor overrides shared by the pure-Python and the libyaml loaders."""

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in seen
            except TypeError:
                # An unhashable key fails in the base constructor with its own message.
                continue
            if duplicate:
                raise ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"duplicate key {_key_label(key)}",
                    key_node.start_mark,
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)

    def construct_yaml_timestamp(self, node: ScalarNode) -> Any:
        try:
            return super().construct_yaml_timestamp(node)
        except ValueError as error:
            raise ConstructorError(
                None,
                None,
                f"{_key_label(node.value)} is not a valid date or timestamp ({error})",
                node.start_mark,
            ) from error


class _RulesPackLoader(_RulesPackConstruction, yaml.SafeLoader):
    """SafeLoader that rejects aliases and duplicate mapping keys."""

    def compose_node(self, parent: Node | None, index: Any) -> Node | None:
        if self.check_event(AliasEvent):
            event = self.peek_event()
            raise ComposerError(
                None,
                None,
                "YAML aliases are not supported in rules packs",
                event.start_mark,
            )
        return super().compose_node(parent, index)


# SafeLoader looks constructors up in a per-class registry, so the override above has to
# be registered for the timestamp tag to take effect.
_RulesPackLoader.add_constructor(
    "tag:yaml.org,2002:timestamp", _RulesPackLoader.construct_yaml_timestamp
)

_FAST_LOADER: Any = None
if getattr(yaml, "__with_libyaml__", False):

    class _FastRulesPackLoader(_RulesPackConstruction, yaml.CSafeLoader):
        """libyaml loader with the same constructor overrides; aliases are checked after."""

    _FastRulesPackLoader.add_constructor(
        "tag:yaml.org,2002:timestamp", _FastRulesPackLoader.construct_yaml_timestamp
    )
    _FAST_LOADER = _FastRulesPackLoader


def _has_shared_node(root: Node | None) -> bool:
    """Return whether a composed tree reaches a node twice, which is what an alias makes."""

    seen: set[int] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if node is None:
            continue
        if id(node) in seen:
            return True
        seen.add(id(node))
        if isinstance(node, MappingNode):
            for key, value in node.value:
                stack.extend((key, value))
        elif isinstance(node, SequenceNode):
            stack.extend(node.value)
    return False


def _parse(path: Path, *, construct: bool) -> tuple[Node | None, Any]:
    """Compose a rules file and, when asked, construct its data.

    The fast path returns only when libyaml accepts the file and it holds no alias. Any
    other outcome falls through to the pure-Python loader, which raises the canonical
    error for the same file.
    """

    if _FAST_LOADER is not None:
        with path.open("r", encoding="utf-8") as handle:
            fast = _FAST_LOADER(handle)
            try:
                root = fast.get_single_node()
                if not _has_shared_node(root):
                    data = fast.construct_document(root) if construct and root else None
                    return root, data
            except (yaml.YAMLError, RecursionError):
                pass
            finally:
                fast.dispose()

    with path.open("r", encoding="utf-8") as handle:
        loader = _RulesPackLoader(handle)
        try:
            root = loader.get_single_node()
            data = loader.construct_document(root) if construct and root else None
            return root, data
        finally:
            loader.dispose()


def _key_label(key: Any) -> str:
    text = str(key)
    return repr(text if len(text) <= 60 else text[:57] + "...")


Position = tuple[int, int]


def yaml_positions(path: Path) -> dict[tuple[Any, ...], Position]:
    """Map the path of every node in a rules file to its 1-based line and column.

    Paths use the same keys and list indexes as validation issues, so an issue can be
    located in the file it came from. Call it only on a file that already loaded.
    """

    root, _ = _parse(path, construct=False)

    positions: dict[tuple[Any, ...], Position] = {}
    stack: list[tuple[tuple[Any, ...], Node | None]] = [((), root)]
    while stack:
        node_path, node = stack.pop()
        if node is None:
            continue
        positions[node_path] = (node.start_mark.line + 1, node.start_mark.column + 1)
        if isinstance(node, MappingNode):
            stack.extend(
                ((*node_path, key.value), value)
                for key, value in node.value
                if isinstance(key, ScalarNode)
            )
        elif isinstance(node, SequenceNode):
            stack.extend(((*node_path, index), item) for index, item in enumerate(node.value))
    return positions


def load_yaml_file(path: Path) -> Any:
    """Load a rules pack YAML file with safe, restricted parsing."""

    size = path.stat().st_size
    if size > MAX_RULES_FILE_BYTES:
        raise RulesFileTooLargeError(
            problem=(
                f"file is {size} bytes; the maximum supported rules file size is "
                f"{MAX_RULES_FILE_BYTES} bytes"
            )
        )

    # Same sequence yaml.safe_load uses, with the restricted loader classes.
    return _parse(path, construct=True)[1]
