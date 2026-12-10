"""The libyaml fast path must load exactly what the pure-Python loader loads."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from appsec_rules_pack import loader
from appsec_rules_pack.validator import validate_rules_file

ROOT = Path(__file__).resolve().parents[1]
YAML_FILES = sorted(
    path
    for folder in ("rules", "examples", "tests/fixtures")
    for path in (ROOT / folder).rglob("*.y*ml")
)

needs_libyaml = pytest.mark.skipif(
    loader._FAST_LOADER is None, reason="PyYAML was built without libyaml"
)


def _outcome(path: Path) -> tuple[str, object]:
    try:
        return "data", (loader.load_yaml_file(path), loader.yaml_positions(path))
    except (yaml.YAMLError, RecursionError, UnicodeDecodeError) as error:
        return "error", (type(error).__name__, str(error))


@needs_libyaml
@pytest.mark.parametrize("path", YAML_FILES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_fast_and_pure_loaders_agree(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fast = _outcome(path)
    monkeypatch.setattr(loader, "_FAST_LOADER", None)
    pure = _outcome(path)

    assert fast == pure


@needs_libyaml
def test_an_alias_is_refused_on_the_fast_path_with_the_pure_message(tmp_path: Path) -> None:
    path = tmp_path / "alias.yaml"
    path.write_text("pack: &p {id: x}\nrules:\n  - *p\n", encoding="utf-8")

    [issue] = validate_rules_file(path).issues

    assert issue.code == "yaml-invalid"
    assert issue.message == (
        "could not parse YAML file: YAML aliases are not supported in rules packs"
    )
    assert (issue.line, issue.column) == (3, 5)


@needs_libyaml
def test_the_fast_path_parses_a_valid_pack_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    pure = loader._RulesPackLoader

    class CountingLoader(pure):  # type: ignore[misc, valid-type]
        def __init__(self, stream: object) -> None:
            calls.append("pure")
            super().__init__(stream)

    monkeypatch.setattr(loader, "_RulesPackLoader", CountingLoader)

    assert loader.load_yaml_file(ROOT / "rules" / "appsec-baseline.yaml")["rules"]
    assert calls == []


def test_without_libyaml_the_pure_loader_still_works(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "_FAST_LOADER", None)

    result = validate_rules_file(ROOT / "rules" / "appsec-baseline.yaml", require_examples=True)

    assert result.ok
    assert result.rule_count == 29


@needs_libyaml
def test_deep_nesting_takes_the_pure_path_whatever_libyaml_allows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Older libyaml has no nesting limit; depth must not decide which parser answers."""

    path = tmp_path / "deep.yaml"
    depth = loader.FAST_PATH_MAX_DEPTH + 36
    path.write_text("pack: " + "[" * depth + "]" * depth + "\n", encoding="utf-8")
    calls: list[str] = []
    pure = loader._RulesPackLoader

    class CountingLoader(pure):  # type: ignore[misc, valid-type]
        def __init__(self, stream: object) -> None:
            calls.append("pure")
            super().__init__(stream)  # type: ignore[arg-type]

    monkeypatch.setattr(loader, "_RulesPackLoader", CountingLoader)
    loader.load_yaml_file(path)

    assert calls == ["pure"]
