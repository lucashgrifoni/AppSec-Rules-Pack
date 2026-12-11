"""Unit tests for YAML loading helpers."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from appsec_rules_pack.loader import load_yaml_file


def test_load_yaml_file_parses_mapping(tmp_path: Path) -> None:
    target = tmp_path / "pack.yaml"
    target.write_text("pack:\n  id: demo\n", encoding="utf-8")

    assert load_yaml_file(target) == {"pack": {"id": "demo"}}


def test_load_yaml_file_missing_file_raises_oserror(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        load_yaml_file(tmp_path / "does-not-exist.yaml")


def test_load_yaml_file_malformed_raises_yaml_error(tmp_path: Path) -> None:
    target = tmp_path / "broken.yaml"
    target.write_text("pack: [unterminated\n", encoding="utf-8")

    with pytest.raises(yaml.YAMLError):
        load_yaml_file(target)


@pytest.mark.parametrize("fast", [True, False], ids=["libyaml", "pure-python"])
def test_a_long_base_60_integer_is_refused_before_it_burns_cpu(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fast: bool
) -> None:
    """PyYAML builds a YAML 1.1 base-60 integer in time quadratic in its ':' groups.

    SNYK-PYTHON-PYYAML-23352466 (CVE-2026-142207): a 10 MiB pack of `59:59:...` keeps the
    validator busy for over an hour. Rules packs never need such a number.
    """

    from appsec_rules_pack import loader
    from appsec_rules_pack.validator import validate_rules_file

    if not fast:
        monkeypatch.setattr(loader, "_FAST_LOADER", None)
    target = tmp_path / "pack.yaml"
    target.write_text("pack:\n  since: " + ":".join(["59"] * 100_000) + "\n", encoding="utf-8")

    with pytest.raises(yaml.YAMLError, match="too many ':' groups"):
        load_yaml_file(target)
    [issue] = validate_rules_file(target).issues
    assert issue.code == "yaml-invalid"
    assert (issue.line, issue.column) == (2, 10)


@pytest.mark.parametrize("fast", [True, False], ids=["libyaml", "pure-python"])
def test_a_short_base_60_integer_still_loads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fast: bool
) -> None:
    from appsec_rules_pack import loader

    if not fast:
        monkeypatch.setattr(loader, "_FAST_LOADER", None)
    target = tmp_path / "pack.yaml"
    target.write_text("a: 1:30:00\nb: 42\n", encoding="utf-8")

    assert load_yaml_file(target) == {"a": 5400, "b": 42}


@pytest.mark.parametrize("fast", [True, False], ids=["libyaml", "pure-python"])
def test_a_long_base_60_float_is_a_yaml_error_not_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fast: bool
) -> None:
    """PyYAML overflows on a base-60 float with a few hundred groups (OverflowError)."""

    from appsec_rules_pack import loader

    if not fast:
        monkeypatch.setattr(loader, "_FAST_LOADER", None)
    target = tmp_path / "pack.yaml"
    target.write_text("x: " + ":".join(["59"] * 400) + ".5\n", encoding="utf-8")

    with pytest.raises(yaml.YAMLError, match="too many ':' groups"):
        load_yaml_file(target)


def test_a_short_base_60_float_still_loads(tmp_path: Path) -> None:
    target = tmp_path / "pack.yaml"
    target.write_text("x: 1:30:00.5\n", encoding="utf-8")

    assert load_yaml_file(target) == {"x": 5400.5}
