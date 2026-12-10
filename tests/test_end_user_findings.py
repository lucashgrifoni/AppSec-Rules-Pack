"""Regressions found by the end-user validation of 1.1.1 (2026-12-10)."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from appsec_rules_pack.cli import app

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "rules" / "appsec-baseline.yaml"
EXAMPLE = ROOT / "examples" / "review" / "payments-api-review.yaml"
RECORDING_DOC = ROOT / "docs" / "recording-a-review.md"


def test_text_output_survives_an_output_encoding_without_the_characters(tmp_path: Path) -> None:
    """A Windows pipe uses cp1252; a message echoing a CJK rule id used to crash."""

    record = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    record["results"][0]["rule"] = "REGRA-AÇÃO-支付"
    path = tmp_path / "record.yaml"
    path.write_text(yaml.safe_dump(record, allow_unicode=True), encoding="utf-8")
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "NO_COLOR": "1"}
    env.pop("PYTHONUTF8", None)

    result = subprocess.run(
        [sys.executable, "-m", "appsec_rules_pack", "review", str(BASELINE), str(path)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    output = result.stdout.decode("cp1252")

    assert result.returncode == 1
    assert "Traceback" not in output
    assert "UnicodeEncodeError" not in output
    assert "Review failed" in output


def test_export_to_a_directory_says_it_is_a_directory(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["export", "index", str(BASELINE), "-o", str(tmp_path)])

    assert result.exit_code == 1
    assert "it is a directory; give a file path for the output" in result.output


def test_next_hints_quote_paths_with_spaces(tmp_path: Path) -> None:
    runner = CliRunner()
    pack = tmp_path / "my pack.yaml"
    record = tmp_path / "my review.yaml"

    init = runner.invoke(app, ["init", str(pack)])
    init_review = runner.invoke(
        app,
        ["init-review", str(BASELINE), str(record), "--subject", "s", "--reviewer", "r"],
    )

    assert init.exit_code == 0
    assert f'appsec-rules validate "{pack}" ' in init.output
    assert init_review.exit_code == 0
    assert f'"{record}" --fail-on-warnings' in " ".join(init_review.output.split())


def test_recording_doc_command_does_not_depend_on_today(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The documented command must keep exiting 0 after the example exception expires."""

    doc = RECORDING_DOC.read_text(encoding="utf-8")
    example = re.search(r"readme-example:review-record.*?```yaml\n(.*?)```", doc, flags=re.DOTALL)
    command = re.search(r"```bash\n(appsec-rules review [^\n]*)\n```", doc)
    assert example and command
    (tmp_path / "appsec-baseline.yaml").write_bytes(BASELINE.read_bytes())
    (tmp_path / "payments-api-review.yaml").write_text(example.group(1), encoding="utf-8")
    args = shlex.split(command.group(1))[1:]

    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, args)

    assert "--as-of" in args
    assert result.exit_code == 0, result.output
