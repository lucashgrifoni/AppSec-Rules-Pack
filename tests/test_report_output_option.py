"""`validate` and `review` write their report to `--output` as UTF-8."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_rules_pack.cli import app

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "rules" / "appsec-baseline.yaml"
EXAMPLE = ROOT / "examples" / "review" / "payments-api-review.yaml"
REVIEW = ["review", str(BASELINE), str(EXAMPLE), "--as-of", "2026-10-05"]
VALIDATE = ["validate", str(BASELINE), "--require-examples", "--fail-on-warnings"]


@pytest.mark.parametrize(
    ("argv", "what"),
    [(VALIDATE, "the validation report"), (REVIEW, "the review report")],
    ids=["validate", "review"],
)
def test_output_holds_exactly_what_stdout_would(argv: list[str], what: str, tmp_path: Path) -> None:
    runner = CliRunner()
    for fmt in ("text", "json"):
        target = tmp_path / "out dir" / f"report.{fmt}"
        to_stdout = runner.invoke(app, [*argv, "--format", fmt])
        to_file = runner.invoke(app, [*argv, "--format", fmt, "-o", str(target)])

        assert to_file.exit_code == to_stdout.exit_code == 0
        assert to_file.output == f"Wrote {what} to {target}.\n"
        assert target.read_bytes() == to_stdout.output.encode("utf-8")


def test_a_failing_review_keeps_exit_1_and_still_writes(tmp_path: Path) -> None:
    target = tmp_path / "report.json"
    late = [*REVIEW[:-1], "2027-01-01", "--format", "json", "-o", str(target)]

    result = CliRunner().invoke(app, late)

    assert result.exit_code == 1
    report = json.loads(target.read_text(encoding="utf-8"))
    assert report["summary"]["ok"] is False
    assert report["summary"]["errors"] == 1


def test_an_empty_directory_still_writes_the_failure(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    target = tmp_path / "report.json"

    result = CliRunner().invoke(app, ["validate", str(empty), "-f", "json", "-o", str(target)])

    assert result.exit_code == 1
    assert json.loads(target.read_text(encoding="utf-8"))["summary"]["ok"] is False


def test_non_ascii_text_is_written_as_utf8(tmp_path: Path) -> None:
    record = tmp_path / "record.yaml"
    text = EXAMPLE.read_text(encoding="utf-8").replace(
        "subject: payments-api", "subject: pagamentos-ção 支付"
    )
    record.write_text(text, encoding="utf-8")
    target = tmp_path / "report.json"

    result = CliRunner().invoke(
        app,
        [
            "review",
            str(BASELINE),
            str(record),
            "--as-of",
            "2026-10-05",
            "-f",
            "json",
            "-o",
            str(target),
        ],
    )

    assert result.exit_code == 0
    assert json.loads(target.read_text(encoding="utf-8"))["review"]["subject"].startswith(
        "pagamentos-ção 支付"
    )


@pytest.mark.parametrize("victim", ["pack", "record"])
def test_output_refuses_to_overwrite_an_input(victim: str, tmp_path: Path) -> None:
    pack = tmp_path / "pack.yaml"
    record = tmp_path / "record.yaml"
    pack.write_bytes(BASELINE.read_bytes())
    record.write_bytes(EXAMPLE.read_bytes())
    target = pack if victim == "pack" else record
    before = target.read_bytes()

    result = CliRunner().invoke(app, ["review", str(pack), str(record), "-o", str(target)])

    assert result.exit_code == 1
    assert "is one of the input files" in result.output
    assert target.read_bytes() == before
