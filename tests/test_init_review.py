"""`appsec-rules init-review`: a record to fill in, which cannot pass until it is filled."""

from __future__ import annotations

import copy
import datetime as dt
from pathlib import Path

import yaml
from typer.testing import CliRunner

from appsec_rules_pack.cli import app
from appsec_rules_pack.review import review_payloads

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "rules" / "appsec-baseline.yaml"


def _init(pack: Path, record: Path, *extra: str):
    return runner.invoke(
        app,
        ["init-review", str(pack), str(record), "--subject", "payments-api", "--reviewer", "me"]
        + list(extra),
    )


def test_record_lists_every_enabled_rule_as_open(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"

    result = _init(BASELINE, record, "--subject-ref", "v3.2.0")

    assert result.exit_code == 0, result.output
    pack = yaml.safe_load(BASELINE.read_text(encoding="utf-8"))
    written = yaml.safe_load(record.read_text(encoding="utf-8"))
    assert written["review"] == {
        "pack": "appsec-baseline",
        "pack_version": pack["pack"]["version"],
        "subject": "payments-api",
        "subject_ref": "v3.2.0",
        "reviewer": "me",
        "date": dt.datetime.now(dt.UTC).date().isoformat(),
    }
    assert written["results"] == [
        {"rule": rule["id"], "status": "not-met"}
        for rule in pack["rules"]
        if rule["status"] == "enabled"
    ]


def test_unfilled_record_is_valid_but_fails_the_strict_gate(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"
    _init(BASELINE, record)

    lenient = runner.invoke(app, ["review", str(BASELINE), str(record)])
    strict = runner.invoke(app, ["review", str(BASELINE), str(record), "--fail-on-warnings"])

    assert lenient.exit_code == 0
    assert "29 open" in lenient.stdout
    assert lenient.stdout.count("needs notes saying why") == 29
    assert strict.exit_code == 1


def test_titles_are_comments_that_do_not_change_the_record(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"
    _init(BASELINE, record)

    text = record.read_text(encoding="utf-8")

    assert "  # Enforce server-side object authorization (high, advisory)\n" in text
    assert "--fail-on-warnings fails" in text


def test_only_enabled_rules_are_listed(tmp_path: Path) -> None:
    pack = yaml.safe_load(BASELINE.read_text(encoding="utf-8"))
    pack["rules"][0]["status"] = "draft"
    pack_path = tmp_path / "pack.yaml"
    pack_path.write_text(yaml.safe_dump(pack, sort_keys=False), encoding="utf-8")
    record = tmp_path / "review.yaml"

    result = _init(pack_path, record)

    assert result.exit_code == 0, result.output
    results = yaml.safe_load(record.read_text(encoding="utf-8"))["results"]
    rules = [entry["rule"] for entry in results]
    assert pack["rules"][0]["id"] not in rules
    assert len(rules) == len(pack["rules"]) - 1


def test_values_with_yaml_syntax_survive_the_round_trip(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"
    subject = 'api: "v2" # not a comment, [x], {y}, &anchor'

    result = runner.invoke(
        app,
        ["init-review", str(BASELINE), str(record), "--subject", subject, "--reviewer", "ação"],
    )

    assert result.exit_code == 0, result.output
    written = yaml.safe_load(record.read_text(encoding="utf-8"))
    assert written["review"]["subject"] == subject
    assert written["review"]["reviewer"] == "ação"


def test_existing_file_is_kept_without_force(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"
    record.write_text("keep me\n", encoding="utf-8")

    refused = _init(BASELINE, record)
    forced = _init(BASELINE, record, "--force")

    assert refused.exit_code == 1
    assert "already exists" in refused.output
    assert forced.exit_code == 0
    assert record.read_text(encoding="utf-8").startswith("# Review record")


def test_invalid_pack_is_refused(tmp_path: Path) -> None:
    pack_path = tmp_path / "pack.yaml"
    pack_path.write_text("pack: {}\nrules: []\n", encoding="utf-8")
    record = tmp_path / "review.yaml"

    result = _init(pack_path, record)

    assert result.exit_code == 1
    assert "validation error" in result.output
    assert not record.exists()


def test_value_the_record_schema_rejects_is_refused_before_writing(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"

    result = runner.invoke(
        app,
        ["init-review", str(BASELINE), str(record), "--subject", "x" * 241, "--reviewer", "me"],
    )

    assert result.exit_code == 1
    assert "review.subject: value is too long" in result.output
    assert not record.exists()


def test_writing_over_the_pack_is_refused(tmp_path: Path) -> None:
    pack_path = tmp_path / "pack.yaml"
    pack_path.write_bytes(BASELINE.read_bytes())

    result = _init(pack_path, pack_path, "--force")

    assert result.exit_code == 1
    assert pack_path.read_bytes() == BASELINE.read_bytes()


def test_filled_record_passes_the_strict_gate(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"
    _init(BASELINE, record)
    pack = yaml.safe_load(BASELINE.read_text(encoding="utf-8"))
    filled = yaml.safe_load(record.read_text(encoding="utf-8"))
    for entry in filled["results"]:
        entry["status"] = "not-applicable"
        entry["notes"] = "Out of scope for this test."

    # init-review dates the record today (UTC), so check it on that day.
    result = review_payloads(pack, copy.deepcopy(filled), as_of=dt.datetime.now(dt.UTC).date())

    assert result.issues == ()


def test_header_example_is_a_valid_way_to_fill_rules(tmp_path: Path) -> None:
    # The commented example tells users evidence is a list and notes is one text
    # (issue #8); filled in as shown, those rules stop warning.
    record = tmp_path / "review.yaml"
    _init(BASELINE, record)
    text = record.read_text(encoding="utf-8")
    start = text.index("#   - rule: <rule id>")
    example = []
    for line in text[start:].splitlines():
        if not line.startswith("#   "):
            break
        example.append(line[len("#   "):])
    filled = yaml.safe_load("\n".join(example))
    assert [item["status"] for item in filled] == ["met", "not-applicable"]
    assert isinstance(filled[0]["evidence"], list)
    assert isinstance(filled[1]["notes"], str)

    written = yaml.safe_load(text)
    first, second = written["results"][0]["rule"], written["results"][1]["rule"]
    filled[0]["rule"], filled[1]["rule"] = first, second
    written["results"][:2] = filled
    record.write_text(yaml.safe_dump(written, sort_keys=False), encoding="utf-8")

    result = runner.invoke(app, ["review", str(BASELINE), str(record)])

    assert result.exit_code == 0, result.output
    assert "27 open" in result.stdout
    assert result.stdout.count("needs notes saying why") == 27


def test_without_marks_only_rules_that_need_the_missing_capability(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"

    result = _init(BASELINE, record, "--without", "browser")

    assert result.exit_code == 0, result.output
    pack = yaml.safe_load(BASELINE.read_text(encoding="utf-8"))
    browser_only = {
        rule["id"]
        for rule in pack["rules"]
        if rule["status"] == "enabled" and rule.get("applies_when") == ["browser"]
    }
    assert browser_only == {
        "APPSEC-SESSION-001",
        "APPSEC-CSRF-001",
        "APPSEC-XSS-001",
        "APPSEC-REDIRECT-001",
    }
    written = yaml.safe_load(record.read_text(encoding="utf-8"))
    for result_entry in written["results"]:
        if result_entry["rule"] in browser_only:
            assert result_entry["status"] == "not-applicable"
            assert "--without browser" in result_entry["notes"]
        else:
            assert result_entry == {"rule": result_entry["rule"], "status": "not-met"}

    review = runner.invoke(app, ["review", str(BASELINE), str(record)])
    assert "25 open" in review.stdout
    assert review.stdout.count("needs notes saying why") == 25


def test_without_is_off_by_default(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"
    _init(BASELINE, record)

    written = yaml.safe_load(record.read_text(encoding="utf-8"))

    assert {entry["status"] for entry in written["results"]} == {"not-met"}


def test_unknown_capability_is_a_usage_error(tmp_path: Path) -> None:
    record = tmp_path / "review.yaml"

    result = _init(BASELINE, record, "--without", "desktop")

    assert result.exit_code == 2
    assert not record.exists()


def test_cli_capabilities_match_the_rule_schema() -> None:
    import json

    from appsec_rules_pack.cli import CAPABILITY_MEANING, Capability

    schema_path = ROOT / "src" / "appsec_rules_pack" / "schemas" / "appsec-rule.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    enum = schema["$defs"]["rule"]["properties"]["applies_when"]["items"]["enum"]

    assert [c.value for c in Capability] == enum
    assert set(CAPABILITY_MEANING) == set(Capability)
