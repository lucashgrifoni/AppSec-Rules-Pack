"""Typer command-line interface for AppSec rules pack validation."""

import datetime as dt
import json
import os
import re
import stat
import sys
from enum import StrEnum
from importlib import resources
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml

from appsec_rules_pack import __version__
from appsec_rules_pack.exporter import build_index
from appsec_rules_pack.loader import load_yaml_file
from appsec_rules_pack.reporter import build_coverage
from appsec_rules_pack.review import ReviewResult, review_files, review_payloads
from appsec_rules_pack.sarif_export import build_sarif
from appsec_rules_pack.semgrep_scaffold import (
    PATTERN_PLACEHOLDER,
    build_semgrep_scaffold,
)
from appsec_rules_pack.validator import (
    ValidationIssue,
    ValidationResult,
    validate_rules_file,
    validate_rules_files,
)

# Typer's rich tracebacks print local variables, which for this tool means the content
# of the rules pack, into CI logs. Unexpected errors must not echo pack content.
_TYPER_SETTINGS: dict[str, Any] = {
    "pretty_exceptions_show_locals": False,
    # Join the hard-wrapped lines of each docstring paragraph, so help text reflows to
    # the terminal width instead of breaking mid-sentence.
    "rich_markup_mode": "markdown",
}

app = typer.Typer(help="Validate AppSec rules pack files.", **_TYPER_SETTINGS)
export_app = typer.Typer(
    help="Derive machine-readable artifacts from rules packs.", **_TYPER_SETTINGS
)
app.add_typer(export_app, name="export")
report_app = typer.Typer(
    help="Derive coverage and summary reports from rules packs.", **_TYPER_SETTINGS
)
app.add_typer(report_app, name="report")


class OutputFormat(StrEnum):
    """Supported validation output formats."""

    text = "text"
    json = "json"


RulesPathArg = Annotated[
    Path,
    typer.Argument(exists=True, file_okay=True, dir_okay=True),
]
RulesPathsArg = Annotated[
    list[Path],
    typer.Argument(
        exists=True,
        file_okay=True,
        dir_okay=True,
        help="Pack files or directories of packs; duplicate rule ids are checked across all.",
    ),
]
FailOnWarningsOpt = Annotated[
    bool,
    typer.Option(
        "--fail-on-warnings",
        help="Return a non-zero exit code when warnings are present.",
    ),
]
RequireExamplesOpt = Annotated[
    bool,
    typer.Option(
        "--require-examples",
        help="Warn when an enabled rule has no compliant and violating examples.",
    ),
]
FormatOpt = Annotated[
    OutputFormat,
    typer.Option(
        "--format",
        "-f",
        help="Output format: text (default) or json.",
    ),
]
RULE_FILE_SUFFIXES = frozenset((".yaml", ".yml"))
# Format markers of the JSON reports; see schemas/validation-report.schema.json and
# schemas/review-report.schema.json. Additive changes keep v1.
VALIDATION_REPORT_SCHEMA = "appsec-rules-validation/v1"
REVIEW_REPORT_SCHEMA = "appsec-rules-review/v1"

SEMGREP_HEADER = (
    "# Reference Semgrep scaffold derived from the AppSec Rules Pack (derivation only).\n"
    "# NOT a runnable ruleset: the source rules are engine-agnostic review rules with no\n"
    "# detection patterns (see ADR-0001). Replace each rule's placeholder pattern-regex\n"
    f"# ('{PATTERN_PLACEHOLDER}') with a real detection before use. Only enabled rules are\n"
    "# emitted. Regenerate: appsec-rules export semgrep <rules> -o <out>.semgrep.yaml\n"
)


class IndexFormat(StrEnum):
    """Supported export index formats."""

    json = "json"


IndexFormatOpt = Annotated[
    IndexFormat,
    typer.Option("--format", "-f", help="Index output format (json)."),
]
IndexOutputOpt = Annotated[
    Path | None,
    typer.Option("--output", "-o", help="Write the result to this file instead of stdout."),
]


def _issue_path_str(issue: ValidationIssue) -> str:
    return ".".join(str(part) for part in issue.path) if issue.path else "<root>"


def _format_issue(issue: ValidationIssue) -> str:
    where = f" (line {issue.line}, column {issue.column})" if issue.line is not None else ""
    return f"{issue.level.upper()} {_issue_path_str(issue)}: {issue.message}{where}"


def _issue_entry(issue: ValidationIssue) -> dict[str, Any]:
    return {
        "level": issue.level,
        "code": issue.code,
        "rule_id": issue.rule_id,
        "path": _issue_path_str(issue),
        "line": issue.line,
        "column": issue.column,
        "message": issue.message,
    }


def _display_path(base_path: Path, file_path: Path) -> str:
    # Forward slashes on every platform, so a report reads the same on Windows and Linux.
    if base_path.is_file():
        return file_path.name
    try:
        return file_path.relative_to(base_path).as_posix()
    except ValueError:
        return file_path.as_posix()


def _format_file_issue(display: str, issue: ValidationIssue) -> str:
    return f"{display}: {_format_issue(issue)}"


_PLAIN_ARG = re.compile(r"[\w./\\:+-]+")


def _command_arg(value: object) -> str:
    """Quote a path for a copy-paste command hint when it holds spaces or shell syntax.

    Double quotes work for such paths in bash, zsh, cmd, and PowerShell alike.
    """

    text = str(value)
    return text if _PLAIN_ARG.fullmatch(text) else f'"{text}"'


def _write_document(output: Path, document: str, inputs: tuple[Path, ...] = ()) -> None:
    """Write a derived document, reporting write failures as an actionable CLI error.

    Pointing ``--output`` at an existing directory, or at any path that cannot be
    written, used to escape as a raw Python traceback (``PermissionError`` on Windows,
    ``IsADirectoryError`` on POSIX). Pointing it at one of the input packs replaced the
    pack with the derived document, so that is refused. The caller keeps its own
    success message.
    """

    target = output.resolve()
    if any(target == source.resolve() for source in inputs):
        typer.echo(
            f"Write failed: {output} is one of the input files; "
            "choose a different output path.",
            err=True,
        )
        raise typer.Exit(code=1)

    if output.is_dir():
        typer.echo(
            f"Write failed: cannot write to {output}: it is a directory; "
            "give a file path for the output.",
            err=True,
        )
        raise typer.Exit(code=1)

    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(document, encoding="utf-8", newline="\n")
    except OSError as error:
        reason = error.strerror or str(error)
        typer.echo(f"Write failed: cannot write to {output}: {reason}.", err=True)
        raise typer.Exit(code=1) from error


def _emit(document: str, output: Path | None, inputs: tuple[Path, ...], what: str) -> None:
    """Print a report, or write it as UTF-8 to ``--output`` and say where it went.

    A file written by the CLI is UTF-8 whatever the shell does with a redirect; Windows
    PowerShell 5.1 turns ``> report.json`` into UTF-16.
    """

    if output is None:
        typer.echo(document, nl=False)
        return
    _write_document(output, document, inputs)
    typer.echo(f"Wrote {what} to {output}.")


def _load_payloads(rule_files: tuple[Path, ...], action: str) -> list[Any]:
    """Load rule files for derivation, reporting read failures as actionable CLI errors.

    A file that cannot be read, decoded as UTF-8, or parsed as YAML used to escape as a
    raw Python traceback from the export and report commands. Judging pack structure
    stays in ``validate``; this only guards the file-to-payload step.
    """

    payloads: list[Any] = []
    for rule_file in rule_files:
        try:
            payloads.append(load_yaml_file(rule_file))
        except OSError as error:
            reason = error.strerror or str(error)
            typer.echo(f"{action} failed: could not read {rule_file}: {reason}.", err=True)
            raise typer.Exit(code=1) from error
        except UnicodeDecodeError as error:
            typer.echo(
                f"{action} failed: could not decode {rule_file} as UTF-8: {error.reason}.",
                err=True,
            )
            raise typer.Exit(code=1) from error
        except RecursionError as error:
            typer.echo(
                f"{action} failed: could not parse YAML in {rule_file}: "
                "nesting depth exceeds the supported limit.",
                err=True,
            )
            raise typer.Exit(code=1) from error
        except yaml.YAMLError as error:
            problem = getattr(error, "problem", None) or "invalid YAML"
            typer.echo(
                f"{action} failed: could not parse YAML in {rule_file}: {problem}.",
                err=True,
            )
            raise typer.Exit(code=1) from error
    return payloads


def _dump_json(document: Any, action: str) -> str:
    """Serialize a derived document, reporting unrepresentable values as a CLI error.

    Exports skip validation, so a malformed pack can carry values JSON cannot hold, such
    as an unquoted YAML date. That used to escape as a raw traceback.
    """

    try:
        return json.dumps(document, indent=2) + "\n"
    except (TypeError, ValueError) as error:
        typer.echo(
            f"{action} failed: the rules pack contains a value JSON cannot represent "
            f"({error}). Run `validate` to find it.",
            err=True,
        )
        raise typer.Exit(code=1) from error


def _is_directory_link(path: Path) -> bool:
    # A Windows junction is a reparse point that is_symlink() does not report.
    if path.is_symlink():
        return True
    attributes = getattr(os.lstat(path), "st_file_attributes", 0)
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _iter_rule_files(path: Path) -> tuple[Path, ...]:
    """List the YAML files under ``path``, without entering linked directories.

    A directory symlink or junction can point outside the tree, or back into it and loop,
    so the walk does not descend into one. A path given directly is always read.
    """

    if path.is_file():
        return (path,)

    found: list[Path] = []
    for root, directories, files in os.walk(path, followlinks=False):
        directories[:] = [name for name in directories if not _is_directory_link(Path(root, name))]
        found.extend(
            Path(root, name) for name in files if Path(name).suffix.lower() in RULE_FILE_SUFFIXES
        )
    return tuple(sorted(found, key=lambda file_path: str(file_path).lower()))


def _plural(count: int, singular: str, plural: str) -> str:
    noun = singular if count == 1 else plural
    return f"{count} {noun}"


def _summarize(results: tuple[ValidationResult, ...]) -> tuple[int, int, int]:
    rule_count = sum(result.rule_count for result in results)
    error_count = sum(result.error_count for result in results)
    warning_count = sum(result.warning_count for result in results)
    return rule_count, error_count, warning_count


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"appsec-rules {__version__}")
        raise typer.Exit()


VersionOpt = Annotated[
    bool,
    typer.Option(
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the installed version and exit.",
    ),
]


@app.callback()
def main(version: VersionOpt = False) -> None:
    """Run AppSec rules pack commands."""

    _tolerate_output_encoding()


def _tolerate_output_encoding() -> None:
    """Escape characters the output encoding cannot hold instead of crashing.

    On Windows, a pipe or a redirect uses the ANSI code page (cp1252 on most systems).
    A message that repeats a record value or a path outside that code page used to
    abort the command with a UnicodeEncodeError traceback.
    """

    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def _build_report(
    display: dict[Path, str],
    file_results: tuple[tuple[Path, ValidationResult], ...],
) -> dict:
    rule_count, error_count, warning_count = _summarize(tuple(result for _, result in file_results))
    files = [
        {
            "path": display[rule_file],
            "rules": result.rule_count,
            "errors": result.error_count,
            "warnings": result.warning_count,
            "issues": [_issue_entry(issue) for issue in result.issues],
        }
        for rule_file, result in file_results
    ]
    return {
        "schema": VALIDATION_REPORT_SCHEMA,
        "summary": {
            "files": len(file_results),
            "rules": rule_count,
            "errors": error_count,
            "warnings": warning_count,
        },
        "files": files,
    }


@app.command()
def validate(
    rules_paths: RulesPathsArg,
    fail_on_warnings: FailOnWarningsOpt = False,
    require_examples: RequireExamplesOpt = False,
    output_format: FormatOpt = OutputFormat.text,
    output: IndexOutputOpt = None,
) -> None:
    """Validate YAML rules pack files, or every pack in the given directories."""

    # Each file is reported relative to the path it was found under; a file reached
    # through two arguments is validated once.
    display: dict[Path, str] = {}
    seen: set[Path] = set()
    for rules_path in rules_paths:
        for rule_file in _iter_rule_files(rules_path):
            resolved = rule_file.resolve()
            if resolved not in seen:
                seen.add(resolved)
                display[rule_file] = _display_path(rules_path, rule_file)
    rule_files = tuple(display)
    # The paths as given, like every other message that names a path.
    searched = ", ".join(str(rules_path) for rules_path in rules_paths)
    if not rule_files:
        if output_format is OutputFormat.json:
            document = json.dumps(
                {
                    "schema": VALIDATION_REPORT_SCHEMA,
                    "summary": {
                        "files": 0,
                        "rules": 0,
                        "errors": 1,
                        "warnings": 0,
                        "ok": False,
                    },
                    "files": [],
                    "error": f"no YAML rule files found in {searched}",
                },
                indent=2,
            )
        else:
            document = f"Validation failed: no YAML rule files found in {searched}."
        _emit(document + "\n", output, (), "the validation report")
        raise typer.Exit(code=1)

    if len(rule_files) == 1:
        file_results = (
            (rule_files[0], validate_rules_file(rule_files[0], require_examples=require_examples)),
        )
    else:
        file_results = validate_rules_files(rule_files, require_examples=require_examples)

    rule_count, error_count, warning_count = _summarize(tuple(result for _, result in file_results))
    ok = error_count == 0
    passed = ok and not (fail_on_warnings and warning_count)

    if output_format is OutputFormat.json:
        report = _build_report(display, file_results)
        report["summary"]["ok"] = passed
        lines = [json.dumps(report, indent=2)]
    else:
        lines = [
            _format_file_issue(display[rule_file], issue)
            for rule_file, result in file_results
            for issue in result.issues
        ]
        file_summary = _plural(len(rule_files), "file", "files")
        verdict = "passed" if passed else "failed"
        lines.append(
            f"Validation {verdict}: {file_summary}, {_plural(rule_count, 'rule', 'rules')}, "
            f"{_plural(error_count, 'error', 'errors')}, "
            f"{_plural(warning_count, 'warning', 'warnings')}."
        )
    _emit("\n".join(lines) + "\n", output, rule_files, "the validation report")
    if not passed:
        raise typer.Exit(code=1)


@export_app.command("index")
def export_index(
    rules_path: RulesPathArg,
    output_format: IndexFormatOpt = IndexFormat.json,
    output: IndexOutputOpt = None,
) -> None:
    """Derive a machine-readable JSON index from a rules pack file or directory.

    Derivation only: this reads pack and rule metadata and never executes rules.
    """

    rule_files = _iter_rule_files(rules_path)
    if not rule_files:
        typer.echo(f"Export failed: no YAML rule files found in {rules_path}.", err=True)
        raise typer.Exit(code=1)

    index = build_index(_load_payloads(rule_files, "Export"))
    document = _dump_json(index, "Export")

    if output is not None:
        _write_document(output, document, rule_files)
        typer.echo(f"Wrote index for {_plural(len(rule_files), 'file', 'files')} to {output}.")
        return

    typer.echo(document, nl=False)


@export_app.command("semgrep")
def export_semgrep(
    rules_path: RulesPathArg,
    output: IndexOutputOpt = None,
) -> None:
    """Derive a NON-RUNNABLE reference Semgrep scaffold (derivation only).

    The scaffold carries rule metadata but placeholder patterns; it is not a working
    ruleset and must have real detections added before use (see ADR-0001).
    """

    rule_files = _iter_rule_files(rules_path)
    if not rule_files:
        typer.echo(f"Export failed: no YAML rule files found in {rules_path}.", err=True)
        raise typer.Exit(code=1)

    scaffold = build_semgrep_scaffold(_load_payloads(rule_files, "Export"))
    body = yaml.safe_dump(scaffold, sort_keys=False, allow_unicode=True)
    document = SEMGREP_HEADER + body

    if output is not None:
        _write_document(output, document, rule_files)
        typer.echo(
            f"Wrote Semgrep scaffold for {_plural(len(rule_files), 'file', 'files')} to {output}."
        )
        return

    typer.echo(document, nl=False)


@export_app.command("sarif")
def export_sarif(
    rules_path: RulesPathArg,
    output: IndexOutputOpt = None,
) -> None:
    """Derive a SARIF 2.1.0 rule-catalog (reportingDescriptors, no results).

    The pack does not execute, so the SARIF ``results`` array is intentionally empty;
    this publishes the rule catalog and metadata for SARIF-aware tools (see ADR-0001).
    """

    rule_files = _iter_rule_files(rules_path)
    if not rule_files:
        typer.echo(f"Export failed: no YAML rule files found in {rules_path}.", err=True)
        raise typer.Exit(code=1)

    sarif = build_sarif(_load_payloads(rule_files, "Export"))
    document = _dump_json(sarif, "Export")

    if output is not None:
        _write_document(output, document, rule_files)
        typer.echo(
            f"Wrote SARIF rule-catalog for {_plural(len(rule_files), 'file', 'files')} to {output}."
        )
        return

    typer.echo(document, nl=False)


@report_app.command("coverage")
def report_coverage(
    rules_path: RulesPathArg,
    output_format: FormatOpt = OutputFormat.text,
    output: IndexOutputOpt = None,
) -> None:
    """Report framework-mapping coverage across a rules pack.

    Derivation only: this summarizes mapping metadata and never executes rules.
    """

    rule_files = _iter_rule_files(rules_path)
    if not rule_files:
        typer.echo(f"Report failed: no YAML rule files found in {rules_path}.", err=True)
        raise typer.Exit(code=1)

    coverage = build_coverage(_load_payloads(rule_files, "Report"))

    if coverage["rules"] == 0:
        # The report is derived without schema validation, so a pack whose `rules` key is
        # missing or malformed still produces a clean-looking 0/0 report. Say so on stderr
        # rather than letting an empty report read as a healthy one. The exit code stays 0:
        # reporting is derivation, and `validate` is what judges pack structure.
        typer.echo(
            f"Warning: no rules found in {rules_path}; the coverage report is empty. "
            "Run `validate` to check the pack structure.",
            err=True,
        )

    if output_format is OutputFormat.json:
        document = _dump_json(coverage, "Report")
        if output is not None:
            _write_document(output, document, rule_files)
            typer.echo(f"Wrote coverage report to {output}.")
            return
        typer.echo(document, nl=False)
        return

    total = coverage["rules"]
    lines = [f"Mapping coverage for {_plural(total, 'rule', 'rules')}:"]
    for framework, stats in coverage["frameworks"].items():
        covered = stats["covered"]
        pct = round(100 * covered / total) if total else 0
        line = f"  {framework:<22} {covered}/{total}  ({pct}%)"
        if stats["missing"]:
            line += "  missing: " + ", ".join(stats["missing"])
        lines.append(line)
    if coverage["categories"]:
        cats = ", ".join(f"{name}={count}" for name, count in coverage["categories"].items())
        lines.append(f"Categories: {cats}")

    document = "\n".join(lines) + "\n"
    if output is not None:
        # `--output` in the default text mode used to be silently ignored; the text
        # report now lands in the file exactly like the JSON variant does.
        _write_document(output, document, rule_files)
        typer.echo(f"Wrote coverage report to {output}.")
        return
    typer.echo(document, nl=False)


ReviewInputArg = Annotated[
    Path,
    typer.Argument(exists=True, file_okay=True, dir_okay=False),
]
AsOfOpt = Annotated[
    str | None,
    typer.Option(
        "--as-of",
        metavar="YYYY-MM-DD",
        help="Check exception expiry as of this date instead of today (UTC).",
    ),
]


def _parse_as_of(value: str | None) -> dt.date:
    if value is None:
        return dt.datetime.now(dt.UTC).date()
    try:
        return dt.date.fromisoformat(value)
    except ValueError as error:
        raise typer.BadParameter(
            "expected a date in YYYY-MM-DD format", param_hint="--as-of"
        ) from error


def _review_report(result: ReviewResult, passed: bool) -> dict:
    counts = result.status_counts()
    results = []
    for outcome in result.outcomes:
        entry: dict[str, Any] = {
            "rule_id": outcome.rule_id,
            "title": outcome.title,
            "severity": outcome.severity,
            "effective_severity": outcome.effective_severity,
            "enforcement": outcome.enforcement,
            "status": outcome.status,
            "evidence": list(outcome.evidence),
            "exception": outcome.exception,
        }
        if outcome.notes is not None:
            entry["notes"] = outcome.notes
        if outcome.assessed_severity is not None:
            entry["assessed_severity"] = outcome.assessed_severity
        entry.update(outcome.extensions)
        results.append(entry)
    return {
        "schema": REVIEW_REPORT_SCHEMA,
        "pack": {"id": result.pack_id, "version": result.pack_version},
        "review": result.review,
        "as_of": result.as_of.isoformat(),
        "summary": {
            "rules": len(result.outcomes),
            "met": counts["met"],
            "not_met": counts["not-met"],
            "not_applicable": counts["not-applicable"],
            "excepted": counts["excepted"],
            "unreviewed": counts["unreviewed"],
            "open_by_enforcement": result.open_counts("enforcement"),
            "open_by_severity": result.open_counts("severity"),
            "open_by_effective_severity": result.open_counts("effective_severity"),
            "errors": result.error_count,
            "warnings": result.warning_count,
            "ok": passed,
        },
        "results": results,
        "issues": [_issue_entry(issue) for issue in result.issues],
    }


@app.command()
def review(
    pack: ReviewInputArg,
    record: ReviewInputArg,
    as_of: AsOfOpt = None,
    fail_on_warnings: FailOnWarningsOpt = False,
    output_format: FormatOpt = OutputFormat.text,
    output: IndexOutputOpt = None,
) -> None:
    """Check a review record against the rules pack it was made with.

    The record says, rule by rule, whether a reviewed subject met each rule, with
    evidence and exceptions. This checks the record against the pack's policy; it does
    not inspect the subject. Exit 1 means the record is invalid. Open rules never change
    the exit code: the gate decides what to do with them (ADR-0006).
    """

    result = review_files(pack, record, as_of=_parse_as_of(as_of))
    passed = result.ok and not (fail_on_warnings and result.warning_count)

    if output_format is OutputFormat.json:
        lines = [json.dumps(_review_report(result, passed), indent=2)]
    else:
        lines = _review_text(result, passed)
    _emit("\n".join(lines) + "\n", output, (pack, record), "the review report")
    if not passed:
        raise typer.Exit(code=1)


def _review_text(result: ReviewResult, passed: bool) -> list[str]:
    lines = []
    for outcome in result.outcomes:
        assessed = f" (assessed {outcome.assessed_severity})" if outcome.assessed_severity else ""
        lines.append(
            f"{outcome.rule_id:<24} {outcome.severity:<9} {outcome.enforcement:<9} "
            f"{outcome.status}{assessed}"
        )
    for issue in result.issues:
        rule = f" [{issue.rule_id}]" if issue.rule_id else ""
        lines.append(f"{_format_issue(issue)}{rule}")

    if result.review is None:
        # Nothing was checked, so rule counts of zero would read as an empty pack.
        lines.append(
            "Review failed: the record could not be checked against the pack; "
            f"{_plural(result.error_count, 'error', 'errors')}, "
            f"{_plural(result.warning_count, 'warning', 'warnings')}."
        )
        return lines

    counts = result.status_counts()
    open_count = counts["not-met"] + counts["unreviewed"]
    verdict = "passed" if passed else "failed"
    lines.append(
        f"Review {verdict}: {_plural(len(result.outcomes), 'rule', 'rules')}; "
        f"{counts['met']} met, {counts['not-met']} not met, "
        f"{counts['not-applicable']} not applicable, {counts['excepted']} excepted, "
        f"{counts['unreviewed']} unreviewed; {open_count} open; "
        f"{_plural(result.error_count, 'error', 'errors')}, "
        f"{_plural(result.warning_count, 'warning', 'warnings')}."
    )
    return lines


InitPathArg = Annotated[
    Path,
    typer.Argument(dir_okay=False, help="Where to write the new pack."),
]
ForceOpt = Annotated[
    bool,
    typer.Option("--force", help="Overwrite the file if it already exists."),
]
PackIdOpt = Annotated[
    str,
    typer.Option("--id", help="pack.id of the new pack: lowercase letters, digits, hyphens."),
]
RulePrefixOpt = Annotated[
    str,
    typer.Option("--prefix", help="Prefix of the rule ids, such as ACME for ACME-ERRORS-001."),
]
# The same patterns the rule schema applies to pack.id and to the prefix of a rule id.
PACK_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]*")
RULE_PREFIX_PATTERN = re.compile(r"[A-Z][A-Z0-9]*")
TEMPLATE_PACK_ID = "my-pack"
TEMPLATE_RULE_PREFIX = "MYPACK"


@app.command()
def init(
    path: InitPathArg,
    force: ForceOpt = False,
    pack_id: PackIdOpt = TEMPLATE_PACK_ID,
    prefix: RulePrefixOpt = TEMPLATE_RULE_PREFIX,
) -> None:
    """Write a minimal rules pack that passes the strict gate, to start from."""

    if not PACK_ID_PATTERN.fullmatch(pack_id):
        raise typer.BadParameter(
            "use lowercase letters, digits, and hyphens, starting with a letter or digit",
            param_hint="--id",
        )
    if not RULE_PREFIX_PATTERN.fullmatch(prefix):
        raise typer.BadParameter(
            "use uppercase letters and digits, starting with a letter", param_hint="--prefix"
        )
    if path.exists() and not force:
        typer.echo(f"Init failed: {path} already exists; pass --force to overwrite.", err=True)
        raise typer.Exit(code=1)

    template = resources.files("appsec_rules_pack").joinpath("templates/minimal-pack.yaml")
    document = (
        template.read_text(encoding="utf-8")
        .replace(f"id: {TEMPLATE_PACK_ID}\n", f"id: {pack_id}\n", 1)
        .replace(f"id: {TEMPLATE_RULE_PREFIX}-", f"id: {prefix}-", 1)
    )
    _write_document(path, document)
    typer.echo(
        f"Wrote a starter pack to {path}. Next: appsec-rules validate {_command_arg(path)} "
        "--require-examples --fail-on-warnings"
    )


RecordPathArg = Annotated[
    Path,
    typer.Argument(dir_okay=False, help="Where to write the new review record."),
]
SubjectOpt = Annotated[
    str,
    typer.Option("--subject", help="What is being reviewed: a service, repository, or release."),
]
ReviewerOpt = Annotated[
    str,
    typer.Option("--reviewer", help="Who is doing the review."),
]
SubjectRefOpt = Annotated[
    str | None,
    typer.Option(
        "--subject-ref",
        help="Exact revision reviewed: a commit SHA, tag, image digest, or package version.",
    ),
]


class Capability(StrEnum):
    """Values of a rule's `applies_when` (the rule schema holds the same list)."""

    BROWSER = "browser"


CAPABILITY_MEANING = {
    Capability.BROWSER: (
        "no web browser renders content from the subject or holds a session with it"
    ),
}
WithoutOpt = Annotated[
    list[Capability] | None,
    typer.Option(
        "--without",
        help=(
            "A capability the subject does not have. Rules whose applies_when lists only "
            "capabilities given here start as not-applicable, with notes that say why. "
            "Repeat the option for several capabilities."
        ),
    ),
]

RECORD_HEADER = """\
# Review record for {pack} {version}, written by `appsec-rules init-review`.
# Every enabled rule starts as not-met with no notes, unless --without marked it
# not-applicable. Change each one to:
#   met             with evidence: a list of what you checked, and where
#   not-met         with notes: the finding
#   not-applicable  with notes: why the rule does not apply to this subject
#   excepted        with an exception block (`appsec-rules export index` shows each
#                   rule's exception policy)
# evidence is a list, one item per check; notes is a single text. For example:
#   - rule: <rule id>
#     status: met
#     evidence:
#       - "src/auth/session.py sets the session cookie with Secure and HttpOnly"
#       - "tests/test_session.py covers logout invalidating the session"
#   - rule: <rule id>
#     status: not-applicable
#     notes: "Command-line tool with no browser session"
# Until a rule has its evidence or notes, `appsec-rules review` warns
# review-justification-missing for it, so a run with --fail-on-warnings fails.
"""


def _yaml_text(value: str) -> str:
    # A JSON string is a valid double-quoted YAML scalar, whatever characters it holds.
    return json.dumps(value, ensure_ascii=False)


def _not_applicable_note(rule: dict[str, Any], without: set[Capability]) -> str | None:
    """The notes for a rule the subject cannot reach, or None when the rule may apply."""
    applies_when = rule.get("applies_when")
    if not applies_when or not set(applies_when) <= without:
        return None
    reasons = "; ".join(CAPABILITY_MEANING[Capability(c)] for c in sorted(applies_when))
    flags = " ".join(f"--without {c}" for c in sorted(applies_when))
    return f"Not applicable: {reasons} (set by init-review {flags})."


def _record_document(
    pack: dict[str, Any],
    subject: str,
    reviewer: str,
    subject_ref: str | None,
    today: dt.date,
    without: set[Capability],
) -> str:
    meta = pack["pack"]
    lines = [RECORD_HEADER.format(pack=meta["id"], version=meta["version"]).rstrip("\n")]
    lines += [
        "review:",
        f"  pack: {_yaml_text(meta['id'])}",
        f"  pack_version: {_yaml_text(meta['version'])}",
        f"  subject: {_yaml_text(subject)}",
    ]
    if subject_ref is not None:
        lines.append(f"  subject_ref: {_yaml_text(subject_ref)}")
    lines += [
        f"  reviewer: {_yaml_text(reviewer)}",
        f'  date: "{today.isoformat()}"',
        "results:",
    ]
    for rule in pack["rules"]:
        if rule["status"] != "enabled":
            continue
        title = " ".join(rule["title"].split())
        lines += [
            f"  # {title} ({rule['severity']}, {rule['enforcement']})",
            f"  - rule: {rule['id']}",
        ]
        note = _not_applicable_note(rule, without)
        if note is None:
            lines.append("    status: not-met")
        else:
            lines += ["    status: not-applicable", f"    notes: {_yaml_text(note)}"]
    return "\n".join(lines) + "\n"


@app.command("init-review")
def init_review(
    pack: ReviewInputArg,
    path: RecordPathArg,
    subject: SubjectOpt,
    reviewer: ReviewerOpt,
    subject_ref: SubjectRefOpt = None,
    without: WithoutOpt = None,
    force: ForceOpt = False,
) -> None:
    """Write a review record that lists every enabled rule of a pack, to fill in.

    Each rule starts as not-met with no notes, so the record counts every rule as open
    and warns until each one is reviewed. With --without, rules that need a capability
    the subject lacks start as not-applicable instead.
    """

    if path.exists() and not force:
        typer.echo(f"Init failed: {path} already exists; pass --force to overwrite.", err=True)
        raise typer.Exit(code=1)

    validation = validate_rules_file(pack)
    if not validation.ok:
        noun = "error" if validation.error_count == 1 else "errors"
        typer.echo(
            f"Init failed: the rules pack has {validation.error_count} validation {noun}; "
            f"run `appsec-rules validate {pack}` first.",
            err=True,
        )
        raise typer.Exit(code=1)

    payload = load_yaml_file(pack)
    today = dt.datetime.now(dt.UTC).date()
    document = _record_document(payload, subject, reviewer, subject_ref, today, set(without or ()))
    # Check the record before writing it, so a bad --subject or --reviewer value fails
    # here instead of on the first review.
    check = review_payloads(payload, yaml.safe_load(document), as_of=today)
    if not check.ok:
        for issue in check.issues:
            if issue.level == "error":
                typer.echo(f"Init failed: {_issue_path_str(issue)}: {issue.message}", err=True)
        raise typer.Exit(code=1)

    _write_document(path, document, (pack,))
    typer.echo(
        f"Wrote a review record with {_plural(len(check.outcomes), 'rule', 'rules')} to {path}. "
        f"Next: fill it in, then appsec-rules review {_command_arg(pack)} {_command_arg(path)} "
        "--fail-on-warnings"
    )
