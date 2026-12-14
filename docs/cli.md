# CLI reference

![Recorded CLI demo: successful baseline validation followed by a missing-title error](https://raw.githubusercontent.com/lucashgrifoni/AppSec-Rules-Pack/main/docs/assets/cli-demo.svg)

The demo is real CLI output. [Recreate it](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/assets/record-cli-demo.py) from a source
checkout with `python docs/assets/record-cli-demo.py`.


| Command | Purpose |
| --- | --- |
| `appsec-rules init <file>` | Write a starter pack that passes the strict gate; `--id` and `--prefix` set the pack id and rule id prefix |
| `appsec-rules validate <file-or-dir>...` | Validate packs, or every `.yaml`/`.yml` pack under directories (linked directories are not entered); duplicate rule ids are checked across all of them |
| `appsec-rules init-review <pack> <record> --subject <text> --reviewer <text>` | Write a review record that lists every enabled rule, to fill in; `--subject-ref`, `--without <capability>` (repeatable; rules that need only that capability start as `not-applicable`), `--force` |
| `appsec-rules review <pack> <record>` | Check a review record against a pack; `--as-of`, `--fail-on-warnings`, `--format json`, `-o file` |
| `appsec-rules export index <pack> [-o file]` | Derive a machine-readable rule index (JSON) |
| `appsec-rules export semgrep <pack> [-o file]` | Derive a Semgrep scaffold with rule metadata and placeholder patterns |
| `appsec-rules export sarif <pack> [-o file]` | Derive a SARIF 2.1.0 rule catalog with an empty `results` array |
| `appsec-rules report coverage <pack> [-f json] [-o file]` | Count framework mappings per rule and AppSec category |
| `appsec-rules --version` | Print the installed version |

`validate` options:

| Option | Effect |
| --- | --- |
| `--fail-on-warnings` | Exit non-zero on warnings as well as errors |
| `--require-examples` | Warn when an enabled rule has no compliant/violating example |
| `--format json` | Emit a JSON report for CI |
| `--output`, `-o` | Write the report to this file as UTF-8 instead of printing it; the exit code is the same |

`review` takes the same `--output`. Prefer it to a shell redirect on Windows: in Windows
PowerShell 5.1, `> report.json` writes UTF-16, which a JSON reader expecting UTF-8 rejects.

On Windows, text sent to a pipe, a redirect, or a captured variable uses the system code
page (cp1252 on most systems). A character that code page cannot hold, such as `✓` or a
CJK letter in a path or a record value, is printed as an escape like `\u2713` instead of
stopping the command. The JSON reports are plain ASCII, so they are not affected. To get
the characters themselves, write the report with `--output`, which is always UTF-8, or set
`PYTHONUTF8=1` in the environment before running the CLI.

The JSON report is identified by `"schema": "appsec-rules-validation/v1"` and described by
[`validation-report.schema.json`](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/src/appsec_rules_pack/schemas/validation-report.schema.json).
It has a `summary` object (`files`, `rules`, `errors`, `warnings`, `ok`) and a `files` array
of per-file issues. Each issue has a `level`, a stable `code`, the `rule_id` it belongs to
(or `null`), a `path` inside the pack, the `line` and `column` of that path in the file (or
`null`), and a `message`. The text output shows the same location after the message. Match
on `code`, not on the message
text, which may be reworded. Validation exits `0` on a passing pack, `1` on a failing one,
and `2` on a usage error such as a missing path. [`VERSIONING.md`](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/VERSIONING.md) lists
the codes and what counts as a breaking change.

The export and coverage commands only derive metadata; they do not validate first. Run
`validate --require-examples --fail-on-warnings` as the gate. From a source checkout,
`python -m appsec_rules_pack` works in place of `appsec-rules`.
