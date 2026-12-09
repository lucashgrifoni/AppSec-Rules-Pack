# The 1.0 contract

This document records what 1.0 freezes, the deprecation and migration policy, and the
evidence behind the 1.0.0 release. The compatibility rules are in
[VERSIONING.md](../VERSIONING.md).

## Contracts to freeze

From 1.0, preserve the public surfaces below throughout the 1.x series. Additions
remain allowed when existing inputs, consumers, and meanings continue to work.

| Surface | Contract and source |
| --- | --- |
| CLI commands | `validate`, `review`, `init`, `init-review`, `export index`, `export semgrep`, `export sarif`, and `report coverage`; the `export` and `report` groups; `--help` on every command |
| Global options | `--version`, `--install-completion`, and `--show-completion` |
| Validation options | `--fail-on-warnings`, `--require-examples`, and `--format` / `-f` |
| Review options | `--as-of`, `--fail-on-warnings`, and `--format` / `-f` |
| Starter options | `init --force`, `--id`, and `--prefix` |
| Review record options | `init-review --subject`, `--reviewer`, `--subject-ref`, and `--force`; `--without` from 1.1.0 |
| Export options | `export index --format` / `-f`; all three exports' `--output` / `-o` |
| Coverage options | `report coverage --format` / `-f` and `--output` / `-o` |
| Arguments and defaults | Positional arguments, accepted values, defaults, and output destinations documented by command help and [docs/cli.md](cli.md) |
| Exit codes | `0` for success, `1` for validation or operation failure, `2` for usage error; usage errors produce no JSON report |
| Validation JSON v1 | `appsec-rules-validation/v1`, its fields, types, and meanings; [validation report schema](../src/appsec_rules_pack/schemas/validation-report.schema.json) |
| Review JSON v1 | `appsec-rules-review/v1`, its fields, types, and meanings; [review report schema](../src/appsec_rules_pack/schemas/review-report.schema.json) |
| Rule schema | [appsec-rule.schema.json](../src/appsec_rules_pack/schemas/appsec-rule.schema.json): fields, types, enums, patterns, requiredness, and extension-field behavior |
| Review record schema | [review-record.schema.json](../src/appsec_rules_pack/schemas/review-record.schema.json): status, evidence, exceptions, and supported extension fields |
| Issue codes | Validation and review codes listed in [VERSIONING.md](../VERSIONING.md#issue-codes); callers match `code`, not message wording |

The index and coverage JSON markers are also public under VERSIONING.md and
retain that policy. Python modules remain internal. Rule content and the baseline
pack have their own version; a package release need not change the pack version.

## Migration and deprecation

After 1.0, announce a deprecation in documentation and the changelog at least one
minor release before removal. Keep the old contract working during that window,
name the replacement, and include an input/output or command migration example.
Removal or another breaking change happens only in a major release, even when
the notice window has elapsed. Do not reuse retired rule IDs or issue codes.

A breaking JSON report change requires a new format marker, such as `/v2`, with
a documented migration path. Removing or renaming fields, changing their types
or meanings, tightening accepted inputs, or changing an exit code counts as
breaking. Adding optional fields or commands does not. Consumers should ignore
unknown report fields and handle unknown issue codes without assuming success.

Before 1.0, a minor release could break compatibility with a migration step. From 1.0.0
that takes a major release.

## Acceptance criteria and the 1.0 evidence

Evidence gathered on 2026-12-09 for the 1.0.0 head, on Windows 11 with Python 3.12 and in CI.

| Criterion | Evidence required | Result |
| --- | --- | --- |
| Contract inventory | Compare all command help, schema files, issue-code tables, and published examples; settle any mismatch | Command and option inventory taken from the CLI itself. Two gaps were settled in this table: `init-review` and its options, and `init --id` and `--prefix`. Schemas are unchanged since 0.9.0. `tests/test_contract.py` and `tests/test_review.py` require every validation and review code the code emits to be in the VERSIONING.md tables |
| Backward compatibility | Published baselines still pass; validation and review reports retain the fixture field/type floor; additive-field probe passes | `tests/test_report_compat.py` and the published-baseline tests pass in the full suite |
| Quality gates | Full tests pass with at least 95% branch coverage, CI property profile passes, strict pack validation and export drift checks pass | 446 passed, 1 skipped; 98.33% branch-aware coverage; 9 properties passed with `HYPOTHESIS_PROFILE=ci`; `validate rules --require-examples --fail-on-warnings` passed with 29 rules; export drift tests are part of the suite |
| Packaging and release evidence | Wheel and sdist build and metadata checks pass; SBOM root and runtime inventory pass; attestations can be verified for release artifacts | Wheel and sdist for 1.0.0 built and passed `twine check`. The release workflow checks the SBOM and attests the artifacts; the published files are verified after release in [STATUS.md](../STATUS.md) |
| Security review | Required security checks pass on the proposed head and findings are reviewed with their scope and residual risk recorded | Security CI/CD on the 1.0.0 head, recorded in [STATUS.md](../STATUS.md). The KICS job runs from the pinned `checkmarx/kics` image since the action's Chainguard base image became unavailable on 2026-12-09 |
| External feedback | Real use outside the project, with material problems addressed | One external user installed the CLI, validated the baseline, and completed a review record on Windows 11 ([#8](https://github.com/lucashgrifoni/AppSec-Rules-Pack/issues/8)). Its two material problems were fixed in 0.9.1. The owner replaced the earlier threshold of three users with this feedback on 2026-12-09; filtering rules by target type, also asked for in #8, is deferred to after 1.0 |
| Owner decision | Review the evidence, unresolved feedback, migration notes, and release checklist before authorizing a 1.0 tag | The owner authorized the 1.0.0 release on 2026-12-09 |

One external user is a small sample. 1.0 freezes the contract; it does not claim broad
adoption.

## Report fixtures

`tests/fixtures/compat/reports/validation-v1.json` and `review-v1.json` were
captured from the current CLI with deterministic inputs and `--format json`.
The validation input is the existing invalid-enum fixture. The review input is
the worked payments example with the first `met` result's evidence removed;
`--as-of 2026-10-05` fixes the exception date. Both deliberately fail validation
so their issue objects are present. The review also includes evidence, notes,
and an exception object.

`tests/test_report_compat.py` runs the same commands, validates the emitted
reports against their schemas, and compares nested field presence and exact
JSON value types against the saved fixtures. Array entries are compared by
shape, not order or count. A new field is accepted; removing a fixture field or
changing its type fails. This floor covers fields exercised by those inputs;
existing schema, exit-code, and invalid-input tests cover other cases. Do not
refresh a fixture just to make a breaking change pass.
