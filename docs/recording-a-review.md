# Recording a review

A pack states a policy. A review record states what one review found against it: for one
subject (a service, a repository, a release), each rule is `met`, `not-met`,
`not-applicable`, or `excepted`.

<!-- readme-example:review-record (checked by tests/test_review.py) -->

```yaml
review:
  pack: appsec-baseline
  pack_version: 0.10.0
  subject: payments-api
  subject_ref: v3.2.0
  reviewer: appsec-team
  date: 2026-10-01

results:
  - rule: APPSEC-AUTHZ-001
    status: met
    evidence:
      - tests/test_authz.py::test_other_tenant_payment_returns_404
  - rule: APPSEC-LOG-001
    status: not-met
    notes: Refund failures log the card holder name.
  - rule: APPSEC-RATELIMIT-001
    status: excepted
    exception:
      owner: payments-team
      justification: Per-client quotas need a new store; planned for 3.3.
      expires_at: 2026-12-15
      compensating_control: Gateway limit and an alert on 429 spikes.
```

```bash
appsec-rules review appsec-baseline.yaml payments-api-review.yaml --format json --as-of 2026-10-01
```

This record covers three rules, so every other baseline rule comes back `unreviewed` with a
`review-missing-result` warning, and the command still exits 0. In CI, add
`--fail-on-warnings` so a record with gaps fails the job. `--as-of` checks exception expiry
on the review date; without it, `review` uses today, and after 2026-12-15 the expired
exception in this example is an error.

`review` checks the record against the pack: the record names the right pack, each rule
exists and appears once, `met` cites evidence, and each exception is allowed by the rule,
has the fields the rule requires, has not expired, and fits in the rule's `max_days`.
Enabled rules with no result are reported as `unreviewed`, and a `not-met` or
`not-applicable` rule without `notes` gets a `review-justification-missing` warning.
A `review.date` more than a day after the date the record is checked on (today in UTC, or
`--as-of`) gets a `review-date-in-future` warning; the day of slack covers a reviewer ahead
of UTC.
`review.subject_ref` is optional and names the exact revision reviewed (a commit, tag,
image digest, or package version). A `not-met` or `excepted` result may set
`assessed_severity` when the finding is more or less severe than the rule: the report
then shows it as that rule's `effective_severity` and counts it in
`summary.open_by_effective_severity`, while `severity` and `summary.open_by_severity` keep
the rule's value ([ADR-0009](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/adr/0009-assessed-severity-and-subject-type.md)). Keys starting with `x-` on a result are copied into
that rule's entry in the JSON report.

To start a record, `appsec-rules init-review appsec-baseline.yaml review.yaml --subject
payments-api --reviewer appsec-team` writes one result per enabled rule, each `not-met`
with no notes. Every rule counts as open and warns until it is filled in, so the record
cannot pass `--fail-on-warnings` before the review is done. The comment at the top of the
record shows how to fill in a result: `evidence` is a list with one item per check, and
`notes` is a single text.

When the subject has no browser, such as a command-line tool or a backend job, add
`--without browser`. The rules whose `applies_when` is `browser` (session, CSRF, XSS, and
redirect in the baseline) then start as `not-applicable`, with notes that say why. Check
them like any other result: a tool that writes an HTML report, for example, still needs
the XSS rule ([ADR-0010](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/adr/0010-rule-applicability-capabilities.md)).

For `not-met`, `evidence` is optional. Use it to point to the failing code, test,
or observation so another reviewer can locate the defect. It does not change the status.

The exit code says whether the record is valid, nothing more. A valid record can still
have open rules. The JSON report (`"schema": "appsec-rules-review/v1"`, described by
[`review-report.schema.json`](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/src/appsec_rules_pack/schemas/review-report.schema.json))
lists every rule with its severity, enforcement, and status, and counts open rules
(`not-met` or `unreviewed`) by both, so the gate can apply your policy. The record format is
[`review-record.schema.json`](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/src/appsec_rules_pack/schemas/review-record.schema.json).
[`examples/review/`](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/examples/review/README.md) has a complete record against the
baseline.

All 29 baseline rules have `enforcement: advisory`. A gate that checks only
`summary.open_by_enforcement.blocking` would allow every open baseline rule.
Gate on `summary.open_by_severity` instead, with the severity threshold your team
requires. For example, reject a report when its `critical` or `high` count is non-zero,
after checking that the command exited 0 and `summary.ok` is true. The worked review
has one open `medium` rule. To gate by enforcement, fork the pack and raise selected
rules to `blocking`; [the field reference](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/rule-fields.md#rules) explains the field
and [adapting the baseline](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/rule-fields.md#adapting-the-baseline) explains the fork.
Count maps omit zero entries; in Python, read a missing severity with
`summary["open_by_severity"].get("high", 0)`.

When you upgrade the baseline, review your records in the same change. A new enabled
rule has no result in an existing record, so it shows as `unreviewed` with a
`review-missing-result` warning, and a record that declares the old `pack_version` also
gets `review-pack-version-mismatch`. With `--fail-on-warnings`, both fail the CI job until
the record gets a result for each new rule and the new `pack_version`. The changelog lists
added rules under each release.
