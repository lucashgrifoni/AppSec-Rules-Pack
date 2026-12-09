# ADR-0010: Declare when a rule applies with capabilities, not with targets

- **Status:** Accepted
- **Date:** 2026-12-09
- **Deciders:** maintainer
- **Related:** [ADR-0006](0006-review-records.md),
  [ADR-0009](0009-assessed-severity-and-subject-type.md)

## Context

The first external adoption feedback
([#8](https://github.com/lucashgrifoni/AppSec-Rules-Pack/issues/8)) reviewed a
command-line scanner written in Go against the 0.9.0 baseline. The reviewer found the
session, CSRF, XSS, and redirect rules did not apply and asked for a way to filter rules
by target type, such as `init-review --target cli`.

ADR-0009 rejected a record-level subject type because `targets` cannot tell these cases
apart: all 29 baseline rules list `backend`, and rules with the same targets got opposite
decisions in the same record. `targets` says where to look for the code. It does not say
when a rule applies. ADR-0009 left one option open: a finer per-rule vocabulary, revisited
with evidence from external records.

#8 is that evidence. The four rules it marked not applicable have one thing in common:
each one needs a web browser, because it is about session cookies, markup that a browser
renders, requests forged from another site, or redirects that send a user elsewhere.

## Decision

1. **Add an optional `applies_when` list to a rule** (rule schema 0.8). It names the
   capabilities a subject must have, at least one of them, for the rule to apply. The
   vocabulary starts with one value, `browser`: a web browser renders content from the
   subject or holds a session with it. A new value needs evidence from a review record,
   as `browser` had.
2. **The baseline sets `applies_when: [browser]`** on `APPSEC-SESSION-001`,
   `APPSEC-CSRF-001`, `APPSEC-XSS-001`, and `APPSEC-REDIRECT-001`, and moves to pack
   version 0.10.0 and `schema_version: "0.8"`. A command-line tool that writes an HTML
   report keeps the XSS rule, because a browser renders that report.
3. **`init-review --without browser`** writes those rules as `not-applicable`, with
   notes that name the missing capability and the flag that set it. The reviewer can
   still change any of them. Without the option, every rule starts as `not-met` as
   before.
4. **The review record and the reports do not change.** A not-applicable result still
   carries its own notes, so `review` and the gate treat it like any other.

## Alternatives considered

- **Filter by `targets`, or add a `cli` target.** Rejected: targets describe where the
  code is, every rule has `backend`, and ADR-0009 showed that targets do not predict
  applicability.
- **Leave the rules out of the record.** Rejected: an absent rule is `unreviewed` and
  warns, and a record that silently skips rules hides the decision from whoever reads
  it.
- **A broad capability vocabulary now** ("has user accounts", "makes outbound
  requests", "stores personal data"). Deferred: ADR-0009's internal cases showed such
  judgments differ between subjects of the same kind, and only `browser` has external
  evidence behind it.
- **A shared default note that the reviewer types once for many rules.** Still
  rejected, as in ADR-0009. The notes written by `--without` state a concrete reason,
  the missing capability, and appear in the record for review.

## Consequences

- **Positive:** a reviewer of a service with no browser skips four rules with one
  option, and the record says why.
- **Negative:** the reason comes from the reviewer's claim about the subject, set once
  for several rules. The record keeps it visible per rule, and the pull request that
  adds the record is where someone checks it.
- **Contract:** additive under the 1.x policy. `applies_when` is an optional rule field,
  `--without` an optional `init-review` option, and the rule index gains an optional
  `applies_when` per rule. A pack that declares `schema_version: "0.8"`, such as the
  baseline from 0.10.0, needs a CLI that supports schema 0.8; an older CLI refuses it
  with `schema-version-unsupported`.
