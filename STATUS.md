# Project Status

Current state of the project, kept consistent with `README.md`, `ROADMAP.md`, and
`TECHNICAL_SPEC.md`. Release-by-release detail lives in [`CHANGELOG.md`](CHANGELOG.md);
this file describes where the project stands and what is known to be true right now.

## Where it stands

**Released:** `appsec-rules-pack` **1.3.0** (2026-12-14): `review` warns
`review-date-in-future` on a record dated more than a day ahead, and the PowerShell CI
example no longer lets an invalid review record pass. 1.2.1 (2026-12-11) was a security
patch: the loader refuses a long YAML base-60 number, which PyYAML parses in quadratic
time (CVE-2026-142207). 1.2.0 (2026-12-10) added `--output` to `validate` and
`review`, loads YAML with libyaml (a 3,000-rule pack validates in about 6 seconds instead
of 24), and stops repeating the position in YAML error messages. 1.1.2, the same day, was a
patch with fixes found by an end-user validation: text output no longer crashes on characters the output encoding lacks,
`--output` on a directory says so, and the `init` and `init-review` hints quote paths with
spaces. 1.1.1 (2026-12-09) was a maintenance release, the first from the new public
repository history, with no code change. 1.1.0, the same day,
added the `applies_when` rule
field and `init-review --without browser` with baseline pack 0.10.0
([ADR-0010](docs/adr/0010-rule-applicability-capabilities.md)). 1.0.0, the same day, was the
first stable release: the CLI, the JSON reports, the schemas, and the issue codes are
frozen for 1.x ([`docs/v1-readiness.md`](docs/v1-readiness.md)). 0.9.1, the same day, was a patch that answers the first
external adoption feedback (#8): the record comment from `init-review` explains that
`evidence` is a list and `notes` a single text, and the README has Windows steps. Baseline
pack 0.10.0 keeps the 29 rules of 0.9.0 (2026-10-07), which added federated sign-in, token issuance, a second approver for high-risk
actions, sensitive data in storage and caches, and safe deserialization, plus issue line
and column, `validate` over several paths, and Python 3.11 support. 0.8.0 added an
assessed severity per review result (ADR-0009). 0.7.0 brought function-level authorization, two LLM rules mapped to the OWASP Top 10 for LLM
Applications 2025, and an audit trail for sensitive records; `init-review` to start a
review record; and a warning for results that do not say why a rule is open or does not
apply. 0.6.0 added source-backed mapping rationale, review-gate documentation, report
compatibility fixtures, and SBOM identity and inventory checks.

Release `1.3.0` was published to PyPI via Trusted Publishing
(OIDC, no long-lived credential). The release workflow checks that the tag is on `main`
and matches the package version, builds with hash-pinned tools in a job that cannot
publish, and publishes the wheel, the sdist, a CycloneDX SBOM, `appsec-baseline.yaml`, and
the signed provenance bundle (`appsec-rules-pack-<tag>.intoto.jsonl`) as GitHub Release
assets. Its SLSA build-provenance step covers the first four. Provenance is verified
through GitHub Artifact Attestations; downloading a release asset alone does not verify it.

**OpenSSF Best Practices:** passing since 2026-10-05 ([project 15240](https://www.bestpractices.dev/projects/15240)), with
55 criteria Met and 12 not applicable. The answers and their evidence were checked against
the repository on that date; the 12 N/A cover cryptography the software does not use,
memory-unsafe code it does not contain, and the absence of any reported vulnerability or CVE fix.

**What ships:** a JSON Schema rule contract, a Python 3.11+ validator with a Typer CLI,
derivation-only export and reporting commands, `review` for per-service review records
([ADR-0006](docs/adr/0006-review-records.md)), `init-review` to start a record, `init` for a starter pack, and versioned JSON
reports described in [`VERSIONING.md`](VERSIONING.md). The distribution contains the validator and
the schema — not the rules; the baseline pack is attached to each release and lives in
[`rules/appsec-baseline.yaml`](rules/appsec-baseline.yaml).

**The baseline pack:** 29 generic rules spanning access control and second approval,
authentication, federated sign-in, tokens, password storage, session hardening, injection
and XSS, SSRF, deserialization, secrets, file handling, sensitive data at rest, logging and
audit trails, dependency risk, configuration, CSRF, webhook integrity, excessive data
exposure, mass assignment, open redirect, rate limiting, and LLM prompt injection and tool
access. Every rule ships a compliant and a violating example.

**Validator coverage:** JSON Schema validation, duplicate rule IDs within a file and across
a validated directory, exception-window warnings, exception-policy consistency, framework
mapping format checks, rule-lifecycle consistency, and sensitive-value detection. Single-file
and directory validation, `--fail-on-warnings`, `--require-examples`, `--version`, and
`--format json` for CI.

**Derived artifacts:** `export index`, `export semgrep`, and `export sarif` produce the
drift-tested files under [`exports/`](exports/). `report coverage` summarizes mapping
metadata. The Semgrep output is a clearly-labelled non-runnable scaffold and the SARIF
output is a rule catalog with no results; the validator never executes rules or scans code
([ADR-0001](docs/adr/0001-engine-agnostic-validator.md)).

**Repository posture:** public, verified on 2026-10-14. The `main-protection` ruleset
requires one code-owner approval, approval of the latest push, an up-to-date branch, and
sixteen status checks ([ruleset](https://github.com/lucashgrifoni/AppSec-Rules-Pack/rules/17222248)).
The owner keeps an administrator bypass because this is a single-maintainer project; see
the `Branch-Protection` note under Risks and limits.

## Verified checks

The commits and workflow run numbers below belong to the repository history before
1.1.1, which is not public.

Measured 2026-10-14 on `main` at `cef7ed8` (the 0.9.0 code plus GitHub Actions pin
updates), using Windows 11 build 26300, Python 3.12.10 (64-bit), and a fresh virtual
environment with the dev extras.

| Check | Result |
| --- | --- |
| `ruff check .` | Clean |
| `ruff format --check .` | 86 files already formatted; ruff 0.17.0 would reformat `tests/test_lifecycle_and_mappings.py` (CI does not run the formatter) |
| `pytest --cov=appsec_rules_pack --cov-branch` | 444 passed, 1 skipped; 98% branch-aware coverage (gate 95%), including the export drift tests |
| `validate rules --require-examples --fail-on-warnings` | 1 file, 29 rules, 0 errors, 0 warnings |
| `report coverage rules/appsec-baseline.yaml` | CWE and SSDF: 29/29; ASVS 5.0: 28/29; Top 10:2025: 26/29; API Top 10: 23/29; LLM Top 10: 2/29 |
| `python -m build` | `appsec_rules_pack-0.9.0` wheel and source distribution built |
| `twine check` | Both distributions passed |
| Property harness, `HYPOTHESIS_PROFILE=ci` | 9 properties passed |

The published 0.9.0 artifacts were verified on 2026-10-07: build-provenance attestations
for the wheel, sdist, SBOM and baseline online and offline, SBOM root
`pkg:pypi/appsec-rules-pack@0.9.0`, and the CLI installed from PyPI validating the
release baseline.

The published 0.9.1 artifacts were verified on 2026-12-09: build-provenance attestations
for the wheel and the baseline, the CLI installed from PyPI validating the release
baseline, and the README's Windows steps run in PowerShell on Windows 11. Before the
release, the suite ran with 445 passed and 1 skipped.

The published 1.0.0 artifacts were verified on 2026-12-09: build-provenance attestations
for the wheel, sdist, SBOM and baseline, online and against the offline bundle; SBOM root
`pkg:pypi/appsec-rules-pack@1.0.0`; and the CLI installed from PyPI validating the release
baseline. On the 1.0.0 head (`5b31bd1`),
Security CI/CD 48325157645
had 10 jobs passed and 1 skipped by design,
CI 48325158199
had 8 of 8 passed, and no code scanning alert was open. The KICS job runs from the pinned
`checkmarx/kics` image since the action's Chainguard base image became unavailable on
2026-12-09 (#79).

The published 1.1.0 artifacts were verified on 2026-12-09 the same way: build-provenance
attestations for the wheel, sdist, SBOM and baseline, online and offline; SBOM root
`pkg:pypi/appsec-rules-pack@1.1.0`; and the CLI installed from PyPI validating baseline
0.10.0.

Remote evidence on `main` at `cef7ed8`:
CI 38570599655
(8 of 8 jobs passed) and
Security CI/CD 38570599636
(10 passed, 1 skipped by design).

Release history and prior end-user installation checks are documented in
[`CHANGELOG.md`](CHANGELOG.md). See the README's release-verification instructions for
checking the provenance of a downloaded asset independently.

## Performance and capacity

The schema resource is parsed and checked once per process, then cached with
`lru_cache`; a `Draft202012Validator` instance is constructed for each validation.
Duplicate-ID detection uses a hash-map pass. Total cost also depends on YAML size,
shape, and schema checks, so no worst-case linear-time or throughput guarantee is
claimed here.

Earlier local checks measured stable memory across 2,000 repeated in-process runs and
sub-second validation for packs of a few thousand rules. These are relative
characteristics, not a per-machine benchmark. The CLI adds Python start-up time on top.

## Risks and limits

- Cross-file duplicate ID detection applies only when validating a directory containing two
  or more YAML rule packs. Single-file validation stays file-local.
- The rule model is generic and review-oriented. The pack does not execute rules or scan
  code in any engine; the Semgrep scaffold carries placeholder patterns and the SARIF export
  has an empty `results` array.
- Negative fixtures deliberately assert message stability, so changing a validator message
  means updating its tests and CLI expectations together.
- Framework mapping format checks are warnings rather than errors, so an unusual but valid
  identifier is never blocked. Review warnings when contributing.
- Framework mappings are evidence aids for review, not a claim of conformance. They are
  assigned by topic; see `CONTRIBUTING.md` for the convention.
- `owasp_top_10_2025` is optional. `APPSEC-FILE-001` remains unmapped after the topic
  review below; `APPSEC-RATELIMIT-001` now maps to `A10:2025`.
- Historical checks recorded two blockers from 2026-08-10 to 2026-08-27, cleared when
  the repository became public:
  GitHub Actions had stopped allocating runners entirely (every job of every workflow ended
  in about three seconds with no runner and no steps executed), and code scanning was
  unavailable, so SARIF uploads and `SAST - CodeQL` could not succeed at all. They are
  recorded because they explain older runs.
- The 2026-08-27 `OpenSSF Scorecard` review recorded 13 alerts. `Maintained` cleared on its own;
  it had been a stale artifact of the period when Scorecard could not evaluate a private
  repository. The rest are accepted
  positions rather than defects, and are recorded here so they are owned rather than merely
  open:
  - `Branch-Protection` previously scored 8/10. It objected that administrators can bypass
    the `main-protection` ruleset, and that only one approving review is required. Both
    are deliberate: this is a single-maintainer project, so a second reviewer does not exist
    and removing the admin bypass would leave nobody able to merge. The residual risk is
    that a mistaken or compromised maintainer action has no second pair of eyes. Revisit if
    the project gains a second maintainer.
  - `Pinned-Dependencies` previously scored 7/10. Every GitHub Action is pinned to a commit
    SHA. Since v0.5.0 the release build installs its tools from a hash-locked requirements
    file, and the job holding the publishing credential installs nothing
    ([ADR-0007](docs/adr/0007-dependency-locking.md)). Since 2026-12-10 the test, lint, and
    security jobs also install from hash-locked files
    ([ADR-0011](docs/adr/0011-hash-locked-ci-installs.md)), and the alerts are closed.
  - `Fuzzing`: since v0.5.0 a property-based harness (Hypothesis, `tests/property/`) covers
    the loader, validator, JSON report, and `review`, and runs in its own CI job. It found
    two crashes before the release. Scorecard recognizes only Atheris for Python, so a
    coverage-guided Atheris target (`fuzz/fuzz_validate.py`) now runs in CI as well.
- The prior workflow review found two required checks with no applicable files.
  `SCA - Trivy` finds no dependency manifest it can parse (the project uses a setuptools
  `pyproject.toml` with no lockfile), and `IaC and Pipeline - Trivy` finds no supported configuration file (there is
  no Dockerfile, Terraform, or Kubernetes manifest here, and Trivy's misconfiguration
  scanner does not cover GitHub Actions workflows). Their historical passing results
  represented zero scanned files.
  Real SCA coverage comes from `pip-audit`; real workflow coverage from KICS and actionlint.
  Both become meaningful the moment a lockfile or a container/IaC file is added.

## OWASP Top 10:2025 mapping decisions

Reviewed on 2026-10-04 against the [official Top 10:2025](https://owasp.org/Top10/2025/)
and the [topic-based convention](CONTRIBUTING.md#framework-mapping-convention). A mapping
connects a rule to a relevant topic; it is not a claim that the rule covers a category fully.

- **`APPSEC-RATELIMIT-001`: map to `A10:2025` (Mishandling of Exceptional Conditions).**
  The category's [How to prevent](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/#how-to-prevent)
  explicitly says to “add rate limiting, resource quotas, throttling, and other limits”
  to prevent exceptional conditions. It connects those limits to resilience, denial of
  service, brute force, and excessive cloud costs. That directly matches this rule's
  rate limits, quotas, and rejection/backoff when limits are exceeded. Use this one
  category rather than accumulating mappings for each endpoint or CWE.
- **`APPSEC-FILE-001`: keep `owasp_top_10_2025` absent.** The rule combines file-type and
  size validation, storage isolation, and safe path handling. [A01 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/#description)
  centers on permission boundaries, while [A06 Insecure Design](https://top10.owasp.org/2025/A06_2025-Insecure_Design/#description)
  distinguishes missing control design from implementation defects. Those topics overlap
  parts of this rule, but neither is a clean description of its combined file-handling
  scope. A01 listing CWE-22 and A06 listing CWE-434 is not sufficient under the project's
  topic-based convention. Keep the more specific ASVS, API Top 10, and CWE mappings
  instead of forcing a single broad category.

The resulting optional Top 10:2025 coverage is 26 of 29 rules (`APPSEC-PWSTORE-001`, added
in v0.6.0, maps to `A04:2025`). `APPSEC-FILE-001` has no mapping for the reason above, and
`APPSEC-LLM-001` and `APPSEC-LLM-002` map to the OWASP Top 10 for LLM Applications 2025
instead. An absent mapping is a recorded scope decision, not a failed validation or a claim
that the control is unnecessary.

## Next steps

- Extend the optional Semgrep layer beyond its 3 Python/Flask detections, or add an
  OPA/Rego mapping, kept strictly separate from the validator so the contract stays
  engine-agnostic.
- Extend mapping coverage: further ASVS chapters and NIST SSDF task-level mapping.

## Working on this project

```bash
python -m pip install -e ".[dev]"
python -m pytest --cov=appsec_rules_pack --cov-report=term-missing
python -m appsec_rules_pack validate rules --require-examples --fail-on-warnings
```

See `CONTRIBUTING.md` for the full set of required checks.
