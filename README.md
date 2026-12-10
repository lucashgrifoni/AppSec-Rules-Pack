# AppSec Rules Pack

[![CI](https://github.com/lucashgrifoni/AppSec-Rules-Pack/actions/workflows/ci.yml/badge.svg)](https://github.com/lucashgrifoni/AppSec-Rules-Pack/actions/workflows/ci.yml)
[![Security CI/CD](https://github.com/lucashgrifoni/AppSec-Rules-Pack/actions/workflows/security-ci-cd.yml/badge.svg)](https://github.com/lucashgrifoni/AppSec-Rules-Pack/actions/workflows/security-ci-cd.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/lucashgrifoni/AppSec-Rules-Pack/badge)](https://scorecard.dev/viewer/?uri=github.com/lucashgrifoni/AppSec-Rules-Pack)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15240/badge)](https://www.bestpractices.dev/projects/15240)
[![PyPI](https://img.shields.io/pypi/v/appsec-rules-pack.svg)](https://pypi.org/project/appsec-rules-pack/)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/pyproject.toml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/LICENSE)

**AppSec review rules as versioned YAML, and a CLI that checks the rules and your review
records.** Each rule says what to review, what evidence proves it, how to fix it, and how
long an exception may last, mapped to OWASP ASVS 5.0, OWASP Top 10, CWE, and NIST SSDF.

![Workflow: a rules pack is validated; init-review turns it into a review record; review checks the record and writes a JSON report for your CI gate](https://raw.githubusercontent.com/lucashgrifoni/AppSec-Rules-Pack/main/docs/assets/flow.svg)

## Quick start

```bash
pip install "appsec-rules-pack==1.1.2"
curl -LO https://github.com/lucashgrifoni/AppSec-Rules-Pack/releases/download/v1.1.2/appsec-baseline.yaml
appsec-rules validate appsec-baseline.yaml --require-examples --fail-on-warnings
```

Expected output: `Validation passed: 1 file, 29 rules, 0 errors, 0 warnings.`

<details>
<summary>Windows (PowerShell)</summary>

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install "appsec-rules-pack==1.1.2"
Invoke-WebRequest https://github.com/lucashgrifoni/AppSec-Rules-Pack/releases/download/v1.1.2/appsec-baseline.yaml -OutFile appsec-baseline.yaml
.venv\Scripts\appsec-rules validate appsec-baseline.yaml --require-examples --fail-on-warnings
```

`py` is the launcher from the python.org installer; otherwise use `python -m venv .venv`.
Calling `.venv\Scripts\appsec-rules` by its path needs no activation. In PowerShell,
`curl` is an alias for `Invoke-WebRequest`, so `curl -LO` does not work there.

</details>

Then review one service against the pack:

```bash
appsec-rules init-review appsec-baseline.yaml review.yaml --subject payments-api --reviewer me
# fill in each rule: met + evidence, not-met + notes, not-applicable + notes, or excepted
appsec-rules review appsec-baseline.yaml review.yaml --fail-on-warnings
```

## See it run

The [worked record](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/examples/review/README.md)
reviews a fictional payments API against the 29 rules. One rule is not met and stays
open for your gate, one has an exception with an owner and an expiry date, and nine do
not apply:

![Review of the payments-api record: 18 met, 1 not met, 9 not applicable, 1 excepted; review passed with exit 0](https://raw.githubusercontent.com/lucashgrifoni/AppSec-Rules-Pack/main/docs/assets/review-demo.svg)

Drop the evidence from a rule marked met, or check the record after its exception expires,
and the review fails with the line and column of each error:

![The same record with a met rule that cites no evidence and an expired exception: review failed with 2 errors](https://raw.githubusercontent.com/lucashgrifoni/AppSec-Rules-Pack/main/docs/assets/review-errors.svg)

Both captures are real CLI output. [Recreate them](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/assets/record-review-demo.py)
from a source checkout with `python docs/assets/record-review-demo.py`.

## What you get

| | |
| --- | --- |
| **Baseline** | 29 rules: authentication and tokens, authorization, injection and XSS, SSRF, deserialization, secrets, file handling, data at rest, logging, sessions, CSRF, CORS, rate limiting, webhooks, LLM prompt injection and tool reach |
| **Each rule** | Required evidence, review signals, remediation, exception policy, and a compliant and a violating example |
| **Mappings** | CWE and NIST SSDF on 29 rules, ASVS 5.0 on 28, OWASP Top 10:2025 on 26, API Top 10 on 23, LLM Top 10 on 2 |
| **CLI** | `validate`, `init`, `init-review`, `review`, exports to a rule index, SARIF, and a Semgrep scaffold, and a coverage report |
| **Reports** | JSON with stable issue codes, line and column, for your own CI gate |
| **Releases** | PyPI Trusted Publishing, SLSA build provenance, CycloneDX SBOM, signed tags |

It does not scan code or run rules, and mappings are review aids, not compliance claims.
Review records are self-declared: the CLI checks that they are complete and consistent,
not that the evidence is true. [Scope](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/scope.md) has the details.

## Documentation

| Guide | |
| --- | --- |
| [Writing a rules pack](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/writing-a-pack.md) | A minimal pack, the field rules, and how to adapt the baseline |
| [Recording a review](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/recording-a-review.md) | The review record, what `review` checks, and how to gate on open rules |
| [CLI reference](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/cli.md) | Every command, option, exit code, and the JSON report |
| [Use it in CI](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/ci.md) | A GitHub Actions job, a PowerShell version, and a stdlib-only gate |
| [Install and verify a release](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/install-and-verify.md) | Installing from PyPI or source, and checking release provenance |
| [Rule fields](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/rule-fields.md) | Every pack and rule field, with limits and allowed values |
| [Executable Semgrep rules](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/exports/semgrep-rules/README.md) | Three optional, tested detections kept apart from the validator |
| [Versioning](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/VERSIONING.md) · [Changelog](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/CHANGELOG.md) · [Status](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/STATUS.md) · [Roadmap](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/ROADMAP.md) · [Decisions](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/adr/README.md) | Compatibility rules, releases, verified state, plans, and architecture decisions |
| [Repository wiki](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/openwiki/quickstart.md) | Source-linked guide to the code ([maintenance](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/openwiki.md)) |

## Contributing

Used the pack on your own work? Tell us what worked with the
[adoption feedback form](https://github.com/lucashgrifoni/AppSec-Rules-Pack/issues/new?template=adoption_feedback.yml).
[`CONTRIBUTING.md`](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/CONTRIBUTING.md) covers rule authoring, the project layout, and the required
checks. Report vulnerabilities privately as described in
[`SECURITY.md`](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/SECURITY.md). Participation follows the
[Code of Conduct](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/CODE_OF_CONDUCT.md). Licensed under
[Apache 2.0](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/LICENSE).
