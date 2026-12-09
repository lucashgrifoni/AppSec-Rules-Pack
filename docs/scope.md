# Scope

| It does | It does not |
| --- | --- |
| Define a JSON Schema contract for AppSec review rules | Scan application code or execute rules |
| Ship a generic baseline of 29 rules, each with a compliant and a violating example | Claim compliance: mappings are review aids, not conformance |
| Validate packs: schema, duplicate IDs, exception windows and policy, mapping formats, rule lifecycle, sensitive values | Embed enforcement: CI consumes the JSON report and decides ([ADR-0004](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/adr/0004-ci-gate-consumes-json.md)) |
| Derive a rule index, a Semgrep metadata scaffold, a SARIF rule catalog, and a mapping coverage report | Turn the derived scaffold into detections: its patterns are placeholders ([ADR-0001](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/adr/0001-engine-agnostic-validator.md)) |
| Check a review record against the pack: every rule accounted for, evidence for `met`, exceptions allowed, complete, unexpired, and inside the window | Confirm the evidence is true, or decide what may stay open: the record is self-declared and the gate decides ([ADR-0006](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/adr/0006-review-records.md)) |

The baseline covers authentication including federated sign-in and token issuance,
password storage, object- and function-level authorization, a second approver for
high-risk actions, input validation, injection (including argument injection) and XSS,
unsafe deserialization, SSRF, secrets, file handling, sensitive data in storage and
caches, logging and an audit trail for sensitive records, dependency risk, configuration
including CORS, session hardening, CSRF, webhook integrity, excessive data exposure, mass
assignment, open redirect, rate limiting, and two risks of LLM features: prompt
injection, and tools or retrieval that reach beyond the caller's permissions. It contains
no product names, tenant identifiers, customer data, secrets, or environment-specific
configuration.

Two areas are out of the baseline on purpose. Privacy obligations such as consent and
lawful basis depend on the jurisdiction, so they belong in a privacy pack; the baseline
keeps only the security side, retention of sensitive data. CI/CD pipelines,
infrastructure as code, and container images are a different subject from the
application: review them with a policy tool built for them, such as the
[OSS Security Policy as Code Starter Kit](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit),
or with your own pack next to the baseline.

Mapping coverage of the baseline: CWE and NIST SSDF on 29 of 29 rules; ASVS 5.0 on 28 of
29 (ASVS 5.0.0 has no requirement for LLM prompts, so `APPSEC-LLM-001` maps to the OWASP Top
10 for LLM Applications instead); the optional OWASP API Top 10 2023 on 23, OWASP Top 10:2025
on 26, and OWASP Top 10 for LLM Applications 2025 on the 2 LLM rules.
