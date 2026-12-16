# Install and verify a release

## Installation

```bash
pip install "appsec-rules-pack==1.3.0"
```

This installs the `appsec-rules` console script and requires Python 3.11 or newer. Pin a
reviewed version, such as `appsec-rules-pack==1.3.0`, when the CLI runs
as a quality gate.

The distribution contains the validator, the CLI, and the JSON Schema. It does not contain
a rules pack. Take the baseline from the assets of the
[release](https://github.com/lucashgrifoni/AppSec-Rules-Pack/releases) you pin, copy
[`rules/appsec-baseline.yaml`](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/rules/appsec-baseline.yaml), or write your own pack.

To work from source:

```bash
python -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"     # Windows: .venv\Scripts\python
```

## Verify a release

GitHub Releases in this repository start at v1.1.1, where its public history begins; the
earlier versions are on PyPI only, and their release pages and tags are not part of this
repository. Each release here is built and published by
[`publish-pypi.yml`](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/.github/workflows/publish-pypi.yml) through PyPI Trusted Publishing,
with no long-lived token, and only from a tag on `main` that matches the package version and
passes the tests. The files are built with hash-pinned tools in a job that cannot publish.
Each GitHub Release carries the wheel, the sdist, a CycloneDX SBOM (`sbom.cdx.json`), and the
baseline pack, all four with a SLSA build-provenance attestation, plus the signed provenance
bundle (`appsec-rules-pack-<tag>.intoto.jsonl`). All release tags are signed.

Verify a downloaded asset with a current [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify):

```bash
gh attestation verify appsec-baseline.yaml \
  --repo lucashgrifoni/AppSec-Rules-Pack \
  --signer-workflow lucashgrifoni/AppSec-Rules-Pack/.github/workflows/publish-pypi.yml \
  --source-ref refs/tags/v1.3.0
```

Or offline, against the bundle attached to the release:

```bash
gh attestation verify appsec-baseline.yaml \
  --repo lucashgrifoni/AppSec-Rules-Pack \
  --bundle appsec-rules-pack-v1.3.0.intoto.jsonl
```

The same commands work for the wheel, the sdist, and `sbom.cdx.json`. A passing check proves
the artifact came from this repository's release workflow at that tag. It does not prove the
rule guidance is complete or that an application is secure. Treat a failed or unavailable
check as unverified provenance. [ADR-0003](https://github.com/lucashgrifoni/AppSec-Rules-Pack/blob/main/docs/adr/0003-release-provenance.md) explains the
release design.
