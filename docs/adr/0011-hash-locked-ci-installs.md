# ADR-0011: Lock every CI install with hashes and keep it fresh with Dependabot

- **Status:** Accepted
- **Date:** 2026-12-10
- **Deciders:** maintainer
- **Related:** [ADR-0007](0007-dependency-locking.md), which this partly supersedes

## Context

ADR-0007 locked the release toolchain with hashes and kept version ranges in the test,
lint, and security jobs, so CI would test the versions a user resolves. OpenSSF Scorecard
flagged the 16 unpinned `pip install` steps that position left, and ADR-0007 accepted
that.

Two facts changed the trade-off. Dependabot keeps hash-locked requirement files current:
the starter kit that consumes this pack already receives weekly bumps for a lock compiled
by `uv`. And Scorecard accepts `pip install --no-deps -e .` as pinned, so the package
itself can be installed from the checkout once its dependencies come from a lock.

## Decision

- Every `pip install` in a workflow installs from a file in `.github/ci/` with
  `--require-hashes --only-binary :all:`. Each file is compiled from its `.in` source by
  `uv pip compile <name>.in --generate-hashes --universal --python-version 3.11`, so one
  lock serves Python 3.11 to 3.13 on Linux and Windows:
  - `dev.in`: runtime and dev dependencies, for the test, lint, build, and release
    verification jobs;
  - `runtime.in`: runtime dependencies, for the policy gate and the dependency audit;
  - `min-deps.in`: the runtime floors of `pyproject.toml` and the test tools;
  - `bandit.in`, `pip-audit.in`, `semgrep.in`, `twine.in`: one tool each.
- The package is installed with `pip install --no-deps -e .`, followed by `pip check`,
  so a dependency added to `pyproject.toml` and missing from a lock fails the job.
- `pip-audit` audits `runtime.txt` itself (`--require-hashes --disable-pip`), the exact
  runtime set CI tests.
- Dependabot opens weekly pull requests for `.github/ci` with `lockfile-only`, so it
  updates the compiled locks and never the `.in` files: their ranges mirror
  `pyproject.toml`, and `min-deps.in` pins the declared floors. Each pull request runs the
  full CI.
- The release toolchain lock of ADR-0007 is unchanged.

## Alternatives considered

- **Keep ranges in the test jobs (ADR-0007).** Rejected now: the lag that a lock adds is
  at most a week with Dependabot, while ranges let any new upstream release run in CI
  before anyone reviews it.
- **One lock for everything.** Rejected: the security tools pull large and conflicting
  dependency trees that have nothing to do with the package.
- **Pin versions without hashes.** Rejected, as in ADR-0007: a version pin does not stop a
  replaced artifact.

## Consequences

- **Positive:** no CI job runs code from PyPI that a pull request did not review, and the
  Scorecard Pinned-Dependencies check reads 25 of 25 `pip` commands as pinned.
- **Negative:** the `.in` files repeat the ranges of `pyproject.toml` and must change with
  them; `pip check` catches a missing dependency, but a narrowed range is only caught in
  review. CI sees a new upstream version when its Dependabot pull request runs, not on
  the day it ships.
- **Validation:** every lock was installed with `--require-hashes --only-binary :all:` on
  Linux (Python 3.11, 3.12, 3.13) and Windows (3.11 to 3.13), followed by `pip check`; the
  test suite passed on the Windows 3.12 environment; Scorecard run locally reported
  Pinned-Dependencies 10/10.
