"""Record real review output for the README from the repository root.

Writes two terminal captures:

- review-demo.svg: the worked payments-api record passes review.
- review-errors.svg: the same record fails review with two errors.

The CLI runs as ``python -m appsec_rules_pack``, the module behind the
``appsec-rules`` command, in a temporary folder that holds the baseline as
``appsec-baseline.yaml`` and the record as ``review.yaml``, the names the
README quick start uses.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from rich.console import Console

ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / "examples/review/payments-api-review.yaml"
# First error: APPSEC-AUTHZ-001 stays met but loses its evidence. The second,
# the expired exception, comes from checking the record after its expiry date.
MISSING_EVIDENCE = (
    "    evidence:\n"
    "      - src/payments/repository.py filters every query by tenant_id from the session.\n"
    "      - tests/test_authz.py::test_other_tenant_payment_returns_404\n"
)
WIDTH = 120


def run(workdir: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "NO_COLOR": "1", "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run(
        [sys.executable, "-m", "appsec_rules_pack", *args],
        cwd=workdir,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )


def save(console: Console, name: str) -> None:
    svg = console.export_svg(title="AppSec Rules Pack CLI")
    # Remove insignificant XML whitespace; captured CLI text is unchanged.
    svg = "\n".join(line.rstrip() for line in svg.splitlines()) + "\n"
    (ROOT / "docs/assets" / name).write_text(svg, encoding="utf-8")


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        shutil.copy(ROOT / "rules/appsec-baseline.yaml", workdir / "appsec-baseline.yaml")

        record = RECORD.read_text(encoding="utf-8")
        (workdir / "review.yaml").write_text(record, encoding="utf-8")
        args = ["review", "appsec-baseline.yaml", "review.yaml", "--as-of", "2026-10-05"]
        result = run(workdir, args)
        if result.returncode != 0:
            raise SystemExit(f"Unexpected exit code: {result.returncode}\n{result.stdout}")
        console = Console(record=True, width=WIDTH, color_system=None)
        console.print("$ appsec-rules " + shlex.join(args), markup=False)
        console.print(result.stdout, end="", markup=False, highlight=False)
        console.print(f"[exit {result.returncode}]", markup=False)
        save(console, "review-demo.svg")

        if record.count(MISSING_EVIDENCE) != 1:
            raise SystemExit("The evidence edit no longer matches the worked record.")
        record = record.replace(MISSING_EVIDENCE, "")
        (workdir / "review.yaml").write_text(record, encoding="utf-8")
        # 2027-01-01 is after the record's exception expires.
        args = ["review", "appsec-baseline.yaml", "review.yaml", "--as-of", "2027-01-01"]
        result = run(workdir, args)
        if result.returncode != 1:
            raise SystemExit(f"Unexpected exit code: {result.returncode}\n{result.stdout}")
        tail = "".join(result.stdout.splitlines(keepends=True)[-3:])
        console = Console(record=True, width=WIDTH, color_system=None)
        console.print("$ appsec-rules " + shlex.join(args) + " | tail -n 3", markup=False)
        console.print(tail, end="", markup=False, highlight=False)
        save(console, "review-errors.svg")


if __name__ == "__main__":
    main()
