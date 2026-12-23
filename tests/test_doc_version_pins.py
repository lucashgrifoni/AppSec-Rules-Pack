"""Every version the docs tell users to pin must be the current package version.

The downstream CI template in examples/README.md stayed on 0.5.0 after the 0.6.0 release
because nothing checked it; a user copying it got the previous release.
"""

import re
from pathlib import Path

import pytest
import yaml

from appsec_rules_pack import __version__

ROOT = Path(__file__).resolve().parents[1]
PIN_PATTERNS = (
    r"appsec-rules-pack==(\d+\.\d+\.\d+)",
    r'APPSEC_RULES_VERSION: "(\d+\.\d+\.\d+)"',
    r'\$version = "(\d+\.\d+\.\d+)"',
    r"releases/download/v(\d+\.\d+\.\d+)/",
    r"refs/tags/v(\d+\.\d+\.\d+)",
    r"appsec-rules-pack-v(\d+\.\d+\.\d+)\.intoto\.jsonl",
)


@pytest.mark.parametrize("doc", ["README.md", "examples/README.md", "docs/install-and-verify.md"])
def test_documented_pins_match_the_package_version(doc: str) -> None:
    text = (ROOT / doc).read_text(encoding="utf-8")
    pins = [pin for pattern in PIN_PATTERNS for pin in re.findall(pattern, text)]

    assert pins, f"{doc} has no version pins; update the patterns"
    assert set(pins) == {__version__}, f"{doc} pins {sorted(set(pins))}"


def test_readme_links_are_absolute() -> None:
    """PyPI renders the README off GitHub, where relative links break."""

    text = (ROOT / "README.md").read_text(encoding="utf-8")
    relative = re.findall(r"\]\((?!https?://|#|mailto:)([^)]+)\)", text)

    assert relative == []


def test_status_page_counts_match_the_baseline() -> None:
    """STATUS.md still counted 20 rules in 1.3.0, when the pack had 29."""

    status = (ROOT / "STATUS.md").read_text(encoding="utf-8")
    pack = (ROOT / "rules/appsec-baseline.yaml").read_text(encoding="utf-8")
    rules = yaml.safe_load(pack)["rules"]
    mapped = sum("owasp_top_10_2025" in rule["mappings"] for rule in rules)
    executable = len(list((ROOT / "exports/semgrep-rules/rules").glob("*.yaml")))

    assert f"**The baseline pack:** {len(rules)} generic rules" in status
    assert f"Top 10:2025 coverage is {mapped} of {len(rules)} rules" in status
    assert f"its {executable} Python/Flask detections" in status
