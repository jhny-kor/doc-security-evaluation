from __future__ import annotations

from pathlib import Path

import pytest

from scripts.test_criteria_packs import run_pack


@pytest.mark.parametrize(
    "manifest",
    [
        Path("criteria-packs/org.ksecproof.nis-cybersecurity-2026/manifest.json"),
        Path("criteria-packs/org.ksecproof.isms-p-latest/manifest.json"),
    ],
)
def test_registered_criteria_pack_fixture_matrix(manifest: Path) -> None:
    result = run_pack(manifest)
    assert result["status"] == "PASS", result["failures"][:5]
    assert result["cases"] == result["rule_count"] * 6
