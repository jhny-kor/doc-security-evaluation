from __future__ import annotations

import json
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

from scripts.generate_supply_chain import _license, write_outputs


def test_supply_chain_prefers_spdx_license_expression() -> None:
    metadata = Message()
    metadata["License-Expression"] = "MIT"

    assert _license(SimpleNamespace(metadata=metadata)) == "MIT"


def test_supply_chain_writes_cyclonedx_spdx_and_deterministic_notices(tmp_path: Path) -> None:
    first = write_outputs(tmp_path / "first")
    second = write_outputs(tmp_path / "second")

    first_spdx = json.loads(Path(first["spdx"]).read_text(encoding="utf-8"))
    assert first_spdx["spdxVersion"] == "SPDX-2.3"
    assert first_spdx["packages"]
    assert Path(first["sbom"]).is_file()
    assert Path(first["licenses"]).is_file()
    assert Path(first["notices"]).read_text(encoding="utf-8").startswith(
        "# K-SecProof third-party notices"
    )
    assert Path(first["spdx"]).read_bytes() == Path(second["spdx"]).read_bytes()
    assert Path(first["notices"]).read_bytes() == Path(second["notices"]).read_bytes()
