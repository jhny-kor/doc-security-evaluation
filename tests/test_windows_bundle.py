import hashlib
import json
from pathlib import Path

from scripts.verify_windows_bundle import CRITERIA_PACK_IDS, REQUIRED, verify


def test_windows_bundle_manifest_is_verified(tmp_path: Path) -> None:
    artifacts = []
    for relative in REQUIRED:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(relative.encode())
        artifacts.append(
            {
                "path": relative,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "size": path.stat().st_size,
            }
        )
    for pack_id in CRITERIA_PACK_IDS:
        relative = f"_internal/criteria-packs/{pack_id}/manifest.json"
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(relative.encode())
        artifacts.append(
            {
                "path": relative,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "size": path.stat().st_size,
            }
        )
    (tmp_path / "bundle-manifest.json").write_text(
        json.dumps(
            {
                "target": "windows-x86_64",
                "internet_required_at_runtime": False,
                "artifacts": artifacts,
            }
        ),
        encoding="utf-8",
    )

    assert verify(tmp_path)["status"] == "PASS"
    (tmp_path / "K-SecProof.exe").write_bytes(b"tampered")
    assert verify(tmp_path)["status"] == "FAIL"
