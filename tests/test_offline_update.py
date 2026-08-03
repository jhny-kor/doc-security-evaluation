from __future__ import annotations

import hashlib
from pathlib import Path

from ksecproof.criteria_registry import sign_manifest
from scripts.offline_update import verify_update


def test_signed_offline_update_requires_trusted_key_and_monotonic_version(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    artifact = tmp_path / "K-SecProof.exe"
    artifact.write_bytes(b"release")
    manifest = sign_manifest(
        {
            "format": "ksecproof-offline-update-v1",
            "application": "K-SecProof",
            "version": "0.2.0",
            "previous_version": "0.1.0",
            "artifacts": [
                {"path": "K-SecProof.exe", "sha256": hashlib.sha256(b"release").hexdigest()}
            ],
        },
        key,
        key_id="update-key",
    )
    trusted = {"update-key": key.public_key()}
    assert (
        verify_update(
            manifest, trusted, current_version="0.1.0", artifact_root=tmp_path
        )["status"]
        == "PASS"
    )
    artifact.write_bytes(b"tampered")
    assert (
        verify_update(
            manifest, trusted, current_version="0.1.0", artifact_root=tmp_path
        )["status"]
        == "FAIL"
    )
    assert verify_update(manifest, trusted, current_version="0.2.0")["status"] == "FAIL"
    assert verify_update(manifest, {}, current_version="0.1.0")["status"] == "FAIL"


def test_offline_update_rejects_symlinked_artifact_root(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    manifest = sign_manifest(
        {
            "format": "ksecproof-offline-update-v1",
            "application": "K-SecProof",
            "version": "0.2.0",
            "previous_version": "0.1.0",
            "artifacts": [{"path": "K-SecProof.exe", "sha256": "a" * 64}],
        },
        key,
        key_id="update-key",
    )
    target = tmp_path / "target"
    target.mkdir()
    (target / "K-SecProof.exe").write_bytes(b"release")
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)

    result = verify_update(manifest, {"update-key": key.public_key()}, artifact_root=link)

    assert result["status"] == "FAIL"
    assert any("regular directory" in failure for failure in result["failures"])
