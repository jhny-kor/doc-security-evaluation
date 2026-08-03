from __future__ import annotations

from ksecproof.criteria_registry import sign_manifest
from scripts.offline_update import verify_update


def test_signed_offline_update_requires_trusted_key_and_monotonic_version() -> None:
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
    trusted = {"update-key": key.public_key()}
    assert verify_update(manifest, trusted, current_version="0.1.0")["status"] == "PASS"
    assert verify_update(manifest, trusted, current_version="0.2.0")["status"] == "FAIL"
    assert verify_update(manifest, {}, current_version="0.1.0")["status"] == "FAIL"
