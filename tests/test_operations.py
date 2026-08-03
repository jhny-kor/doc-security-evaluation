from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.backup_restore import (
    live_pg_dump,
    live_pg_restore,
    measure_recovery,
    snapshot_metadata,
    verify_restore,
)
from scripts.build_offline_bundle import main as build_offline_bundle
from scripts.generate_supply_chain import write_outputs
from scripts.offline_bundle import install_bundle, rollback, verify_bundle
from scripts.release_gates import GATES, check_bundle


def test_snapshot_and_restore_verification_detects_tampering(tmp_path: Path) -> None:
    postgres = tmp_path / "dump.sql"
    objects = tmp_path / "objects"
    keys = tmp_path / "keys.json"
    postgres.write_text("CREATE TABLE audit_events;", encoding="utf-8")
    objects.mkdir()
    (objects / "object-1").write_bytes(b"evidence")
    keys.write_text('{"key_id":"offline-key-1"}', encoding="utf-8")
    manifest = snapshot_metadata(postgres=postgres, objects=objects, keys=keys)
    restore = tmp_path / "restore"
    for entry in manifest["entries"]:
        target = restore / entry["kind"] / entry["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        source = (
            postgres
            if entry["kind"] == "postgres"
            else objects / entry["path"]
            if entry["kind"] == "objects"
            else keys
        )
        target.write_bytes(source.read_bytes())
    assert verify_restore(manifest, restore)["ok"]
    (restore / "objects" / "object-1").write_bytes(b"changed")
    assert not verify_restore(manifest, restore)["ok"]


def test_recovery_measurement_is_deterministic() -> None:
    result = measure_recovery(
        last_known_good="2026-01-01T00:00:00Z",
        incident_at="2026-01-01T01:30:00Z",
        restore_started="2026-01-01T02:00:00Z",
        restore_completed="2026-01-01T02:12:05Z",
    )
    assert result == {
        "rpo_seconds": 5400.0,
        "rto_seconds": 725.0,
        "rpo_gate": "PASS",
        "rto_gate": "PASS",
        "measured": True,
        "overall": "PASS",
    }


def test_live_postgres_helpers_use_explicit_confirmation_and_preserve_hash(
    tmp_path: Path, monkeypatch
) -> None:
    calls: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs) -> SimpleNamespace:
        calls.append(command)
        if command[0] == "pg_dump":
            Path(command[command.index("--file") + 1]).write_bytes(b"dump")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("scripts.backup_restore.shutil.which", lambda name: name)
    monkeypatch.setattr("scripts.backup_restore.subprocess.run", fake_run)
    dump = tmp_path / "postgres.dump"
    result = live_pg_dump("postgresql://localhost/db", dump, snapshot_id="snap-1")
    assert result["snapshot_id"] == "snap-1"
    assert calls[0][0] == "pg_dump"
    with pytest.raises(ValueError, match="confirmation"):
        live_pg_restore("postgresql://localhost/db", dump)
    restored = live_pg_restore("postgresql://localhost/db", dump, confirmed=True)
    assert restored["status"] == "PASS"
    assert calls[1][0] == "pg_restore"


def test_bundle_gates_require_all_release_artifact_families(tmp_path: Path) -> None:
    names = {
        "SBOM": "sbom.cdx.json",
        "LICENSES": "NOTICE",
        "SECRETS": "secrets-report.json",
        "SAST": "sast-report.json",
        "CONTAINER": "container-report.json",
        "SIGNATURE": "image-signature.sig",
        "AV": "av-manifest.json",
        "CHROMIUM": "chromium-manifest.json",
        "FONTS": "NotoSansKR.ttf",
    }
    for name in names.values():
        path = tmp_path / name
        if name.endswith((".ttf", ".sig")):
            path.write_bytes(b"artifact")
        elif name == "sbom.cdx.json":
            path.write_text(
                '{"bomFormat":"CycloneDX","components":[{"name":"app"}]}',
                encoding="utf-8",
            )
        else:
            path.write_text('{"status":"PASS"}', encoding="utf-8")
    artifacts = []
    for path in sorted(tmp_path.iterdir()):
        artifacts.append(
            {
                "name": path.name,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "size": path.stat().st_size,
            }
        )
    (tmp_path / "bundle-manifest.json").write_text(
        json.dumps({"platform": "x86_64-linux", "platform_verified": True, "artifacts": artifacts}),
        encoding="utf-8",
    )
    result = check_bundle(tmp_path)
    assert result["status"] == "PASS"
    assert set(result["gates"]) == set(GATES)
    (tmp_path / names["AV"]).unlink()
    assert check_bundle(tmp_path)["gates"]["AV"]["status"] == "FAIL"


def test_bundle_gates_do_not_count_symlinked_artifacts(tmp_path: Path) -> None:
    target = tmp_path / "outside-sbom.json"
    target.write_text("{}", encoding="utf-8")
    (tmp_path / "sbom.cdx.json").symlink_to(target)

    result = check_bundle(tmp_path)

    assert result["gates"]["SBOM"]["status"] == "FAIL"


def test_bundle_gates_reject_placeholder_security_reports(tmp_path: Path) -> None:
    report = tmp_path / "secrets-report.json"
    report.write_text("{}", encoding="utf-8")

    result = check_bundle(tmp_path)

    assert result["gates"]["SECRETS"]["status"] == "FAIL"


def test_supply_chain_outputs_have_cyclonedx_and_license_inventory(tmp_path: Path) -> None:
    output = write_outputs(tmp_path)
    assert Path(output["sbom"]).is_file()
    assert Path(output["licenses"]).is_file()
    assert check_bundle(tmp_path)["gates"]["LICENSES"]["status"] == "FAIL"
    report = json.loads(Path(output["licenses"]).read_text(encoding="utf-8"))
    report["unknown_license_count"] = 0
    Path(output["licenses"]).write_text(json.dumps(report), encoding="utf-8")
    assert check_bundle(tmp_path)["gates"]["LICENSES"]["status"] == "PASS"


def test_offline_bundle_rejects_duplicate_artifact_basenames(tmp_path: Path, monkeypatch) -> None:
    first = tmp_path / "first" / "same.bin"
    second = tmp_path / "second" / "same.bin"
    first.parent.mkdir()
    second.parent.mkdir()
    first.write_bytes(b"one")
    second.write_bytes(b"two")
    output = tmp_path / "bundle"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "build_offline_bundle",
            "--output",
            str(output),
            "--artifact",
            str(first),
            "--artifact",
            str(second),
        ],
    )

    try:
        build_offline_bundle()
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("duplicate artifact basenames must be rejected")


def test_release_offline_bundle_requires_external_artifact_families(
    tmp_path: Path, monkeypatch
) -> None:
    artifact = tmp_path / "application.whl"
    artifact.write_bytes(b"placeholder")
    output = tmp_path / "release-bundle"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "build_offline_bundle",
            "--output",
            str(output),
            "--artifact",
            str(artifact),
            "--release",
        ],
    )

    with pytest.raises(SystemExit) as error:
        build_offline_bundle()
    assert error.value.code == 2


def test_offline_bundle_install_and_rollback_are_versioned_and_verified(
    tmp_path: Path, monkeypatch
) -> None:
    artifact = tmp_path / "application.whl"
    artifact.write_bytes(b"placeholder")
    monkeypatch.setattr("scripts.build_offline_bundle.platform.machine", lambda: "x86_64")
    bundle = tmp_path / "bundle"

    def build(target: Path) -> None:
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "build_offline_bundle",
                "--output",
                str(target),
                "--artifact",
                str(artifact),
                "--target-platform",
                "x86_64-linux",
            ],
        )
        build_offline_bundle()

    build(bundle)
    assert verify_bundle(bundle)["status"] == "PASS"
    install_root = tmp_path / "installed"
    assert install_bundle(bundle, install_root, version="0.1.0")["status"] == "PASS"

    second_bundle = tmp_path / "bundle-2"
    artifact.write_bytes(b"new placeholder")
    build(second_bundle)
    assert (
        install_bundle(second_bundle, install_root, version="0.2.0")["previous_version"] == "0.1.0"
    )
    assert rollback(install_root) == {
        "status": "PASS",
        "current_version": "0.1.0",
        "previous_version": "0.2.0",
    }
