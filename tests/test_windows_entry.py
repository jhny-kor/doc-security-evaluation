from __future__ import annotations

import os
import sys

from ksecproof.windows_entry import configure_environment, resource_root


def test_resource_root_finds_pyinstaller_internal_data(tmp_path, monkeypatch) -> None:
    install_root = tmp_path / "K-SecProof"
    internal_root = install_root / "_internal"
    criteria = internal_root / "criteria-packs/org.ksecproof.dev-document-control/manifest.json"
    criteria.parent.mkdir(parents=True)
    criteria.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sys, "_MEIPASS", str(install_root), raising=False)
    monkeypatch.setattr(sys, "executable", str(install_root / "K-SecProof.exe"))

    assert resource_root() == internal_root


def test_configure_environment_replaces_missing_pack_path(tmp_path, monkeypatch) -> None:
    install_root = tmp_path / "K-SecProof"
    criteria = (
        install_root
        / "_internal/criteria-packs/org.ksecproof.dev-document-control/manifest.json"
    )
    criteria.parent.mkdir(parents=True)
    criteria.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sys, "_MEIPASS", str(install_root), raising=False)
    monkeypatch.setattr(sys, "executable", str(install_root / "K-SecProof.exe"))
    monkeypatch.setenv("KSECPROOF_CRITERIA_PACK", str(tmp_path / "old" / "manifest.json"))

    configure_environment(tmp_path / "data")

    assert os.environ["KSECPROOF_CRITERIA_PACK"] == str(criteria)
