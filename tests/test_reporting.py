from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from ksecproof.reporting import render_pdf


def test_production_pdf_requires_chromium_pin(tmp_path: Path, monkeypatch) -> None:
    chromium = tmp_path / "chromium"
    chromium.write_bytes(b"not-a-renderer")
    monkeypatch.setenv("KSECPROOF_ENV", "production")
    monkeypatch.setenv("KSECPROOF_CHROMIUM", str(chromium))

    with pytest.raises(RuntimeError, match="Chromium SHA-256 pin"):
        render_pdf("<html><body>test</body></html>", ["test"])


def test_production_pdf_requires_pinned_noto_font(tmp_path: Path, monkeypatch) -> None:
    chromium = tmp_path / "chromium"
    font = tmp_path / "NotoSansKR.ttf"
    chromium.write_bytes(b"not-a-renderer")
    font.write_bytes(b"not-a-font")
    monkeypatch.setenv("KSECPROOF_ENV", "production")
    monkeypatch.setenv("KSECPROOF_CHROMIUM", str(chromium))
    monkeypatch.setenv(
        "KSECPROOF_CHROMIUM_SHA256", hashlib.sha256(chromium.read_bytes()).hexdigest()
    )
    monkeypatch.setenv("KSECPROOF_FONT_PATH", str(font))

    with pytest.raises(RuntimeError, match="폰트 SHA-256 pin"):
        render_pdf("<html><body>test</body></html>", ["test"])


def test_chromium_report_renderer_disables_network_features(tmp_path: Path, monkeypatch) -> None:
    chromium = tmp_path / "chromium"
    font = tmp_path / "NotoSansKR.ttf"
    chromium.write_bytes(b"renderer")
    font.write_bytes(b"font")
    monkeypatch.setenv("KSECPROOF_ENV", "production")
    monkeypatch.setenv("KSECPROOF_CHROMIUM", str(chromium))
    monkeypatch.setenv(
        "KSECPROOF_CHROMIUM_SHA256", hashlib.sha256(chromium.read_bytes()).hexdigest()
    )
    monkeypatch.setenv("KSECPROOF_FONT_PATH", str(font))
    monkeypatch.setenv("KSECPROOF_FONT_SHA256", hashlib.sha256(font.read_bytes()).hexdigest())
    captured: list[list[str]] = []

    def fake_run(command, **_kwargs):
        captured.append(command)
        target = next(
            Path(item.split("=", 1)[1])
            for item in command
            if item.startswith("--print-to-pdf=")
        )
        target.write_bytes(b"%PDF-1.7\n")
        return type("Completed", (), {"returncode": 0})()

    monkeypatch.setattr("ksecproof.reporting.subprocess.run", fake_run)
    assert render_pdf("<html><body>test</body></html>", ["test"]).startswith(b"%PDF-")
    command = captured[0]
    assert "--disable-background-networking" in command
    assert "--disable-component-update" in command
    assert "--disable-extensions" in command
    assert any(item.startswith("--user-data-dir=") for item in command)
