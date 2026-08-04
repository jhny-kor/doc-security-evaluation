from __future__ import annotations

import pytest

from ksecproof import main as entry


def test_main_uses_configured_port(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict[str, object] = {}
    monkeypatch.setenv("KSECPROOF_PORT", "8766")
    monkeypatch.setattr(entry.uvicorn, "run", lambda *args, **kwargs: calls.update(kwargs))

    entry.main()

    assert calls["port"] == 8766
    assert calls["host"] == "127.0.0.1"


def test_main_rejects_invalid_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KSECPROOF_PORT", "70000")

    with pytest.raises(ValueError, match="KSECPROOF_PORT"):
        entry.main()
