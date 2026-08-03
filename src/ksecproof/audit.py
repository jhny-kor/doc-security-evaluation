"""Append-only in-process audit hash chain for Technical Alpha."""

from __future__ import annotations

import base64
import os
from datetime import datetime
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field

from .canonical import canonical_bytes, canonical_hash
from .domain import StrictModel, utcnow


class AuditEvent(StrictModel):
    event_id: UUID = Field(default_factory=uuid4)
    event_type: str
    actor_id: str
    project_id: UUID | None = None
    payload: dict[str, object]
    created_at: datetime = Field(default_factory=utcnow)
    previous_hash: str = ""
    event_hash: str = ""


class AuditLog:
    def __init__(
        self, signer: Ed25519PrivateKey | None = None, *, require_configured: bool = False
    ) -> None:
        self.events: list[AuditEvent] = []
        self.checkpoints: list[dict[str, str | int]] = []
        if signer:
            self.signer = signer
            return
        encoded = os.getenv("KSECPROOF_SIGNING_KEY_B64")
        if encoded:
            try:
                self.signer = Ed25519PrivateKey.from_private_bytes(
                    base64.b64decode(encoded, validate=True)
                )
                return
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    "KSECPROOF_SIGNING_KEY_B64 must be an Ed25519 private key"
                ) from exc
        if require_configured:
            raise ValueError("KSECPROOF_SIGNING_KEY_B64 is required for persistent audit")
        self.signer = Ed25519PrivateKey.generate()

    def append(
        self,
        event_type: str,
        actor_id: str,
        payload: dict[str, object],
        project_id: UUID | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            event_id=uuid4(),
            event_type=event_type,
            actor_id=actor_id,
            project_id=project_id,
            payload=payload,
            previous_hash=self.events[-1].event_hash if self.events else "0" * 64,
        )
        event.event_hash = canonical_hash(event.model_dump(mode="json", exclude={"event_hash"}))
        self.events.append(event)
        return event

    def checkpoint(self) -> dict[str, str | int]:
        tip = self.events[-1].event_hash if self.events else "0" * 64
        signature = self.signer.sign(canonical_bytes({"event_count": len(self.events), "tip": tip}))
        checkpoint = {
            "event_count": len(self.events),
            "tip": tip,
            "signature": base64.b64encode(signature).decode("ascii"),
            "public_key": base64.b64encode(self.signer.public_key().public_bytes_raw()).decode(
                "ascii"
            ),
        }
        self.checkpoints.append(checkpoint)
        return checkpoint

    @staticmethod
    def verify_checkpoint(checkpoint: dict[str, str | int]) -> bool:
        try:
            public_key = Ed25519PublicKey.from_public_bytes(
                base64.b64decode(str(checkpoint["public_key"]), validate=True)
            )
            signature = base64.b64decode(str(checkpoint["signature"]), validate=True)
            payload = {
                "event_count": int(checkpoint["event_count"]),
                "tip": str(checkpoint["tip"]),
            }
            public_key.verify(signature, canonical_bytes(payload))
            return True
        except (KeyError, TypeError, ValueError, InvalidSignature):
            return False

    def verify_checkpoint_against_chain(self, checkpoint: dict[str, str | int]) -> bool:
        if not self.verify_checkpoint(checkpoint) or not self.verify():
            return False
        try:
            event_count = int(checkpoint["event_count"])
            if event_count < 0 or event_count > len(self.events):
                return False
            tip = "0" * 64 if event_count == 0 else self.events[event_count - 1].event_hash
            return tip == checkpoint["tip"]
        except (KeyError, TypeError, ValueError):
            return False

    def verify(self) -> bool:
        previous = "0" * 64
        for event in self.events:
            if event.previous_hash != previous:
                return False
            expected = canonical_hash(event.model_dump(mode="json", exclude={"event_hash"}))
            if event.event_hash != expected:
                return False
            previous = event.event_hash
        return True
