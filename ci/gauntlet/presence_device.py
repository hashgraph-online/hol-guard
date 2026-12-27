"""A synthetic presence device for Gauntlet operators (GSB-T122, GSB-T123).

A held effect is released only with a presence assertion from a pinned device. Desktop holds that
key behind platform biometrics; a Gauntlet operator stands in for the person, so it generates a
throwaway P-256 key, pins it as the home's first device and signs the resident's challenges. The
key lives in this process only and never reaches the agent's workspace.
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Callable
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ENROLL_ROUTE = "/v1/presence/devices/enroll"
CHALLENGE_ROUTE = "/v1/effects/reviews/challenge"
ASSERTION_SCHEMA = "guard.presence-assertion.v1"
SIGNING_DOMAIN = "guard.presence.v1"
METHOD = "secure-password-prompt"
LIFETIME_SECONDS = 60

Call = Callable[[str, dict[str, Any] | None], tuple[int, dict[str, Any]]]


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def signing_bytes(assertion: dict[str, Any]) -> bytes:
    """The bytes the resident verifies: every field but the signature, under the signing domain."""
    material = {key: value for key, value in assertion.items() if key != "signature"}
    material["domain"] = SIGNING_DOMAIN
    return json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class PresenceDevice:
    """One pinned device: enroll once, then sign each challenge the resident issues."""

    def __init__(self) -> None:
        self._key = ec.generate_private_key(ec.SECP256R1())
        self.device_id: str | None = None

    @property
    def public_key(self) -> str:
        point = self._key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return _b64(point)

    def enroll(self, call: Call, password: str) -> str | None:
        """Pin this key as the home's first device; return the error code when refused."""
        status, reply = call(
            ENROLL_ROUTE,
            {"public_key": self.public_key, "label": "gauntlet operator", "approval_password": password},
        )
        device = reply.get("deviceId")
        if status == 200 and reply.get("enrolled") is True and isinstance(device, str):
            self.device_id = device
            return None
        return str(reply.get("error") or f"status {status}")

    def sign(self, challenge: dict[str, Any]) -> dict[str, Any]:
        """An assertion answering `challenge`, valid for at most a minute."""
        if self.device_id is None:
            raise RuntimeError("the device is not enrolled")
        issued = int(time.time())
        assertion: dict[str, Any] = {
            "schema": ASSERTION_SCHEMA,
            "deviceId": self.device_id,
            "requestId": challenge["requestId"],
            "purpose": challenge["purpose"],
            "subject": challenge["subject"],
            "nonce": challenge["nonce"],
            "method": METHOD,
            "issuedAt": issued,
            "expiresAt": min(issued + LIFETIME_SECONDS, int(challenge["expiresAt"])),
        }
        signature = self._key.sign(signing_bytes(assertion), ec.ECDSA(hashes.SHA256()))
        assertion["signature"] = _b64(signature)
        return assertion

    def answer_presence(self, call: Call, review_id: str, choice: str) -> dict[str, Any] | str:
        """Open the review's challenge and sign it; return the error code when refused."""
        status, opened = call(CHALLENGE_ROUTE, {"review_id": review_id, "choice": choice})
        challenge = opened.get("challenge")
        if status != 200 or not isinstance(challenge, dict):
            return str(opened.get("error") or f"status {status}")
        return self.sign(challenge)
