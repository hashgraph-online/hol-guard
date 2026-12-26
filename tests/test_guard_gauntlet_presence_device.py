"""The presence device's signed bytes for the approval retry effect cases."""

from __future__ import annotations

from ci.gauntlet import presence_device


def test_the_signed_bytes_match_the_resident_vector() -> None:
    """The same vector is pinned in the Rust contract test, so both sides sign one byte string."""
    assertion = {
        "schema": "guard.presence-assertion.v1",
        "deviceId": "pd-vector",
        "requestId": "req-1",
        "purpose": "effect-answer",
        "subject": "c" * 64,
        "nonce": "d" * 64,
        "method": "secure-password-prompt",
        "issuedAt": 100,
        "expiresAt": 160,
        "signature": "ignored",
    }
    assert presence_device.signing_bytes(assertion) == (
        b'{"deviceId":"pd-vector","domain":"guard.presence.v1","expiresAt":160,"issuedAt":100,'
        b'"method":"secure-password-prompt","nonce":"' + b"d" * 64 + b'","purpose":"effect-answer",'
        b'"requestId":"req-1","schema":"guard.presence-assertion.v1","subject":"' + b"c" * 64 + b'"}'
    )
