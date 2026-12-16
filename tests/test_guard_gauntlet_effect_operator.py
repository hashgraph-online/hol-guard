"""The effect review operator: it answers with presence over the daemon's routes (GSB-T118)."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from ci.gauntlet import approval_retry_effects as effects
from ci.gauntlet import presence_device
from ci.gauntlet.approval_retry_effects import ALWAYS_CASE, FORCE_CLASS, ONCE_CASE, EffectReviewApprover
from tests.test_guard_gauntlet_approval_retry_effects import _review


class _Daemon:
    def __init__(self) -> None:
        self.answers: list[dict[str, Any]] = []
        self.enrolled: list[dict[str, Any]] = []
        self.challenge = {
            "schema": "guard.presence-challenge.v1",
            "requestId": "review-1",
            "purpose": "effect-answer",
            "subject": "a" * 64,
            "nonce": "b" * 64,
            "expiresAt": 4_102_444_800,
        }
        self.headers: list[str | None] = []
        self.reviews = [{"reviewId": "review-1", **_review()}]
        daemon = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                return

            def _send(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                daemon.headers.append(self.headers.get("X-Guard-Token"))
                if self.path == effects.REVIEWS_ROUTE:
                    self._send(200, {"reviews": daemon.reviews})
                else:
                    self._send(200, {"decisions": [{"choice": "always-allow", "effectClass": FORCE_CLASS}]})

            def do_POST(self) -> None:
                length = int(self.headers.get("content-length", "0"))
                body = json.loads(self.rfile.read(length))
                if self.path == presence_device.ENROLL_ROUTE:
                    daemon.enrolled.append(body)
                    self._send(200, {"enrolled": True, "deviceId": "pd-synthetic"})
                    return
                if self.path == presence_device.CHALLENGE_ROUTE:
                    self._send(200, {"challenge": daemon.challenge, "presenceRequired": True})
                    return
                daemon.answers.append(body)
                daemon.reviews = []
                self._send(200, {"answered": True, "released": False, "review": {}})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _Daemon:
        self.thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


def test_the_operator_answers_with_the_gate_password_then_restarts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed: list[Path] = []

    def close(*, guard_home: Path) -> bool:
        closed.append(guard_home)
        return True

    monkeypatch.setattr("codex_plugin_scanner.guard.native_resident_client.close_native_residents", close)
    (tmp_path / effects.FIRST_DONE).write_text("done\n")
    with _Daemon() as daemon:
        approver = EffectReviewApprover(
            port=daemon.server.server_address[1],
            token="synthetic-token",
            guard_home=tmp_path / "guard-home",
            workspace=tmp_path,
            scenario_id=ALWAYS_CASE,
            password="synthetic-password",
        )
        with approver:
            deadline = threading.Event()
            for _ in range(80):
                if (tmp_path / effects.RESTARTED).exists():
                    break
                deadline.wait(0.05)
        report = approver.report()
    assert [{key: value for key, value in answer.items() if key != "presence"} for answer in daemon.answers] == [
        {"review_id": "review-1", "choice": "always-allow", "approval_password": "synthetic-password"}
    ]
    assert [item["approval_password"] for item in daemon.enrolled] == ["synthetic-password"]
    assertion = daemon.answers[0]["presence"]
    assert assertion["deviceId"] == "pd-synthetic"
    assert {key: assertion[key] for key in ("requestId", "purpose", "subject", "nonce")} == {
        key: daemon.challenge[key] for key in ("requestId", "purpose", "subject", "nonce")
    }
    assert 0 < assertion["expiresAt"] - assertion["issuedAt"] <= 60
    _verify(daemon.enrolled[0]["public_key"], assertion)
    assert set(daemon.headers) == {"synthetic-token"}
    assert closed == [tmp_path / "guard-home"]
    assert report["restarted"] is True
    assert report["answers"][0]["answered"] is True
    assert report["reviews"][0]["effectClass"] == FORCE_CLASS
    assert report["decisions"] == [{"choice": "always-allow", "class": FORCE_CLASS}]
    assert report["errors"] == []


def _verify(public_key: str, assertion: dict[str, Any]) -> None:
    """Check the assertion's signature the way the resident does, against the enrolled point."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    def raw(text: str) -> bytes:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw(public_key))
    signed = presence_device.signing_bytes(assertion)
    key.verify(raw(assertion["signature"]), signed, ec.ECDSA(hashes.SHA256()))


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


def test_a_refused_enrollment_answers_nothing(tmp_path: Path) -> None:
    with _Daemon() as daemon:
        approver = EffectReviewApprover(
            port=daemon.server.server_address[1],
            token="synthetic-token",
            guard_home=tmp_path / "guard-home",
            workspace=tmp_path,
            scenario_id=ONCE_CASE,
            password="synthetic-password",
        )

        def refuse(_call: Any, _password: str) -> str:
            return "presence_device_key"

        approver._device.enroll = refuse  # type: ignore[method-assign]
        approver.sweep()
    assert daemon.answers == []
    assert approver.report()["errors"] == ["enroll: presence_device_key"]
