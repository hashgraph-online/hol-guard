"""Check the final claim response and the payload sent to the store."""

from pathlib import Path

from codex_plugin_scanner.guard.native_hook_review_binding import native_review_settle_claimed_payload

from .test_native_review_reuse_fail_closed import _IDENTITY


def test_final_claim_accepts_only_the_exact_retry_deny() -> None:
    from codex_plugin_scanner.guard.hook_review.hook_fail_closed import kept_for_retry

    deny = kept_for_retry("pi")
    replies = iter([deny, {**deny, "decision": "allow"}, kept_for_retry("hermes")])

    class Store:
        def submit_claimed_review(self, method: str, **kwargs: object) -> dict[str, object]:
            assert kwargs["final_review"] == {"approval_reuse_status": "accepted"}
            return next(replies)

    def finish() -> object:
        import time

        from codex_plugin_scanner.guard.native_hook_direct import _DRIVER
        from codex_plugin_scanner.guard.native_stdio import driver_exchange

        def send(step) -> dict[str, object]:
            if step["op"] != "commit_claim":
                return {"ok": True}
            spent = native_review_settle_claimed_payload(
                Store(),
                request=step["store"],
                payload={"tool_name": "Bash", "tool_input": {"command": "echo demo"}},
                workspace=None,
                identity=_IDENTITY,
                claimed_approval_request_id="request-1",
            )
            return {"ok": True, "bound": True, "spent": spent}

        result = driver_exchange(
            _DRIVER,
            time.monotonic() + 10,
            {
                "finalize_claim": {
                    "harness": "pi",
                    "claim": True,
                    "reuse_status": "accepted",
                    "unleased": False,
                    "present": False,
                    "uncertain": False,
                    "combined": False,
                    "event": "PreToolUse",
                }
            },
            send,
            propagate=True,
        )
        assert result and not result.get("deliver")
        return result.get("response")

    assert finish() == deny
    assert finish() is None
    assert finish() is None


def test_claimed_payload_transport_leaves_identity_facts_to_rust(tmp_path: Path) -> None:
    sent: dict[str, object] = {}

    class Store:
        def submit_claimed_review(self, method: str, **kwargs: object) -> str:
            sent.update(kwargs)
            return "allowed"

    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "echo demo"},
        "tool_response": "x" * (5 * 1024 * 1024),
    }
    assert (
        native_review_settle_claimed_payload(
            Store(),
            request={
                "method": "finish_claimed_native_review",
                "args": {
                    "harness": "codex",
                    "spend_before_ms": 123,
                    "claim_saved_approval": True,
                    "final_review": {"approval_reuse_status": "accepted"},
                    "render_expired_retry": True,
                },
            },
            payload=payload,
            workspace=tmp_path,
            identity=_IDENTITY,
            claimed_approval_request_id="request-1",
        )
        == "allowed"
    )
    assert sent["payload"] == {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "echo demo"},
        "_guard_hook_harness": "codex",
    }
    assert "artifact_id" not in sent
    assert "launch_target" not in sent
    assert sent["spend_before_ms"] == 123
