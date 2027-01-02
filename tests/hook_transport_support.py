"""Keep resident fixtures separate from the native process that validates replies."""


def bind_scalar(monkeypatch, settle):
    from codex_plugin_scanner.guard import native_stdio

    exchange = native_stdio.driver_exchange

    def with_scalar(plan, deadline, request, respond, **kwargs):
        def forward(step) -> dict[str, object] | None:
            if "selection" in request and step.get("attach") == "scalar":
                args = {"peek": False, "spend_before_ms": None, **step["args"]}
                return {"ok": True, "value": settle(None, **args)}
            return respond(step)

        return exchange(plan, deadline, request, forward, **kwargs)

    monkeypatch.setattr(native_stdio, "driver_exchange", with_scalar)


def bind_standalone(monkeypatch, standalone):
    from codex_plugin_scanner.guard.hook_review import hook_worker_unavailable as outage

    render = outage.render_outage

    def render_with_peer(*, fallback, **kwargs):
        return render(
            fallback=fallback,
            standalone=lambda: standalone(**fallback, deadline=kwargs["deadline"]),
            **kwargs,
        )

    monkeypatch.setattr(outage, "render_outage", render_with_peer)


def bind_driver(monkeypatch):
    from codex_plugin_scanner.guard import native_stdio
    from tests.native_runtime_fixtures import _resolve_native_hook_runtime

    runtime = _resolve_native_hook_runtime()
    monkeypatch.setattr(native_stdio, "driver_path", lambda plan, deadline, status=None: runtime)


def bind_review_evidence(monkeypatch, observe=None, **overrides):
    """Supply fixture fields before the worker validates the complete reply."""
    from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review

    select = review.select_review_pause

    def forward(store, *, review_evidence, **kwargs):
        if observe is not None:
            observe(review_evidence)
        return select(store, review_evidence={**review_evidence, **overrides}, **kwargs)

    monkeypatch.setattr(review, "select_review_pause", forward)


def review_evidence_parts(evidence) -> tuple[bool, str | None, str | None, str | None] | None:
    from codex_plugin_scanner.guard.native_hook_edge_envelope import edge_projection

    result = edge_projection({"inspect": {"review_evidence": evidence}}, None, None)
    assert isinstance(result.get("valid_evidence"), bool), "missing native evidence verdict"
    if not result["valid_evidence"]:
        return None
    return evidence["policy_binding_valid"], evidence["binding"], evidence["token"], evidence["once_only_reason"]


def inspect_edge(payload, *, worker_handoff=False, queue_delivery=False):
    """Submit a standalone edge fixture to the real worker's inspection operation."""
    from codex_plugin_scanner.guard.native_hook_edge_envelope import edge_projection

    options = {"worker_handoff": worker_handoff, "queue_delivery": queue_delivery}
    fields = payload if isinstance(payload, dict) else {}
    admitted = {"event": fields.get("event_name"), "options": options}
    inspection = {"edge": payload, "admitted": admitted, "harness": fields.get("harness")}
    return payload if edge_projection({"inspect": inspection}, None, None).get("accepted") is True else None


def dispatch_fixture(worker, *, claim_saved_approval, defer_accepted_recording, **kwargs):
    """Exercise the Rust dispatch protocol independently of worker settlement."""
    import time

    from codex_plugin_scanner.guard.native_hook_direct import _DRIVER, dispatch_native_review
    from codex_plugin_scanner.guard.native_stdio import driver_exchange
    from codex_plugin_scanner.guard.resident_evidence_dispatch import writer_methods

    evidence = kwargs.get("post_tool_evidence")
    edge = None

    def send(step, nested=None) -> dict[str, object]:
        nonlocal edge
        edge, _ = dispatch_native_review(worker, operation=step, nested=nested, **kwargs)
        return {"ok": True, "answered": edge is not None, "uncertain": bool(evidence and evidence.uncertain)}

    facts: dict[str, object] = {
        "dispatch_only": True,
        "state": 0,
        "event": kwargs["event_name"],
        "claim": claim_saved_approval,
        "deferred": defer_accepted_recording,
        "writer": callable(getattr(worker.activity_writer, writer_methods()["pre"], None)),
        "uncertain": bool(evidence and evidence.uncertain),
    }
    result = driver_exchange(_DRIVER, time.monotonic() + 60, facts, send, nested_responder=send, propagate=True)
    assert result is not None
    return edge, result["direct"]
