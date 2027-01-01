"""Keep resident fixtures separate from the native process that validates replies."""

from functools import partial


def bind_scalar(monkeypatch, settle):
    from codex_plugin_scanner.guard.hook_review import hook_native_review_approval as review
    from codex_plugin_scanner.guard.hook_review.hook_native_review_pause_selection import select_review_pause

    monkeypatch.setattr(review, "select_review_pause", partial(select_review_pause, settle=settle))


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
