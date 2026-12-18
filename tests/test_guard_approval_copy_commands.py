"""Tests for T732-T737: harness copy rule and approval CLI commands."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.approval_handoff_link import handoff_code_is_valid
from codex_plugin_scanner.guard.approvals import (
    approval_center_hint,
    approval_prompt_plan,
    attach_primary_approval_link,
    build_approval_browser_url,
    first_approval_url,
    primary_approval_request,
    primary_approval_url,
)
from codex_plugin_scanner.guard.cli import approval_commands as approval_commands_module
from codex_plugin_scanner.guard.cli.commands_support_interaction import _preferred_approval_review_url
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.models import GuardApprovalRequest
from codex_plugin_scanner.guard.store import GuardStore

_KNOWN_HARNESSES = ["codex", "claude-code", "opencode", "copilot", "gemini"]


def _make_queue_item(harness: str, request_id: str) -> dict[str, object]:
    return {
        "request_id": request_id,
        "harness": harness,
        "artifact_id": f"{harness}:project:tool",
        "artifact_name": "Test tool",
        "policy_action": "block",
        "recommended_scope": "artifact",
    }


def _make_request(
    *,
    request_id: str,
    harness: str = "codex",
    status: str = "pending",
    approval_url: str | None = None,
) -> GuardApprovalRequest:
    return GuardApprovalRequest(
        request_id=request_id,
        harness=harness,
        artifact_id=f"{harness}:project:tool",
        artifact_name="Test tool",
        artifact_hash="hash-abc",
        policy_action="require-reapproval",
        recommended_scope="artifact",
        changed_fields=("tool_action_request",),
        source_scope="project",
        config_path="/tmp/config.toml",
        review_command=f"hol-guard approvals approve {request_id}",
        approval_url=approval_url or f"http://127.0.0.1:5474/requests/{request_id}",
    )


def test_hook_prompt_binds_delivery_and_risk_copy(tmp_path: Path) -> None:
    flow = {"tier": "approval-center", "prompt_channel": "hook", "auto_open_browser": False, "summary": "Review."}
    assert approval_prompt_plan(flow, "auto-open-once") == {
        "policy": "never-auto-open",
        "delivery": {"destination": "harness", "summary": "Review.", "prompt_channel": "hook"},
    }
    item = _make_queue_item("pi", "req-review")
    item["risk_signals"] = ["network", None, "network", "files", "omitted"]
    hint = approval_center_hint(
        context=HarnessContext(home_dir=tmp_path, guard_home=tmp_path / "guard", workspace_dir=None),
        harness="pi",
        approval_center_url="http://127.0.0.1:5474",
        queued=[item],
    )
    assert "1 approval request for pi." in hint
    assert "http://127.0.0.1:5474/requests/req-review." in hint
    assert "Risk signals: network, files." in hint


def test_older_resident_keeps_prompt_copy_and_bound_link(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import approvals

    original = approvals._approval_link

    def legacy(mode, queued, **fields):
        return {} if mode in ("hint", "prompt") else original(mode, queued, **fields)

    monkeypatch.setattr(approvals, "_approval_link", legacy)
    flow = {"summary": "Review.", "prompt_channel": "hook"}
    assert approval_prompt_plan(flow, "auto-open-once") == {"delivery": flow}
    hint = approval_center_hint(
        context=HarnessContext(home_dir=tmp_path, guard_home=tmp_path / "guard", workspace_dir=None),
        harness="pi",
        approval_center_url="http://127.0.0.1:5474",
        queued=[_make_queue_item("pi", "another"), _make_queue_item("pi", "selected")],
        request_id="selected",
    )
    assert hint == "http://127.0.0.1:5474/requests/selected"


def test_unavailable_prompt_cannot_open_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import native_runner_authority as authority
    from codex_plugin_scanner.guard.cli.commands_support_hook_payload import _approval_surface_policy_for_flow

    def unavailable(*args: object) -> None:
        raise authority.NativeRunnerAuthorityError("unavailable")

    monkeypatch.setattr(authority, "native_runner_authority", unavailable)
    assert _approval_surface_policy_for_flow("auto-open-once", {"tier": "approval-center"}) == "notify-only"


class TestHarnessBlockMessageCopyRule:
    """T732: harness block messages must never tell users to run 'hol-guard dashboard' as primary path."""

    @pytest.mark.parametrize("harness", _KNOWN_HARNESSES)
    def test_approval_center_hint_does_not_require_manual_dashboard_launch(self, tmp_path: Path, harness: str) -> None:
        """T732: approval_center_hint must not instruct users to run 'hol-guard dashboard'."""
        context = HarnessContext(
            home_dir=tmp_path,
            guard_home=tmp_path / ".hol-guard",
            workspace_dir=tmp_path / "workspace",
        )
        queued = [_make_queue_item(harness, "req-rule-01")]
        hint = approval_center_hint(
            context=context,
            harness=harness,
            approval_center_url="http://127.0.0.1:5474",
            queued=queued,
        )
        assert "hol-guard dashboard" not in hint, (
            f"Harness hint for '{harness}' must not tell users to run 'hol-guard dashboard' as primary path. "
            f"Got: {hint!r}"
        )


class TestBlockMessageNoDashboardLaunchRequired:
    """T733: CLI block message must not require manual dashboard launch."""

    def test_block_approval_center_hint_no_manual_dashboard_command(self, tmp_path: Path) -> None:
        """T733: block flow copy does not contain 'hol-guard dashboard' for any harness."""
        context = HarnessContext(
            home_dir=tmp_path,
            guard_home=tmp_path / ".hol-guard",
            workspace_dir=tmp_path / "workspace",
        )
        for harness in _KNOWN_HARNESSES:
            queued = [_make_queue_item(harness, f"req-t733-{harness}")]
            hint = approval_center_hint(
                context=context,
                harness=harness,
                approval_center_url="http://127.0.0.1:5474",
                queued=queued,
            )
            assert "hol-guard dashboard" not in hint, (
                f"CLI block message for '{harness}' must not say 'hol-guard dashboard'. Got: {hint!r}"
            )


def test_first_approval_url_ignores_malformed_queue_items() -> None:
    queued = [
        "not-a-request",
        {"approval_url": "  "},
        {"approval_url": "http://127.0.0.1:5474/requests/req-ok", "harness": "cursor"},
    ]

    assert (
        first_approval_url(
            queued,
            harness="cursor",
            approval_center_url="http://127.0.0.1:5474",
        )
        == "http://127.0.0.1:5474/requests/req-ok"
    )


def test_first_approval_url_repairs_stale_local_port() -> None:
    queued = [
        {
            "approval_url": "http://127.0.0.1:5713/requests/req-stale-port",
            "harness": "package-firewall",
            "request_id": "req-stale-port",
        }
    ]

    assert (
        first_approval_url(
            queued,
            harness="package-firewall",
            approval_center_url="http://127.0.0.1:5474",
        )
        == "http://127.0.0.1:5474/requests/req-stale-port"
    )


@pytest.mark.parametrize(
    ("stale_url", "active_center", "expected_url"),
    [
        (
            "http://localhost:5713/requests/req-localhost",
            "http://127.0.0.1:5474",
            "http://127.0.0.1:5474/requests/req-localhost",
        ),
        (
            "http://" + "[" + ":".join(["", "", "1"]) + "]:5713/requests/req-ipv6",
            "http://" + "[" + ":".join(["", "", "1"]) + "]:5474",
            "http://" + "[" + ":".join(["", "", "1"]) + "]:5474/requests/req-ipv6",
        ),
    ],
)
def test_first_approval_url_repairs_loopback_variants(
    stale_url: str,
    active_center: str,
    expected_url: str,
) -> None:
    queued = [
        {
            "approval_url": stale_url,
            "harness": "package-firewall",
            "request_id": "req-loopback",
        }
    ]

    assert (
        first_approval_url(
            queued,
            harness="package-firewall",
            approval_center_url=active_center,
        )
        == expected_url
    )


def test_first_approval_url_does_not_rewrite_external_url() -> None:
    queued = [
        {
            "approval_url": "https://guard.example/requests/req-cloud",
            "harness": "package-firewall",
            "request_id": "req-cloud",
        }
    ]

    assert (
        first_approval_url(
            queued,
            harness="package-firewall",
            approval_center_url="http://127.0.0.1:5474",
        )
        == "https://guard.example/requests/req-cloud"
    )


def test_preferred_approval_review_url_repairs_stale_primary_url() -> None:
    payload = {
        "approval_center_url": "http://127.0.0.1:5481",
        "primary_approval_url": "http://127.0.0.1:4833/requests/req-stale-primary",
        "approval_requests": [
            {
                "request_id": "req-stale-primary",
                "harness": "codex",
                "approval_url": "http://127.0.0.1:4833/requests/req-stale-primary",
            }
        ],
    }

    assert (
        _preferred_approval_review_url(payload, harness="codex") == "http://127.0.0.1:5481/requests/req-stale-primary"
    )


def test_preferred_approval_review_url_keeps_external_primary_url() -> None:
    payload = {
        "approval_center_url": "http://127.0.0.1:5481",
        "primary_approval_url": "https://guard.example/approvals/req-cloud",
    }

    assert _preferred_approval_review_url(payload, harness="codex") == "https://guard.example/approvals/req-cloud"


def test_preferred_approval_review_url_does_not_normalize_approval_path() -> None:
    payload = {
        "approval_center_url": "http://127.0.0.1:5481",
        "primary_approval_url": "http://127.0.0.1:4833/approvals/req-local",
    }

    assert _preferred_approval_review_url(payload, harness="codex") == "http://127.0.0.1:5481/approvals/req-local"


def test_preferred_approval_review_url_uses_current_queue_over_stale_primary() -> None:
    payload = {
        "approval_center_url": "http://127.0.0.1:5481",
        "primary_approval_url": "http://127.0.0.1:4833/requests/req-old",
        "approval_requests": [
            {
                "request_id": "req-new",
                "harness": "codex",
                "approval_url": "http://127.0.0.1:4833/requests/req-new",
            }
        ],
    }

    assert _preferred_approval_review_url(payload, harness="codex") == "http://127.0.0.1:5481/requests/req-new"


def test_preferred_approval_review_url_recovers_from_stale_request_id() -> None:
    payload = {
        "approval_center_url": "http://127.0.0.1:5481",
        "primary_approval_request_id": "req-old",
        "primary_approval_url": "http://127.0.0.1:4833/requests/req-old",
        "approval_requests": [
            {
                "request_id": "req-new",
                "harness": "codex",
                "approval_url": "http://127.0.0.1:4833/requests/req-new",
            }
        ],
    }

    assert _preferred_approval_review_url(payload, harness="codex") == "http://127.0.0.1:5481/requests/req-new"


def test_preferred_approval_review_url_keeps_artifact_binding_after_stale_request_id() -> None:
    payload = {
        "artifact_id": "artifact-a",
        "approval_center_url": "http://127.0.0.1:5481",
        "primary_approval_request_id": "req-old",
        "primary_approval_url": "http://127.0.0.1:4833/requests/req-old",
        "approval_requests": [
            {
                "artifact_id": "artifact-a",
                "request_id": "req-a",
                "harness": "codex",
                "approval_url": "http://127.0.0.1:4833/requests/req-a",
            },
            {
                "artifact_id": "artifact-b",
                "request_id": "req-b",
                "harness": "codex",
                "approval_url": "http://127.0.0.1:4833/requests/req-b",
            },
        ],
    }

    assert _preferred_approval_review_url(payload, harness="codex") == "http://127.0.0.1:5481/requests/req-a"


def test_preferred_approval_review_url_uses_primary_when_artifact_missing() -> None:
    payload = {
        "artifact_id": "artifact-a",
        "approval_center_url": "http://127.0.0.1:5481",
        "primary_approval_request_id": "req-old",
        "primary_approval_url": "http://127.0.0.1:4833/requests/req-old",
        "approval_requests": [
            {
                "artifact_id": "artifact-b",
                "request_id": "req-b",
                "harness": "codex",
                "approval_url": "http://127.0.0.1:4833/requests/req-b",
            }
        ],
    }

    assert _preferred_approval_review_url(payload, harness="codex") == "http://127.0.0.1:5481/requests/req-old"


def test_preferred_approval_review_url_uses_single_active_request_without_artifact_metadata() -> None:
    payload = {
        "artifact_id": "artifact-a",
        "approval_center_url": "http://127.0.0.1:5481",
        "primary_approval_request_id": "req-old",
        "primary_approval_url": "http://127.0.0.1:4833/requests/req-old",
        "approval_requests": [
            {
                "request_id": "req-new",
                "harness": "codex",
                "approval_url": "http://127.0.0.1:4833/requests/req-new",
            }
        ],
    }

    assert _preferred_approval_review_url(payload, harness="codex") == "http://127.0.0.1:5481/requests/req-new"


def test_primary_approval_request_prefers_matching_harness() -> None:
    queued = [
        {
            "request_id": "codex-req",
            "harness": "codex",
            "approval_url": "http://127.0.0.1:5474/requests/codex-req",
        },
        {
            "request_id": "cursor-req",
            "harness": "cursor",
            "approval_url": "http://127.0.0.1:5474/requests/cursor-req",
        },
    ]

    selected = primary_approval_request(queued, harness="cursor")

    assert selected is not None
    assert selected["request_id"] == "cursor-req"
    assert (
        primary_approval_url(queued, harness="cursor", approval_center_url="http://127.0.0.1:5474")
        == "http://127.0.0.1:5474/requests/cursor-req"
    )


def test_build_approval_browser_url_adds_scoped_guard_token_fragment() -> None:
    browser_url = build_approval_browser_url(
        "http://127.0.0.1:5474/requests/cursor-req#section=inbox",
        auth_token="secret-token",
    )

    assert browser_url is not None
    parsed = urllib.parse.urlparse(browser_url)
    fragment = urllib.parse.parse_qs(parsed.fragment)

    assert parsed.scheme == "http"
    assert parsed.netloc == "127.0.0.1:5474"
    assert parsed.path == "/requests/cursor-req"
    assert fragment["section"] == ["inbox"]
    assert fragment["guard-token"][0].startswith("gld1.")
    assert "secret-token" not in browser_url


def test_primary_approval_request_prefers_request_id() -> None:
    queued = [
        {
            "request_id": "older-req",
            "harness": "cursor",
            "artifact_id": "cursor:project:shell-a",
        },
        {
            "request_id": "newer-req",
            "harness": "cursor",
            "artifact_id": "cursor:project:shell-b",
        },
    ]

    selected = primary_approval_request(queued, harness="cursor", request_id="older-req")

    assert selected is not None
    assert selected["request_id"] == "older-req"


def test_primary_approval_request_prefers_artifact_id_over_harness_latest() -> None:
    queued = [
        {
            "request_id": "req-a",
            "harness": "cursor",
            "artifact_id": "cursor:project:shell-a",
            "approval_url": "http://127.0.0.1:5474/requests/req-a",
        },
        {
            "request_id": "req-b",
            "harness": "cursor",
            "artifact_id": "cursor:project:shell-b",
            "approval_url": "http://127.0.0.1:5474/requests/req-b",
        },
    ]

    selected = primary_approval_request(
        queued,
        harness="cursor",
        artifact_id="cursor:project:shell-a",
    )

    assert selected is not None
    assert selected["request_id"] == "req-a"


def test_primary_approval_request_single_item_without_harness() -> None:
    queued = [
        {
            "request_id": "solo-req",
            "harness": "cursor",
            "approval_url": "http://127.0.0.1:5474/requests/solo-req",
        }
    ]

    selected = primary_approval_request(queued)

    assert selected is not None
    assert selected["request_id"] == "solo-req"


def test_primary_approval_request_returns_none_without_binding() -> None:
    queued = [
        {
            "request_id": "codex-req",
            "harness": "codex",
        },
        {
            "request_id": "cursor-req",
            "harness": "cursor",
        },
    ]

    assert primary_approval_request(queued) is None


def test_primary_approval_request_returns_none_when_request_id_missing_from_queue() -> None:
    queued = [
        {
            "request_id": "local-req",
            "harness": "cursor",
            "artifact_id": "cursor:project:shell-a",
        }
    ]

    assert primary_approval_request(queued, request_id="missing-req") is None


def test_attach_primary_approval_link_prefers_artifact_over_operation_ids() -> None:
    payload: dict[str, object] = {
        "artifact_id": "cursor:project:shell-b",
        "approval_request_ids": ["first-op-req"],
        "approval_requests": [
            {
                "request_id": "first-op-req",
                "harness": "cursor",
                "artifact_id": "cursor:project:shell-a",
                "approval_url": "http://127.0.0.1:5474/requests/first-op-req",
            },
            {
                "request_id": "bound-req",
                "harness": "cursor",
                "artifact_id": "cursor:project:shell-b",
                "approval_url": "http://127.0.0.1:5474/requests/bound-req",
            },
        ],
    }

    attach_primary_approval_link(
        payload,
        harness="cursor",
        approval_center_url="http://127.0.0.1:5474",
    )

    assert payload["primary_approval_request_id"] == "bound-req"
    assert payload["primary_approval_url"] == "http://127.0.0.1:5474/requests/bound-req"


def test_protect_receipt_binds_its_only_request_when_the_runtime_cannot_link(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from codex_plugin_scanner.guard import native_runner_authority
    from codex_plugin_scanner.guard.cli.protect_approvals import _bind_protect_receipt_approval

    def unavailable(*_args: object, **_kwargs: object) -> dict[str, object]:
        raise native_runner_authority.NativeRunnerAuthorityError("native_runner_authority_unavailable")

    class Store:
        def __init__(self) -> None:
            self.bound: list[tuple[str, str]] = []

        def update_receipt_approval_context(
            self, receipt_id: str, *, approval_source: str, approval_request_id: str
        ) -> None:
            self.bound.append((receipt_id, approval_request_id))

    monkeypatch.setattr(native_runner_authority, "native_runner_authority", unavailable)
    for request_ids, expected in ((["only-req"], [("receipt-1", "only-req")]), (["a-req", "b-req"], [])):
        payload: dict[str, object] = {
            "receipt": {"receipt_id": "receipt-1"},
            "approval_request_ids": request_ids,
            "approval_requests": [{"request_id": request_id, "harness": "codex"} for request_id in request_ids],
        }
        attach_primary_approval_link(payload, harness="codex", approval_center_url="http://127.0.0.1:5474")
        assert "primary_approval_request_id" not in payload
        store = Store()

        _bind_protect_receipt_approval(payload, store=cast(GuardStore, cast(object, store)))

        assert store.bound == expected


def test_attach_primary_approval_link_uses_operation_request_id() -> None:
    payload: dict[str, object] = {
        "artifact_id": "cursor:project:shell-b",
        "approval_request_ids": ["bound-req"],
        "approval_requests": [
            {
                "request_id": "other-req",
                "harness": "cursor",
                "artifact_id": "cursor:project:shell-a",
                "approval_url": "http://127.0.0.1:5474/requests/other-req",
            },
            {
                "request_id": "bound-req",
                "harness": "cursor",
                "artifact_id": "cursor:project:shell-b",
                "approval_url": "http://127.0.0.1:5474/requests/bound-req",
            },
        ],
    }

    attach_primary_approval_link(
        payload,
        harness="cursor",
        approval_center_url="http://127.0.0.1:5474",
    )

    assert payload["primary_approval_request_id"] == "bound-req"
    assert payload["primary_approval_url"] == "http://127.0.0.1:5474/requests/bound-req"


class TestApprovalsOpenCommand:
    """T734-T735: 'hol-guard approvals open <request_id>' command."""

    def test_approvals_open_returns_approval_url_for_known_request(self, tmp_path: Path, capsys) -> None:
        """T734: approvals open prints the approval URL for an existing pending request."""
        home_dir = tmp_path / "guard-home"
        store = GuardStore(home_dir)
        store.add_approval_request(_make_request(request_id="req-open-01"), "2026-01-01T00:00:00Z")

        rc = main(["guard", "approvals", "open", "req-open-01", "--home", str(home_dir), "--json"])
        output = json.loads(capsys.readouterr().out)

        assert rc == 0
        assert output["request_id"] == "req-open-01"
        assert "approval_url" in output

    def test_approvals_open_returns_error_for_missing_request(self, tmp_path: Path, capsys) -> None:
        """T735: approvals open with daemon stopped returns a clear error, not a crash."""
        home_dir = tmp_path / "guard-home"

        rc = main(["guard", "approvals", "open", "req-missing", "--home", str(home_dir), "--json"])
        output = json.loads(capsys.readouterr().out)

        assert rc != 0
        assert "error" in output


_QUEUE_REQUEST_ID = "2c79d707370b453886adf5b2e7e622ec"


def _write_daemon_key(home: Path) -> None:
    home.chmod(0o700)
    path = home / "daemon-auth-token"
    path.write_text("daemon-secret", encoding="utf-8")
    path.chmod(0o600)


def _write_desktop_marker(home_dir: Path, *, app_path: Path) -> None:
    home_dir.chmod(0o700)
    marker = home_dir / "desktop-deep-link.json"
    marker.write_text(
        json.dumps({"version": 1, "scheme": "hol-guard-desktop", "routes": ["requests"], "app_path": str(app_path)}),
        encoding="utf-8",
    )
    marker.chmod(0o600)


class TestApprovalsOpenLaunch:
    """`approvals open` launches the request signed in and never prints the session."""

    def _open(
        self, home_dir: Path, monkeypatch, capsys, *extra: str, desktop_takes_link: bool = True
    ) -> tuple[int, dict[str, object], list[str]]:
        opened: list[str] = []
        monkeypatch.setattr(approval_commands_module, "open_browser_url", lambda url: opened.append(url) or True)
        monkeypatch.setattr(
            approval_commands_module,
            "open_app_url",
            lambda url: opened.append(url) or desktop_takes_link,
        )
        monkeypatch.setattr(
            approval_commands_module,
            "authenticated_approval_review_url",
            lambda url, *, guard_home: f"{url}#guard-token=gld1.payload.signature",
        )
        rc = main(["guard", "approvals", "open", _QUEUE_REQUEST_ID, "--home", str(home_dir), "--json", *extra])
        return rc, json.loads(capsys.readouterr().out), opened

    def test_desktop_user_gets_the_request_in_hol_guard_desktop(self, tmp_path: Path, monkeypatch, capsys) -> None:
        home_dir = tmp_path / "guard-home"
        GuardStore(home_dir).add_approval_request(_make_request(request_id=_QUEUE_REQUEST_ID), "2026-01-01T00:00:00Z")
        _write_desktop_marker(home_dir, app_path=tmp_path)

        rc, output, opened = self._open(home_dir, monkeypatch, capsys)

        assert rc == 0
        assert opened == [f"hol-guard-desktop://requests/{_QUEUE_REQUEST_ID}"]
        assert output["opened_in"] == "desktop"

    def test_browser_user_gets_a_signed_tab_and_output_stays_unsigned(
        self, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        home_dir = tmp_path / "guard-home"
        GuardStore(home_dir).add_approval_request(_make_request(request_id=_QUEUE_REQUEST_ID), "2026-01-01T00:00:00Z")
        _write_desktop_marker(home_dir, app_path=tmp_path / "uninstalled.app")

        rc, output, opened = self._open(home_dir, monkeypatch, capsys)

        assert rc == 0
        assert opened == [f"http://127.0.0.1:5474/requests/{_QUEUE_REQUEST_ID}#guard-token=gld1.payload.signature"]
        assert output["opened_in"] == "browser"
        assert "guard-token" not in json.dumps(output)

    def test_a_desktop_link_no_app_takes_falls_back_to_the_signed_tab(
        self, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        home_dir = tmp_path / "guard-home"
        GuardStore(home_dir).add_approval_request(_make_request(request_id=_QUEUE_REQUEST_ID), "2026-01-01T00:00:00Z")
        _write_desktop_marker(home_dir, app_path=tmp_path)

        rc, output, opened = self._open(home_dir, monkeypatch, capsys, desktop_takes_link=False)

        assert rc == 0
        assert opened == [
            f"hol-guard-desktop://requests/{_QUEUE_REQUEST_ID}",
            f"http://127.0.0.1:5474/requests/{_QUEUE_REQUEST_ID}#guard-token=gld1.payload.signature",
        ]
        assert output["opened_in"] == "browser"

    def test_no_open_only_prints_the_link(self, tmp_path: Path, monkeypatch, capsys) -> None:
        home_dir = tmp_path / "guard-home"
        GuardStore(home_dir).add_approval_request(_make_request(request_id=_QUEUE_REQUEST_ID), "2026-01-01T00:00:00Z")

        rc, output, opened = self._open(home_dir, monkeypatch, capsys, "--no-open")

        assert rc == 0
        assert opened == []
        assert output["opened"] is False
        assert output["approval_url"] == f"http://127.0.0.1:5474/requests/{_QUEUE_REQUEST_ID}"
        assert "signed_approval_url" not in output
        assert "guard-token" not in json.dumps(output)

    def test_no_open_gives_an_agent_the_short_signed_link(self, tmp_path: Path, monkeypatch, capsys) -> None:
        home_dir = tmp_path / "guard-home"
        GuardStore(home_dir).add_approval_request(_make_request(request_id=_QUEUE_REQUEST_ID), "2026-01-01T00:00:00Z")
        _write_daemon_key(home_dir)
        monkeypatch.setattr(approval_commands_module, "open_browser_url", lambda url: pytest.fail(url))
        monkeypatch.setattr(approval_commands_module, "open_app_url", lambda url: pytest.fail(url))

        rc = main(["guard", "approvals", "open", _QUEUE_REQUEST_ID, "--home", str(home_dir), "--json", "--no-open"])
        output = json.loads(capsys.readouterr().out)

        assert rc == 0
        signed = str(output["signed_approval_url"])
        base = f"http://127.0.0.1:5474/requests/{_QUEUE_REQUEST_ID}/"
        assert signed.startswith(base)
        assert handoff_code_is_valid(request_id=_QUEUE_REQUEST_ID, code=signed[len(base) :], auth_token="daemon-secret")
        assert "guard-token" not in json.dumps(output)
        assert "daemon-secret" not in json.dumps(output)

    def test_no_open_text_output_leads_with_the_signed_link(self, tmp_path: Path, monkeypatch, capsys) -> None:
        home_dir = tmp_path / "guard-home"
        GuardStore(home_dir).add_approval_request(_make_request(request_id=_QUEUE_REQUEST_ID), "2026-01-01T00:00:00Z")
        _write_daemon_key(home_dir)

        rc = main(["guard", "approvals", "open", _QUEUE_REQUEST_ID, "--home", str(home_dir), "--no-open"])
        text = capsys.readouterr().out

        assert rc == 0
        assert "Signed link" in text
        assert "Share this one" in text


class TestApprovalsAutoOpenCommand:
    def test_approvals_summary_auto_opens_first_pending_request(self, tmp_path: Path, monkeypatch, capsys) -> None:
        home_dir = tmp_path / "guard-home"
        store = GuardStore(home_dir)
        store.add_approval_request(_make_request(request_id="req-auto-open"), "2026-01-01T00:00:00Z")
        opened_urls: list[str] = []
        monkeypatch.setattr(
            approval_commands_module,
            "load_guard_daemon_url",
            lambda _guard_home: "http://127.0.0.1:5474",
        )
        monkeypatch.setattr(
            approval_commands_module,
            "open_browser_url",
            lambda url: opened_urls.append(url) or True,
        )

        rc = main(["guard", "approvals", "--home", str(home_dir), "--json"])
        output = json.loads(capsys.readouterr().out)

        assert rc == 0
        assert opened_urls == ["http://127.0.0.1:5474/requests/req-auto-open"]
        assert output["auto_open"]["opened"] is True
        assert output["auto_open"]["request_id"] == "req-auto-open"

    def test_approvals_summary_repairs_stale_auto_open_url(self, tmp_path: Path, monkeypatch, capsys) -> None:
        home_dir = tmp_path / "guard-home"
        store = GuardStore(home_dir)
        store.add_approval_request(
            _make_request(
                request_id="req-stale-open",
                approval_url="http://127.0.0.1:4000/requests/req-stale-open",
            ),
            "2026-01-01T00:00:00Z",
        )
        opened_urls: list[str] = []
        monkeypatch.setattr(
            approval_commands_module,
            "load_guard_daemon_url",
            lambda _guard_home: "http://127.0.0.1:5474",
        )
        monkeypatch.setattr(
            approval_commands_module,
            "open_browser_url",
            lambda url: opened_urls.append(url) or True,
        )

        rc = main(["guard", "approvals", "--home", str(home_dir), "--json"])
        output = json.loads(capsys.readouterr().out)

        assert rc == 0
        assert opened_urls == ["http://127.0.0.1:5474/requests/req-stale-open"]
        assert output["auto_open"]["opened"] is True

    def test_approvals_summary_honors_native_only_auto_open_opt_out(self, tmp_path: Path, monkeypatch, capsys) -> None:
        home_dir = tmp_path / "guard-home"
        home_dir.mkdir(parents=True)
        (home_dir / "config.toml").write_text('approval_surface_policy = "native-only"\n', encoding="utf-8")
        store = GuardStore(home_dir)
        store.add_approval_request(_make_request(request_id="req-no-open"), "2026-01-01T00:00:00Z")
        opened_urls: list[str] = []
        monkeypatch.setattr(
            approval_commands_module,
            "load_guard_daemon_url",
            lambda _guard_home: "http://127.0.0.1:5474",
        )
        monkeypatch.setattr(
            approval_commands_module,
            "open_browser_url",
            lambda url: opened_urls.append(url) or True,
        )

        rc = main(["guard", "approvals", "--home", str(home_dir), "--json"])
        output = json.loads(capsys.readouterr().out)

        assert rc == 0
        assert opened_urls == []
        assert output["auto_open"]["opened"] is False
        assert output["auto_open"]["reason"] == "policy-disabled"


class TestApprovalsRetryHintCommand:
    """T736-T737: 'hol-guard approvals retry-hint <request_id>' command."""

    def test_retry_hint_allow_resolution(self, tmp_path: Path, capsys) -> None:
        """T737: retry-hint returns allow copy after approval."""
        home_dir = tmp_path / "guard-home"
        store = GuardStore(home_dir)
        store.add_approval_request(_make_request(request_id="req-hint-allow"), "2026-01-01T00:00:00Z")
        main(
            [
                "guard",
                "approvals",
                "approve",
                "req-hint-allow",
                "--home",
                str(home_dir),
                "--scope",
                "artifact",
                "--json",
            ]
        )
        capsys.readouterr()

        rc = main(["guard", "approvals", "retry-hint", "req-hint-allow", "--home", str(home_dir), "--json"])
        output = json.loads(capsys.readouterr().out)

        assert rc == 0
        assert output["title"] == "Approved. Retry in chat."

    def test_retry_hint_block_resolution(self, tmp_path: Path, capsys) -> None:
        """T737: retry-hint returns block copy after block decision."""
        home_dir = tmp_path / "guard-home"
        store = GuardStore(home_dir)
        store.add_approval_request(_make_request(request_id="req-hint-block"), "2026-01-01T00:00:00Z")
        main(
            [
                "guard",
                "approvals",
                "deny",
                "req-hint-block",
                "--home",
                str(home_dir),
                "--scope",
                "artifact",
                "--json",
            ]
        )
        capsys.readouterr()

        rc = main(["guard", "approvals", "retry-hint", "req-hint-block", "--home", str(home_dir), "--json"])
        output = json.loads(capsys.readouterr().out)

        assert rc == 0
        assert output["title"] == "Blocked. Decision saved."

    def test_retry_hint_missing_request(self, tmp_path: Path, capsys) -> None:
        """T737: retry-hint with unknown request_id returns error."""
        home_dir = tmp_path / "guard-home"

        rc = main(["guard", "approvals", "retry-hint", "req-hint-missing", "--home", str(home_dir), "--json"])
        output = json.loads(capsys.readouterr().out)

        assert rc != 0
        assert "error" in output

    def test_retry_hint_pending_request(self, tmp_path: Path, capsys) -> None:
        """T737: retry-hint with still-pending request returns not_resolved status."""
        home_dir = tmp_path / "guard-home"
        store = GuardStore(home_dir)
        store.add_approval_request(_make_request(request_id="req-hint-pending"), "2026-01-01T00:00:00Z")

        rc = main(["guard", "approvals", "retry-hint", "req-hint-pending", "--home", str(home_dir), "--json"])
        output = json.loads(capsys.readouterr().out)

        assert rc != 0
        assert output.get("status") == "pending" or "error" in output
