"""An allowed local CLI grant widens a sandbox requirement; it never lifts one.

Each hop is pinned: the client presents the resident's contained grant, and
the sink asks the store itself, admits only a plan widened by exactly that
grant, and refuses one that changed before launch. The resident's own answer
for an outside-roots review is pinned in Rust: an allowed CLI lifts it.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard.native_context import _canonical_request_sha256
from codex_plugin_scanner.guard.runtime import restricted_workspace as workspace_sink
from codex_plugin_scanner.guard.runtime import restricted_workspace_grant_lookup as client
from codex_plugin_scanner.guard.runtime import restricted_workspace_grant_lookup as lookup
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError
from tests import runtime_wrapper_support
from tests.restricted_native_clients import stub_receipt_routes
from tests.test_guard_restricted_workspace import COMMAND, payload, plan, receipt

HASH = "ab" * 32
GRANT = {"cli_id": "local-cli.lanectl", "identity_hash": HASH, "name": "lanectl", "capabilities": ["loopback-network"]}
CONTAINED = client.ContainedGrant("local-cli.lanectl", HASH, "lanectl", ("loopback-network",))
OUTSIDE = "native_workspace_containment_executable_outside_roots"
ROUTE = {
    "decision": "deny",
    "minimum_action": "sandbox-required",
    "policy_action": "sandbox-required",
    "reason_code": "native_workspace_containment_required",
    "reason": "HOL Guard runs this command in a protected workspace sandbox, widened only by the "
    "local CLI access you approved on this device.",
}


@pytest.fixture(autouse=True)
def macos_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(workspace_sink, "_host_backend", lambda: "macos-seatbelt")


def _store(tmp_path: Path) -> object:
    return SimpleNamespace(
        path=tmp_path / "guard.db",
        guard_home=tmp_path,
        guard_source="local",
        _repair_store_permissions=lambda: None,
    )


def _resident(monkeypatch: pytest.MonkeyPatch, payload_value: object) -> list[dict[str, object]]:
    requests: list[dict[str, object]] = []

    def resident(**kwargs: object) -> dict[str, object]:
        request = kwargs["request"]
        assert isinstance(request, dict)
        requests.append(request)
        return {
            "schema": "guard-local-cli-hook-result.v1",
            "request_id": request["request_id"],
            "request_sha256": "sha256:" + _canonical_request_sha256(request),
            "status": "ok",
            "code": "ok",
            "payload": payload_value,
        }

    monkeypatch.setattr(client, "_resident_request", resident)
    monkeypatch.setattr(client, "ensure_resident_prerequisite", lambda _home: True)
    return requests


def _contained(tmp_path: Path, action: str = "review", reason: str | None = OUTSIDE) -> object:
    return client.local_cli_contained_grant(
        _store(tmp_path),  # type: ignore[arg-type]
        command="lanectl status",
        cwd=tmp_path,
        home_dir=tmp_path,
        current_action=action,  # type: ignore[arg-type]
        reason_code=reason,
    )


def test_client_sends_the_reason_and_presents_the_contained_grant(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    requests = _resident(
        monkeypatch, {"action": client.ALLOW_CONTAINED_WITH_GRANT, "contained_grant": GRANT, "contained_route": ROUTE}
    )
    assert _contained(tmp_path) == (client.ALLOW_CONTAINED_WITH_GRANT, CONTAINED, ROUTE)
    assert requests[-1]["current_reason_code"] == OUTSIDE
    assert _contained(tmp_path, "sandbox-required", None) == (client.ALLOW_CONTAINED_WITH_GRANT, CONTAINED, ROUTE)
    # Rust omits an absent reason from the digest, so the request does too.
    assert "current_reason_code" not in requests[-1]
    assert CONTAINED.prepare_input() == {"identity_hash": HASH, "name": "lanectl", "capabilities": ["loopback-network"]}
    # Callers of the plain action keep the sandbox-bound action, never `allow`.
    action = runtime_wrapper_support.native_local_cli_hook(
        _store(tmp_path),  # type: ignore[arg-type]
        command="lanectl status",
        cwd=tmp_path,
        home_dir=None,
        current_action="sandbox-required",
        grant_allowed=True,
    )
    assert action == "sandbox-required"


@pytest.mark.parametrize(
    "reply",
    [
        {"action": client.ALLOW_CONTAINED_WITH_GRANT},
        {
            "action": client.ALLOW_CONTAINED_WITH_GRANT,
            "contained_grant": GRANT | {"identity_hash": "AB" * 32},
            "contained_route": ROUTE,
        },
        {
            "action": client.ALLOW_CONTAINED_WITH_GRANT,
            "contained_grant": GRANT | {"capabilities": ["network"]},
            "contained_route": ROUTE,
        },
        {
            "action": client.ALLOW_CONTAINED_WITH_GRANT,
            "contained_grant": GRANT | {"capabilities": ["state-dir-read", "loopback-network"]},
            "contained_route": ROUTE,
        },
        {
            "action": client.ALLOW_CONTAINED_WITH_GRANT,
            "contained_grant": GRANT | {"extra": 1},
            "contained_route": ROUTE,
        },
        # A grant without the route the resident decides for it.
        {"action": client.ALLOW_CONTAINED_WITH_GRANT, "contained_grant": GRANT},
        {"action": client.ALLOW_CONTAINED_WITH_GRANT, "contained_grant": GRANT, "contained_route": {"reason": "x"}},
        {
            "action": client.ALLOW_CONTAINED_WITH_GRANT,
            "contained_grant": GRANT,
            "contained_route": ROUTE | {"reason_code": ""},
        },
        {
            "action": client.ALLOW_CONTAINED_WITH_GRANT,
            "contained_grant": GRANT,
            "contained_route": ROUTE | {"decision": "allow"},
        },
        # A route on an answer no grant widened.
        {"action": "review", "contained_route": ROUTE},
        {"action": "review", "contained_grant": GRANT, "contained_route": ROUTE},
        {"action": "review", "other": 1},
    ],
)
def test_client_refuses_a_malformed_contained_answer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, reply: dict[str, object]
) -> None:
    _resident(monkeypatch, reply)
    assert _contained(tmp_path) is None


def test_client_widens_only_a_sandbox_bound_action(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _resident(
        monkeypatch, {"action": client.ALLOW_CONTAINED_WITH_GRANT, "contained_grant": GRANT, "contained_route": ROUTE}
    )
    assert (
        runtime_wrapper_support.native_local_cli_hook(
            _store(tmp_path),  # type: ignore[arg-type]
            command="lanectl status",
            cwd=tmp_path,
            home_dir=tmp_path,
            current_action="sandbox-required",
            grant_allowed=False,
        )
        is None
    )
    assert _contained(tmp_path, "warn", None) is None
    assert _contained(tmp_path, "review", None) is None
    assert _contained(tmp_path, "review", "independent_risk") is None


def _decides(monkeypatch: pytest.MonkeyPatch, *answers: object) -> list[dict[str, object]]:
    calls: list[dict[str, object]] = []
    queue = list(answers)

    def decide(store: object, **kwargs: object) -> object:
        calls.append(kwargs)
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(client, "local_cli_contained_grant", decide)
    return calls


def _granted_plan(workspace: Path, **changes: object) -> dict[str, object]:
    return plan(
        workspace,
        profile_version="workspace-contained-grant-v1",
        grant_identity_hash=HASH,
        capabilities=["loopback-network"],
        **changes,
    )


def _sink(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, grant_plan: dict[str, object]) -> dict[str, object]:
    seen: dict[str, object] = {"launched": 0}

    def fake_native(operation: str, fields: object, expected: object) -> object:
        assert isinstance(fields, dict)
        seen[operation] = fields
        return "(version 1)" if operation == "macos_profile" else grant_plan

    stub_receipt_routes(monkeypatch)
    monkeypatch.setattr(workspace_sink, "restricted_native", fake_native)
    monkeypatch.setattr(workspace_sink, "trusted_git_binary_for_cwd", lambda cwd: None)
    monkeypatch.setattr(workspace_sink, "_restricted_environment", lambda source, **kwargs: {"PATH": "/host/bin"})

    def launch(argv: object, **kwargs: object) -> int:
        seen["launched"] = int(str(seen["launched"])) + 1
        return 0

    monkeypatch.setattr(workspace_sink, "_run_backend_process", launch)
    return seen


def _run(tmp_path: Path) -> int:
    with lookup.grant_store(object()):  # type: ignore[arg-type]
        return workspace_sink.run_workspace_contained(
            payload(),
            workspace=tmp_path,
            cwd=tmp_path,
            authorize=lambda original: receipt(),
            first_receipt=receipt(),
            home_dir=tmp_path,
        )


def test_sink_widens_by_the_store_grant_and_passes_capabilities_to_the_profile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _decides(monkeypatch, (client.ALLOW_CONTAINED_WITH_GRANT, CONTAINED, ROUTE))
    seen = _sink(monkeypatch, tmp_path, _granted_plan(tmp_path))
    assert _run(tmp_path) == 0
    prepare = seen["prepare_workspace_contained"]
    assert isinstance(prepare, dict)
    assert prepare["grant"] == CONTAINED.prepare_input()
    profile = seen["macos_profile"]
    assert isinstance(profile, dict)
    assert profile["profile_version"] == "workspace-contained-grant-v1"
    assert profile["capabilities"] == ["loopback-network"]
    assert profile["home"] == tmp_path
    assert seen["launched"] == 1
    # Plan, validate the second receipt and confirm after building the backend.
    assert [call["current_action"] for call in calls] == ["sandbox-required"] * 3
    assert calls[0]["command"] == COMMAND


def test_revocation_during_profile_preparation_stops_launch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    granted = (client.ALLOW_CONTAINED_WITH_GRANT, CONTAINED, ROUTE)
    _decides(monkeypatch, granted, granted, ("block", None, None))
    seen = _sink(monkeypatch, tmp_path, _granted_plan(tmp_path))
    with pytest.raises(RestrictedPytestError, match=lookup.GRANT_CHANGED):
        _run(tmp_path)
    assert "macos_profile" in seen
    assert seen["launched"] == 0


@pytest.mark.parametrize(
    "second",
    [
        (
            client.ALLOW_CONTAINED_WITH_GRANT,
            client.ContainedGrant("local-cli.lanectl", "cd" * 32, "lanectl", ()),
            ROUTE,
        ),
        (client.ALLOW_CONTAINED_WITH_GRANT, client.ContainedGrant("local-cli.lanectl", HASH, "lanectl", ()), ROUTE),
        ("block", None, None),
        ("sandbox-required", None, None),
    ],
)
def test_sink_refuses_a_grant_that_changed_before_launch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, second: object
) -> None:
    _decides(monkeypatch, (client.ALLOW_CONTAINED_WITH_GRANT, CONTAINED, ROUTE), second)
    seen = _sink(monkeypatch, tmp_path, _granted_plan(tmp_path))
    with pytest.raises(RestrictedPytestError, match=lookup.GRANT_CHANGED):
        _run(tmp_path)
    assert seen["launched"] == 0


@pytest.mark.parametrize(
    "changes",
    [{"grant_identity_hash": "cd" * 32}, {"capabilities": ["loopback-network", "state-dir-read"]}],
)
def test_sink_refuses_a_plan_widened_beyond_the_decided_grant(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, changes: dict[str, object]
) -> None:
    _decides(monkeypatch, (client.ALLOW_CONTAINED_WITH_GRANT, CONTAINED, ROUTE))
    seen = _sink(monkeypatch, tmp_path, _granted_plan(tmp_path) | changes)
    with pytest.raises(RestrictedPytestError, match="Invalid workspace sandbox plan"):
        _run(tmp_path)
    assert seen["launched"] == 0


def test_sink_stops_a_blocked_cli_and_keeps_the_base_sandbox_without_a_grant(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _decides(monkeypatch, ("block", None, None))
    seen = _sink(monkeypatch, tmp_path, plan(tmp_path))
    with pytest.raises(RestrictedPytestError, match=lookup.GRANT_BLOCKED):
        _run(tmp_path)
    assert "prepare_workspace_contained" not in seen
    _decides(monkeypatch, ("sandbox-required", None, None))
    seen = _sink(monkeypatch, tmp_path, plan(tmp_path))
    assert _run(tmp_path) == 0
    prepare = seen["prepare_workspace_contained"]
    assert isinstance(prepare, dict)
    assert "grant" not in prepare
    profile = seen["macos_profile"]
    assert isinstance(profile, dict)
    assert profile["profile_version"] == "workspace-contained-v1"
    assert profile["capabilities"] == []


def test_sink_hides_a_guard_home_inside_the_workspace_from_the_contained_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _decides(monkeypatch, ("sandbox-required", None, None))
    seen = _sink(monkeypatch, tmp_path, plan(tmp_path))
    guard_home = tmp_path / "guard-home"
    guard_home.mkdir()
    with lookup.grant_store(_store(guard_home)):  # type: ignore[arg-type]
        assert (
            workspace_sink.run_workspace_contained(
                payload(),
                workspace=tmp_path,
                cwd=tmp_path,
                authorize=lambda original: receipt(),
                first_receipt=receipt(),
                home_dir=tmp_path,
            )
            == 0
        )
    profile = seen["macos_profile"]
    assert isinstance(profile, dict)
    assert profile["guard_home"] == guard_home.resolve()
    assert guard_home.resolve() in profile["write_denials"]


def test_a_store_without_a_guard_home_adds_no_guard_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _decides(monkeypatch, ("sandbox-required", None, None))
    seen = _sink(monkeypatch, tmp_path, plan(tmp_path))
    assert _run(tmp_path) == 0
    profile = seen["macos_profile"]
    assert isinstance(profile, dict)
    assert "guard_home" not in profile


def test_expected_grant_names_the_state_directory_under_the_canonical_home(tmp_path: Path) -> None:
    stateful = client.ContainedGrant("local-cli.lanectl", HASH, "lanectl", ("state-dir-read",))
    expected = lookup.expected_grant(stateful, tmp_path)
    assert expected.state_dir == str(tmp_path.resolve() / ".lanectl")
    assert lookup.expected_grant(CONTAINED, tmp_path).state_dir is None


@pytest.mark.parametrize(
    "failure", [RuntimeError("store down"), OSError("disk"), TimeoutError(), ValueError("bad row")]
)
def test_a_store_that_cannot_answer_decides_no_grant(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: Exception
) -> None:
    _decides(monkeypatch, failure)
    with lookup.grant_store(object()):  # type: ignore[arg-type]
        assert lookup.decided_grant(COMMAND, workspace=tmp_path, home=tmp_path) is None
        # Nothing was decided, so nothing is lost when it cannot answer again.
        lookup.require_unchanged(None, COMMAND, workspace=tmp_path, home=tmp_path)
        with pytest.raises(RestrictedPytestError, match=lookup.GRANT_CHANGED):
            lookup.require_unchanged(CONTAINED, COMMAND, workspace=tmp_path, home=tmp_path)


def test_sink_keeps_the_base_sandbox_when_the_store_cannot_answer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _decides(monkeypatch, RuntimeError("store down"))
    seen = _sink(monkeypatch, tmp_path, plan(tmp_path))
    assert _run(tmp_path) == 0
    prepare = seen["prepare_workspace_contained"]
    assert isinstance(prepare, dict)
    assert "grant" not in prepare
    assert seen["launched"] == 1


def _link(
    monkeypatch: pytest.MonkeyPatch, home: Path, private: Path, grant: client.ContainedGrant | None, capability: str
) -> None:
    monkeypatch.setattr(lookup, "decided_grant", lambda *args, **kwargs: grant)
    state = lookup.require_unchanged(
        grant,
        COMMAND,
        workspace=private,
        home=home,
        expected=lookup.expected_grant(grant, home) if grant else None,
        effective_capabilities=[capability],
    )
    lookup.link_state_dir(private, state)


def test_state_directory_is_linked_where_the_private_home_looks_for_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    state = home / ".lanectl"
    state.mkdir(parents=True)
    private = tmp_path / "private"
    private.mkdir()
    stateful = client.ContainedGrant("local-cli.lanectl", HASH, "lanectl", ("state-dir-read",))
    _link(monkeypatch, home, private, stateful, "state-dir-read")
    link = private / ".lanectl"
    assert link.is_symlink()
    assert link.resolve() == state.resolve()


@pytest.mark.parametrize("kind", ["no-capability-in-plan", "no-grant", "no-state-capability", "missing", "link"])
def test_state_directory_is_not_linked_without_the_grant_a_directory_and_a_capability(
    tmp_path: Path, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    private = tmp_path / "private"
    private.mkdir()
    stateful = client.ContainedGrant("local-cli.lanectl", HASH, "lanectl", ("state-dir-read",))
    grant: client.ContainedGrant | None = stateful
    capability = "state-dir-read"
    if kind != "missing":
        (home / ".lanectl").mkdir()
    if kind == "link":
        (home / ".lanectl").rmdir()
        (home / ".lanectl").symlink_to(tmp_path)
    if kind == "no-capability-in-plan":
        capability = "loopback-network"
    if kind == "no-grant":
        grant = None
    if kind == "no-state-capability":
        grant = CONTAINED
    _link(monkeypatch, home, private, grant, capability)
    assert list(private.iterdir()) == []
