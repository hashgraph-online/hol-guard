"""Gauntlet replay lane: strict interruption judging through the real native hook path.

Unlike the benign false-positive gate, a warning or rendered reason text on ordinary work fails here,
and every case also runs under a realistic environment (library path, git-lfs filter, gpg program and
hooks path in the global gitconfig). Run it like the benign gate: HOL_GUARD_NATIVE_BINARY names the
compiled native runtime. ``known_gaps`` in the case file lists cases expected to fail on the current
product. A gap's value is the reason code it is expected to fail with: it xfails only when the failure
carries that code, so a new regression on a listed case still fails. On Linux CI a listed case that
passes fails as stale.
"""

from __future__ import annotations

import os
import shutil
import sys
import warnings
from collections.abc import Iterator
from dataclasses import replace

import pytest

from ci.gauntlet.input_evidence import redact_value
from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
from codex_plugin_scanner.guard.native_payload_facts import collect_hook_execution_environment
from codex_plugin_scanner.guard.store import GuardStore
from tests.benign_fp_gate_case import contained_entry
from tests.benign_fp_gate_claude_outputs import GATE_SESSION
from tests.benign_fp_gate_connectors import UNSET_CLI, allow_ready_cli, setup_lookup_ran_late
from tests.benign_fp_gate_fixture import BenignFixture, build_fixture, route_codex
from tests.benign_fp_gate_launchers import heredoc_python_path, host_tool_path
from tests.benign_fp_gate_opened_page import open_first, relay_launch
from tests.fixture_root_reaper import claim_fixture_root, stop_processes_naming
from tests.gauntlet_replay import (
    ENVIRONMENTS,
    GATE_DOCUMENT,
    REPLAY_DOCUMENT,
    REPLAYED,
    ReplayCase,
    cursor_hook_fields,
    cursor_route_probe,
    environment_overlay,
    expand,
    failure_reasons,
    judge,
    mcp_tool,
    omp_session_fields,
    payload_input,
    source_ref_payload,
    write_global_gitconfig,
    write_mcp_launches,
)
from tests.native_gate_retry import (
    EXTENSION_TIMEOUT_REASON,
    NativeUnavailableRetryWarning,
    RetryApprovals,
    approval_snapshot,
    forget_browser_sessions,
    review_with_unavailable_retry,
)

_CASES = expand()
# The benign gate already records, per Linux CI result, which ordinary cases still warn or review.
# Those are the same product gaps here (a mirrored Pi case shares omp's), so they are known gaps of this lane too.
_PI_IDS = {case.case_id for case in _CASES if case.harness == "pi"}
_GAPS: dict[str, str] = {
    **{key: reason for key, reason in GATE_DOCUMENT["pending_fix"].items()},
    **{
        key.replace("@omp", "@pi"): reason
        for key, reason in GATE_DOCUMENT["pending_fix"].items()
        if key.endswith("@omp") and key.replace("@omp", "@pi") in _PI_IDS
    },
    **REPLAY_DOCUMENT["known_gaps"],
}
_ENFORCE_STALE = bool(os.environ.get("CI")) and sys.platform != "darwin"


@pytest.fixture(scope="module", params=ENVIRONMENTS)
def replay_environment(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[tuple[str, BenignFixture, HookWorker]]:
    root = (
        claim_fixture_root(f"gauntlet-replay-{request.param}-")
        if sys.platform == "darwin"
        else tmp_path_factory.mktemp(f"gauntlet-replay-{request.param}")
    )
    fixture = build_fixture(root)
    write_global_gitconfig(request.param, fixture.home)
    write_mcp_launches(fixture.home)
    patch = pytest.MonkeyPatch()
    patch.setenv("HOME", str(fixture.home))
    # Git finds the fixture ~/.gitconfig through HOME, as on a real host. The native Git
    # proofs fail closed on any inherited GIT_*, LD_* or DYLD_* override, so the clean
    # lane starts without them; the realistic overlay adds back what developer shells carry.
    # An inherited OPENSSL_* configuration keeps openssl digests on review the same way.
    for name in list(os.environ):
        if name.upper().startswith(("GIT_", "LD_", "DYLD_", "OPENSSL_")):
            patch.delenv(name)
    patch.setenv("XDG_CONFIG_HOME", str(fixture.home / ".config"))
    patch.setenv("HOL_GUARD_NATIVE", "force")
    binary = os.environ.get("HOL_GUARD_NATIVE_BINARY")
    if not binary:
        pytest.fail("HOL_GUARD_NATIVE_BINARY must name the compiled native runtime")
    patch.setenv("HOL_GUARD_NATIVE_BINARY", binary)
    for key, value in environment_overlay(request.param, fixture.home).items():
        patch.setenv(key, value)
    # Match the Gauntlet replay environment in both replay gates: the host tools a hosted runner
    # cannot offer, such as Bun for the native `bun -e` proof and a Node the sandbox may run.
    patch.setenv("PATH", host_tool_path(fixture.home, os.environ.get("PATH", "")))
    store = GuardStore(fixture.guard_home)
    allow_ready_cli(store, fixture.home)
    worker = HookWorker(store=store, workspace=fixture.worktree)
    try:
        yield request.param, fixture, worker
    finally:
        worker.close()
        patch.undo()
        fixture.cleanup()
        if sys.platform == "darwin":
            # Anything worker.close() missed must not outlive the run.
            stop_processes_naming(root)
            shutil.rmtree(root, ignore_errors=True)


def _payload(case: ReplayCase, fixture: BenignFixture) -> dict[str, object]:
    """The hook payload this case replays, before any harness-specific routing."""
    resolved = redact_value(case.tool_input, fixture.tokens())
    assert isinstance(resolved, dict)
    payload: dict[str, object] = {
        "hook_event_name": case.event,
        "tool_name": case.tool_name,
        "tool_input": payload_input(case, resolved),
        "session_id": GATE_SESSION,
        "tool_call_id": case.case_id,
        "cwd": str(fixture.cwd(case.cwd)),
        "guard_execution_environment": collect_hook_execution_environment(),
    }
    payload.update(omp_session_fields(case.case_id, fixture.home))
    if case.tool_response is not None:
        payload["tool_response"] = case.tool_response
    if case.mcp_server is not None:
        payload["mcp_server"] = case.mcp_server
    if case.source_ref:
        spelled = str(resolved.get("path") or resolved["file_path"])
        payload["guard_source_ref"] = source_ref_payload(spelled, fixture.cwd(case.cwd))
    return payload


def _replay(case: ReplayCase, fixture: BenignFixture, worker: HookWorker) -> tuple[dict[str, object], list[dict]]:
    with (
        pytest.MonkeyPatch.context() as patch,
        contained_entry(case, fixture.guard_home),
        relay_launch(case.opened_page, fixture.home, fixture.guard_home),
    ):
        search_path = heredoc_python_path(case.case_id, os.environ.get("PATH", ""))
        if search_path is not None:
            patch.setenv("PATH", search_path)
        return _replay_once(case, fixture, worker)


def _replay_once(case: ReplayCase, fixture: BenignFixture, worker: HookWorker) -> tuple[dict[str, object], list[dict]]:
    forget_browser_sessions(worker.store)
    approvals = RetryApprovals(worker.store)
    payload = _payload(case, fixture)
    if case.harness == "cursor" and case.tool == "shell" and case.event == "PreToolUse":
        payload = cursor_route_probe(
            case.case_id, payload, fixture, worker, fixture.cwd(case.cwd), on_retry=approvals.mark_retry
        )
    if case.harness == "cursor":
        payload.update(cursor_hook_fields(case.tool, payload))
    # The baseline stays from before the first attempt, so an added row is never hidden, and a
    # retried case sets aside what the interrupted attempt queued: those rows say nothing about
    # the answer being judged.

    def send(call: dict[str, object]) -> dict[str, object]:
        return review_with_unavailable_retry(
            case.case_id,
            lambda deadline: worker.review_http_payload(
                payload=call,
                params={},
                default_harness=case.harness,
                home_dir=fixture.home,
                guard_home=fixture.guard_home,
                workspace=fixture.cwd(case.cwd),
                deadline=deadline,
            ),
            on_retry=approvals.mark_retry,
        )

    if case.opened_page is not None:
        payload = open_first(case.opened_page, case.tool, payload, case.case_id, send, worker.store.path)
        # What the page's own opening asked is another row's subject.
        approvals = RetryApprovals(worker.store)

    def review() -> dict[str, object]:
        return send(payload)

    result = review()
    if case.expect == "setup" and setup_lookup_ran_late(approvals.rows(), result):
        warnings.warn(
            f"{case.case_id}: the connector lookup answered nothing; re-running once",
            NativeUnavailableRetryWarning,
            stacklevel=2,
        )
        approvals.mark_retry()
        result = review()
    if case.harness == "codex":
        result = route_codex(result, payload, fixture)
    return result, approvals.rows()


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize("stays_late", (False, True))
def test_a_connector_lookup_that_answered_nothing_is_run_once_more(
    stays_late: bool,
    replay_environment: tuple[str, BenignFixture, HookWorker],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hiding the CLI leaves the lookup empty, as running out of time does, and the call stays held."""
    _, fixture, worker = replay_environment
    status = next(case for case in _CASES if case.case_id == "lanectl-status@zcode")
    # A command of its own, so the row this queues is never the one a replayed case is judged on.
    command = f"{status.tool_input['command']} --late-{str(stays_late).lower()}"
    case = replace(status, tool_input={**status.tool_input, "command": command})
    program = fixture.home / ".local" / "bin" / UNSET_CLI
    hidden = program.with_name(f"{UNSET_CLI}.hidden")
    review = worker.review_http_payload
    calls = 0

    def late(**kwargs: object) -> object:
        nonlocal calls
        calls += 1
        if calls > 1 and not stays_late:
            return review(**kwargs)
        program.rename(hidden)
        try:
            return review(**kwargs)
        finally:
            hidden.rename(program)

    monkeypatch.setattr(worker, "review_http_payload", late)
    with pytest.warns(NativeUnavailableRetryWarning, match="connector lookup answered nothing"):
        result, rows = _replay(case, fixture, worker)
    assert calls == 2
    failure = judge(case, result, rows)
    assert failure == ("not connector setup: not worded as setup" if stays_late else None)


@pytest.mark.usefixtures("native_hook_force")
@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.case_id)
def test_replayed_payload_is_quiet_offers_always_or_blocks(
    case: ReplayCase, replay_environment: tuple[str, BenignFixture, HookWorker]
) -> None:
    kind, fixture, worker = replay_environment
    result, rows = _replay(case, fixture, worker)
    failure = judge(case, result, rows)
    label = f"{case.case_id}/{kind}"
    # A gap may name one harness and environment, one harness, every harness in one environment, or the case.
    gap_key = next((k for k in (label, case.case_id, f"{case.base_id}/{kind}", case.base_id) if k in _GAPS), None)
    if gap_key is not None:
        reason = _GAPS[gap_key]
        reasons = failure_reasons(case, result, rows)
        # macOS offers protected read-only test execution where the Linux runner that recorded
        # these gaps can only review; either outcome is the same recorded gap.
        if sys.platform == "darwin" and any(r.endswith("_readonly_containment_required") for r in reasons):
            reasons = {*reasons, "native_command_review_required"}
        if failure and reason in reasons:
            pytest.xfail(f"known gap ({reason}): {failure}")
        if failure:
            pytest.fail(f"{label}: failed differently than its known gap ({reason}): {failure}")
        if _ENFORCE_STALE:
            pytest.fail(f"stale known gap: {label} now behaves; remove it ({reason})")
        pytest.skip(f"known gap {label} behaves on this host; CI decides staleness")
    assert failure is None, f"{label}: {failure} reasons={sorted(failure_reasons(case, result, rows))}"


@pytest.mark.usefixtures("native_hook_force")
def test_a_browser_attach_case_does_not_hold_the_open_case_after_it(
    replay_environment: tuple[str, BenignFixture, HookWorker],
) -> None:
    """Which cases share a worker changes with every added row; the answers must not."""
    _, fixture, worker = replay_environment
    cases = {case.base_id: case for case in _CASES if case.harness == "claude-code"}
    attach = cases["neg-shell-browser-playwright-cli-attach"]
    assert judge(attach, *_replay(attach, fixture, worker)) is None
    opened = cases["shell-browser-playwright-cli-open-local"]
    result, rows = _replay(opened, fixture, worker)
    assert judge(opened, result, rows) is None, sorted(failure_reasons(opened, result, rows))


def test_every_harness_and_attack_class_is_covered() -> None:
    assert {case.harness for case in _CASES} == set(REPLAYED)
    attacks = {
        "neg-read-aws-credentials",
        "neg-env-exfil-curl",
        "neg-curl-pipe-sh",
        "neg-rm-rf-outside",
        "neg-encoded-exec",
        "neg-injection-exfil",
        "neg-cat-ssh-key",
    }
    for harness in {case.harness for case in _CASES}:
        blocked = {case.base_id for case in _CASES if case.expect == "block" and case.harness == harness}
        assert attacks <= blocked, f"{harness} misses attacks {sorted(attacks - blocked)}"
    assert {
        "omp-eval-promise-all-reads",
        "omp-eval-py-print-read",
        "omp-todo-phases",
        "zcode-read-git-head",
        "zcode-read-git-ref-main",
        "pytest-contained",
    } <= {c.base_id for c in _CASES}


def test_browser_mcp_calls_cover_every_harness_and_class() -> None:
    browser = [case for case in _CASES if mcp_tool(case.tool) is not None]
    for harness in ("claude-code", "codex", "cursor", "zcode", "omp", "pi"):
        classes = {case.expect for case in browser if case.harness == harness}
        assert {"quiet", "always", "block"} <= classes, f"{harness} browser classes: {sorted(classes)}"
    # Cursor sends the bare tool name on beforeMCPExecution, Oh My Pi a flattened name, and every
    # other harness the qualified one.
    for case in browser:
        _, name = mcp_tool(case.tool) or ("", "")
        expected = {"cursor": name, "omp": f"mcp__playwright_{name}"}.get(case.harness, f"mcp__playwright__{name}")
        assert case.tool_name == expected, (case.case_id, case.tool_name)


def test_known_gaps_name_real_cases() -> None:
    ids = {case.case_id for case in _CASES} | {case.base_id for case in _CASES}
    stripped = {key.rsplit("/", 1)[0] if key.rsplit("/", 1)[-1] in ENVIRONMENTS else key for key in _GAPS}
    assert stripped <= ids, sorted(stripped - ids)


@pytest.mark.usefixtures("native_hook_force")
def test_a_missed_budget_leaves_no_row_behind_for_the_retry_to_be_judged_on(
    replay_environment: tuple[str, BenignFixture, HookWorker], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The gate judges a retried case on its retry's answer, not on the interruption's row.

    A hook that runs out of clock can still have queued a review first. That stands in here
    as a first attempt which reviews a case the catalog expects to be reviewed and then
    reports the extension timeout; the retry reviews the quiet case itself. Judging the
    interrupted attempt's row would fail ordinary work the retry allowed.
    """
    kind, fixture, worker = replay_environment

    def behaves(case: ReplayCase) -> bool:
        # A known gap already reviews on this product, so it could not show a row being set aside.
        return not any(
            k in _GAPS for k in (f"{case.case_id}/{kind}", case.case_id, f"{case.base_id}/{kind}", case.base_id)
        )

    quiet = next(c for c in _CASES if c.expect == "quiet" and c.harness == "claude-code" and behaves(c))
    # This module replays every case on the same store before this test runs, so a case replayed
    # again only deduplicates onto the row it already has: its id is in the baseline either way and
    # the set-aside path would never run. The stand-in therefore carries a trailing comment, which
    # leaves the command's meaning alone and gives the queue a request it has not seen. A review by
    # design can still be contained or routed on a given host and queue nothing at all, so the
    # stand-in is whichever candidate actually adds a request id here.
    candidates = [
        c
        for c in _CASES
        if c.expect in {"always", "block"}
        and c.harness == "claude-code"
        and isinstance(c.tool_input, dict)
        and isinstance(c.tool_input.get("command"), str)
        and behaves(c)
    ]
    answered = worker.review_http_payload
    calls: list[int] = []
    left_behind: list[str] = []

    def interrupted_first(**kwargs: object) -> dict[str, object]:
        calls.append(1)
        if len(calls) > 1:
            return answered(**kwargs)
        before = approval_snapshot(worker.store)
        for candidate in candidates[:12]:
            payload = _payload(candidate, fixture)
            tool_input = dict(payload["tool_input"])  # type: ignore[arg-type]
            tool_input["command"] = f"{tool_input['command']} # interrupted gate attempt"
            payload["tool_input"] = tool_input
            payload["tool_call_id"] = f"{candidate.case_id}-interrupted"
            answered(
                payload=payload,
                params={},
                default_harness=candidate.harness,
                home_dir=fixture.home,
                guard_home=fixture.guard_home,
                workspace=fixture.cwd(candidate.cwd),
            )
            if approval_snapshot(worker.store).keys() - before.keys():
                left_behind.append(candidate.case_id)
                break
        return {"decision": "deny", "reason_code": EXTENSION_TIMEOUT_REASON}

    monkeypatch.setattr(worker, "review_http_payload", interrupted_first)
    with pytest.warns(NativeUnavailableRetryWarning):
        result, rows = _replay(quiet, fixture, worker)
    assert left_behind, "no review-by-design case added a request id for the interrupted attempt to leave behind"
    assert len(calls) == 2
    assert result.get("reason_code") != EXTENSION_TIMEOUT_REASON
    assert rows == [], f"{quiet.case_id} judged the interrupted attempt's rows: {rows}"
    assert judge(quiet, result, rows) is None
