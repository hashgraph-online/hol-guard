from __future__ import annotations

import threading
import time

import pytest

from codex_plugin_scanner.guard import codex_hook_file_integrity as files
from codex_plugin_scanner.guard import codex_hook_launch_runtime as launches
from codex_plugin_scanner.guard import codex_hook_runtime_trust as trust
from tests.codex_hook_integrity_fixtures import load_authenticated_hook_manifest_path


def test_expired_validation_reads_no_authority_or_executable(monkeypatch):
    def forbidden(**kwargs):
        raise AssertionError("expired operation started identity validation")

    monkeypatch.setattr(trust, "validate_codex_hook_launch", forbidden)
    with (
        pytest.raises(files.CodexHookIntegrityError, match="exhausted"),
        files.hook_validation_deadline(time.monotonic() - 1),
    ):
        trust.validate_codex_hook_launch(
            manifest_path="/isolated/manifest.json",
            state_path="/isolated/guard/daemon.json",
            fallback_command=("fixture",),
            start_command=("fixture",),
            config_json="{}",
        )


def test_a_runtime_answer_after_the_original_budget_is_refused(monkeypatch):
    from codex_plugin_scanner.guard import native_runner_authority as authority

    clock, asked = [5.0], []
    monkeypatch.setattr(files.time, "monotonic", lambda: clock[0])

    def slow_runtime(kind, request, **kwargs):
        asked.append(kwargs["deadline_monotonic"])
        clock[0] = 11.0
        return {"ok": True}

    monkeypatch.setattr(authority, "native_runner_authority", slow_runtime)
    with pytest.raises(files.CodexHookIntegrityError, match="exhausted"), files.hook_validation_deadline(10):
        files._native("verify_regular", identity={})
    assert asked == [10]
    # A failed validator cannot leave a deadline attached to later operations.
    files._native("verify_regular", identity={})
    assert asked == [10, None]


def test_nested_and_legacy_validation_scopes_cannot_renew_original_budget(tmp_path, monkeypatch):
    path = tmp_path / "module.py"
    path.write_bytes(b"fixture")
    clock = [5.0]
    monkeypatch.setattr(files.time, "monotonic", lambda: clock[0])
    with files.hook_validation_deadline(10):
        for nested in (None, 20.0):
            with (
                pytest.raises(files.CodexHookIntegrityError, match="exhausted"),
                files.hook_validation_deadline(nested),
            ):
                clock[0] = 11.0
                files.check_hook_validation_deadline()
            clock[0] = 5.0
    clock[0] = 11.0
    assert files.check_hook_validation_deadline() is None


def test_expiry_after_manifest_read_does_not_read_authority_key(tmp_path, monkeypatch):
    path = tmp_path / "manifest.json"
    path.write_text("{}")
    path.chmod(0o600)
    clock = [5.0]
    monkeypatch.setattr(files.time, "monotonic", lambda: clock[0])

    from codex_plugin_scanner.guard import codex_hook_authority_record as authority

    def slow_runtime(*args, **kwargs):
        # The runtime reads the manifest and key in one call; an answer that
        # arrives after the deadline is not trusted.
        clock[0] = 11.0
        return {"manifest": {"harness": "codex"}}

    monkeypatch.setattr(authority, "_call", slow_runtime)
    with pytest.raises(files.CodexHookIntegrityError, match="exhausted"), files.hook_validation_deadline(10):
        load_authenticated_hook_manifest_path(tmp_path, path)


def test_validation_deadline_does_not_leak_into_another_thread(tmp_path, monkeypatch):
    path = tmp_path / "module.py"
    path.write_bytes(b"fixture")
    monkeypatch.setattr(
        files.time, "monotonic", lambda: 11.0 if threading.current_thread().name == "other-validator" else 5.0
    )
    results = []

    def other_validator():
        try:
            results.append(files.check_hook_validation_deadline())
        except Exception as error:
            results.append(error)

    with files.hook_validation_deadline(10):
        thread = threading.Thread(target=other_validator, name="other-validator")
        thread.start()
        thread.join(timeout=1)
        assert not thread.is_alive()
    assert results == [None]


@pytest.mark.parametrize("deadline", [float("nan"), float("inf"), True])
def test_invalid_deadline_does_not_enter_validation_scope(deadline):
    with pytest.raises(files.CodexHookIntegrityError, match="invalid"), files.hook_validation_deadline(deadline):
        raise AssertionError("invalid deadline admitted validation")


def test_expired_authenticated_context_cannot_start_a_child_with_fresh_budget(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("expired authenticated context launched a child")

    monkeypatch.setattr(launches, "_exchange", forbidden)
    context = trust.TrustedCodexHookLaunch(tmp_path, {}, deadline_monotonic=time.monotonic() - 1)
    result = launches.run_isolated_hook_process(
        ("fixture",),
        input_text="{}",
        cwd=context.cwd,
        environment=context.environment,
        timeout_seconds=99,
        deadline_monotonic=context.deadline_monotonic,
    )
    assert result.timed_out
    assert result.returncode is None


def test_successful_validator_returned_after_deadline_cannot_publish_a_launch_context(tmp_path, monkeypatch):
    clock, observed = [5.0], []
    monkeypatch.setattr(files.time, "monotonic", lambda: clock[0])

    def slow_validator(**kwargs):
        observed.append(files.active_hook_validation_deadline())
        clock[0] = 11.0
        return trust.TrustedCodexHookLaunch(tmp_path, {}, deadline_monotonic=observed[0])

    monkeypatch.setattr(trust, "validate_codex_hook_launch", slow_validator)
    with pytest.raises(files.CodexHookIntegrityError, match="exhausted"), files.hook_validation_deadline(10):
        trust.validate_codex_hook_launch(
            manifest_path="/isolated/manifest.json",
            state_path="/isolated/guard/daemon.json",
            fallback_command=("fixture",),
            start_command=("fixture",),
            config_json="{}",
        )
    assert observed == [10]
