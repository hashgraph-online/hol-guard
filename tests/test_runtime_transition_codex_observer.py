from __future__ import annotations

import threading
import time
import uuid

import pytest

from codex_plugin_scanner.guard import runtime_transition_codex_observer as observer
from codex_plugin_scanner.guard.codex_hook_file_integrity import CodexHookIntegrityError
from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.native_daemon_peer import DaemonArtifactBinding
from codex_plugin_scanner.guard.native_owned import codex_install_transaction
from codex_plugin_scanner.guard.native_process_stop_scope import native_process_stop_scope
from codex_plugin_scanner.guard.native_runtime import NativeRuntimeIdentity
from codex_plugin_scanner.guard.runtime_transition import TransitionError
from codex_plugin_scanner.guard.store import GuardStore
from tests import harness_ops_support as harness_support
from tests.codex_hook_paths_support import hook_manifest_path

# A masked relay feature makes the install caller disagree with the selected runtime.
pytestmark = pytest.mark.native_mcp_relay


def installed_context(tmp_path):
    home, workspace = tmp_path / "home", tmp_path / "workspace"
    home.mkdir()
    workspace.mkdir()
    context = HarnessContext(
        home_dir=home, workspace_dir=None, guard_home=tmp_path / "guard", home_override_explicit=True
    )
    store = GuardStore(context.guard_home)
    harness_support.install("codex", context)
    return context, workspace, store


def _identity(tmp_path):
    return NativeRuntimeIdentity(tmp_path / "fixture-native", 1, 1, "d" * 64)


def observe(context, workspace, identity, deadline, receipt_store=None, *, artifact_binding=None):
    config = context.home_dir / ".codex" / "config.toml"
    with codex_install_transaction(context.guard_home, config, actor="transition-probe", deadline=deadline):
        return observer.observe_configured_codex_hook(
            operation_id=str(uuid.uuid4()),
            artifact_generation="candidate",
            expected_runtime=identity,
            guard_home=context.guard_home,
            config_path=config,
            workspace=workspace,
            deadline_monotonic=deadline,
            receipt_store=receipt_store,
            artifact_binding=artifact_binding,
        )


def test_retained_artifact_cannot_use_a_source_install(tmp_path):
    context, workspace, store = installed_context(tmp_path)
    config = context.home_dir / ".codex" / "config.toml"
    manifest = hook_manifest_path(context.guard_home, config)
    before = config.read_bytes(), manifest.read_bytes()
    binding = DaemonArtifactBinding(tmp_path / "other-core", "a" * 64, "1.0.0")
    with pytest.raises(TransitionError, match="admission_hook_binding_invalid"):
        observe(context, workspace, _identity(tmp_path), time.monotonic() + 15, store, artifact_binding=binding)
    assert (config.read_bytes(), manifest.read_bytes()) == before


@pytest.mark.parametrize("fault", ["disabled", "argv", "missing_manifest", "expired"])
def test_invalid_configuration_never_launches_a_child(tmp_path, fault):
    context, workspace, _store = installed_context(tmp_path)
    config = context.home_dir / ".codex" / "config.toml"
    if fault == "disabled":
        config.write_text(config.read_text().replace("hooks = true", "hooks = false"))
    elif fault == "argv":
        config.write_text(config.read_text().replace("codex-hook-bridge", "foreign-bridge"))
    elif fault == "missing_manifest":
        hook_manifest_path(context.guard_home, config).unlink()
    deadline = time.monotonic() + (5 if fault != "expired" else -1)

    # Expiry is tested before acquiring the transaction so this exercises the
    # observer boundary rather than the installer lock's own deadline check.
    with (
        codex_install_transaction(context.guard_home, config, actor="transition-probe"),
        pytest.raises(TransitionError),
    ):
        observer.observe_configured_codex_hook(
            operation_id=str(uuid.uuid4()),
            artifact_generation="candidate",
            expected_runtime=_identity(tmp_path),
            guard_home=context.guard_home,
            config_path=config,
            workspace=workspace,
            deadline_monotonic=deadline,
        )


@pytest.mark.parametrize("legacy", [True, False])
def test_observation_preserves_native_refusals_and_decodes_older_reasons(tmp_path, monkeypatch, legacy):
    reason = "codex_hook_manifest_invalid"
    native = CodexHookIntegrityError(reason, reason if legacy else "Native repair instruction")

    def refuse(*_args, **_kwargs):
        raise native

    monkeypatch.setattr(observer, "publication", refuse)
    with pytest.raises(CodexHookIntegrityError) as refused:
        observer.observe_configured_codex_hook(
            operation_id=str(uuid.uuid4()),
            artifact_generation="candidate",
            expected_runtime=_identity(tmp_path),
            guard_home=tmp_path / "guard",
            config_path=tmp_path / "config.toml",
            workspace=tmp_path,
            deadline_monotonic=time.monotonic() + 5,
        )
    assert refused.value.reason == reason
    if legacy:
        assert "manifest is unreadable" in refused.value.message
        assert refused.value.__cause__ is native
    else:
        assert refused.value is native


def test_a_set_stop_scope_refuses_before_the_native_observation_starts(tmp_path, monkeypatch):
    context, workspace, _store = installed_context(tmp_path)
    config = context.home_dir / ".codex" / "config.toml"
    calls = []
    monkeypatch.setattr(observer, "publication", lambda *args, **kwargs: calls.append(args))
    stop = threading.Event()
    stop.set()
    # The transaction is taken first: its own native call would be refused by a
    # set stop scope, and what is under test is the observation's refusal.
    with (
        codex_install_transaction(context.guard_home, config, actor="transition-probe"),
        native_process_stop_scope(stop),
        pytest.raises(TransitionError) as refused,
    ):
        observer.observe_configured_codex_hook(
            operation_id=str(uuid.uuid4()),
            artifact_generation="candidate",
            expected_runtime=_identity(tmp_path),
            guard_home=context.guard_home,
            config_path=config,
            workspace=workspace,
            deadline_monotonic=time.monotonic() + 5,
        )
    assert refused.value.reason == "admission_hook_launch_failed"
    assert calls == []
