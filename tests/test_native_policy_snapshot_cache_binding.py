"""CLI hook workers reuse a durable ACKed snapshot when publication times out."""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace

import pytest

import codex_plugin_scanner.guard.hook_review.hook_worker as hook_worker_module
from codex_plugin_scanner.guard import native_policy_snapshot as snapshot_api
from codex_plugin_scanner.guard import native_policy_snapshot_acked as acked_reader
from codex_plugin_scanner.guard.library_call_deadline import LIBRARY_CALL_DEADLINE
from codex_plugin_scanner.guard.native_policy_snapshot import native_policy_snapshot_v3
from codex_plugin_scanner.guard.native_policy_snapshot_acked import acked_snapshot_binding_for_store
from codex_plugin_scanner.guard.native_policy_snapshot_codec import (
    _canonical_json_bytes_v3,
    _generation_floor_mac_v3,
    derive_native_policy_verifier_key,
)
from codex_plugin_scanner.guard.native_policy_snapshot_constants import (
    POLICY_SNAPSHOT_AUTHORITY_MAX_BYTES,
    POLICY_SNAPSHOT_AUTHORITY_SCHEMA,
)
from codex_plugin_scanner.guard.store import GuardStore
from codex_plugin_scanner.guard.store_base import EncryptedFileSecretStore, SystemKeyringSecretStore
from codex_plugin_scanner.guard.store_policy_integrity_backend import MirroredPolicyIntegritySecretStore

from .native_policy_snapshot_test_fixtures import _config


class _TimeoutPublisher:
    def start(self) -> None:
        return

    def register_workspace(self, workspace: Path | None, *, deadline: float | None = None) -> bool:
        del workspace
        return True

    def wait_until_ready(self, deadline_monotonic: float) -> bool:
        del deadline_monotonic
        return False

    def current_snapshot_binding(self) -> dict[str, object] | None:
        return None

    def current_snapshot(self) -> dict[str, object] | None:
        return None

    def close(self) -> None:
        return


class _CloseTrackingPublisher(_TimeoutPublisher):
    def __init__(self) -> None:
        self.close_calls = 0

    def close(self) -> None:
        self.close_calls += 1


class _PoisonPublisher(_TimeoutPublisher):
    def start(self) -> None:
        raise AssertionError("CLI hook workers must not start a competing publisher")

    def register_workspace(self, workspace: Path | None, *, deadline: float | None = None) -> bool:
        del workspace
        raise AssertionError("CLI hook workers must not request a competing publish")


class _StartupWorkspacePublisher(_TimeoutPublisher):
    def __init__(self) -> None:
        self.events: list[tuple[str, Path | None]] = []

    def register_workspace(self, workspace: Path | None, *, deadline: float | None = None) -> bool:
        self.events.append(("register", workspace))
        return True

    def start(self) -> None:
        self.events.append(("start", None))

    def wait_until_ready(self, deadline_monotonic: float) -> bool:
        del deadline_monotonic
        self.events.append(("wait", None))
        return True


def _write_resident_authority(guard_home: Path, snapshot: Mapping[str, object], master: bytes) -> None:
    generation = snapshot["generation"]
    digest = snapshot["policy_digest"]
    assert isinstance(generation, int)
    assert isinstance(digest, str)
    verifier = derive_native_policy_verifier_key(master)
    record = {
        "floor_mac": _generation_floor_mac_v3(generation, digest, verifier),
        "generation_floor": generation,
        "policy_digest": digest,
        "schema": POLICY_SNAPSHOT_AUTHORITY_SCHEMA,
        "snapshot": snapshot,
    }
    payload = _canonical_json_bytes_v3(record)
    path = guard_home / "native-runtime" / "policy-snapshot-v3.json"
    if os.name == "nt":
        # chmod does not create the protected DACL required by the Windows reader.
        snapshot_api._windows_write_private_file_atomic(
            directory=path.parent,
            name=path.name,
            payload=payload,
            maximum_bytes=POLICY_SNAPSHOT_AUTHORITY_MAX_BYTES,
            private_root=guard_home,
        )
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    path.chmod(0o600)


def _write_lifecycle_generation(guard_home: Path, generation: object) -> None:
    assert isinstance(generation, int)
    resident = guard_home / "native-runtime" / "resident-v3-test"
    resident.mkdir(parents=True, exist_ok=True)
    (resident / f"generation-{generation:020d}.json").write_text("{}", encoding="utf-8")


def test_resident_authority_fixture_uses_private_windows_writer(tmp_path, monkeypatch):
    master = b"w" * 32
    snapshot = native_policy_snapshot_v3(
        config=_config(),
        guard_home=tmp_path,
        runtime_identity="a" * 64,
        rule_digest="b" * 64,
        policy_integrity_key=master,
    )
    writes = []
    monkeypatch.setattr(sys.modules[__name__], "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(snapshot_api, "_windows_write_private_file_atomic", lambda **kwargs: writes.append(kwargs))

    _write_resident_authority(tmp_path, snapshot, master)

    assert len(writes) == 1
    assert writes[0]["directory"] == tmp_path / "native-runtime"
    assert writes[0]["name"] == "policy-snapshot-v3.json"
    assert writes[0]["private_root"] == tmp_path
    assert writes[0]["maximum_bytes"] == POLICY_SNAPSHOT_AUTHORITY_MAX_BYTES
    assert b'"floor_mac"' in writes[0]["payload"]


def _ready_worker(
    guard_home: Path,
    master: bytes,
    monkeypatch: pytest.MonkeyPatch,
    *,
    publisher: object | None = None,
    publish_native_policy: bool = True,
    workspace: Path | None = None,
) -> hook_worker_module.HookWorker:
    store = GuardStore(guard_home)
    monkeypatch.setattr(store, "_policy_integrity_secret_material", lambda *, create: (master, "master-id"))
    monkeypatch.setattr(
        hook_worker_module,
        "get_native_policy_snapshot_publisher",
        lambda _store: publisher if publisher is not None else _TimeoutPublisher(),
    )
    return hook_worker_module.HookWorker(
        store=store,
        workspace=workspace,
        publish_native_policy=publish_native_policy,
    )


def test_prepare_workspace_policy_fails_closed_when_publisher_times_out(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    master = b"k" * 32
    future_ms = int(time.time() * 1_000) + 60_000
    snapshot = native_policy_snapshot_v3(
        config=_config(),
        guard_home=guard_home,
        runtime_identity="a" * 64,
        rule_digest="b" * 64,
        policy_integrity_key=master,
        issued_at_ms=future_ms,
        expires_at_ms=future_ms + 60_000,
    )
    _write_resident_authority(guard_home, snapshot, master)
    worker = _ready_worker(guard_home, master, monkeypatch)
    binding = worker.prepare_workspace_policy(tmp_path / "workspace")

    assert binding is None


def test_startup_workspace_is_registered_before_policy_readiness_wait(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    publisher = _StartupWorkspacePublisher()
    worker = _ready_worker(
        tmp_path / "guard-home",
        b"s" * 32,
        monkeypatch,
        publisher=publisher,
        workspace=tmp_path / "workspace",
    )

    worker.close()

    assert publisher.events == [
        ("register", tmp_path / "workspace"),
        ("start", None),
        ("wait", None),
    ]


def test_prepare_workspace_policy_ignores_publisher_cache_and_lifecycle_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    master = b"u" * 32
    future_ms = int(time.time() * 1_000) + 60_000
    snapshot = native_policy_snapshot_v3(
        config=_config(),
        guard_home=guard_home,
        runtime_identity="a" * 64,
        rule_digest="b" * 64,
        policy_integrity_key=master,
        issued_at_ms=future_ms,
        expires_at_ms=future_ms + 60_000,
    )
    _write_lifecycle_generation(guard_home, snapshot["generation"])
    worker = _ready_worker(guard_home, master, monkeypatch)
    assert worker.prepare_workspace_policy(tmp_path / "workspace") is None


def test_prepare_workspace_policy_rejects_expired_resident_authority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    master = b"e" * 32
    future_ms = int(time.time() * 1_000) + 60_000
    snapshot = native_policy_snapshot_v3(
        config=_config(),
        guard_home=guard_home,
        runtime_identity="a" * 64,
        rule_digest="b" * 64,
        policy_integrity_key=master,
        issued_at_ms=future_ms,
        expires_at_ms=future_ms + 60_000,
    )
    _write_resident_authority(guard_home, snapshot, master)
    expires_at_ms = snapshot["expires_at_ms"]
    assert isinstance(expires_at_ms, int)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_policy_snapshot_acked.time.time",
        lambda: (expires_at_ms / 1_000) + 1,
    )
    worker = _ready_worker(guard_home, master, monkeypatch)
    assert worker.prepare_workspace_policy(tmp_path / "workspace") is None


def test_prepare_workspace_policy_rejects_forged_floor_mac(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    master = b"f" * 32
    future_ms = int(time.time() * 1_000) + 60_000
    snapshot = native_policy_snapshot_v3(
        config=_config(),
        guard_home=guard_home,
        runtime_identity="a" * 64,
        rule_digest="b" * 64,
        policy_integrity_key=master,
        issued_at_ms=future_ms,
        expires_at_ms=future_ms + 60_000,
    )
    _write_resident_authority(guard_home, snapshot, master)
    path = guard_home / "native-runtime" / "policy-snapshot-v3.json"
    record = {
        "floor_mac": "0" * 64,
        "generation_floor": snapshot["generation"],
        "policy_digest": snapshot["policy_digest"],
        "schema": POLICY_SNAPSHOT_AUTHORITY_SCHEMA,
        "snapshot": snapshot,
    }
    path.write_bytes(_canonical_json_bytes_v3(record))
    path.chmod(0o600)
    worker = _ready_worker(guard_home, master, monkeypatch)
    assert worker.prepare_workspace_policy(tmp_path / "workspace") is None


def test_non_publishing_worker_does_not_close_shared_publisher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    publisher = _CloseTrackingPublisher()
    worker = _ready_worker(
        guard_home,
        b"o" * 32,
        monkeypatch,
        publisher=publisher,
        publish_native_policy=False,
    )

    worker.close()

    assert publisher.close_calls == 0


def test_publishing_worker_closes_publisher_it_started(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    publisher = _CloseTrackingPublisher()
    worker = _ready_worker(guard_home, b"p" * 32, monkeypatch, publisher=publisher)

    worker.close()

    assert publisher.close_calls == 1


def test_prepare_workspace_policy_binds_resident_authority_without_publishing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    master = b"c" * 32
    future_ms = int(time.time() * 1_000) + 60_000
    snapshot = native_policy_snapshot_v3(
        config=_config(),
        guard_home=guard_home,
        runtime_identity="a" * 64,
        rule_digest="b" * 64,
        policy_integrity_key=master,
        issued_at_ms=future_ms,
        expires_at_ms=future_ms + 60_000,
    )
    _write_resident_authority(guard_home, snapshot, master)
    worker = _ready_worker(
        guard_home,
        master,
        monkeypatch,
        publisher=_PoisonPublisher(),
        publish_native_policy=False,
    )
    binding = worker.prepare_workspace_policy(tmp_path / "workspace")
    assert binding is not None
    assert binding["generation"] == snapshot["generation"]


def test_prepare_workspace_policy_rejects_out_of_range_generation_floor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard_home = tmp_path / "guard-home"
    master = b"g" * 32
    path = guard_home / "native-runtime" / "policy-snapshot-v3.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "floor_mac": "0" * 64,
        "generation_floor": 2**64,
        "policy_digest": "a" * 64,
        "schema": POLICY_SNAPSHOT_AUTHORITY_SCHEMA,
        "snapshot": {"generation": 2**64, "policy_digest": "a" * 64},
    }
    path.write_bytes(_canonical_json_bytes_v3(record))
    path.chmod(0o600)
    worker = _ready_worker(guard_home, master, monkeypatch)
    assert worker.prepare_workspace_policy(tmp_path / "workspace") is None


def test_acked_snapshot_binding_fails_closed_when_secret_material_load_raises(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = GuardStore(tmp_path / "guard-home")

    def _raise_secret_error(*, create: bool) -> tuple[bytes | None, str | None]:
        assert create is False
        raise RuntimeError("secret backend unavailable")

    monkeypatch.setattr(store, "_policy_integrity_secret_material", _raise_secret_error)

    assert acked_snapshot_binding_for_store(store) is None


@pytest.mark.parametrize("binding", [{"generation": 5, "mode": "enforce"}, None])
def test_acked_snapshot_binding_uses_the_native_reader_when_advertised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, binding: dict[str, object] | None
) -> None:
    monkeypatch.chdir(tmp_path)
    runtime = tmp_path / "runtime"
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=runtime),
        capabilities=SimpleNamespace(features={"native-policy-snapshot-acked-binding-v1"}),
    )
    store = SimpleNamespace(
        guard_home=Path("guard-home"),
        _policy_integrity_secret_material=lambda **_kwargs: (b"x" * 32, "fixture"),
    )
    monkeypatch.setattr(acked_reader, "native_runtime_status", lambda **_kwargs: status)
    monkeypatch.setattr(acked_reader, "time", SimpleNamespace(monotonic=lambda: 1.0))
    deadline = 2.0

    def native(path: Path, args: tuple[str, ...], **kwargs: object) -> str:
        assert path == runtime
        assert args == ("policy-snapshot-acked-binding", "--stdin")
        assert kwargs["bounded_input_deadline"] == deadline
        assert (
            kwargs["input_text"]
            == _canonical_json_bytes_v3(
                {
                    "guard_home": str(Path.cwd() / "guard-home"),
                    "verifier_key": list(derive_native_policy_verifier_key(b"x" * 32)),
                }
            ).decode()
        )
        return _canonical_json_bytes_v3(binding).decode()

    def legacy(*_args, **_kwargs):
        pytest.fail("The legacy reader ran after the native feature was selected")

    monkeypatch.setattr(acked_reader, "_run_native_process", native)
    monkeypatch.setattr(acked_reader, "_read_legacy_acked_binding", legacy)
    token = LIBRARY_CALL_DEADLINE.set(deadline)
    try:
        assert acked_snapshot_binding_for_store(store) == binding
    finally:
        LIBRARY_CALL_DEADLINE.reset(token)


@pytest.mark.parametrize("vault_reply", [{"binding": {"generation": 5}}, {"binding": None}, {"key_unavailable": True}])
@pytest.mark.parametrize("mirrored", [False, True])
def test_acked_binding_resolves_the_selected_vault_in_rust(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, vault_reply: dict[str, object], mirrored: bool
) -> None:
    calls = []
    binding = {"generation": 5}
    monkeypatch.chdir(tmp_path)
    guard_home = tmp_path / "guard-home"

    def read_material(*, create: bool) -> tuple[bytes, str]:
        assert vault_reply == {"key_unavailable": True} and not create
        return b"x" * 32, "fixture"

    relative_home = Path("guard-home")
    vault = EncryptedFileSecretStore(relative_home)
    secret_store = (
        MirroredPolicyIntegritySecretStore(
            SystemKeyringSecretStore("hol-guard.policy-integrity"), vault, guard_home=relative_home
        )
        if mirrored
        else vault
    )
    store = SimpleNamespace(
        guard_home=relative_home,
        _policy_integrity_secret_store=secret_store,
        _policy_integrity_secret_material=read_material,
    )
    runtime = tmp_path / "runtime"
    capabilities = SimpleNamespace(
        features={"native-policy-snapshot-acked-binding-vault-v1", "native-policy-snapshot-acked-binding-v1"}
    )
    status = SimpleNamespace(
        available=True, compatible=True, identity=SimpleNamespace(path=runtime), capabilities=capabilities
    )
    monkeypatch.setattr(acked_reader, "native_runtime_status", lambda **_kwargs: status)

    def native(path: Path, args: tuple[str, ...], **kwargs: object) -> str:
        assert path == runtime
        calls.append(args[0])
        if args == ("policy-snapshot-acked-binding-vault", "--stdin"):
            request: dict[str, object] = {"guard_home": str(guard_home)}
            if mirrored:
                request["require_vault_preference"] = True
            assert kwargs["input_text"] == _canonical_json_bytes_v3(request).decode()
            return _canonical_json_bytes_v3(vault_reply).decode()
        assert args == ("policy-snapshot-acked-binding", "--stdin")
        assert (
            kwargs["input_text"]
            == _canonical_json_bytes_v3(
                {"guard_home": str(guard_home), "verifier_key": list(derive_native_policy_verifier_key(b"x" * 32))}
            ).decode()
        )
        return _canonical_json_bytes_v3(binding).decode()

    monkeypatch.setattr(acked_reader, "_run_native_process", native)
    assert acked_snapshot_binding_for_store(store) == vault_reply.get("binding", binding)
    fallback = ["policy-snapshot-acked-binding"] if vault_reply == {"key_unavailable": True} else []
    assert calls == ["policy-snapshot-acked-binding-vault", *fallback]
