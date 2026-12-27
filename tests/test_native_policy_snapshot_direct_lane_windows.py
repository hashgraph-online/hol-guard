from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as direct_lane
from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane_windows as windows_ack
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.live_process_identity import process_start_token
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import (
    DIRECT_LANE_ACK_LEASE_MS,
    DIRECT_LANE_ACK_SCHEMA,
    NativePolicySnapshotDirectLaneAck,
    direct_lane_binding,
    direct_lane_observations,
)
from codex_plugin_scanner.guard.native_policy_snapshot_windows_atomic import PRIVATE_STATE_COMPARE_DELETE_FEATURE
from codex_plugin_scanner.guard.native_runtime_values import NativeRuntimeCapabilities, NativeRuntimeStatus

pytestmark = pytest.mark.skipif(os.name != "nt", reason="the Windows direct-lane ACK writer")

DIGEST = "a" * 64


class _Publisher(NativePolicySnapshotDirectLaneAck):
    def __init__(self, guard_home: Path) -> None:
        self.guard_home = guard_home
        self._acked = False

    def publish(self, snapshot: Mapping[str, object]) -> None:
        self._publish_direct_lane_ack(
            snapshot, runtime_features=(PRIVATE_STATE_COMPARE_DELETE_FEATURE, windows_ack._ACK_OWNER_FEATURE)
        )


def test_windows_binding_keeps_the_cpython_stat_identity(tmp_path: Path, native_hook_force: Path) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text("x", encoding="utf-8")
    observed = policy.stat()
    identity = (observed.st_mtime_ns, observed.st_size, observed.st_ino, observed.st_ctime_ns)

    observations = direct_lane_observations(inputs=((str(policy), identity),), workspaces=(tmp_path,))
    binding = direct_lane_binding(observations)

    assert binding is not None
    mtime_ns, size, ino, ctime_ns = identity
    assert binding["inputs"] == [
        {"path": str(policy), "stat": {"mtime_ns": mtime_ns, "size": size, "ino": ino, "ctime_ns": ctime_ns}}
    ]


def test_windows_ack_is_written_privately_and_withdrawn(tmp_path: Path) -> None:
    publisher = _Publisher(tmp_path / "guard-home")
    ack = publisher._direct_lane_ack_path()

    publisher._acked = True
    publisher.publish({"generation": 3, "policy_digest": DIGEST})

    body = json.loads(ack.read_bytes())
    assert body["schema"] == DIRECT_LANE_ACK_SCHEMA
    assert (body["generation"], body["policy_digest"]) == (3, DIGEST)
    assert 0 < body["lease_expires_at_ms"] - direct_lane._now_ms() <= DIRECT_LANE_ACK_LEASE_MS
    assert [entry.name for entry in ack.parent.iterdir()] == [ack.name]

    publisher._acked = False
    publisher._renew_direct_lane_ack()
    assert not ack.exists()
    # A second withdrawal finds nothing to delete and stays quiet.
    publisher._renew_direct_lane_ack()
    assert not ack.exists()


def test_windows_ack_withdrawal_failure_closes_the_lease(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    publisher = _Publisher(tmp_path / "guard-home")
    publisher._acked = True
    publisher.publish({"generation": 3, "policy_digest": DIGEST})
    assert publisher._direct_lane_lease_expires_at_ms > 0

    def refuse(
        _guard_home: Path,
        _path: Path,
        *,
        expected: bytes | None = None,
        target: tuple[int, str] | None = None,
        deadline_monotonic: float | None = None,
    ) -> None:
        raise NativePolicySnapshotError("native_resident_windows_access_denied")

    monkeypatch.setattr(windows_ack, "unlink_windows_ack", refuse)
    publisher._acked = False

    assert publisher._direct_lane_ack_target is None
    assert publisher._direct_lane_lease_expires_at_ms == 0


def test_windows_ack_withdrawal_leaves_a_same_generation_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Equal timestamps and policy identities used to make the ACKs indistinguishable.
    monkeypatch.setattr(direct_lane, "_now_ms", lambda: 1000)
    monkeypatch.setattr(runtime_request, "runtime_offers", lambda _feature: False)
    first = _Publisher(tmp_path / "guard-home")
    second = _Publisher(first.guard_home)
    snapshot = {"generation": 3, "policy_digest": DIGEST}
    ack = first._direct_lane_ack_path()
    first._acked = True
    first.publish(snapshot)
    original = ack.read_bytes()
    second._acked = True
    second.publish(snapshot)
    replacement = ack.read_bytes()
    assert json.loads(replacement)["windows_publication"] != json.loads(original)["windows_publication"]

    first._acked = False
    assert ack.read_bytes() == replacement
    second._acked = False
    assert not ack.exists()


@pytest.mark.parametrize("committed", [False, True])
def test_windows_ack_withdrawal_cleans_up_after_an_uncertain_renewal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, committed: bool
) -> None:
    publisher = _Publisher(tmp_path / "guard-home")
    publisher._acked = True
    snapshot = {"generation": 3, "policy_digest": DIGEST}
    publisher.publish(snapshot)
    path = publisher._direct_lane_ack_path()
    confirmed = path.read_bytes()
    write = windows_ack.write_windows_ack

    def fail(guard_home: Path, path: Path, body: bytes) -> None:
        if committed:
            write(guard_home, path, body)
        raise NativePolicySnapshotError("native_windows_private_state_write_failed")

    monkeypatch.setattr(windows_ack, "write_windows_ack", fail)
    publisher.publish(snapshot)
    assert (path.read_bytes() != confirmed) is committed

    publisher._acked = False
    assert not path.exists()


def test_windows_startup_keeps_another_live_publishers_ack(tmp_path: Path) -> None:
    publisher = _Publisher(tmp_path / "guard-home")
    publisher._acked = True
    publisher.publish({"generation": 3, "policy_digest": DIGEST})
    path = publisher._direct_lane_ack_path()
    body = path.read_bytes()
    assert json.loads(body)["windows_owner"]["pid"] == os.getpid()

    _Publisher(publisher.guard_home)._withdraw_abandoned_direct_lane_ack()
    assert path.read_bytes() == body
    publisher._acked = False


def test_windows_startup_keeps_ack_when_owner_checks_are_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ack.json"
    body = b"existing publisher acknowledgement"
    path.write_bytes(body)
    old_runtime = NativeRuntimeStatus(
        mode="auto",
        available=True,
        compatible=True,
        reason="native_available",
        capabilities=NativeRuntimeCapabilities(1, "0.0.0", DIGEST, "test", "test", ()),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda: old_runtime)
    monkeypatch.setattr(windows_ack, "unlink_windows_ack", lambda _home, path: path.unlink())

    windows_ack.prune_windows_ack(tmp_path, path)

    assert path.read_bytes() == body


def test_windows_startup_withdraws_the_ack_of_an_exited_publisher(tmp_path: Path) -> None:
    publisher = _Publisher(tmp_path / "guard-home")
    with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE) as child:
        try:
            pid = child.pid
            marker = process_start_token(pid)
        finally:
            child.communicate(b"", timeout=5)
    assert marker is not None
    # Popen still owns the process handle, so the exited process retains its
    # original creation token. Pruning must also check whether it has exited.
    assert child.returncode == 0
    assert process_start_token(pid) == marker
    path = publisher._direct_lane_ack_path()
    body = json.dumps(
        {
            "schema": DIRECT_LANE_ACK_SCHEMA,
            "generation": 3,
            "policy_digest": DIGEST,
            "lease_expires_at_ms": direct_lane._now_ms() + DIRECT_LANE_ACK_LEASE_MS,
            "windows_publication": "a" * 32,
            "windows_owner": {"pid": pid, "startToken": marker},
        }
    ).encode("ascii")
    windows_ack.write_windows_ack(publisher.guard_home, path, body)

    publisher._withdraw_abandoned_direct_lane_ack()
    assert not path.exists()


def test_windows_managed_worker_retires_the_native_evidence_consumer(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.hook_review.hook_worker import HookWorker
    from codex_plugin_scanner.guard.resident_evidence_client import ResidentEvidenceClient
    from codex_plugin_scanner.guard.store import GuardStore

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    store = GuardStore(tmp_path / "guard-home")
    worker = HookWorker(
        store=store,
        workspace=workspace,
        home_dir=tmp_path,
        activity_writer=ResidentEvidenceClient(store=store),
        wait_for_native_policy=False,
    )
    publisher = worker.policy_snapshot_publisher
    ack_path = publisher._direct_lane_ack_path()
    try:
        assert publisher.wait_until_ready(time.monotonic() + 25.0, workspace=workspace)
        deadline = time.monotonic() + 10.0
        while not ack_path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        accepted = publisher.direct_evidence_consumer()
        assert accepted is not None
        resident_generation, publication = accepted
        assert resident_generation == publisher._live_resident_generation()
        snapshot = publisher.current_snapshot()
        assert snapshot is not None
        ack = json.loads(ack_path.read_bytes())
        assert ack["generation"] == snapshot["generation"]
        assert ack["evidence_consumer"] == publication
        assert ack["windows_owner"]["pid"] == os.getpid()
    finally:
        assert worker.close_contained(deadline_monotonic=time.monotonic() + 5.0)
    assert not ack_path.exists()
