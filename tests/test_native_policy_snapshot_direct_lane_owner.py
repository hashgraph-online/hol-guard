from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as direct_lane
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import (
    DIRECT_LANE_ACK_LEASE_MS,
    NativePolicySnapshotDirectLaneAck,
)
from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane_owner import (
    WORKSPACE_READINESS_LEASE_FEATURE,
    hold_native_liveness,
    stage_workspace_readiness,
    write_posix_ack_natively,
)
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.native_policy_snapshot_publisher_inputs import NativePolicySnapshotPublisherInputs
from codex_plugin_scanner.guard.resident_evidence_drain import EVIDENCE_CONSUMER_FEATURE
from codex_plugin_scanner.guard.store import GuardStore

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the direct lane is Unix-only")


class _Publisher(NativePolicySnapshotDirectLaneAck):
    def __init__(self, guard_home: Path, generation: int) -> None:
        self.guard_home = guard_home
        self._acked = True
        self._publish_direct_lane_ack({"generation": generation, "policy_digest": f"{generation:x}" * 64})


@pytest.fixture
def clock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_hook_force: Path) -> list[int]:
    (tmp_path / "native-runtime").mkdir(mode=0o700)
    now = [1_000_000]
    monkeypatch.setattr(direct_lane, "_now_ms", lambda: now[0])

    def write(*args, **kwargs):
        answer = write_posix_ack_natively(*args, **kwargs)
        if answer and answer.get("outcome") == "written":
            now[0] = int(answer["lease_expires_at_ms"]) - DIRECT_LANE_ACK_LEASE_MS
        return answer

    monkeypatch.setattr(direct_lane, "write_posix_ack_natively", write)
    return now


def _ack(publisher: _Publisher) -> dict[str, object]:
    return json.loads(publisher._direct_lane_ack_path().read_bytes())


def test_evidence_consumer_cannot_renew_or_withdraw_same_generation_replacement(
    tmp_path: Path, clock: list[int]
) -> None:
    first, second = _Publisher(tmp_path, 3), _Publisher(tmp_path, 3)
    snapshot = {"generation": 3, "policy_digest": "3" * 64}
    first.enable_direct_evidence_drain(True, native_consumer=True)
    second.enable_direct_evidence_drain(True, native_consumer=True)
    first._record_direct_evidence_consumer((17, "a" * 32))
    first._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=(17, "a" * 32))
    second._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=(17, "b" * 32))
    clock[0] += DIRECT_LANE_ACK_LEASE_MS
    first._renew_direct_lane_ack()
    assert _ack(second)["evidence_consumer"] == "b" * 32
    first.enable_direct_evidence_drain(False)
    assert _ack(second)["evidence_consumer"] == "b" * 32
    assert first.direct_evidence_consumer() == (17, "a" * 32)
    second.enable_direct_evidence_drain(False)
    assert not second._direct_lane_ack_path().exists()


def test_consumer_withdrawal_can_retry_after_unconfirmed_retire(
    tmp_path: Path, clock: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher = _Publisher(tmp_path, 3)
    snapshot = {"generation": 3, "policy_digest": "3" * 64}
    consumer = (17, "a" * 32)
    publisher.enable_direct_evidence_drain(True, native_consumer=True)
    publisher._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=consumer)
    path = publisher._direct_lane_ack_path()
    with monkeypatch.context() as patch:
        patch.setattr(direct_lane, "retire_posix_ack_natively", lambda *args, **kwargs: False)
        publisher.enable_direct_evidence_drain(False)
    assert path.exists()
    assert publisher._direct_lane_written_target == (3, snapshot["policy_digest"], consumer[1])

    publisher.enable_direct_evidence_drain(False)
    assert not path.exists()
    assert publisher._direct_lane_written_target is None


def test_shutdown_drains_the_consumer_accepted_during_a_publication(tmp_path: Path, native_hook_force: Path) -> None:
    publisher = NativePolicySnapshotPublisher(store=GuardStore(tmp_path / "guard-home"))
    publisher._acked = True
    publisher.enable_direct_evidence_drain(True, native_consumer=True)
    snapshot = {"generation": 3, "policy_digest": "3" * 64}
    old, new = (17, "a" * 32), (17, "b" * 32)
    publisher._record_direct_evidence_consumer(old)
    publisher._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=old)
    entered, release = threading.Event(), threading.Event()
    written: list[bool] = []
    consumed: list[tuple[int, str] | None] = []

    def renew() -> None:
        with publisher._direct_evidence_publish_lock:
            entered.set()
            release.wait(timeout=10)
            publisher._record_direct_evidence_consumer(new)
            written.append(publisher._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=new))

    def stop(**_kwargs: object) -> bool:
        consumed.append(publisher.direct_evidence_consumer())
        return True

    thread = threading.Thread(target=renew)
    thread.start()
    try:
        assert entered.wait(timeout=1)
        assert not publisher.quiesce_direct_evidence(stop, deadline_monotonic=time.monotonic())
        assert not consumed
        assert not publisher._direct_lane_ack_path().exists()
        release.set()
        assert publisher.quiesce_direct_evidence(stop, deadline_monotonic=time.monotonic() + 1)
        assert written == [False]
        assert consumed == [new]
        assert not publisher._direct_lane_ack_path().exists()
    finally:
        release.set()
        thread.join(timeout=1)
        publisher.close()


def test_lost_publication_can_bind_only_one_live_generation(tmp_path: Path) -> None:
    publisher = NativePolicySnapshotPublisherInputs()
    publisher.guard_home = tmp_path
    publisher._last_runtime_status = SimpleNamespace(identity=SimpleNamespace(sha256="a" * 64))
    runtime = tmp_path / "native-runtime"
    own = runtime / f"resident-v3-{'a' * 16}"
    foreign = runtime / f"resident-v3-{'b' * 16}"
    own.mkdir(parents=True)
    foreign.mkdir()
    (foreign / "generation-99.json").touch()
    assert publisher._live_resident_generation() is None
    (own / "generation-17.json").touch()
    assert publisher._live_resident_generation() == 17
    (own / "generation-18.json").touch()
    assert publisher._live_resident_generation() is None


def test_consumer_publication_yields_the_existing_workspace_readiness_proof(tmp_path: Path, clock: list[int]) -> None:
    publisher = _Publisher(tmp_path, 3)
    digest = "3" * 64
    lease = publisher._new_workspace_readiness_lease()
    assert lease is not None
    try:
        lease.confirm(lease.publication)
        publisher.enable_direct_evidence_drain(True, native_consumer=True)
        assert publisher._publish_direct_lane_ack(
            {"generation": 3, "policy_digest": digest},
            evidence_drain=True,
            readiness_lease=lease,
            consumer=(17, lease.publication),
        )
        assert publisher._workspace_readiness_publication((3, digest)) == lease.publication
        assert publisher._workspace_readiness_publication((4, digest)) is None
        publisher.enable_direct_evidence_drain(True)
        assert publisher.direct_evidence_bound()
        assert publisher._workspace_readiness_publication((3, digest)) is None
    finally:
        lease.close()


def test_writerless_daemon_keeps_the_legacy_evidence_binding(tmp_path: Path, clock: list[int]) -> None:
    publisher = _Publisher(tmp_path, 3)
    publisher.enable_direct_evidence_drain(True)
    assert publisher.direct_evidence_bound()
    assert not publisher.native_evidence_consumer_enabled()
    snapshot = {"generation": 3, "policy_digest": "3" * 64}
    assert not publisher._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=(17, "a" * 32))
    publisher._publish_direct_lane_ack(snapshot, evidence_drain=True)
    assert publisher.direct_evidence_consumer() is None
    assert "evidence_consumer" not in _ack(publisher)
    publisher.enable_direct_evidence_drain(False)


def test_writerless_daemon_binds_a_self_recovering_resident(tmp_path: Path, clock: list[int]) -> None:
    publisher = _Publisher(tmp_path, 3)
    features = ("hook-direct-evidence-scheduled-recovery-v1", "hook-direct-evidence-shutdown-recovery-v1")
    snapshot = {"generation": 3, "policy_digest": "3" * 64}
    consumer = (17, "a" * 32)
    publisher.enable_direct_evidence_drain(True)
    assert not publisher.native_evidence_consumer_enabled(features[:1])
    assert publisher.native_evidence_consumer_enabled(features)
    publisher._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=consumer, runtime_features=features)
    assert _ack(publisher)["evidence_consumer"] == consumer[1]
    publisher.enable_direct_evidence_drain(False)
    publisher._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=consumer, runtime_features=features)
    assert not publisher._direct_lane_ack_path().exists()


@pytest.mark.parametrize(
    "readiness,consumer,lost_reply,lane_omitted",
    [
        (False, False, False, False),
        (False, True, False, False),
        (True, False, False, False),
        (True, True, False, False),
        (True, True, True, False),
        (True, True, False, True),
    ],
)
def test_evidence_consumer_requires_selected_compiler_capability_and_publication_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    readiness: bool,
    consumer: bool,
    lost_reply: bool,
    lane_omitted: bool,
) -> None:
    from codex_plugin_scanner.guard import native_policy_snapshot_publisher_transport as transport

    publication = "a" * 32
    features = frozenset(
        name
        for name, supported in ((WORKSPACE_READINESS_LEASE_FEATURE, readiness), (EVIDENCE_CONSUMER_FEATURE, consumer))
        if supported
    )
    if consumer and not readiness:
        from codex_plugin_scanner.guard.resident_evidence_drain import WINDOWS_EVIDENCE_CONSUMER_FEATURE

        # A Windows-only compiler cannot attest a Unix publication, even
        # after its unsupported lease field has been stripped.
        features = features | {WINDOWS_EVIDENCE_CONSUMER_FEATURE}
    consumer_expected = consumer and readiness
    readiness_receipts: list[object] = []
    consumer_receipts: list[object] = []
    attempts: list[tuple[str | None, int | None]] = []
    monkeypatch.setattr(transport, "native_policy_snapshot_publish_request_v3", lambda **_kwargs: {})

    def publish(
        make_head,
        relay,
        *,
        business,
        readiness_receipt,
        windows_evidence_receipt,
        renewal_receipt,
        observation_receipt,
        request_retry_timing,
        request_resident_recovery,
    ):
        assert not business
        assert not request_retry_timing
        assert not request_resident_recovery
        head, _ = make_head(features)
        binding = json.loads(head.splitlines()[0])["direct_lane"]
        assert ("workspace_readiness_lease" in binding) is readiness
        assert ("evidence_consumer" in binding) is consumer_expected
        request = {} if lane_omitted else {"direct_lane": binding}
        active_consumer = consumer_expected and not lane_omitted
        relay(json.dumps({"request": request}).encode(), 10, 17 if active_consumer else None)
        if lost_reply:
            raise transport.NativePolicySnapshotError("native_policy_snapshot_deadline_exceeded")
        readiness_receipt(publication if readiness and not lane_omitted else None)
        windows_evidence_receipt(None)
        return {}, 17

    def client(**_values: object) -> None:
        assert attempts == ([(publication, 17)] if consumer_expected and not lane_omitted else [(None, None)])

    monkeypatch.setattr(transport, "_run_publish", publish)

    def publish_snapshot() -> tuple[dict[str, object], int]:
        return transport._publish_snapshot_v3(
            publisher=SimpleNamespace(guard_home=tmp_path, _wall_clock=lambda: 1.0),
            identity=SimpleNamespace(sha256="b" * 64, path=tmp_path / "runtime"),
            capabilities=SimpleNamespace(rule_digest="c" * 64),
            config={},
            command_extensions={},
            master_key=b"",
            client=client,
            renew_after_generation=None,
            direct_lane={
                "workspace_readiness_lease": {"publication": publication, "device": 4, "inode": 2},
                "evidence_consumer": publication,
            },
            readiness_receipt=readiness_receipts.append,
            consumer_receipt=consumer_receipts.append,
            consumer_attempt=lambda nonce, generation: attempts.append((nonce, generation)),
        )

    if lost_reply:
        with pytest.raises(transport.NativePolicySnapshotError, match="deadline_exceeded"):
            publish_snapshot()
        assert not readiness_receipts
        assert not consumer_receipts
    else:
        publish_snapshot()
        assert readiness_receipts == [publication if readiness and not lane_omitted else None]
        assert consumer_receipts == ([publication] if consumer_expected and not lane_omitted else [])


@pytest.mark.parametrize("windows_supported", [False, True])
@pytest.mark.parametrize("lost_reply", [False, True])
def test_windows_consumer_uses_its_own_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, windows_supported: bool, lost_reply: bool
) -> None:
    from codex_plugin_scanner.guard import native_policy_snapshot_publisher_transport as transport
    from codex_plugin_scanner.guard.resident_evidence_drain import WINDOWS_EVIDENCE_CONSUMER_FEATURE

    publication = "a" * 32
    features = {EVIDENCE_CONSUMER_FEATURE}
    if windows_supported:
        features.add(WINDOWS_EVIDENCE_CONSUMER_FEATURE)
    consumer_receipts: list[object] = []
    attempts: list[tuple[str | None, int | None]] = []
    monkeypatch.setattr(transport, "native_policy_snapshot_publish_request_v3", lambda **_kwargs: {})

    def publish(
        make_head,
        relay,
        *,
        business,
        readiness_receipt,
        windows_evidence_receipt,
        renewal_receipt,
        observation_receipt,
        request_retry_timing,
        request_resident_recovery,
    ):
        assert not business
        assert not request_retry_timing
        assert not request_resident_recovery
        head, _ = make_head(features)
        binding = json.loads(head.splitlines()[0])["direct_lane"]
        assert "workspace_readiness_lease" not in binding
        assert ("evidence_consumer" in binding) is windows_supported
        relay(json.dumps({"request": {"direct_lane": binding}}).encode(), 10)
        if lost_reply:
            raise transport.NativePolicySnapshotError("native_policy_snapshot_deadline_exceeded")
        readiness_receipt("b" * 32)
        windows_evidence_receipt(publication)
        return {}, 17

    monkeypatch.setattr(transport, "_run_publish", publish)

    def publish_snapshot() -> tuple[dict[str, object], int]:
        return transport._publish_snapshot_v3(
            publisher=SimpleNamespace(guard_home=tmp_path, _wall_clock=lambda: 1.0),
            identity=SimpleNamespace(sha256="b" * 64, path=tmp_path / "runtime"),
            capabilities=SimpleNamespace(rule_digest="c" * 64),
            config={},
            command_extensions={},
            master_key=b"",
            client=lambda **_values: None,
            renew_after_generation=None,
            direct_lane={"evidence_consumer": publication},
            consumer_receipt=consumer_receipts.append,
            consumer_attempt=lambda nonce, generation: attempts.append((nonce, generation)),
        )

    if lost_reply:
        with pytest.raises(transport.NativePolicySnapshotError, match="deadline_exceeded"):
            publish_snapshot()
    else:
        publish_snapshot()
    assert attempts == [(publication if windows_supported else None, None)]
    assert consumer_receipts == ([publication] if windows_supported and not lost_reply else [])


def test_windows_evidence_withdrawal_uses_the_unconfirmed_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as lane

    recorded: list[tuple[str, str | None, float]] = []

    def withdraw(_home, _path, _target, *, publication, previous_publication, deadline_monotonic):
        recorded.append((publication, previous_publication, deadline_monotonic))

    publisher = _Publisher(tmp_path, 3)
    publisher._record_direct_evidence_consumer((17, "a" * 32))
    publisher._record_direct_evidence_consumer_attempt("b" * 32, resident_generation=17)
    monkeypatch.setattr(lane, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(lane, "WindowsAckPublication", lambda: SimpleNamespace(withdraw=withdraw))
    deadline = time.monotonic() + 1
    assert publisher._quiesce_windows_evidence_ack(deadline_monotonic=deadline)
    assert recorded == [("b" * 32, "a" * 32, deadline)]


def test_windows_evidence_shutdown_respects_the_ack_lock_deadline(tmp_path: Path) -> None:
    import time

    from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane as lane

    publisher = _Publisher(tmp_path, 3)
    publisher.enable_direct_evidence_drain(True, native_consumer=True)
    with lane._ACK_LOCK:
        assert not publisher._quiesce_windows_evidence_ack(deadline_monotonic=time.monotonic())
    assert publisher.direct_evidence_bound()
    assert publisher._quiesce_windows_evidence_ack(deadline_monotonic=time.monotonic() + 1)
    assert not publisher.direct_evidence_bound()


def test_windows_evidence_shutdown_retries_before_stopping_after_withdrawal_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import native_policy_snapshot_publisher as publisher_module

    publisher = NativePolicySnapshotPublisher(store=GuardStore(tmp_path / "guard-home"))
    publisher.enable_direct_evidence_drain(True, native_consumer=True)
    publication = "a" * 32
    publisher._record_direct_evidence_consumer((17, publication))
    attempts: list[str] = []
    stopped: list[bool] = []

    def withdraw(_home, _path, _target, *, publication, previous_publication, deadline_monotonic):
        attempts.append(publication)
        if len(attempts) == 1:
            raise RuntimeError("fixture resident refused withdrawal")

    def stop(**_kwargs: object) -> bool:
        stopped.append(True)
        return True

    ack = SimpleNamespace(withdraw=withdraw)
    monkeypatch.setattr(publisher, "_windows_ack", ack)
    monkeypatch.setattr(direct_lane, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(publisher_module, "os", SimpleNamespace(name="nt"))

    assert not publisher.quiesce_direct_evidence(stop, deadline_monotonic=time.monotonic() + 1)
    assert not stopped
    assert publisher._windows_ack is ack
    assert publisher.quiesce_direct_evidence(stop, deadline_monotonic=time.monotonic() + 1)
    assert attempts == [publication, publication]
    assert stopped == [True]


def test_readiness_lease_requires_its_own_receipt_and_revokes_if_the_file_remains(
    tmp_path: Path, clock: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl

    first, second = _Publisher(tmp_path, 3), _Publisher(tmp_path, 3)
    snapshot = {"generation": 3, "policy_digest": "3" * 64}
    target = (3, snapshot["policy_digest"])
    first_lease, second_lease = first._new_workspace_readiness_lease(), second._new_workspace_readiness_lease()
    assert first_lease is not None and second_lease is not None
    assert first_lease.publication != second_lease.publication
    try:
        first_lease.confirm(second_lease.publication)
        assert not first._publish_direct_lane_ack(snapshot, readiness_lease=first_lease)
        assert first._workspace_readiness_publication(target) is None
        first_lease.confirm(first_lease.publication)
        second_lease.confirm(second_lease.publication)
        assert first._publish_direct_lane_ack(snapshot, readiness_lease=first_lease)
        assert second._publish_direct_lane_ack(snapshot, readiness_lease=second_lease)

        ack_path = first._direct_lane_ack_path()
        stale_path = ack_path.parent / f".workspace-readiness-{first_lease.publication}.live"
        live_path = ack_path.parent / f".workspace-readiness-{second_lease.publication}.live"
        with monkeypatch.context() as patch:
            from codex_plugin_scanner.guard import native_policy_snapshot_direct_lane_owner

            patch.setattr(direct_lane, "retire_posix_ack_natively", lambda *args, **kwargs: False)
            patch.setattr(native_policy_snapshot_direct_lane_owner, "_posix_ack_request", lambda *args, **kwargs: None)
            first._close_direct_lane_ack()
        assert first._workspace_readiness_publication(target) is None
        assert second._workspace_readiness_publication(target) == second_lease.publication
        assert _ack(second)["generation"] == 3
        with stale_path.open("rb") as stale, live_path.open("rb") as live:
            fcntl.flock(stale, fcntl.LOCK_SH | fcntl.LOCK_NB)
            with pytest.raises(BlockingIOError):
                fcntl.flock(live, fcntl.LOCK_SH | fcntl.LOCK_NB)
            second._withdraw_abandoned_direct_lane_ack()
            assert not stale_path.exists()
            assert live_path.exists()
    finally:
        first._close_direct_lane_ack()
        second._close_direct_lane_ack()
        first_lease.close()
        second_lease.close()


def test_superseded_publisher_leaves_the_newer_ack_alone(tmp_path: Path, clock: list[int]) -> None:
    # Two daemon processes publish for one Guard home; the resident binds the newer one.
    stale = _Publisher(tmp_path, 3)
    current = _Publisher(tmp_path, 5)

    clock[0] += DIRECT_LANE_ACK_LEASE_MS
    stale._renew_direct_lane_ack()
    assert _ack(stale)["generation"] == 5

    current._renew_direct_lane_ack()
    assert _ack(current)["generation"] == 5
    assert _ack(current)["lease_expires_at_ms"] == clock[0] + DIRECT_LANE_ACK_LEASE_MS


def test_a_newer_generation_never_acknowledged_keeps_the_lease(tmp_path: Path, clock: list[int]) -> None:
    # Another publisher built generation 5 and exited before the resident acknowledged it.
    live = _Publisher(tmp_path, 3)
    (tmp_path / "native-policy-snapshot-generation-v3.json").write_text(json.dumps({"generation": 5}))

    clock[0] += DIRECT_LANE_ACK_LEASE_MS
    live._renew_direct_lane_ack()
    assert _ack(live)["generation"] == 3
    assert _ack(live)["lease_expires_at_ms"] == clock[0] + DIRECT_LANE_ACK_LEASE_MS


def test_a_missing_ack_is_rewritten_by_its_owner(tmp_path: Path, clock: list[int]) -> None:
    live = _Publisher(tmp_path, 3)
    live._direct_lane_ack_path().unlink()

    clock[0] += DIRECT_LANE_ACK_LEASE_MS
    live._renew_direct_lane_ack()
    assert _ack(live)["generation"] == 3


def test_an_ack_removed_by_another_publisher_is_rewritten_before_the_lease_runs_down(
    tmp_path: Path, clock: list[int]
) -> None:
    # A one-shot hook's publisher shares the ACK path and removes it on exit.
    live = _Publisher(tmp_path, 3)
    expires = _ack(live)["lease_expires_at_ms"]
    live._direct_lane_ack_path().unlink()

    clock[0] += 100
    live._renew_direct_lane_ack()
    assert _ack(live)["generation"] == 3

    # A present ACK with lease to spare is left as it is.
    live._renew_direct_lane_ack()
    assert _ack(live)["lease_expires_at_ms"] == clock[0] + DIRECT_LANE_ACK_LEASE_MS
    assert _ack(live)["lease_expires_at_ms"] != expires


def test_restoring_a_removed_ack_never_replaces_one_a_newer_publisher_wrote(tmp_path: Path, clock: list[int]) -> None:
    # Publishers in other processes share the ACK. One holds the file lock
    # while it writes generation 5; the older publisher restoring its removed
    # ACK must wait for it and then leave the newer ACK alone.
    import fcntl
    import threading

    stale = _Publisher(tmp_path, 3)
    path = stale._direct_lane_ack_path()
    path.unlink()
    lock = os.open(path.with_name(f".{path.name}.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        clock[0] += 100
        restore = threading.Thread(target=stale._renew_direct_lane_ack)
        restore.start()
        restore.join(0.2)
        assert restore.is_alive()
        newer = {
            "schema": direct_lane.DIRECT_LANE_ACK_SCHEMA,
            "generation": 5,
            "policy_digest": "5" * 64,
            "lease_expires_at_ms": clock[0] + DIRECT_LANE_ACK_LEASE_MS,
        }
        path.write_text(json.dumps(newer))
    finally:
        os.close(lock)
    restore.join(5)
    assert not restore.is_alive()
    assert _ack(stale)["generation"] == 5


def test_a_new_publisher_withdraws_an_ack_only_once_its_writer_process_exits(
    tmp_path: Path, native_hook_force: Path
) -> None:
    # The kernel releases the writer's liveness lock when its process ends.
    import subprocess
    import sys

    (tmp_path / "native-runtime").mkdir(mode=0o700)
    writer = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys, time; from pathlib import Path\n"
            "from codex_plugin_scanner.guard.native_policy_snapshot_direct_lane import "
            "NativePolicySnapshotDirectLaneAck as Ack\n"
            "p = Ack(); p.guard_home = Path(sys.argv[1]); p._acked = True\n"
            "p._publish_direct_lane_ack({'generation': 7, 'policy_digest': '7' * 64})\n"
            "print('ready', flush=True); sys.stdin.read()\n",
            str(tmp_path),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert writer.stdout is not None
        assert writer.stdout.readline().strip() == "ready"
        ack = tmp_path / "native-runtime" / "direct-lane" / "ack.json"

        peer = NativePolicySnapshotDirectLaneAck()
        peer.guard_home = tmp_path
        peer._withdraw_abandoned_direct_lane_ack()
        assert json.loads(ack.read_bytes())["generation"] == 7
    finally:
        writer.kill()
        writer.wait(5)

    peer._withdraw_abandoned_direct_lane_ack()
    assert not ack.exists()


def test_a_live_superseded_publisher_does_not_keep_a_dead_writers_ack(tmp_path: Path, clock: list[int]) -> None:
    # Publisher A wrote generation 3 and is still alive. B wrote generation 5
    # over it and then exited, leaving its ACK behind.
    stale = _Publisher(tmp_path, 3)
    gone = _Publisher(tmp_path, 5)
    ack = gone._direct_lane_ack_path()
    gone._release_direct_lane_liveness()
    assert _ack(stale)["generation"] == 5

    peer = NativePolicySnapshotDirectLaneAck()
    peer.guard_home = tmp_path
    peer._withdraw_abandoned_direct_lane_ack()
    assert not ack.exists()
    # The dead writer's lock file is pruned; the live publisher's stays.
    assert sorted(entry.name for entry in ack.parent.iterdir()) == sorted([f".{ack.name}.lock", f".{ack.name}.3.live"])


def test_a_live_writer_keeps_its_ack_after_moving_to_a_new_generation(tmp_path: Path, clock: list[int]) -> None:
    live = _Publisher(tmp_path, 3)
    live._publish_direct_lane_ack({"generation": 4, "policy_digest": "4" * 64})
    ack = live._direct_lane_ack_path()

    peer = NativePolicySnapshotDirectLaneAck()
    peer.guard_home = tmp_path
    peer._withdraw_abandoned_direct_lane_ack()
    assert _ack(live)["generation"] == 4
    assert sorted(entry.name for entry in ack.parent.iterdir()) == sorted(
        [ack.name, f".{ack.name}.lock", f".{ack.name}.4.live"]
    )


def test_abandoned_ack_prune_requires_native_authority(
    tmp_path: Path, clock: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    gone = _Publisher(tmp_path, 5)
    ack = gone._direct_lane_ack_path()
    gone._release_direct_lane_liveness()
    dispatched = True

    def request(feature, command, payload, *, on_dispatch, **options):
        assert feature == "native-posix-hook-ack-v1"
        assert command == "posix-hook-ack"
        assert payload["guard_home"] == str(tmp_path.resolve())
        if dispatched:
            on_dispatch()
        return None

    with monkeypatch.context() as patch:
        patch.setattr(runtime_request, "runtime_answer", request)
        gone._withdraw_abandoned_direct_lane_ack()
        assert ack.exists()

        dispatched = False
        gone._withdraw_abandoned_direct_lane_ack()
        assert ack.exists()
    gone._withdraw_abandoned_direct_lane_ack()
    assert not ack.exists()


@pytest.mark.parametrize("with_consumer", [False, True])
def test_unconfirmed_native_consumer_withdrawal_keeps_ownership(
    tmp_path: Path, clock: list[int], monkeypatch: pytest.MonkeyPatch, with_consumer: bool
) -> None:
    publisher = _Publisher(tmp_path, 5)
    snapshot = {"generation": 5, "policy_digest": "5" * 64}
    if with_consumer:
        consumer = (17, "a" * 32)
        publisher.enable_direct_evidence_drain(True, native_consumer=True)
        publisher._publish_direct_lane_ack(snapshot, evidence_drain=True, consumer=consumer)
        target = (5, snapshot["policy_digest"], consumer[1])
    else:
        target = (5, snapshot["policy_digest"])
    ack = publisher._direct_lane_ack_path()
    liveness = publisher._direct_lane_liveness_fd
    calls = []

    def retire(guard_home, *, target, deadline):
        calls.append((guard_home, target))
        if len(calls) == 1:
            return False
        ack.unlink()
        return True

    monkeypatch.setattr(direct_lane, "retire_posix_ack_natively", retire)
    assert not publisher._unlink_direct_lane_ack()
    assert publisher._direct_lane_written_target == target
    assert publisher._direct_lane_liveness_fd == liveness
    assert ack.exists()
    assert publisher._unlink_direct_lane_ack()
    assert publisher._direct_lane_written_target is None
    assert publisher._direct_lane_liveness_fd is None
    assert not ack.exists()
    assert calls == [(tmp_path, target), (tmp_path, target)]


def test_native_ack_renewal_uses_confirmed_expiry_without_replay(
    tmp_path: Path, clock: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    publisher = _Publisher(tmp_path, 5)
    target = (5, "5" * 64)
    ack = publisher._direct_lane_ack_path()
    previous = ack.read_bytes()
    clock[0] += DIRECT_LANE_ACK_LEASE_MS
    expiry = clock[0] + DIRECT_LANE_ACK_LEASE_MS
    answer: dict[str, object] = {}

    def renew(guard_home: Path, current: tuple[object, ...], *, renew: bool, prepare) -> dict[str, object]:
        assert (guard_home, current) == (tmp_path, target)
        assert renew
        prepare()
        return answer

    monkeypatch.setattr(direct_lane, "write_posix_ack_natively", renew)
    publisher._renew_direct_lane_ack()
    assert publisher._direct_lane_lease_expires_at_ms == 0
    assert publisher._direct_lane_written_target == target
    assert ack.read_bytes() == previous
    answer.update(outcome="written", lease_expires_at_ms=expiry)
    publisher._renew_direct_lane_ack()
    assert publisher._direct_lane_lease_expires_at_ms == expiry


def test_native_ack_publication_holds_generation_before_dispatch(
    tmp_path: Path, clock: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl

    expiry = clock[0] + DIRECT_LANE_ACK_LEASE_MS

    def request(feature, command, payload, *, on_dispatch, **kwargs):
        assert (feature, command) == ("native-posix-hook-ack-v1", "posix-hook-ack")
        assert payload()["action"] == "publish"
        root = tmp_path / "native-runtime" / direct_lane.DIRECT_LANE_ACK_DIRECTORY
        with (root / ".ack.json.5.live").open("rb") as lock, pytest.raises(BlockingIOError):
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert not (root / direct_lane.DIRECT_LANE_ACK_FILE_NAME).exists()
        on_dispatch()
        return {"outcome": "written", "lease_expires_at_ms": expiry}

    monkeypatch.setattr(runtime_request, "runtime_answer", request)
    monkeypatch.setattr(direct_lane, "write_posix_ack_natively", write_posix_ack_natively)
    publisher = _Publisher(tmp_path, 5)
    assert publisher._direct_lane_written_target == (5, "5" * 64)
    assert publisher._direct_lane_lease_expires_at_ms == expiry
    assert not publisher._direct_lane_ack_path().exists()


def test_cancelled_readiness_does_not_issue_a_lease(tmp_path: Path, native_hook_force: Path) -> None:
    from codex_plugin_scanner.guard.native_process_stop_scope import native_process_stop_scope

    cancelled = threading.Event()
    cancelled.set()
    path = tmp_path / "native-runtime" / direct_lane.DIRECT_LANE_ACK_DIRECTORY / direct_lane.DIRECT_LANE_ACK_FILE_NAME
    with native_process_stop_scope(cancelled):
        assert stage_workspace_readiness(path) is None
    assert not (tmp_path / "native-runtime").exists()


def test_native_leases_survive_the_issuing_process(tmp_path: Path, native_hook_force: Path) -> None:
    import fcntl

    (tmp_path / "native-runtime").mkdir(mode=0o700)
    descriptor = hold_native_liveness(tmp_path, 9)
    assert descriptor is not None
    root = tmp_path / "native-runtime" / direct_lane.DIRECT_LANE_ACK_DIRECTORY
    try:
        with (root / ".ack.json.9.live").open("rb") as generation:
            with pytest.raises(BlockingIOError):
                fcntl.flock(generation, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert not os.get_inheritable(descriptor)
            os.close(descriptor)
            descriptor = None
            fcntl.flock(generation, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        if descriptor is not None:
            os.close(descriptor)

    lease = stage_workspace_readiness(root / direct_lane.DIRECT_LANE_ACK_FILE_NAME)
    assert lease is not None
    path = root / f".workspace-readiness-{lease.publication}.live"
    try:
        with path.open("rb") as readiness, pytest.raises(BlockingIOError):
            fcntl.flock(readiness, fcntl.LOCK_SH | fcntl.LOCK_NB)
    finally:
        lease.close()
    assert not path.exists()

    replaced = stage_workspace_readiness(root / direct_lane.DIRECT_LANE_ACK_FILE_NAME)
    assert replaced is not None
    path = root / f".workspace-readiness-{replaced.publication}.live"
    try:
        path.rename(root / "original")
        path.write_bytes(b"replacement")
    finally:
        replaced.close()
    assert path.read_bytes() == b"replacement"
