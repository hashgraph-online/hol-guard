from pathlib import Path
from types import SimpleNamespace

from codex_plugin_scanner.guard.hook_review import hook_worker_readiness as readiness


def test_native_admission_posture_is_transported_to_rust(monkeypatch, tmp_path: Path) -> None:
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_runtime_status=lambda: object())
    requests: list[dict[str, object]] = []
    call_options: dict[str, object] = {}

    def resident_request(**kwargs: object) -> dict[str, object]:
        call_options.update(kwargs)
        request = kwargs["request"]
        assert isinstance(request, dict)
        requests.append(request)
        return {
            "schema": "guard-hook-policy-admission-result.v1",
            "result": {
                "request_id": request["request_id"],
                "wait_for_ack": False,
            },
        }

    monkeypatch.setattr(readiness, "_resident_request", resident_request)

    assert (
        readiness._native_wait_for_ack(publisher, "native_client_timed_out", 4, readiness.time.monotonic() + 1.0)
        is False
    )
    assert requests[0]["schema"] == "guard-hook-policy-admission-request.v1"
    assert requests[0]["last_error"] == "native_client_timed_out"
    assert requests[0]["resident_failure_streak"] == 4
    assert call_options["diagnostic"] is True
    assert 0 < call_options["timeout_seconds"] <= 0.1


def test_missing_resident_admission_uses_standalone_rust_posture(tmp_path: Path, monkeypatch) -> None:
    publisher = SimpleNamespace(guard_home=tmp_path / "guard-home", current_runtime_status=lambda: object())
    monkeypatch.setattr(readiness, "_resident_request", lambda **_kwargs: None)
    monkeypatch.setattr(
        readiness,
        "runtime_answer",
        lambda _feature, _command, request, **_kwargs: {
            "result": {"request_id": request["request_id"], "wait_for_ack": False}
        },
    )

    assert (
        readiness._native_wait_for_ack(publisher, "native_client_timed_out", 1, readiness.time.monotonic() + 1.0)
        is False
    )


def test_expired_resident_probe_still_uses_bounded_standalone_posture(monkeypatch, tmp_path: Path) -> None:
    publisher = type("Publisher", (), {"guard_home": tmp_path / "guard-home"})()
    clock = type("Clock", (), {"now": 0.0})()
    standalone_deadlines: list[float] = []

    def monotonic() -> float:
        return clock.now

    def status(*, deadline_monotonic: float) -> object:
        assert deadline_monotonic == 0.05
        clock.now = 0.06
        return object()

    def resident_request(**_kwargs: object) -> dict[str, object]:
        raise AssertionError("resident request exceeded its sub-deadline")

    def runtime_answer(_feature: str, _command: str, request: dict[str, object], **kwargs: object) -> dict[str, object]:
        standalone_deadlines.append(float(kwargs["deadline"]))
        return {"result": {"request_id": request["request_id"], "wait_for_ack": False}}

    monkeypatch.setattr(readiness.time, "monotonic", monotonic)
    monkeypatch.setattr(readiness, "native_runtime_status", status)
    monkeypatch.setattr(readiness, "_resident_request", resident_request)
    monkeypatch.setattr(readiness, "runtime_answer", runtime_answer)

    assert readiness._native_wait_for_ack(publisher, "native_client_timed_out", 1, 0.1) is False
    assert standalone_deadlines == [0.1]


def test_wait_loop_honors_rust_fail_fast_posture_before_first_ack(monkeypatch) -> None:
    class Publisher:
        closed = False
        last_error = "native_policy_snapshot_ack_mismatch"

        def __init__(self) -> None:
            self.waits = 0
            self.nudges = 0

        def nudge_retry(self) -> bool:
            self.nudges += 1
            return True

        def wait_until_ready(self, _deadline: float) -> bool:
            self.waits += 1
            return False

        def resident_failure_streak(self) -> int:
            return 0

        def current_runtime_status(self) -> None:
            return None

    publisher = Publisher()
    calls: list[object] = []

    def native_wait(*args: object) -> bool:
        calls.append(args)
        return False

    monkeypatch.setattr(readiness, "_native_wait_for_ack", native_wait)

    readiness._wait_nudging_publisher(
        publisher,
        publisher.wait_until_ready,
        readiness.time.monotonic() + 1.0,
        workspace=None,
        pending=False,
    )

    assert publisher.nudges == publisher.waits == 1
    assert len(calls) == 1


def test_undecidable_initial_timeout_does_not_recreate_python_wait_policy(monkeypatch) -> None:
    class Publisher:
        _publish_native_policy = True
        last_error = "native_client_timed_out"
        guard_home = Path("guard-home")

        def __init__(self) -> None:
            self.waits = 0
            self.nudges = 0

        def start(self) -> None:
            return

        def register_workspace(self, *_args: object, **_kwargs: object) -> bool:
            return False

        def current_snapshot_binding(self) -> None:
            return None

        def current_snapshot(self) -> None:
            return None

        def resident_failure_streak(self) -> int:
            return 0

        def nudge_retry(self) -> bool:
            self.nudges += 1
            return True

        def wait_until_ready(self, *_args: object, **_kwargs: object) -> bool:
            self.waits += 1
            return False

    publisher = Publisher()
    worker = type(
        "Worker",
        (),
        {
            "_publish_native_policy": True,
            "policy_snapshot_publisher": publisher,
            "store": None,
        },
    )()
    monkeypatch.setattr(readiness, "_native_wait_for_ack", lambda *_args: None)

    readiness.prepare_workspace_policy(
        worker,
        None,
        deadline=readiness.time.monotonic() + 1.0,
        now=readiness.time.monotonic(),
    )

    assert publisher.waits == 0
    assert publisher.nudges == 1
