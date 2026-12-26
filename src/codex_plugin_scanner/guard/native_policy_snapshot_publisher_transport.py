"""Relay the native publisher's resident pushes for the publisher barrier.

The runtime's ``policy-snapshot-publish`` command materializes the snapshot,
encodes each push, checks the resident's answer and renews the generation
once when asked. This module composes its request and carries each push over
the publisher's resident stream; it makes none of those decisions.
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any, cast

from .mdm.runtime_request import runtime_answer
from .native_policy_snapshot_codec import _canonical_json_bytes_v3, _strict_json_loads_v3, _valid_digest_v3
from .native_policy_snapshot_constants import (
    _PUBLISH_STARTUP_TIMEOUT_SECONDS,
    _PUBLISH_TIMEOUT_SECONDS,
    POLICY_SNAPSHOT_MAX_BYTES,
    POSTURE_RETIREMENT_FEATURE,
    NativePolicySnapshotError,
)
from .native_policy_snapshot_direct_lane import DIRECT_LANE_OBSERVATIONS_FEATURE
from .native_policy_snapshot_direct_lane_hook_state import (
    DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE,
    legacy_hook_state_from_observations,
)
from .native_policy_snapshot_direct_lane_owner import (
    WINDOWS_WORKSPACE_READINESS_LEASE_FEATURE,
    WORKSPACE_READINESS_LEASE_FEATURE,
)
from .native_policy_snapshot_generation import _clear_request_key, native_policy_snapshot_publish_request_v3
from .native_policy_snapshot_policy import materialize_scope_request
from .native_policy_snapshot_resident_recovery import ResidentRecoveryPlan
from .resident_evidence_drain import EVIDENCE_CONSUMER_FEATURE, WINDOWS_EVIDENCE_CONSUMER_FEATURE

_PUBLISH_FEATURE = "native-policy-snapshot-publish-v1"
_PACKAGED_PROGRAM_BINDING_FEATURE = "native-policy-snapshot-packaged-program-v1"
_RESIDENT_OBSERVATION_FEATURE = "native-policy-snapshot-resident-observation-v1"
_RETRY_TIMING_FEATURE = "native-policy-snapshot-retry-timing-v1"
_RESIDENT_RECOVERY_FEATURE = "native-policy-snapshot-resident-recovery-v1"
_PUBLISH_SCHEMA = "guard-native-policy-publish.v1"
# The build, a push, a renewal build and its push, plus process start-up.
_PUBLISH_PROCESS_MARGIN_SECONDS = 2.0
_STOP_POLL_SECONDS = 0.05
# A push envelope rides inside a JSON string, where escaping can grow each
# byte to six (`\u00XX`).
_RELAY_LINE_LIMIT = 6 * POLICY_SNAPSHOT_MAX_BYTES + 64


def plan_publication_renewal(
    snapshot: Mapping[str, object], *, observed_at_ms: int, stop_event: threading.Event
) -> int | None:
    """Read a renewal receipt when the selected publisher omitted it."""
    expires = snapshot.get("expires_at_ms")
    if type(expires) is not int:
        return None
    try:
        answer = runtime_answer(
            "native-policy-snapshot-publication-renewal-v1",
            "policy-snapshot-publication-renewal",
            {
                "expires_at_ms": expires,
                "observed_at_ms": observed_at_ms,
                "generation": snapshot.get("generation"),
                "policy_digest": snapshot.get("policy_digest"),
            },
            output_limit=1_024,
            deadline=time.monotonic() + 0.25,
            stop_event=stop_event,
            allow_bundled_helper=True,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    due = answer.get("renewal_due_at_ms") if answer is not None else None
    return due if type(due) is int and 0 <= due <= expires else None


def _stamp_runtime_program_digest(
    command_extensions: Mapping[str, object],
    capabilities: Any,
) -> Mapping[str, object]:
    """Bind the program for an older publisher that cannot do it itself.

    Checked-in program metadata is validated before this copy. Catalog and
    trust digests do not rotate with crate sources, so they must still match
    the runtime. Only ``program_digest`` is overwritten, and only then.
    """

    program = getattr(capabilities, "program_digest", "")
    catalog = getattr(capabilities, "catalog_digest", "")
    trust = getattr(capabilities, "trust_digest", "")
    if not (_valid_digest_v3(program) and _valid_digest_v3(catalog) and _valid_digest_v3(trust)):
        return command_extensions
    if command_extensions.get("catalog_digest") != catalog or command_extensions.get("trust_digest") != trust:
        return command_extensions
    if command_extensions.get("program_digest") == program:
        return command_extensions
    stamped = dict(command_extensions)
    stamped["program_digest"] = program
    return stamped


def _publish_snapshot_v3(
    *,
    publisher: Any,
    identity: Any,
    capabilities: Any,
    config: Mapping[str, object],
    command_extensions: Mapping[str, object] | None,
    master_key: bytes,
    client: Callable[..., bytes | None],
    renew_after_generation: int | None,
    posture_authority: Mapping[str, object] | None = None,
    business_policy: Mapping[str, object] | None = None,
    direct_lane: Mapping[str, object] | None = None,
    readiness_receipt: Callable[[object], None] | None = None,
    consumer_receipt: Callable[[object], None] | None = None,
    consumer_attempt: Callable[[str | None, int | None], None] | None = None,
    renewal_receipt: Callable[[int], None] | None = None,
    observation_receipt: Callable[[object], None] | None = None,
    retry_timing: tuple[int, float] | None = None,
    resident_recovery: tuple[int, int] | None = None,
) -> tuple[dict[str, object], int]:
    """Have the native publisher materialize, push and authenticate a snapshot."""

    from .native_runtime import _isolated_environment

    if business_policy is not None:
        from .native_policy_snapshot_business_bridge import capture_business_binding

        business_policy = capture_business_binding(business_policy)
    # A cold or replacement resident needs the Rust startup allowance. The
    # warm publication deadline cannot truncate startup and then consume the
    # restart circuit on otherwise valid policy pushes.
    publish_timeout = (
        _PUBLISH_STARTUP_TIMEOUT_SECONDS
        if (
            getattr(publisher, "_snapshot", None) is None
            or getattr(publisher, "_resident_startup_required", False)
            or renew_after_generation is not None
        )
        else _PUBLISH_TIMEOUT_SECONDS
    )
    # A business binding keeps one deadline for the build and the push;
    # otherwise the build gets a publication-sized budget and the push a
    # fresh window.
    started = time.monotonic()
    build_deadline = started + publish_timeout
    startup_deadline = started + _PUBLISH_STARTUP_TIMEOUT_SECONDS
    # Preparing the request can compile uncached policy before Rust can
    # determine whether the existing posture sidecar requires renewal.
    preparation_deadline = startup_deadline if posture_authority is not None else build_deadline
    request = native_policy_snapshot_publish_request_v3(
        config=config,
        guard_home=publisher.guard_home,
        runtime_identity=identity.sha256,
        rule_digest=capabilities.rule_digest,
        policy_integrity_key=master_key,
        issued_at_ms=int(publisher._wall_clock() * 1_000),
        deadline_monotonic=preparation_deadline,
        renew_after_generation=renew_after_generation,
        command_extensions=dict(command_extensions) if command_extensions is not None else None,
        business_policy=business_policy,
    )
    master_key = b""

    planned_consumer: str | None = None
    planned_windows_consumer = False
    sent_consumer: str | None = None
    normalize_lane = DIRECT_LANE_OBSERVATIONS_FEATURE in getattr(capabilities, "features", ())
    normalize_hook_state = normalize_lane and DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE in getattr(
        capabilities, "features", ()
    )

    def make_head(features: frozenset[str]) -> tuple[bytearray, float]:
        nonlocal planned_consumer, planned_windows_consumer
        publication_request = request
        # Count runtime selection and process startup against the shared
        # deadline: Rust starts the budget it is given only after launch.
        now = time.monotonic()
        build_budget_ms = int((build_deadline - now) * 1_000)
        startup_budget_ms = int((startup_deadline - now) * 1_000)
        available_budget_ms = startup_budget_ms if posture_authority is not None else build_budget_ms
        if available_budget_ms <= 0:
            raise NativePolicySnapshotError("native_policy_snapshot_deadline_exceeded")
        settings: dict[str, object] = {
            "schema": _PUBLISH_SCHEMA,
            "version": 1,
            "build_budget_ms": max(0, build_budget_ms),
            "publish_timeout_ms": int(publish_timeout * 1_000),
            "startup_timeout_ms": int(_PUBLISH_STARTUP_TIMEOUT_SECONDS * 1_000),
        }
        if _PACKAGED_PROGRAM_BINDING_FEATURE in features:
            settings["bind_packaged_program"] = True
        elif isinstance(extension_binding := request.get("command_extensions"), dict):
            publication_request = {
                **request,
                "command_extensions": _stamp_runtime_program_digest(extension_binding, capabilities),
            }
        if observation_receipt is not None and _RESIDENT_OBSERVATION_FEATURE in features:
            settings["observe_resident"] = True
        if retry_timing is not None and _RETRY_TIMING_FEATURE in features:
            retry: dict[str, object] = {"failure_count": retry_timing[0], "poll_seconds": retry_timing[1]}
            if resident_recovery is not None and _RESIDENT_RECOVERY_FEATURE in features:
                retry["resident_recovery"] = resident_recovery
            settings["retry_timing"] = retry
        if posture_authority is not None:
            if POSTURE_RETIREMENT_FEATURE not in features:
                raise NativePolicySnapshotError("native_policy_snapshot_runtime_unavailable")
            settings["posture_authority"] = {
                "postures": dict(posture_authority),
                "startup_build_budget_ms": startup_budget_ms,
            }
        if direct_lane is not None and (not normalize_lane or DIRECT_LANE_OBSERVATIONS_FEATURE in features):
            binding = dict(direct_lane)
            if normalize_hook_state and DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE not in features:
                # Helper selection has not started a native publication. Keep
                # the older wire contract with the previous projection.
                binding = legacy_hook_state_from_observations(binding)
            if WORKSPACE_READINESS_LEASE_FEATURE not in features:
                binding.pop("workspace_readiness_lease", None)
            if WINDOWS_WORKSPACE_READINESS_LEASE_FEATURE not in features:
                binding.pop("windows_workspace_readiness_lease", None)
            planned_windows_consumer = (
                WINDOWS_EVIDENCE_CONSUMER_FEATURE in features
                and "workspace_readiness_lease" not in direct_lane
                and "evidence_consumer" in binding
            )
            if EVIDENCE_CONSUMER_FEATURE not in features or (
                "workspace_readiness_lease" not in binding and not planned_windows_consumer
            ):
                binding.pop("evidence_consumer", None)
            publication = binding.get("evidence_consumer")
            planned_consumer = publication if isinstance(publication, str) else None
            settings["direct_lane"] = binding
            if normalize_lane:
                settings["normalize_direct_lane"] = True
            if normalize_hook_state and DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE in features:
                settings["normalize_direct_hook_state"] = os.name == "nt" and os.path.isabs("\\")
        push_budget = _PUBLISH_STARTUP_TIMEOUT_SECONDS if posture_authority is not None else publish_timeout
        lifetime = available_budget_ms / 1_000 + push_budget + 2 * _PUBLISH_STARTUP_TIMEOUT_SECONDS
        return _publish_head(settings, materialize_scope_request(publication_request, features)), lifetime

    def relay(payload: bytes, timeout_ms: int, resident_generation: int | None = None) -> bytes | None:
        nonlocal sent_consumer
        sent_consumer = None
        if planned_consumer is not None:
            envelope = _strict_json_loads_v3(payload)
            request = envelope.get("request") if isinstance(envelope, dict) else None
            if not isinstance(request, dict):
                raise NativePolicySnapshotError("native_policy_snapshot_build_invalid")
            binding = request.get("direct_lane")
            if isinstance(binding, dict) and binding.get("evidence_consumer") == planned_consumer:
                sent_consumer = planned_consumer
        if consumer_attempt is not None:
            consumer_attempt(sent_consumer, resident_generation)
        return client(
            executable=identity.path,
            guard_home=publisher.guard_home,
            environment=_isolated_environment(),
            payload=payload,
            deadline_monotonic=time.monotonic() + timeout_ms / 1_000,
        )

    def receipt(publication: object) -> None:
        if readiness_receipt is not None:
            readiness_receipt(publication)
        if consumer_receipt is not None and sent_consumer is not None and not planned_windows_consumer:
            consumer_receipt(publication)

    def windows_receipt(publication: object) -> None:
        if consumer_receipt is not None and sent_consumer is not None and planned_windows_consumer:
            consumer_receipt(publication)

    try:
        return _run_publish(
            make_head,
            relay,
            business=business_policy is not None,
            readiness_receipt=receipt,
            windows_evidence_receipt=windows_receipt,
            renewal_receipt=renewal_receipt,
            observation_receipt=observation_receipt,
            request_retry_timing=retry_timing is not None,
            request_resident_recovery=resident_recovery is not None,
        )
    finally:
        _clear_request_key(request)


def _publish_head(settings: Mapping[str, object], request: Mapping[str, object]) -> bytearray:
    encoded_settings = _canonical_json_bytes_v3(settings)
    if (
        len(encoded_settings) > POLICY_SNAPSHOT_MAX_BYTES
        and "normalize_direct_hook_state" in settings
        and isinstance(settings.get("direct_lane"), Mapping)
    ):
        # Raw invalid optional fields can make the head larger than the old
        # sanitized binding. Select that previous framing before sending the first
        # helper input or push, rather than losing an otherwise valid lane.
        legacy = legacy_hook_state_from_observations(cast(Mapping[str, object], settings["direct_lane"]))
        settings = {key: value for key, value in settings.items() if key != "normalize_direct_hook_state"}
        settings = {**settings, "direct_lane": legacy}
        encoded_settings = _canonical_json_bytes_v3(settings)
    if len(encoded_settings) > POLICY_SNAPSHOT_MAX_BYTES:
        # The direct-lane binding is optional; never let it cost the publication.
        encoded_settings = _canonical_json_bytes_v3({key: settings[key] for key in settings if key != "direct_lane"})
    encoded_request = _canonical_json_bytes_v3(request)
    if len(encoded_request) > POLICY_SNAPSHOT_MAX_BYTES:
        raise NativePolicySnapshotError("native_policy_snapshot_too_large")
    return bytearray(encoded_settings + b"\n" + encoded_request + b"\n")


class NativePolicySnapshotRetryError(NativePolicySnapshotError):
    def __init__(
        self, code: str, timing: tuple[int, float, float], recovery: ResidentRecoveryPlan | None = None
    ) -> None:
        super().__init__(code)
        self.timing = timing
        self.recovery = recovery

    @classmethod
    def from_receipt(cls, code: str, value: object, recovery: object = None) -> NativePolicySnapshotRetryError | None:
        if not isinstance(value, list) or len(value) != 3:
            return None
        count, delay, jitter = value
        if (
            type(count) is int
            and count > 0
            and type(delay) in (int, float)
            and 0 < delay <= 5.0
            and type(jitter) in (int, float)
            and 0 <= jitter <= 0.1
        ):
            return cls(code, (count, float(delay), float(jitter)), _resident_recovery_plan(recovery))
        return None


def _resident_recovery_plan(value: object) -> ResidentRecoveryPlan | None:
    if not isinstance(value, list) or len(value) != 4:
        return None
    streak, attempts, next_streak, cooldown = value
    if (
        type(streak) is int
        and streak >= 0
        and type(attempts) is int
        and attempts >= 0
        and type(next_streak) is int
        and next_streak in (0, streak + 1)
        and (cooldown is None or (type(cooldown) is int and 1 <= cooldown <= 120 and next_streak > 0))
    ):
        return ResidentRecoveryPlan(streak, attempts, next_streak, cooldown)
    return None


def _run_publish(
    make_head: Callable[[frozenset[str]], tuple[bytearray, float]],
    relay: Callable[[bytes, int, int | None], bytes | None],
    *,
    business: bool,
    readiness_receipt: Callable[[object], None] | None = None,
    windows_evidence_receipt: Callable[[object], None] | None = None,
    renewal_receipt: Callable[[int], None] | None = None,
    observation_receipt: Callable[[object], None] | None = None,
    request_retry_timing: bool = False,
    request_resident_recovery: bool = False,
) -> tuple[dict[str, object], int]:
    from .native_policy_snapshot_business_bridge import _selected_runtime
    from .native_policy_snapshot_windows_key import _reported_code
    from .native_process_stop_scope import scoped_native_stop_event
    from .native_resident_client import native_resident_client_failure_code
    from .native_runtime import _isolated_environment

    stop_event = scoped_native_stop_event()
    if stop_event is not None and stop_event.is_set():
        raise NativePolicySnapshotError("native_policy_snapshot_runtime_unavailable")
    status = _selected_runtime(business=business)
    assert status.identity is not None and status.capabilities is not None
    if _PUBLISH_FEATURE not in status.capabilities.features:
        raise NativePolicySnapshotError("native_policy_snapshot_protocol_unsupported")
    path = status.identity.path
    try:
        process = subprocess.Popen(
            (str(path), "policy-snapshot-publish", "--stdin"),
            cwd=path.parent,
            env=_isolated_environment(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as error:
        raise NativePolicySnapshotError("native_policy_snapshot_runtime_unavailable") from error
    expired = threading.Event()
    stopped = threading.Event()
    finished = threading.Event()

    def watch(lifetime: float) -> None:
        # Kill the publisher at its lifetime, or as soon as the owner closes,
        # so a close during a generation-lock wait cannot block in readline.
        deadline = time.monotonic() + lifetime + _PUBLISH_PROCESS_MARGIN_SECONDS
        while not finished.wait(_STOP_POLL_SECONDS):
            if stop_event is not None and stop_event.is_set():
                stopped.set()
                break
            if time.monotonic() >= deadline:
                expired.set()
                break
        else:
            return
        process.kill()

    assert process.stdin is not None and process.stdout is not None and process.stderr is not None
    try:
        head, lifetime = make_head(frozenset(status.capabilities.features))
        watchdog = threading.Thread(target=watch, args=(lifetime,), daemon=True)
        watchdog.start()
        try:
            process.stdin.write(head)
            process.stdin.flush()
        except OSError:
            pass
        finally:
            # The head carries the verifier key; drop this copy once sent.
            head[:] = bytes(len(head))
        while True:
            line = process.stdout.readline(_RELAY_LINE_LIMIT)
            if not line.endswith(b"\n"):
                break
            message = _strict_json_loads_v3(line[:-1])
            if not isinstance(message, dict):
                break
            if "push" in message:
                push, timeout_ms = message.get("push"), message.get("timeout_ms")
                if not isinstance(push, str) or type(timeout_ms) is not int or timeout_ms <= 0:
                    break
                before_push = message.get("resident_generation_before_push")
                generation = before_push if type(before_push) is int and before_push >= 0 else None
                output = relay(push.encode("utf-8"), timeout_ms, generation)
                reply: dict[str, object] = {"output": None, "failure": None}
                if output is None:
                    reply["failure"] = native_resident_client_failure_code()
                else:
                    try:
                        reply["output"] = output.decode("utf-8")
                    except UnicodeDecodeError:
                        reply["failure"] = "native_policy_snapshot_ack_invalid"
                if isinstance(reply["output"], str) and len(reply["output"]) > POLICY_SNAPSHOT_MAX_BYTES // 2:
                    reply = {"output": None, "failure": "native_policy_snapshot_ack_invalid"}
                try:
                    process.stdin.write(_canonical_json_bytes_v3(reply) + b"\n")
                    process.stdin.flush()
                except OSError:
                    break
                continue
            error = message.get("error")
            if isinstance(error, str) and error:
                if request_retry_timing and _RETRY_TIMING_FEATURE in status.capabilities.features:
                    recovery = (
                        message.get("resident_recovery")
                        if request_resident_recovery and _RESIDENT_RECOVERY_FEATURE in status.capabilities.features
                        else None
                    )
                    retry_error = NativePolicySnapshotRetryError.from_receipt(
                        error, message.get("retry_timing"), recovery
                    )
                    if retry_error is not None:
                        raise retry_error
                raise NativePolicySnapshotError(error)
            published = message.get("published")
            result = _published(published)
            if readiness_receipt is not None and isinstance(published, dict):
                readiness_receipt(published.get("workspace_readiness_publication"))
            if windows_evidence_receipt is not None and isinstance(published, dict):
                windows_evidence_receipt(published.get("windows_evidence_publication"))
            if renewal_receipt is not None and isinstance(published, dict):
                renewal_due = published.get("renewal_due_at_ms")
                expires = result[0].get("expires_at_ms")
                if type(renewal_due) is int and type(expires) is int and 0 <= renewal_due <= expires:
                    renewal_receipt(renewal_due)
            if observation_receipt is not None and isinstance(published, dict):
                observation_receipt(published.get("resident_observation"))
            return result
        if stopped.is_set():
            raise NativePolicySnapshotError("native_policy_snapshot_runtime_unavailable")
        if expired.is_set():
            raise NativePolicySnapshotError("native_policy_snapshot_deadline_exceeded")
        process.stdin.close()
        stderr = process.stderr.read(4096).decode("utf-8", "replace")
        raise NativePolicySnapshotError(_reported_code(stderr) or "native_policy_snapshot_build_invalid")
    finally:
        finished.set()
        if process.poll() is None:
            process.kill()
        process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close()


def _published(value: object) -> tuple[dict[str, object], int]:
    if not isinstance(value, dict):
        raise NativePolicySnapshotError("native_policy_snapshot_ack_invalid")
    snapshot = value.get("snapshot")
    resident_generation = value.get("resident_generation")
    if (
        not isinstance(snapshot, dict)
        or isinstance(resident_generation, bool)
        or not isinstance(resident_generation, int)
        or resident_generation <= 0
    ):
        raise NativePolicySnapshotError("native_policy_snapshot_ack_mismatch")
    return cast(dict[str, object], snapshot), resident_generation


def publication_resident_observation(
    publisher: Any, receipts: list[object]
) -> tuple[tuple[tuple[str, int, int], ...], tuple[int, int] | None]:
    """Decode the publishing runtime's observation, or sample at the legacy edge."""
    if receipts and isinstance(receipt := receipts[0], dict):
        paths, directory = receipt.get("paths"), receipt.get("directory")
        if (
            isinstance(paths, list)
            and all(
                isinstance(path, list)
                and len(path) == 3
                and isinstance(path[0], str)
                and type(path[1]) is int
                and type(path[2]) is int
                for path in paths
            )
            and (
                directory is None
                or (isinstance(directory, list) and len(directory) == 2 and all(type(v) is int for v in directory))
            )
        ):
            return (
                tuple((path[0], path[1], path[2]) for path in paths),
                (directory[0], directory[1]) if directory is not None else None,
            )
    return publisher._current_input_fingerprint()[1], publisher._resident_directory_fingerprint()
