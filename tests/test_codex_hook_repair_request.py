"""Review artifacts preserve exact plans but convey no forward authority."""

import hashlib
import json
import os
import random
import time
from dataclasses import replace
from pathlib import Path

import pytest

from ci.gauntlet.local_authority_fixture import sign_local_authority_payload
from codex_plugin_scanner.guard import codex_hook_repair_request as requests
from codex_plugin_scanner.guard.codex_hook_file_integrity import CodexHookIntegrityError
from codex_plugin_scanner.guard.runtime_transition import TransitionError
from tests.codex_hook_integrity_fixtures import load_hook_secret
from tests.codex_hook_paths_support import canonical_manifest_bytes

from .test_codex_hook_recovery import installed  # noqa: F401 -- shared fixture
from .test_codex_hook_repair_authorization import prepared_repair  # noqa: F401 -- shared fixture
from .test_codex_hook_repair_native_binding import _prepare, native_binding  # noqa: F401 -- shared fixture
from .test_codex_publication_preparation import _tree


@pytest.fixture
def captured(native_binding, tmp_path):  # noqa: F811
    context, config, manifest, plan, identity, workspace = native_binding
    plan = _prepare(plan, identity, workspace)
    folder = tmp_path / "private-review"
    folder.mkdir(mode=0o700)
    return context, config, manifest, plan, folder / "request.json"


def _write(plan, path):
    return requests.write_codex_hook_repair_request(path, plan, deadline_monotonic=time.monotonic() + 10)


def _load(plan, path, digest):
    return requests.load_codex_hook_repair_request(
        path,
        guard_home=plan.guard_home,
        config_path=plan.config_path,
        expected_sha256=digest,
        deadline_monotonic=time.monotonic() + 10,
    )


def _resign(plan, path, payload, *, purpose="codex-authority-repair-request"):
    payload.pop("authentication", None)
    secret = load_hook_secret(plan.guard_home)
    payload["authentication"] = sign_local_authority_payload(
        payload,
        key_home=str(secret.guard_home),
        key_id=secret.key_id,
        purpose=purpose,
        signed_at=plan.operation_id,
    )
    raw = canonical_manifest_bytes(payload) + b"\n"
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def test_native_artifact_read_uses_the_verified_helper_for_an_earlier_runtime(monkeypatch):
    from codex_plugin_scanner.guard import codex_hook_authority_record as authority
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.native_runtime_values import (
        NativeRuntimeCapabilities,
        NativeRuntimeIdentity,
        NativeRuntimeStatus,
    )

    base = "native-codex-hook-authority-record-v1"
    feature = "codex-hook-review-request-file-v1"
    deadline = time.monotonic() + 30

    def status(path, features):
        return NativeRuntimeStatus(
            mode="auto",
            available=True,
            compatible=True,
            reason="available",
            identity=NativeRuntimeIdentity(Path(path), 100, 1, "0" * 64),
            capabilities=NativeRuntimeCapabilities(1, "1", "0" * 64, "0" * 40, "test", features),
        )

    def run(path, args, *, input_text, timeout_seconds, **_options):
        assert path == Path("bundled-runtime")
        assert args == ("codex-hook-authority-record", "--stdin")
        assert 0 < timeout_seconds <= 30
        assert json.loads(input_text)["op"] == "review_request_file"
        return '{"verified":true}'

    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: status("selected-runtime", (base,)))
    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", lambda **_: status("bundled-runtime", (base,)))
    monkeypatch.setattr(native_runtime, "_run_native_process", run)

    def read():
        return authority._review_request_call(
            feature,
            lambda: {
                "op": "review_request_file",
                "path": "review.json",
                "expected_sha256": "0" * 64,
                "verify_only": True,
            },
            deadline,
        )

    assert read() is None
    monkeypatch.setattr(
        native_runtime, "native_bundled_helper_status", lambda **_: status("bundled-runtime", (base, feature))
    )
    assert read() == {"verified": True}


@pytest.mark.parametrize("legacy", [False, True])
def test_review_key_refusal_preserves_the_native_diagnostic(legacy):
    reason = "codex_hook_manifest_secret_missing"
    reply: dict[str, object] = {"key_error": reason}
    if not legacy:
        reply["artifact_error"] = {"integrity": reason, "message": "Native key diagnostic"}
    with pytest.raises(CodexHookIntegrityError) as refused:
        requests._native_artifact_call(lambda _deadline: reply, time.monotonic() + 5)
    assert refused.value.reason == reason
    if legacy:
        assert "authentication key is missing" in refused.value.message
    else:
        assert refused.value.message == "Native key diagnostic"


def test_native_create_does_not_fall_back_after_an_unanswered_write(monkeypatch):
    from codex_plugin_scanner.guard import codex_hook_authority_record as authority
    from codex_plugin_scanner.guard.mdm import runtime_request

    def answer(_feature, _command, request, **_limits):
        assert _limits["extra_features"] == ("codex-hook-review-plan-capture-v1",)
        assert _limits["allow_bundled_helper"] is True
        built = request.build(("codex-hook-review-plan-capture-v1",))
        assert built["op"] == "capture_review_plan"
        assert 0 < built["budget_ms"] <= 30_000
        assert built["payload"] == {"operation_id": "test-operation"}
        return None

    monkeypatch.setattr(runtime_request, "runtime_answer", answer)
    with pytest.raises(authority.AuthorityRecordRefusedError, match="runtime_unavailable"):
        authority.create_review_request_file(
            "review.json",
            kind="repair_request",
            guard_home="guard",
            config_path="config.toml",
            operation_id="test-operation",
            plan={"operation_id": "test-operation"},
            context=dict,
            deadline=time.monotonic() + 30,
        )


# The runtime's review window and the slack its read-back may differ by.
_REVIEW_SECONDS = 300.0
_REVIEW_TIMESTAMP_SLACK_SECONDS = 1e-6


def test_binary_timestamp_round_trip_stays_inside_the_review_window(captured, monkeypatch):
    _context, _config, _manifest, plan, path = captured
    _write(plan, path)
    payload = json.loads(path.read_bytes())
    rng = random.Random(0)
    magnitudes = (1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000)
    found = None
    for step in range(200_000):
        created = rng.random() * magnitudes[step % len(magnitudes)]
        expires = created + _REVIEW_SECONDS
        loaded_created, loaded_expires = json.loads(json.dumps([created, expires], separators=(",", ":")))
        window = loaded_expires - loaded_created
        if _REVIEW_SECONDS < window <= _REVIEW_SECONDS + _REVIEW_TIMESTAMP_SLACK_SECONDS:
            found = (loaded_created, loaded_expires)
            break
    assert found is not None
    payload["created_monotonic"], payload["expires_monotonic"] = found
    digest = _resign(plan, path, payload)
    stored = json.loads(path.read_bytes())
    stored_window = stored["expires_monotonic"] - stored["created_monotonic"]
    assert _REVIEW_SECONDS < stored_window <= _REVIEW_SECONDS + _REVIEW_TIMESTAMP_SLACK_SECONDS
    monkeypatch.setattr(requests.time, "monotonic", lambda: found[0] + 1.0)
    loaded = _load(plan, path, digest)
    assert loaded.payload() == plan.payload()
    assert loaded.subject() == plan.subject()


def test_exact_roundtrip_is_read_only_except_private_request(captured, tmp_path, monkeypatch):
    _context, _config, manifest, plan, path = captured
    now = time.monotonic()
    monkeypatch.setattr(requests.time, "monotonic", lambda: now)
    before = _tree(tmp_path)
    digest = _write(plan, path)
    assert path.stat().st_mode & 0o777 == 0o600
    loaded = _load(plan, path, digest)
    assert loaded.payload() == plan.payload()
    assert loaded.subject() == plan.subject()
    assert loaded.operation_id == plan.operation_id
    assert not manifest.exists()
    after = _tree(tmp_path)
    del after[str(path.relative_to(tmp_path))]
    parent = str(path.parent.relative_to(tmp_path))
    assert after[parent][:2] == before[parent][:2]
    del after[parent]
    del before[parent]
    # A live resident refreshes its own client-lease file's mtime during the
    # round trip; that liveness marker is not a request mutation.
    after = {rel: entry for rel, entry in after.items() if "resident-client-leases.v1" not in rel}
    before = {rel: entry for rel, entry in before.items() if "resident-client-leases.v1" not in rel}
    assert after == before
    raw = path.read_text()
    assert "grant_id" not in raw and "session_nonce" not in raw and "approval_gate_input" not in raw


@pytest.mark.skipif(
    os.getenv("HOL_GUARD_TEST_USE_INSTALLED") != "1"
    or not os.getenv("HOL_GUARD_MCP_CURRENT_BINARY")
    or not os.getenv("HOL_GUARD_MCP_PREVIOUS_BINARY"),
    reason="requires both installed runtimes",
)
def test_installed_review_rechecks_the_signed_plan_with_both_runtimes(captured, monkeypatch):
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    _context, config, manifest, plan, path = captured
    expected = plan.payload()
    original = config.read_bytes()
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    decode = requests._decode_repair

    def change_operation(answer, home, config):
        import uuid

        return replace(decode(answer, home, config), operation_id=str(uuid.uuid4()))

    for selection in ("CURRENT", "PREVIOUS"):
        runtime = Path(os.environ[f"HOL_GUARD_MCP_{selection}_BINARY"])
        monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(runtime))
        status = native_runtime_status()
        assert status.identity and status.identity.path.samefile(runtime)
        assert status.capabilities
        assert ("codex-hook-review-plan-capture-v1" in status.capabilities.features) == (selection == "CURRENT")
        assert ("codex-hook-review-plan-create-v2" in status.capabilities.features) == (selection == "CURRENT")
        assert ("codex-hook-review-plan-load-v1" in status.capabilities.features) == (selection == "CURRENT")
        assert ("codex-hook-review-plan-finalize-v1" in status.capabilities.features) == (selection == "CURRENT")
        path = path.with_name(selection.lower() + ".json")
        digest = _write(plan, path)
        assert _load(plan, path, digest).payload() == expected
        with monkeypatch.context() as changed:
            changed.setattr(requests, "_decode_repair", change_operation)
            with pytest.raises(TransitionError, match="authority_repair_request_plan_invalid"):
                _load(plan, path, digest)
        config.write_bytes(original + b"\n# edited after review\n")
        with pytest.raises(TransitionError):
            _load(plan, path, digest)
        assert not manifest.exists()
        config.write_bytes(original)
        assert _load(plan, path, digest).payload() == expected
        assert not manifest.exists()


def test_native_creator_compares_before_and_after_private_readback(captured, monkeypatch):
    _context, _config, _manifest, plan, path = captured
    now = time.monotonic()
    monkeypatch.setattr(requests.time, "monotonic", lambda: now)
    writes = []
    create = requests.create_review_request_file

    def track_create(*args, **kwargs):
        assert not path.exists()
        answer = create(*args, **kwargs)
        assert answer is not None and answer["verified"] is True
        writes.append(answer["sha256"])
        assert hashlib.sha256(path.read_bytes()).hexdigest() == answer["sha256"]
        return answer

    monkeypatch.setattr(requests, "create_review_request_file", track_create)
    digest = _write(plan, path)
    assert writes == [digest]
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    assert path.stat().st_mode & 0o777 == 0o600


def test_artifact_replacement_after_decode_is_refused(captured, monkeypatch):
    _context, _config, _manifest, plan, path = captured
    digest = _write(plan, path)
    capture = requests._capture

    def replace_artifact(checked_plan):
        fields = capture(checked_plan)
        path.write_bytes(path.read_bytes() + b" ")
        return fields

    monkeypatch.setattr(requests, "_capture", replace_artifact)
    with pytest.raises(TransitionError, match="authority_repair_request_changed"):
        _load(plan, path, digest)


def test_existing_request_is_never_overwritten(captured):
    _context, _config, _manifest, plan, path = captured
    path.write_bytes(b"foreign existing request")
    with pytest.raises(FileExistsError):
        _write(plan, path)
    assert path.read_bytes() == b"foreign existing request"


def test_review_artifact_refuses_a_manifest_outside_its_retained_receipt(captured):
    _context, _config, manifest, plan, path = captured
    other_manifest = replace(plan.manifest_change, after=b"another captured manifest")
    other_plan = replace(
        plan,
        manifest_change=other_manifest,
        files=tuple(other_manifest if item == plan.manifest_change else item for item in plan.files),
    )
    with pytest.raises(TransitionError, match="authority_repair_request_plan_invalid"):
        _write(other_plan, path)
    assert not path.exists()
    assert not manifest.exists()


@pytest.mark.parametrize("mutation", ["bytes", "public", "symlink", "public-parent", "digest", "oversized"])
def test_private_request_or_digest_change_refuses_loading(captured, mutation, monkeypatch):
    _context, _config, manifest, plan, path = captured
    digest = _write(plan, path)
    if mutation == "bytes":
        path.write_bytes(path.read_bytes() + b" ")
    elif mutation == "public":
        path.chmod(0o644)
    elif mutation == "symlink":
        other = path.with_name("copied-request")
        other.write_bytes(path.read_bytes())
        other.chmod(0o600)
        path.unlink()
        path.symlink_to(other)
    elif mutation == "public-parent":
        path.parent.chmod(0o755)
    elif mutation == "digest":
        digest = "0" * 64
    else:
        # The digest matches, so only the read cap can refuse these bytes.
        oversized = path.read_bytes().ljust(8 * 1024 * 1024 + 1, b" ")
        path.write_bytes(oversized)
        digest = hashlib.sha256(oversized).hexdigest()
    with pytest.raises(TransitionError):
        _load(plan, path, digest)
    assert not manifest.exists()


@pytest.mark.parametrize(
    "mutation",
    [
        "subject",
        "context",
        "extra-write",
        "extra-field",
        "expires",
        "authentication",
        "auth-extra-field",
    ],
)
def test_authenticated_request_still_requires_exact_constrained_plan(captured, mutation):
    _context, _config, manifest, plan, path = captured
    _write(plan, path)
    payload = json.loads(path.read_bytes())
    if mutation == "subject":
        payload["subject"] = "different reviewed plan"
    elif mutation == "context":
        payload["config_path"] = str(path.with_name("foreign-config"))
    elif mutation == "extra-write":
        payload["plan"]["files"].append(
            {
                "path": str(path.with_name("extra-write")),
                "before": None,
                "after": "eA==",
                "before_mode": 0o600,
                "after_mode": 0o600,
                "kind": "binding",
                "no_follow": True,
            }
        )
    elif mutation == "extra-field":
        payload["grant_id"] = "must never be accepted"
    elif mutation == "expires":
        payload["expires_monotonic"] = payload["created_monotonic"] + 301
    elif mutation == "auth-extra-field":
        payload["authentication"]["grant_id"] = "must never be accepted"
        raw = canonical_manifest_bytes(payload)
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        with pytest.raises(TransitionError, match="authentication_invalid"):
            _load(plan, path, digest)
        return
    else:
        digest = _resign(plan, path, payload, purpose="codex-hook-authority-receipt")
        with pytest.raises(TransitionError, match="authentication_invalid"):
            _load(plan, path, digest)
        return
    digest = _resign(plan, path, payload)
    with pytest.raises(TransitionError):
        _load(plan, path, digest)
    assert not manifest.exists()


@pytest.mark.parametrize("mutation", ["config", "native", "manifest"])
def test_changed_dependency_refuses_captured_plan_without_regeneration(captured, mutation):
    _context, config, manifest, plan, path = captured
    digest = _write(plan, path)
    if mutation == "config":
        config.write_bytes(config.read_bytes() + b"\n# newer configuration\n")
    elif mutation == "native":
        assert plan.native_runtime is not None
        plan.native_runtime.path.write_bytes(b"foreign artifact")
    else:
        manifest.write_bytes(b"foreign authority publication")
        manifest.chmod(0o600)
    with pytest.raises(TransitionError):
        _load(plan, path, digest)
    if mutation == "manifest":
        assert manifest.read_bytes() == b"foreign authority publication"
    else:
        assert not manifest.exists()


def test_expired_review_is_not_refreshed_by_loading(captured, monkeypatch):
    _context, _config, manifest, plan, path = captured
    digest = _write(plan, path)
    payload = json.loads(path.read_bytes())
    monkeypatch.setattr(requests.time, "monotonic", lambda: payload["expires_monotonic"] + 1)
    with pytest.raises(TransitionError, match="request_expired"):
        _load(plan, path, digest)
    assert not manifest.exists()


def test_nonfinite_unsigned_body_is_a_typed_authentication_failure(captured):
    _context, _config, manifest, plan, path = captured
    _write(plan, path)
    payload = json.loads(path.read_bytes())
    payload["created_monotonic"] = float("nan")
    raw = json.dumps(payload).encode()
    path.write_bytes(raw)
    with pytest.raises(TransitionError, match="request_authentication_invalid"):
        _load(plan, path, hashlib.sha256(raw).hexdigest())
    assert not manifest.exists()


def test_unavailable_request_writer_does_not_create_or_modify_authority(captured, monkeypatch):
    _context, _config, manifest, plan, path = captured
    monkeypatch.setattr(requests, "create_review_request_file", lambda *_args, **_kwargs: None)
    with pytest.raises(TransitionError, match="request_runtime_unavailable"):
        _write(plan, path)
    assert not path.exists()
    assert not manifest.exists()


def test_expired_parent_refuses_request_creation(captured):
    _context, _config, manifest, plan, path = captured
    with pytest.raises(TransitionError, match="deadline_exceeded"):
        requests.write_codex_hook_repair_request(path, plan, deadline_monotonic=time.monotonic() - 1)
    assert not path.exists()
    assert not manifest.exists()
