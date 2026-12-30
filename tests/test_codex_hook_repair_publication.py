"""Provisional repair is crash reversible and cannot claim native completion."""

import hashlib
import json
import multiprocessing
import os
import time
from dataclasses import replace

import pytest

from codex_plugin_scanner.guard import codex_hook_repair as repair
from codex_plugin_scanner.guard.codex_hook_file_integrity import CodexHookIntegrityError
from codex_plugin_scanner.guard.codex_hook_manifest import CODEX_AUTHORITY_REPAIR_ACTION
from codex_plugin_scanner.guard.codex_hook_recovery import (
    hook_publication_pending,
    recover_hook_publication,
)
from codex_plugin_scanner.guard.native_owned import codex_install_transaction
from codex_plugin_scanner.guard.runtime_transition import TransitionError
from tests.codex_hook_paths_support import hook_authority_receipt_path, hook_secret_path
from tests.codex_publication_steps import commit_hook_publication

from .test_codex_hook_recovery import installed  # noqa: F401 -- shared isolated fixture
from .test_codex_hook_repair_authorization import _grant, prepared_repair  # noqa: F401 -- shared isolated fixture

pytestmark = pytest.mark.native_mcp_relay


@pytest.mark.parametrize("op", ["repair_publish", "commit_repair", "repair_apply"])
def test_publication_requires_explicit_value(tmp_path, monkeypatch, op):
    from codex_plugin_scanner.guard import native_transition_files as transport

    answer = {"ok": True, "events": []}
    monkeypatch.setattr(transport, "_ask", lambda *args, **kwargs: answer)
    with pytest.raises(TransitionError, match="native_transition_invalid"):
        transport.publication(op, tmp_path)
    answer["value"] = None
    assert transport.publication(op, tmp_path) is None


def _authorize(prepared, owner):
    return repair.authorize_codex_hook_repair(
        prepared,
        authority_home=prepared.guard_home,
        grant=_grant(prepared, owner),
        deadline_monotonic=time.monotonic() + 10,
    )


def _unchanged_identity(path):
    metadata = path.stat()
    return path.read_bytes(), metadata.st_ino, metadata.st_mtime_ns, metadata.st_mode


def test_provisional_manifest_only_and_ordinary_commit_refused(prepared_repair):  # noqa: F811
    context, config, manifest, prepared = prepared_repair
    preserved = [config, hook_secret_path(context.guard_home), hook_authority_receipt_path(context.guard_home, config)]
    before = [_unchanged_identity(path) for path in preserved]
    with codex_install_transaction(context.guard_home, config, actor=CODEX_AUTHORITY_REPAIR_ACTION) as owner:
        authorization = _authorize(prepared, owner)
        with pytest.raises(TransitionError, match="authority_repair_authorization_invalid"):
            prepared.compare("before", prepared.subject() + "-changed", authorization.deadline_monotonic)
        assert not manifest.exists()
        pending = repair.publish_codex_hook_repair(authorization)
        pending.compare("after")
        with pytest.raises(TransitionError, match="authority_repair_native_binding_missing"):
            repair.verify_and_commit_codex_hook_repair(pending)
        assert hook_publication_pending(context.guard_home)
        assert len(pending.binding) == 1
        assert len(bytes.fromhex(pending.binding[0])) == 32
        changed = replace(authorization, approved_subject=authorization.approved_subject + "-changed")
        with pytest.raises(TransitionError, match="authority_repair_authorization_invalid"):
            replace(pending, authorization=changed).compare("after")
        pending.compare("after")
        with pytest.raises(CodexHookIntegrityError) as wrong_record:
            replace(pending, binding=("0" * 64,)).compare("after")
        assert wrong_record.value.reason == "codex_hook_recovery_repair_owner_mismatch"
        with pytest.raises(CodexHookIntegrityError) as wrong_time:
            replace(pending, publication_monotonic=0).compare("after")
        assert wrong_time.value.reason == "codex_hook_recovery_repair_owner_mismatch"
        assert manifest.read_bytes() == prepared.manifest_change.after
        journal = context.guard_home / "managed/codex/authority-mutations.jsonl"
        manifest_digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
        manifest_records = [
            event
            for event in map(json.loads, journal.read_text(encoding="utf-8").splitlines())
            if event["operation_id"] == owner.operation_id and event["after_digest"] == manifest_digest
        ]
        assert len(manifest_records) == 1
        assert manifest_records[0]["operation"] == "publish"
        assert manifest_records[0]["actor"] == CODEX_AUTHORITY_REPAIR_ACTION
        assert manifest_records[0]["before_present"] is False
        assert manifest_records[0]["after_present"] is True
        assert hook_publication_pending(context.guard_home)
        with pytest.raises(CodexHookIntegrityError) as refusal:
            commit_hook_publication(context.guard_home)
        assert refusal.value.reason == "codex_hook_recovery_repair_requires_native_verification"
        assert recover_hook_publication(context.guard_home)
        assert not manifest.exists()
        assert not hook_publication_pending(context.guard_home)
        with pytest.raises(TransitionError, match="publication_claimed"):
            repair.publish_codex_hook_repair(authorization)
    assert [_unchanged_identity(path) for path in preserved] == before


@pytest.mark.parametrize("marker", [False, None, 1, "true"])
def test_invalid_apply_marker_never_downgrades_to_a_write(prepared_repair, monkeypatch, marker):  # noqa: F811
    context, config, manifest, prepared = prepared_repair
    original = repair.publication_record

    def corrupt_reply(op, home, **fields):
        result = original(op, home, **fields)
        if op == "repair_publish":
            return {**result, "native_manifest_apply": marker}
        return result

    monkeypatch.setattr(repair, "publication_record", corrupt_reply)
    with codex_install_transaction(context.guard_home, config, actor=CODEX_AUTHORITY_REPAIR_ACTION) as owner:
        with pytest.raises(CodexHookIntegrityError) as refused:
            repair.publish_codex_hook_repair(_authorize(prepared, owner))
        assert refused.value.reason == "codex_hook_recovery_invalid"
        assert not manifest.exists()
        assert hook_publication_pending(context.guard_home)
        assert recover_hook_publication(context.guard_home)
        assert not hook_publication_pending(context.guard_home)


@pytest.mark.parametrize("changed", [False, True], ids=["null-ack", "changed-manifest"])
def test_legacy_publish_never_replays_or_writes(prepared_repair, monkeypatch, changed):  # noqa: F811
    context, config, manifest, prepared = prepared_repair
    original = repair.publication_record
    calls = []

    def legacy(op, home, **fields):
        if op == "repair_publish":
            assert fields["prepare_inverse"] is True
            calls.append(op)
            result = original(op, home, grant_id=fields["grant_id"], publication=fields["publication"])
            if changed:
                manifest.write_bytes(b"replacement")
            return result
        assert op not in ("write", "repair_apply")
        return original(op, home, **fields)

    monkeypatch.setattr(repair, "publication_record", legacy)
    with codex_install_transaction(context.guard_home, config, actor=CODEX_AUTHORITY_REPAIR_ACTION) as owner:
        authorization = _authorize(prepared, owner)
        with pytest.raises(CodexHookIntegrityError) as refused:
            repair.publish_codex_hook_repair(authorization)
        assert refused.value.reason == "codex_hook_recovery_invalid"
        assert calls == ["repair_publish"]
        if changed:
            assert manifest.read_bytes() == b"replacement"
        else:
            with pytest.raises(TransitionError, match="publication_claimed"):
                repair.publish_codex_hook_repair(authorization)
            assert not manifest.exists()
        assert not hook_publication_pending(context.guard_home)


@pytest.mark.parametrize("extra", [{}, {"key_created": 0}, {"before_manifest": "AA=="}, {"mode": 0o644}])
def test_repair_refuses_missing_marker_or_extra_fields(prepared_repair, monkeypatch, extra):  # noqa: F811
    context, config, manifest, prepared = prepared_repair
    original = repair.publication_record

    def corrupt_reply(op, home, **fields):
        assert op not in ("write", "repair_apply")
        result = original(op, home, **fields)
        if op == "repair_publish":
            if not extra:
                result.pop("native_manifest_apply")
            result.update(extra)
        return result

    monkeypatch.setattr(repair, "publication_record", corrupt_reply)
    with codex_install_transaction(context.guard_home, config, actor=CODEX_AUTHORITY_REPAIR_ACTION) as owner:
        with pytest.raises(CodexHookIntegrityError) as refused:
            repair.publish_codex_hook_repair(_authorize(prepared, owner))
        assert refused.value.reason == "codex_hook_recovery_invalid"
        assert not manifest.exists()
        assert hook_publication_pending(context.guard_home)
        assert recover_hook_publication(context.guard_home)
        assert not hook_publication_pending(context.guard_home)


@pytest.mark.parametrize("compact", [True, False])
def test_substituted_receipt_cannot_reach_manifest_write(prepared_repair, monkeypatch, compact):  # noqa: F811
    context, config, manifest, prepared = prepared_repair
    original = repair.publication_record

    def substituted(op, home, **fields):
        assert op != "repair_apply"
        if op != "repair_publish":
            return original(op, home, **fields)
        assert fields.pop("bound_receipt") is True
        result = original(op, home, bound_receipt=compact, **fields)
        if compact:
            assert set(result) == {"native_manifest_apply", "repair_identity"}
            result["repair_identity"] = "0" * 64
        else:
            assert set(result) == {"native_manifest_apply", "manifest", "config", "receipt"}
            result["config"] = "AA=="
        return result

    monkeypatch.setattr(repair, "publication_record", substituted)
    with codex_install_transaction(context.guard_home, config, actor=CODEX_AUTHORITY_REPAIR_ACTION) as owner:
        with pytest.raises(CodexHookIntegrityError) as refused:
            repair.publish_codex_hook_repair(_authorize(prepared, owner))
        assert refused.value.reason == "codex_hook_recovery_repair_owner_mismatch"
        assert not manifest.exists()
        assert not hook_publication_pending(context.guard_home)


def test_post_publication_failure_restores_absence(prepared_repair, monkeypatch):  # noqa: F811
    context, config, manifest, prepared = prepared_repair
    original_write = repair._publish_repair_manifest

    def failing_write(*args, **kwargs):
        original_write(*args, **kwargs)
        raise OSError("isolated write failure after publication")

    monkeypatch.setattr(repair, "_publish_repair_manifest", failing_write)
    with (
        codex_install_transaction(context.guard_home, config, actor=CODEX_AUTHORITY_REPAIR_ACTION) as owner,
        pytest.raises(OSError, match="isolated write failure"),
    ):
        repair.publish_codex_hook_repair(_authorize(prepared, owner))
    assert not manifest.exists()
    assert not hook_publication_pending(context.guard_home)


def test_foreign_config_is_preserved_and_both_causes_retained(prepared_repair, monkeypatch):  # noqa: F811
    context, config, manifest, prepared = prepared_repair
    original_write = repair._publish_repair_manifest
    foreign_config = config.read_bytes() + b"\n# foreign fixture generation\n"

    def intervening_write(*args, **kwargs):
        original_write(*args, **kwargs)
        config.write_bytes(foreign_config)
        raise OSError("first publication cause")

    monkeypatch.setattr(repair, "_publish_repair_manifest", intervening_write)
    with (
        codex_install_transaction(context.guard_home, config, actor=CODEX_AUTHORITY_REPAIR_ACTION) as owner,
        pytest.raises(repair.CodexHookRepairError) as failure,
    ):
        repair.publish_codex_hook_repair(_authorize(prepared, owner))
    assert isinstance(failure.value.first_error, OSError)
    assert "first publication cause" in str(failure.value.first_error)
    assert isinstance(failure.value.rollback_error, CodexHookIntegrityError)
    assert failure.value.rollback_error.reason == "codex_hook_recovery_generation_changed"
    assert config.read_bytes() == foreign_config
    assert manifest.read_bytes() == prepared.manifest_change.after
    assert hook_publication_pending(context.guard_home)


def test_expired_parent_retains_inverse_without_resetting_budget(prepared_repair, monkeypatch):  # noqa: F811
    context, config, manifest, prepared = prepared_repair
    original_write = repair._publish_repair_manifest
    original_monotonic = repair.time.monotonic
    with codex_install_transaction(context.guard_home, config, actor=CODEX_AUTHORITY_REPAIR_ACTION) as owner:
        authorization = _authorize(prepared, owner)

        def expire_after_write(*args, **kwargs):
            original_write(*args, **kwargs)
            monkeypatch.setattr(repair.time, "monotonic", lambda: authorization.deadline_monotonic + 1)

        monkeypatch.setattr(repair, "_publish_repair_manifest", expire_after_write)
        with pytest.raises(repair.CodexHookRepairError) as failure:
            repair.publish_codex_hook_repair(authorization)
        assert isinstance(failure.value.first_error, TransitionError)
        assert failure.value.first_error.reason == "deadline_exceeded"
        assert isinstance(failure.value.rollback_error, TransitionError)
        assert failure.value.rollback_error.reason == "deadline_exceeded"
        assert hook_publication_pending(context.guard_home)
        assert manifest.exists()
        # Restore only this test's patches; undo() would also drop the
        # suite's native runtime pins, which recovery needs to verify.
        monkeypatch.setattr(repair.time, "monotonic", original_monotonic)
        monkeypatch.setattr(repair, "_publish_repair_manifest", original_write)
        assert recover_hook_publication(context.guard_home)
    assert not manifest.exists()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX isolated crash qualification")
@pytest.mark.parametrize("phase", ["prepared", "published"])
def test_process_exit_keeps_only_inverse_not_forward_replay(prepared_repair, phase):  # noqa: F811
    context, config, manifest, prepared = prepared_repair
    preserved = [config, hook_secret_path(context.guard_home), hook_authority_receipt_path(context.guard_home, config)]
    before = [_unchanged_identity(path) for path in preserved]

    def crash():
        with codex_install_transaction(context.guard_home, config, actor=CODEX_AUTHORITY_REPAIR_ACTION) as owner:
            authorization = _authorize(prepared, owner)
            if phase == "prepared":
                repair._publish_repair_manifest = lambda *args, **kwargs: os._exit(0)
            repair.publish_codex_hook_repair(authorization)
            os._exit(0)

    child = multiprocessing.get_context("fork").Process(target=crash)
    child.start()
    try:
        child.join(10)
        assert child.exitcode == 0
    finally:
        if child.is_alive():
            child.terminate()
            child.join(5)
        child.close()
    assert hook_publication_pending(context.guard_home)
    assert manifest.exists() is (phase == "published")
    with codex_install_transaction(context.guard_home, config, actor="isolated-inverse"):
        assert recover_hook_publication(context.guard_home)
    assert not manifest.exists()
    assert not hook_publication_pending(context.guard_home)
    assert [_unchanged_identity(path) for path in preserved] == before
