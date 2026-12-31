"""Actual installed POSIX same-path upgrade of a synthetic previous resident."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest


def test_installed_headless_same_path_upgrade(tmp_path: Path, monkeypatch) -> None:
    import shutil
    import subprocess
    import time
    from dataclasses import replace

    from codex_plugin_scanner.guard import native_guard_store, native_resident_client, native_runtime
    from codex_plugin_scanner.guard.headless_receipts import record_headless_receipt
    from codex_plugin_scanner.guard.native_binary_identity import validate_native_binary
    from codex_plugin_scanner.guard.store import GuardStore
    from tests.test_installed_daemon_handler_retirement import _published_owner, _selected_identity

    if os.name == "nt" or os.environ["HOL_GUARD_HANDLER_RUNTIME_KIND"] != "previous":
        pytest.skip("POSIX replacement of a live previous runtime")
    prior = _selected_identity("previous")
    selected = native_runtime.native_runtime_status()
    candidate = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
    assert selected.identity and candidate.identity and candidate.manifest and candidate.capabilities
    assert native_guard_store.HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE in candidate.capabilities.features
    # A wrong loaded digest is refused before even creating a client lease.
    refused_home = tmp_path / "wrong-runtime"
    refusal = subprocess.run(
        [
            str(candidate.identity.path),
            "resident-client-stream",
            "--stdin",
            str(refused_home),
            "--expected-runtime-sha256",
            prior[1],
        ],
        input=b"",
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert refusal.returncode != 0 and not refused_home.exists()
    slot = tmp_path.resolve() / "runtime"
    shutil.copy2(selected.identity.path, slot)
    old_identity = validate_native_binary(slot)
    assert old_identity is not None and old_identity.sha256 == prior[1]
    old_status = replace(selected, identity=old_identity)
    guard_home = tmp_path / "guard-home"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard_home))
    writes = []

    class ObservedStore(GuardStore):
        def _native_store_call_selected(self, method, args, **kwargs):
            answer = super()._native_store_call_selected(method, args, **kwargs)
            if method in {"record_headless_receipt", "add_receipt"}:
                writes.append((method, answer is native_guard_store.HEADLESS_RECEIPT_UNSUPPORTED))
            return answer

    store = ObservedStore(guard_home, allow_system_keyring=False)
    try:
        with monkeypatch.context() as patch:
            patch.setattr(native_guard_store, "native_runtime_status", lambda: old_status)
            assert store.count_receipts() == 0
        owner = _published_owner(guard_home, prior[1])
        pool_key = (str(slot), str(native_resident_client._pinned_state_dir(guard_home / "native-runtime")))
        with native_resident_client._CLIENTS_LOCK:
            pool = native_resident_client._CLIENT_POOLS[pool_key]
        with pool._condition:
            (old_client,) = pool._idle
            old_process = old_client._process
            assert old_process is not None and old_process.poll() is None
        old_requests = []
        old_request = old_client.request

        def observe_old(payload, **kwargs):
            old_requests.append(json.loads(payload)["request"]["method"])
            return old_request(payload, **kwargs)

        monkeypatch.setattr(old_client, "request", observe_old)
        staged = tmp_path / "candidate"
        shutil.copy2(candidate.identity.path, staged)
        slot.rename(tmp_path / "previous-loaded-runtime")
        staged.replace(slot)
        new_identity = validate_native_binary(slot)
        assert new_identity is not None and new_identity.sha256 == candidate.identity.sha256
        new_status = replace(candidate, identity=new_identity)
        with monkeypatch.context() as patch:
            patch.setattr(native_runtime, "native_runtime_status", lambda: new_status)
            receipt = record_headless_receipt(
                store,
                harness="package-firewall",
                operation="status",
                payload={},
                result={"package_shims": {}, "installed_managers": []},
                workspace_id=None,
            )
        assert writes == [("record_headless_receipt", True), ("add_receipt", False)]
        assert old_requests == []
        with pool._condition:
            assert old_client in pool._idle and old_client._process is old_process and old_process.poll() is None
            (bound,) = [c for c in pool._idle if c._expected_runtime_sha256 == new_identity.sha256]
            assert bound._process is not None and bound._process.poll() is None
        assert _published_owner(guard_home, prior[1]) == owner
        assert store.count_receipts() == 1
        receipt_id = receipt["id"]
        assert isinstance(receipt_id, str)
        row = store.get_receipt(receipt_id)
        assert row is not None
        assert row["artifact_hash"] == "60fd550e25fe087fdde12eb61ad0c6bd0c217e9acfe98afc0832d8393c0dcf0a"
        assert _published_owner(guard_home, prior[1]) == owner
    finally:
        native_resident_client.close_native_residents(guard_home)
