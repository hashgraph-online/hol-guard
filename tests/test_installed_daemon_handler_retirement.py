"""Installed current/prior native handler decisions from independent recorded vectors."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_daemon_handler as handler
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from tests import test_native_daemon_handler as handler_vectors
from tests import test_native_daemon_headless as headless_vectors
from tests.installed_headless_same_path import (
    test_installed_headless_same_path_upgrade as test_installed_headless_same_path_upgrade,
)

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.native_route_unpinned,
    pytest.mark.usefixtures("native_hook_force"),
]
_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"


def _selected_identity(kind: str):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    assert Path(handler.__file__).resolve().is_relative_to(package)
    wheel = Path(os.environ["HOL_GUARD_HANDLER_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert (package / "guard/native_daemon_handler.py").read_bytes() == archive.read(
            "codex_plugin_scanner/guard/native_daemon_handler.py"
        )
        bundled = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    handler_vectors.test_retired_scenarios_are_not_shipped()

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    identity, caps = status.identity, status.capabilities
    expected = Path(os.environ["HOL_GUARD_HANDLER_EXPECTED_BINARY"]).resolve()
    assert identity.path.resolve() == expected == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve()
    digest = hashlib.sha256()
    with expected.open("rb") as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == identity.sha256
    assert "daemon-handler-v1" in caps.features
    runtime_name = "hol-guard-runtime.exe" if sys.platform == "win32" else "hol-guard-runtime"
    candidate = (package / "_native" / runtime_name).resolve()
    if kind == "current":
        assert expected == candidate
        assert status.manifest and identity.sha256 == status.manifest.runtime_sha256 == bundled["runtime_sha256"]
        assert caps.build_sha == status.manifest.source_sha == bundled["source_sha"]
    else:
        assert kind == "previous" and expected != candidate
        assert caps.build_sha == _PREVIOUS_SOURCE
        manifest, _ = _manifest_for_bundled_identity(identity, expected_package_version="3.62.0")
        assert manifest and manifest.source_sha == _PREVIOUS_SOURCE and manifest.runtime_sha256 == identity.sha256
        platform = {
            "linux": ("x86_64-unknown-linux-musl", "manylinux_2_17_x86_64", "x86_64-linux"),
            "darwin": ("aarch64-apple-darwin", "macosx_11_0_arm64", "aarch64-macos"),
            "win32": ("x86_64-pc-windows-msvc", "win_amd64", "x86_64-windows"),
        }
        assert (manifest.target, manifest.platform_tag, caps.target) == platform[sys.platform]
    return identity.path.resolve(), identity.sha256, caps.build_sha


def _representatives(vectors):
    """One case per distinct result class, plus every cursor/detection input."""
    selected = {}
    for vector in vectors:
        expected = vector["expected"]
        kind = vector["query"]["kind"]
        fields = expected["fields"]
        error = expected["body"].get("error")
        key = (
            kind,
            expected["outcome"],
            expected["status"],
            error.get("code") if isinstance(error, dict) else error,
            fields.get("app_status"),
            fields.get("proof_status"),
            fields.get("outcome"),
            fields.get("retryable"),
            vector["name"] if kind in ("events_cursor", "detection_statuses") else None,
        )
        selected.setdefault(key, vector)
    return list(selected.values())


def test_installed_handler_contracts_use_selected_native_runtime(_native_context_home: Path) -> None:
    kind = os.environ["HOL_GUARD_HANDLER_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    handlers = _representatives(handler_vectors._VECTORS)
    headless = _representatives(headless_vectors._VECTORS)
    assert len(handlers) == 54
    assert len(headless) == 35
    assert {vector["query"]["kind"] for vector in handlers} == {
        "policy_upsert",
        "policy_clear",
        "requests_clear",
        "bulk_allow",
        "requests_list",
        "harness_action",
        "events_cursor",
    }
    assert {vector["query"]["kind"] for vector in headless} == {
        "headless_error",
        "headless_cursor_surface",
        "headless_state",
        "detection_statuses",
        "supply_chain_sync_error",
    }
    for vector in handlers:
        expected = vector["expected"]
        decision = handler_vectors._ask(vector, _native_context_home)
        assert (decision.outcome, decision.status) == (expected["outcome"], expected["status"]), vector["name"]
        if decision.rejected:
            assert decision.body == expected["body"], vector["name"]
        else:
            assert decision.fields == expected["fields"], vector["name"]
    for vector in headless:
        expected = vector["expected"]
        answer = headless_vectors._call(vector, _native_context_home)
        if expected["outcome"] == "reject":
            assert answer == (expected["status"], expected["body"]), vector["name"]
        elif vector["query"]["kind"] == "detection_statuses":
            assert answer == expected["fields"]["app_statuses"], vector["name"]
        else:
            assert answer == expected["fields"], vector["name"]
    assert _selected_identity(kind) == selected


def test_installed_dashboard_routes_keep_native_static_and_session_ownership(tmp_path: Path) -> None:
    import urllib.error
    import urllib.request

    from ci.native_daemon_harness import NativeGuardDaemon
    from codex_plugin_scanner.guard.local_dashboard_session import build_local_dashboard_session_token
    from codex_plugin_scanner.guard.routes import request_handler
    from codex_plugin_scanner.guard.store import GuardStore
    from tests.test_guard_protect_cloud_connect_asset import test_retired_dashboard_route_helpers_are_not_shipped

    kind = os.environ["HOL_GUARD_HANDLER_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    wheel = Path(os.environ["HOL_GUARD_HANDLER_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        assert Path(request_handler.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/routes/request_handler.py"
        )
    assert Path(request_handler.__file__).resolve().is_relative_to(package)
    test_retired_dashboard_route_helpers_are_not_shipped()

    daemon = NativeGuardDaemon(GuardStore(tmp_path / "dashboard-guard"))
    daemon.start()
    try:
        with urllib.request.urlopen(daemon.base_url + "/home", timeout=5) as response:
            body = response.read().decode("utf-8")
            assert response.status == 200
            assert response.headers.get("Content-Security-Policy") == (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
            )
            assert daemon.auth_token not in body
        with urllib.request.urlopen(daemon.base_url + "/assets/guard-dashboard.js", timeout=5) as response:
            assert response.status == 200
            assert response.headers.get("Cache-Control") == "no-store, max-age=0"
            assert response.read()

        session = build_local_dashboard_session_token(auth_token=daemon.auth_token, surface="dashboard")
        url = daemon.base_url + "/v1/requests"
        headers = {"Origin": daemon.base_url, "X-Guard-Dashboard-Session": session}
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=5) as response:
            assert response.status == 200
            json.loads(response.read())
        payload, signature = session.rsplit(".", 1)
        forged = payload + "." + ("B" if signature[0] == "A" else "A") + signature[1:]
        for bad in (None, forged):
            headers = {"Origin": daemon.base_url}
            if bad is not None:
                headers["X-Guard-Dashboard-Session"] = bad
            with pytest.raises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=5)
            assert error.value.code == 401
            error.value.close()
    finally:
        daemon.stop()
    assert _selected_identity(kind) == selected


def test_installed_headless_receipt_uses_one_selected_store_transaction(tmp_path: Path, monkeypatch) -> None:
    from codex_plugin_scanner.guard.headless_receipts import record_headless_receipt
    from codex_plugin_scanner.guard.native_guard_store import (
        HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE,
        HEADLESS_RECEIPT_FEATURE,
    )
    from codex_plugin_scanner.guard.native_resident_client import close_native_residents
    from codex_plugin_scanner.guard.store import GuardStore

    kind = os.environ["HOL_GUARD_HANDLER_RUNTIME_KIND"]
    selected = _selected_identity(kind)
    status = native_runtime_status()
    assert status.capabilities is not None
    assert (HEADLESS_RECEIPT_FEATURE in status.capabilities.features) is (kind == "current")
    assert (HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE in status.capabilities.features) is (kind == "current")
    guard_home = tmp_path / "guard-home"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard_home))
    writes = []
    sent = []
    malformed = False

    class ObservedStore(GuardStore):
        def _native_store_call_selected(self, method, args, **kwargs):
            result = super()._native_store_call_selected(method, args, **kwargs)
            if method in {"record_headless_receipt", "add_receipt"}:
                writes.append(method)
                if method == "record_headless_receipt":
                    sent.append(args["facts"])
                    assert kwargs["selected_runtime_status"].identity.path.resolve() == selected[0]
                if malformed and method == "record_headless_receipt":
                    return {"id": "unbound"}
            return result

    store = ObservedStore(guard_home, allow_system_keyring=False)
    expected_method = "record_headless_receipt" if kind == "current" else "add_receipt"
    try:
        receipt = record_headless_receipt(
            store,
            harness="package-firewall",
            operation="status",
            payload={"private": "never in receipt"},
            result={"package_shims": {"private": "never in receipt"}, "installed_managers": []},
            workspace_id=None,
        )
        assert set(receipt) == {"id", "operation", "status", "timestamp"}
        assert receipt["operation"] == "status" and receipt["status"] == "completed"
        receipt_id = receipt["id"]
        assert isinstance(receipt_id, str)
        row = store.get_receipt(receipt_id)
        assert row is not None
        assert row["artifact_hash"] == "60fd550e25fe087fdde12eb61ad0c6bd0c217e9acfe98afc0832d8393c0dcf0a"
        assert row["policy_decision"] == "allow"
        assert row["scanner_evidence"] == [
            {"operation": "status", "location_id": None, "workspace_id": None, "status": "completed"}
        ]
        assert writes == [expected_method]

        receipt = record_headless_receipt(
            store,
            harness="cursor",
            operation="verify",
            payload={"surface": "editor", "error_reason": " error é "},
            result={
                "cursor_action": {
                    "surface": " cli ",
                    "action": " checking ",
                    "status": " failed ",
                    "evidence": {"actionScope": " cursor:scope "},
                },
                "verification": True,
            },
            workspace_id="ws",
            location_id="loc",
            cloud_sync={"status": "pending"},
            policy_decision="ask",
            artifact_name="ignored",
            capabilities_summary="ignored",
            scanner_evidence_extra={"action_scope": "fake", "status": "override"},
        )
        assert receipt["action_scope"] == "cursor:scope"
        assert receipt["editor_or_cli"] == "cli" and receipt["cloud_sync"] == {"status": "pending"}
        receipt_id = receipt["id"]
        assert isinstance(receipt_id, str)
        row = store.get_receipt(receipt_id)
        assert row is not None
        assert row["artifact_hash"] == "c808413660d13bb487665d94d761ab36d9df39803585785b34f8459e28bea27d"
        assert row["artifact_id"] == "cursor:scope" and row["policy_decision"] == "review"
        assert row["scanner_evidence"] == [
            {
                "operation": "verify",
                "location_id": "loc",
                "workspace_id": "ws",
                "status": "override",
                "action_scope": "cursor:scope",
                "cloud_sync_status": "pending",
                "cursor_status": "failed",
                "editor_or_cli": "cli",
                "error_reason": "error é",
            }
        ]
        assert writes == [expected_method, expected_method]
        assert store.count_receipts() == 2
        if kind == "current":
            assert sent[0]["result_key_ids"] == [26, 45]
            assert "result_keys" not in sent[0]
            assert sent[1]["artifact_name"] is None and sent[1]["capabilities_summary"] is None
            assert sent[1]["scanner_evidence_extra"] == {"status": "override"}
            assert sent[1]["policy_decision"] == "review"

        receipt = record_headless_receipt(
            store,
            harness="package-firewall",
            operation="scan",
            payload={},
            result={},
            workspace_id=None,
            policy_decision="sensitive unsupported synthetic policy spelling",
        )
        receipt_id = receipt["id"]
        assert isinstance(receipt_id, str)
        row = store.get_receipt(receipt_id)
        assert row is not None and row["policy_decision"] == "require-reapproval"
        assert writes == [expected_method] * 3
        assert store.count_receipts() == 3
        if kind == "current":
            assert sent[2]["policy_decision"] == "require-reapproval"
            assert "sensitive unsupported synthetic policy spelling" not in repr(sent)
            malformed = True
            with pytest.raises(RuntimeError, match="native headless receipt summary unavailable"):
                record_headless_receipt(
                    store, harness="package-firewall", operation="scan", payload={}, result={}, workspace_id=None
                )
            assert writes == [expected_method] * 4
            assert store.count_receipts() == 4
    finally:
        close_native_residents(guard_home)
    assert _selected_identity(kind) == selected


def _published_owner(guard_home: Path, expected_digest: str):
    from codex_plugin_scanner.guard.cli.doctor_native_runtime import _read_state_json
    from codex_plugin_scanner.guard.native_resident_client import resident_state_files
    from codex_plugin_scanner.guard.native_resident_watchdog import published_resident_process

    paths = resident_state_files(guard_home / "native-runtime")
    assert len(paths) == 1
    state = _read_state_json(paths[0])
    assert isinstance(state, dict) and state.get("runtime_sha256") == expected_digest
    process = published_resident_process(state)
    assert process is not None
    generation = state.get("generation")
    assert isinstance(generation, int) and not isinstance(generation, bool) and generation > 0
    return paths[0], generation, process, state["runtime_sha256"]


def _mixed_owner_diagnostics(guard_home: Path, owner, candidate_digest: str) -> dict:
    """Bounded synthetic state categories; do not expose process IDs or paths."""
    import stat
    import time
    from itertools import islice

    from codex_plugin_scanner.guard.cli.doctor_native_runtime import _read_state_json
    from codex_plugin_scanner.guard.native_resident_client import resident_state_files
    from codex_plugin_scanner.guard.native_resident_watchdog import published_resident_process

    def digest_kind(digest: object) -> str:
        if digest == owner[3]:
            return "prior"
        if digest == candidate_digest:
            return "candidate"
        return "other"

    state_dir = guard_home / "native-runtime"
    published = []
    for path in islice(resident_state_files(state_dir), 4):
        state = _read_state_json(path)
        if not isinstance(state, dict):
            published.append(("unreadable", False, False))
        else:
            published.append(
                (
                    digest_kind(state.get("runtime_sha256")),
                    state.get("generation") == owner[1],
                    published_resident_process(state) == owner[2],
                )
            )
    leases = []
    try:
        with os.scandir(state_dir / "resident-client-leases.v1") as entries:
            for entry in islice(entries, 65):
                if not entry.name.startswith("client-") or not entry.name.endswith(".lease"):
                    continue
                if not entry.is_file(follow_symlinks=False):
                    leases.append(("non-file", "unknown"))
                    continue
                try:
                    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
                    flags |= getattr(os, "O_BINARY", 0)
                    descriptor = os.open(entry.path, flags)
                    try:
                        metadata = os.fstat(descriptor)
                        if not stat.S_ISREG(metadata.st_mode):
                            leases.append(("non-file", "unknown"))
                            continue
                        raw = os.read(descriptor, 513)
                    finally:
                        os.close(descriptor)
                    rows = raw.decode("ascii").splitlines()
                    age = time.time_ns() - metadata.st_mtime_ns
                    freshness = "future" if age < 0 else "expired" if age > 1_000_000_000 else "fresh"
                    leases.append(
                        (
                            digest_kind(rows[2]) if len(raw) <= 512 and len(rows) == 3 else "malformed",
                            freshness,
                        )
                    )
                except (OSError, UnicodeError):
                    leases.append(("unreadable", "unknown"))
    except OSError:
        leases.append(("directory-unavailable", "unknown"))
    return {"published": published, "leases": sorted(leases)}


def test_installed_headless_receipt_foreign_owner_refusal_keeps_old_write(tmp_path: Path, monkeypatch) -> None:
    import time

    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.headless_receipts import record_headless_receipt
    from codex_plugin_scanner.guard.native_guard_store import (
        HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE,
        HEADLESS_RECEIPT_FEATURE,
        HEADLESS_RECEIPT_UNSUPPORTED,
    )
    from codex_plugin_scanner.guard.native_resident_client import close_native_residents
    from codex_plugin_scanner.guard.store import GuardStore

    if os.environ["HOL_GUARD_HANDLER_RUNTIME_KIND"] != "previous":
        pytest.skip("requires the live previous resident and current candidate client")
    prior = _selected_identity("previous")
    candidate = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
    assert candidate.available and candidate.compatible and candidate.identity and candidate.capabilities
    assert candidate.manifest and HEADLESS_RECEIPT_FEATURE in candidate.capabilities.features
    assert HEADLESS_RECEIPT_BOUND_LAUNCHER_FEATURE in candidate.capabilities.features
    assert candidate.identity.path.resolve() != prior[0]
    guard_home = tmp_path / "guard-home"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOL_GUARD_HOME", str(guard_home))
    writes = []

    class ObservedStore(GuardStore):
        def _native_store_call_selected(self, method, args, **kwargs):
            answer = super()._native_store_call_selected(method, args, **kwargs)
            if method in {"record_headless_receipt", "add_receipt"}:
                assert kwargs["selected_runtime_status"] is candidate
                writes.append((method, answer is HEADLESS_RECEIPT_UNSUPPORTED))
            return answer

    store = ObservedStore(guard_home, allow_system_keyring=False)
    try:
        # The previous selected resident is active and its client remains held
        # throughout the candidate call. No user account or real project is used.
        assert store.count_receipts() == 0
        owner = _published_owner(guard_home, prior[1])
        with monkeypatch.context() as patch:
            patch.setattr(native_runtime, "native_runtime_status", lambda: candidate)
            receipt = record_headless_receipt(
                store,
                harness="package-firewall",
                operation="status",
                payload={},
                result={"package_shims": {}, "installed_managers": []},
                workspace_id=None,
            )
        assert writes == [("record_headless_receipt", True), ("add_receipt", False)], _mixed_owner_diagnostics(
            guard_home, owner, candidate.identity.sha256
        )
        receipt_id = receipt["id"]
        assert isinstance(receipt_id, str)
        row = store.get_receipt(receipt_id)
        assert row is not None
        assert row["artifact_hash"] == "60fd550e25fe087fdde12eb61ad0c6bd0c217e9acfe98afc0832d8393c0dcf0a"
        assert store.count_receipts() == 1
        # The authenticated old-method refusal and subsequent store write both
        # used the same published prior owner; no candidate generation appeared.
        assert _published_owner(guard_home, prior[1]) == owner
        assert _selected_identity("previous") == prior
    finally:
        close_native_residents(guard_home)
