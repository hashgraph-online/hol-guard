"""Verify installed Guard no longer includes the historical authority fixture client."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from zipfile import ZipFile

from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer
from codex_plugin_scanner.guard.native_harness_client import _description
from codex_plugin_scanner.guard.native_runtime import native_runtime_status

_FEATURE = "native-local-authority-integrity-v1"
_COMMAND = "local-authority-integrity"
_TIMEOUT_SECONDS = 10.0


def main(wheel: Path) -> None:
    assert sys.flags.isolated and sys.prefix != sys.base_prefix and "HOL_GUARD_NATIVE_BINARY" not in os.environ
    assert os.environ.get("HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY") == "1"
    assert importlib.util.find_spec("codex_plugin_scanner.guard.local_authority_integrity") is None
    assert importlib.util.find_spec("codex_plugin_scanner.guard.codex_hook_integrity") is None
    assert _description("codex")["manifest_algorithm"] == "hmac-sha256"

    status = native_runtime_status()
    assert status.mode == "auto" and status.available and status.compatible
    assert status.identity is not None and status.capabilities is not None
    assert _FEATURE in status.capabilities.features
    program = status.identity.path.resolve()
    assert program.is_relative_to(Path(sys.prefix).resolve())
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        assert "codex_plugin_scanner/guard/local_authority_integrity.py" not in names
        assert "codex_plugin_scanner/guard/codex_hook_integrity.py" not in names
        assert not any(name.endswith("/local_authority_fixture.py") for name in names)
        assert program.read_bytes() == archive.read(f"codex_plugin_scanner/_native/{program.name}")

    # First historical byte-parity row from the checked-in Rust oracle.
    # The key is a fixed synthetic fixture (not a real Guard-home key).
    request: dict[str, object] = {
        "schema": "local-authority-integrity.v1",
        "payload": {
            "approval_id": "a1",
            "action": "allow",
            "workspace": "/tmp",
            "claimed_at": None,
            "expires_at": "2026-10-03T00:00:00Z",
            "n": 5,
        },
        "key_hex": "4b" * 32,
        "key_id": "kid-1",
        "purpose": "guard-local-once-approval",
    }
    expected = {
        "integrity_version": 1,
        "payload_hash": "58ff012f9b685c87e3147242858b23d78800e2620014ff82fb3f959fd74db055",
        "payload_mac": "f42573539338bb22074899e58dc011660d9acd7016dddabb742a58cd86842978",
        "integrity_key_id": "kid-1",
        "signed_at": "2026-10-02T00:00:00Z",
    }
    signed = runtime_answer(
        _FEATURE,
        _COMMAND,
        {**request, "op": "sign", "signed_at": expected["signed_at"]},
        output_limit=4096,
        timeout_seconds=_TIMEOUT_SECONDS,
    )
    assert signed == expected
    verify = {**request, "op": "verify", "integrity": expected}
    result = runtime_answer(_FEATURE, _COMMAND, verify, output_limit=4096, timeout_seconds=_TIMEOUT_SECONDS)
    assert result is not None and result["status"] == "valid"
    wrong_purpose = runtime_answer(
        _FEATURE,
        _COMMAND,
        {**verify, "purpose": "fixture-wrong-purpose"},
        output_limit=4096,
        timeout_seconds=_TIMEOUT_SECONDS,
    )
    assert wrong_purpose is not None and wrong_purpose["status"] == "tampered"
    print(
        "Installed Guard omits the historical fixture transport; native integrity bytes and refusal remain unchanged."
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
