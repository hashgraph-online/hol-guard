"""Native cold ACK lookup for file-vault and mirrored integrity backends."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_policy_snapshot_acked as acked_reader
from codex_plugin_scanner.guard.native_policy_snapshot_acked import acked_snapshot_binding_for_store
from codex_plugin_scanner.guard.native_policy_snapshot_codec import (
    _canonical_json_bytes_v3,
    derive_native_policy_verifier_key,
)
from codex_plugin_scanner.guard.store_base import EncryptedFileSecretStore, SystemKeyringSecretStore
from codex_plugin_scanner.guard.store_policy_integrity_backend import MirroredPolicyIntegritySecretStore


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
