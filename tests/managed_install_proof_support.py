"""Call the native artifact-proof operations directly from synthetic tests."""

from __future__ import annotations

import json
from collections.abc import Mapping

from codex_plugin_scanner.guard.harness_context import HarnessContext


def bind_managed_install_proof(manifest: Mapping[str, object], context: HarnessContext) -> dict[str, object]:
    from codex_plugin_scanner.guard.native_harness_client import ask

    answer = ask("proof_bind", context, manifest=dict(manifest))
    proof = answer.get("proof")
    assert isinstance(proof, str)
    return {**manifest, "protection_artifact_proof": json.loads(proof)}


def verify_managed_install_proof(manifest: Mapping[str, object], context: HarnessContext) -> bool | None:
    from codex_plugin_scanner.guard.native_harness_client import ask

    answer = ask("proof_verify", context, manifest=dict(manifest))
    verified = answer["verified"]
    assert verified is None or isinstance(verified, bool)
    return verified
