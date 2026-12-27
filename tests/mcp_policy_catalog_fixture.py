"""Admit authored MCP packs as signed fixture policy, before decision requests."""

from __future__ import annotations

from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from .shared_setup_store import build_once, prepared_packs, shared_root
from .test_native_pack_preparation import delivery as _build_delivery
from .test_native_pack_preparation import inventory as _build_inventory

_DELIVERY = []
_CATALOG_HOMES = {}


_INVENTORY_PATHS = ("package", "native", "program", "bundle", "published")


@pytest.fixture(scope="session")
def mcp_policy_inventory(tmp_path_factory):
    """Compile the authored catalog once per machine; every worker reads that build."""

    def build(scratch: Path) -> dict:
        inventory = _build_inventory.__wrapped__(SimpleNamespace(mktemp=lambda _name: scratch))
        return {"engine": inventory["engine"], **{name: str(inventory[name]) for name in _INVENTORY_PATHS}}

    root = shared_root(tmp_path_factory, "mcp-policy")
    recorded = build_once(root, "inventory", build)
    return {
        "engine": recorded["engine"],
        **{name: Path(recorded[name]) for name in _INVENTORY_PATHS},
        "prepared": root,
    }


@pytest.fixture
def mcp_policy_delivery(mcp_policy_inventory, tmp_path, monkeypatch):
    verified, _, engine = _build_delivery.__wrapped__(mcp_policy_inventory, tmp_path, monkeypatch)
    return verified, mcp_policy_inventory["prepared"], engine


@pytest.fixture(autouse=True)
def native_mcp_catalog_admission(request):
    modules = {
        "test_guard_mcp_server_grants",
        "test_guard_mcp_mail_server_policy",
        "test_guard_ftp_mcp_contribution",
        "test_guard_gmail_mcp_contribution",
        "test_guard_smithguard_mcp_contribution",
        "test_guard_remote_mcp_contributions",
        "test_guard_remote_mcp_endpoint_contract",
        "test_guard_remote_mcp_url_safety",
        "test_guard_remote_mcp_server_name_fallback",
        "test_guard_kranz_mcp_contribution",
        "test_guard_contributed_mcp_native",
        "test_guard_mcp_server_contribution",
        "test_guard_direct_mcp_contribution",
        "test_guard_beesum_mcp_contribution",
        "test_guard_health_vietnam_mcp_contribution",
    }
    if request.module.__name__.rsplit(".", 1)[-1] not in modules:
        yield
        return
    _DELIVERY[:] = [request.getfixturevalue("mcp_policy_delivery")]
    yield
    _DELIVERY.clear()
    _CATALOG_HOMES.clear()


def admit_mcp_layers(store, layers):
    from codex_plugin_scanner.guard.catalog_delivery import preparation
    from codex_plugin_scanner.guard.catalog_delivery.cache_io import Lease
    from codex_plugin_scanner.guard.native_command_control_authority import (
        AUTHORITY_FILE_NAME,
        AUTHORITY_MAX_BYTES,
        PACK_AUTHORITY_SCHEMA,
        ZERO_DIGEST,
        authority_binding,
        encode_authority,
    )
    from codex_plugin_scanner.guard.native_command_control_authority_io import (
        hold_command_control_authority_lock,
        write_private_state,
    )
    from codex_plugin_scanner.guard.native_command_control_authority_store import _key
    from codex_plugin_scanner.guard.native_command_control_binding import (
        NativeCommandProgramMetadata,
        build_native_command_control_binding,
    )
    from codex_plugin_scanner.guard.native_policy_snapshot_publisher import provision_native_verifier_key_for_store
    from codex_plugin_scanner.guard.runtime.extension_control_authority import (
        AuthorityHealth,
        ExtensionControlAuthorityView,
    )
    from codex_plugin_scanner.guard.runtime.extension_control_runtime import ExtensionControlRuntimeSnapshot
    from codex_plugin_scanner.guard.store import GuardStore

    from .mcp_policy_native_fixture import _ADMITTED, _BINDINGS, admit_mcp_policy_home

    key = (store.guard_home, layers)
    if key in _CATALOG_HOMES:
        store.guard_home = _CATALOG_HOMES[key]
        store.path = store.guard_home / "guard.db"
        return
    verified, shared, engine = _DELIVERY[0]
    enabled = {
        control.target.target_id
        for layer in layers
        if layer.kind.value == "local-admin"
        for control in layer.controls
        if control.target.kind.value == "extension" and control.state.value != "disabled"
    }
    # Independent homes keep the synthetic scenarios from rewriting one
    # authenticated revision with a different collection or control digest.
    # The preparation refuses a linked path, and macOS reaches its temporary folder through one.
    store.guard_home = store.guard_home.resolve() / ("mcp-policy-" + uuid4().hex)
    store.path = store.guard_home / "guard.db"
    real = GuardStore(store.guard_home)
    provision_native_verifier_key_for_store(real)
    # The first home with this selection runs the full preparation. Later ones
    # get private copies of its files, which the resident verifies on load.
    packs = store.guard_home / "native-runtime" / "command-packs"
    packs.mkdir(mode=0o700, parents=True, exist_ok=True)
    # The daemon also writes signed state here, which requires owner-only access.
    packs.parent.chmod(0o700)

    def prepare() -> dict[str, str]:
        return asdict(preparation.prepare(verified, enabled, packs, engine=engine).metadata)

    metadata = NativeCommandProgramMetadata(**prepared_packs(shared, [engine, sorted(enabled)], packs, prepare))
    Lease(packs).close()
    rebound = tuple(replace(layer, catalog_digest=metadata.catalog_digest) for layer in layers)
    snapshot = ExtensionControlRuntimeSnapshot.from_authority_view(
        ExtensionControlAuthorityView(
            health=AuthorityHealth.PROTECTED,
            revision=1,
            catalog_digest=metadata.catalog_digest,
            layers=rebound,
        )
    )
    binding = build_native_command_control_binding(snapshot, metadata)
    marker = dict(
        schema=PACK_AUTHORITY_SCHEMA,
        epoch=1,
        mutation_revision=1,
        authority_key_id=ZERO_DIGEST,
        phase="committed",
        effective_digest=binding["effective_digest"],
        recovery=None,
        pack_program_digest=metadata.program_digest,
    )
    with hold_command_control_authority_lock(real.guard_home):
        write_private_state(
            real.guard_home, AUTHORITY_FILE_NAME, encode_authority(marker, _key(real)), AUTHORITY_MAX_BYTES
        )
    binding["authority"] = authority_binding(marker)
    _BINDINGS[store.guard_home] = binding
    _ADMITTED.pop(store.guard_home, None)
    admit_mcp_policy_home(store.guard_home)
    _CATALOG_HOMES[key] = store.guard_home
