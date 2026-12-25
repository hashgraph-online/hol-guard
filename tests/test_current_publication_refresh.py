"""The periodic publisher advances the complete view with synthetic transport IO."""

from __future__ import annotations

import pytest

from codex_plugin_scanner.guard.catalog_delivery import (
    activation_store,
    active_security,
    discovery,
    lifecycle_store,
    preparation,
)
from codex_plugin_scanner.guard.native_command_control_authority_store import _key
from tests.current_publication_support import ADDED, commit_initial, periodic, read, workers
from tests.current_publication_support import publication as publication

# The shared fixture needs the compiled runtime. Naming that here lets the
# change planner see it when only this file changes.
pytestmark = pytest.mark.usefixtures("native_hook_force")


def test_periodic_publisher_advances_complete_readiness_and_enable_without_package_update(publication):
    state = publication
    # Initial installed metadata is immediately independent of publisher outage.
    state.offline = True
    with pytest.raises(ValueError, match="preparing"):
        discovery.installed_discovery(state.home)
    workers()
    initial = discovery.installed_discovery(state.home)
    assert initial.authority == state.installed.digest
    assert read(state)["total_count"] == state.initial_count
    active = commit_initial(state)
    before = (
        active.record_digest,
        active.metadata.program_digest,
        active.metadata.catalog_digest,
        active.metadata.trust_digest,
        lifecycle_store.read(state.store),
        active_security.scope_identity(state.store),
    )
    state.offline = False
    periodic(state)
    current = discovery.installed_discovery(state.home)
    assert current.authority != initial.authority, getattr(state, "last_error", None)
    assert any("/compare/" in url for url in state.calls)
    assert read(state)["total_count"] == state.initial_count + 1
    result = read(state, "q=AgenticJobs&limit=1")
    assert result["total_count"] == 1 and result["items"][0]["extension_id"] == ADDED
    assert result["items"][0]["catalog_defaults"]["enabled"] is False
    # Cloud consumers use this same fixed complete-view accessor; no separate
    # caller-supplied Root/preparation command can select a partial collection.
    assert discovery.require_handle(discovery.installed_discovery(state.home), state.home) is current
    active = activation_store.read(state.store)
    assert (
        active.record_digest,
        active.metadata.program_digest,
        active.metadata.catalog_digest,
        active.metadata.trust_digest,
        lifecycle_store.read(state.store),
        active_security.scope_identity(state.store),
    ) == before
    # Existing automatic enable preparation retries unavailable installed data
    # with the authenticated current publisher, then stages native policy IR.
    from codex_plugin_scanner.guard.extension_controls import extension_control_prepared as candidates
    from codex_plugin_scanner.guard.runtime.extension_control_contract import (
        ControlLayerKind,
        ControlState,
        ControlTarget,
        ControlTargetKind,
        ExtensionControl,
        ExtensionControlLayer,
    )
    from codex_plugin_scanner.guard.runtime.extension_control_proof import ExtensionControlMutation
    from codex_plugin_scanner.guard.runtime.generated_command_catalog import GeneratedCommandCatalog

    registry = GeneratedCommandCatalog.from_prepared_packs(active)
    layer = ExtensionControlLayer(
        schema_version="1.0.0",
        kind=ControlLayerKind.LOCAL_ADMIN,
        catalog_digest=registry.catalog_digest,
        global_lockdown=False,
        controls=(
            ExtensionControl(target=ControlTarget(ControlTargetKind.EXTENSION, ADDED), state=ControlState.ENABLED),
        ),
    )
    mutation = ExtensionControlMutation(
        previous_revision=0,
        catalog_digest=registry.catalog_digest,
        layers=(layer,),
        actor_id="fixture",
        idempotency_key="enable",
        nonce="enable",
    )
    staged = candidates.prepare_candidate(state.store, registry, mutation, (layer,))
    from codex_plugin_scanner.guard.catalog_delivery.activation_record import open_record

    opened = open_record(
        staged.draft.data,
        staged.draft.digest,
        staged.draft.mac,
        key=_key(state.store),
        directory=staged.draft.directory,
    )
    assert ADDED in opened.selected
    assert any("/pack-" in url for url in state.calls)
    state.offline = True
    with pytest.raises(preparation.UnavailablePackError, match="pack_policy_unavailable"):
        preparation.prepare(state.installed, [ADDED], state.home / "uncached", engine=state.engine)
