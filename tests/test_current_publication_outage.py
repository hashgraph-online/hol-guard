"""A bad or missing publication never replaces the last complete view.

Each publication test prepares its own packages for most of a minute, and one
file runs on one worker, so these tests live in separate files.
"""

from __future__ import annotations

import copy

import pytest

from codex_plugin_scanner.guard.catalog_delivery import current_refresh, discovery
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from tests.current_publication_support import periodic, read
from tests.current_publication_support import publication as publication

# The shared fixture needs the compiled runtime. Naming that here lets the
# change planner see it when only this file changes.
pytestmark = pytest.mark.usefixtures("native_hook_force")


def test_invalid_incomplete_outage_and_restart_retain_complete_view(publication, monkeypatch):
    state = publication
    periodic(state)
    previous = discovery.installed_discovery(state.home)
    assert read(state)["total_count"] == state.initial_count + 1
    valid = copy.deepcopy(state.root)
    state.corrupt = True
    periodic(state)
    assert discovery.installed_discovery(state.home) is previous
    state.corrupt = False
    for field, value in [("publication_id", "99.9"), ("engine", "f" * 64), ("expires_at", 1), ("authority_epoch", 0)]:
        state.root = {**valid, field: value}
        if field == "engine":
            state.root = copy.deepcopy(state.root)
            state.root["policy"]["root"]["engine"] = value
        periodic(state)
        assert discovery.installed_discovery(state.home) is previous
    # Same publication ID with different authenticated content is substitution.
    state.root = {**valid, "issued_at": valid["issued_at"] - 1}
    periodic(state)
    assert discovery.installed_discovery(state.home) is previous
    # Clear transfers and fail new metadata IO: accepted cursor advances, the
    # complete view does not. A later outage cannot select an older Root.
    state.root = {**valid, "publication_id": "100.2"}
    state.root = copy.deepcopy(state.root)
    state.root["policy"]["transport"]["sha256"] = "f" * 64
    state.root["policy"]["transport"]["location"]["member"] = "object-" + "f" * 64 + ".json"
    state.missing = True
    periodic(state)
    assert discovery.installed_discovery(state.home) is previous
    state.offline = True
    # Same resident restart path: no registered handles survive. The protected
    # cursor selects cached, factory-reverified authority without network.
    close_native_residents(guard_home=state.home)
    discovery._cached = None
    periodic(state)
    restored = discovery.installed_discovery(state.home)
    assert restored.authority == previous.authority
    assert read(state)["total_count"] == state.initial_count + 1
    cache = state.home / "command-packs/current-publication"
    assert len(list(cache.glob("*.root"))) == 2
    reference = state.store._build_scoped_secret_ref(current_refresh.PREFIX)
    state.store._policy_integrity_secret_store.delete_secret(reference)
    with pytest.raises(ValueError, match="protected_cursor_missing"):
        current_refresh.refresh(state.store)
