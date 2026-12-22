"""A release upgrade keeps every pack the active selection holds.

Preparation builds its requested selection from the user's controls and the
new release's defaults. A pack the previous release turned on by default, and
no control names, would drop out of that selection, and the resident refuses
an upgrade that drops an active pack, so every startup would fail the same
migration. The upgrade passes the active selection through ``keep``.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_command_control_authority_store
from codex_plugin_scanner.guard.catalog_delivery import active_security
from codex_plugin_scanner.guard.extension_controls import extension_control_prepared as prepared

ACTIVE = frozenset({"command.controlled", "command.old-default"})


class _PlannedError(Exception):
    pass


@pytest.fixture
def planned(monkeypatch):
    previous = SimpleNamespace(selected=ACTIVE, engine="e" * 64, registry_ids=ACTIVE)
    seen = {}

    def invoke(operation, **arguments):
        seen.update(arguments)
        raise _PlannedError

    monkeypatch.setattr(prepared.activation_store, "read", lambda store: previous)
    monkeypatch.setattr(active_security, "reconcile", lambda store: None)
    monkeypatch.setattr(prepared, "installed_bundle_type", lambda: True)
    monkeypatch.setattr(prepared, "load_installed_bundle", lambda: object())
    monkeypatch.setattr(prepared, "_selection", lambda layers, registry: ({"command.controlled"}, set()))
    monkeypatch.setattr(prepared.lifecycle_store, "inspect", lambda store: ({}, {}))
    monkeypatch.setattr(native_command_control_authority_store, "_key", lambda store: b"k")
    monkeypatch.setattr(prepared.lifecycle, "installed_identity", lambda bundle: {})
    monkeypatch.setattr(prepared.lifecycle, "invoke", invoke)
    return seen


def test_the_upgrade_requests_every_active_pack(planned):
    with pytest.raises(_PlannedError):
        prepared.prepare_candidate(object(), None, None, (), keep=ACTIVE)
    assert planned["selected"] == sorted(ACTIVE)


def test_a_control_change_requests_only_what_the_controls_select(planned):
    with pytest.raises(_PlannedError):
        prepared.prepare_candidate(object(), None, None, ())
    assert planned["selected"] == ["command.controlled"]
