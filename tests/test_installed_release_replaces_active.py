"""When an installed release replaces the command packs already active.

A release built from the same compiler engine used to keep the active packs,
so a release that changed only extension data never reached existing installs:
new rules and permissions stayed missing until some later release changed the
engine. Packs prepared from the floor's last installed release now follow the
installed release; packs from a remote publication, the same release, or a
release the protected floor refuses stay where they are. A runtime that
cannot answer is not a refusal, so the failure reaches startup's retry.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_command_control_authority_store
from codex_plugin_scanner.guard.catalog_delivery import installed_upgrade

ENGINE = "e" * 64
OLD = "a" * 40
NEW = "b" * 40


OLD_ROOT = "d" * 64


def _previous(*, engine=ENGINE, source=OLD, profile="installed", root=OLD_ROOT):
    record = {"root_digest": root} if profile is None else {"authority_profile": profile, "root_digest": root}
    return SimpleNamespace(engine=engine, source_sha=source, record=lambda: record)


@pytest.fixture
def floor(monkeypatch):
    state = {"installed": {"source": OLD, "root": OLD_ROOT}, "refuse": False, "unavailable": False, "transitions": []}
    monkeypatch.setattr(installed_upgrade.lifecycle_store, "inspect", lambda store: ("sealed-floor", state))
    monkeypatch.setattr(native_command_control_authority_store, "_key", lambda store: b"\0" * 32)
    monkeypatch.setattr(installed_upgrade.lifecycle, "installed_identity", lambda bundle: {"source": bundle.source_sha})

    def invoke(kind, **fields):
        assert kind == "transition" and fields["floor"] == "sealed-floor" and fields["ancestry"] is None
        state["transitions"].append(fields["candidate"])
        if state["refuse"]:
            raise ValueError("pack_lifecycle_version_rollback")
        if state["unavailable"]:
            raise installed_upgrade.lifecycle.NativePackLifecycleUnavailableError("native_pack_lifecycle_unavailable")
        return {"record": "next-floor"}

    monkeypatch.setattr(installed_upgrade.lifecycle, "invoke", invoke)
    return state


INSTALLED = SimpleNamespace(engine=ENGINE, source_sha=NEW)


@pytest.mark.parametrize("profile", ["installed", "committed-subset"])
def test_same_engine_release_replaces_packs_from_the_last_installed_release(floor, profile):
    assert installed_upgrade.release_replaces_active(object(), _previous(profile=profile), INSTALLED)
    assert floor["transitions"] == [{"source": NEW}]


def test_another_engine_always_replaces_the_active_packs(floor):
    assert installed_upgrade.release_replaces_active(object(), _previous(engine="f" * 64, profile="remote"), INSTALLED)
    assert floor["transitions"] == []


@pytest.mark.parametrize(
    "previous",
    [
        _previous(source=NEW),
        _previous(profile="remote"),
        _previous(profile=None),
    ],
    ids=["same-release", "remote-publication", "unlabelled-remote"],
)
def test_same_engine_keeps_packs_this_release_does_not_supersede(floor, previous):
    assert not installed_upgrade.release_replaces_active(object(), previous, INSTALLED)
    assert floor["transitions"] == []


def test_same_engine_keeps_packs_from_a_source_the_floor_did_not_install(floor):
    floor["installed"] = {"source": "c" * 40, "root": OLD_ROOT}
    assert not installed_upgrade.release_replaces_active(object(), _previous(), INSTALLED)


def test_same_engine_keeps_packs_when_the_floor_refuses_the_release(floor):
    floor["refuse"] = True
    assert not installed_upgrade.release_replaces_active(object(), _previous(), INSTALLED)
    assert floor["transitions"] == [{"source": NEW}]


def test_an_unanswered_transition_reaches_the_startup_retry(floor):
    floor["unavailable"] = True
    with pytest.raises(installed_upgrade.lifecycle.NativePackLifecycleUnavailableError):
        installed_upgrade.release_replaces_active(object(), _previous(), INSTALLED)


def test_same_engine_keeps_a_subset_cut_from_a_remote_publication_of_that_source(floor):
    # Saving an unchanged selection re-seals remote packs as a committed
    # subset; the remote root it keeps tells it apart from the installed one.
    assert not installed_upgrade.release_replaces_active(
        object(), _previous(profile="committed-subset", root="f" * 64), INSTALLED
    )
    assert floor["transitions"] == []


@pytest.mark.parametrize("code", installed_upgrade.FLOOR_REFUSALS)
def test_a_refusal_through_the_real_transport_keeps_the_active_packs(monkeypatch, code):
    # The runtime prints a refusal code on stderr and exits 2; the transport
    # turns that into an unavailable runtime, which must still read as a refusal.
    lifecycle = installed_upgrade.lifecycle
    monkeypatch.setattr(
        installed_upgrade.lifecycle_store,
        "inspect",
        lambda store: ("sealed", {"installed": {"source": OLD, "root": OLD_ROOT}}),
    )
    monkeypatch.setattr(native_command_control_authority_store, "_key", lambda store: b"\0" * 32)
    monkeypatch.setattr(lifecycle, "installed_identity", lambda bundle: {"source": bundle.source_sha})
    monkeypatch.setattr(lifecycle, "_Session", lambda stack: SimpleNamespace(executable=lambda: "runtime"))
    monkeypatch.setattr(lifecycle.transport, "_run_bounded", lambda *a, **k: (2, b"", f"{code}\n".encode()))
    assert not installed_upgrade.release_replaces_active(object(), _previous(), INSTALLED)


def test_a_crashed_runtime_through_the_real_transport_reaches_the_retry(monkeypatch):
    lifecycle = installed_upgrade.lifecycle
    monkeypatch.setattr(
        installed_upgrade.lifecycle_store,
        "inspect",
        lambda store: ("sealed", {"installed": {"source": OLD, "root": OLD_ROOT}}),
    )
    monkeypatch.setattr(native_command_control_authority_store, "_key", lambda store: b"\0" * 32)
    monkeypatch.setattr(lifecycle, "installed_identity", lambda bundle: {"source": bundle.source_sha})
    monkeypatch.setattr(lifecycle, "_Session", lambda stack: SimpleNamespace(executable=lambda: "runtime"))
    monkeypatch.setattr(lifecycle.transport, "_run_bounded", lambda *a, **k: (-9, b"", b""))
    with pytest.raises(lifecycle.NativePackLifecycleUnavailableError):
        installed_upgrade.release_replaces_active(object(), _previous(), INSTALLED)


def test_an_unreadable_release_reaches_the_startup_retry(floor, monkeypatch):
    def unreadable(bundle):
        raise ValueError("installed bundle manifest unreadable")

    monkeypatch.setattr(installed_upgrade.lifecycle, "installed_identity", unreadable)
    with pytest.raises(ValueError, match="unreadable"):
        installed_upgrade.release_replaces_active(object(), _previous(), INSTALLED)
