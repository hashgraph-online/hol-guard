"""Small installed objects share transport, while native checks remain mandatory."""

import base64

import pytest

from codex_plugin_scanner.guard.catalog_delivery import (
    installed_bundle,
    lifecycle,
    offline,
    preparation_authority,
    transport,
)


@pytest.fixture
def bundle(monkeypatch, tmp_path):
    authority = object.__new__(installed_bundle.VerifiedInstalledBundle)
    object.__setattr__(authority, "source_sha", "c" * 40)
    monkeypatch.setattr(installed_bundle, "_package", lambda: tmp_path)
    monkeypatch.setattr(installed_bundle, "_installation_root", lambda: tmp_path)
    (tmp_path / installed_bundle.ASSETS).mkdir(parents=True)
    return authority


def test_object_batches_bound_launch_count_and_preserve_every_answer(bundle, monkeypatch):
    calls = []
    references = [({"index": i}, 7) for i in range(131)]

    def native(operation, **fields):
        assert operation == "installed-batch"
        assert fields["source"] == bundle.source_sha
        calls.append(fields["items"])
        return {
            "items": [
                {"data": base64.b64encode(str(item["target"]["index"]).encode()).decode()} for item in fields["items"]
            ]
        }

    monkeypatch.setattr(installed_bundle, "call_object", native)
    assert list(bundle.fetch_objects(references)) == [str(i).encode() for i in range(131)]
    assert [len(items) for items in calls] == [64, 64, 3]
    assert [(item["target"], item["length"]) for items in calls for item in items] == references
    assert list(bundle.fetch_objects([])) == []
    assert len(calls) == 3


@pytest.mark.parametrize("fault", ["native", "container", "unavailable"])
def test_native_refusals_and_unavailability_never_fall_back(bundle, monkeypatch, fault):
    reason = installed_bundle.CONTAINER_STRUCTURE if fault == "container" else "native refusal"
    error = lifecycle.NativePackLifecycleUnavailableError(reason) if fault == "unavailable" else ValueError(reason)

    def refuse(*args, **kwargs):
        raise error

    monkeypatch.setattr(installed_bundle, "call_object", refuse)
    monkeypatch.setattr(
        installed_bundle.VerifiedInstalledBundle, "fetch", lambda *args: pytest.fail("native check bypassed")
    )
    expected = "installed bundle container invalid" if fault == "container" else reason
    with pytest.raises(type(error), match=expected):
        list(bundle.fetch_objects([({"member": "object"}, 7)]))


@pytest.mark.parametrize("reply", [{"items": []}, {"items": [{"data": "!"}]}])
def test_missing_or_malformed_answers_fail_closed(bundle, monkeypatch, reply):
    monkeypatch.setattr(installed_bundle, "call_object", lambda *args, **kwargs: reply)
    with pytest.raises(ValueError):
        list(bundle.fetch_objects([({"member": "object"}, 7)]))


def test_whole_objects_keep_the_existing_checked_file_transport(bundle, monkeypatch):
    monkeypatch.setattr(installed_bundle, "call_object", lambda *args, **kwargs: {"items": [{"kind": "object"}]})
    calls = []

    def fetch(self, location, maximum):
        calls.append((location, maximum))
        return b"checked"

    monkeypatch.setattr(installed_bundle.VerifiedInstalledBundle, "fetch", fetch)
    assert list(bundle.fetch_objects([({"asset": "whole"}, 7)])) == [b"checked"]
    assert calls == [({"asset": "whole"}, 7)]


def test_offline_prefetch_batches_objects_and_retains_archive_transfer(bundle, monkeypatch, tmp_path):
    object_ref = {"sha256": "a" * 64, "location": {"member": "object"}, "length": 7}
    archive_ref = {"sha256": "b" * 64, "location": {"member": "pack"}, "length": 100}
    plans = iter(
        [
            {"needs": [{"kind": "object", "reference": object_ref}, {"kind": "archive", "reference": archive_ref}]},
            {"complete": True},
        ]
    )
    monkeypatch.setattr(offline, "_request", lambda *args: next(plans))
    monkeypatch.setattr(
        preparation_authority, "installed_bundle_type", lambda: installed_bundle.VerifiedInstalledBundle
    )
    fetched = []

    def fetch_archives(self, needs):
        for need in needs:
            fetched.append((need["reference"]["location"], need["reference"]["length"]))
            yield need, b"archive"

    monkeypatch.setattr(installed_bundle.VerifiedInstalledBundle, "fetch_archives", fetch_archives)
    monkeypatch.setattr(
        installed_bundle,
        "call_object",
        lambda *args, **kwargs: {"items": [{"data": base64.b64encode(b"object").decode()}]},
    )
    objects, archives = [], []
    monkeypatch.setattr(offline, "publish_object", lambda *args: objects.append(args[1:]))
    monkeypatch.setattr(offline, "write_once", lambda *args: archives.append(args))
    monkeypatch.setattr(lifecycle._Session, "executable", lambda self: pytest.fail("test transport should not spawn"))
    assert offline.prefetch(bundle, tmp_path / "cache") == {"complete": True}
    assert objects == [(object_ref["sha256"], b"object")]
    assert fetched == [(archive_ref["location"], archive_ref["length"])]
    assert len(archives) == 1 and archives[0][1] == b"archive"


def _packs(count):
    return [{"reference": {"location": {"asset": f"pack-{i}"}, "length": 7 + i}} for i in range(count)]


@pytest.fixture
def pack_transport(bundle, monkeypatch):
    """Every third pack is installed; the rest need a native download URL."""
    checks, downloads = [], []

    def installed(self, location, maximum):
        index = int(location["asset"].removeprefix("pack-"))
        return f"installed-{index}".encode() if index % 3 == 0 else None

    def native(kind, **fields):
        assert kind == "installed-assets"
        assert fields["runtime_manifest"] == "checked"
        checks.append(fields["items"])
        return {"items": [{"url": item["location"]["asset"]} for item in fields["items"]]}

    def download(url, maximum):
        downloads.append((url, maximum))
        return f"downloaded-{url}".encode()

    monkeypatch.setattr(installed_bundle.VerifiedInstalledBundle, "_installed", installed)
    monkeypatch.setattr(lifecycle, "release_evidence", lambda authority: {"runtime_manifest": "checked"})
    monkeypatch.setattr(lifecycle, "invoke", native)
    monkeypatch.setattr(transport, "download", download)
    return checks, downloads


def test_archives_share_one_release_check_per_batch(bundle, pack_transport):
    checks, downloads = pack_transport
    needs = _packs(131)
    answers = [(need["reference"], data) for need, data in bundle.fetch_archives(needs)]
    assert sorted(ref["length"] - 7 for ref, _data in answers) == list(range(131))
    for reference, data in answers:
        index = reference["length"] - 7
        assert data == (f"installed-{index}" if index % 3 == 0 else f"downloaded-pack-{index}").encode()
    missing = [need["reference"] for i, need in enumerate(needs) if i % 3]
    assert [item for items in checks for item in items] == missing
    assert downloads == [(ref["location"]["asset"], ref["length"]) for ref in missing]
    assert len(checks) == 3


def test_installed_archives_need_no_release_check(bundle, pack_transport):
    checks, downloads = pack_transport
    needs = [need for i, need in enumerate(_packs(9)) if i % 3 == 0]
    assert [data for _need, data in bundle.fetch_archives(needs)] == [b"installed-0", b"installed-3", b"installed-6"]
    assert list(bundle.fetch_archives([])) == []
    assert not checks and not downloads


@pytest.mark.parametrize("fault", ["refused", "short"])
def test_a_refused_or_short_release_check_downloads_nothing_unchecked(bundle, pack_transport, monkeypatch, fault):
    _checks, downloads = pack_transport

    def native(kind, **fields):
        if fault == "refused":
            raise ValueError("pack_lifecycle_release_binding_invalid")
        return {"items": []}

    monkeypatch.setattr(lifecycle, "invoke", native)
    with pytest.raises(ValueError):
        list(bundle.fetch_archives(_packs(3)))
    assert downloads == []
