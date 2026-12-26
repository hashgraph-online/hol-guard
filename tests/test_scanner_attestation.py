"""Private evidence is bound to the job, independent source and observer key."""

import hashlib
import json
import shutil
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from codex_plugin_scanner.release_measurement import PackageMeasurement, ReleaseSource
from scripts import scanner_attestation as attest
from tests.scanner_release_fixtures import _MANIFEST, _forbidden, _source
from tests.test_scanner_disposable import _IMAGE, _SERVER
from tests.test_scanner_observer import _COUNTERS


def _job(revision, image):
    return attest.WriteJob("fixture/demo", "org.example/demo", revision, _MANIFEST, image, "a" * 64)


def test_attempt_identity():
    uid = "12345678-1234-4abc-8123-123456789012"
    challenge = attest.attempt_challenge(uid, 123)
    assert challenge == hashlib.sha256(f'["guard.write.attempt.v1","{uid}",123]'.encode()).hexdigest()
    assert challenge != attest.attempt_challenge(uid, 124)
    assert challenge != attest.attempt_challenge(uid[:-1] + "3", 123)
    for invalid in (uid.upper(), uid.replace("4abc", "1abc"), ""):
        with pytest.raises(ValueError):
            attest.attempt_challenge(invalid, 123)
    for invalid_time in (0, True, 2**53):
        with pytest.raises(ValueError):
            attest.attempt_challenge(uid, invalid_time)


def test_listing_path_components():
    job = _job("b" * 40, "sha256:" + "c" * 64)
    assert job.listing() != replace(job, slug="demo").listing()
    assert replace(job, slug="a" * 255 + "/" + "b" * 256).listing()
    for slug in ("", "/demo", "demo/", "a//demo", "a/../demo", "a/./demo", "a/" + "b" * 257, "b/" * 256 + "a"):
        with pytest.raises(ValueError):
            replace(job, slug=slug).listing()


def test_consent_and_policy_before_launch(monkeypatch, tmp_path):
    monkeypatch.setattr(attest.worker, "_run_probe", _forbidden)
    job = _job("b" * 40, "sha256:" + "c" * 64)
    options = dict(scan=tmp_path, launch=tmp_path, commit_body=tmp_path, signing_key=Ed25519PrivateKey.generate())
    assert attest.collect(job, **options) is None
    assert attest.collect(job, **options, allow_disposable_write=1) is None
    with pytest.raises(ValueError):
        attest.collect(replace(job, challenge=""), **options, allow_disposable_write=True)


@pytest.mark.parametrize("code", [0, 1, 2])
def test_no_signature_without_readback(monkeypatch, tmp_path, code):
    monkeypatch.setattr(attest.worker, "_run_probe", lambda _: (code, {"outcome": "verified"}))
    result = attest.collect(
        _job("b" * 40, "sha256:" + "c" * 64),
        scan=tmp_path,
        launch=tmp_path,
        commit_body=tmp_path,
        signing_key=Ed25519PrivateKey.generate(),
        allow_disposable_write=True,
    )
    assert result is None


def _fixture_report(job, snapshot):
    receipt = {
        "schema": "guard.scanner-write-observation.v1",
        "sourceRevision": job.revision,
        "snapshotSha256": hashlib.sha256(snapshot).hexdigest(),
        "manifestPathSha256": hashlib.sha256(job.manifest.encode()).hexdigest(),
        "capturedAt": 100,
        "observedAt": 110,
        "expiresAt": 150,
        "basis": "disposable-readback",
        "outcome": "verified",
        "calls": "matched",
        "writes": "matched",
    }
    report = {
        "outcome": "verified",
        "writeObservation": receipt,
        "observations": dict(_COUNTERS),
        "process": {"exitCode": 0, "stdoutBytes": 120, "stderrBytes": 0},
        "discovery": {"declarations": "matched", "toolCount": 1, "inventorySha256": "d" * 64},
        "probe": {
            "version": "linux-write.v2",
            "protocol": "2025-11-25",
            "image": job.image,
            "policySha256": attest.worker._observer.policy_digest(attest.worker._LIMITS, attest.worker._BOOT),
        },
        "comparison": {
            "schema": "guard.scanner-runtime-comparison.v1",
            "status": "compared",
            "effects": {"calls": "matched", "writes": "matched", "files": "unobserved", "egress": "unobserved"},
        },
    }
    report["evidenceSha256"] = hashlib.sha256(attest._canonical(report)).hexdigest()
    return report


def test_offline_verifier(tmp_path, monkeypatch):
    job = _job("b" * 40, "sha256:" + "c" * 64)
    source = ReleaseSource("sample", ((_MANIFEST, "{}"),))
    snapshot = b"sample"
    report = _fixture_report(job, snapshot)
    monkeypatch.setattr(attest.time, "time", lambda: 120)
    monkeypatch.setattr(attest.worker, "_run_probe", lambda _: (0, report))

    def measure(value, revision):
        if revision != job.revision:
            return None
        return PackageMeasurement(revision, snapshot if value == source else b"changed", 100, 150)

    monkeypatch.setattr(attest, "_measure", measure)
    key = Ed25519PrivateKey.generate()
    evidence = attest.collect(
        job, scan=tmp_path, launch=tmp_path, commit_body=tmp_path, signing_key=key, allow_disposable_write=True
    )
    assert evidence is not None and evidence.listing_receipt

    public = key.public_key()

    def check(bundle=evidence, pins=job, trusted=public, release=source):
        return attest.verify(pins, bundle, public_key=trusted, source=release)

    assert check() == "compared"
    raw = evidence.encode()

    def read(data, pins=job):
        return attest.verify_bundle(pins, data, public_key=public, source=source)

    assert read(raw) == "compared"
    assert read(raw, replace(job, challenge="e" * 64)) is None
    assert read(raw, replace(job, slug="other/demo")) is None
    for invalid in (b"", b"[]", b"{" * 2000, b"x" * 32769, b"\\xff", raw + b" ", b'{"extra":1,' + raw[1:]):
        assert read(invalid) is None
    for field, value in (
        ("signature", "0" * 128),
        ("signature", []),
        ("schema", "other"),
        ("report", "x" * 16385),
        ("listingReceipt", None),
        ("listingReceipt", {}),
        ("listingReceipt", "x" * 4097),
    ):
        assert read(attest._canonical({**json.loads(raw), field: value})) is None
    assert check(release=replace(source, files=())) is None
    assert check(trusted=Ed25519PrivateKey.generate().public_key()) is None
    assert check(pins=replace(job, challenge="e" * 64)) is None
    assert check(pins=replace(job, slug="another")) is None
    assert check(replace(evidence, signature=b"x" * 64)) is None
    assert check(replace(evidence, listing_receipt=None)) is None
    assert check(replace(evidence, report=evidence.report + b" ")) is None
    with monkeypatch.context() as changed:
        changed.setattr(attest.worker._observer, "policy_digest", lambda *_: "0" * 64)
        assert check() is None
    for now in (109, 150):
        monkeypatch.setattr(attest.time, "time", lambda now=now: now)
        assert check() is None


@pytest.mark.skipif(not _IMAGE, reason="requires an explicitly pinned local image")
@pytest.mark.parametrize(
    "declared,action,expected,narrow",
    [
        (True, "pass", "compared", True),
        (False, "pass", "review", True),
        (True, "path.read_bytes()", "review", False),
        (True, "os.listdir('.')", "review", False),
        (None, "pass", None, False),
    ],
)
def test_signed_readback(tmp_path, declared, action, expected, narrow, monkeypatch, capsys):
    root = tmp_path / "scan"
    root.mkdir()
    script = _SERVER.replace("sys.stdin.read()", action + "\nsys.stdin.read()")
    claims = {"tools": ["write_file"]}
    if declared is not None:
        claims["write"] = declared
    revision, source = _source(root, claims, script=script)
    commit = tmp_path / "commit"
    commit.write_text(source.commit)
    launch = tmp_path / "launch"
    shutil.copytree(root, launch)
    job = _job(revision, _IMAGE)
    key = Ed25519PrivateKey.generate()
    evidence = attest.collect(
        job, scan=root, launch=launch, commit_body=commit, signing_key=key, allow_disposable_write=True
    )
    captured = capsys.readouterr()
    assert not captured.out and not captured.err
    if expected is None:
        assert evidence is None
        return
    assert evidence is not None
    assert (evidence.listing_receipt is not None) is narrow
    assert attest.verify_bundle(job, evidence.encode(), public_key=key.public_key(), source=source) == expected
    assert all(marker not in evidence.report for marker in (b"private", b"fixture/demo", b"probe.txt", b"server.py"))
    public = key.public_key()

    def check(bundle=evidence, pins=job, trusted=public, snapshot=source):
        return attest.verify(pins, bundle, public_key=trusted, source=snapshot)

    assert check() == expected
    assert check(trusted=Ed25519PrivateKey.generate().public_key()) is None
    assert check(snapshot=replace(source, files=source.files[:-1])) is None
    for field, value in {
        "repository": "other/demo",
        "slug": "other",
        "revision": "d" * 40,
        "manifest": "mcp.json",
        "image": "sha256:" + "e" * 64,
        "challenge": "b" * 64,
    }.items():
        assert check(pins=replace(job, **{field: value})) is None
    assert check(replace(evidence, report=evidence.report + b" ")) is None
    assert check(replace(evidence, signature=b"x" * 64)) is None
    assert check(replace(evidence, report=b"x" * 16385)) is None
    assert check(replace(evidence, report=b"[]", signature=key.sign(attest._message(job, b"[]")))) is None
    assert check(replace(evidence, listing_receipt=b"{}")) is None
    data = json.loads(evidence.report)
    receipt = data["writeObservation"]
    if narrow:
        listing = json.loads(evidence.listing_receipt)
        digest = hashlib.sha256(
            json.dumps(["fixture/demo", "org.example/demo", revision, _MANIFEST], separators=(",", ":")).encode()
        ).hexdigest()
        assert job.listing() == digest
        assert json.loads(listing["payload"]) == receipt
        message = b"guard.write.listing.v1\0" + digest.encode() + b"\0" + listing["payload"].encode()
        public.verify(bytes.fromhex(listing["signature"]), message)
        assert check(replace(evidence, listing_receipt=None)) is None
    with monkeypatch.context() as changed:
        changed.setattr(attest.worker._observer, "policy_digest", lambda *_: "0" * 64)
        assert check() is None
    monkeypatch.setattr(attest.time, "time", lambda: receipt["expiresAt"])
    assert check() is None
