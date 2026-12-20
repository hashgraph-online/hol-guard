"""Private evidence is bound to the job, independent source and observer key."""

import hashlib
import json
import shutil
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts import scanner_attestation as attest
from tests.scanner_release_fixtures import _MANIFEST, _forbidden, _source
from tests.test_scanner_disposable import _IMAGE, _SERVER


def _job(revision, image):
    return attest.WriteJob("fixture/demo", "demo", revision, _MANIFEST, image, "a" * 64)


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
            json.dumps(["fixture/demo", "demo", revision, _MANIFEST], separators=(",", ":")).encode()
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
