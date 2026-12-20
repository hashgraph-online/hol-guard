"""Private, operator-side authentication for a completed disposable write probe."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from codex_plugin_scanner.release_measurement import ReleaseSource, _measure
from scripts import scanner_disposable as worker


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class WriteJob:
    """Independent operator pins. Generate a new random challenge for each authorized job."""

    repository: str
    slug: str
    revision: str
    manifest: str
    image: str
    challenge: str

    def listing(self) -> str:
        if not (
            re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.repository)
            and len(self.repository) <= 256
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}", self.slug)
            and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", self.revision)
            and len(self.manifest) <= 512
            and re.fullmatch(r"(?:[\x20-\x7e]+/)?(?:server|\.?mcp)\.json", self.manifest)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", self.image)
            and re.fullmatch(r"[0-9a-f]{64}", self.challenge)
        ):
            raise ValueError("invalid write job")
        return _digest(_canonical([self.repository, self.slug, self.revision, self.manifest]))


@dataclass(frozen=True, slots=True, repr=False)
class AttestedWrite:
    """Private artifacts only. A narrow write receipt cannot represent every review reason."""

    report: bytes
    signature: bytes
    listing_receipt: bytes | None


def _message(job: WriteJob, report: bytes) -> bytes:
    return b"guard.write.report.v1\0" + job.listing().encode() + b"\0" + job.challenge.encode() + b"\0" + report


def _listing_message(job: WriteJob, receipt: bytes) -> bytes:
    return b"guard.write.listing.v1\0" + job.listing().encode() + b"\0" + receipt


def _current(receipt: dict, job: WriteJob) -> bool:
    captured, observed, expires = (receipt[k] for k in ("capturedAt", "observedAt", "expiresAt"))
    return (
        all(type(t) is int for t in (captured, observed, expires))
        and 0 < captured <= observed <= int(time.time()) < expires <= captured + 86400
        and receipt["schema"] == "guard.scanner-write-observation.v1"
        and receipt["basis"] == "disposable-readback"
        and receipt["sourceRevision"] == job.revision
        and receipt["manifestPathSha256"] == _digest(job.manifest.encode())
    )


def _review(report: dict, job: WriteJob) -> tuple[bool, bool]:
    receipt = report["writeObservation"]
    effects = report["comparison"]["effects"]
    discovery = report["discovery"]["declarations"]
    status = "review" if "undeclared" in (effects["calls"], effects["writes"]) else "compared"
    counters = worker._observer.parse_observations(_canonical(report["observations"]))
    if not (
        _current(receipt, job)
        and receipt["outcome"] == report["outcome"] == "verified"
        and report["comparison"]["status"] == status
        and effects["files"] == effects["egress"] == "unobserved"
        and discovery in {"matched", "changed", "unknown"}
        and receipt["calls"] == effects["calls"]
        and receipt["writes"] == effects["writes"]
        and effects["calls"] in {"matched", "undeclared", "unknown"}
        and effects["writes"] in {"matched", "undeclared"}
        and counters["probeClosed"]
        and report["probe"]
        == {
            "image": job.image,
            "protocol": "2025-11-25",
            "version": "linux-write.v2",
            "policySha256": worker._observer.policy_digest(worker._LIMITS, worker._BOOT),
        }
        and report["evidenceSha256"] == _digest(_canonical({k: v for k, v in report.items() if k != "evidenceSha256"}))
    ):
        raise ValueError("inconsistent observation")
    extra = worker._observer.needs_review(counters) or discovery != "matched"
    return extra or effects["calls"] != "matched" or effects["writes"] != "matched", extra


def collect(
    job: WriteJob,
    *,
    scan: Path,
    launch: Path,
    commit_body: Path,
    signing_key: Ed25519PrivateKey,
    allow_disposable_write: bool = False,
) -> AttestedWrite | None:
    """Run locally once. Never sign a report supplied by a package or forwarded by another process."""
    if allow_disposable_write is not True or not isinstance(signing_key, Ed25519PrivateKey):
        return None
    job.listing()
    code, report = worker._run_probe(
        argparse.Namespace(
            scan=scan,
            launch=launch,
            commit_body=commit_body,
            revision=job.revision,
            manifest=job.manifest,
            image=job.image,
            allow_disposable_write=True,
        )
    )
    if code not in (0, 1) or report.get("outcome") != "verified" or "writeObservation" not in report:
        return None
    try:
        review, extra = _review(report, job)
    except (KeyError, TypeError, ValueError):
        return None
    if code != int(review):
        return None
    raw = _canonical(report)
    signature = signing_key.sign(_message(job, raw))
    listing_receipt = None
    if not extra:
        payload = _canonical(report["writeObservation"])
        listing_receipt = _canonical(
            {"payload": payload.decode("ascii"), "signature": signing_key.sign(_listing_message(job, payload)).hex()}
        )
    if not _current(report["writeObservation"], job):
        return None
    return AttestedWrite(raw, signature, listing_receipt)


def verify(
    job: WriteJob, evidence: AttestedWrite, *, public_key: Ed25519PublicKey, source: ReleaseSource
) -> str | None:
    """Verify against a separately acquired snapshot. Return a private review state only."""
    if type(evidence) is not AttestedWrite or not isinstance(public_key, Ed25519PublicKey):
        return None
    try:
        raw = evidence.report
        if type(raw) is not bytes or not 1 <= len(raw) <= 16384:
            return None
        if type(evidence.signature) is not bytes or len(evidence.signature) != 64:
            return None
        public_key.verify(evidence.signature, _message(job, raw))
        report = json.loads(raw)
        if _canonical(report) != raw:
            return None
        review, extra = _review(report, job)
        receipt = report["writeObservation"]
        if extra:
            if evidence.listing_receipt is not None:
                return None
        else:
            narrow = evidence.listing_receipt
            if type(narrow) is not bytes or not 1 <= len(narrow) <= 4096:
                return None
            payload = _canonical(receipt)
            signature = bytes.fromhex(json.loads(narrow)["signature"])
            if narrow != _canonical({"payload": payload.decode("ascii"), "signature": signature.hex()}):
                return None
            public_key.verify(signature, _listing_message(job, payload))
        measurement = _measure(source, job.revision)
        if measurement is None or measurement.binding()["measuredSha256"] != receipt["snapshotSha256"]:
            return None
        if not _current(receipt, job):
            return None
        return "review" if review else "compared"
    except (InvalidSignature, KeyError, TypeError, ValueError, RuntimeError, OSError, RecursionError, OverflowError):
        return None
