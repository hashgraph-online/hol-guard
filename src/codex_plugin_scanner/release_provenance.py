"""Explicit verification of a downloaded release artifact with GitHub CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Protocol, cast
from urllib.parse import quote

from .guard.mdm.runtime_request import runtime_answer

_MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
_MAX_BUNDLE_BYTES = 4 * 1024 * 1024
_COPY_CHUNK_BYTES = 1024 * 1024
_VERIFICATION_TIMEOUT = 45
_MIN_GITHUB_CLI_VERSION = (2, 102, 0)
_REPOSITORY_IDS = "[.[].verificationResult.signature.certificate.sourceRepositoryIdentifier]"


class _ReleaseArguments(Protocol):
    artifact: str
    bundle: str
    format: str
    repository: str
    repository_id: str
    source_ref: str
    source_revision: str
    workflow: str


def _snapshot(source: str, target: Path, limit: int) -> str:
    path = Path(source)
    if not path.is_file() or not 0 < path.stat().st_size <= limit:
        raise ValueError("invalid input size or type")
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as original, target.open("xb") as copy:
        while chunk := original.read(_COPY_CHUNK_BYTES):
            total += len(chunk)
            if total > limit:
                raise ValueError("input exceeded its size limit")
            digest.update(chunk)
            _ = copy.write(chunk)
    if not total:
        raise ValueError("input is empty")
    return digest.hexdigest()


def _validate_expectations(args: _ReleaseArguments, parser: argparse.ArgumentParser) -> None:
    expectations = (
        ("repository", args.repository, r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}"),
        ("repository-id", args.repository_id, r"[1-9][0-9]{0,19}"),
        ("source-revision", args.source_revision, r"[a-fA-F0-9]{40}"),
        ("workflow", args.workflow, r"\.github/workflows/[A-Za-z0-9_.-]{1,100}\.ya?ml"),
    )
    for flag, value, pattern in expectations:
        if not re.fullmatch(pattern, value):
            parser.error(f"verify-release requires a valid --{flag}")
    if not _valid_tag_ref(args.source_ref):
        parser.error("verify-release requires a valid --source-ref")


def _valid_tag_ref(ref: str) -> bool:
    # https://git-scm.com/docs/git-check-ref-format
    return (
        ref.startswith("refs/tags/")
        and not ref.endswith(".")
        and ".." not in ref
        and "@{" not in ref
        and not re.search(r"[\x00-\x20\x7f~^:?*\[\\]", ref)
        and all(
            component and not component.startswith(".") and not component.endswith(".lock")
            for component in ref.split("/")
        )
    )


def _verify(args: _ReleaseArguments, gh: str, artifact: Path, bundle: Path) -> tuple[str, str]:
    try:
        version = subprocess.run(
            [gh, "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        match = re.match(rb"gh version (\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:\+[\w.-]+)?(?=\s|$)", version.stdout)
        if version.returncode or match is None or tuple(map(int, match.groups())) < _MIN_GITHUB_CLI_VERSION:
            return "unavailable", "github_cli_version_unsupported"
        completed = subprocess.run(
            [
                gh,
                "attestation",
                "verify",
                str(artifact),
                "--hostname",
                "github.com",
                "--bundle",
                str(bundle),
                "--repo",
                args.repository,
                "--source-digest",
                args.source_revision.lower(),
                "--source-ref",
                args.source_ref,
                "--signer-workflow",
                f"{args.repository}/{args.workflow}",
                "--format",
                "json",
                "--jq",
                _REPOSITORY_IDS,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=_VERIFICATION_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable", "verifier_unavailable"
    if completed.returncode:
        return "unverified", "provenance_not_verified"
    try:
        repository_ids = cast(object, json.loads(completed.stdout))
    except (UnicodeError, ValueError):
        return "unavailable", "invalid_verifier_response"
    if not isinstance(repository_ids, list) or args.repository_id not in repository_ids:
        return "unverified", "repository_id_not_verified"
    return "verified", "expected_build_verified"


def run_verify_release(namespace: object, parser: argparse.ArgumentParser) -> int:
    args = cast(_ReleaseArguments, namespace)
    _validate_expectations(args, parser)
    if isinstance(namespace, argparse.Namespace):
        previous: dict[str, object] = {key: getattr(namespace, "previous_" + key, None) for key in _PAIR_FIELDS}
        paths = [
            getattr(namespace, key, None)
            for key in ("previous_source_tree", "previous_commit_object", "source_tree", "commit_object")
        ]
        if any(path is not None for path in paths) and not all(paths):
            parser.error("source comparison requires both exports and both commit objects")
        if any(value is not None for value in previous.values()) or all(paths):
            return _run_history(args, previous, parser, [Path(path) for path in paths if path])
    digest = None
    bundle_digest = None
    gh = shutil.which("gh")
    if gh is None:
        status, reason = "unavailable", "github_cli_missing"
    else:
        try:
            with TemporaryDirectory(prefix="plugin-scanner-release-") as directory:
                artifact = Path(directory, "artifact")
                bundle = Path(directory, "bundle.jsonl")
                digest = _snapshot(args.artifact, artifact, _MAX_ARTIFACT_BYTES)
                bundle_digest = _snapshot(args.bundle, bundle, _MAX_BUNDLE_BYTES)
                status, reason = _verify(args, gh, artifact, bundle)
        except (OSError, ValueError):
            status, reason = "unavailable", "release_input_unreadable"
    if args.format == "json":
        print(
            json.dumps(
                {
                    "schemaVersion": "github-release-provenance.v1",
                    "status": status,
                    "reason": reason,
                    "artifactSha256": digest,
                    "bundleSha256": bundle_digest,
                    "expected": {
                        "repository": args.repository,
                        "repositoryId": args.repository_id,
                        "sourceRevision": args.source_revision.lower(),
                        "sourceRef": args.source_ref,
                        "signerWorkflow": args.workflow,
                    },
                }
            )
        )
    else:
        print(f"Release provenance {status} ({reason})")
    return 0 if status == "verified" else 1


_PAIR_FIELDS = ("artifact", "bundle", "source_revision", "source_ref")
_SCHEMA = "guard.scanner-release-history.v1"
_PUBLICATION = (
    "{id,tag_name,immutable,draft,prerelease,published_at,"
    "assets:(if (.assets|length)<=256 then [.assets[]|{name,digest,state}] else null end)}"
)
_LINK = "{status,base:.base_commit.sha,ancestor:.merge_base_commit.sha,ahead:.ahead_by,behind:.behind_by}"


def _get(gh: str, path: str, select: str) -> dict[str, object]:
    result = subprocess.run(
        [gh, "api", "--hostname", "github.com", path, "--jq", select],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=15,
        check=False,
    )
    if result.returncode or len(result.stdout) > 120000:
        raise ValueError("release metadata unavailable")
    data = cast(object, json.loads(result.stdout))
    if not isinstance(data, dict):
        raise ValueError("invalid release metadata")
    return cast(dict[str, object], data)


def _build(gh: str, args: _ReleaseArguments) -> tuple[str, str, str]:
    with TemporaryDirectory(prefix="scanner-history-") as directory:
        artifact = Path(directory, "artifact")
        bundle = Path(directory, "bundle.jsonl")
        digest = _snapshot(args.artifact, artifact, _MAX_ARTIFACT_BYTES)
        _ = _snapshot(args.bundle, bundle, _MAX_BUNDLE_BYTES)
        status, reason = _verify(args, gh, artifact, bundle)
    return status, reason, digest


def _publication(gh: str, args: _ReleaseArguments, digest: str) -> dict[str, object]:
    tag = args.source_ref.removeprefix("refs/tags/")
    repo = f"repositories/{args.repository_id}"
    release = _get(gh, f"{repo}/releases/tags/{tag}", _PUBLICATION)
    commit = _get(gh, f"{repo}/commits/{quote(args.source_ref, safe='')}", "{sha}")
    return {
        "revision": args.source_revision.lower(),
        "resolved": commit.get("sha"),
        "tag": tag,
        "sha256": digest,
        "release": release,
    }


def _same_repository(identity: dict[str, object], expected: _ReleaseArguments) -> bool:
    name = identity.get("full_name")
    return (
        isinstance(name, str)
        and name.isascii()
        and name.lower() == expected.repository.lower()
        and str(identity.get("id")) == expected.repository_id
    )


def _compare(
    gh: str, prior: _ReleaseArguments, current: _ReleaseArguments
) -> tuple[str, str, tuple[dict[str, object], str] | None]:
    try:
        old_status, reason, old_digest = _build(gh, prior)
        if old_status != "verified":
            return old_status, "previous_" + reason, None
        new_status, reason, new_digest = _build(gh, current)
        if new_status != "verified":
            return new_status, "current_" + reason, None
    except (OSError, ValueError):
        return "unavailable", "release_input_unreadable", None
    repo = f"repositories/{current.repository_id}"
    before = prior.source_revision.lower()
    after = current.source_revision.lower()
    try:
        identity = _get(gh, repo, "{id,full_name}")
        if not _same_repository(identity, current):
            return "unverified", "repository_changed", None
        request = {
            "schema": _SCHEMA,
            "repository_id": current.repository_id,
            "observed_id": identity["id"],
            "prior": _publication(gh, prior, old_digest),
            "current": _publication(gh, current, new_digest),
            "comparison": _get(gh, f"{repo}/compare/{before}...{after}?per_page=1", _LINK),
        }
        latest = _get(gh, repo, "{id,full_name}")
        if not _same_repository(latest, current) or latest["full_name"] != identity["full_name"]:
            return "unverified", "repository_changed", None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return "unavailable", "release_metadata_unavailable", None
    result = runtime_answer(
        "native-scanner-release-history-v1",
        "scanner-release-history",
        json.dumps(request, separators=(",", ":")),
        output_limit=2048,
        timeout_seconds=5,
        bounded_input=True,
    )
    if not result or result.get("schema") != _SCHEMA:
        return "unavailable", "comparison_unavailable", None
    if result.get("matched") is False:
        return "unverified", "release_order_not_established", None
    times = ("previousPublishedAt", "currentPublishedAt", "checkedAt", "expiresAt")
    numeric = (*times, "commitsAhead")
    expected = {"schema", "previousRevision", "currentRevision", "previousArtifactSha256", "currentArtifactSha256"}
    if set(result) != expected.union(numeric) or any(type(result[key]) is not int for key in numeric):
        return "unavailable", "comparison_unavailable", None
    older, newer, checked, expiry = (cast(int, result[key]) for key in times)
    if (
        not 0 < older < newer <= checked
        or expiry != checked + 86400
        or cast(int, result["commitsAhead"]) < 1
        or result.get("previousRevision") != before
        or result.get("currentRevision") != after
        or result.get("previousArtifactSha256") != old_digest
        or result.get("currentArtifactSha256") != new_digest
    ):
        return "unavailable", "comparison_unavailable", None
    # Keep the case-sensitive checkout name separate from public evidence.
    return "verified", "ordered_builds_verified", (result, str(identity["full_name"]).split("/")[1])


def _run_history(
    current: _ReleaseArguments, previous: dict[str, object], parser: argparse.ArgumentParser, paths: list[Path]
) -> int:
    if not all(previous.values()):
        parser.error("release comparison requires all four previous release arguments")
    prior = cast(_ReleaseArguments, cast(object, argparse.Namespace(**{**vars(current), **previous})))
    _validate_expectations(prior, parser)
    for item in (prior, current):
        if not re.fullmatch(r"refs/tags/v?[0-9]{1,18}(?:\.[0-9]{1,18}){2}", item.source_ref):
            parser.error("comparison requires stable three-part release tags")
    if current.repository.split("/")[1] in {".", ".."}:
        parser.error("comparison requires a repository name")
    gh = shutil.which("gh")
    status, reason, verified = _compare(gh, prior, current) if gh else ("unavailable", "github_cli_missing", None)
    evidence = verified[0] if verified else None
    summary = None
    if paths and verified is not None and status == "verified":
        from .release_scans import compare_sources

        evidence, checkout_name = verified
        summary = compare_sources(evidence, paths, checkout_name)
        if summary.get("status") != "compared":
            status, reason = "unavailable", str(summary["reason"])
            evidence = None
        else:
            reason = "ordered_sources_compared"
            evidence = {**evidence, "sourceComparison": summary}
    if current.format == "json":
        print(json.dumps({"schemaVersion": _SCHEMA, "status": status, "reason": reason, "history": evidence}))
    else:
        print(f"Release history {status} ({reason})")
        if summary is not None and status == "verified":
            print(
                f"Static findings: {summary['new']} new, {summary['retained']} retained, "
                f"{summary['noLongerObserved']} no longer observed"
            )
            changes = summary.get("declarationChanges")
            if isinstance(changes, dict):
                labels = ", ".join(changes["changedGroups"])
                print("Static changes: " + (labels or changes["status"].replace("_", " ")))
    return 0 if status == "verified" else 1
