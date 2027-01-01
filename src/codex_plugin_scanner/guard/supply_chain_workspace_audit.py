"""Workspace supply-chain audit, scan and explain payloads for the CLI and daemon control routes."""

from __future__ import annotations

import os
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

from . import local_supply_chain as _lsc
from . import supply_chain_cloud_audit as _cloud_audit
from .config import GuardConfig
from .native_package_audit_projection import (
    NativePackageAuditProjectionError,
    native_advisory_aliases,
    native_audit_receipt_metadata,
    native_blood_project,
    native_ci_gate_result,
    native_cloud_audit_payload,
    native_empty_audit_outcome,
    native_normalize_cloud_audit_response,
)
from .native_runner_authority import native_runner_authority
from .native_workspace_audit_report import native_merge_workspace_evaluations
from .native_workspace_inventory import (
    NativeWorkspaceInventoryError,
    check_audit_deadline,
    native_workspace_inventory,
)
from .runtime.package_intent_common import (
    PackageIntent,
    PackageIntentTarget,
    build_package_request_artifact,
)
from .runtime.package_protect_projection import (
    LOCAL_SUPPLY_CHAIN_HARNESS as _LOCAL_SUPPLY_CHAIN_HARNESS,
)
from .workspace_audit_legacy import _TARGET_CHUNK_BYTES as _TARGET_CHUNK_BYTES
from .workspace_audit_legacy import _merged_evaluation as _merged_evaluation
from .workspace_audit_legacy import _target_chunks as _target_chunks


def resolve_supply_chain_audit_workspace_dir(
    *,
    workspace_dir_value: object,
    workspace_value: object,
    allowed_roots: tuple[Path, ...],
    managed_workspace_dirs: Sequence[str] | None = None,
    reject_invalid_explicit: bool = False,
    guard_home: Path | None = None,
) -> Path | None:
    """The workspace an audit runs against; the native runtime resolves it.

    The request carries this process's working directory, home and
    ``CURSOR_PROJECT_DIR`` so the answer never depends on the resident's own.
    """

    try:
        cwd: str | None = os.getcwd()
    except OSError:
        cwd = None
    user_home = os.path.expanduser("~")
    cursor_project_dir = os.environ.get("CURSOR_PROJECT_DIR")
    answer = native_runner_authority(
        "supply_chain_audit_workspace_dir",
        {
            "explicit": [
                _home_expanded(value) for value in (workspace_dir_value, workspace_value) if isinstance(value, str)
            ],
            "allowed_roots": [str(root) for root in allowed_roots],
            "managed_workspace_dirs": [_home_expanded(value) for value in managed_workspace_dirs or ()],
            "cursor_project_dir": None if cursor_project_dir is None else _home_expanded(cursor_project_dir),
            "cwd": cwd,
            "user_home": None if user_home == "~" else user_home,
            "reject_invalid_explicit": reject_invalid_explicit,
        },
        guard_home=guard_home,
    )
    if answer.get("invalid_explicit") is True:
        raise ValueError("workspace_dir_invalid")
    workspace_dir = answer.get("workspace_dir")
    return Path(workspace_dir) if isinstance(workspace_dir, str) else None


def _home_expanded(value: str) -> str:
    """Expand a ``~user`` path here; the native runtime does not look up accounts."""

    stripped = value.strip()
    return os.path.expanduser(stripped) if stripped.startswith("~") else value


def audit_receipt_metadata(
    result: dict[str, object],
    *,
    workspace_dir: Path | None = None,
    store: Any | None = None,
) -> dict[str, object]:
    return native_audit_receipt_metadata(result, workspace_dir=workspace_dir, store=store)


def _enrich_evaluation_packages_with_advisory_aliases(
    evaluation: dict[str, object],
    store: Any,
) -> dict[str, object]:
    packages = evaluation.get("packages")
    if not isinstance(packages, list):
        return evaluation
    aliases = native_advisory_aliases(packages, store=store)
    enriched_packages: list[dict[str, object]] = []
    for index, package in enumerate(packages):
        if not isinstance(package, dict):
            continue
        enriched_packages.append({**package, "advisoryAliases": aliases[index]} if index in aliases else package)
    return {**evaluation, "packages": enriched_packages}


def build_workspace_scan_payload(
    *,
    store: Any,
    config: GuardConfig,
    workspace_dir: Path,
    now: str,
) -> tuple[dict[str, object], int]:
    return build_workspace_audit_payload(
        store=store,
        config=config,
        workspace_dir=workspace_dir,
        now=now,
        command_name="scan",
        sbom_paths=(),
    )


def build_workspace_audit_payload(
    *,
    store: Any,
    config: GuardConfig,
    workspace_dir: Path,
    now: str,
    command_name: str,
    sbom_paths: Sequence[str],
    ci: bool = False,
    fail_on: str = "high",
    before_workspace_dir: Path | None = None,
    after_workspace_dir: Path | None = None,
    allow_cloud_audit: bool = True,
    record_evidence: bool = True,
) -> tuple[dict[str, object], int]:
    runner = _lsc._runtime_runner_module()

    target_workspace_dir = after_workspace_dir or workspace_dir
    posture = _lsc.build_local_supply_chain_posture(store, config, now=now)
    diff_summary: dict[str, object] | None = None
    effective_before_dir = (
        before_workspace_dir if before_workspace_dir is not None and after_workspace_dir is not None else None
    )
    workspace_inventory = native_workspace_inventory(
        store,
        target_workspace_dir,
        sbom_paths=sbom_paths,
        before_workspace_dir=effective_before_dir,
        include_lockfile_warnings=True,
    )
    manifest_paths = workspace_inventory.manifest_paths
    lockfile_paths = workspace_inventory.lockfile_paths
    resolved_sbom_paths = workspace_inventory.sbom_paths
    inventory = workspace_inventory.inventory
    diff_summary = workspace_inventory.diff
    blood: dict[str, Any] | None = None
    if not inventory:
        blood = native_blood_project(
            store,
            workspace_dir=target_workspace_dir,
            before_workspace_dir=effective_before_dir,
            manifest_paths=manifest_paths,
            lockfile_paths=lockfile_paths,
            decision=None,
        )
    if not inventory and blood is None:
        audit_outcome, message = native_empty_audit_outcome(
            manifest_paths=manifest_paths,
            lockfile_paths=lockfile_paths,
            posture=posture,
            store=store,
        )
        return (
            {
                "generated_at": now,
                "mode": command_name,
                "manifest_paths": list(manifest_paths),
                "lockfile_paths": list(lockfile_paths),
                "sbom_paths": list(resolved_sbom_paths),
                "audit_outcome": audit_outcome,
                "audit_status": "incomplete",
                "message": message,
                "supply_chain": posture,
            },
            1,
        )
    evaluation: dict[str, object] | None = None if blood is None else {}
    source = "local"
    fallback_reason: dict[str, object] | None = None
    # Background assessments pass ``allow_cloud_audit=False``: nothing leaves
    # the device unless the user asked for this audit.
    if (
        evaluation is None
        and allow_cloud_audit
        and _cloud_audit._should_use_cloud_workspace_audit(store=store, posture=posture)
    ):
        try:
            auth_context = _lsc._resolve_guard_sync_auth_context(store)
            workspace_id = store.get_cloud_workspace_id()
            assert workspace_id is not None
            request_payload = native_cloud_audit_payload(
                store,
                workspace_dir=target_workspace_dir,
                workspace_id=workspace_id,
                inventory_digest=workspace_inventory.inventory_digest,
                sbom_paths=sbom_paths,
                before_workspace_dir=effective_before_dir,
                include_lockfile_warnings=True,
            )
            cloud_response, fallback_reason = _cloud_audit._run_cloud_workspace_audit(
                store=store,
                request_payload=request_payload,
                auth_context=auth_context,
                workspace_id=workspace_id,
            )
            if cloud_response is not None:
                evaluation = native_normalize_cloud_audit_response(store, cloud_response)
                source = "cloud"
        except (runner.GuardSyncAuthorizationExpiredError, runner.GuardSyncNotConfiguredError, RuntimeError) as error:
            fallback_reason = (
                {
                    "code": "native_projection_unavailable",
                    "message": "Guard could not build or read the Cloud audit natively, so Guard fell back locally.",
                }
                if isinstance(error, NativePackageAuditProjectionError)
                else {
                    "code": "cloud_auth_error",
                    "message": "Guard cloud authorization could not be refreshed, so Guard fell back locally.",
                }
            )
    if evaluation is None:
        evaluation = _workspace_local_evaluation(
            store=store,
            workspace_dir=target_workspace_dir,
            sbom_paths=sbom_paths,
            before_workspace_dir=effective_before_dir,
            manifest_paths=manifest_paths,
            lockfile_paths=lockfile_paths,
            command_name=command_name,
            inventory_digest=workspace_inventory.inventory_digest,
            now=now,
            record_evidence=record_evidence,
        )
    if inventory:
        evaluation = _enrich_evaluation_packages_with_advisory_aliases(evaluation, store)
        blood = native_blood_project(
            store,
            workspace_dir=target_workspace_dir,
            before_workspace_dir=effective_before_dir,
            manifest_paths=manifest_paths,
            lockfile_paths=lockfile_paths,
            decision=str(evaluation.get("decision") or "monitor"),
        )
    if blood is not None:
        evaluation = {
            **evaluation,
            **blood["evaluation"],
            "packages": [*_rows(evaluation.get("packages")), *blood["packages"]],
            "reasons": [*_rows(evaluation.get("reasons")), *blood["reasons"]],
        }
    payload: dict[str, object] = {
        "generated_at": now,
        "mode": command_name,
        "source": source,
        "manifest_paths": list(manifest_paths),
        "lockfile_paths": list(lockfile_paths),
        "sbom_paths": list(resolved_sbom_paths),
        "inventory": _inventory_summary(inventory),
        "evaluation": evaluation,
        "supply_chain": posture,
    }
    # A listed file of another tool that names no package was not audited.
    unread = not inventory and any(Path(path).name not in _BLOOD_FILES for path in (*manifest_paths, *lockfile_paths))
    if unread:
        outcome, message = native_empty_audit_outcome(
            manifest_paths=manifest_paths, lockfile_paths=lockfile_paths, posture=posture, store=store
        )
        payload.update(audit_outcome=outcome, audit_status="incomplete", message=message)
    lockfile_warnings = [*workspace_inventory.lockfile_warnings]
    if blood is not None:
        if any(isinstance(row, dict) and row.get("code") in _UNREAD_CODES for row in blood["warnings"]):
            unread = True
            payload.setdefault("message", "Guard could not read every Blood file, so this check is incomplete.")
            payload["audit_status"] = "incomplete"
        payload["blood"] = blood["summary"]
        counts = cast("dict[str, int]", payload["inventory"])
        counts["total_packages"] += int(blood["summary"]["outside_packages"])
        lockfile_warnings.extend(blood["warnings"])
    if lockfile_warnings:
        payload["lockfile_warnings"] = list(lockfile_warnings)
    if diff_summary is not None:
        payload["diff"] = diff_summary
    if fallback_reason is not None:
        payload["fallback_reason"] = fallback_reason
    exit_code = _evaluation_exit_code(str(evaluation.get("decision") or "monitor")) or int(unread)
    if ci:
        ci_result = native_ci_gate_result(evaluation, threshold=fail_on, store=store)
        payload["ci"] = ci_result
        if ci_result["matched"]:
            exit_code = 3
    return (payload, exit_code)


_BLOOD_FILES = frozenset({"package.blood", "workspace.blood", "package.lock"})
_UNREAD_CODES = frozenset({"lockfile_parse_warning", "manifest_parse_warning"})


def _rows(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _workspace_local_evaluation(
    *,
    store: Any,
    workspace_dir: Path,
    sbom_paths: Sequence[str],
    before_workspace_dir: Path | None,
    manifest_paths: tuple[str, ...],
    lockfile_paths: tuple[str, ...],
    command_name: str,
    inventory_digest: str,
    now: str,
    record_evidence: bool,
) -> dict[str, object]:
    # The targets walk repeats the audit's inventory options so its snapshot
    # digest is comparable; a workspace that changed in between is rejected
    # instead of scoring a different package set than the one reported.
    scanned = native_workspace_inventory(
        store,
        workspace_dir,
        sbom_paths=sbom_paths,
        before_workspace_dir=before_workspace_dir,
        include_lockfile_warnings=True,
        targets_only=True,
        audit_chunked=True,
    )
    if scanned.inventory_digest != inventory_digest:
        raise NativeWorkspaceInventoryError("Native workspace_inventory snapshot changed during audit")
    evaluations: list[dict[str, object]] = []
    native_chunks = scanned.audit_target_chunks
    chunks = native_chunks if native_chunks is not None else _target_chunks(scanned.scan_targets)
    for targets in chunks:
        check_audit_deadline()
        intent = _workspace_scan_intent(
            command_name=command_name,
            targets=targets,
            manifest_paths=manifest_paths,
            lockfile_paths=lockfile_paths,
        )
        assert intent is not None
        artifact = build_package_request_artifact(
            _LOCAL_SUPPLY_CHAIN_HARNESS,
            intent,
            config_path="hol-guard.toml",
            source_scope="project",
            guard_home=store.guard_home,
        )
        evaluation = _lsc.evaluate_package_request_artifact(
            artifact=artifact,
            store=store,
            workspace_dir=workspace_dir,
            now=now,
            record_evidence=record_evidence,
        )
        evaluations.append(evaluation.to_dict())
    if len(evaluations) == 1:
        return evaluations[0]
    if native_chunks is not None:
        projected = native_merge_workspace_evaluations(evaluations, store)
        if projected is not None:
            return projected
    return _merged_evaluation(evaluations)


def build_supply_chain_explain_payload(
    *,
    store: Any,
    config: GuardConfig,
    workspace_dir: Path,
    package_spec: str,
    ecosystem: str,
    now: str,
) -> tuple[dict[str, object], int]:
    posture = _lsc.build_local_supply_chain_posture(store, config, now=now)
    workspace_files = native_workspace_inventory(
        store, workspace_dir, files_only=True, package_spec=(ecosystem, package_spec)
    )
    manifest_paths, lockfile_paths = workspace_files.manifest_paths, workspace_files.lockfile_paths
    explained_target = workspace_files.package_target
    assert explained_target is not None
    intent = PackageIntent(
        package_manager=_lsc._PACKAGE_MANAGER_BY_ECOSYSTEM.get(ecosystem, ecosystem),
        intent_kind="install",
        command_tokens=("hol-guard", "supply-chain", "explain", package_spec),
        redacted_command=shlex.join(("hol-guard", "supply-chain", "explain", package_spec)),
        targets=(explained_target,),
        manifest_paths=manifest_paths,
        lockfile_paths=lockfile_paths,
    )
    artifact = build_package_request_artifact(
        _LOCAL_SUPPLY_CHAIN_HARNESS,
        intent,
        config_path="hol-guard.toml",
        source_scope="project",
        guard_home=store.guard_home,
    )
    evaluation = _lsc.evaluate_package_request_artifact(
        artifact=artifact,
        store=store,
        workspace_dir=workspace_dir,
        now=now,
    )
    payload: dict[str, object] = {
        "generated_at": now,
        "request": {
            "package": package_spec,
            "ecosystem": ecosystem,
            "manifest_paths": list(intent.manifest_paths),
            "lockfile_paths": list(intent.lockfile_paths),
        },
        "evaluation": evaluation.to_dict(),
        "supply_chain": posture,
    }
    return (payload, _evaluation_exit_code(evaluation.decision))


def _workspace_scan_intent(
    *,
    command_name: str,
    targets: tuple[PackageIntentTarget, ...],
    manifest_paths: tuple[str, ...],
    lockfile_paths: tuple[str, ...],
) -> PackageIntent | None:
    resolved_manifest_paths, resolved_lockfile_paths = manifest_paths, lockfile_paths
    if not targets and not resolved_manifest_paths and not resolved_lockfile_paths:
        return None
    package_manager = _lsc._package_manager_for_scan(resolved_manifest_paths)
    return PackageIntent(
        package_manager=package_manager,
        intent_kind="install",
        command_tokens=("hol-guard", "supply-chain", command_name),
        redacted_command=f"hol-guard supply-chain {command_name}",
        targets=targets,
        manifest_paths=resolved_manifest_paths,
        lockfile_paths=resolved_lockfile_paths,
    )


def _inventory_summary(inventory: tuple[dict[str, object], ...]) -> dict[str, int]:
    direct_count = sum(1 for item in inventory if bool(item.get("direct")))
    transitive_count = len(inventory) - direct_count
    sbom_count = sum(1 for item in inventory if not bool(item.get("direct")))
    return {
        "direct_package_count": direct_count,
        "sbom_package_count": sbom_count,
        "total_packages": len(inventory),
        "transitive_package_count": transitive_count,
    }


def _evaluation_exit_code(decision: str) -> int:
    return 2 if decision in {"block", "ask"} else 0
