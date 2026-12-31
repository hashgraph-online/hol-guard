"""Local native attribution of already-collected scanner evidence, once per inventory."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import cast

from .mdm.runtime_request import runtime_answer
from .native_runner_authority import NativeRunnerAuthorityError

_FEATURE = "native-aibom-scanner-attribution-v1"
_SCHEMA = "guard.aibom-scanner-attribution.v1"
_MAX_BYTES = 512 * 1024


@dataclass(frozen=True, slots=True)
class Attribution:
    root: Path | None
    run_indices: tuple[int, ...]
    findings: tuple[tuple[int, str], ...]


class NativeAibomAttributionError(NativeRunnerAuthorityError):
    """Selected attribution failed; no partial inventory may be published."""


class AttributionUnavailable(Enum):
    SELECTED = "selected_native_attribution_unavailable"


UNAVAILABLE = AttributionUnavailable.SELECTED
Projection = Attribution | AttributionUnavailable | None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _path(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _artifact_wire(artifact: object, evidence: Mapping[str, object]) -> dict[str, object]:
    return {
        "item_kind": str(evidence.get("item_kind", "")),
        "artifact_type": _text(getattr(artifact, "artifact_type", None)),
        "config_path": _path(getattr(artifact, "config_path", None)),
        "name": _text(getattr(artifact, "name", None)),
        "artifact_id": _text(getattr(artifact, "artifact_id", None)),
    }


def _run_wire(run: object) -> dict[str, object]:
    metadata = getattr(run, "metadata", None)
    metadata = metadata if isinstance(metadata, dict) else {}
    target = _path(metadata.get("_targetPath"))
    if target is None or target == "missing":
        target = _path(metadata.get("target"))
    source = getattr(run, "source", None)
    return {
        "source": source if source in ("cisco-skill-scanner", "cisco-mcp-scanner") else "",
        "config_path": _path(metadata.get("_configPath")),
        "target_path": target if target != "missing" else None,
        "finding_paths": [_path(getattr(f, "file_path", None)) for f in tuple(getattr(run, "findings", ()) or ())],
    }


def _validated(entry: object, artifact: Mapping[str, object], runs: Sequence[Mapping[str, object]]) -> Projection:
    # A completed, request-bound read-only resource refusal preserves the
    # compatibility path for this entry, not for other completed projections.
    if entry in ({"status": "unsupported"}, {"status": "budget_exhausted"}):
        return None
    if not isinstance(entry, dict) or set(entry) != {"status", "projection"} or entry["status"] != "ok":
        return UNAVAILABLE
    p = entry["projection"]
    if not isinstance(p, dict) or set(p) != {"root", "run_indices", "findings"}:
        return UNAVAILABLE
    raw_root, raw_indices, raw_findings = (p[k] for k in ("root", "run_indices", "findings"))
    root: Path | None = None
    if raw_root is not None:
        config = artifact["config_path"]
        if not isinstance(raw_root, str) or not raw_root or "\0" in raw_root or not isinstance(config, str):
            return UNAVAILABLE
        root = Path(raw_root)
        configured = Path(config)
        if root != configured and root not in configured.parents:
            return UNAVAILABLE
    if not isinstance(raw_indices, list) or not isinstance(raw_findings, list):
        return UNAVAILABLE
    indices: list[int] = []
    kind = artifact["item_kind"]
    source = None
    if kind in ("skill", "plugin"):
        source = "cisco-skill-scanner"
    elif kind in ("mcp_server", "mcp_tool"):
        source = "cisco-mcp-scanner"
    for index in raw_indices:
        if type(index) is not int or not 0 <= index < len(runs) or (indices and index <= indices[-1]):
            return UNAVAILABLE
        if source is None or runs[index]["source"] != source:
            return UNAVAILABLE
        indices.append(index)
    can_have_findings = (
        root is not None
        and bool(indices)
        and (
            (kind == "skill" and artifact["artifact_type"] == "skill")
            or (kind in ("mcp_server", "mcp_tool") and artifact["artifact_type"] in ("mcp_server", "mcp_tool"))
        )
    )
    if raw_findings and not can_have_findings:
        return UNAVAILABLE
    findings: list[tuple[int, str]] = []
    count = len(cast(list[object], runs[indices[0]]["finding_paths"])) if indices else 0
    for finding in raw_findings:
        if not isinstance(finding, dict) or set(finding) != {"index", "file"}:
            return UNAVAILABLE
        index, file = finding["index"], finding["file"]
        if type(index) is not int or not 0 <= index < count or (findings and index <= findings[-1][0]):
            return UNAVAILABLE
        if not isinstance(file, str) or "\0" in file or Path(file).is_absolute() or Path(file).drive or Path(file).root:
            return UNAVAILABLE
        findings.append((index, file))
    return Attribution(root, tuple(indices), tuple(findings))


def project_attributions(
    artifacts: Sequence[object],
    source_evidence: Sequence[Mapping[str, object]],
    *,
    cisco_runs: tuple[object, ...],
    workspace_dir: Path | None,
) -> list[Projection]:
    count = len(artifacts)
    if not count:
        return []
    compatibility: list[Projection] = [None] * count
    unavailable: list[Projection] = [UNAVAILABLE] * count
    if count > 512 or len(cisco_runs) > 256 or count * len(cisco_runs) > 32768:
        return compatibility
    try:
        entries = [_artifact_wire(a, e) for a, e in zip(artifacts, source_evidence, strict=True)]
        runs = [_run_wire(r) for r in cisco_runs]
        findings = sum(len(cast(list[object], r["finding_paths"])) for r in runs)
        if findings > 8192 or count * findings > 32768:
            return compatibility
        wire = json.dumps(
            {
                "schema": _SCHEMA,
                "cwd": str(Path.cwd()),
                "workspace": str(workspace_dir) if workspace_dir is not None else None,
                "artifacts": entries,
                "runs": runs,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (OSError, TypeError, ValueError, UnicodeError):
        return compatibility
    if len(wire) > _MAX_BYTES:
        return compatibility
    selected = False

    def request() -> str:
        nonlocal selected
        selected = True
        return wire.decode("utf-8")

    try:
        reply = runtime_answer(
            _FEATURE,
            "aibom-scanner-attribution",
            request,
            deadline=time.monotonic() + min(30.0, 5.0 + count * 0.05),
            output_limit=4 * 1024 * 1024,
            bounded_input=True,
            reject_duplicate_reply_keys=True,
        )
    except (OSError, TypeError, ValueError, RuntimeError):
        return unavailable if selected else compatibility
    if not selected and reply is None:
        return compatibility
    if (
        reply is None
        or set(reply) != {"schema", "request_sha256", "entries"}
        or reply["schema"] != _SCHEMA
        or reply["request_sha256"] != hashlib.sha256(wire).hexdigest()
        or not isinstance(reply["entries"], list)
        or len(reply["entries"]) != count
    ):
        return unavailable
    return [
        _validated(row, artifact, runs)
        for row, artifact in zip(cast(list[object], reply["entries"]), entries, strict=True)
    ]


def materialize_attribution(
    projection: Attribution,
    *,
    artifact: object,
    item_kind: str,
    metadata: Mapping[str, object],
    cisco_runs: tuple[object, ...],
    render_run: Callable[[object], dict[str, object]],
    render_finding: Callable[[object, str], dict[str, object]],
) -> tuple[list[dict[str, object]], dict[str, object] | None]:
    scanner = "mcp" if item_kind in ("mcp_server", "mcp_tool") else "skill"
    layers: list[dict[str, object]] = [
        {"scanner": scanner, "run": render_run(cisco_runs[index])} for index in projection.run_indices
    ]
    if projection.root is None or not projection.run_indices:
        return layers, None
    if scanner == "skill":
        if item_kind != "skill" or metadata.get("artifactType") != "skill":
            return layers, None
    elif getattr(artifact, "artifact_type", None) not in ("mcp_server", "mcp_tool"):
        return layers, None
    run = cisco_runs[projection.run_indices[0]]
    findings = tuple(getattr(run, "findings", ()) or ())
    return layers, {
        "scanner": scanner,
        "entity_type": item_kind,
        "run": render_run(run),
        "findings": [render_finding(findings[index], file) for index, file in projection.findings],
    }
