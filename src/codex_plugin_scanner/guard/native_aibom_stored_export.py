"""Private transport for the complete native stored-artifact projection."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Protocol, cast

from .harness_context import HarnessContext
from .inventory_contract import GuardAgentInventorySnapshot
from .inventory_contract_constants import _AIBOM_METADATA_KEYS  # pyright: ignore[reportPrivateUsage]
from .mdm.runtime_request import runtime_answer, runtime_offers
from .native_aibom_attribution import UNAVAILABLE, project_attributions

_FEATURE = "native-aibom-stored-export-v1"
_COMMAND = "aibom-stored-export"
_SCHEMA = "guard.aibom-stored-export.v1"
_BATCH_SCHEMA = "guard.aibom-stored-export-batch.v1"
_BATCH_BYTES = 1024 * 1024
_ENVELOPE_BYTES = 3 * _BATCH_BYTES
_REPLY_BYTES = 2 * 1024 * 1024
_ROWS = 256
_SNAPSHOT_ITEMS = 2048
_BINDING = re.compile(r"[0-9a-f]{64}\Z")


class _InventorySource(Protocol):
    def list_inventory(self) -> list[dict[str, object]]: ...


class NativeStoredExportError(ValueError):
    """A capable runtime did not return a complete stored report."""


def _failed() -> NativeStoredExportError:
    return NativeStoredExportError("native_aibom_stored_export_unavailable")


@dataclass(frozen=True, slots=True)
class _CapturedInventory:
    rows: list[dict[str, object]]

    def list_inventory(self) -> list[dict[str, object]]:
        return self.rows


def _json_default(value: object) -> str:
    # The inventory serializer treats a pathlib value as a filename.
    if isinstance(value, Path):
        return value.name
    raise TypeError("Unsupported inventory metadata value")


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, default=_json_default, separators=(",", ":"))


def _requires_python_encoding(value: object) -> bool:
    if isinstance(value, Path):
        return _requires_python_encoding(value.name)
    if isinstance(value, str):
        return any(0xD800 <= ord(character) <= 0xDFFF for character in value)
    if isinstance(value, dict):
        entries = cast("dict[object, object]", value)
        return any(_requires_python_encoding(key) or _requires_python_encoding(item) for key, item in entries.items())
    if isinstance(value, (list, tuple)):
        return any(_requires_python_encoding(item) for item in cast("list[object] | tuple[object, ...]", value))
    return False


def _snapshot_items(snapshots: tuple[GuardAgentInventorySnapshot, ...]) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    for snapshot in snapshots:
        for item in snapshot.items:
            metadata = {key: item.metadata[key] for key in _AIBOM_METADATA_KEYS if key in item.metadata}
            if _requires_python_encoding((snapshot.agent_type, item.item_id, metadata)):
                raise ValueError("snapshot metadata needs the legacy Python wire format")
            result.append({"harness": snapshot.agent_type, "artifact_id": item.item_id, "metadata": _json(metadata)})
    return result


def _needs_legacy_paths(rows: list[dict[str, object]], context: HarnessContext, user_home: Path) -> bool:
    if not context.home_dir.is_absolute() or not user_home.is_absolute():
        return True
    for row in rows:
        if row.get("artifact_type") != "skill_file":
            continue
        raw = row.get("config_path")
        if not isinstance(raw, str):
            continue
        if os.name == "nt":
            path = Path(raw)
            # pathlib normalizes Windows UNC separators before checking the
            # evidence path. Keep spellings the native prefix retains on the
            # compatibility route rather than accepting a different path.
            if path.drive.startswith("\\\\") and "/" in raw:
                return True
            if not path.is_absolute() and (
                path.anchor or (path.parts and path.parts[0].startswith("~") and path.parts[0] != "~")
            ):
                return True
        elif raw.startswith("//") and not raw.startswith("///"):
            return True
    return False


def _wire(action: dict[str, object]) -> str:
    return _json({"schema": _SCHEMA, "action": action})


def _answer(action: dict[str, object]) -> dict[str, object]:
    reply = runtime_answer(
        _FEATURE,
        _COMMAND,
        _wire(action),
        output_limit=_REPLY_BYTES,
        timeout_seconds=10.0,
    )
    if reply is None or reply.get("schema") != _SCHEMA:
        raise _failed()
    return reply


def _legacy(
    rows: list[dict[str, object]],
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
    context: HarnessContext,
    generated_at: str,
) -> list[dict[str, object]]:
    from . import aibom_cli as api

    # Overflow is rendering-only compatibility. Reuse the exact already-read
    # inventory; do not expand the store's access or reread mutable rows.
    return api._artifact_rows_from_store(  # pyright: ignore[reportPrivateUsage]
        _CapturedInventory(rows), snapshots, context=context, generated_at=generated_at
    )


@dataclass(frozen=True, slots=True)
class _Evidence:
    artifact: dict[str, str]
    metadata: str


def _evidence(
    requests: list[object],
    rows: list[dict[str, object]],
    context: HarnessContext,
    generated_at: str,
    *,
    offset: int,
    cached: dict[int, _Evidence],
) -> list[dict[str, object]]:
    from . import aibom_cli as api

    validated: list[tuple[int, dict[str, str]]] = []
    seen: set[int] = set()
    for request in requests:
        if not isinstance(request, dict) or request.keys() != {"index", "artifact"}:
            raise _failed()
        scope = cast("dict[str, object]", request)
        index, artifact = scope["index"], scope["artifact"]
        if type(index) is not int or index < 0 or index >= len(rows) or index in seen:
            raise _failed()
        row = rows[index]
        if row.get("artifact_type") != "skill_file":
            raise _failed()
        path = api._store_row_config_path(row)  # pyright: ignore[reportPrivateUsage]
        if path is None:
            raise _failed()
        artifact_id = str(row.get("artifact_id") or "")
        # Bind each request to the captured row before opening any local
        # file for evidence. This checks transport scope, not trust policy.
        expected = {
            "artifact_type": "skill_file",
            "artifact_id": artifact_id,
            "name": str(row.get("artifact_name") or artifact_id or "skill_file"),
            "config_path": str(path),
        }
        if artifact != expected:
            raise _failed()
        seen.add(index)
        validated.append((index, expected))
    uncached = [(index, artifact) for index, artifact in validated if offset + index not in cached]
    projections = project_attributions(
        [SimpleNamespace(**artifact) for _, artifact in uncached],
        [{"item_kind": "skill"} for _ in uncached],
        cisco_runs=(),
        workspace_dir=context.workspace_dir,
    )
    # A selected failure is not completed local trust evidence. Validate the
    # entire batch before populating the cache or completing the export.
    if any(projection is UNAVAILABLE for projection in projections):
        raise _failed()
    by_index = dict(zip((index for index, _ in uncached), projections, strict=True))
    result: list[dict[str, object]] = []
    for index, artifact in validated:
        original = offset + index
        evidence = cached.get(original)
        if evidence is None:
            evidence = _Evidence(
                artifact,
                _json(
                    api.apply_local_trust_metadata(
                        SimpleNamespace(**artifact),
                        captured_at=generated_at,
                        item_kind="skill",
                        metadata={"artifactType": "skill_file"},
                        workspace_dir=context.workspace_dir,
                        attribution=by_index[index],
                    )
                ),
            )
            cached[original] = evidence
        elif evidence.artifact != artifact:
            raise _failed()
        result.append({"index": index, "metadata": evidence.metadata})
    return result


@dataclass(frozen=True, slots=True)
class _BatchProjection:
    header: dict[str, object]
    context: HarnessContext
    generated_at: str
    cached: dict[int, _Evidence]

    def batch(self, rows: list[dict[str, object]]) -> str:
        return _json({**self.header, "rows": rows})

    def project(
        self, rows: list[dict[str, object]], *, offset: int = 0, encoded: str | None = None
    ) -> list[dict[str, object]] | None:
        batch = self.batch(rows) if encoded is None else encoded
        prepare: dict[str, object] = {"kind": "prepare", "batch": batch}
        if len(batch) > _BATCH_BYTES or len(_wire(prepare)) > _ENVELOPE_BYTES:
            return self.split(rows, offset)
        answer = _answer(prepare)
        if self.limit(answer):
            return self.split(rows, offset)
        if answer.keys() == {"schema", "result", "binding", "requests"} and answer["result"] == "needs_local_trust":
            binding, requests = answer["binding"], answer["requests"]
            if not isinstance(binding, str) or not _BINDING.fullmatch(binding):
                raise _failed()
            if not isinstance(requests, list) or not requests:
                raise _failed()
            evidence = _evidence(
                cast("list[object]", requests), rows, self.context, self.generated_at, offset=offset, cached=self.cached
            )
            complete: dict[str, object] = {"kind": "complete", "batch": batch, "binding": binding, "evidence": evidence}
            # Both encodings are ASCII. The Rust evidence total counts just
            # metadata bytes, while the envelope also carries its escaping.
            if (
                sum(len(cast("str", item["metadata"])) for item in evidence) > _BATCH_BYTES
                or len(_wire(complete)) > _ENVELOPE_BYTES
            ):
                return self.split(rows, offset)
            answer = _answer(complete)
            if self.limit(answer):
                return self.split(rows, offset)
        return _completed_rows(answer, rows)

    @staticmethod
    def limit(answer: dict[str, object]) -> bool:
        return answer in ({"schema": _SCHEMA, "result": "input_limit"}, {"schema": _SCHEMA, "result": "output_limit"})

    def split(self, rows: list[dict[str, object]], offset: int) -> list[dict[str, object]] | None:
        if len(rows) < 2:
            return None
        middle = len(rows) // 2
        first = self.project(rows[:middle], offset=offset)
        if first is None:
            return None
        later = self.project(rows[middle:], offset=offset + middle)
        # The caller sees no rows unless every subbatch completed.
        return None if later is None else first + later


def project_stored_export(
    store: _InventorySource,
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
    context: HarnessContext,
    *,
    generated_at: str,
) -> list[dict[str, object]] | None:
    """Return the complete native projection, or no native provider selected."""
    if not runtime_offers(_FEATURE):
        return None

    try:
        rows = store.list_inventory()
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        # Do not report or fall back on the first pages of a failed capture.
        raise _failed() from None
    try:
        user_home = Path.home()
        # Serde cannot decode a lone surrogate even after ASCII escaping.
        # The old exporter can use these exact host paths without a wire.
        paths = {"cwd": str(Path.cwd()), "report_home": str(context.home_dir), "user_home": str(user_home)}
        if _requires_python_encoding((paths, rows)) or _needs_legacy_paths(rows, context, user_home):
            raise ValueError("stored row needs legacy host or encoding semantics")
        items = _snapshot_items(snapshots)
        projection = _BatchProjection(
            {
                "schema": _BATCH_SCHEMA,
                **paths,
                "python_minor": sys.version_info.minor,
                "snapshot_items": items,
            },
            context,
            generated_at,
            {},
        )
        batch = projection.batch(rows)
    except (OSError, RuntimeError, TypeError, ValueError):
        return _legacy(rows, snapshots, context, generated_at)

    # Known compatibility only, before requesting native work or trust scans.
    if len(rows) > _ROWS or len(items) > _SNAPSHOT_ITEMS:
        return _legacy(rows, snapshots, context, generated_at)
    result = projection.project(rows, encoded=batch)
    return _legacy(rows, snapshots, context, generated_at) if result is None else result


def _completed_rows(answer: dict[str, object], rows: list[dict[str, object]]) -> list[dict[str, object]]:
    if answer.keys() != {"schema", "result", "rows"} or answer["result"] != "complete":
        raise _failed()
    projected = answer["rows"]
    if not isinstance(projected, list):
        raise _failed()
    ordered = cast("list[object]", projected)
    if len(ordered) != len(rows):
        raise _failed()
    result: list[dict[str, object]] = []
    for original, item in zip(rows, ordered, strict=True):
        if not isinstance(item, dict):
            raise _failed()
        row = cast("dict[str, object]", item)
        if (
            row.get("artifact_id") != original.get("artifact_id")
            or row.get("harness") != original.get("harness")
            or not isinstance(row.get("trust_verdict"), str)
            or original.keys() - row.keys()
            or row.keys() - original.keys() - set(_AIBOM_METADATA_KEYS) - {"trust_verdict", "present"}
        ):
            raise _failed()
        result.append(row)
    return result
