"""Transport and model hydration for native ecosystem discovery and normalization."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Literal, TypedDict, cast

from ..models import RequiredScanEvidenceUnavailableError
from .types import Ecosystem, NormalizedPackage, PackageCandidate

_SCHEMA = "guard.scanner-ecosystem.v1"
_FEATURE = "native-scanner-ecosystem-v1"
_COMMAND = "scanner-ecosystem"
_MARK = "\U000f0800"
_RE = re.compile(r"[0-9a-f]{64}\Z")


class _CandidateFields(TypedDict):
    ecosystem: Ecosystem
    package_kind: str
    root_path: Path
    manifest_path: Path | None
    detection_reason: str
    manifest_entry: dict[str, object] | None
    manifest_entry_index: int | None
    marketplace_manifest_path: Path | None
    source_entry: Path | None
    required_evidence_unavailable: str | None


class NativeEcosystemUnavailableError(RequiredScanEvidenceUnavailableError):
    """The native scanner did not return a complete projection."""


def _fail() -> NativeEcosystemUnavailableError:
    return NativeEcosystemUnavailableError("native_scanner_ecosystem_unavailable")


def _encode(s: str) -> str:
    out: list[str] = []
    for char in s:
        if 0xD800 <= ord(char) <= 0xDFFF:
            out.extend((_MARK, chr(0xF0000 + ord(char) - 0xD800)))
        elif char == _MARK:
            out.append(_MARK * 2)
        else:
            out.append(char)
    return "".join(out)


def _decode(s: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(s):
        c = s[i]
        i += 1
        if c == _MARK:
            if i >= len(s):
                raise _fail()
            second = s[i]
            i += 1
            if second == _MARK:
                out.append(_MARK)
            elif 0xF0000 <= ord(second) <= 0xF07FF:
                out.append(chr(ord(second) - 0xF0000 + 0xD800))
            else:
                raise _fail()
        else:
            out.append(c)
    return "".join(out)


def _decode_tree(value: object) -> object:
    if isinstance(value, str):
        return _decode(value)
    if isinstance(value, list):
        return [_decode_tree(v) for v in value]
    if isinstance(value, dict):
        return {
            _decode(str(k)): (
                v
                if k
                in {
                    "raw_manifest_json",
                    "entry_json",
                    "component_manifests_json",
                    "typed_skill_manifest_json",
                    "typed_skill_components_json",
                }
                else _decode_tree(v)
            )
            for k, v in value.items()
        }
    return value


def _json(v: object) -> str:
    return json.dumps(v, ensure_ascii=True, separators=(",", ":"))


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for k, v in pairs:
        if k in result:
            raise _fail()
        result[k] = v
    return result


def project(body: dict[str, object]) -> object:
    from ..guard.mdm.runtime_request import runtime_answer

    data = bytearray()
    digest = None
    total = None
    encoded = base64.b64encode(_json(body).encode("ascii")).decode("ascii")
    while True:
        frame = _json({"schema": _SCHEMA, "body": encoded, "offset": len(data)})
        if len(frame) > 3 * 1024 * 1024:
            raise _fail()
        answer = runtime_answer(
            _FEATURE,
            _COMMAND,
            frame,
            output_limit=2 * 1024 * 1024,
            timeout_seconds=30.0,
            allow_bundled_helper=True,
            bounded_input=True,
            reject_duplicate_reply_keys=True,
        )
        if (
            answer is None
            or answer.keys()
            != {"schema", "result", "start", "next", "total", "request_sha256", "result_sha256", "data"}
            or answer["schema"] != _SCHEMA
            or answer["result"] != "page"
            or type(answer["start"]) is not int
            or answer["start"] != len(data)
            or type(answer["next"]) is not int
            or type(answer["total"]) is not int
            or not len(data) < answer["next"] <= answer["total"] <= 32 * 1024 * 1024
            or answer["request_sha256"] != hashlib.sha256(frame.encode("ascii")).hexdigest()
            or not isinstance(answer["result_sha256"], str)
            or not _RE.fullmatch(answer["result_sha256"])
            or not isinstance(answer["data"], str)
        ):
            raise _fail()
        if total is None:
            total, digest = answer["total"], answer["result_sha256"]
        elif total != answer["total"] or digest != answer["result_sha256"]:
            raise _fail()
        try:
            chunk = base64.b64decode(answer["data"], validate=True)
        except ValueError as error:
            raise _fail() from error
        if len(chunk) != answer["next"] - len(data):
            raise _fail()
        data.extend(chunk)
        if len(data) == total:
            if hashlib.sha256(data).hexdigest() != digest:
                raise _fail()
            return _decode_tree(json.loads(data, object_pairs_hook=_unique))


def _path(root: Path, relative: object) -> Path | None:
    if relative is None:
        return None
    if not isinstance(relative, str):
        raise _fail()
    p = Path(relative)
    if p.is_absolute() or ".." in p.parts:
        raise _fail()
    return root / p


def _fastmcp(root: Path, selected: Ecosystem | None) -> dict[str, bool]:
    if selected not in (None, Ecosystem.MCP):
        return {}
    from ..integrations.mcp_stdio import is_fastmcp_entry
    from ..path_support import read_text_file_within_root

    result = {}
    for name in ("server.py", "main.py", "src/server.py", "src/main.py"):
        path = root / name
        try:
            source = read_text_file_within_root(root, path, max_bytes=128 * 1024)
        except (OSError, UnicodeError, ValueError, RuntimeError):
            continue
        result[name] = is_fastmcp_entry(source)
    return result


def detect_all(root: Path, ecosystem: Ecosystem | None = None) -> list[PackageCandidate]:
    return _detect(root, ecosystem, dedupe=True)


def detect_adapter(root: Path, ecosystem: Ecosystem) -> list[PackageCandidate]:
    return _detect(root, ecosystem, dedupe=False)


def _detect(root: Path, ecosystem: Ecosystem | None, *, dedupe: bool) -> list[PackageCandidate]:
    from .opencode import OpenCodeCandidate

    answer = project(
        {
            "op": "full_discover" if dedupe else "discover",
            "root": _encode(str(root.absolute())),
            "ecosystem": ecosystem.value if ecosystem is not None else None,
            "fastmcp": _fastmcp(root, ecosystem),
        }
    )
    if not isinstance(answer, list):
        raise _fail()
    result: list[PackageCandidate] = []
    for row in answer:
        if not isinstance(row, dict) or (ecosystem is not None and row.get("ecosystem") != ecosystem.value):
            raise _fail()
        row_ecosystem = Ecosystem(row["ecosystem"])
        package_root = _path(root, row["root"])
        if package_root is None:
            raise _fail()
        entry = json.loads(row["entry_json"]) if isinstance(row.get("entry_json"), str) else row["entry"]
        if (
            not isinstance(row["kind"], str)
            or not isinstance(row["reason"], str)
            or (entry is not None and not isinstance(entry, dict))
            or (row["entry_index"] is not None and type(row["entry_index"]) is not int)
            or not isinstance(row["config_layers"], list)
        ):
            raise _fail()
        unavailable = row.get("required_evidence_unavailable")
        if unavailable is not None and (
            unavailable != "deepseek-manifest-unavailable" or row_ecosystem is not Ecosystem.DEEPSEEK_HARNESS
        ):
            raise _fail()
        common: _CandidateFields = {
            "ecosystem": row_ecosystem,
            "package_kind": row["kind"],
            "root_path": package_root,
            "manifest_path": _path(root, row["manifest"]),
            "detection_reason": row["reason"],
            "manifest_entry": entry,
            "manifest_entry_index": row["entry_index"],
            "marketplace_manifest_path": _path(root, row["marketplace_manifest"]),
            "source_entry": _path(root, row["source_entry"]),
            "required_evidence_unavailable": unavailable,
        }
        layers = row["config_layers"]
        if row_ecosystem is Ecosystem.OPENCODE and layers:
            config = tuple(_path(root, p) for p in layers)
            if any(p is None for p in config):
                raise _fail()
            result.append(OpenCodeCandidate(**common, config_layers=cast("tuple[Path, ...]", config)))
        else:
            result.append(PackageCandidate(**common))
    return result


def _hydrate_codex_manifest_strings(answer: dict[str, object]) -> None:
    if "codex_manifest_reuse" not in answer:
        return
    reuse = answer.pop("codex_manifest_reuse")
    raw = answer.get("raw_manifest")
    metadata = answer.get("metadata")
    if not isinstance(reuse, dict) or reuse.keys() != {"fields", "metadata"}:
        raise _fail()
    if not isinstance(raw, dict) or not isinstance(metadata, dict):
        raise _fail()
    for target, keys, permitted in (
        (answer, reuse["fields"], {"name", "version"}),
        (metadata, reuse["metadata"], {"description", "license", "homepage", "repository"}),
    ):
        if not isinstance(keys, list):
            raise _fail()
        for key in keys:
            if not isinstance(key, str) or key not in permitted or key in target or not isinstance(raw.get(key), str):
                raise _fail()
            target[key] = raw[key]


def parse_adapter(candidate: PackageCandidate) -> NormalizedPackage:
    from .opencode import OpenCodePackage

    if candidate.required_evidence_unavailable is not None:
        raise NativeEcosystemUnavailableError("native_scanner_discovery_evidence_unavailable")
    root = candidate.root_path
    market = candidate.marketplace_manifest_path
    if market is None and candidate.manifest_entry is not None:
        market = candidate.manifest_path
    manifest = candidate.manifest_path
    if manifest is None:
        if candidate.ecosystem is Ecosystem.AGENT_PLUGINS:
            manifest = root / "plugin.json"
        elif candidate.ecosystem is Ecosystem.CURSOR:
            manifest = root / ".cursor-plugin" / "plugin.json"

    def relative(p: Path | None) -> str | None:
        if p is None:
            return None
        try:
            return _encode(p.relative_to(root).as_posix())
        except ValueError:
            # A Claude marketplace entry can own a manifest in the parent
            # marketplace. Its captured entry, not a parent path read, is input.
            if candidate.ecosystem is Ecosystem.CLAUDE and candidate.manifest_entry is not None:
                return None
            raise _fail() from None

    answer = project(
        {
            "op": "parse",
            "root": _encode(str(root.absolute())),
            "ecosystem": candidate.ecosystem.value,
            "kind": candidate.package_kind,
            "manifest": relative(manifest),
            "entry_json": _json(candidate.manifest_entry) if candidate.manifest_entry is not None else None,
            "overlay": candidate.manifest_entry is not None and market is not None and manifest != market,
            "same_marketplace_root": market is not None and market.parent.parent == root,
            "source_entry": relative(candidate.source_entry),
            "config_layers": [relative(p) for p in getattr(candidate, "config_layers", ())],
        }
    )
    if not isinstance(answer, dict):
        raise _fail()
    if "required_evidence_unavailable" in answer:
        # Discovery may have retained a package that disappeared. Do not
        # let a partial inventory stand in for a completed required scan.
        if answer == {"required_evidence_unavailable": "package-root-missing"}:
            raise NativeEcosystemUnavailableError("native_scanner_package_root_missing")
        if answer == {"required_evidence_unavailable": "portable-skill-walk-limit"}:
            raise NativeEcosystemUnavailableError("native_scanner_portable_skill_walk_limit")
        raise _fail()
    if candidate.ecosystem is Ecosystem.CODEX and answer.get("native_wrapper_kind") not in (
        "authored",
        "compatible",
        "invalid",
    ):
        raise _fail()
    if answer.get("manifest_parse_error_reason") == "manifest-too-large" and candidate.ecosystem in (
        Ecosystem.CODEX,
        Ecosystem.CLAUDE,
        Ecosystem.GEMINI,
        Ecosystem.AGENT_PLUGINS,
    ):
        # These adapters did not previously consume the parse-error bit.
        # A successful report cannot omit an unread main manifest.
        raise NativeEcosystemUnavailableError("native_scanner_manifest_too_large")
    if "raw_manifest_json" in answer:
        answer["raw_manifest"] = json.loads(answer.pop("raw_manifest_json"))
    if "codex_manifest_reuse" in answer:
        if candidate.ecosystem is not Ecosystem.CODEX:
            raise _fail()
        _hydrate_codex_manifest_strings(answer)
    if "component_manifests_json" in answer:
        answer["component_manifests"] = json.loads(answer.pop("component_manifests_json"))
    if "typed_skill_manifest_json" in answer or "typed_skill_components_json" in answer:
        from .native_skill_values import hydrate

        hydrate(
            answer,
            skill=candidate.ecosystem is Ecosystem.SKILL,
            agent=candidate.ecosystem is Ecosystem.AGENT_PLUGINS,
        )
    answer["components"] = {k: tuple(v) for k, v in answer["components"].items()}
    if candidate.ecosystem in (Ecosystem.GEMINI, Ecosystem.OPENCODE) and "commands" in answer["components"]:
        answer["components"]["commands"] = tuple(str(Path(p)) for p in answer["components"]["commands"])
    for k in (
        "component_manifests",
        "marketplace_conflicting_components",
        "inline_components",
        "openai_settings_unchecked",
    ):
        if k in answer:
            answer[k] = tuple(answer[k])
    if candidate.ecosystem is Ecosystem.GEMINI:
        answer["component_manifests"] = tuple(
            {**value, "hooks": tuple(value["hooks"])} if isinstance(value.get("hooks"), list) else value
            for value in answer["component_manifests"]
        )
    answer.update(ecosystem=candidate.ecosystem, package_kind=candidate.package_kind, root_path=root)
    if candidate.ecosystem is Ecosystem.OPENCODE:
        answer["manifest_path"] = _path(root, answer["manifest_path"])
        answer["config_errors"] = tuple((_path(root, p), r) for p, r in answer["config_errors"])
        answer["plugin_sources"] = {
            k: {
                int(i) if i.isdigit() and isinstance(answer["raw_manifest"].get(k), list) else i: _path(root, p)
                for i, p in v.items()
            }
            for k, v in answer["plugin_sources"].items()
        }
        for k in ("mcp_source", "config_path"):
            answer[k] = _path(root, answer[k])
        return OpenCodePackage(**answer)
    answer["manifest_path"] = manifest
    if candidate.ecosystem is Ecosystem.CLAUDE:
        answer["manifest_entry_index"] = candidate.manifest_entry_index
        answer["marketplace_manifest_path"] = market
    return NormalizedPackage(**answer)


def codex_wrapper_kind(root: Path, manifest: dict[str, object]) -> Literal["authored", "compatible", "invalid"]:
    value = project({"op": "wrapper_kind", "root": _encode(str(root.absolute())), "manifest_json": _json(manifest)})
    if value not in ("authored", "compatible", "invalid"):
        raise _fail()
    return cast("Literal['authored', 'compatible', 'invalid']", value)
