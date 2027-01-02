"""HCS-style MCP trust scoring."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal, TypedDict, cast

from .guard.mdm.runtime_request import runtime_answer
from .models import CategoryResult
from .trust_helpers import (
    build_adapter_score,
    build_domain_score,
    category_checks,
    check_percent,
    is_https_url,
    load_mcp_payload,
)
from .trust_models import TrustDomainScore
from .trust_rubric_transport import RubricProtocol, project_scores
from .trust_specs import MCP_TRUST_SPEC, read_trust_asset

_MANIFEST_RUBRIC_SHA256 = "da34c4cef5ce42c522aa02b8e40c97b00c6918d98f280e05261f8eeb2a050a3c"
_MCP_SPEC_SHA256 = "65647547fc1a7b6073470e1415ef742df36f45a5fd58348505ad45bd9d884ca5"
_MANIFEST_PROTOCOL = RubricProtocol(
    "MCP manifest",
    "native-scanner-mcp-manifest-trust-v1",
    "scanner-mcp-manifest-trust",
    "guard.scanner-mcp-manifest-trust-request.v1",
    "guard.scanner-mcp-manifest-trust-result.v1",
    _MANIFEST_RUBRIC_SHA256,
    _MCP_SPEC_SHA256,
    10000,
)


class _ManifestRow(TypedDict):
    id: str
    fact: str
    rationales: list[str]


class _ManifestRubric(TypedDict):
    schema: str
    adapters: list[_ManifestRow]


def _read_mcp_rubric(filename: str, schema: str, digest: str) -> _ManifestRubric | _SurfaceRubric:
    description = "MCP manifest rubric" if schema == "guard.mcp-manifest-rubric.v1" else "MCP surface rubric"
    raw = read_trust_asset(filename)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"Packaged {description} digest mismatch.")
    table = cast("_ManifestRubric | _SurfaceRubric", json.loads(raw))
    if table["schema"] != schema or [row["id"] for row in table["adapters"]] != [
        adapter.adapter_id for adapter in MCP_TRUST_SPEC.adapters
    ]:
        raise ValueError(f"Invalid {description}.")
    return table


@lru_cache(maxsize=1)
def _manifest_rubric() -> _ManifestRubric:
    if hashlib.sha256(read_trust_asset("mcp-baseline.v1.json")).hexdigest() != _MCP_SPEC_SHA256:
        raise ValueError("Packaged MCP baseline digest mismatch.")
    return cast(
        _ManifestRubric,
        _read_mcp_rubric(
            "mcp-manifest-rubric.v1.json",
            "guard.mcp-manifest-rubric.v1",
            _MANIFEST_RUBRIC_SHA256,
        ),
    )


def _score_fact(value: bool | int) -> int | None:
    if type(value) is bool:
        return 10000 if value else None
    return value


@dataclass(frozen=True, slots=True)
class McpManifestFacts:
    parse_valid: bool
    named: bool
    endpoint: bool
    shape: bool

    def to_wire(self) -> dict[str, bool]:
        return {
            "parse_valid": self.parse_valid,
            "named": self.named,
            "endpoint": self.endpoint,
            "shape": self.shape,
        }


def mcp_manifest_facts(plugin_dir: Path) -> McpManifestFacts | None:
    payload_state = load_mcp_payload(plugin_dir)
    if payload_state is None:
        return None

    payload = payload_state.payload
    remotes = payload.get("remotes")
    servers = payload.get("mcpServers")
    remote_entries = remotes if isinstance(remotes, list) else []
    local_servers = servers if isinstance(servers, dict) else {}
    has_named_surfaces = bool(remote_entries) or bool(local_servers)
    secure_remote_urls = (
        all(isinstance(entry, dict) and is_https_url(str(entry.get("url", ""))) for entry in remote_entries)
        if remote_entries
        else True
    )
    local_commands_valid = True
    if local_servers:
        for config in local_servers.values():
            if not isinstance(config, dict):
                local_commands_valid = False
                break
            args_value = config.get("args")
            args_valid = args_value is None or (
                isinstance(args_value, list) and all(isinstance(value, str) for value in args_value)
            )
            if not (isinstance(config.get("command"), str) and bool(config.get("command")) and args_valid):
                local_commands_valid = False
                break
    config_shape = payload_state.parse_valid and (
        (remotes is None or isinstance(remotes, list)) and (servers is None or isinstance(servers, dict))
    )

    return McpManifestFacts(
        payload_state.parse_valid,
        has_named_surfaces,
        has_named_surfaces and secure_remote_urls and local_commands_valid,
        config_shape,
    )


def build_mcp_domain(
    plugin_dir: Path, categories: tuple[CategoryResult, ...], *, native: bool = True
) -> TrustDomainScore | None:
    facts = mcp_manifest_facts(plugin_dir)
    if facts is None:
        return None
    return build_mcp_manifest_domain_from_facts(facts, categories, native=native)


def build_mcp_manifest_domain_from_facts(
    manifest: McpManifestFacts,
    categories: tuple[CategoryResult, ...] = (),
    *,
    native: bool = False,
) -> TrustDomainScore:
    security_checks = category_checks(categories, "Security")
    facts: dict[str, bool | int] = {
        "parse_valid": manifest.parse_valid,
        "execution_score": round(check_percent(security_checks, "No dangerous MCP commands") * 100),
        "transport_score": round(check_percent(security_checks, "MCP remote transports are hardened") * 100),
        "named": manifest.named,
        "endpoint": manifest.endpoint,
        "shape": manifest.shape,
    }
    rows = _manifest_rubric()["adapters"]
    expected = [_score_fact(facts[row["fact"]]) for row in rows]
    scores = project_scores(_MANIFEST_PROTOCOL, facts, expected, runtime_answer) if native else expected
    adapters = tuple(
        build_adapter_score(
            spec,
            component_scores={"score": score / 100} if score is not None else None,
            rationales={"score": row["rationales"][int(facts[row["fact"]]) if len(row["rationales"]) > 1 else 0]},
        )
        for spec, row, score in zip(MCP_TRUST_SPEC.adapters, rows, scores, strict=True)
    )
    return build_domain_score(domain="mcp", spec=MCP_TRUST_SPEC, adapters=adapters)


McpSurfaceTransport = Literal["", "other", "stdio"]


@dataclass(frozen=True, slots=True)
class McpSurfaceFacts:
    name: str
    has_command: bool
    has_endpoint: bool
    secure_endpoint: bool
    transport: McpSurfaceTransport

    def to_wire(self) -> dict[str, object]:
        return {
            "label": self.name,
            "has_command": self.has_command,
            "has_endpoint": self.has_endpoint,
            "secure_endpoint": self.secure_endpoint,
            "transport": self.transport or "undeclared",
        }


def mcp_surface_facts(
    *,
    name: object,
    command: object,
    url: object,
    transport: object,
) -> McpSurfaceFacts | None:
    normalized_name = name.strip() if isinstance(name, str) else ""
    normalized_command = command.strip() if isinstance(command, str) else ""
    normalized_url = url.strip() if isinstance(url, str) else ""
    normalized_transport = transport.strip().lower() if isinstance(transport, str) else ""
    if not (normalized_name or normalized_command or normalized_url):
        return None

    # Run the legacy lexical predicate even for stdio; the legacy score gives
    # stdio precedence afterward, but the URL parser remains the same boundary.
    secure_endpoint = is_https_url(normalized_url)
    classified: McpSurfaceTransport
    if normalized_transport == "stdio":
        classified = "stdio"
    elif normalized_transport:
        classified = "other"
    else:
        classified = ""
    return McpSurfaceFacts(
        normalized_name,
        bool(normalized_command),
        bool(normalized_url),
        secure_endpoint,
        classified,
    )


def build_mcp_surface_domain(
    *,
    name: str | None,
    command: str | None,
    url: str | None,
    transport: str | None,
) -> TrustDomainScore | None:
    facts = mcp_surface_facts(name=name, command=command, url=url, transport=transport)
    if facts is None:
        return None
    return build_mcp_surface_domain_from_facts(facts)


class _SurfaceRow(TypedDict):
    id: str
    scores: list[int]
    rationales: list[str]


class _SurfaceRubric(TypedDict):
    schema: str
    adapters: list[_SurfaceRow]


_SURFACE_SHA256 = "b6fde2d54f330c7d10bd38356b51dbad10cf28206332a5645f21355925130222"


@lru_cache(maxsize=1)
def _surface_rubric() -> _SurfaceRubric:
    return cast(
        _SurfaceRubric,
        _read_mcp_rubric("mcp-surface-rubric.v1.json", "guard.mcp-surface-rubric.v1", _SURFACE_SHA256),
    )


def build_mcp_surface_domain_from_facts(facts: McpSurfaceFacts) -> TrustDomainScore:
    """Materialize the shared native rubric for a prior runtime or standalone scan."""
    named = bool(facts.name)
    endpoint = facts.has_command or facts.has_endpoint
    declared = bool(facts.transport)
    transport = 2 if facts.transport == "stdio" else int(declared)
    indices = (
        0,
        0,
        transport * 4 + int(facts.has_endpoint) * 2 + int(facts.secure_endpoint),
        int(named),
        int(endpoint),
        int(declared) * 2 + int(endpoint),
    )
    rows = _surface_rubric()["adapters"]
    adapters = []
    for spec, row, index in zip(MCP_TRUST_SPEC.adapters, rows, indices, strict=True):
        score = row["scores"][index]
        rationale = row["rationales"][index if len(row["rationales"]) > 1 else 0]
        evidence = {"score": (facts.name,)} if row["id"] == "metadata.server-naming" and named else None
        adapters.append(
            build_adapter_score(
                spec,
                component_scores={"score": float(score)} if score else None,
                rationales={"score": rationale},
                evidence=evidence,
            )
        )
    return build_domain_score(domain="mcp", spec=MCP_TRUST_SPEC, adapters=tuple(adapters))
