"""HCS-style MCP trust scoring."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Literal, TypedDict, cast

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
from .trust_specs import MCP_TRUST_SPEC


def build_mcp_domain(plugin_dir: Path, categories: tuple[CategoryResult, ...]) -> TrustDomainScore | None:
    payload_state = load_mcp_payload(plugin_dir)
    if payload_state is None:
        return None

    payload = payload_state.payload
    security_checks = category_checks(categories, "Security")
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

    spec_by_id = {adapter.adapter_id: adapter for adapter in MCP_TRUST_SPEC.adapters}
    adapters = (
        build_adapter_score(
            spec_by_id["verification.config-integrity"],
            component_scores={"score": 100.0} if payload_state.parse_valid else None,
            rationales={
                "score": (
                    "The .mcp.json file parsed successfully."
                    if payload_state.parse_valid
                    else "The .mcp.json file did not parse, so config-integrity remains 0."
                )
            },
        ),
        build_adapter_score(
            spec_by_id["verification.execution-safety"],
            component_scores={"score": check_percent(security_checks, "No dangerous MCP commands")},
            rationales={"score": "Execution safety follows the scanner's dangerous-command check."},
        ),
        build_adapter_score(
            spec_by_id["verification.transport-security"],
            component_scores={"score": check_percent(security_checks, "MCP remote transports are hardened")},
            rationales={"score": "Transport security follows the scanner's hardened-remote check."},
        ),
        build_adapter_score(
            spec_by_id["metadata.server-naming"],
            component_scores={"score": 100.0} if has_named_surfaces else None,
            rationales={
                "score": (
                    "At least one MCP surface is explicitly named."
                    if has_named_surfaces
                    else "No local or remote MCP surfaces are declared."
                )
            },
        ),
        build_adapter_score(
            spec_by_id["metadata.command-or-endpoint"],
            component_scores=(
                {"score": 100.0} if has_named_surfaces and secure_remote_urls and local_commands_valid else None
            ),
            rationales={
                "score": (
                    "Every MCP surface declares a concrete command or HTTPS endpoint."
                    if has_named_surfaces and secure_remote_urls and local_commands_valid
                    else "At least one MCP surface is missing a valid command or secure endpoint."
                )
            },
        ),
        build_adapter_score(
            spec_by_id["metadata.config-shape"],
            component_scores={"score": 100.0} if config_shape else None,
            rationales={
                "score": (
                    "The top-level MCP config containers match the expected shape."
                    if config_shape
                    else "The MCP config containers do not match the expected shape."
                )
            },
        ),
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
    return McpSurfaceFacts(normalized_name, bool(normalized_command), bool(normalized_url), secure_endpoint, classified)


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
    resource = files("codex_plugin_scanner").joinpath("guard/contracts/data/trust/mcp-surface-rubric.v1.json")
    with resource.open("rb") as stream:
        raw = stream.read(16_385).replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != _SURFACE_SHA256:
        raise ValueError("Packaged MCP surface rubric digest mismatch.")
    table = cast(_SurfaceRubric, json.loads(raw))
    if table["schema"] != "guard.mcp-surface-rubric.v1" or [row["id"] for row in table["adapters"]] != [
        spec.adapter_id for spec in MCP_TRUST_SPEC.adapters
    ]:
        raise ValueError("Invalid MCP surface rubric.")
    return table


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
