"""Local trust specifications used by the scanner."""

from __future__ import annotations

import json
from importlib.resources import files

from .trust_models import ContributionMode, TrustAdapterSpec, TrustSpecDefinition

SKILL_TRUST_SPEC = TrustSpecDefinition(
    spec_id="HCS-28",
    version="0.1",
    label="Skill Trust",
    spec_path="docs/trust/skill-trust-local.md",
    derived_from=("HCS-26", "HCS-28"),
    profile_id="hcs-28/baseline",
    profile_version="0.1",
    adapters=(
        TrustAdapterSpec(
            adapter_id="verification.review-status",
            label="Review Status",
            weight=0.50,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="verification.publisher-bound",
            label="Publisher Bound",
            weight=0.20,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="verification.repo-commit-integrity",
            label="Repo Commit Integrity",
            weight=0.40,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="verification.manifest-integrity",
            label="Manifest Integrity",
            weight=0.30,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="verification.domain-proof",
            label="Domain Proof",
            weight=0.10,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="metadata.links",
            label="Metadata Links",
            weight=0.30,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="metadata.description",
            label="Metadata Description",
            weight=0.25,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="metadata.taxonomy",
            label="Metadata Taxonomy",
            weight=0.20,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="metadata.provenance",
            label="Metadata Provenance",
            weight=0.25,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="upvotes",
            label="Upvotes",
            weight=1.0,
            component_keys=("score",),
            contribution_mode="conditional",
        ),
        TrustAdapterSpec(
            adapter_id="safety.cisco-scan",
            label="Cisco Safety Scan",
            weight=1.0,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="repository.health",
            label="Repository Health",
            weight=1.0,
            component_keys=("score",),
            contribution_mode="conditional",
        ),
    ),
)


def _mcp_spec_text(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("expected text in MCP trust specification")
    return value


def _mcp_spec_text_list(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError("expected an array of text in MCP trust specification")
    return tuple(_mcp_spec_text(item) for item in value)


def _mcp_spec_mode(value: object) -> ContributionMode:
    mode = _mcp_spec_text(value)
    if mode == "conditional":
        return "conditional"
    if mode == "universal":
        return "universal"
    if mode == "scoped":
        return "scoped"
    raise ValueError("invalid MCP adapter contribution mode")


def _read_mcp_trust_spec() -> TrustSpecDefinition:
    def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        values: dict[str, object] = {}
        for key, value in pairs:
            if key in values:
                raise ValueError("duplicate MCP trust specification key")
            values[key] = value
        return values

    resource = files("codex_plugin_scanner").joinpath("guard/contracts/data/trust/mcp-baseline.v1.json")
    with resource.open("rb") as stream:
        raw = stream.read(16_385)
    if len(raw) > 16_384:
        raise ValueError("MCP trust specification exceeds bound")
    spec: object = json.loads(raw, object_pairs_hook=unique_pairs)
    if not isinstance(spec, dict) or set(spec) != {
        "spec_id",
        "version",
        "label",
        "spec_path",
        "derived_from",
        "profile_id",
        "profile_version",
        "adapters",
    }:
        raise ValueError("invalid MCP trust specification")
    rows: object = spec["adapters"]
    if not isinstance(rows, list):
        raise ValueError("invalid MCP adapter list")
    adapters: list[TrustAdapterSpec] = []
    ids: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
            "adapter_id",
            "label",
            "weight",
            "component_keys",
            "contribution_mode",
            "default_component_key",
        }:
            raise ValueError("invalid MCP adapter specification")
        adapter_id = _mcp_spec_text(row["adapter_id"])
        mode = _mcp_spec_mode(row["contribution_mode"])
        weight: object = row["weight"]
        keys = _mcp_spec_text_list(row["component_keys"])
        default = _mcp_spec_text(row["default_component_key"])
        if (
            adapter_id in ids
            or not isinstance(weight, (float, int))
            or isinstance(weight, bool)
            or not 0.0 < weight <= 1.0
            or default not in keys
        ):
            raise ValueError("invalid MCP adapter spec")
        ids.add(adapter_id)
        adapters.append(
            TrustAdapterSpec(
                adapter_id=adapter_id,
                label=_mcp_spec_text(row["label"]),
                weight=float(weight),
                component_keys=keys,
                contribution_mode=mode,
                default_component_key=default,
            )
        )
    return TrustSpecDefinition(
        spec_id=_mcp_spec_text(spec["spec_id"]),
        version=_mcp_spec_text(spec["version"]),
        label=_mcp_spec_text(spec["label"]),
        spec_path=_mcp_spec_text(spec["spec_path"]),
        derived_from=_mcp_spec_text_list(spec["derived_from"]),
        profile_id=_mcp_spec_text(spec["profile_id"]),
        profile_version=_mcp_spec_text(spec["profile_version"]),
        adapters=tuple(adapters),
    )


MCP_TRUST_SPEC = _read_mcp_trust_spec()


PLUGIN_TRUST_SPEC = TrustSpecDefinition(
    spec_id="HOL-HCS-CODEX-PLUGIN-TRUST-DRAFT",
    version="0.1.0",
    label="Codex Plugin Trust",
    spec_path="docs/trust/plugin-trust-draft.md",
    derived_from=("HCS-26", "HCS-28"),
    profile_id="hol-codex-plugin-trust/baseline",
    profile_version="0.1",
    adapters=(
        TrustAdapterSpec(
            adapter_id="verification.manifest-integrity",
            label="Manifest Integrity",
            weight=0.35,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="verification.interface-integrity",
            label="Interface Integrity",
            weight=0.25,
            component_keys=("score",),
            contribution_mode="conditional",
        ),
        TrustAdapterSpec(
            adapter_id="verification.path-safety",
            label="Path Safety",
            weight=0.20,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="verification.marketplace-alignment",
            label="Marketplace Alignment",
            weight=0.20,
            component_keys=("score",),
            contribution_mode="conditional",
        ),
        TrustAdapterSpec(
            adapter_id="security.disclosure",
            label="Disclosure",
            weight=0.15,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="security.license",
            label="License",
            weight=0.10,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="security.secret-hygiene",
            label="Secret Hygiene",
            weight=0.35,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="security.mcp-safety",
            label="MCP Safety",
            weight=0.20,
            component_keys=("score",),
            contribution_mode="conditional",
        ),
        TrustAdapterSpec(
            adapter_id="security.approval-hygiene",
            label="Approval Hygiene",
            weight=0.20,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="metadata.documentation",
            label="Documentation",
            weight=0.15,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="metadata.manifest-metadata",
            label="Manifest Metadata",
            weight=0.2625,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="metadata.discoverability",
            label="Discoverability",
            weight=0.15,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="metadata.provenance",
            label="Provenance",
            weight=0.1875,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="operations.action-pinning",
            label="Action Pinning",
            weight=0.2625,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="operations.permission-scope",
            label="Permission Scope",
            weight=0.15,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="operations.untrusted-checkout",
            label="Untrusted Checkout",
            weight=0.1875,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="operations.update-automation",
            label="Update Automation",
            weight=0.15,
            component_keys=("score",),
            contribution_mode="universal",
        ),
    ),
)

INSTRUCTION_TRUST_SPEC = TrustSpecDefinition(
    spec_id="HOL-HCS-INSTRUCTION-TRUST-DRAFT",
    version="0.1.0",
    label="Instruction Trust",
    spec_path="docs/trust/instruction-trust-draft.md",
    derived_from=("HCS-26", "HCS-28"),
    profile_id="hol-instruction-trust/baseline",
    profile_version="0.1",
    adapters=(
        TrustAdapterSpec(
            adapter_id="instruction.structure",
            label="Instruction Structure",
            weight=0.25,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="instruction.scope-clarity",
            label="Scope Clarity",
            weight=0.20,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="instruction.operational-boundaries",
            label="Operational Boundaries",
            weight=0.25,
            component_keys=("score",),
            contribution_mode="conditional",
        ),
        TrustAdapterSpec(
            adapter_id="instruction.governance",
            label="Governance",
            weight=0.15,
            component_keys=("score",),
            contribution_mode="universal",
        ),
        TrustAdapterSpec(
            adapter_id="instruction.provenance",
            label="Provenance",
            weight=0.15,
            component_keys=("score",),
            contribution_mode="universal",
        ),
    ),
)
