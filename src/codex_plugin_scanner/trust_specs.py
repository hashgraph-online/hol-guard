"""Local trust specifications used by the scanner."""

from __future__ import annotations

import hashlib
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


def _spec_text(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("expected text in packaged trust specification")
    return value


def _spec_text_list(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError("expected an array of text in packaged trust specification")
    return tuple(_spec_text(item) for item in value)


def _spec_mode(value: object) -> ContributionMode:
    mode = _spec_text(value)
    if mode == "conditional":
        return "conditional"
    if mode == "universal":
        return "universal"
    if mode == "scoped":
        return "scoped"
    raise ValueError("invalid trust adapter contribution mode")


def read_trust_asset(filename: str) -> bytes:
    """Read a bounded packaged scoring asset, normalizing checkout line endings."""
    resource = files("codex_plugin_scanner").joinpath(f"guard/contracts/data/trust/{filename}")
    with resource.open("rb") as stream:
        raw = stream.read(16_385)
    if len(raw) > 16_384:
        raise ValueError("packaged trust specification exceeds bound")
    return raw.replace(b"\r\n", b"\n")


def _read_packaged_trust_spec(filename: str, *, expected_sha256: str | None = None) -> TrustSpecDefinition:
    def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        values: dict[str, object] = {}
        for key, value in pairs:
            if key in values:
                raise ValueError("duplicate packaged trust specification key")
            values[key] = value
        return values

    raw = read_trust_asset(filename)
    if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("Packaged trust specification digest mismatch.")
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
        raise ValueError("invalid packaged trust specification")
    rows: object = spec["adapters"]
    if not isinstance(rows, list):
        raise ValueError("invalid trust adapter list")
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
            raise ValueError("invalid trust adapter specification")
        adapter_id = _spec_text(row["adapter_id"])
        mode = _spec_mode(row["contribution_mode"])
        weight: object = row["weight"]
        keys = _spec_text_list(row["component_keys"])
        default = _spec_text(row["default_component_key"])
        if (
            adapter_id in ids
            or not isinstance(weight, (float, int))
            or isinstance(weight, bool)
            or not 0.0 < weight <= 1.0
            or default not in keys
        ):
            raise ValueError("invalid trust adapter spec")
        ids.add(adapter_id)
        adapters.append(
            TrustAdapterSpec(
                adapter_id=adapter_id,
                label=_spec_text(row["label"]),
                weight=float(weight),
                component_keys=keys,
                contribution_mode=mode,
                default_component_key=default,
            )
        )
    return TrustSpecDefinition(
        spec_id=_spec_text(spec["spec_id"]),
        version=_spec_text(spec["version"]),
        label=_spec_text(spec["label"]),
        spec_path=_spec_text(spec["spec_path"]),
        derived_from=_spec_text_list(spec["derived_from"]),
        profile_id=_spec_text(spec["profile_id"]),
        profile_version=_spec_text(spec["profile_version"]),
        adapters=tuple(adapters),
    )


MCP_TRUST_SPEC = _read_packaged_trust_spec("mcp-baseline.v1.json")
PLUGIN_SPEC_SHA256 = "8d3571f5a12a9665f39d4efe96d535884fff55467aa04eede8e485bbb29db681"
PLUGIN_TRUST_SPEC = _read_packaged_trust_spec("plugin-baseline.v1.json", expected_sha256=PLUGIN_SPEC_SHA256)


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
