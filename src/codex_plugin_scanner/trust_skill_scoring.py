"""HCS-28-aligned skill trust scoring."""

from __future__ import annotations

from pathlib import Path
from typing import TypedDict

from .checks.manifest import load_manifest
from .checks.manifest_support import codex_skill_path
from .checks.skill_security import SkillSecurityContext
from .integrations.cisco_skill_scanner import CiscoIntegrationStatus
from .path_support import is_safe_relative_path, iter_safe_matching_files
from .trust_helpers import (
    build_adapter_score,
    build_domain_score,
    has_required_skill_frontmatter,
    parse_skill_frontmatter,
)
from .trust_models import TrustDomainScore
from .trust_skill_rubric import SkillFacts, native_scores, skill_rubric
from .trust_specs import SKILL_TRUST_SPEC


class NormalizedSkillMetadata(TypedDict):
    descriptions: tuple[str, ...]
    repository: str
    homepage: str
    commit: str
    tags: tuple[str, ...]
    languages: tuple[str, ...]


def _skill_files(plugin_dir: Path, manifest: dict[str, object] | None) -> tuple[Path, ...]:
    standalone_skill = plugin_dir / "SKILL.md"
    if manifest is None:
        return (standalone_skill,) if standalone_skill.is_file() else ()
    skills_root = codex_skill_path(plugin_dir, manifest.get("skills"))
    if not isinstance(skills_root, str) or not skills_root.strip():
        return (standalone_skill,) if standalone_skill.is_file() else ()
    if not is_safe_relative_path(plugin_dir, skills_root):
        return (standalone_skill,) if standalone_skill.is_file() else ()
    skills_dir = plugin_dir / skills_root
    if skills_dir.is_symlink() or not skills_dir.is_dir():
        return (standalone_skill,) if standalone_skill.is_file() else ()
    skill_files = tuple(iter_safe_matching_files(plugin_dir, skills_dir, "**/SKILL.md"))
    if skill_files:
        return skill_files
    return (standalone_skill,) if standalone_skill.is_file() else ()


def _normalized_skill_metadata(
    manifest: dict[str, object] | None,
    frontmatters: tuple[dict[str, object], ...],
) -> NormalizedSkillMetadata:
    descriptions = [
        str(payload.get("description", "")).strip() for payload in frontmatters if payload.get("description")
    ]
    tags: set[str] = set()
    languages: set[str] = set()
    for payload in frontmatters:
        tag_value = payload.get("tags")
        if isinstance(tag_value, list):
            tags.update(str(item).strip() for item in tag_value if str(item).strip())
        elif isinstance(tag_value, str):
            tags.update(item.strip() for item in tag_value.split(",") if item.strip())
        language_value = payload.get("languages")
        if isinstance(language_value, list):
            languages.update(str(item).strip().lower() for item in language_value if str(item).strip())
        elif isinstance(language_value, str):
            languages.update(item.strip().lower() for item in language_value.split(",") if item.strip())
    repository = next(
        (
            str(payload.get("repo")).strip()
            for payload in frontmatters
            if isinstance(payload.get("repo"), str) and str(payload.get("repo")).strip()
        ),
        "",
    )
    homepage = next(
        (
            str(payload.get("homepage")).strip()
            for payload in frontmatters
            if isinstance(payload.get("homepage"), str) and str(payload.get("homepage")).strip()
        ),
        "",
    )
    commit = next(
        (
            str(payload.get("commit")).strip()
            for payload in frontmatters
            if isinstance(payload.get("commit"), str) and str(payload.get("commit")).strip()
        ),
        "",
    )
    if not repository and isinstance(manifest, dict) and isinstance(manifest.get("repository"), str):
        repository = str(manifest.get("repository")).strip()
    if not homepage and isinstance(manifest, dict) and isinstance(manifest.get("homepage"), str):
        homepage = str(manifest.get("homepage")).strip()
    if not commit and isinstance(manifest, dict) and isinstance(manifest.get("commit"), str):
        commit = str(manifest.get("commit")).strip()
    return {
        "descriptions": tuple(descriptions),
        "repository": repository,
        "homepage": homepage,
        "commit": commit,
        "tags": tuple(sorted(tags)),
        "languages": tuple(sorted(languages)),
    }


def _cisco_facts(context: SkillSecurityContext) -> tuple[bool, list[int]]:
    if context.summary is None or context.summary.status != CiscoIntegrationStatus.ENABLED:
        return False, [0, 0, 0, 0]
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in context.summary.findings:
        severity = finding.severity.value
        if severity in counts:
            counts[severity] += 1
    return True, [min(count, cap) for count, cap in zip(counts.values(), (4, 9, 25, 100), strict=True)]


def _upvote_fact(manifest: dict[str, object] | None) -> int:
    upvotes = manifest.get("upvotes") if manifest is not None else None
    if not isinstance(upvotes, int):
        return 107
    # Preserve the legacy arithmetic domain for enormous positive integers;
    # the curve is already rounded to 100 at 106 upvotes.
    _ = max(0, upvotes) / 20
    return int(min(106, max(0, upvotes)))


def build_skill_domain(
    plugin_dir: Path,
    context: SkillSecurityContext,
) -> TrustDomainScore | None:
    manifest = load_manifest(plugin_dir)
    skill_files = _skill_files(plugin_dir, manifest)
    if not skill_files:
        return None

    frontmatters = tuple(
        payload for payload in (parse_skill_frontmatter(plugin_dir, path) for path in skill_files) if payload
    )
    normalized = _normalized_skill_metadata(manifest, frontmatters)
    descriptions = normalized["descriptions"]
    description_length = sum(map(len, descriptions)) / len(descriptions) if descriptions else 0.0
    enabled, cisco_counts = _cisco_facts(context)
    facts: SkillFacts = {
        "manifest_valid": len(frontmatters) == len(skill_files)
        and all(has_required_skill_frontmatter(payload) for payload in frontmatters),
        "homepage": bool(normalized["homepage"]),
        "repository": bool(normalized["repository"]),
        "commit": bool(normalized["commit"]),
        "description_length": min(160.0, description_length),
        "tags": min(3, len(normalized["tags"])),
        "language": bool(normalized["languages"]),
        "upvotes": _upvote_fact(manifest),
        "cisco_enabled": enabled,
        "cisco_counts": cisco_counts,
    }
    table = skill_rubric()
    scores = native_scores(table, facts)
    adapters = []
    for spec, row, score in zip(SKILL_TRUST_SPEC.adapters, table["adapters"], scores, strict=True):
        rationale = row["rationales"][
            int(facts["manifest_valid"]) if row["id"] == "verification.manifest-integrity" else 0
        ]
        if row["id"] == "safety.cisco-scan" and context.summary is not None:
            rationale = context.summary.message
        applicable = row["id"] != "repository.health" or facts["repository"]
        adapters.append(
            build_adapter_score(
                spec,
                component_scores={"score": float(score)} if score is not None else None,
                rationales={"score": rationale},
                applicable=applicable,
            )
        )
    return build_domain_score(domain="skills", spec=SKILL_TRUST_SPEC, adapters=tuple(adapters))
