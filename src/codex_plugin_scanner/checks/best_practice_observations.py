"""Bounded local facts for the best-practices rubric."""

from dataclasses import dataclass
from pathlib import Path

from ..manifest_report import report_name
from ..path_support import is_safe_relative_path
from ..skill_frontmatter import read_skill_metadata, resolve_skill_files, skill_field_issue
from .manifest import load_manifest
from .manifest_support import codex_ignores_manifest_path, codex_skill_path

ENV_FILES = {".env", ".env.local", ".env.production"}


@dataclass(frozen=True, slots=True)
class Issue:
    path: str
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Observation:
    check: str
    state: str
    label: str | None = None
    issues: tuple[Issue, ...] = ()


def observe_readme(root: Path) -> Observation:
    return Observation("readme", "pass" if (root / "README.md").exists() else "missing")


def observe_skills(root: Path) -> Observation:
    manifest = load_manifest(root)
    if manifest is None:
        return Observation("skills", "unparsed")
    skills = manifest.get("skills")
    if not skills:
        return Observation("skills", "absent")
    if not isinstance(skills, str):
        return Observation("skills", "type")
    if not is_safe_relative_path(root, skills):
        return Observation("skills", "outside")
    label = f'Skills directory "{skills}"' if report_name(skills) else "The declared skills directory"
    if codex_ignores_manifest_path(skills):
        return Observation("skills", "ignored", label)
    return Observation("skills", "pass" if (root / skills).is_dir() else "missing", label)


def observe_frontmatter(root: Path) -> Observation:
    manifest = load_manifest(root)
    standalone_mode = manifest is None
    if manifest is None:
        standalone = root / "SKILL.md"
        if standalone.is_file() and not standalone.is_symlink():
            skill_files = (standalone,)
        else:
            return Observation("frontmatter", "unparsed")
    else:
        skills = codex_skill_path(root, manifest.get("skills"))
        if not skills:
            return Observation("frontmatter", "absent")
        if not is_safe_relative_path(root, skills):
            return Observation("frontmatter", "outside")
        skills_root = root / skills
        if not skills_root.is_symlink() and not skills_root.is_dir():
            return Observation("frontmatter", "missing")
        skill_files, unsafe = resolve_skill_files(root, skills_root)
        if unsafe:
            return Observation("frontmatter", "unsafe")
        if not skill_files:
            return Observation("frontmatter", "empty")

    issues: list[Issue] = []
    for sf in skill_files:
        relative = str(sf.relative_to(root))
        try:
            fields = read_skill_metadata(root, sf, standalone=standalone_mode)
        except (OSError, UnicodeError, RuntimeError):
            issues.append(Issue(relative, "file could not be read"))
            continue
        if fields is None:
            issues.append(Issue(relative, "frontmatter is missing or invalid"))
            continue
        raw_name = fields.get("name")
        skill_name = raw_name if isinstance(raw_name, str) else ""
        description = fields.get("description")
        if not skill_name or not isinstance(description, str) or not description.strip():
            issues.append(Issue(relative, "name and description are required"))
        elif standalone_mode and (issue := skill_field_issue(fields, sf.parent.name)):
            issues.append(Issue(relative, issue))
    return Observation("frontmatter", "invalid" if issues else "pass", issues=tuple(issues))


def observe_env(root: Path) -> Observation:
    found = tuple(Issue(f) for f in ENV_FILES if (root / f).exists())
    return Observation("env", "found" if found else "pass", issues=found)


def observe_ignore(root: Path) -> Observation:
    return Observation("ignore", "pass" if (root / ".codexignore").exists() else "missing")


def observe(root: Path) -> tuple[Observation, ...]:
    return (
        observe_readme(root),
        observe_skills(root),
        observe_frontmatter(root),
        observe_env(root),
        observe_ignore(root),
    )
