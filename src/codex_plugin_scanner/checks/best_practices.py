"""Best practice checks (15 points)."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import CheckResult, Finding, Severity
from ..path_support import is_safe_relative_path
from ..skill_frontmatter import read_skill_metadata
from .manifest import load_manifest

ENV_FILES = {".env", ".env.local", ".env.production"}
_SKILL_NAME_RE = re.compile(r"^(?=.{1,64}$)[a-z0-9]+(?:-[a-z0-9]+)*$")


def check_readme(plugin_dir: Path) -> CheckResult:
    exists = (plugin_dir / "README.md").exists()
    return CheckResult(
        name="README.md found",
        passed=exists,
        points=3 if exists else 0,
        max_points=3,
        message="README.md found" if exists else "README.md not found",
        findings=()
        if exists
        else (
            Finding(
                rule_id="README_MISSING",
                severity=Severity.LOW,
                category="best-practices",
                title="README.md is missing",
                description="Plugins should document installation, usage, and security expectations in README.md.",
                remediation="Add a README.md that explains setup, usage, and operational constraints.",
                file_path="README.md",
            ),
        ),
    )


def check_skills_directory(plugin_dir: Path) -> CheckResult:
    manifest = load_manifest(plugin_dir)
    if manifest is None:
        return CheckResult(
            name="Skills directory exists if declared",
            passed=True,
            points=0,
            max_points=0,
            message="Cannot parse manifest, skipping check",
            applicable=False,
        )
    skills = manifest.get("skills")
    if not skills:
        return CheckResult(
            name="Skills directory exists if declared",
            passed=True,
            points=0,
            max_points=0,
            message="No skills field declared, check not applicable",
            applicable=False,
        )
    if not isinstance(skills, str):
        return CheckResult(
            name="Skills directory exists if declared",
            passed=False,
            points=0,
            max_points=3,
            message='Manifest "skills" field must be a string path',
            findings=(),
        )
    skills_path = plugin_dir / skills
    if skills_path.is_dir():
        return CheckResult(
            name="Skills directory exists if declared",
            passed=True,
            points=3,
            max_points=3,
            message=f'Skills directory "{skills}" exists',
        )
    return CheckResult(
        name="Skills directory exists if declared",
        passed=False,
        points=0,
        max_points=3,
        message=f'Skills directory "{skills}" declared but not found',
        findings=(
            Finding(
                rule_id="SKILLS_DIR_MISSING",
                severity=Severity.MEDIUM,
                category="best-practices",
                title="Declared skills directory is missing",
                description=f'The manifest declares "{skills}" as the skills directory, but it does not exist.',
                remediation="Create the skills directory or correct the manifest path.",
                file_path=".codex-plugin/plugin.json",
            ),
        ),
    )


def _standalone_skill_optional_field_issue(fields: dict[str, object]) -> str | None:
    for name in ("license", "compatibility", "allowed-tools"):
        if name not in fields:
            continue
        value = fields[name]
        if not isinstance(value, str):
            return f"{name} must be a string"
        if name == "compatibility" and not value.strip():
            return "compatibility must be a non-empty string"
        if name == "compatibility" and len(value) > 500:
            return "compatibility must be at most 500 characters"

    if "metadata" in fields:
        metadata = fields["metadata"]
        if not isinstance(metadata, dict) or any(
            not isinstance(key, str) or not isinstance(value, str) for key, value in metadata.items()
        ):
            return "metadata must map strings to strings"
    return None


def check_skill_frontmatter(plugin_dir: Path) -> CheckResult:
    manifest = load_manifest(plugin_dir)
    standalone_mode = manifest is None
    if manifest is None:
        standalone = plugin_dir / "SKILL.md"
        if standalone.is_file() and not standalone.is_symlink():
            skill_files = [standalone]
        else:
            return CheckResult(
                name="SKILL.md frontmatter",
                passed=True,
                points=0,
                max_points=0,
                message="Cannot parse manifest, skipping check",
                applicable=False,
            )
    else:
        skills = manifest.get("skills")
        if not skills:
            return CheckResult(
                name="SKILL.md frontmatter",
                passed=True,
                points=0,
                max_points=0,
                message="No skills field declared, check not applicable",
                applicable=False,
            )
        if not isinstance(skills, str) or not is_safe_relative_path(plugin_dir, skills):
            return CheckResult(
                name="SKILL.md frontmatter",
                passed=False,
                points=0,
                max_points=4,
                message='Manifest "skills" field must be a string path within the plugin',
                findings=(),
            )
        skills_root = plugin_dir / skills
        if not skills_root.is_dir():
            return CheckResult(
                name="SKILL.md frontmatter",
                passed=True,
                points=0,
                max_points=0,
                message="Skills directory not found, skipping check",
                applicable=False,
            )
        skill_files = sorted(skills_root.glob("*/SKILL.md"))
        if not skill_files:
            return CheckResult(
                name="SKILL.md frontmatter",
                passed=True,
                points=0,
                max_points=0,
                message="No SKILL.md files found, nothing to check",
                applicable=False,
            )

    issues: list[tuple[str, str]] = []
    completed = True
    for sf in skill_files:
        relative = str(sf.relative_to(plugin_dir))
        try:
            fields = read_skill_metadata(plugin_dir, sf)
        except (OSError, UnicodeError, RuntimeError):
            issues.append((relative, "file could not be read"))
            completed = False
            continue
        if fields is None:
            issues.append((relative, "frontmatter is missing or invalid"))
            continue
        raw_name = fields.get("name")
        skill_name = raw_name if isinstance(raw_name, str) else ""
        description = fields.get("description")
        if not skill_name or not isinstance(description, str) or not description.strip():
            issues.append((relative, "name and description are required"))
        elif standalone_mode and (not _SKILL_NAME_RE.fullmatch(skill_name) or skill_name != sf.parent.name):
            issues.append((relative, "name must match its directory and use lowercase hyphenated form"))
        elif standalone_mode and len(description) > 1024:
            issues.append((relative, "description must be at most 1024 characters"))
        elif standalone_mode and (issue := _standalone_skill_optional_field_issue(fields)):
            issues.append((relative, issue))

    if not issues:
        return CheckResult(
            name="SKILL.md frontmatter",
            passed=True,
            points=3,
            max_points=3,
            message="All SKILL.md files have valid frontmatter",
        )
    return CheckResult(
        name="SKILL.md frontmatter",
        passed=False,
        points=0,
        max_points=3,
        message=f"SKILL.md missing valid frontmatter in: {', '.join(f'{path} ({reason})' for path, reason in issues)}",
        completed=completed,
        findings=tuple(
            Finding(
                rule_id="SKILL_FRONTMATTER_INVALID",
                severity=Severity.MEDIUM,
                category="best-practices",
                title="Skill frontmatter is invalid",
                description=f"{path} is missing valid skill frontmatter: {reason}.",
                remediation="Supply a name and description in YAML frontmatter and correct the indicated field.",
                file_path=path,
            )
            for path, reason in issues
        ),
    )


def check_no_env_files(plugin_dir: Path) -> CheckResult:
    found = [f for f in ENV_FILES if (plugin_dir / f).exists()]
    if not found:
        return CheckResult(
            name="No .env files committed",
            passed=True,
            points=3,
            max_points=3,
            message="No .env files found",
        )
    return CheckResult(
        name="No .env files committed",
        passed=False,
        points=0,
        max_points=3,
        message=f".env files found: {', '.join(found)}",
        findings=tuple(
            Finding(
                rule_id="ENV_FILE_COMMITTED",
                severity=Severity.HIGH,
                category="best-practices",
                title="Environment file is committed",
                description=f'The file "{path}" is present in the plugin directory.',
                remediation="Remove committed environment files and rely on local, ignored configuration.",
                file_path=path,
            )
            for path in found
        ),
    )


def check_codexignore(plugin_dir: Path) -> CheckResult:
    exists = (plugin_dir / ".codexignore").exists()
    return CheckResult(
        name=".codexignore found",
        passed=exists,
        points=3 if exists else 0,
        max_points=3,
        message=".codexignore found" if exists else ".codexignore not found",
        findings=()
        if exists
        else (
            Finding(
                rule_id="CODEXIGNORE_MISSING",
                severity=Severity.INFO,
                category="best-practices",
                title=".codexignore is missing",
                description="A .codexignore file helps prevent accidental inclusion of local artifacts and secrets.",
                remediation="Add a .codexignore file with generated assets, local state, and secret paths.",
                file_path=".codexignore",
            ),
        ),
    )


def run_best_practice_checks(plugin_dir: Path) -> tuple[CheckResult, ...]:
    return (
        check_readme(plugin_dir),
        check_skills_directory(plugin_dir),
        check_skill_frontmatter(plugin_dir),
        check_no_env_files(plugin_dir),
        check_codexignore(plugin_dir),
    )
