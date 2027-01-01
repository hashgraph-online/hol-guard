"""Local bounded observations of automation and supply-chain hygiene."""

from __future__ import annotations

import json
import re
import shlex
import stat
import tokenize
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from ..path_support import DEFAULT_SAFE_READ_LIMIT_BYTES, path_entry_exists, read_text_file_within_root
from .npm_dependency_scripts import NPM_LOCKFILES
from .workflow_head_refs import checkout_relevant_text

USES_RE = re.compile(r"^\s*(?:-\s*)?(?P<key>uses):\s*(?P<reference>[^\s#]+)", re.MULTILINE)
WRITE_ALL_RE = re.compile(r"^\s*(?P<permissions>permissions):\s*write-all\b", re.MULTILINE)
PRIVILEGED_TRIGGER_RE = re.compile(r"\bpull_request_target\b|\bworkflow_run\s*:", re.MULTILINE)
UNTRUSTED_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.event\.workflow_run\.head_(?:sha|branch)",
    re.MULTILINE,
)
SHA_PIN_RE = re.compile(r"^[0-9a-fA-F]{40}$")
REQUIREMENT_HASH_RE = re.compile(
    r"--hash(?:=|\s+)(?:sha256:[a-fA-F0-9]{64}|sha384:[a-fA-F0-9]{96}|sha512:[a-fA-F0-9]{128})"
)
_PIP_FLAGS = {"--require-hashes", "--no-index", "--pre", "--prefer-binary"}
_PIP_OPTIONS = {"--extra-index-url", "--index-url", "--find-links", "--trusted-host", "--only-binary", "--no-binary"}
DEPENDABOT_ECOSYSTEM_RE = re.compile(r'package-ecosystem:\s*["\']?github-actions["\']?', re.IGNORECASE)

NODE_LOCKFILES = (*NPM_LOCKFILES, "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
PYTHON_LOCKFILES = ("uv.lock", "poetry.lock", "Pipfile.lock", "requirements.lock")
DEPENDENCY_MANIFESTS = ("package.json", "pyproject.toml", "requirements.txt")
DEPENDENCY_LOCKFILE_CHECK = "Dependency manifests have lockfiles"
NPM_INSTALL_SCRIPT_CHECK = "npm install lifecycle declarations"
_NPM_INSTALL_EVENTS = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")


@dataclass(frozen=True, slots=True)
class Issue:
    kind: str
    path: str
    reference: str | None = None
    line: int | None = None


@dataclass(frozen=True, slots=True)
class Observation:
    check: str
    state: str
    issues: tuple[Issue, ...] = ()
    completed: bool = True


def _workflow_files(plugin_dir: Path) -> tuple[Path, ...]:
    workflows_dir = plugin_dir / ".github" / "workflows"
    if not workflows_dir.is_dir():
        return ()
    return tuple(sorted(path for path in workflows_dir.rglob("*") if path.suffix in {".yml", ".yaml"}))


def _read_workflow_text(workflow_files: tuple[Path, ...]) -> list[tuple[Path, str]]:
    contents: list[tuple[Path, str]] = []
    for workflow in workflow_files:
        try:
            contents.append((workflow, workflow.read_text(encoding="utf-8", errors="ignore")))
        except OSError:
            continue
    return contents


def _is_dependency_file(path: Path) -> bool:
    return not path.is_symlink() and path.is_file()


def _dependency_surface(plugin_dir: Path) -> dict[str, bool]:
    return {name: _is_dependency_file(plugin_dir / name) for name in DEPENDENCY_MANIFESTS}


def _exact_requirement(line: str) -> bool:
    # Hash options describe allowed archives. Only the installer can verify their bytes.
    requirement, *options = re.split(r"\s(?=--)", line)
    if any(not REQUIREMENT_HASH_RE.fullmatch(option.rstrip()) for option in options):
        return False
    if len(requirement) > 4096 or requirement.count("(") > 32:
        return False
    try:
        specs = list(Requirement(requirement).specifier)
    except InvalidRequirement:
        return False
    return len(specs) == 1 and specs[0].operator == "==" and "*" not in specs[0].version


def _only_install_options(line: str) -> bool:
    if len(line) > 4096:
        return False
    try:
        tokens = iter(shlex.split(line))
    except ValueError:
        return False
    for token in tokens:
        if token in _PIP_FLAGS:
            continue
        name, equals, value = token.partition("=")
        if name not in _PIP_OPTIONS:
            return False
        if not equals:
            value = next(tokens, "")
        if not value or value.startswith("-"):
            return False
    return True


def _requirements_exactly_pinned(requirements_file: Path) -> bool:
    try:
        with requirements_file.open("rb") as stream:
            data = stream.read(DEFAULT_SAFE_READ_LIMIT_BYTES + 1)
        if len(data) > DEFAULT_SAFE_READ_LIMIT_BYTES:
            return False
        encoding, _ = tokenize.detect_encoding(BytesIO(data).readline)
        text = data.decode(encoding)
    except (OSError, UnicodeError, SyntaxError, LookupError):
        return False

    found = False
    # A comment ends an open continuation, even if the comment itself ends in a backslash.
    lines = ("" if line.lstrip().startswith("#") else line for line in text.splitlines())
    for line in "\n".join(lines).replace("\\\n", "").splitlines():
        normalized = re.split(r"(?<!\S)#", line, maxsplit=1)[0].strip()
        if not normalized:
            continue
        if normalized.startswith("--"):
            if not _only_install_options(normalized):
                return False
            continue
        if not _exact_requirement(normalized):
            return False
        found = True
    return found


def _has_lockfiles(plugin_dir: Path, dependency_surface: dict[str, bool]) -> bool:
    node_locked = not dependency_surface["package.json"] or any(
        _is_dependency_file(plugin_dir / name) for name in NODE_LOCKFILES
    )
    python_lock_exists = any(_is_dependency_file(plugin_dir / name) for name in PYTHON_LOCKFILES)
    requirements_pinned = dependency_surface["requirements.txt"] and _requirements_exactly_pinned(
        plugin_dir / "requirements.txt"
    )

    python_locked = True
    if dependency_surface["pyproject.toml"] or dependency_surface["requirements.txt"]:
        python_locked = python_lock_exists or requirements_pinned
    return node_locked and python_locked


def observe_actions(root: Path) -> Observation:
    files = _workflow_files(root)
    if not files:
        return Observation("actions", "none")
    issues = []
    for workflow, content in _read_workflow_text(files):
        line_number, last_offset = 1, 0
        for match in USES_RE.finditer(content):
            reference = match.group("reference")
            if reference.startswith(("./", "docker://")):
                continue
            if "@" not in reference or not SHA_PIN_RE.fullmatch(reference.rsplit("@", 1)[-1]):
                offset = match.start("key")
                line_number += content.count("\n", last_offset, offset)
                last_offset = offset
                issues.append(Issue("unpinned", str(workflow.relative_to(root)), reference, line_number))
    return Observation("actions", "fail" if issues else "pass", tuple(issues))


def observe_permissions(root: Path) -> Observation:
    files = _workflow_files(root)
    if not files:
        return Observation("permissions", "none")
    issues = []
    for workflow, content in _read_workflow_text(files):
        if match := WRITE_ALL_RE.search(content):
            line = content.count("\n", 0, match.start("permissions")) + 1
            issues.append(Issue("write-all", str(workflow.relative_to(root)), line=line))
    return Observation("permissions", "fail" if issues else "pass", tuple(issues))


def observe_checkout(root: Path) -> Observation:
    files = _workflow_files(root)
    if not files:
        return Observation("checkout", "none")
    issues = []
    for workflow, content in _read_workflow_text(files):
        if not PRIVILEGED_TRIGGER_RE.search(content):
            continue
        if "actions/checkout" not in content and "git checkout" not in content:
            continue
        if UNTRUSTED_REF_RE.search(content) and UNTRUSTED_REF_RE.search(checkout_relevant_text(content)):
            issues.append(Issue("checkout", str(workflow.relative_to(root))))
    return Observation("checkout", "fail" if issues else "pass", tuple(issues))


def observe_dependabot(root: Path) -> Observation:
    files = _workflow_files(root)
    dependency_surface = _dependency_surface(root)
    if not files and not any(dependency_surface.values()):
        return Observation("dependabot", "none")
    configs = [root / ".github/dependabot.yml", root / ".github/dependabot.yaml"]
    config = next((path for path in configs if path.exists()), None)
    if config is None:
        return Observation("dependabot", "missing", (Issue("dependabot-missing", ".github/dependabot.yml"),))
    try:
        content = config.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        content = ""
    if files and DEPENDABOT_ECOSYSTEM_RE.search(content) is None:
        return Observation("dependabot", "no-actions", (Issue("dependabot-actions", str(config.relative_to(root))),))
    return Observation("dependabot", "pass")


def observe_lockfiles(root: Path) -> Observation:
    dependency_surface = _dependency_surface(root)
    if not any(dependency_surface.values()):
        return Observation("lockfiles", "none")
    if _has_lockfiles(root, dependency_surface):
        return Observation("lockfiles", "pass")
    missing = []
    if dependency_surface["package.json"] and not any(_is_dependency_file(root / name) for name in NODE_LOCKFILES):
        missing.append("package.json")
    if dependency_surface["pyproject.toml"] and not any(_is_dependency_file(root / name) for name in PYTHON_LOCKFILES):
        missing.append("pyproject.toml")
    if dependency_surface["requirements.txt"] and not _requirements_exactly_pinned(root / "requirements.txt"):
        missing.append("requirements.txt")
    return Observation("lockfiles", "fail", tuple(Issue("lockfile", name) for name in missing))


def observe_npm_install(root: Path) -> Observation:
    manifest = root / "package.json"
    if not path_entry_exists(manifest):
        return Observation("npm-install", "none")
    try:
        document: object = json.loads(read_text_file_within_root(root, manifest, max_bytes=1024 * 1024))
    except (ValueError, OSError, RecursionError):
        document = None
    if not isinstance(document, dict):
        return Observation("npm-install", "unreadable", completed=False)
    raw_scripts: object = document.get("scripts", {})
    scripts = raw_scripts if isinstance(raw_scripts, dict) else {}
    declared = []
    completed = isinstance(raw_scripts, dict)
    has_native_build_override = False
    for hook in _NPM_INSTALL_EVENTS:
        command: object = scripts.get(hook, "")
        if not isinstance(command, str):
            completed = False
            continue
        if command and hook in ("install", "preinstall"):
            has_native_build_override = True
        if command.strip():
            declared.append(hook)
    issues = []
    if declared:
        issues.append(Issue("lifecycle", "package.json", ",".join(declared)))
    if raw_scripts is not None and document.get("gypfile") is not False and not has_native_build_override:
        try:
            native_build = (root / "binding.gyp").lstat()
        except FileNotFoundError:
            pass
        except OSError:
            completed = False
        else:
            if stat.S_ISREG(native_build.st_mode):
                issues.append(Issue("gyp", "binding.gyp"))
            else:
                completed = False
    return Observation("npm-install", "observed", tuple(issues), completed)


def observe(root: Path) -> tuple[Observation, ...]:
    return (
        observe_actions(root),
        observe_permissions(root),
        observe_checkout(root),
        observe_dependabot(root),
        observe_lockfiles(root),
        observe_npm_install(root),
    )
