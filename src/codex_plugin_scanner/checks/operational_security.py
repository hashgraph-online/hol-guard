"""Operational security checks for automation and supply-chain hygiene."""

from __future__ import annotations

import json
import re
import shlex
import stat
import tokenize
from io import BytesIO
from pathlib import Path

import yaml
from packaging.requirements import InvalidRequirement, Requirement

from ..models import CheckResult, Finding, Severity
from ..path_support import DEFAULT_SAFE_READ_LIMIT_BYTES, path_entry_exists, read_text_file_within_root
from .npm_dependency_scripts import NPM_LOCKFILES, check_npm_dependency_scripts
from .sbom_inventory import check_sbom_inventory

USES_RE = re.compile(r"^\s*(?:-\s*)?(?P<key>uses):\s*(?P<reference>[^\s#]+)", re.MULTILINE)
WRITE_ALL_RE = re.compile(r"^\s*(?P<permissions>permissions):\s*write-all\b", re.MULTILINE)
PRIVILEGED_TRIGGER_RE = re.compile(r"\bpull_request_target\b|\bworkflow_run\s*:", re.MULTILINE)
UNTRUSTED_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.event\.workflow_run\.head_(?:sha|branch)",
    re.MULTILINE,
)
_PRIVILEGED_TRIGGERS = frozenset({"pull_request_target", "workflow_run"})
_GIT_CHECKOUT_RE = re.compile(r"\bgit\s+(?:checkout|switch)\b")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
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


def _not_applicable(name: str, message: str) -> CheckResult:
    return CheckResult(
        name=name,
        passed=True,
        points=0,
        max_points=0,
        message=message,
        applicable=False,
    )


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


def check_actions_pinned(plugin_dir: Path) -> CheckResult:
    workflow_files = _workflow_files(plugin_dir)
    if not workflow_files:
        return _not_applicable("Third-party GitHub Actions pinned to SHAs", "No GitHub Actions workflows found.")

    unpinned: list[tuple[str, str, int]] = []
    for workflow, content in _read_workflow_text(workflow_files):
        line_number = 1
        last_offset = 0
        for match in USES_RE.finditer(content):
            reference = match.group("reference")
            if reference.startswith(("./", "docker://")):
                continue
            if "@" not in reference or not SHA_PIN_RE.fullmatch(reference.rsplit("@", 1)[-1]):
                offset = match.start("key")
                line_number += content.count("\n", last_offset, offset)
                last_offset = offset
                unpinned.append((str(workflow.relative_to(plugin_dir)), reference, line_number))

    if not unpinned:
        return CheckResult(
            name="Third-party GitHub Actions pinned to SHAs",
            passed=True,
            points=5,
            max_points=5,
            message="All third-party GitHub Actions and reusable workflows are pinned to immutable SHAs.",
        )

    return CheckResult(
        name="Third-party GitHub Actions pinned to SHAs",
        passed=False,
        points=0,
        max_points=5,
        message=f"Unpinned GitHub Actions found: {', '.join(f'{path}:{ref}' for path, ref, _ in unpinned[:3])}",
        findings=tuple(
            Finding(
                rule_id="GITHUB_ACTION_UNPINNED",
                severity=Severity.MEDIUM,
                category="operational-security",
                title="GitHub Action is not pinned to an immutable commit SHA",
                description=f'{path} references "{reference}" instead of a full 40-character commit SHA.',
                remediation="Pin third-party GitHub Actions and reusable workflows to a full commit SHA.",
                file_path=path,
                line_number=line_number,
                source="native",
            )
            for path, reference, line_number in unpinned
        ),
    )


def check_no_write_all_permissions(plugin_dir: Path) -> CheckResult:
    workflow_files = _workflow_files(plugin_dir)
    if not workflow_files:
        return _not_applicable("No write-all GitHub Actions permissions", "No GitHub Actions workflows found.")

    issues: list[tuple[str, int]] = []
    for workflow, content in _read_workflow_text(workflow_files):
        match = WRITE_ALL_RE.search(content)
        if match:
            line = content.count("\n", 0, match.start("permissions")) + 1
            issues.append((str(workflow.relative_to(plugin_dir)), line))

    if not issues:
        return CheckResult(
            name="No write-all GitHub Actions permissions",
            passed=True,
            points=4,
            max_points=4,
            message="No GitHub Actions workflow requests write-all permissions.",
        )

    return CheckResult(
        name="No write-all GitHub Actions permissions",
        passed=False,
        points=0,
        max_points=4,
        message=f"Broad workflow permissions found in: {', '.join(path for path, _ in issues)}",
        findings=tuple(
            Finding(
                rule_id="GITHUB_ACTIONS_WRITE_ALL",
                severity=Severity.MEDIUM,
                category="operational-security",
                title="GitHub Actions workflow requests write-all permissions",
                description=f"{path} requests write-all permissions for the workflow token.",
                remediation="Replace write-all with the narrowest required permissions block.",
                file_path=path,
                line_number=line,
                source="native",
            )
            for path, line in issues
        ),
    )


def _conservative_privileged_untrusted_checkout(content: str) -> bool:
    if not PRIVILEGED_TRIGGER_RE.search(content):
        return False
    if "actions/checkout" not in content and "git checkout" not in content:
        return False
    return UNTRUSTED_REF_RE.search(content) is not None


def _workflow_trigger_names(document: dict[object, object]) -> set[str]:
    raw_on = document["on"] if "on" in document else document.get(True)
    if isinstance(raw_on, str):
        return {raw_on}
    if isinstance(raw_on, list):
        return {event for event in raw_on if isinstance(event, str)}
    if isinstance(raw_on, dict):
        return {event for event in raw_on if isinstance(event, str)}
    return set()


def _string_env(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    env: dict[str, str] = {}
    for key, item in value.items():
        if isinstance(key, str) and _ENV_VAR_NAME_RE.fullmatch(key):
            env[key] = item if isinstance(item, str) else "" if item is None else str(item)
    return env


def _references_env_var(text: str, name: str) -> bool:
    escaped = re.escape(name)
    return (
        re.search(rf"\$\{{{escaped}\}}", text) is not None
        or re.search(rf"(?<![A-Za-z0-9_])\${escaped}(?![A-Za-z0-9_])", text) is not None
        or re.search(rf"\$\{{\{{\s*env\.{escaped}\s*\}}\}}", text) is not None
    )


def _tainted_env_names(env: dict[str, str]) -> set[str]:
    tainted: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name, value in env.items():
            if name in tainted:
                continue
            if UNTRUSTED_REF_RE.search(value) or any(_references_env_var(value, other) for other in tainted):
                tainted.add(name)
                changed = True
    return tainted


def _text_selects_untrusted_ref(text: str, tainted: set[str]) -> bool:
    if UNTRUSTED_REF_RE.search(text):
        return True
    return any(_references_env_var(text, name) for name in tainted)


def _is_checkout_action(uses: object) -> bool:
    if not isinstance(uses, str):
        return False
    return uses.strip().split("@", 1)[0].lower() == "actions/checkout"


def _checkout_inputs_untrusted(step: dict[object, object], tainted: set[str]) -> bool:
    raw_with = step.get("with")
    if not isinstance(raw_with, dict):
        return False
    for key in ("ref", "repository"):
        value = raw_with.get(key)
        if isinstance(value, str) and _text_selects_untrusted_ref(value, tainted):
            return True
    return False


def _parsed_privileged_untrusted_checkout(document: dict[object, object]) -> bool:
    if not (_workflow_trigger_names(document) & _PRIVILEGED_TRIGGERS):
        return False
    jobs = document.get("jobs")
    if not isinstance(jobs, dict):
        return False
    workflow_env = _string_env(document.get("env"))
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        job_env = {**workflow_env, **_string_env(job.get("env"))}
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            tainted = _tainted_env_names({**job_env, **_string_env(step.get("env"))})
            if _is_checkout_action(step.get("uses")) and _checkout_inputs_untrusted(step, tainted):
                return True
            run = step.get("run")
            if isinstance(run, str) and _GIT_CHECKOUT_RE.search(run) and _text_selects_untrusted_ref(run, tainted):
                return True
    return False


def _workflow_has_privileged_untrusted_checkout(content: str) -> bool:
    try:
        document: object = yaml.safe_load(content)
    except (yaml.YAMLError, RecursionError, ValueError):
        return _conservative_privileged_untrusted_checkout(content)
    if not isinstance(document, dict):
        return _conservative_privileged_untrusted_checkout(content)
    return _parsed_privileged_untrusted_checkout(document)


def check_no_privileged_untrusted_checkout(plugin_dir: Path) -> CheckResult:
    workflow_files = _workflow_files(plugin_dir)
    if not workflow_files:
        return _not_applicable("No privileged untrusted checkout patterns", "No GitHub Actions workflows found.")

    issues: list[str] = []
    for workflow, content in _read_workflow_text(workflow_files):
        if _workflow_has_privileged_untrusted_checkout(content):
            issues.append(str(workflow.relative_to(plugin_dir)))

    if not issues:
        return CheckResult(
            name="No privileged untrusted checkout patterns",
            passed=True,
            points=5,
            max_points=5,
            message="No privileged workflow checks out untrusted branch content.",
        )

    return CheckResult(
        name="No privileged untrusted checkout patterns",
        passed=False,
        points=0,
        max_points=5,
        message=f"Privileged workflow checks out untrusted code in: {', '.join(issues)}",
        findings=tuple(
            Finding(
                rule_id="GITHUB_ACTIONS_UNTRUSTED_CHECKOUT",
                severity=Severity.HIGH,
                category="operational-security",
                title="Privileged workflow checks out untrusted code",
                description=(
                    f"{path} combines a privileged trigger with a pull-request or workflow-run head ref checkout."
                ),
                remediation="Avoid checking out untrusted refs from privileged workflow contexts.",
                file_path=path,
                source="native",
            )
            for path in issues
        ),
    )


def check_dependabot_configured(plugin_dir: Path) -> CheckResult:
    workflow_files = _workflow_files(plugin_dir)
    dependency_surface = _dependency_surface(plugin_dir)
    if not workflow_files and not any(dependency_surface.values()):
        return _not_applicable(
            "Dependabot configured for automation surfaces",
            "No workflows or dependency manifests found.",
        )

    dependabot_files = [plugin_dir / ".github" / "dependabot.yml", plugin_dir / ".github" / "dependabot.yaml"]
    dependabot_file = next((path for path in dependabot_files if path.exists()), None)
    if dependabot_file is None:
        return CheckResult(
            name="Dependabot configured for automation surfaces",
            passed=False,
            points=0,
            max_points=3,
            message="Dependabot is not configured for workflows or dependency manifests.",
            findings=(
                Finding(
                    rule_id="DEPENDABOT_MISSING",
                    severity=Severity.LOW,
                    category="operational-security",
                    title="Dependabot configuration is missing",
                    description="Automation or dependency surfaces exist, but .github/dependabot.yml is missing.",
                    remediation="Add Dependabot updates for GitHub Actions and dependency manifests.",
                    file_path=".github/dependabot.yml",
                    source="native",
                ),
            ),
        )

    try:
        content = dependabot_file.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        content = ""

    has_github_actions_updates = DEPENDABOT_ECOSYSTEM_RE.search(content) is not None
    if workflow_files and not has_github_actions_updates:
        return CheckResult(
            name="Dependabot configured for automation surfaces",
            passed=False,
            points=0,
            max_points=3,
            message="Dependabot config is present but does not include GitHub Actions updates.",
            findings=(
                Finding(
                    rule_id="DEPENDABOT_GITHUB_ACTIONS_MISSING",
                    severity=Severity.LOW,
                    category="operational-security",
                    title="Dependabot is not configured for GitHub Actions",
                    description="Workflow files exist, but Dependabot does not declare the github-actions ecosystem.",
                    remediation="Add a github-actions update entry to .github/dependabot.yml.",
                    file_path=str(dependabot_file.relative_to(plugin_dir)),
                    source="native",
                ),
            ),
        )

    return CheckResult(
        name="Dependabot configured for automation surfaces",
        passed=True,
        points=3,
        max_points=3,
        message="Dependabot is configured for the detected automation surfaces.",
    )


def check_dependency_lockfiles(plugin_dir: Path) -> CheckResult:
    dependency_surface = _dependency_surface(plugin_dir)
    if not any(dependency_surface.values()):
        return _not_applicable(DEPENDENCY_LOCKFILE_CHECK, "No dependency manifests found.")

    if _has_lockfiles(plugin_dir, dependency_surface):
        return CheckResult(
            name=DEPENDENCY_LOCKFILE_CHECK,
            passed=True,
            points=3,
            max_points=3,
            message="Detected dependency manifests are paired with lockfiles or pinned requirements.",
        )

    missing: list[str] = []
    if dependency_surface["package.json"] and not any(
        _is_dependency_file(plugin_dir / name) for name in NODE_LOCKFILES
    ):
        missing.append("package.json")
    if dependency_surface["pyproject.toml"] and not any(
        _is_dependency_file(plugin_dir / name) for name in PYTHON_LOCKFILES
    ):
        missing.append("pyproject.toml")
    if dependency_surface["requirements.txt"] and not _requirements_exactly_pinned(plugin_dir / "requirements.txt"):
        missing.append("requirements.txt")

    return CheckResult(
        name=DEPENDENCY_LOCKFILE_CHECK,
        passed=False,
        points=0,
        max_points=3,
        message=f"Dependency lockfiles or pinned requirements missing for: {', '.join(missing)}",
        findings=tuple(
            Finding(
                rule_id="DEPENDENCY_LOCKFILE_MISSING",
                severity=Severity.MEDIUM,
                category="operational-security",
                title="Dependency manifest is missing a lockfile",
                description=f"{name} is present without a corresponding lockfile or pinned dependency snapshot.",
                remediation=(
                    "Commit a lockfile or use fully pinned requirements for reproducible dependency resolution."
                ),
                file_path=name,
                source="native",
            )
            for name in missing
        ),
    )


def check_npm_install_scripts(plugin_dir: Path) -> CheckResult:
    manifest = plugin_dir / "package.json"
    if not path_entry_exists(manifest):
        return _not_applicable(NPM_INSTALL_SCRIPT_CHECK, "No package.json found.")

    try:
        document: object = json.loads(read_text_file_within_root(plugin_dir, manifest, max_bytes=1024 * 1024))
    except (ValueError, OSError, RecursionError):
        document = None
    if not isinstance(document, dict):
        return CheckResult(
            NPM_INSTALL_SCRIPT_CHECK,
            False,
            0,
            0,
            "Could not inspect npm install lifecycle declarations.",
            completed=False,
        )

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

    findings: list[Finding] = []
    if declared:
        message = f"package.json declares these npm install lifecycle scripts: {', '.join(declared)}."
        findings.append(
            Finding(
                rule_id="NPM_INSTALL_LIFECYCLE_SCRIPTS",
                severity=Severity.INFO,
                category="operational-security",
                title="npm install lifecycle scripts declared",
                description=message,
                remediation="Review each script and any code it calls before allowing it to run during installation.",
                file_path="package.json",
            )
        )
    # npm cannot read install hooks from an explicit scripts: null.
    if raw_scripts is not None and document.get("gypfile") is not False and not has_native_build_override:
        try:
            native_build = (plugin_dir / "binding.gyp").lstat()
        except FileNotFoundError:
            pass
        except OSError:
            completed = False
        else:
            if stat.S_ISREG(native_build.st_mode):
                findings.append(
                    Finding(
                        rule_id="NPM_INSTALL_LIFECYCLE_SCRIPTS",
                        severity=Severity.INFO,
                        category="operational-security",
                        title="npm can start a native build during installation",
                        description="npm can use the root binding.gyp as its default install hook.",
                        remediation="Review binding.gyp and the files it references before allowing the native build.",
                        file_path="binding.gyp",
                    )
                )
            else:
                completed = False
    if completed:
        message = " ".join(finding.description for finding in findings) or "No npm install lifecycle hooks found."
    else:
        message = "Some npm install lifecycle declarations could not be inspected."
    return CheckResult(
        name=NPM_INSTALL_SCRIPT_CHECK,
        passed=completed,
        points=0,
        max_points=0,
        message=message,
        findings=tuple(findings),
        completed=completed,
    )


def run_operational_security_checks(plugin_dir: Path) -> tuple[CheckResult, ...]:
    return (
        check_actions_pinned(plugin_dir),
        check_no_write_all_permissions(plugin_dir),
        check_no_privileged_untrusted_checkout(plugin_dir),
        check_dependabot_configured(plugin_dir),
        check_dependency_lockfiles(plugin_dir),
        check_npm_install_scripts(plugin_dir),
        check_npm_dependency_scripts(plugin_dir),
        *check_sbom_inventory(plugin_dir),
    )
