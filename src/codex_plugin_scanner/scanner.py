"""Plugin Scanner core scanning engine."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from functools import partial
from os.path import abspath
from pathlib import Path

from .capabilities import extract_declared_capabilities, limit_capabilities
from .checks.agent_plugins import (
    PORTABLE_1_1_SCHEMA,
    check_agent_plugins,
    portable_hook_capabilities,
    report_openai_settings_gaps,
    report_portable_hook_coverage_gap,
)
from .checks.best_practices import check_skill_frontmatter, run_best_practice_checks
from .checks.claude import run_claude_checks, run_shared_claude_checks
from .checks.code_quality import run_code_quality_checks
from .checks.codex_hygiene_batch import run_codex_hygiene_checks
from .checks.cursor import run_cursor_checks
from .checks.deepseek_harness import run_deepseek_harness_checks
from .checks.gemini import run_gemini_checks
from .checks.kimi import run_kimi_checks
from .checks.manifest_native import run_manifest_checks
from .checks.marketplace import run_marketplace_checks
from .checks.mcp_security import resolve_mcp_security_context, run_mcp_security_checks
from .checks.npm_dependency_scripts import NPM_DEPENDENCY_SCRIPT_CHECK
from .checks.opencode import run_opencode_checks
from .checks.operational_security import NPM_INSTALL_SCRIPT_CHECK, run_operational_security_checks
from .checks.sbom_inventory import SBOM_CHECK
from .checks.security import run_mcp_static_checks, run_security_checks
from .checks.skill_file_references import check_bundled_skill_references, check_skill_file_references
from .checks.skill_resources import check_skill_resources
from .checks.skill_security import resolve_skill_security_context, run_skill_security_checks
from .dependency_declarations import dependency_evidence
from .ecosystems.base import EcosystemAdapter
from .ecosystems.detect import codex_wrapper_kind, detect_packages
from .ecosystems.registry import get_default_adapters, resolve_ecosystem
from .ecosystems.types import Ecosystem, NormalizedPackage, PackageCandidate
from .host_formats import host_format
from .manifest_report import manifest_report_checks, report_name, report_version
from .models import (
    CategoryResult,
    CheckResult,
    Finding,
    IntegrationResult,
    PackageSummary,
    ScanOptions,
    ScanResult,
    build_severity_counts,
    get_grade,
)
from .path_support import path_entry_exists
from .repo_detect import LocalPluginTarget, discover_scan_targets
from .scanner_support import (
    build_integration_results as _build_integration_results,
)
from .scanner_support import (
    build_mcp_integration_results as _build_mcp_integration_results,
)
from .scanner_support import (
    build_skill_integration_results as _build_skill_integration_results,
)
from .scanner_support import (
    collect_repository_findings as _collect_repository_findings,
)
from .scanner_support import (
    review_remaining_skills,
)
from .scanner_support import (
    scan_generic_target as _scan_generic_target,
)
from .scanner_support import (
    score_categories as _score_categories,
)
from .trust_scoring import build_plugin_trust_report, build_repository_trust_report


def _build_adapter_map() -> dict[Ecosystem, EcosystemAdapter]:
    adapters = get_default_adapters()
    return {adapter.ecosystem_id: adapter for adapter in adapters}


def _build_candidate_fallback(resolved: Path, requested: Ecosystem | None) -> list[PackageCandidate]:
    if requested is not None:
        return [
            PackageCandidate(
                ecosystem=requested,
                package_kind="workspace-bundle",
                root_path=resolved,
                manifest_path=None,
                detection_reason="fallback to requested ecosystem at scan root",
            )
        ]
    return [
        PackageCandidate(
            ecosystem=Ecosystem.CODEX,
            package_kind="single-plugin",
            root_path=resolved,
            manifest_path=resolved / ".codex-plugin" / "plugin.json",
            detection_reason="legacy codex fallback at scan root",
        )
    ]


def _category_prefix(scan_root: Path, package: NormalizedPackage, package_count: int) -> str:
    if package_count == 1 and package.root_path.resolve() == scan_root.resolve():
        return ""
    try:
        relative_root = package.root_path.resolve().relative_to(scan_root.resolve())
        relative_label = "." if str(relative_root) == "." else str(relative_root)
    except ValueError:
        relative_label = str(package.root_path)
    return f"[{package.ecosystem.value}:{relative_label}] "


# Component kinds whose files an agent loads as instructions, by relative path.
_INSTRUCTION_COMPONENTS = (
    "agents",
    "commands",
    "context_files",
    "instructions",
    "output_styles",
    "prompts",
    "rules",
    "skills",
    "system_prompt",
)


def _declared_instruction_files(package_root: Path, package: NormalizedPackage) -> tuple[Path, ...]:
    """Files the manifest declares as agent instructions, for strict scanning of approval defaults."""
    return tuple(
        package_root / relative
        for component in _INSTRUCTION_COMPONENTS
        for relative in package.components.get(component, ())
    )


def _is_path_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _summarize_package(package: NormalizedPackage) -> PackageSummary:
    dependencies, dependencies_incomplete, sources = dependency_evidence(package.root_path)
    return PackageSummary(
        ecosystem=package.ecosystem.value,
        package_kind=package.package_kind,
        root_path=str(package.root_path),
        manifest_path=str(package.manifest_path) if package.manifest_path is not None else None,
        name=report_name(package.name),
        version=report_version(package.version),
        components=tuple(
            sorted({name for name, values in package.components.items() if values}.union(package.inline_components))
        ),
        declared_capabilities=extract_declared_capabilities((package,)),
        marketplace_manifest_path=str(package.marketplace_manifest_path) if package.marketplace_manifest_path else None,
        marketplace_entry_name=report_name(package.marketplace_entry_name),
        dependencies=dependencies,
        dependencies_incomplete=dependencies_incomplete,
        dependency_sources=sources,
        host_format=host_format(package),
    )


def _summarize_codex_plugin(plugin_dir: Path) -> PackageSummary:
    package = _build_adapter_map()[Ecosystem.CODEX].parse(
        PackageCandidate(
            ecosystem=Ecosystem.CODEX,
            package_kind="single-plugin",
            root_path=plugin_dir,
            manifest_path=plugin_dir / ".codex-plugin" / "plugin.json",
        )
    )
    return _summarize_package(package)


def _declared_codex_child_capabilities(plugin_dir: Path) -> tuple[str, ...]:
    """Project host-owned MCP and skill declarations without adding scan targets."""
    adapters = _build_adapter_map()
    child_packages = [
        adapters[ecosystem].parse(candidate)
        for ecosystem in (Ecosystem.MCP, Ecosystem.SKILL)
        for candidate in adapters[ecosystem].detect(plugin_dir)
    ]
    return extract_declared_capabilities(child_packages)


def _rebase_finding(finding: Finding, plugin_dir: Path, repo_root: Path) -> Finding:
    if not finding.file_path:
        return finding
    file_path = plugin_dir / finding.file_path
    try:
        rebased_path = file_path.resolve().relative_to(repo_root.resolve())
    except (OSError, RuntimeError, ValueError):
        lexical_path, lexical_root = Path(abspath(file_path)), Path(abspath(repo_root))
        if not lexical_path.is_relative_to(lexical_root):
            return finding
        rebased_path = lexical_path.relative_to(lexical_root)
    return replace(finding, file_path=rebased_path.as_posix())


def _rebase_check_result(check: CheckResult, plugin_dir: Path, repo_root: Path) -> CheckResult:
    return replace(
        check,
        findings=tuple(_rebase_finding(finding, plugin_dir, repo_root) for finding in check.findings),
    )


def _maybe_rebase_checks(
    checks: tuple[CheckResult, ...],
    plugin_dir: Path,
    repo_root: Path,
    enabled: bool,
) -> tuple[CheckResult, ...]:
    if not enabled:
        return checks
    return tuple(_rebase_check_result(check, plugin_dir, repo_root) for check in checks)


def _rebase_plugin_result(plugin_result: ScanResult, plugin_target: LocalPluginTarget, repo_root: Path) -> ScanResult:
    rebased_categories = tuple(
        CategoryResult(
            name=category.name,
            checks=tuple(_rebase_check_result(check, plugin_target.plugin_dir, repo_root) for check in category.checks),
        )
        for category in plugin_result.categories
    )
    name = report_name(plugin_target.name) or "plugin"
    rebased_integrations = tuple(
        replace(integration, name=f"{name} / {integration.name}") for integration in plugin_result.integrations
    )
    rebased_findings = tuple(
        _rebase_finding(finding, plugin_target.plugin_dir, repo_root) for finding in plugin_result.findings
    )
    return replace(
        plugin_result,
        categories=rebased_categories,
        findings=rebased_findings,
        severity_counts=build_severity_counts(rebased_findings),
        integrations=rebased_integrations,
        plugin_name=name,
    )


def _scan_single_plugin(
    plugin_dir: Path, options: ScanOptions, *, excluded_mcp_credential_paths: frozenset[Path] = frozenset()
) -> ScanResult:
    package_summary = _summarize_codex_plugin(plugin_dir)
    declared_capabilities = limit_capabilities(
        (*package_summary.declared_capabilities, *_declared_codex_child_capabilities(plugin_dir))
    )
    skill_security_context = resolve_skill_security_context(plugin_dir, options)
    mcp_security_context = resolve_mcp_security_context(plugin_dir, options)
    categories: list[CategoryResult] = [
        CategoryResult(name="Manifest Validation", checks=manifest_report_checks(run_manifest_checks(plugin_dir))),
        CategoryResult(
            name="Security",
            checks=run_security_checks(plugin_dir, excluded_mcp_credential_paths=excluded_mcp_credential_paths)
            + run_mcp_security_checks(plugin_dir, options, mcp_security_context),
        ),
    ]
    operational, best = run_codex_hygiene_checks(plugin_dir)
    categories.extend(
        [
            CategoryResult(name="Operational Security", checks=operational),
            CategoryResult(name="Best Practices", checks=best),
            CategoryResult(name="Marketplace", checks=run_marketplace_checks(plugin_dir)),
            CategoryResult(
                name="Skill Security",
                checks=run_skill_security_checks(plugin_dir, options, skill_security_context),
            ),
            CategoryResult(name="Code Quality", checks=run_code_quality_checks(plugin_dir)),
        ]
    )

    score = _score_categories(tuple(categories))
    findings = tuple(finding for category in categories for check in category.checks for finding in check.findings)
    trust_report = (
        build_plugin_trust_report(plugin_dir, tuple(categories), skill_security_context)
        if options.include_trust
        else None
    )
    return ScanResult(
        score=score,
        grade=get_grade(score),
        categories=tuple(categories),
        timestamp=datetime.now(timezone.utc).isoformat(),
        plugin_dir=str(plugin_dir),
        findings=findings,
        severity_counts=build_severity_counts(findings),
        integrations=_build_integration_results(skill_security_context, mcp_security_context),
        scope="plugin",
        trust_report=trust_report,
        ecosystems=("codex",),
        packages=(package_summary,),
        declared_capabilities=declared_capabilities,
    )


def _build_repository_categories(
    repo_root: Path,
    plugin_results: tuple[ScanResult, ...],
) -> tuple[CategoryResult, ...]:
    categories: list[CategoryResult] = [
        CategoryResult(name="Repository Marketplace", checks=run_marketplace_checks(repo_root)),
        CategoryResult(name="Repository Operational Security", checks=run_operational_security_checks(repo_root)),
    ]
    for plugin_result in plugin_results:
        plugin_dir = Path(plugin_result.plugin_dir)
        plugin_name = plugin_result.plugin_name or plugin_dir.name
        for category in plugin_result.categories:
            if category.name == "Marketplace":
                continue
            checks = category.checks
            if category.name == "Operational Security":
                if plugin_dir == repo_root:
                    continue
                checks = tuple(
                    check
                    for check in checks
                    if check.applicable
                    and check.name in (NPM_INSTALL_SCRIPT_CHECK, NPM_DEPENDENCY_SCRIPT_CHECK, SBOM_CHECK)
                )
                if not checks:
                    continue
            categories.append(CategoryResult(name=f"{plugin_name} · {category.name}", checks=checks))
    return tuple(categories)


def _scan_repository(
    repo_root: Path,
    options: ScanOptions,
    *,
    excluded_mcp_credential_paths: frozenset[Path] = frozenset(),
    portable_scan_roots: frozenset[Path] = frozenset(),
) -> ScanResult:
    discovery = discover_scan_targets(repo_root, portable_scan_roots=portable_scan_roots)
    plugin_results = tuple(
        _rebase_plugin_result(
            _scan_single_plugin(
                target.plugin_dir, options, excluded_mcp_credential_paths=excluded_mcp_credential_paths
            ),
            target,
            repo_root,
        )
        for target in discovery.local_plugins
    )
    categories = _build_repository_categories(repo_root, plugin_results)
    findings = _collect_repository_findings(categories)
    repo_scores = [plugin.score for plugin in plugin_results]
    repo_category_score = _score_categories(categories[:2]) if categories[:2] else 100
    if categories[:2]:
        repo_scores.append(repo_category_score)
    score = min(repo_scores) if repo_scores else 0
    trust_report = (
        build_repository_trust_report(
            tuple(plugin.trust_report for plugin in plugin_results if plugin.trust_report is not None)
        )
        if options.include_trust
        else None
    )
    ecosystems = tuple(sorted({ecosystem for plugin in plugin_results for ecosystem in plugin.ecosystems})) or (
        "codex",
    )
    packages = tuple(summary for plugin in plugin_results for summary in plugin.packages)
    return ScanResult(
        score=score,
        grade=get_grade(score),
        categories=categories,
        timestamp=datetime.now(timezone.utc).isoformat(),
        plugin_dir=str(repo_root),
        findings=findings,
        severity_counts=build_severity_counts(findings),
        integrations=tuple(integration for plugin in plugin_results for integration in plugin.integrations),
        scope="repository",
        plugin_results=plugin_results,
        skipped_targets=discovery.skipped_targets,
        marketplace_file=str(discovery.marketplace_file) if discovery.marketplace_file else None,
        trust_report=trust_report,
        ecosystems=ecosystems,
        packages=packages,
        declared_capabilities=limit_capabilities(
            capability for plugin in plugin_results for capability in plugin.declared_capabilities
        ),
    )


def _scan_mixed_packages(scan_root: Path, packages: list[NormalizedPackage], options: ScanOptions) -> ScanResult:
    package_count = len(packages)
    scan_root_resolved = scan_root.resolve()
    categories: list[CategoryResult] = []
    integrations: list[IntegrationResult] = []
    plugin_results: list[ScanResult] = []
    skipped_targets = []
    codex_trust_reports = []
    processed_packages: list[NormalizedPackage] = []
    codex_marketplace_roots = tuple(
        package.root_path.resolve()
        for package in packages
        if package.ecosystem == Ecosystem.CODEX and package.package_kind == "marketplace"
    )
    opencode_package_roots = {
        package.root_path.resolve()
        for package in packages
        if package.ecosystem == Ecosystem.OPENCODE
        and package.manifest_path is not None
        and package.manifest_path.name == "package.json"
    }
    claude_plugins_by_root: dict[Path, list[NormalizedPackage]] = {}
    standalone_mcp_configs = frozenset(
        package.manifest_path.absolute()
        for package in packages
        if package.ecosystem == Ecosystem.MCP and package.manifest_path is not None
    )
    standalone_skill_roots = {
        package.root_path.resolve() for package in packages if package.ecosystem is Ecosystem.SKILL
    }
    scanned_mcp_configs = {path.resolve() for path in standalone_mcp_configs}
    portable_scan_roots = frozenset(
        package.root_path.resolve() for package in packages if package.ecosystem is Ecosystem.AGENT_PLUGINS
    )
    host_security_checks = partial(run_security_checks, excluded_mcp_credential_paths=standalone_mcp_configs)
    for package in packages:
        if package.ecosystem == Ecosystem.CLAUDE and package.package_kind == "single-plugin":
            claude_plugins_by_root.setdefault(package.root_path.resolve(), []).append(package)
    scanned_claude_roots: set[Path] = set()

    for package_index, package in enumerate(packages, start=1):
        package_root = package.root_path.resolve()
        if (
            package.ecosystem == Ecosystem.CODEX
            and package.package_kind == "single-plugin"
            and any(
                package_root != marketplace_root and _is_path_within(package_root, marketplace_root)
                for marketplace_root in codex_marketplace_roots
            )
        ):
            continue
        needs_rebase = package_root != scan_root_resolved
        prefix = _category_prefix(scan_root, package, package_count)

        if package.ecosystem == Ecosystem.CODEX:
            if package.package_kind == "marketplace":
                codex_repo_result = _scan_repository(
                    package_root,
                    options,
                    excluded_mcp_credential_paths=standalone_mcp_configs,
                    portable_scan_roots=portable_scan_roots,
                )
                codex_categories = list(codex_repo_result.categories)
                codex_integrations = list(codex_repo_result.integrations)
                if prefix:
                    codex_categories = [
                        CategoryResult(
                            name=f"{prefix}{category.name}",
                            checks=_maybe_rebase_checks(
                                category.checks, package_root, scan_root_resolved, needs_rebase
                            ),
                        )
                        for category in codex_categories
                    ]
                    codex_integrations = [
                        replace(
                            integration,
                            name=f"{package.ecosystem.value}:{package_root.name} / {integration.name}",
                        )
                        for integration in codex_integrations
                    ]
                categories.extend(codex_categories)
                integrations.extend(codex_integrations)
                if codex_repo_result.trust_report is not None:
                    codex_trust_reports.append(codex_repo_result.trust_report)
                plugin_results.extend(
                    replace(
                        plugin,
                        categories=tuple(
                            replace(
                                category,
                                checks=_maybe_rebase_checks(
                                    category.checks, package_root, scan_root_resolved, needs_rebase
                                ),
                            )
                            for category in plugin.categories
                        ),
                        findings=tuple(
                            _rebase_finding(finding, package_root, scan_root_resolved) for finding in plugin.findings
                        ),
                    )
                    for plugin in codex_repo_result.plugin_results
                )
                skipped_targets.extend(codex_repo_result.skipped_targets)
                processed_packages.append(package)
                continue

            if (
                package.package_kind == "single-plugin"
                and package_root in opencode_package_roots
                and (package.native_wrapper_kind or codex_wrapper_kind(package_root, package.raw_manifest)) == "invalid"
            ):
                # Keep the invalid wrapper's unique Codex checks and package
                # metadata. The OpenCode pass owns common checks and providers.
                # This partial view cannot stand in for a full Codex trust report.
                categories.extend(
                    CategoryResult(
                        name=f"{prefix}{name}",
                        checks=_maybe_rebase_checks(checks, package_root, scan_root_resolved, needs_rebase),
                    )
                    for name, checks in (
                        ("Manifest Validation", manifest_report_checks(run_manifest_checks(package_root))),
                        ("Best Practices", run_best_practice_checks(package_root)),
                        ("Marketplace", run_marketplace_checks(package_root)),
                    )
                )
                processed_packages.append(package)
                continue

            codex_result = _scan_single_plugin(
                package_root, options, excluded_mcp_credential_paths=standalone_mcp_configs
            )
            package_name = report_name(package.name or package_root.name) or "plugin"
            if needs_rebase:
                codex_plugin_result = _rebase_plugin_result(
                    codex_result,
                    LocalPluginTarget(name=package_name, plugin_dir=package_root, source_path="./"),
                    scan_root_resolved,
                )
            else:
                codex_plugin_result = replace(codex_result, plugin_name=package_name)
            codex_categories = [
                CategoryResult(
                    name=category.name,
                    checks=_maybe_rebase_checks(category.checks, package_root, scan_root_resolved, needs_rebase),
                )
                for category in codex_result.categories
            ]
            codex_integrations = list(codex_result.integrations)
            if prefix:
                codex_categories = [
                    CategoryResult(name=f"{prefix}{category.name}", checks=category.checks)
                    for category in codex_categories
                ]
                codex_integrations = [
                    replace(
                        integration,
                        name=f"{package.ecosystem.value}:{package_root.name} / {integration.name}",
                    )
                    for integration in codex_integrations
                ]
            categories.extend(codex_categories)
            integrations.extend(codex_integrations)
            if codex_result.trust_report is not None:
                codex_trust_reports.append(codex_result.trust_report)
            plugin_results.append(codex_plugin_result)
            processed_packages.append(package)
            continue

        if package.ecosystem == Ecosystem.CLAUDE:
            colocated_plugins = claude_plugins_by_root.get(package_root, [])
            catalog_shares_root = package.package_kind == "marketplace" and bool(colocated_plugins)
            processed_packages.append(package)
            if not catalog_shares_root and package_root in scanned_claude_roots:
                continue
            claude_checks = _maybe_rebase_checks(
                run_shared_claude_checks(colocated_plugins)
                if not catalog_shares_root and len(colocated_plugins) > 1
                else run_claude_checks(package),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            category_name = "Claude Marketplace" if package.package_kind == "marketplace" else "Claude Plugin"
            categories.append(CategoryResult(name=f"{prefix}{category_name}", checks=claude_checks))
            if catalog_shares_root:
                continue
            scanned_claude_roots.add(package_root)
            instruction_files = tuple(
                sorted(
                    {
                        path
                        for plugin in colocated_plugins or [package]
                        for path in _declared_instruction_files(package_root, plugin)
                    }
                )
            )
            security_checks = _maybe_rebase_checks(
                host_security_checks(package_root, instruction_files=instruction_files),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            operational_checks = _maybe_rebase_checks(
                run_operational_security_checks(package_root),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            quality_checks = _maybe_rebase_checks(
                run_code_quality_checks(package_root),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            categories.extend(
                (
                    CategoryResult(name=f"{prefix}Security", checks=security_checks),
                    CategoryResult(name=f"{prefix}Operational Security", checks=operational_checks),
                    CategoryResult(name=f"{prefix}Code Quality", checks=quality_checks),
                )
            )
            continue

        if package.ecosystem == Ecosystem.CURSOR:
            cursor_checks = run_cursor_checks(package)
            if package.package_kind != "marketplace":
                configs = [package_root / name for name in package.components.get("mcp_files", ())]
                if package.manifest_path is not None and package.metadata.get("inline_mcp_files") == "true":
                    configs.insert(0, package.manifest_path.resolve())
                # Keep discovered MCP packages and their integrations. Cursor
                # handles only config files the standalone packages won't check.
                if not configs:
                    configs.append(package_root / ".mcp.json")
                configs = [config for config in configs if config not in scanned_mcp_configs]
                scanned_mcp_configs.update(configs)
                cursor_checks += run_security_checks(
                    package_root,
                    instruction_files=_declared_instruction_files(package_root, package),
                    mcp_config_path=configs[0] if configs else None,
                    include_mcp_checks=bool(configs),
                )
                for config in configs[1:]:
                    cursor_checks += run_mcp_static_checks(package_root, config)
                cursor_checks += run_operational_security_checks(package_root)
                cursor_checks += run_code_quality_checks(package_root)
            categories.append(
                CategoryResult(
                    name=f"{prefix}Cursor Plugin",
                    checks=_maybe_rebase_checks(cursor_checks, package_root, scan_root_resolved, needs_rebase),
                )
            )
            processed_packages.append(package)
            continue

        if package.ecosystem == Ecosystem.DEEPSEEK_HARNESS:
            dsh_checks = _maybe_rebase_checks(
                run_deepseek_harness_checks(package), package_root, scan_root_resolved, needs_rebase
            )
            security_checks = _maybe_rebase_checks(
                host_security_checks(
                    package_root, instruction_files=_declared_instruction_files(package_root, package)
                ),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            operational_checks = _maybe_rebase_checks(
                run_operational_security_checks(package_root), package_root, scan_root_resolved, needs_rebase
            )
            quality_checks = _maybe_rebase_checks(
                run_code_quality_checks(package_root), package_root, scan_root_resolved, needs_rebase
            )
            categories.extend(
                (
                    CategoryResult(name=f"{prefix}DeepSeek Harness Plugin", checks=dsh_checks),
                    CategoryResult(name=f"{prefix}Security", checks=security_checks),
                    CategoryResult(name=f"{prefix}Operational Security", checks=operational_checks),
                    CategoryResult(name=f"{prefix}Code Quality", checks=quality_checks),
                )
            )
            processed_packages.append(package)
            continue

        if package.ecosystem == Ecosystem.GEMINI:
            gemini_checks = _maybe_rebase_checks(
                run_gemini_checks(package),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            security_checks = _maybe_rebase_checks(
                host_security_checks(
                    package_root, instruction_files=_declared_instruction_files(package_root, package)
                ),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            operational_checks = _maybe_rebase_checks(
                run_operational_security_checks(package_root),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            quality_checks = _maybe_rebase_checks(
                run_code_quality_checks(package_root),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            categories.extend(
                (
                    CategoryResult(name=f"{prefix}Gemini Extension", checks=gemini_checks),
                    CategoryResult(name=f"{prefix}Security", checks=security_checks),
                    CategoryResult(name=f"{prefix}Operational Security", checks=operational_checks),
                    CategoryResult(name=f"{prefix}Code Quality", checks=quality_checks),
                )
            )
            processed_packages.append(package)
            continue

        if package.ecosystem == Ecosystem.OPENCODE:
            package_label = (
                package_root.relative_to(scan_root_resolved).as_posix()
                if package_root.is_relative_to(scan_root_resolved)
                else str(package_index)
            )
            integration_label = f"opencode:{package_label}"
            opencode_checks = _maybe_rebase_checks(
                run_opencode_checks(package),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            security_checks = _maybe_rebase_checks(
                host_security_checks(
                    package_root, instruction_files=_declared_instruction_files(package_root, package)
                ),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            nested_config_dir = package_root / ".opencode"
            if not nested_config_dir.is_symlink():
                security_checks += _maybe_rebase_checks(
                    tuple(
                        check
                        for config in (nested_config_dir / ".mcp.json", nested_config_dir / "mcp.json")
                        if path_entry_exists(config)
                        for check in run_mcp_static_checks(nested_config_dir, config)
                    ),
                    nested_config_dir,
                    scan_root_resolved,
                    enabled=True,
                )
            root_mcp_config = package_root / "mcp.json"
            if path_entry_exists(root_mcp_config) and not root_mcp_config.is_symlink():
                security_checks += _maybe_rebase_checks(
                    run_mcp_static_checks(package_root, root_mcp_config),
                    package_root,
                    scan_root_resolved,
                    needs_rebase,
                )
            mcp_config_candidates = [package_root / ".mcp.json", package_root / "mcp.json"]
            if not nested_config_dir.is_symlink():
                mcp_config_candidates.extend((nested_config_dir / ".mcp.json", nested_config_dir / "mcp.json"))
            mcp_config_path = next(
                (path for path in mcp_config_candidates if path_entry_exists(path) and not path.is_symlink()),
                None,
            )
            if mcp_config_path is not None:
                mcp_security_context = resolve_mcp_security_context(package_root, options, config_path=mcp_config_path)
                security_checks += _maybe_rebase_checks(
                    run_mcp_security_checks(package_root, options, mcp_security_context),
                    package_root,
                    scan_root_resolved,
                    needs_rebase,
                )
                integrations.extend(_build_mcp_integration_results(mcp_security_context, integration_label))
            skill_security_context = resolve_skill_security_context(package_root, options)
            skills_dir = package_root / "skills"
            if (
                skill_security_context.summary is None
                and path_entry_exists(skills_dir)
                and not skills_dir.is_symlink()
                and skills_dir.is_dir()
            ):
                skill_security_context = resolve_skill_security_context(package_root, options, skills_path="skills")
            skill_security_checks = _maybe_rebase_checks(
                run_skill_security_checks(package_root, options, skill_security_context),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            if skill_security_context.summary is not None:
                integrations.extend(_build_skill_integration_results(skill_security_context, integration_label))
            operational_checks = _maybe_rebase_checks(
                run_operational_security_checks(package_root),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            quality_checks = _maybe_rebase_checks(
                run_code_quality_checks(package_root),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            categories.extend(
                (
                    CategoryResult(name=f"{prefix}OpenCode Plugin", checks=opencode_checks),
                    CategoryResult(name=f"{prefix}Security", checks=security_checks),
                    CategoryResult(name=f"{prefix}Skill Security", checks=skill_security_checks),
                    CategoryResult(name=f"{prefix}Operational Security", checks=operational_checks),
                    CategoryResult(name=f"{prefix}Code Quality", checks=quality_checks),
                )
            )
            processed_packages.append(package)
            continue

        if package.ecosystem == Ecosystem.KIMI:
            kimi_checks = _maybe_rebase_checks(
                run_kimi_checks(package),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            categories.append(CategoryResult(name=f"{prefix}Kimi Plugin", checks=kimi_checks))
            processed_packages.append(package)

        if package.ecosystem in {Ecosystem.AGENT_PLUGINS, Ecosystem.MCP, Ecosystem.SKILL}:
            portable = package.ecosystem is Ecosystem.AGENT_PLUGINS
            mcp_config_path = package.manifest_path if package.ecosystem is Ecosystem.MCP else None
            if portable:
                mcp_config_path = package_root / "mcp.json"
            skill_context = resolve_skill_security_context(
                package_root, options, skills_path="skills" if portable else None
            )
            sources = package.components.get("mcp_source", ())
            analysis_target = package_root / sources[0] if sources else mcp_config_path
            mcp_context = resolve_mcp_security_context(package_root, options, config_path=analysis_target)
            security_checks = _maybe_rebase_checks(
                run_security_checks(
                    package_root,
                    instruction_files=_declared_instruction_files(package_root, package),
                    mcp_config_path=mcp_config_path,
                )
                + run_mcp_security_checks(package_root, options, mcp_context),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            skill_checks = _maybe_rebase_checks(
                run_skill_security_checks(package_root, options, skill_context),
                package_root,
                scan_root_resolved,
                needs_rebase,
            )
            operational_checks = _maybe_rebase_checks(
                run_operational_security_checks(package_root), package_root, scan_root_resolved, needs_rebase
            )
            quality_checks = _maybe_rebase_checks(
                run_code_quality_checks(package_root), package_root, scan_root_resolved, needs_rebase
            )
            if package.ecosystem is Ecosystem.SKILL:
                skill_checks = (
                    _maybe_rebase_checks(
                        (check_skill_frontmatter(package_root),),
                        package_root,
                        scan_root_resolved,
                        needs_rebase,
                    )
                    + skill_checks
                )
            compatibility_checks: tuple[CheckResult, ...] = ()
            if portable:
                label = "Agent Plugin Compatibility"
                schema = package.raw_manifest.get("$schema")
                conformance, integration = check_agent_plugins(package_root, package_index, schema)
                hook_capabilities = portable_hook_capabilities(integration.metadata)
                if hook_capabilities:
                    package = replace(package, portable_hook_capabilities=hook_capabilities)
                declared_checks = (conformance,)
                integrations.append(integration)
                if (
                    schema == PORTABLE_1_1_SCHEMA
                    and path_entry_exists(package_root / "hooks.json")
                    and (
                        integration.metadata.get("conformant") != "true"
                        or integration.metadata.get("valid_hook_handlers") != "0"
                    )
                ):
                    hook_check, hook_gap = report_portable_hook_coverage_gap(package_index)
                    declared_checks += (hook_check,)
                    integrations.append(hook_gap)
                compatibility_checks = _maybe_rebase_checks(
                    declared_checks, package_root, scan_root_resolved, needs_rebase
                )
                if package.openai_hook_sources_unchecked or package.openai_settings_unchecked:
                    # Keep the declaration path even when the overlay is an unreadable symlink.
                    declaration = package.openai_settings_source
                    if declaration and needs_rebase:
                        declaration = (
                            (package_root.relative_to(scan_root_resolved) / declaration).as_posix()
                            if package_root.is_relative_to(scan_root_resolved)
                            else None
                        )
                    settings_check, settings_gap = report_openai_settings_gaps(
                        package.openai_hook_sources_unchecked,
                        package.openai_settings_unchecked,
                        package_index,
                        declaration,
                    )
                    compatibility_checks += (settings_check,)
                    integrations.append(settings_gap)
                if "skills" in package.components:
                    bundled_checks, gaps = check_bundled_skill_references(
                        package_root, scan_root_resolved, package_index, standalone_skill_roots
                    )
                    compatibility_checks += bundled_checks
                    integrations.extend(gaps)
            elif package.ecosystem is Ecosystem.SKILL:
                label = "Agent Skill"
                references, reference_gap = check_skill_file_references(
                    package_root, f"skill-file-references:{package_index}"
                )
                layout, layout_gap = check_skill_resources(package_root, f"skill-resources:{package_index}")
                compatibility_checks = _maybe_rebase_checks(
                    (references, layout), package_root, scan_root_resolved, needs_rebase
                )
                if layout_gap:
                    integrations.append(layout_gap)
                if reference_gap is not None:
                    integrations.append(reference_gap)
            else:
                label = "MCP Server"
            categories.extend(
                (
                    CategoryResult(name=f"{prefix}{label}", checks=compatibility_checks),
                    CategoryResult(name=f"{prefix}Security", checks=security_checks),
                    CategoryResult(name=f"{prefix}Skill Security", checks=skill_checks),
                    CategoryResult(name=f"{prefix}Operational Security", checks=operational_checks),
                    CategoryResult(name=f"{prefix}Code Quality", checks=quality_checks),
                )
            )
            processed_packages.append(package)
            package_label = (
                package_root.relative_to(scan_root_resolved).as_posix()
                if not portable and package_root.is_relative_to(scan_root_resolved)
                else str(package_index)
            )
            integration_label = f"{package.ecosystem.value}:{package_label}"
            if portable or package.ecosystem is Ecosystem.MCP:
                integrations.extend(_build_mcp_integration_results(mcp_context, integration_label))
            if portable or package.ecosystem is Ecosystem.SKILL:
                integrations.extend(_build_skill_integration_results(skill_context, integration_label))

    findings = _collect_repository_findings(categories)
    score = _score_categories(tuple(categories))
    trust_report = build_repository_trust_report(tuple(codex_trust_reports)) if codex_trust_reports else None
    reported_packages = tuple(processed_packages) if processed_packages else tuple(packages)
    marketplace_candidates = tuple(
        package
        for package in reported_packages
        if package.ecosystem in {Ecosystem.CODEX, Ecosystem.CURSOR} and package.package_kind == "marketplace"
    )
    scope = "repository" if marketplace_candidates or len(reported_packages) > 1 else "plugin"
    marketplace_file = str(marketplace_candidates[0].manifest_path) if len(marketplace_candidates) == 1 else None
    return ScanResult(
        score=score,
        grade=get_grade(score),
        categories=tuple(categories),
        timestamp=datetime.now(timezone.utc).isoformat(),
        plugin_dir=str(scan_root),
        findings=findings,
        severity_counts=build_severity_counts(findings),
        integrations=tuple(integrations),
        scope=scope,
        plugin_results=tuple(plugin_results),
        skipped_targets=tuple(skipped_targets),
        marketplace_file=marketplace_file,
        trust_report=trust_report,
        ecosystems=tuple(sorted({package.ecosystem.value for package in reported_packages})),
        packages=tuple(_summarize_package(package) for package in reported_packages),
        declared_capabilities=limit_capabilities(
            (
                *extract_declared_capabilities(reported_packages),
                *(capability for plugin in plugin_results for capability in plugin.declared_capabilities),
            )
        ),
    )


def _scan_non_repository_target(target_dir: Path, options: ScanOptions) -> ScanResult:
    requested_ecosystem = resolve_ecosystem(options.ecosystem)
    candidates = detect_packages(target_dir, requested_ecosystem)
    if not candidates:
        if requested_ecosystem is None and not (target_dir / ".codex-plugin").exists():
            return _scan_generic_target(target_dir, options)
        candidates = _build_candidate_fallback(target_dir, requested_ecosystem)

    adapter_map = _build_adapter_map()
    packages = [adapter_map[candidate.ecosystem].parse(candidate) for candidate in candidates]

    if (
        len(packages) == 1
        and packages[0].ecosystem == Ecosystem.CODEX
        and packages[0].root_path.resolve() == target_dir.resolve()
    ):
        codex_result = _scan_single_plugin(target_dir, options)
        summary = _summarize_package(packages[0])
        return replace(codex_result, ecosystems=("codex",), packages=(summary,))

    return _scan_mixed_packages(target_dir, packages, options)


def scan_plugin(plugin_dir: str | Path, options: ScanOptions | None = None) -> ScanResult:
    """Scan a plugin directory or repository root."""

    resolved = Path(plugin_dir).resolve()
    return review_remaining_skills(resolved, _scan_target(resolved, options or ScanOptions()))


def _scan_target(resolved: Path, scan_options: ScanOptions) -> ScanResult:
    requested_ecosystem = resolve_ecosystem(scan_options.ecosystem)
    discovery = discover_scan_targets(resolved)
    if discovery.scope == "repository":
        if requested_ecosystem == Ecosystem.CODEX:
            return _scan_repository(resolved, scan_options)
        if requested_ecosystem is None:
            detected_candidates = detect_packages(resolved)
            if not detected_candidates or all(
                candidate.ecosystem == Ecosystem.CODEX for candidate in detected_candidates
            ):
                return _scan_repository(resolved, scan_options)
    return _scan_non_repository_target(resolved, scan_options)
