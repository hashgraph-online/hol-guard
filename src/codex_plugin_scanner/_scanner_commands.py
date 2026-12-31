"""Scanner command runners for the combined CLI."""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import zipfile
from collections.abc import Callable
from dataclasses import asdict, replace
from pathlib import Path

from .checks.deepseek_harness import DSH_VALIDATION_UNAVAILABLE, dsh_validation_unavailable
from .cli_ui import build_plain_text, build_verification_text, emit_hint, emit_scan_provenance
from .config import DEFAULT_CONFIG_FILES, ConfigError, load_baseline_rule_ids, load_scanner_config
from .evidence_lifetime import resolve_evidence_max_age_hours
from .lint_fixes import apply_safe_autofixes
from .models import ScanOptions, get_grade
from .policy import POLICY_PROFILES, build_rule_inventory, evaluate_policy, resolve_profile
from .quality_artifact import build_quality_artifact, write_quality_artifact
from .quality_artifact_verification import QualityArtifactProjectionError
from .reporting import format_json as _format_scan_json
from .reporting import format_markdown, format_sarif, should_fail_for_severity
from .rules import get_rule_spec, list_rule_specs
from .rules.native_guidance import NativeRuleGuidanceError
from .rules.specs import RuleSpec
from .safe_output import write_bytes_atomic_no_follow, write_text_atomic_no_follow
from .sarif_projection import NativeSarifProjectionError
from .scan_upgrade_nudge import emit_scan_upgrade_nudge
from .scanner import scan_plugin
from .suppressions import apply_severity_overrides, apply_suppressions, compute_effective_score
from .verification import (
    build_doctor_report,
    build_verification_payload,
    verify_mcp_endpoint,
    verify_mcp_skill,
    verify_plugin,
)
from .workspace_scan_display import with_workspace_report

RuleSpecLookup = Callable[[str], RuleSpec | None]


def _print_lint_rules() -> None:
    for spec in list_rule_specs():
        print(f"{spec.rule_id}\t{spec.category}\t{spec.default_severity.value}\tfixable={spec.fixable}")


def _print_lint_explain(rule_id: str, *, get_rule_spec_fn: RuleSpecLookup = get_rule_spec) -> int:
    spec = get_rule_spec_fn(rule_id)
    if spec is None:
        print(f"Unknown rule id: {rule_id}", file=sys.stderr)
        emit_hint("run `lint --list-rules` to inspect the available rule identifiers.")
        return 1
    print(json.dumps(asdict(spec), indent=2, default=str))
    return 0


def _resolve_scanner_config_path(plugin_dir: Path, config_path: str | None) -> Path | None:
    if config_path:
        candidate = Path(config_path)
        return candidate if candidate.is_absolute() else (plugin_dir / candidate)
    for name in DEFAULT_CONFIG_FILES:
        candidate = plugin_dir / name
        if candidate.exists():
            return candidate
    return None


def _resolve_baseline_path(plugin_dir: Path, baseline_path: str | None) -> Path | None:
    if not baseline_path:
        return None
    candidate = Path(baseline_path)
    return candidate if candidate.is_absolute() else (plugin_dir / candidate)


def _resolve_policy_profile(args: argparse.Namespace, plugin_dir: Path):
    trust_repository_policy = bool(getattr(args, "trust_repository_policy", True))
    requested_config = getattr(args, "config", None) if trust_repository_policy else None
    config_path = _resolve_scanner_config_path(plugin_dir, requested_config) if trust_repository_policy else None
    config = load_scanner_config(
        plugin_dir,
        requested_config,
        auto_discover=trust_repository_policy,
    )
    baseline_path = (getattr(args, "baseline", None) or config.baseline_file) if trust_repository_policy else None
    baseline_ids = load_baseline_rule_ids(plugin_dir, baseline_path)

    profile = resolve_profile(getattr(args, "profile", None) or config.profile)
    return profile, config, baseline_ids, config_path, _resolve_baseline_path(plugin_dir, baseline_path)


def _scan_with_policy(args: argparse.Namespace, plugin_dir: Path):
    profile, config, baseline_ids, config_path, baseline_path = _resolve_policy_profile(args, plugin_dir)
    raw_result = scan_plugin(
        plugin_dir,
        ScanOptions(
            cisco_skill_scan=getattr(args, "cisco_skill_scan", "auto"),
            cisco_mcp_scan=getattr(args, "cisco_mcp_scan", "auto"),
            cisco_policy=getattr(args, "cisco_policy", "balanced"),
            ecosystem=getattr(args, "ecosystem", "auto"),
        ),
    )
    result = apply_suppressions(
        raw_result,
        enabled_rules=config.enabled_rules,
        disabled_rules=config.disabled_rules,
        baseline_ids=baseline_ids,
        ignore_paths=config.ignore_paths,
    )
    result = apply_severity_overrides(result, config.severity_overrides)
    executed_rules = {
        spec.rule_id for spec in list_rule_specs() if not config.enabled_rules or spec.rule_id in config.enabled_rules
    }
    executed_rules -= set(config.disabled_rules)
    inventory = build_rule_inventory(result.findings, executed_rules)
    policy_eval = evaluate_policy(result.findings, profile, rule_inventory=inventory)
    effective_score = compute_effective_score(result)
    result = replace(result, score=effective_score, grade=get_grade(effective_score))
    return raw_result, result, profile, policy_eval, effective_score, config_path, baseline_path


def _scan_evidence_age_limits(values: list[str], output_format: str) -> dict[str, int]:
    if values and output_format != "json":
        raise ValueError("--evidence-max-age-hours requires JSON output.")
    overrides: dict[str, int] = {}
    for value in values:
        kind, _, hours = value.partition("=")
        if not hours.isascii() or not hours.isdecimal() or len(hours) > 3:
            raise ValueError("--evidence-max-age-hours expects KIND=HOURS with a positive whole number of hours.")
        if kind in overrides:
            raise ValueError("Set --evidence-max-age-hours once for each evidence kind.")
        overrides[kind] = int(hours)
    return resolve_evidence_max_age_hours(overrides)


def run_scan(args: argparse.Namespace) -> int:
    plugin_dir = getattr(args, "plugin_dir", ".")
    resolved = Path(plugin_dir).resolve()
    if not resolved.is_dir():
        print(f'Error: "{resolved}" is not a directory.', file=sys.stderr)
        return 1
    try:
        output_format = "json" if args.json else args.format
        evidence_max_age_hours = _scan_evidence_age_limits(
            getattr(args, "evidence_max_age_hours", None) or [],
            output_format,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    try:
        raw_result, result, profile, policy_eval, effective_score, config_path, baseline_path = _scan_with_policy(
            args,
            resolved,
        )
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if dsh_validation_unavailable(raw_result):
        print(DSH_VALIDATION_UNAVAILABLE, file=sys.stderr)
        return 2
    verification = verify_plugin(resolved, behavior=True) if getattr(args, "behavior", False) else None
    release_baseline = None
    diff_base = getattr(args, "diff_base", None)
    if diff_base:
        try:
            baseline_value = json.loads(Path(diff_base).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            print(f"Could not read --diff-base {diff_base}: {exc}", file=sys.stderr)
            return 1
        if not isinstance(baseline_value, dict):
            print(f"--diff-base {diff_base} must contain a JSON object.", file=sys.stderr)
            return 1
        release_baseline = baseline_value
    if output_format == "text":
        emit_scan_provenance(profile=profile, config_path=config_path, baseline_path=baseline_path)
    try:
        if output_format == "json":
            output = _format_scan_json(
                result,
                profile=profile,
                policy_pass=policy_eval.policy_pass,
                verify_pass=verification.verify_pass if verification is not None else True,
                raw_score=raw_result.score,
                effective_score=effective_score,
                security_result=raw_result,
                source_revision=getattr(args, "source_revision", None),
                release_version=getattr(args, "release_version", None),
                package_digest=getattr(args, "package_digest", None),
                verification=verification,
                release_baseline=release_baseline,
                evidence_max_age_hours=evidence_max_age_hours,
            )
        elif output_format == "markdown":
            output = format_markdown(result)
        elif output_format == "sarif":
            output = format_sarif(result)
        else:
            output = build_plain_text(result)
    except (NativeSarifProjectionError, NativeRuleGuidanceError) as error:
        print(str(error), file=sys.stderr)
        return 2
    output = with_workspace_report(resolved, output_format, output)
    if output_format == "text":
        print(output)

    if args.output:
        write_text_atomic_no_follow(Path(args.output), output)
        print(f"Report written to {args.output}")
    elif output_format != "text":
        print(output)

    if output_format == "text":
        # One scan is a snapshot; the runtime decides whether today's findings
        # earn the single daily line pointing at continuous watching. Machine
        # formats never carry it.
        emit_scan_upgrade_nudge(result)

    min_score = args.min_score
    if result.score < min_score:
        print(f"Score {result.score} is below threshold {min_score}", file=sys.stderr)
        if output_format == "text":
            emit_hint(
                "review the highest-severity findings above, then rerun with --format json if you need automation."
            )
        return 1
    if should_fail_for_severity(result, args.fail_on_severity):
        print(
            f'Findings met or exceeded the "{args.fail_on_severity}" severity threshold.',
            file=sys.stderr,
        )
        emit_hint(
            "report a suspected false positive to scanner maintainers with the rule, location and reproducer; "
            "keep the gate unchanged."
        )
        return 1
    if args.strict and result.findings:
        print("Strict mode failed because findings were present.", file=sys.stderr)
        emit_hint("rerun without --strict to inspect findings without turning the report into a failing gate.")
        return 1
    if not policy_eval.policy_pass:
        print(f'Policy profile "{profile}" failed.', file=sys.stderr)
        emit_hint("use a different --profile only when that matches your documented review policy.")
        return 1
    if verification is not None and not verification.verify_pass:
        print("Behavior verification failed.", file=sys.stderr)
        return 1
    return 0


def run_lint(args: argparse.Namespace, *, get_rule_spec_fn: RuleSpecLookup = get_rule_spec) -> int:
    if args.list_rules:
        _print_lint_rules()
        return 0
    if args.explain:
        return _print_lint_explain(args.explain, get_rule_spec_fn=get_rule_spec_fn)

    resolved = Path(args.plugin_dir).resolve()
    if not resolved.is_dir():
        print(f'Error: "{resolved}" is not a directory.', file=sys.stderr)
        return 1
    if args.fix:
        for change in apply_safe_autofixes(resolved):
            print(f"- {change}")

    try:
        raw_result, result, profile, policy_eval, effective_score, _config_path, _baseline_path = _scan_with_policy(
            args,
            resolved,
        )
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if dsh_validation_unavailable(raw_result):
        print(DSH_VALIDATION_UNAVAILABLE, file=sys.stderr)
        return 2
    payload = {
        "profile": profile,
        "policy_pass": policy_eval.policy_pass,
        "effective_score": effective_score,
        "findings": [
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "category": finding.category,
                "title": finding.title,
                "description": finding.description,
                "fixable": bool((spec := get_rule_spec_fn(finding.rule_id)) and spec.fixable),
            }
            for finding in result.findings
        ],
    }
    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(f"Lint profile: {profile} | policy_pass={policy_eval.policy_pass} | effective_score={effective_score}")
        for finding in result.findings:
            print(f"- {finding.rule_id} [{finding.severity.value}] {finding.title}")

    if args.strict and result.findings:
        return 1
    return 0 if policy_eval.policy_pass else 1


def run_verify(args: argparse.Namespace) -> int:
    resolved = Path(args.plugin_dir).resolve()
    if not resolved.is_dir():
        print(f'Error: "{resolved}" is not a directory.', file=sys.stderr)
        return 1
    skill = getattr(args, "mcp_skill", None)
    expected = getattr(args, "expect_skill_sha256", None)
    origin = getattr(args, "expect_skill_origin_sha256", None)
    if origin is not None and (skill is None or not re.fullmatch(r"[0-9a-fA-F]{64}", origin)):
        print("Error: --expect-skill-origin-sha256 requires --mcp-skill and a 64-digit hex digest.", file=sys.stderr)
        return 1
    if expected is not None and (skill is None or not re.fullmatch(r"[0-9a-fA-F]{64}", expected)):
        print("Error: --expect-skill-sha256 requires --mcp-skill and a 64-digit hex digest.", file=sys.stderr)
        return 1
    discovery = getattr(args, "mcp_discovery", None)
    if discovery is not None:
        if skill is not None or args.online or getattr(args, "behavior", False):
            print("Error: Use --mcp-discovery without --online, --behavior or --mcp-skill.", file=sys.stderr)
            return 1
        verification = verify_mcp_endpoint(resolved, *discovery)
    elif skill is not None:
        if args.online or getattr(args, "behavior", False):
            print("Error: Use --mcp-skill without --online or --behavior.", file=sys.stderr)
            return 1
        verification = verify_mcp_skill(resolved, *skill, expected_manifest=expected, expected_origin=origin)
    else:
        verification = verify_plugin(resolved, online=args.online, behavior=getattr(args, "behavior", False))
    payload = build_verification_payload(verification)
    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(build_verification_text(payload))
    return 0 if verification.verify_pass else 1


def run_submit(args: argparse.Namespace) -> int:
    resolved = Path(args.plugin_dir).resolve()
    if not resolved.is_dir():
        print(f'Error: "{resolved}" is not a directory.', file=sys.stderr)
        return 1
    try:
        raw_result, result, profile, policy_eval, _effective_score, _config_path, _baseline_path = _scan_with_policy(
            args,
            resolved,
        )
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if dsh_validation_unavailable(raw_result):
        print(DSH_VALIDATION_UNAVAILABLE, file=sys.stderr)
        return 2
    if getattr(result, "scope", "plugin") != "plugin":
        print(
            "Submission requires a single plugin directory. Target one plugin path instead of a repo marketplace root.",
            file=sys.stderr,
        )
        return 1
    verification = verify_plugin(resolved, online=args.online, behavior=getattr(args, "behavior", False))
    min_score = args.min_score if args.min_score is not None else POLICY_PROFILES[profile].min_score
    if result.score < min_score or not policy_eval.policy_pass or not verification.verify_pass:
        print("Submission blocked: scan/policy/verify gates did not all pass.", file=sys.stderr)
        return 1
    try:
        artifact = build_quality_artifact(
            resolved,
            result,
            verification,
            policy_eval,
            profile,
            raw_score=raw_result.score,
        )
    except QualityArtifactProjectionError as error:
        print(str(error), file=sys.stderr)
        return 2
    write_quality_artifact(Path(args.attest), artifact)
    print(f"Submission artifact written to {args.attest}")
    return 0


def run_doctor(args: argparse.Namespace) -> int:
    resolved = Path(args.plugin_dir).resolve()
    if not resolved.is_dir():
        print(f'Error: "{resolved}" is not a directory.', file=sys.stderr)
        return 1
    report = build_doctor_report(resolved, args.component)
    rendered = json.dumps(report, indent=2)
    if args.bundle:
        bundle_path = Path(args.bundle)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("doctor-report.json", rendered)
            zf.writestr("environment.txt", f"cwd={resolved}\npython={sys.version}\nos={os.name}\n")
            zf.writestr(
                "workspace-manifest.txt",
                f"workspace={report.get('workspace', '')}\ncomponent={args.component}\n",
            )
            zf.writestr(
                "command-metadata.json",
                json.dumps({"command": "doctor", "component": args.component}, indent=2),
            )
            zf.writestr("stdout.log", str(report.get("stdout_log", "")))
            zf.writestr("stderr.log", str(report.get("stderr_log", "")))
            zf.writestr("timeout-markers.txt", str(report.get("timeout_markers", "none\n")))
        write_bytes_atomic_no_follow(bundle_path, buffer.getvalue())
        print(f"Doctor bundle written to {bundle_path}")
    else:
        print(rendered)
    return 0
