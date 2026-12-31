"""Command inspection from native evidence, without executing the target."""

from __future__ import annotations

from pathlib import Path
from typing import cast

from codex_plugin_scanner.guard.config import resolve_guard_home
from codex_plugin_scanner.guard.native_context import bound_context_digest_home
from codex_plugin_scanner.guard.native_sensitive_request import NativeSensitiveRequestError
from codex_plugin_scanner.guard.native_tool_action_identity import NativeToolActionIdentityError
from codex_plugin_scanner.guard.risk import NativeArtifactRiskError, artifact_risk_signals_v2
from codex_plugin_scanner.guard.runtime import command_inspection_terminal_wire as terminal
from codex_plugin_scanner.guard.runtime.command_evaluation import evaluate_command
from codex_plugin_scanner.guard.runtime.command_extensions import (
    BUILT_IN_COMMAND_EXTENSION_REGISTRY,
    COMMAND_EXTENSION_SCHEMA_VERSION,
    CommandSafetyExtensionRegistry,
)
from codex_plugin_scanner.guard.runtime.command_inspection_legacy import (
    FAILED_REASON_CODES as FAILED_REASON_CODES,
)
from codex_plugin_scanner.guard.runtime.command_inspection_legacy import (
    UNAVAILABLE_REASON_CODES as UNAVAILABLE_REASON_CODES,
)
from codex_plugin_scanner.guard.runtime.command_inspection_legacy import (
    UNAVAILABLE_RECOVERY_COMMANDS as UNAVAILABLE_RECOVERY_COMMANDS,
)
from codex_plugin_scanner.guard.runtime.command_inspection_legacy import (
    _named_native_block,
    _native_block_inspection,
    _native_hold,
)
from codex_plugin_scanner.guard.runtime.command_inspection_legacy import (
    inspection_readiness as inspection_readiness,
)
from codex_plugin_scanner.guard.runtime.command_inspection_legacy import (
    recovery_commands as recovery_commands,
)
from codex_plugin_scanner.guard.runtime.command_inspection_legacy import (
    unavailable_command_inspection as unavailable_command_inspection,
)
from codex_plugin_scanner.guard.runtime.command_model import CanonicalCommand as CanonicalCommand
from codex_plugin_scanner.guard.runtime.command_model import parse_shell_command as parse_shell_command
from codex_plugin_scanner.guard.runtime.extension_control_runtime import ExtensionControlRuntimeSnapshot
from codex_plugin_scanner.guard.runtime.native_command_evaluation import review_command_native
from codex_plugin_scanner.guard.runtime.secret_file_requests import (
    build_tool_action_request_artifact,
    extract_sensitive_tool_action_request,
)

# Inspection enforces nothing, so it can wait for a native runtime that is still
# warming up. A hook keeps the short default; this stays under the CLI's
# five-second daemon request timeout.
INSPECTION_NATIVE_TIMEOUT_SECONDS = 3.0
# The longest command the native engine reads (`MAX_COMMAND_BYTES` in the Rust
# command model). A shorter limit here refused scripts the hook itself reviews.
MAX_INSPECTION_COMMAND_BYTES = 32_768


def exceeds_inspection_limit(command: str) -> bool:
    """Whether ``command`` is longer than the native engine reads."""

    return len(command.encode("utf-8", "surrogatepass")) > MAX_INSPECTION_COMMAND_BYTES


def inspect_command(
    command: str,
    *,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    guard_home: Path | None = None,
    extension_control_snapshot: ExtensionControlRuntimeSnapshot | None = None,
    registry: CommandSafetyExtensionRegistry | None = None,
) -> dict[str, object]:
    """Classify one command without executing it or persisting Guard state."""

    return cast(
        "dict[str, object]",
        _inspect_command(
            command,
            cwd=cwd,
            home_dir=home_dir,
            guard_home=guard_home,
            extension_control_snapshot=extension_control_snapshot,
            registry=registry,
        ),
    )


def inspect_command_terminal(
    command: str,
    *,
    offer: str,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    guard_home: Path | None = None,
    extension_control_snapshot: ExtensionControlRuntimeSnapshot | None = None,
    registry: CommandSafetyExtensionRegistry | None = None,
) -> dict[str, object] | terminal.TerminalInspection:
    """Private resident reply; the same evaluation, optionally projected at the edge."""

    return _inspect_command(
        command,
        cwd=cwd,
        home_dir=home_dir,
        guard_home=guard_home,
        extension_control_snapshot=extension_control_snapshot,
        registry=registry,
        terminal_offer=offer,
    )


def _inspect_command(
    command: str,
    *,
    cwd: Path | None,
    home_dir: Path | None,
    guard_home: Path | None,
    extension_control_snapshot: ExtensionControlRuntimeSnapshot | None,
    registry: CommandSafetyExtensionRegistry | None,
    terminal_offer: str | None = None,
) -> dict[str, object] | terminal.TerminalInspection:
    """One original evaluation path, shared by the legacy and internal reply producers."""

    command_text = command.strip()
    if not command_text:
        raise ValueError("Command text cannot be empty")
    with bound_context_digest_home(guard_home or resolve_guard_home()):
        try:
            workspace = (cwd or Path.cwd()).resolve()
            home = (home_dir or Path.home()).resolve()
            reviewed = review_command_native(
                command_text,
                guard_home=guard_home or resolve_guard_home(),
                cwd=workspace,
                home_dir=home,
                extension_control_snapshot=extension_control_snapshot,
                timeout_seconds=INSPECTION_NATIVE_TIMEOUT_SECONDS,
                timeout_ceiling_seconds=INSPECTION_NATIVE_TIMEOUT_SECONDS,
                registry=registry,
            )
            if reviewed is None:
                return terminal.capture(
                    terminal_offer, lambda: terminal.unavailable_facts(command_text)
                ) or unavailable_command_inspection(command_text, cwd=workspace, home_dir=home)
            evaluation = reviewed.evaluation
            canonical_command = evaluation.command
            native_extensions = reviewed.payload.get("command_extensions")
            if isinstance(native_extensions, dict) and native_extensions.get("evaluation_error") is not None:
                native_block = _named_native_block(reviewed.payload)
                if native_block is not None:
                    projected = terminal.capture(
                        terminal_offer,
                        lambda: {
                            "command": command_text,
                            "branch": "named_block",
                            "canonical": terminal.canonical_preview(canonical_command),
                            "code": native_block["reason_code"],
                            "reason": native_block["reason"],
                        },
                    )
                    return projected or _native_block_inspection(command_text, canonical_command, native_block)
                return terminal.capture(
                    terminal_offer,
                    lambda: terminal.unavailable_facts(command_text, canonical_command, failed=True),
                ) or unavailable_command_inspection(
                    command_text,
                    canonical_command=canonical_command,
                    native_evaluation_failed=True,
                )
            arguments = {"command": command_text}
            benign = reviewed.payload["explicitly_benign"] is True
            match = extract_sensitive_tool_action_request(
                "Shell",
                arguments,
                cwd=workspace,
                home_dir=home,
                canonical_command=canonical_command,
                native_evaluation=evaluation,
            )
            if match is not None:
                # Preserve the classifier's more specific diagnostic label, using the
                # same request-bound native observations and authenticated controls.
                # Compatibility metadata cannot add native rule ownership or remove a
                # native block; this is the projection used for the matching artifact.
                evaluation = evaluate_command(
                    command_text,
                    canonical_command=canonical_command,
                    compatibility_action_class=match.action_class,
                    compatibility_reason=match.reason,
                    cwd=workspace,
                    home_dir=home,
                    extension_control_snapshot=reviewed.snapshot,
                    native_extension_evidence=reviewed.payload,
                    registry=registry,
                )

            def base_facts(branch: str) -> dict[str, object]:
                return {
                    "command": command_text,
                    "branch": branch,
                    "model": canonical_command.to_dict(),
                    "trace": {
                        "confidence": canonical_command.confidence,
                        "native_minimum": str(reviewed.payload.get("minimum_action") or "unknown"),
                        "benign": benign,
                        "sensitive": match is not None,
                        "count": len(evaluation.matches),
                    },
                }

            def legacy_trace() -> list[dict[str, object]]:
                trace: list[dict[str, object]] = [
                    {
                        "step": "canonical-parse",
                        "result": canonical_command.confidence,
                        "detail": "Validated the request-bound native command model.",
                    },
                    {
                        # The resident's own floor, before host policy. Inspection
                        # composes only extension coverage, so a containment or
                        # reapproval floor a hook would apply shows here.
                        "step": "native-pre-tool-floor",
                        "result": str(reviewed.payload.get("minimum_action") or "unknown"),
                        "detail": "The native runtime's pre-tool floor; Guard hooks apply it before final policy.",
                    },
                    {
                        "step": "benign-classification",
                        "result": "matched" if benign else "not-matched",
                        "detail": "Used the native command decision's explicit benign classification.",
                    },
                    {
                        "step": "sensitive-action-classification",
                        "result": "matched" if match is not None else "not-matched",
                        "detail": "Ran the same sensitive command parser used by Guard harness hooks.",
                    },
                ]
                trace.append(
                    {
                        "step": "structured-rule-matching",
                        "result": str(len(evaluation.matches)),
                        "detail": "Projected native observations onto versioned command rule metadata.",
                    }
                )
                return trace

            trace = None if terminal_offer == terminal.VERSION else legacy_trace()
            native_hold = _native_hold(reviewed.payload)
            if native_hold is not None and (
                not evaluation.matched or (evaluation.minimum_action == "allow" and match is None)
            ):
                # No extension rule matched, but the native hook decision would
                # still hold this command. Report that decision, never no_match.
                projected = terminal.capture(
                    terminal_offer,
                    lambda: {
                        **base_facts("hold"),
                        "code": native_hold["reason_code"],
                        "reason": native_hold["reason"],
                        "native_floor": native_hold["native_minimum_action"],
                        "normalized": canonical_command.normalized_text,
                        "wrappers": list(canonical_command.wrapper_chain),
                    },
                )
                if projected is not None:
                    return projected
                if trace is None:
                    trace = legacy_trace()
                trace.append(
                    {
                        "step": "native-hook-decision",
                        "result": str(native_hold["reason_code"]),
                        "detail": "The native pre-execution decision holds this command for review.",
                    }
                )
                return {
                    "schema_version": COMMAND_EXTENSION_SCHEMA_VERSION,
                    "status": "review",
                    "command": command_text,
                    "classification": {
                        "matched": True,
                        "explicitly_benign": False,
                        "action_class": None,
                        "reason": native_hold["reason"],
                        "normalized_command": canonical_command.normalized_text,
                        "wrapper_chain": list(canonical_command.wrapper_chain),
                    },
                    "risk_classes": [],
                    "minimum_action": native_hold["minimum_action"],
                    "controlling_rule_id": native_hold["reason_code"],
                    "native_decision": native_hold,
                    "signals": [],
                    "extensions": [],
                    "rules": [],
                    "command_model": canonical_command.to_dict(),
                    "trace": trace,
                    "policy_evaluation": "not_run",
                    "side_effects": "none",
                }
            # The hook's sensitive parser can match a command no versioned
            # extension rule owns (``cat ~/.aws/credentials``) while the native
            # floor already requires review. Report that as a review, not as
            # no_match. A parser label alone never raises an allow floor.
            parser_floor_review = match is not None and evaluation.minimum_action != "allow"
            if (not evaluation.matched and not parser_floor_review) or (
                evaluation.minimum_action == "allow" and match is None
            ):
                projected = terminal.capture(
                    terminal_offer,
                    lambda: {
                        **base_facts("no_match"),
                        "floor": evaluation.minimum_action,
                        "rule_id": evaluation.controlling_rule_id,
                    },
                )
                if projected is not None:
                    return projected
                if trace is None:
                    trace = legacy_trace()
                return {
                    "schema_version": COMMAND_EXTENSION_SCHEMA_VERSION,
                    "status": "no_match",
                    "command": command_text,
                    "classification": {
                        "matched": False,
                        "explicitly_benign": benign,
                        "action_class": None,
                        "reason": (
                            "No built-in command safety extension or sensitive-action rule matched. Your policy "
                            "is applied when an agent runs the command through Guard's hooks."
                        ),
                        "normalized_command": command_text,
                        "wrapper_chain": [],
                    },
                    "risk_classes": [],
                    "minimum_action": evaluation.minimum_action,
                    "controlling_rule_id": evaluation.controlling_rule_id,
                    "signals": [],
                    "extensions": [],
                    "rules": [],
                    "command_model": canonical_command.to_dict(),
                    "trace": trace,
                    "policy_evaluation": "not_run",
                    "side_effects": "none",
                }

            signals = ()
            risk_step: dict[str, object] = {
                "step": "risk-signal-derivation",
                "result": "completed",
                "detail": "Derived 0 existing Guard risk signal(s) from the classified artifact.",
            }
            if match is not None:
                artifact = build_tool_action_request_artifact(
                    "guard-cli",
                    match,
                    config_path="command-inspection",
                    source_scope="inspection",
                    native_extension_evidence=reviewed.payload,
                    extension_control_snapshot=reviewed.snapshot,
                    native_evaluation=evaluation,
                )
                try:
                    signals = artifact_risk_signals_v2(artifact)
                except NativeArtifactRiskError:
                    # Risk signals are explanatory. Without the resident they
                    # are omitted; the classification and floor still stand.
                    risk_step = {
                        "step": "risk-signal-derivation",
                        "result": "unavailable",
                        "detail": "Native risk signals were unavailable; the review floor is unchanged.",
                    }
                else:
                    risk_step["detail"] = (
                        f"Derived {len(signals)} existing Guard risk signal(s) from the classified artifact."
                    )
            extensions_by_id = {owned.extension.extension_id: owned.extension for owned in evaluation.matches}
            classification_reason = (
                evaluation.controlling_reason
                or (match.reason if match is not None else None)
                or "Sensitive command matched without registered rule metadata."
            )
            action_class = evaluation.controlling_action_class or (match.action_class if match is not None else None)
            wrapper_chain = list(
                dict.fromkeys((*canonical_command.wrapper_chain, *(match.wrapper_chain if match else ())))
            )
            projected = terminal.capture(
                terminal_offer,
                lambda: {
                    **base_facts("review"),
                    "floor": evaluation.minimum_action,
                    "rule_id": evaluation.controlling_rule_id,
                    "reason": classification_reason,
                    "action": action_class,
                    "normalized": match.command_text if match is not None else canonical_command.normalized_text,
                    "wrappers": wrapper_chain,
                    "risk_classes": list(evaluation.risk_classes),
                    "signals": [signal.to_dict() for signal in signals],
                    "risk_state": risk_step["result"],
                    "extensions": [extensions_by_id[key].to_dict() for key in sorted(extensions_by_id)],
                    "rules": [owned.to_dict() for owned in evaluation.matches],
                },
            )
            if projected is not None:
                return projected
            if trace is None:
                trace = legacy_trace()
            trace.extend(
                (
                    {
                        "step": "extension-ownership",
                        "result": ",".join(sorted(extensions_by_id)) or "unowned",
                        "detail": "Selected extension ownership from validated native observations.",
                    },
                    {
                        "step": "rule-ownership",
                        "result": ",".join(owned.match.rule.rule_id for owned in evaluation.matches) or "unowned",
                        "detail": "Selected every matching structured rule without making a policy decision.",
                    },
                    risk_step,
                )
            )
            return {
                "schema_version": COMMAND_EXTENSION_SCHEMA_VERSION,
                "status": "review",
                "command": command_text,
                "classification": {
                    "matched": True,
                    "explicitly_benign": benign,
                    "action_class": action_class,
                    "reason": classification_reason,
                    "normalized_command": match.command_text
                    if match is not None
                    else canonical_command.normalized_text,
                    "wrapper_chain": wrapper_chain,
                },
                "risk_classes": list(evaluation.risk_classes),
                "minimum_action": evaluation.minimum_action,
                "controlling_rule_id": evaluation.controlling_rule_id,
                "signals": [signal.to_dict() for signal in signals],
                "extensions": [extensions_by_id[extension_id].to_dict() for extension_id in sorted(extensions_by_id)],
                "rules": [owned.to_dict() for owned in evaluation.matches],
                "command_model": canonical_command.to_dict(),
                "trace": trace,
                "policy_evaluation": "not_run",
                "side_effects": "none",
            }

        # The input is already validated. A model/encoding failure here is a
        # failed evaluation, not an invalid command or permission to retry.
        except (ValueError, NativeSensitiveRequestError, NativeToolActionIdentityError):
            return terminal.capture(
                terminal_offer, lambda: terminal.unavailable_facts(command_text, failed=True)
            ) or unavailable_command_inspection(command_text, native_evaluation_failed=True)


def command_extensions_payload(extension_id: str | None = None) -> dict[str, object]:
    """Return deterministic metadata for built-in command safety extensions."""

    if extension_id is not None:
        extension = BUILT_IN_COMMAND_EXTENSION_REGISTRY.get(extension_id)
        if extension is None:
            raise ValueError(f"Unknown command safety extension: {extension_id}")
        extensions = (extension,)
    else:
        extensions = BUILT_IN_COMMAND_EXTENSION_REGISTRY.extensions
    return {
        "schema_version": COMMAND_EXTENSION_SCHEMA_VERSION,
        "source": "built-in",
        "count": len(extensions),
        "extensions": [extension.to_dict() for extension in extensions],
    }
