"""Step-up authorization for commands that change Guard protection."""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, TextIO, cast

from ..approval_gate import (
    ApprovalGateError,
    ApprovalGateGrant,
    public_config,
    recent_totp_satisfied,
    require_high_risk,
    validate_grant,
)
from ..config import resolve_guard_home_for_user_home
from ..harness_disconnect_gate import disconnect_requires_fresh_authenticator
from ..native_resident_revival import revive_native_resident
from ..windows_paths import trusted_windows_user_profile
from .approval_gate_prompt import (
    consume_desktop_lifecycle_env,
    consume_desktop_lifecycle_stdin,
    prompt_for_approval_gate,
)

if TYPE_CHECKING:
    from ..harness_context import HarnessContext

_ENROLLMENT_NOTICE = (
    "Local Guard approval protection is not enabled. Guard Cloud sign-in and account MFA are separate from this "
    "local gate. Run `hol-guard dashboard`, then open Settings > Approval gate, enable `Ask for proof on allow "
    "decisions`, and set an `Approval password`. Optionally connect an `Authenticator app`; once enabled, its "
    "code replaces the `Approval password` for every protected action and disables cooldown. This notice is "
    "advisory and does not block the current command."
)
_REPAIR_ACTION = "doctor.repair"
_CANONICAL_AUTHORITY_ACTION_PREFIXES = (
    "apps.",
    "bootstrap.",
    "disconnect",
    "doctor.",
    "hooks.",
    "init.",
    "install",
    "runtime.",
    "uninstall",
    "update",
)
_DESKTOP_APPROVAL_FACTOR_ENV_VARS = (
    "HOL_GUARD_APPROVAL_PASSWORD",
    "HOL_GUARD_APPROVAL_TOTP_CODE",
)


@dataclass(frozen=True)
class LifecycleGateRequirement:
    action: str
    subject: str


@dataclass(frozen=True, slots=True)
class LifecycleGateContext:
    """Silent action-scoped proof context carried to lifecycle mutations."""

    authority_home: Path
    action: str
    scope: str
    subject: str
    grant: ApprovalGateGrant | None
    was_enabled: bool


def lifecycle_gate_requirement(args: argparse.Namespace) -> LifecycleGateRequirement | None:
    # Every protection-mutating command must be listed here; unmatched commands are intentionally exempt.
    command = _string_attribute(args, "guard_command")
    if command == "desktop" and _string_attribute(args, "desktop_command") == "transition-activate":
        # The command consumes Desktop proof once, prepares the complete exact
        # subject, then requires/validates runtime.transition before begin().
        # A generic parsing-time gate would consume that proof too early.
        return None
    if _bool_attribute(args, "dry_run"):
        return None
    if command == "desktop" and _string_attribute(args, "desktop_command") == "converge":
        return LifecycleGateRequirement("update", "hol-guard")
    if command in {"install", "uninstall", "update", "disconnect"}:
        return LifecycleGateRequirement(command, _command_subject(args))
    apps_command = _string_attribute(args, "apps_command")
    if (
        command == "apps"
        and apps_command == "repair"
        and (
            _bool_attribute(args, "restore_authority")
            or _string_attribute(args, "authority_request")
            or _string_attribute(args, "authority_request_sha256")
            or getattr(args, "authority_deadline_epoch", None) is not None
            or getattr(args, "authority_verification_workspace", None) is not None
        )
    ):
        # This explicit path prepares the exact file/native plan under its
        # owner before consuming factors and requiring its repair-only grant.
        return None
    if command == "apps" and apps_command in {"connect", "repair", "disconnect"}:
        return LifecycleGateRequirement(f"apps.{apps_command}", _string_attribute(args, "harness") or "all")
    if command == "bootstrap" and not _bool_attribute(args, "skip_install"):
        return LifecycleGateRequirement("bootstrap.install", _string_attribute(args, "harness") or "detected")
    if command == "init" and not _bool_attribute(args, "skip_apps"):
        return LifecycleGateRequirement("init.install", "detected")
    if command == "device" and _string_attribute(args, "device_command") == "rotate":
        return LifecycleGateRequirement("device.rotate", "local-installation")
    commands_command = _string_attribute(args, "commands_command")
    if command == "commands" and commands_command in {"enable", "approve", "revoke"}:
        action = f"commands.{commands_command}"
        subject = _string_attribute(args, "job_id") or "remote-command-authority"
        return LifecycleGateRequirement(action, subject)
    cloud_review_command = _string_attribute(args, "cloud_review_command")
    if command == "cloud-review" and cloud_review_command in {"enable", "disable"}:
        return LifecycleGateRequirement(f"cloud-review.{cloud_review_command}", "exact-cloud-review")
    if command == "daemon" and _string_attribute(args, "daemon_command") == "stop":
        return LifecycleGateRequirement("daemon.stop", "local-daemon")
    if (
        command == "daemon"
        and _string_attribute(args, "daemon_command") == "recovery"
        and _string_attribute(args, "daemon_recovery_command") == "restart"
    ):
        return LifecycleGateRequirement("daemon.restart", "local-daemon")
    trust_command = _string_attribute(args, "trust_command")
    if command == "trust" and trust_command in {"setup", "reset"}:
        return LifecycleGateRequirement(f"trust.{trust_command}", "local-trust")
    if command == "doctor" and _bool_attribute(args, "repair"):
        return LifecycleGateRequirement("doctor.repair", _string_attribute(args, "harness") or "all")
    if command == "repair":
        # `repair` is the same operation as `doctor --repair` (dry-run exempt above).
        return LifecycleGateRequirement("doctor.repair", "all")
    if command == "hooks":
        from ..native_hook_availability import offline_removal

        cli = offline_removal()["cli"]
        parser = cli["parser"]
        if _string_attribute(args, parser["dest"]) == parser["command"]:
            return LifecycleGateRequirement(cli["gate"]["action"], cli["gate"]["subject"])
    return None


def enforce_lifecycle_gate(
    args: argparse.Namespace,
    *,
    guard_home: Path,
    error_stream: TextIO | None = None,
) -> LifecycleGateContext | None:
    requirement = lifecycle_gate_requirement(args)
    if requirement is None:
        return None
    if requirement.action == _REPAIR_ACTION:
        # A repair has to work when the native runtime is down: lift the respawn
        # pacing first so the gate check below starts the resident instead of
        # being refused by a crash-loop backoff. The gate itself is unchanged.
        revive_native_resident(guard_home)
    authority_home = lifecycle_authority_home(guard_home, requirement=requirement)
    if requirement.action == _REPAIR_ACTION and authority_home != guard_home:
        revive_native_resident(authority_home)
    gate = public_config(authority_home)
    if not gate.enabled:
        # An advisory disabled gate must not validate proof that is irrelevant
        # to this command, but child processes still must not inherit it.
        for name in _DESKTOP_APPROVAL_FACTOR_ENV_VARS:
            os.environ.pop(name, None)
        print(_ENROLLMENT_NOTICE, file=error_stream or sys.stderr)
        return LifecycleGateContext(
            authority_home=authority_home,
            action=requirement.action,
            scope="local-protection",
            subject=requirement.subject,
            grant=None,
            was_enabled=False,
        )

    desktop_proof = None
    if _bool_attribute(args, "approval_proof_stdin"):
        # Stdin proof replaces Desktop env proof; clear unused factors before
        # the downstream handler can launch a child process.
        for name in _DESKTOP_APPROVAL_FACTOR_ENV_VARS:
            os.environ.pop(name, None)
    else:
        # Clear Desktop child environment factors even when the advisory gate
        # is disabled; stdin proof is deliberately not read until enabled.
        desktop_proof = consume_desktop_lifecycle_env(
            totp_enabled=gate.totp_enabled,
            use_cooldown=False,
            cooldown_seconds=gate.cooldown_seconds,
        )
    if _bool_attribute(args, "approval_proof_stdin"):
        desktop_proof = consume_desktop_lifecycle_stdin(totp_enabled=gate.totp_enabled)
    if requirement.action == "apps.disconnect" and not _apps_disconnect_confirmation_matches(args):
        return
    require_fresh_totp = gate.totp_enabled and disconnect_requires_fresh_authenticator(requirement.action)
    if gate.totp_enabled and recent_totp_satisfied(authority_home) and not require_fresh_totp:
        gate_input = None
    elif desktop_proof is not None:
        gate_input = desktop_proof
    else:
        gate_input = prompt_for_approval_gate(
            authority_home,
            use_cooldown=False,
            require_fresh_totp=require_fresh_totp,
        )
    if require_fresh_totp:
        if gate_input is None or not (gate_input.totp_code or "").strip():
            raise ApprovalGateError("approval_gate_totp_required", "TOTP code is required.")
        gate_input = replace(gate_input, require_fresh_totp=True)
    grant = require_high_risk(
        authority_home,
        purpose="protection_lifecycle",
        approval_gate_input=gate_input,
        action=requirement.action,
        scope="local-protection",
        subject=requirement.subject,
    )
    return LifecycleGateContext(
        authority_home=authority_home,
        action=requirement.action,
        scope="local-protection",
        subject=requirement.subject,
        grant=grant,
        was_enabled=True,
    )


def validate_lifecycle_gate_context(context: LifecycleGateContext) -> bool:
    """Revalidate an existing grant without prompting or consuming it."""

    gate = public_config(context.authority_home)
    if not gate.enabled:
        # A gate disabled after proof acquisition does not create a new
        # authorization requirement.  Re-enabling it does.
        return True
    if context.grant is None:
        return False
    try:
        validate_grant(
            context.authority_home,
            context.grant,
            purpose="protection_lifecycle",
            strict=True,
            action=context.action,
            scope=context.scope,
            subject=context.subject,
        )
    except ApprovalGateError:
        return False
    return True


def restore_missing_native_runtime(
    error: ApprovalGateError,
    *,
    context: HarnessContext | None,
    guard_home: Path,
    error_stream: TextIO | None = None,
) -> bool:
    """Install the native runtime when its absence is the only reason the authority cannot answer.

    The repair reinstalls the installed version with the native wheel whose digest the installed
    pure wheel pins, so it cannot change the version or turn protection off. It restores the
    authority; the caller still runs the full gate afterwards.
    """

    if error.code != "native_approval_gate_unavailable":
        return False
    try:
        from .update_commands import bundled_native_runtime_missing, repair_native_runtime_if_missing

        if not bundled_native_runtime_missing():
            return False
        print(
            "Installing the missing native runtime from the HOL Guard GitHub release.", file=error_stream or sys.stderr
        )
        repair = repair_native_runtime_if_missing(
            context=context,
            store=None,
            workspace=None,
            now=None,
            guard_home=guard_home,
        )
        return repair is not None and repair[1] == 0 and not bundled_native_runtime_missing()
    except Exception:
        return False


def explain_missing_native_runtime(error: ApprovalGateError) -> ApprovalGateError:
    """Name the way out when the authority is silent because this install has no native runtime.

    The gate still fails closed; the message only replaces "retry", which cannot succeed, with the
    command that installs the runtime outside Guard.
    """

    if error.code != "native_approval_gate_unavailable":
        return error
    try:
        from .update_commands import bundled_native_runtime_report

        report = bundled_native_runtime_report()
    except Exception:
        return error
    manual = report.get("manual_install") if report is not None and report.get("status") == "missing" else None
    if not isinstance(manual, str):
        return error
    return ApprovalGateError(
        error.code,
        "This install has no native runtime, so the native approval authority cannot answer. "
        f"Install the runtime with `{manual}`, then run the command again.",
        status=error.status,
    )


def lifecycle_authority_home(
    target_home: Path,
    *,
    requirement: LifecycleGateRequirement,
) -> Path:
    """Prefer the canonical gate for mutations that can affect global protection."""

    if not requirement.action.startswith(_CANONICAL_AUTHORITY_ACTION_PREFIXES):
        return target_home
    canonical_home = canonical_lifecycle_home()
    if canonical_home == target_home:
        return target_home
    if public_config(canonical_home).enabled:
        return canonical_home
    return target_home


def canonical_lifecycle_home() -> Path:
    return resolve_guard_home_for_user_home(trusted_user_home())


def trusted_user_home() -> Path:
    """Resolve the effective OS account home without ambient environment input."""

    if os.name == "nt":
        return trusted_windows_user_profile()
    import pwd

    return Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve()


def _apps_disconnect_confirmation_matches(args: argparse.Namespace) -> bool:
    harness = _string_attribute(args, "harness")
    if not harness:
        return False
    try:
        from ..native_harness_client import canonical_harness as resolve_harness
        from .install_commands import uninstall_confirmation_token

        expected = uninstall_confirmation_token(resolve_harness(harness))
    except ValueError:
        return False
    return _string_attribute(args, "confirm") == expected


def _command_subject(args: argparse.Namespace) -> str:
    command = _string_attribute(args, "guard_command")
    if command == "install":
        if _bool_attribute(args, "all"):
            return "all"
        return _harness_subject(_attribute(args, "harness"))
    if command == "uninstall":
        if _bool_attribute(args, "self_uninstall"):
            return "hol-guard"
        return "all" if _bool_attribute(args, "all") else _string_attribute(args, "harness") or "detected"
    if command == "disconnect":
        return _string_attribute(args, "source") or "default"
    return "hol-guard"


def _attribute(args: argparse.Namespace, name: str) -> object | None:
    return cast(dict[str, object], vars(args)).get(name)


def _string_attribute(args: argparse.Namespace, name: str) -> str:
    value = _attribute(args, name)
    return value if isinstance(value, str) else ""


def _harness_subject(value: object) -> str:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, (list, tuple)):
        names = [item.strip() for item in value if isinstance(item, str) and item.strip()]
        if len(names) == 1:
            return names[0]
        if len(names) > 1:
            return ",".join(names)
    return "detected"


def _bool_attribute(args: argparse.Namespace, name: str) -> bool:
    return _attribute(args, name) is True


__all__ = [
    "LifecycleGateContext",
    "LifecycleGateRequirement",
    "canonical_lifecycle_home",
    "enforce_lifecycle_gate",
    "lifecycle_authority_home",
    "lifecycle_gate_requirement",
    "trusted_user_home",
    "validate_lifecycle_gate_context",
]
