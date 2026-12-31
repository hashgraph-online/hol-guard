"""Mutable test inputs for the legacy manifest protocol."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from codex_plugin_scanner.guard.codex_harness_client import _codex, _launch_fields
from codex_plugin_scanner.guard.harness_context import HarnessContext


@dataclass(frozen=True, slots=True)
class CodexHookManifestSpec:
    """Complete live identity expected for one Codex hook installation."""

    guard_home: Path
    home_dir: Path
    runtime_guard_home: Path
    workspace_dir: Path | None
    config_path: Path
    interpreter_path: Path
    package_version: str
    packaged_file_paths: tuple[tuple[str, Path], ...]
    fallback_argv: tuple[str, ...]
    daemon_start_argv: tuple[str, ...]
    event_bindings: tuple[Mapping[str, object], ...]
    workspace_rebinding_allowed: bool = False

    def payload(self) -> dict[str, object]:
        """The installation as the runtime reads it: spellings only, never resolved here."""
        return {
            "guard_home": str(self.guard_home),
            "home_dir": str(self.home_dir),
            "runtime_guard_home": str(self.runtime_guard_home),
            "workspace_dir": None if self.workspace_dir is None else str(self.workspace_dir),
            "config_path": str(self.config_path),
            "interpreter_path": str(self.interpreter_path),
            "package_version": self.package_version,
            "packaged_file_paths": [[role, str(path)] for role, path in self.packaged_file_paths],
            "fallback_argv": list(self.fallback_argv),
            "daemon_start_argv": list(self.daemon_start_argv),
            "event_bindings": [dict(binding) for binding in self.event_bindings],
            "workspace_rebinding_allowed": self.workspace_rebinding_allowed,
        }


def manifest_spec(context: HarnessContext) -> CodexHookManifestSpec:
    """The installation the runtime expects, as it builds it from this launch."""

    fields: dict[str, object] = {"launch": _launch_fields(context)}
    answer = _codex("manifest_spec", context, **fields)
    spec = answer.get("spec")
    if not isinstance(spec, dict):
        raise ValueError("Harness adapter answer is malformed")
    return CodexHookManifestSpec(
        guard_home=Path(str(spec["guard_home"])),
        home_dir=Path(str(spec["home_dir"])),
        runtime_guard_home=Path(str(spec["runtime_guard_home"])),
        workspace_dir=None if spec["workspace_dir"] is None else Path(str(spec["workspace_dir"])),
        config_path=Path(str(spec["config_path"])),
        interpreter_path=Path(str(spec["interpreter_path"])),
        package_version=str(spec["package_version"]),
        packaged_file_paths=tuple((str(role), Path(str(path))) for role, path in spec["packaged_file_paths"]),
        fallback_argv=tuple(str(part) for part in spec["fallback_argv"]),
        daemon_start_argv=tuple(str(part) for part in spec["daemon_start_argv"]),
        event_bindings=tuple(dict(binding) for binding in spec["event_bindings"]),
        workspace_rebinding_allowed=not context.workspace_override_explicit,
    )


def unbound_inverse(context: HarnessContext):
    """Capture the intermediate native plan before supplying a test verifier."""
    from codex_plugin_scanner.guard.codex_hook_authority_record import prepare_recovery
    from codex_plugin_scanner.guard.codex_publication_inverse_plan import (
        _prepared_inverse_plan,
        inverse_prepare_context,
    )

    home, arguments = inverse_prepare_context(context)
    return _prepared_inverse_plan(*prepare_recovery("prepare_inverse", home, **arguments))


def bind_inverse(plan, *, expected_runtime, workspace, deadline_monotonic):
    from dataclasses import replace

    from codex_plugin_scanner.guard.codex_hook_file_integrity import hook_validation_deadline
    from codex_plugin_scanner.guard.codex_publication_inverse_plan import _transition_files, native_runtime_wire
    from codex_plugin_scanner.guard.native_transition_files import publication
    from codex_plugin_scanner.guard.runtime_transition import inverse_recovery_budget

    assert plan.native_runtime is None and plan.verification_workspace is None
    with inverse_recovery_budget(deadline_monotonic), hook_validation_deadline(deadline_monotonic):
        plan.compare_before()
        reply = publication(
            "inverse_bind",
            plan.guard_home,
            dependencies=[item.payload() for item in plan.dependencies],
            native_runtime=native_runtime_wire(expected_runtime),
            verification_workspace=str(workspace),
        )
        bound = replace(
            plan,
            dependencies=_transition_files(reply["files"]),
            native_runtime=expected_runtime,
            verification_workspace=workspace,
        )
        bound.compare_before()
        return bound


def unbound_repair(context: HarnessContext):
    """Read the pre-binding protocol for receipt and authorization fixtures."""
    from codex_plugin_scanner.guard.codex_harness_client import _launch_facts, recovery_context
    from codex_plugin_scanner.guard.codex_hook_authority_record import prepare_recovery
    from codex_plugin_scanner.guard.codex_hook_manifest import PreparedCodexHookRepair, transition_file

    plan, operation = prepare_recovery(
        "prepare_repair", context.guard_home, launch=_launch_facts(context), context=recovery_context(context)
    )
    return PreparedCodexHookRepair(
        transition_file(plan["change"]),
        tuple(map(transition_file, plan["files"])),
        Path(plan["guard_home"]),
        Path(plan["config"]),
        operation,
    )
