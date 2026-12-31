"""Bounded native Plugin Kit request transport and public error messages."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ...version import __version__
from ..strict_json_pairs import unique_json_object

PLUGIN_KIT_COMMAND = "plugin-kit"
PLUGIN_KIT_FEATURE = "plugin-kit-v1"
SCANNER_PROJECTION_FEATURE = "plugin-kit-scanner-projection-v1"
AGENT_PLUGINS_SPEC = "agent-plugins-1.0"
AGENT_PLUGINS_SPEC_1_1 = "agent-plugins-1.1"
_TIMEOUT_SECONDS = 120.0
_OUTPUT_LIMIT_BYTES = 16 * 1024 * 1024
_REINSTALL = "pipx install --force hol-guard (or uv tool install --force hol-guard)"
# These three stable wheels are attached to the GitHub release and are not uploaded to PyPI.
_RELEASE_INSTALL = "hol-guard update"
_GITHUB_ONLY_PLATFORMS = {
    ("Darwin", "x86_64"),
    ("Linux", "aarch64"),
    ("Windows", "ARM64"),
}
# A native build exists for each of these. PyPI carries the rest.
_NATIVE_PLATFORMS = _GITHUB_ONLY_PLATFORMS | {
    ("Darwin", "arm64"),
    ("Linux", "x86_64"),
    ("Windows", "AMD64"),
}
_SYSTEM_NAMES = {"Darwin": "macOS"}
_NATIVE_FAILED = "The HOL Guard Plugin Kit did not complete."

_ERRORS = {
    "plugin_kit_root_invalid": "The path is not a readable folder.",
    "plugin_kit_root_unreadable": "The folder could not be read.",
    "plugin_kit_repository_too_large": "The repository has too many files to inspect.",
    "plugin_kit_config_invalid": "[plugin_kit] exclude_paths in .plugin-scanner.toml must be a list of path patterns.",
    "plugin_kit_unknown_runtime": "Unknown runtime. Choose from: "
    + ", ".join(
        (
            "claude-code",
            "codex",
            "gemini-cli",
            "cursor",
            "vscode",
            "opencode",
            "mcp-registry",
            "agent-skills",
            "agent-plugins",
        )
    ),
    "plugin_kit_spec_unsupported": f"Unknown spec. Supported: {AGENT_PLUGINS_SPEC}, {AGENT_PLUGINS_SPEC_1_1}",
    "plugin_kit_runtime_unsupported": (
        "A requested runtime cannot load this plugin. Run check to see what each runtime takes."
    ),
    "plugin_kit_output_not_empty": "The output folder is not empty. Pass --force to write into it.",
    "plugin_kit_output_path_invalid": "The output path is invalid.",
    "plugin_kit_output_path_blocked": "Something other than a folder is in the way of the output path.",
    "plugin_kit_output_exists": "A file the Kit would write already exists.",
    "plugin_kit_output_inside_source": (
        "The output folder is inside a folder the Kit reads the plugin from. Choose one outside it."
    ),
    "plugin_kit_output_unwritable": "The output folder could not be written.",
    "plugin_kit_output_unsafe": (
        "Choose another output folder. It can't be the plugin folder, a folder that holds it, your home folder or /."
    ),
    "plugin_kit_output_not_generated": (
        "The output folder has a file Guard did not write where it would write one."
        " Nothing was changed. Move that file or choose an empty folder."
    ),
    "plugin_kit_package_too_large": "The plugin is too large to package.",
    "plugin_kit_package_path_conflict": "Two different files would be packaged at the same path.",
    "plugin_kit_init_needs_name": "This folder has no plugin yet. Pass --name to scaffold one.",
    "plugin_kit_init_name_invalid": "Use a kebab-case --name of at most 64 characters, such as my-plugin.",
    "plugin_kit_init_folder_not_empty": (
        "init scaffolds a plugin only in a new folder: one holding nothing but a README, a LICENSE or dotfiles."
    ),
    "plugin_kit_init_would_overwrite": "init never overwrites files, and one it would write already exists.",
    "plugin_kit_request_invalid": (
        "The runtime rejected the request. Reinstall hol-guard so the CLI and the runtime match."
    ),
    "plugin_kit_encode_failed": "The runtime could not encode its answer.",
    "plugin_kit_install_spec_invalid": (
        "HOL's install details for this listing failed Guard's checks, so nothing will run. "
        "Follow the listing's install steps instead."
    ),
    "plugin_kit_install_spec_unsupported": "This listing needs a newer hol-guard. Run: hol-guard update",
    "plugin_kit_install_runtime_unknown": "Unknown runtime. Choose from: claude-code, codex, agent-skills",
    "plugin_kit_install_runtime_not_offered": "This listing cannot be installed for a runtime you named.",
    "plugin_kit_install_spec_mismatch": (
        "HOL answered with the install details of a different listing, so nothing will run."
    ),
    "plugin_kit_install_version_unavailable": (
        "HOL does not list that version, and runtime marketplaces install the listed release. "
        "Drop the @version to install what HOL lists."
    ),
    "plugin_kit_install_not_recorded": (
        "Guard has no record of installing this listing for the runtimes named, so it will not remove it. "
        "Use the runtime's own CLI instead."
    ),
    "plugin_kit_install_endpoint_invalid": (
        "HOL_GUARD_PLUGIN_SPEC_URL must be an https URL, or http on localhost or host.docker.internal, "
        "with no credentials, query or fragment."
    ),
    "plugin_kit_install_recorded_elsewhere": (
        "Guard recorded this listing through a different install-spec URL. Set HOL_GUARD_PLUGIN_SPEC_URL "
        "as it was when you installed it, or unset it if you installed from hol.org."
    ),
    "plugin_kit_ledger_invalid": (
        "Guard's install record (plugin-kit/installs.json in the Guard home) could not be read, so nothing will run."
    ),
    "plugin_kit_ledger_unwritable": "Guard could not update its install record in the Guard home.",
    "plugin_kit_guard_home_invalid": "The Guard home must be an absolute path.",
    "plugin_kit_links_slug_invalid": "Use a HOL listing slug such as owner/plugin.",
    "plugin_kit_card_slug_invalid": "Use a HOL listing slug such as owner/plugin.",
}


class PluginKitNativeError(RuntimeError):
    """The native runtime was unavailable, returned no usable response, or
    refused the request; ``code`` is the Kit's error code when it refused."""

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


def _native_install_command(system: str, machine: str) -> str:
    if (system, machine) in _GITHUB_ONLY_PLATFORMS:
        return _RELEASE_INSTALL
    return _REINSTALL


def native_unavailable_message(
    *,
    incompatible: bool = False,
    version: str | None = None,
    system: str | None = None,
    machine: str | None = None,
) -> str:
    """Why the Plugin Kit cannot run here, and the one command that fixes it."""

    version = version or __version__
    system = system or platform.system()
    machine = machine or platform.machine()
    where = f"{_SYSTEM_NAMES.get(system, system)} {machine}"
    if incompatible:
        return (
            f"HOL Guard found a native runtime for {where}, but it does not match this install. "
            f"Update it: {_native_install_command(system, machine)}"
        )
    if (system, machine) not in _NATIVE_PLATFORMS:
        return (
            f"The Plugin Kit needs HOL Guard's native runtime, which is not built for {where}. "
            "It is built for macOS, Linux and Windows on x86_64 and arm64."
        )
    if re.search(r"(a|b|rc|dev)\d*$", version):
        return (
            f"HOL Guard {version} is a pre-release, and pre-releases on PyPI do not include the native "
            f"runtime the Plugin Kit needs. Install the latest release: {_native_install_command(system, machine)}"
        )
    if (system, machine) in _GITHUB_ONLY_PLATFORMS:
        return (
            f"The Plugin Kit needs HOL Guard's native runtime, and this install has none for {where}. "
            f"PyPI does not publish that build. Install it from the release: {_RELEASE_INSTALL}"
        )
    return (
        f"The Plugin Kit needs HOL Guard's native runtime, and this install has none for {where}. "
        f"Reinstall to get it: {_REINSTALL}"
    )


class ScannerConformanceRequest(dict[str, object]):
    """The selected plugin-kit peer may produce a bounded scanner projection."""

    package_index: int
    projection_selected: bool
    projection_digest: str | None

    def __init__(self, root: Path, spec: str, package_index: int) -> None:
        super().__init__(command="conformance", root=str(root), spec=spec)
        self.package_index = package_index
        self.projection_selected = False
        self.projection_digest = None


def _native_request(request: Mapping[str, object]) -> dict[str, Any]:
    """Run one ``plugin-kit`` request and return its ``{ok, result|error}`` reply."""

    from ..codex_hook_launch_runtime import run_isolated_hook_process
    from ..native_runtime import native_runtime_status

    status = native_runtime_status()
    if not status.available or status.identity is None:
        raise PluginKitNativeError(native_unavailable_message())
    if not status.compatible or status.capabilities is None or PLUGIN_KIT_FEATURE not in status.capabilities.features:
        raise PluginKitNativeError(native_unavailable_message(incompatible=True))
    runtime = status.identity.path
    wire = dict(request)
    if isinstance(request, ScannerConformanceRequest) and SCANNER_PROJECTION_FEATURE in status.capabilities.features:
        request.projection_selected = True
        wire["scanner_package_index"] = request.package_index
    input_text = json.dumps(wire, sort_keys=True, separators=(",", ":"))
    if isinstance(request, ScannerConformanceRequest) and request.projection_selected:
        request.projection_digest = hashlib.sha256(input_text.encode("ascii")).hexdigest()
    completed = run_isolated_hook_process(
        (str(runtime), PLUGIN_KIT_COMMAND, "--stdin"),
        input_text=input_text,
        cwd=runtime.parent,
        environment=dict(os.environ),
        timeout_seconds=_TIMEOUT_SECONDS,
        output_limit=_OUTPUT_LIMIT_BYTES,
    )
    if (
        completed.returncode != 0
        or completed.timed_out
        or completed.output_limit_exceeded
        or completed.containment_failed
    ):
        raise PluginKitNativeError(_NATIVE_FAILED)
    try:
        if isinstance(request, ScannerConformanceRequest) and request.projection_selected:
            response = json.loads(completed.stdout, object_pairs_hook=unique_json_object)
        else:
            response = json.loads(completed.stdout)
    except (ValueError, RecursionError) as error:
        raise PluginKitNativeError(_NATIVE_FAILED) from error
    if not isinstance(response, dict) or not isinstance(response.get("ok"), bool):
        raise PluginKitNativeError(_NATIVE_FAILED)
    return response
