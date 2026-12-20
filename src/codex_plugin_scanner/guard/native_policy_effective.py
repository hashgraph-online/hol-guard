"""Thin client for the native effective-policy composer.

Rust derives the effective policy from loaded Guard configuration fields,
folds per-harness posture floors into it, and composes several configs by the
lattice maximum. This module only extracts the plain configuration fields,
spawns the composer, and fails closed when it is unavailable. It never
recalculates a value.
"""

from __future__ import annotations

import copy
import json
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from .native_policy_snapshot_constants import NativePolicySnapshotError
from .native_policy_snapshot_harness_postures import HARNESS_POSTURES_BINDING_KEY

if TYPE_CHECKING:
    from pathlib import Path

    from .config import GuardConfig
    from .native_runtime_values import NativeRuntimeIdentity

POLICY_EFFECTIVE_COMMAND = "policy-effective"
POLICY_EFFECTIVE_FEATURE = "native-policy-effective-v1"
POLICY_PUBLISH_FEATURE = "native-policy-effective-publish-v1"
POLICY_WORKSPACE_PUBLICATION_FEATURE = "native-policy-workspace-publication-v1"
POLICY_WORKSPACE_MCP_PUBLICATION_FEATURE = "native-policy-workspace-mcp-publication-v1"
POLICY_EFFECTIVE_RESIDENT_FEATURE = "policy-effective-resident-v1"
POLICY_WORKSPACE_PUBLICATION_RESIDENT_FEATURE = "policy-workspace-publication-resident-v1"
POLICY_EFFECTIVE_SCHEMA = "guard-effective-policy.v1"
POLICY_EFFECTIVE_TIMEOUT_SECONDS = 10.0
_UNAVAILABLE = "native_policy_effective_unavailable"
_INVALID = "native_policy_effective_invalid"
# A publication adds up to six bound harness views of at most 256 KiB each to
# a composed policy that alone may fill the default reply cap.
_PUBLISH_VIEW_BYTES = 2 * 1024 * 1024
# The native request allows 4 MiB of configs and two resident replies of
# observed choices. Optional views must never crowd out the policy itself.
_CONFIG_BUDGET_BYTES = 4 * 1024 * 1024
# The composer is a pure function of one binary and its request. An unchanged
# request against that same digest must not respawn the runtime.
_MEMO_LIMIT = 32
_MEMO: OrderedDict[tuple[str, str, str], dict[str, Any]] = OrderedDict()
_MEMO_LOCK = threading.Lock()
_CONFIG_FIELDS = (
    "mode",
    "protection_posture",
    "protection_posture_explicit",
    "managed_locked_settings",
    "security_level",
    "default_action",
    "unknown_publisher_action",
    "changed_hash_action",
    "new_network_domain_action",
    "subprocess_action",
    "sandbox_analysis",
    "receipt_redaction_level",
    "blocked_request_mode",
    "managed_policy_hash",
    "managed_policy_status",
    "risk_actions",
    "harness_risk_actions",
    "harness_actions",
    "publisher_actions",
    "artifact_actions",
    "mcp_tool_actions",
    "mcp_provider_actions",
    "mcp_provider_catalog_hash",
    HARNESS_POSTURES_BINDING_KEY,
)


def _config_fields(config: GuardConfig | Mapping[str, object]) -> dict[str, object]:
    """Plain field values, exactly as present on the config (absent stays absent)."""

    if isinstance(config, Mapping):
        return {name: config[name] for name in _CONFIG_FIELDS if name in config}
    return {name: getattr(config, name) for name in _CONFIG_FIELDS if hasattr(config, name)}


def _runtime_identity(deadline_monotonic: float, feature: str) -> NativeRuntimeIdentity:
    from .native_runtime import native_runtime_status

    status = native_runtime_status(deadline_monotonic=deadline_monotonic)
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or POLICY_EFFECTIVE_FEATURE not in status.capabilities.features
        or feature not in status.capabilities.features
    ):
        raise NativePolicySnapshotError(_UNAVAILABLE)
    return status.identity


def _call(
    op: str,
    configs: Iterable[GuardConfig | Mapping[str, object]],
    *,
    guard_config: bool,
    observed: Mapping[str, object] | None = None,
    deadline_monotonic: float | None = None,
    guard_home: Path | None = None,
    publication_settings: bool = False,
    workspace_publication: dict[str, object] | None = None,
    identity: NativeRuntimeIdentity | None = None,
) -> dict[str, Any]:
    from .native_resident_command import resident_command_answer
    from .native_runtime import _MAX_RESPONSE_BYTES, _run_native_process

    configs = tuple(configs)
    fields = [_config_fields(config) for config in configs]
    if publication_settings:
        from .harness_posture import watch_deadline_input
        from .native_policy_snapshot_direct_lane_structured import structured_output_view

        for config, packed in zip(configs, fields, strict=True):
            try:
                watch = watch_deadline_input(cast("GuardConfig", config))
                _ = json.dumps(watch, allow_nan=False)
            except (OSError, RuntimeError, TypeError, ValueError):
                watch = None
            packed["publication_settings"] = {
                "structured_output": structured_output_view(config),
                "watch": watch,
            }
    request: dict[str, object] = {
        "schema": POLICY_EFFECTIVE_SCHEMA,
        "op": op,
        "guard_config": guard_config,
        "configs": fields,
    }
    if observed is not None:
        request["observed"] = dict(observed)
    if workspace_publication is not None:
        request["workspace_publication"] = workspace_publication
    try:
        text = json.dumps(request, separators=(",", ":"), default=_json_default)
        if (
            publication_settings
            and len(text) > _CONFIG_BUDGET_BYTES
            and (
                observed is None
                or len(text) > _CONFIG_BUDGET_BYTES + 2 * _MAX_RESPONSE_BYTES
                or len(json.dumps(fields, separators=(",", ":"), default=_json_default)) > _CONFIG_BUDGET_BYTES
            )
        ):
            for packed in fields:
                packed.pop("publication_settings", None)
            text = json.dumps(request, separators=(",", ":"), default=_json_default)
    except (TypeError, ValueError) as error:
        raise NativePolicySnapshotError("native_policy_snapshot_policy_invalid") from error
    deadline = time.monotonic() + POLICY_EFFECTIVE_TIMEOUT_SECONDS
    if deadline_monotonic is not None:
        deadline = min(deadline, deadline_monotonic)
    if deadline - time.monotonic() <= 0:
        # An expired caller budget must neither probe nor spawn.
        raise NativePolicySnapshotError(_UNAVAILABLE)
    if identity is None:
        identity = _runtime_identity(deadline, POLICY_PUBLISH_FEATURE if op == "publish" else POLICY_EFFECTIVE_FEATURE)
    path = identity.path
    # The path stays the same when a runtime is replaced in place. The digest
    # is what says the derivation tables changed.
    memo_key = (str(path), identity.sha256, text)
    if workspace_publication is None:
        with _MEMO_LOCK:
            cached = _MEMO.get(memo_key)
            if cached is not None:
                _MEMO.move_to_end(memo_key)
                return copy.deepcopy(cached)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NativePolicySnapshotError(_UNAVAILABLE)
    # The resident gives the same answer without a process spawn.
    response: object = None
    if guard_home is not None:
        response = resident_command_answer(
            operation="policy_effective",
            feature=POLICY_EFFECTIVE_RESIDENT_FEATURE
            if workspace_publication is None
            else POLICY_WORKSPACE_PUBLICATION_RESIDENT_FEATURE,
            executable=path,
            runtime_sha256=identity.sha256,
            guard_home=guard_home,
            request=json.loads(text),
            deadline_monotonic=deadline,
            valid_success=lambda reply: _has_policy_fields(reply, publish=op == "publish"),
        )
    if response is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise NativePolicySnapshotError(_UNAVAILABLE)
        output = _run_native_process(
            path,
            (POLICY_EFFECTIVE_COMMAND, "--stdin"),
            input_text=text,
            timeout_seconds=remaining,
            output_limit=_MAX_RESPONSE_BYTES + (_PUBLISH_VIEW_BYTES if op == "publish" else 0),
        )
        if output is None:
            raise NativePolicySnapshotError(_UNAVAILABLE)
        try:
            response = json.loads(output)
        except ValueError as error:
            raise NativePolicySnapshotError(_INVALID) from error
    if not isinstance(response, dict):
        raise NativePolicySnapshotError(_INVALID)
    if response.get("ok") is not True:
        reason = response.get("error")
        raise NativePolicySnapshotError(reason if isinstance(reason, str) and reason else _INVALID)
    if not _has_policy_fields(response, publish=op == "publish"):
        raise NativePolicySnapshotError(_INVALID)
    if workspace_publication is None:
        with _MEMO_LOCK:
            _MEMO[memo_key] = copy.deepcopy(response)
            while len(_MEMO) > _MEMO_LIMIT:
                _MEMO.popitem(last=False)
    return cast("dict[str, Any]", response)


def _has_policy_fields(response: Mapping[str, object], *, publish: bool) -> bool:
    return isinstance(response.get("policy"), dict) and (not publish or _publication_views(response.get("views")))


def _publication_views(views: object) -> bool:
    if not isinstance(views, dict):
        return False
    mode = views.get("blocked_request_mode")
    harnesses = views.get("mcp_relay_harnesses")
    return (mode is None or isinstance(mode, str)) and (
        isinstance(harnesses, dict) and all(isinstance(view, dict) for view in harnesses.values())
    )


def _json_default(value: object) -> object:
    if isinstance(value, (set, frozenset, tuple)):
        return sorted(value, key=str) if not isinstance(value, tuple) else list(value)
    raise TypeError("unsupported configuration value")


def effective_native_policy_v3(
    config: GuardConfig | Mapping[str, object],
    *,
    deadline_monotonic: float | None = None,
    guard_home: Path | None = None,
) -> dict[str, object]:
    """Bounded effective policy consumed by native hook decisions.

    ``guard_home`` only selects which idle resident may answer; the answer is
    the command's own, and the command stays the fallback.
    """

    return cast(
        "dict[str, object]",
        _call(
            "effective",
            (config,),
            guard_config=not isinstance(config, Mapping),
            deadline_monotonic=deadline_monotonic,
            guard_home=guard_home,
        )["policy"],
    )


def compose_effective_native_policies(
    configs: tuple[GuardConfig | Mapping[str, object], ...],
    *,
    observed: Mapping[str, object] | None = None,
    deadline_monotonic: float | None = None,
) -> dict[str, object]:
    """Compile home, workspace and managed configs into one native policy.

    The result carries the derived ``mode`` and the strictest per-harness
    postures beside the snapshot fields; neither reaches the Rust digest.
    ``observed`` carries the operator's stored MCP choices, which the composer
    lays over the configured policy without loosening a configured restriction.
    """

    if not configs:
        raise NativePolicySnapshotError("native_policy_snapshot_policy_invalid")
    mappings = sum(isinstance(config, Mapping) for config in configs)
    if 0 < mappings < len(configs):
        # One request-wide derivation mode: a mixed tuple would silently drop
        # the loaded configs' risk floors, so refuse it.
        raise NativePolicySnapshotError("native_policy_snapshot_policy_invalid")
    return cast(
        "dict[str, object]",
        _call(
            "compose",
            configs,
            guard_config=mappings == 0,
            observed=observed,
            deadline_monotonic=deadline_monotonic,
        )["policy"],
    )


def compose_native_publication(
    configs: tuple[GuardConfig, ...],
    *,
    observed: Mapping[str, object] | None = None,
    deadline_monotonic: float | None = None,
    guard_home: Path | None = None,
) -> tuple[dict[str, object], str | None, dict[str, object]]:
    """Compose loaded configs and derive the direct-lane views beside them.

    Returns the composed policy, the blocked-request mode every config agrees
    on, and the MCP relay harness views every config agrees on. Rust derives
    all three from the same request.
    """

    policy, blocked_mode, harnesses, _settings = _compose_publication(
        configs,
        observed=observed,
        deadline_monotonic=deadline_monotonic,
        guard_home=guard_home,
        publication_settings=False,
    )
    return policy, blocked_mode, harnesses


@dataclass(frozen=True, slots=True)
class PublicationSettings:
    structured_output: dict[str, object] | None
    watch_ends: tuple[int | None, dict[str, int]] | None
    config_digest: str | None = None


def compose_native_workspace_publication(
    guard_home: Path,
    workspaces: tuple[Path, ...],
    *,
    observed: Mapping[str, object] | None,
) -> tuple[dict[str, object], str | None, dict[str, object], PublicationSettings] | None:
    deadline = time.monotonic() + POLICY_EFFECTIVE_TIMEOUT_SECONDS
    feature = POLICY_WORKSPACE_MCP_PUBLICATION_FEATURE if observed is None else POLICY_WORKSPACE_PUBLICATION_FEATURE
    try:
        identity = _runtime_identity(deadline, feature)
    except NativePolicySnapshotError:
        return None
    home = guard_home.absolute()
    source: dict[str, object] = {"guard_home": str(home), "workspaces": [str(path) for path in workspaces]}
    if observed is None:
        source["read_mcp_store"] = True
    try:
        response = _call(
            "publish",
            (),
            guard_config=True,
            observed=observed,
            deadline_monotonic=deadline,
            guard_home=home,
            workspace_publication=source,
            identity=identity,
        )
    except NativePolicySnapshotError as error:
        # Let the store's usual owner create or migrate an older schema.
        if observed is None and str(error) == "native_policy_snapshot_mcp_store_schema_required":
            return None
        raise
    policy, blocked_mode, harnesses, settings = _decode_publication(response)
    if settings is None:
        raise NativePolicySnapshotError(_INVALID)
    return policy, blocked_mode, harnesses, settings


def compose_native_publication_with_settings(
    configs: tuple[GuardConfig, ...],
    *,
    observed: Mapping[str, object] | None = None,
    guard_home: Path | None = None,
) -> tuple[dict[str, object], str | None, dict[str, object], PublicationSettings]:
    policy, blocked_mode, harnesses, settings = _compose_publication(
        configs,
        observed=observed,
        deadline_monotonic=None,
        guard_home=guard_home,
        publication_settings=True,
    )
    if settings is None:
        from .config_file_io import ConfigFileTrustError
        from .harness_posture import compose_watch_revert_deadlines
        from .native_policy_snapshot_direct_lane_structured import uniform_structured_output_view

        # Older native composers do not return publication settings.
        structured_output = uniform_structured_output_view(configs)
        watch_ends = None
        with suppress(ConfigFileTrustError, OSError, RuntimeError, ValueError):
            watch_ends = compose_watch_revert_deadlines(configs)
        settings = PublicationSettings(structured_output, watch_ends)
    return policy, blocked_mode, harnesses, settings


def _compose_publication(
    configs: tuple[GuardConfig, ...],
    *,
    observed: Mapping[str, object] | None,
    deadline_monotonic: float | None,
    guard_home: Path | None,
    publication_settings: bool,
) -> tuple[dict[str, object], str | None, dict[str, object], PublicationSettings | None]:
    if not configs or any(isinstance(config, Mapping) for config in configs):
        raise NativePolicySnapshotError("native_policy_snapshot_policy_invalid")
    response = _call(
        "publish",
        configs,
        guard_config=True,
        observed=observed,
        deadline_monotonic=deadline_monotonic,
        guard_home=guard_home,
        publication_settings=publication_settings,
    )
    return _decode_publication(response)


def _decode_publication(
    response: Mapping[str, Any],
) -> tuple[dict[str, object], str | None, dict[str, object], PublicationSettings | None]:
    views = response["views"]
    digest = response.get("config_digest")
    if digest is not None and (
        not isinstance(digest, str) or len(digest) != 64 or not all(digit in "0123456789abcdef" for digit in digest)
    ):
        raise NativePolicySnapshotError(_INVALID)
    return (
        cast("dict[str, object]", response["policy"]),
        cast("str | None", views.get("blocked_request_mode")),
        cast("dict[str, object]", views["mcp_relay_harnesses"]),
        _publication_settings(views["publication_settings"], digest) if "publication_settings" in views else None,
    )


def _publication_settings(value: object, config_digest: str | None) -> PublicationSettings:
    if not isinstance(value, dict) or set(value) != {"structured_output", "watch_ends"}:
        raise NativePolicySnapshotError(_INVALID)
    structured = value["structured_output"]
    if structured is not None and not isinstance(structured, dict):
        raise NativePolicySnapshotError(_INVALID)
    watch = value["watch_ends"]
    if watch is None:
        return PublicationSettings(structured, None, config_digest)
    if not isinstance(watch, dict) or set(watch) != {"protection_posture", "harnesses"}:
        raise NativePolicySnapshotError(_INVALID)
    posture = watch["protection_posture"]
    harnesses = watch["harnesses"]
    if not (posture is None or type(posture) is int) or not isinstance(harnesses, dict):
        raise NativePolicySnapshotError(_INVALID)
    if not all(isinstance(harness, str) and type(end) is int for harness, end in harnesses.items()):
        raise NativePolicySnapshotError(_INVALID)
    return PublicationSettings(structured, (posture, harnesses), config_digest)
