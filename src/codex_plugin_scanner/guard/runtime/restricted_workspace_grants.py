"""Transport for the native workspace command, grant and path verifier."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

from ..native_hook_availability import offline_availability

_WORKSPACE = offline_availability()["resident_transport"]["local_cli"]["workspace"]
PLAN_FIELDS = frozenset(_WORKSPACE["fields"])
BACKENDS: dict[str, str] = dict(_WORKSPACE["backends"])


@dataclass(frozen=True)
class ExpectedGrant:
    """The grant the resident decided for the command a plan runs."""

    identity_hash: str
    capabilities: tuple[str, ...]
    state_dir: str | None


def plan_binding(
    plan: dict[str, object],
    command: str,
    publish: bool,
    backend: str | None,
    workspace: Path,
    home: Path | None,
    grant: ExpectedGrant | None,
) -> str | None:
    """Only a scoped reply can authorize the plan. Older replies contain just command text."""
    from ..mdm.runtime_request import runtime_answer

    result = runtime_answer(
        _WORKSPACE["feature"],
        _WORKSPACE["command"],
        {
            "plan": plan,
            "command": command,
            "publish": publish,
            "backend": backend,
            "scope": {
                "workspace": str(workspace.resolve(strict=True)),
                "home": None if home is None else str(home),
                "expected": None if grant is None else asdict(grant),
            },
        },
        output_limit=4096,
        timeout_seconds=2.0,
        allow_bundled_helper=True,
    )
    if not isinstance(result, dict) or set(result) != {"binding"}:
        return None
    verdict = result["binding"]
    return verdict if isinstance(verdict, str) else None
