"""Read grants of the workspace sandbox plan: scripts and data outside the workspace.

Whether a plan's grant fields match the grant the resident decided is native
authority's reading too, through `workspace_grant_script_roots`, and so is which
files outside the workspace the command may read, through `workspace_script_reads`.
What is left here is the comparison.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

PLAN_FIELDS = frozenset(
    {
        "profile_version",
        "backend",
        "backend_executable",
        "workspace",
        "cwd",
        "executable",
        "command",
        "command_sha256",
        "allowed_executables",
        "read_only_roots",
        "exec_roots",
        "write_denials",
        "linked_git",
        "sandbox_path",
        "bootstrap_git",
        "prefix_command",
        "native_suffix",
        "denied_capabilities",
        "grant_identity_hash",
        "capabilities",
    }
)


def read_grants_valid(value: object, command: str, *, workspace: Path, home: Path | None) -> bool:
    """The plan reads no file outside the workspace, or exactly those native authority names.

    Native authority decides which scripts and data files a contained command
    may read, and drew this plan from that decision. The plan is held to the
    whole list, so it can neither add a file nor swap one.
    """
    from ..native_restricted_pytest import restricted_native

    if not isinstance(value, list):
        return False
    if not value:
        return True
    fields: dict[str, object] = {"command_text": command, "workspace": workspace}
    if home is not None:
        fields["home"] = home
    expected = restricted_native("workspace_script_reads", fields, (list, type(None)))
    return type(expected) is list and value == expected


@dataclass(frozen=True)
class ExpectedGrant:
    """The grant the resident decided for the command a plan runs."""

    identity_hash: str
    capabilities: tuple[str, ...]
    state_dir: str | None


def grant_script_roots(plan: Mapping[str, object], expected: ExpectedGrant | None) -> list[object] | None:
    """The plan's script read roots once native authority admits its grant; `None` refuses.

    The resident decided this grant and drew this plan; whether the two agree —
    the profile the plan claims, the identity it carries, that its capabilities
    are a canonical subset of the decided ones, and where the state directory
    sits among the read roots — is that decision read back, not a judgement made
    here a second time.

    An answer that is not a list of roots is no reading at all, so the plan is
    refused rather than run with the roots it asked for.
    """
    from ..native_restricted_pytest import restricted_native
    from .restricted_pytest_model import RestrictedPytestError

    grant = (
        None
        if expected is None
        else {
            "identity_hash": expected.identity_hash,
            "capabilities": list(expected.capabilities),
            "state_dir": expected.state_dir,
        }
    )
    try:
        roots = restricted_native("workspace_grant_script_roots", {"plan": dict(plan), "expected": grant}, list)
    except RestrictedPytestError:
        return None
    return list(roots) if type(roots) is list else None
