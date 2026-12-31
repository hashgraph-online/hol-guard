"""The local CLI grant a contained workspace run is widened by.

The sink never trusts a grant it was handed. It asks this device's store when
it prepares the plan, admits only a plan widened by exactly that grant, and
asks again after the second receipt: a blocked CLI stops the run, and a grant
that changed in between, in any field, stops it too. Without a store, without
a bound resident answer, or when the store cannot be read, no grant is decided
and the run keeps the base sandbox, which is the narrowest one: a grant only
ever widens it. A grant that was decided and then cannot be confirmed again
stops the run.
"""

from __future__ import annotations

import os
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .. import store_storage_gate
from ..models import GuardAction
from ..native_context import ensure_resident_prerequisite
from ..native_execution import _resident_request
from ..native_guard_store import _raise_for_code
from ..native_hook_availability import offline_availability
from ..native_stdio import DriverUnavailableError, resident_exchange
from ..sqlite_tuning import sqlite_connect_timeout_seconds, sqlite_operation_deadline_monotonic
from .contained_denial_note import denial_answer, denial_note
from .restricted_pytest_model import PYTEST_INVALID_COMMAND_REASON_CODE, RestrictedPytestError
from .restricted_workspace_grants import ExpectedGrant

if TYPE_CHECKING:
    from ..store import GuardStore

_WIRE = offline_availability()["resident_transport"]["local_cli"]
GRANT_CHANGED: str = _WIRE["failures"]["changed"]
GRANT_BLOCKED: str = _WIRE["failures"]["blocked"]
# What a store that cannot answer raises: a store failure, a resident that is
# out of reach, or an expired operation deadline.
_STORE_UNANSWERED = (sqlite3.Error, ValueError, RuntimeError, OSError, TimeoutError)
_STORE: ContextVar[GuardStore | None] = ContextVar("restricted_workspace_grant_store", default=None)


_HARNESS: ContextVar[str | None] = ContextVar("restricted_workspace_harness", default=None)


@contextmanager
def grant_store(store: GuardStore, harness: str | None = None) -> Iterator[None]:
    """Let contained runs inside this block look grants up in `store`, for `harness`."""
    token = _STORE.set(store)
    harness_token = _HARNESS.set(harness)
    try:
        yield
    finally:
        _HARNESS.reset(harness_token)
        _STORE.reset(token)


def contained_harness() -> str | None:
    """The harness this run was started for, which names its sandbox switch."""
    return _HARNESS.get()


def contained_guard_home() -> Path | None:
    """The Guard home of the store this run is inside, which no contained run may read or write."""
    guard_home = getattr(_STORE.get(), "guard_home", None)
    return None if guard_home is None else Path(guard_home).resolve()


class GrantVerificationError(RuntimeError):
    """The resident answered but the launcher could not authenticate the reply."""


@dataclass(frozen=True, slots=True)
class ContainedGrant:
    """The allowed grant a sandbox-bound command runs widened by."""

    cli_id: str
    identity_hash: str
    name: str
    capabilities: tuple[str, ...]

    def prepare_input(self) -> dict[str, object]:
        """The ``grant`` field of ``prepare_workspace_contained``."""
        return {"identity_hash": self.identity_hash, "name": self.name, "capabilities": list(self.capabilities)}


_OBSERVATION = {
    "feature": "workspace-grant-observation-v1",
    "command": ["workspace-grant-observation", "--stdio"],
    "max_frame": 2 * 1024 * 1024,
    "reply_limit": 2 * 1024 * 1024,
    "request": "send",
    "result": "result",
}
ALLOW_CONTAINED_WITH_GRANT: str = _WIRE["contained"]


def local_cli_contained_grant(
    store: GuardStore,
    *,
    command: str,
    cwd: Path,
    home_dir: Path | None,
    current_action: GuardAction,
    reason_code: str | None,
    grant_allowed: bool = True,
    path: str | None = None,
) -> tuple[str, ContainedGrant | None, Mapping[str, str] | None] | None:
    deadline = time.monotonic() + 10.0
    if (limit := sqlite_operation_deadline_monotonic()) is not None:
        deadline = min(deadline, limit)
        if deadline <= time.monotonic():
            raise TimeoutError("Guard storage operation deadline expired.")
    if not ensure_resident_prerequisite(store.guard_home):
        return None
    env = dict(os.environ)
    if path is not None:
        env["PATH"] = path
    facts: dict[str, object] = {
        "store_path": str(store.path),
        "guard_home": str(store.guard_home),
        "source": store.guard_source,
        "busy_timeout_ms": max(1, int(sqlite_connect_timeout_seconds() * 1000)),
        "command": command,
        "cwd": str(cwd),
        "home_dir": None if home_dir is None else str(home_dir),
        "user_home": str(Path.home()),
        "env": env,
        "current_reason_code": reason_code,
        "current_action": current_action,
        "grant_allowed": grant_allowed,
    }
    with store_storage_gate.hold_storage_gate(store.guard_home, exclusive=False):
        try:
            verdict = resident_exchange(_OBSERVATION, facts, store.guard_home, deadline, _resident_request)
        except DriverUnavailableError:
            raise
        except (RuntimeError, OSError, ValueError) as error:
            raise GrantVerificationError from error
        finally:
            store._repair_store_permissions()
    if verdict is None or verdict.get("unbound") is True:
        return None
    if "store_error" in verdict:
        _raise_store_failure(store, verdict["store_error"])
    fields = verdict["grant"]
    grant = (
        None
        if fields is None
        else ContainedGrant(fields["cli_id"], fields["identity_hash"], fields["name"], tuple(fields["capabilities"]))
    )
    return verdict["action"], grant, verdict["route"]


def _raise_store_failure(store: GuardStore, code: str) -> None:
    """Raise the store failure as a store call would, recovering the store first."""

    try:
        _raise_for_code(code, None)
    except sqlite3.DatabaseError as failure:
        # The step already ran against the failed store: recover it for the
        # next call, then surface this failure.
        try:
            store._recover_fatal_sqlite_store(failure)
        except Exception as recovery_error:
            raise recovery_error from failure
        raise


def decided_grant(command: str, *, workspace: Path, home: Path) -> ContainedGrant | None:
    """The grant the store decides for a sandbox-required `command` now."""
    store = _STORE.get()
    if store is None:
        return None

    try:
        decision = local_cli_contained_grant(
            store,
            command=command,
            cwd=workspace,
            home_dir=home,
            current_action=_WIRE["route"]["minimum_action"],
            reason_code=_WIRE["route"]["reason_code"],
        )
    except DriverUnavailableError as error:
        raise RestrictedPytestError(
            "contained_test_authorization_failed", "Guard could not check the local CLI policy."
        ) from error
    except GrantVerificationError as error:
        raise RestrictedPytestError(PYTEST_INVALID_COMMAND_REASON_CODE, GRANT_CHANGED) from error
    except _STORE_UNANSWERED:
        return None
    if decision is None:
        return None
    # The route this lookup's caller is already inside; only the grant is read here.
    action, grant, _route = decision
    if action == _WIRE["blocked"]:
        raise RestrictedPytestError("contained_test_authorization_failed", GRANT_BLOCKED)
    return grant if action == ALLOW_CONTAINED_WITH_GRANT else None


def granted_denial_note(grant: ContainedGrant | None) -> Callable[[Iterable[bytes]], str | None]:
    """The denial note, which also remembers a granted run's blocked loopback connection.

    The remembered cause lets Protect suggest local network access. It changes
    no grant and turns nothing on: only an admin preview and apply does that.
    """

    store = _STORE.get()
    if grant is None or store is None:
        return denial_note

    def note(outputs: Iterable[bytes]) -> str | None:
        chosen, loopback = denial_answer(outputs)
        if chosen is not None and loopback:
            # Best effort: the run's own result never depends on this write.
            with suppress(*_STORE_UNANSWERED):
                observation = _grant_plan("loopback_denial", grant=asdict(grant))
                if isinstance(cause := observation.get("cause"), str):
                    store.note_local_cli_capability_cause(
                        cli_id=grant.cli_id, identity_hash=grant.identity_hash, cause=cause
                    )
        return chosen

    return note


def _grant_plan(operation: str, **fields: object) -> dict[str, object]:
    from ..mdm.runtime_request import runtime_answer

    result = runtime_answer(
        _WIRE["reply_feature"],
        _WIRE["plan_command"],
        {"operation": operation, **fields},
        output_limit=64 * 1024,
        timeout_seconds=2.0,
        allow_bundled_helper=True,
    )
    if result is None:
        raise RestrictedPytestError(PYTEST_INVALID_COMMAND_REASON_CODE, GRANT_CHANGED)
    return result


def expected_grant(grant: ContainedGrant, home: Path) -> ExpectedGrant:
    """Bind the native plan to the grant returned by the store."""
    result = _grant_plan("expected", first=asdict(grant), home=str(home.absolute()))
    state = result.get("state_dir")
    if (
        set(result) != {"identity_hash", "capabilities", "state_dir"}
        or result["identity_hash"] != grant.identity_hash
        or result["capabilities"] != list(grant.capabilities)
        or (state is not None and not isinstance(state, str))
    ):
        raise RestrictedPytestError(PYTEST_INVALID_COMMAND_REASON_CODE, GRANT_CHANGED)
    return ExpectedGrant(grant.identity_hash, grant.capabilities, state)


def require_unchanged(
    first: ContainedGrant | None,
    command: str,
    *,
    workspace: Path,
    home: Path,
    expected: ExpectedGrant | None = None,
    effective_capabilities: object = None,
) -> Path | None:
    """Ask the store again after the second receipt and bind every grant field."""
    try:
        now = decided_grant(command, workspace=workspace, home=home)
    except RestrictedPytestError:
        raise RestrictedPytestError(PYTEST_INVALID_COMMAND_REASON_CODE, GRANT_CHANGED) from None
    if first is None and now is None:
        return None
    result = _grant_plan(
        "recheck",
        effective_capabilities=effective_capabilities,
        home=str(home.absolute()),
        state_dir=None if expected is None else expected.state_dir,
        first=None if first is None else asdict(first),
        now=None if now is None else asdict(now),
    )
    if result.get("unchanged") is not True:
        raise RestrictedPytestError(PYTEST_INVALID_COMMAND_REASON_CODE, GRANT_CHANGED)
    if result.get("link_state") is True and expected is not None and expected.state_dir is not None:
        return Path(expected.state_dir)
    return None


def link_state_dir(private_home: Path, state: Path | None) -> None:
    """Recheck the file type immediately before creating the native plan's link."""
    if state is not None and not state.is_symlink() and state.is_dir():
        (private_home / state.name).symlink_to(state, target_is_directory=True)
