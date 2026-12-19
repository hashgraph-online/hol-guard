"""Publisher input observation and off-path policy compilation."""

from __future__ import annotations

import sqlite3
import stat
from pathlib import Path
from threading import Condition
from typing import TYPE_CHECKING, cast

from .native_business_source_store import ANCHOR_FILE_NAME, SOURCE_FILE_NAME
from .native_command_control_authority import AUTHORITY_FILE_NAME
from .native_command_control_binding import read_native_command_control_binding
from .native_guard_config import WORKSPACE_CONFIG_FILENAMES
from .native_policy_effective import compose_native_publication_with_settings, compose_native_workspace_publication
from .native_policy_snapshot_codec import _digest_v3
from .native_policy_snapshot_constants import (
    NATIVE_POLICY_VERIFIER_KEY_NAME,
    NATIVE_RUNTIME_STATE_DIRECTORY,
    NativePolicySnapshotError,
)
from .native_policy_snapshot_direct_lane import NativePolicySnapshotDirectLaneAck

RESIDENT_SCOPE_PREFIX = "resident-v3-"
# Stands in for the mtime and size of a scope that belongs to another runtime.
FOREIGN_SCOPE_METADATA = -1

if TYPE_CHECKING:
    from .native_policy_effective import PublicationSettings
    from .runtime.extension_control_runtime import ExtensionControlRuntime
    from .store import GuardStore


class NativePolicySnapshotPublisherInputs(NativePolicySnapshotDirectLaneAck):
    """Mixin containing filesystem observation outside synchronous hooks."""

    store: GuardStore  # pyright: ignore[reportUninitializedInstanceVariable]
    _command_control_runtime: ExtensionControlRuntime | None = None
    _observe_extension_refresh: bool = False
    guard_home: Path  # pyright: ignore[reportUninitializedInstanceVariable]
    _condition: Condition  # pyright: ignore[reportUninitializedInstanceVariable]
    _workspace_paths: set[Path]  # pyright: ignore[reportUninitializedInstanceVariable]
    _pending_workspace_paths: set[Path]  # pyright: ignore[reportUninitializedInstanceVariable]
    _deferred_workspace_paths: set[Path]  # pyright: ignore[reportUninitializedInstanceVariable]
    _deferred_workspace_readiness: dict[Path, object]  # pyright: ignore[reportUninitializedInstanceVariable]
    _published_policy_fingerprint: tuple[str, str, str] | None  # pyright: ignore[reportUninitializedInstanceVariable]
    _observed_policy_fingerprint: tuple[str, str, str] | None  # pyright: ignore[reportUninitializedInstanceVariable]
    # The blocked-request mode every config of the last compile agreed on.
    _compiled_blocked_request_mode: str | None = None
    # The managed-policy view every config of the last compile agreed on.
    _compiled_structured_output_view: dict[str, object] | None = None
    # The MCP relay harness views every config of the last compile agreed on.
    _compiled_mcp_relay_harnesses: dict[str, object] | None = None
    # Watch revert deadlines across home and selected workspaces;
    # ``None`` when they could not be resolved.
    _compiled_watch_ends: tuple[int | None, dict[str, int]] | None = None

    def _current_policy_input_stats(
        self,
    ) -> tuple[tuple[str, tuple[int, int, int, int] | None], ...]:
        """Stat policy inputs without sampling the resident generation fence."""

        values: list[tuple[str, tuple[int, int, int, int] | None]] = []
        # The database and both journal modes are watched for cross-process
        # changes. WAL-only writes are included because they can contain an
        # effective policy mutation before checkpointing.
        paths = (
            self.guard_home / "config.toml",
            self.guard_home / "guard.db",
            self.guard_home / "guard.db-wal",
            self.guard_home / "guard.db-shm",
            self.guard_home / "guard.db-journal",
            self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY / NATIVE_POLICY_VERIFIER_KEY_NAME,
            self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY / AUTHORITY_FILE_NAME,
            self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY / SOURCE_FILE_NAME,
            self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY / ANCHOR_FILE_NAME,
            *self._external_policy_paths(),
            *self._workspace_policy_paths(),
        )
        # SQLite moves the database's ctime when the last mmap connection
        # closes, without a write. Database changes are only a republish hint
        # (the periodic reconcile compares the compiled policy), so ctime is
        # left out for them; a real write still moves mtime or size.
        database_paths = {
            str(self.guard_home / name) for name in ("guard.db", "guard.db-wal", "guard.db-shm", "guard.db-journal")
        }
        seen_paths: set[str] = set()
        for path in paths:
            path_key = str(path)
            if path_key in seen_paths:
                continue
            seen_paths.add(path_key)
            try:
                metadata = path.stat()
            except OSError:
                values.append((path_key, None))
            else:
                values.append(
                    (
                        path_key,
                        (
                            metadata.st_mtime_ns,
                            metadata.st_size,
                            metadata.st_ino,
                            0 if path_key in database_paths else metadata.st_ctime_ns,
                        ),
                    )
                )
        return tuple(values)

    def _current_input_fingerprint(
        self,
    ) -> tuple[tuple[tuple[str, tuple[int, int, int, int] | None], ...], tuple[tuple[str, int, int], ...]]:
        return self._current_policy_input_stats(), self._current_resident_fingerprint()

    def _live_resident_scope(self) -> str | None:
        """The resident scope of the runtime this publisher pushes to.

        The resident names its state directory after the first 16 hex digits
        of its executable digest, and every snapshot is bound to that digest.
        ``None`` until a runtime status has been observed.
        """

        identity = getattr(getattr(self, "_last_runtime_status", None), "identity", None)
        digest = getattr(identity, "sha256", None)
        if not isinstance(digest, str) or len(digest) != 64:
            return None
        return f"{RESIDENT_SCOPE_PREFIX}{digest[:16]}"

    def _current_resident_fingerprint(self) -> tuple[tuple[str, int, int], ...]:
        """Observe resident generation metadata without policy/config reads.

        Another runtime's scope (a Desktop bundle beside the PyPI wheel, or a
        runtime left behind by an upgrade) is recorded by name only. Its
        residents cannot answer for a snapshot bound to this runtime, so their
        restarts and hook traffic must not withdraw this ACK, and their
        generation numbers must not outrank the resident that acknowledged.
        """

        live_scope = self._live_resident_scope()
        resident_values: list[tuple[str, int, int]] = []
        state_dir = self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY
        try:
            resident_directories = sorted(
                (entry for entry in state_dir.iterdir() if entry.name.startswith(RESIDENT_SCOPE_PREFIX)),
                key=lambda entry: entry.name,
            )
        except OSError:
            resident_directories = []
        for directory in resident_directories:
            if live_scope is not None and directory.name != live_scope:
                resident_values.append((directory.name, FOREIGN_SCOPE_METADATA, FOREIGN_SCOPE_METADATA))
                continue
            try:
                metadata = directory.stat()
            except OSError:
                continue
            resident_values.append((directory.name, metadata.st_mtime_ns, metadata.st_size))
            try:
                generation_files = sorted(
                    (entry for entry in directory.iterdir() if entry.name.startswith("generation-")),
                    key=lambda entry: entry.name,
                )
            except OSError:
                generation_files = []
            for entry in generation_files:
                try:
                    metadata = entry.stat()
                except OSError:
                    continue
                resident_values.append((f"{directory.name}/{entry.name}", metadata.st_mtime_ns, metadata.st_size))
        return tuple(resident_values)

    def _resident_directory_fingerprint(self) -> tuple[int, int] | None:
        """Read only the runtime-state directory metadata for the commit fence."""

        try:
            metadata = (self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY).lstat()
        except OSError:
            return None
        if not stat.S_ISDIR(metadata.st_mode):
            return None
        return metadata.st_mtime_ns, metadata.st_size

    def _resident_paths_match(self, observed: tuple[tuple[str, int, int], ...]) -> bool:
        """Recheck sampled resident paths without enumerating the directory."""

        state_dir = self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY
        for path_key, mtime_ns, size in observed:
            try:
                metadata = (state_dir / path_key).lstat()
            except OSError:
                return False
            if mtime_ns == FOREIGN_SCOPE_METADATA and size == FOREIGN_SCOPE_METADATA:
                if not stat.S_ISDIR(metadata.st_mode):
                    return False
                continue
            if not stat.S_ISREG(metadata.st_mode) and not stat.S_ISDIR(metadata.st_mode):
                return False
            if metadata.st_mtime_ns != mtime_ns or metadata.st_size != size:
                return False
        return True

    def _confirm_resident_fingerprint(
        self,
        before: tuple[tuple[str, int, int], ...],
        observed: tuple[tuple[str, int, int], ...],
        resident_generation: int,
        observed_directory: tuple[int, int] | None,
    ) -> tuple[tuple[str, int, int], ...] | None:
        """Reject ACKs that do not identify the resident observed after push."""

        if before and before != observed:
            # resident-stop removes the generation file, not its scope directory.
            # A new authenticated ACK may create the first generation in those
            # same empty roots. Treat that like cold startup, not replacement
            # of a resident observed before publication. A pre-existing generation
            # still requires the original unchanged-before/after fence.
            before_roots = {path for path, _mtime, _size in before}
            observed_roots = {path for path, _mtime, _size in observed if "/" not in path}
            started_in_empty_roots = (
                all(path.startswith(RESIDENT_SCOPE_PREFIX) and "/" not in path for path in before_roots)
                and before_roots == observed_roots
                and any("/generation-" in path and path.endswith(".json") for path, _mtime, _size in observed)
            )
            if not started_in_empty_roots:
                return None
        if not self._resident_fingerprint_matches_generation(observed, resident_generation):
            return None
        # Re-read only bounded metadata while the barrier is held. A changed
        # state-directory identity or sampled path means a resident restarted
        # after the full post-ACK sample; the stale ACK must not open readiness.
        if observed_directory is None:
            if observed:
                return None
        elif self._resident_directory_fingerprint() != observed_directory or not self._resident_paths_match(observed):
            return None
        return observed

    @staticmethod
    def _resident_generations(fingerprint: tuple[tuple[str, int, int], ...]) -> list[int] | None:
        generations: list[int] = []
        for path_key, _mtime_ns, _size in fingerprint:
            filename = path_key.rsplit("/", 1)[-1]
            if not filename.startswith("generation-") or not filename.endswith(".json"):
                continue
            raw_generation = filename[len("generation-") : -len(".json")]
            if not raw_generation.isascii() or not raw_generation.isdigit():
                return None
            generations.append(int(raw_generation))
        return generations

    def _live_resident_generation(self) -> int | None:
        """Read one unambiguous generation before sending a publication."""

        if self._live_resident_scope() is None:
            return None
        generations = self._resident_generations(self._current_resident_fingerprint())
        return generations[0] if generations is not None and len(generations) == 1 else None

    @classmethod
    def _resident_fingerprint_matches_generation(
        cls, fingerprint: tuple[tuple[str, int, int], ...], resident_generation: int
    ) -> bool:
        """Require the ACK generation to be the newest observed resident."""

        generations = cls._resident_generations(fingerprint)
        # Test doubles may acknowledge without materializing state files. A
        # real managed resident always publishes at least one generation file;
        # when files are present, an ACK for anything other than the newest
        # resident is definitively stale.
        return generations is not None and (not generations or max(generations) == resident_generation)

    @staticmethod
    def _overlay_paths(workspaces: tuple[Path, ...]) -> tuple[Path, ...]:
        return tuple(workspace / name for workspace in workspaces for name in WORKSPACE_CONFIG_FILENAMES)

    def _workspace_policy_paths(self) -> tuple[Path, ...]:
        with self._condition:
            return self._overlay_paths(tuple(self._workspace_paths))

    def _pending_workspace_policy_paths(self) -> set[str]:
        with self._condition:
            # A deferred workspace queues no publish of its own, so its
            # overlay files stay effective inputs: one written there must
            # trigger the publish that compiles it.
            undeferred = self._pending_workspace_paths - self._deferred_workspace_paths
            return {str(path) for path in self._overlay_paths(tuple(undeferred))}

    def _compiled_effective_policy(
        self, *, settled_only: bool = False, workspaces: frozenset[Path] | None = None
    ) -> dict[str, object]:
        """Build the native snapshot input off the synchronous hook path.

        ``settled_only`` omits workspaces still awaiting their first ACK so
        observation compares like with the published snapshot. ``workspaces``
        pins publication to the set its ACK will release.
        """

        with self._condition:
            selected = self._workspace_paths if workspaces is None else self._workspace_paths & workspaces
            if settled_only:
                selected = selected - self._pending_workspace_paths
            selected_workspaces = tuple(sorted(selected, key=str))
        # A compile that fails before the view is read binds none.
        self._compiled_structured_output_view = None
        self._compiled_mcp_relay_harnesses = None
        self._compiled_watch_ends = None
        publication = None
        if getattr(self.store, "path", None) == self.guard_home / "guard.db":
            publication = compose_native_workspace_publication(self.guard_home, selected_workspaces, observed=None)
        if publication is None:
            publication = self._compile_workspace_policy_with_legacy_store(selected_workspaces)
        policy, blocked_request_mode, harnesses, settings = publication
        self._compiled_blocked_request_mode = blocked_request_mode
        self._compiled_mcp_relay_harnesses = harnesses
        self._compiled_structured_output_view = settings.structured_output
        self._compiled_watch_ends = settings.watch_ends
        return policy

    def _compile_workspace_policy_with_legacy_store(
        self, selected_workspaces: tuple[Path, ...]
    ) -> tuple[dict[str, object], str | None, dict[str, object], PublicationSettings]:
        from .config import load_guard_config

        try:
            observed: dict[str, object] = {"mcp_tool_actions": self.store.read_observed_mcp_tool_actions()}
            provider_reader = getattr(self.store, "read_mcp_provider_choices", None)
            if callable(provider_reader):
                observed["mcp_provider_actions"] = provider_reader()
        except sqlite3.Error as error:
            raise NativePolicySnapshotError("native_policy_snapshot_policy_unavailable") from error
        provider_authority_reader = getattr(self.store, "read_mcp_provider_authority_hash", None)
        if callable(provider_authority_reader):
            provider_hash = provider_authority_reader()
            if provider_hash is not None:
                observed["mcp_provider_catalog_hash"] = provider_hash
        publication = compose_native_workspace_publication(self.guard_home, selected_workspaces, observed=observed)
        if publication is None:
            configs = [load_guard_config(self.guard_home)]
            configs.extend(load_guard_config(self.guard_home, workspace=workspace) for workspace in selected_workspaces)
            publication = compose_native_publication_with_settings(
                tuple(configs), observed=observed, guard_home=self.guard_home
            )
        return publication

    def warm_first_publication(self) -> None:
        """Run the first publication's policy compiles before it is allowed to publish.

        Each compile is a native call remembered by its exact request, so the
        publication that follows reuses an answer only for identical inputs;
        an input that changes in between is compiled again. Nothing is
        published or written, and a failure is left for the publication to meet.
        """

        from .native_policy_effective import effective_native_policy_v3

        with self._condition:
            if getattr(self, "_started", False):
                return
            workspaces = frozenset(self._workspace_paths)
        try:
            effective_native_policy_v3(
                self._compiled_effective_policy(workspaces=workspaces), guard_home=self.guard_home
            )
        except Exception:
            return

    def _compiled_command_extensions(self) -> dict[str, object]:
        try:
            binding, runtime = read_native_command_control_binding(self.store, self._command_control_runtime)
            self._command_control_runtime = runtime
            return binding
        except (OSError, NativePolicySnapshotError, TypeError, ValueError, RuntimeError):
            with self._condition:
                self._acked = False
                self._condition.notify_all()
            raise

    def _committed_control_authority(self) -> dict[str, object] | None:
        """Read the committed control marker without compiling the projection.

        The marker is written under the mutation lease on every control
        projection, so it moves when another process commits one. Reading it
        costs one authenticated private-state read and takes no lease, which
        is what lets the review fence compare committed control state inside a
        hook budget. It never creates key material: a store with none has no
        marker to authenticate.
        """

        from .native_command_control_authority_store import read_command_control_authority
        from .native_policy_snapshot_codec import derive_native_policy_verifier_key

        material = self.store._policy_integrity_secret_material(create=False)
        if material is None or not isinstance(material[0], bytes):
            return None
        return read_command_control_authority(self.store, derive_native_policy_verifier_key(material[0]))

    def _compiled_business_source(self):
        from .business_policy_document_import import read_business_source_for_store

        return read_business_source_for_store(self.store)

    @staticmethod
    def _source_control_fingerprint(command_extensions, source) -> str:
        if source is None:
            return _digest_v3(command_extensions)
        return _digest_v3(
            {
                "command_extensions": command_extensions,
                "business_source": source.retained_identity_bytes.decode("utf-8"),
            }
        )

    @staticmethod
    def _external_policy_paths() -> tuple[Path, ...]:
        try:
            from .mdm.contracts import default_machine_paths

            machine_paths = default_machine_paths()
        except (OSError, RuntimeError, ValueError):
            return ()
        paths = [machine_paths.policy_path]
        paths.append(machine_paths.state_root / "managed-policy-cache.json")
        return tuple(path for path in paths if path is not None)

    def _policy_input_changed(self, changed_paths: set[str] | None = None) -> bool:
        """Compare effective policy in the publisher thread, never in hooks."""

        force_republish = False
        if changed_paths:
            # A pending workspace already has a publish queued that reads its
            # overlay. Treating its files as an effective-input change would
            # withdraw the ACK home-wide and bump the epoch, which is how a
            # stream of new workspaces starves readiness for every hook.
            changed_paths = changed_paths - self._pending_workspace_policy_paths()
        if changed_paths:
            database_paths = {
                str(self.guard_home / name) for name in ("guard.db", "guard.db-wal", "guard.db-shm", "guard.db-journal")
            }
            # The publisher's own authenticated marker commit is only a hint.
            # Always verify its bytes below, but do not revoke an unchanged ACK
            # merely because its inode was atomically replaced during publication.
            control_marker = str(self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY / AUTHORITY_FILE_NAME)
            hint_only_change = all(path in database_paths or path == control_marker for path in changed_paths)
            if not hint_only_change:
                # Guard config, workspace overrides, MDM policy files, and
                # verifier state are effective-input boundaries. Republish before the
                # resident is used even when this Python projection cannot
                # yet express a workspace-specific native policy.
                force_republish = True
                # Revoke the old snapshot before potentially slow compilation.
                with self._condition:
                    self._acked = False
                    self._condition.notify_all()
        source = None
        try:
            effective_policy = self._compiled_effective_policy(settled_only=True)
            # ``_compiled_effective_policy`` carries the raw mode beside the
            # bounded policy so snapshot generation can derive enforce versus
            # observe. ``config_digest`` deliberately covers only the
            # bounded policy fields, however; comparing the whole mapping
            # would make every database heartbeat look like a policy change
            # and continuously revoke the ACKed snapshot.
            policy_for_digest = dict(effective_policy)
            policy_for_digest.pop("mode", None)
            # Per-harness postures ride the ACK side channel, not the digest.
            policy_for_digest.pop("harness_postures", None)
            source = self._compiled_business_source()
            current_fingerprint = (
                cast(str, _digest_v3(policy_for_digest)),
                cast(str, effective_policy["mode"]),
                self._source_control_fingerprint(self._compiled_command_extensions(), source),
            )
        except NativePolicySnapshotError:
            # A missing composer cannot prove the database write left the
            # effective policy unchanged. Record unavailable and withdraw.
            current_fingerprint = ("unavailable", "", "")
        except (OSError, TypeError, ValueError, RuntimeError):
            current_fingerprint = ("unavailable", "", "")
        # Observation is independent of acknowledgment: unchanged inputs must
        # not reset a failed publication's retry backoff on every database write.
        previous_fingerprint = (
            self._observed_policy_fingerprint
            if self._observed_policy_fingerprint is not None
            else self._published_policy_fingerprint
        )
        self._observed_policy_fingerprint = current_fingerprint
        changed = force_republish or previous_fingerprint != current_fingerprint
        # Command-control churn under Watch must republish, but it must not
        # withdraw the resident-validated observe snapshot. Withdrawing it
        # makes the next review pause, and that pause is what churns the
        # controls again. Policy, mode, and unavailable inputs still withdraw.
        self._observe_extension_refresh = bool(
            changed
            and not force_republish
            and previous_fingerprint is not None
            and current_fingerprint[0] not in {"", "unavailable"}
            and previous_fingerprint[0] == current_fingerprint[0]
            and previous_fingerprint[1] == "observe"
            and current_fingerprint[1] == "observe"
            and previous_fingerprint[2] != current_fingerprint[2]
            and source is None
            and not (getattr(self, "_snapshot", None) or {}).get("business_policy")
        )
        if (changed or current_fingerprint[0] == "unavailable") and not self._observe_extension_refresh:
            # A verified state change invalidates the previous ACK immediately,
            # including WAL-only mutations. Do not leave a readiness window
            # between observation and the publisher's next push attempt.
            with self._condition:
                self._acked = False
                self._condition.notify_all()
        return changed

    @staticmethod
    def _resolved_workspace(workspace: Path) -> Path:
        return workspace.expanduser().absolute()
