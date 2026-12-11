"""GuardStore domain mixin extracted from store.py."""

# pyright: reportAttributeAccessIssue=false, reportUndefinedVariable=false

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from collections.abc import Callable
from contextlib import ExitStack
from typing import TYPE_CHECKING, cast

from . import store_connection_scope
from .native_policy_integrity_finalize import native_policy_integrity_finalization
from .native_policy_integrity_rows import (
    NativePolicyIntegrityUnavailableError,
    PolicyRowSignItem,
    PolicyRowVerifyItem,
    native_prepare_policy_integrity_generation,
    native_reconcile_policy_integrity_generation,
    native_sign_policy_rows,
    native_verify_policy_rows,
)
from .policy_integrity import POLICY_INTEGRITY_VERSION

# ruff: noqa: F403,F405
from .store_base import *
from .store_policy_integrity_backend import MirroredPolicyIntegritySecretStore
from .store_policy_integrity_key_mint import mint_policy_integrity_key_once, native_mint_for_store
from .store_policy_integrity_windows import WindowsPolicyIntegritySecretStore

if TYPE_CHECKING:
    from .store import GuardStore


def _facade_store_attr(name: str, fallback: object) -> object:
    store_module = sys.modules.get("codex_plugin_scanner.guard.store")
    if store_module is None:
        return fallback
    return getattr(store_module, name, fallback)


def _set_private_mode_compat(path: Path, mode: int) -> None:
    setter = _facade_store_attr("_set_private_mode", _set_private_mode)
    if not callable(setter):
        _set_private_mode(path, mode)
        return
    setter(path, mode)


def _build_oauth_secret_store_compat(
    guard_home: Path,
    *,
    allow_system_keyring: bool,
) -> SecretStore:
    builder = _facade_store_attr("_build_oauth_secret_store", _build_oauth_secret_store)
    if not callable(builder):
        return _build_oauth_secret_store(
            guard_home,
            allow_system_keyring=allow_system_keyring,
        )
    return cast(
        SecretStore,
        builder(guard_home, allow_system_keyring=allow_system_keyring),
    )


def _build_policy_integrity_secret_store_compat(
    guard_home: Path,
    *,
    allow_system_keyring: bool,
) -> SecretStore | None:
    builder = _facade_store_attr(
        "_build_policy_integrity_secret_store",
        _build_policy_integrity_secret_store,
    )
    if not callable(builder):
        return _build_policy_integrity_secret_store(
            guard_home,
            allow_system_keyring=allow_system_keyring,
        )
    secret_store = builder(
        guard_home,
        allow_system_keyring=allow_system_keyring,
    )
    return cast(SecretStore, secret_store)


_POLICY_INTEGRITY_LOOKUP_UNSET = object()
_OAUTH_SECRET_STORE_UNSET = object()
_POLICY_INTEGRITY_SECRET_STORE_UNSET = object()


class StoreSecretPolicyIntegrityMixin:
    def __init__(
        self,
        guard_home: Path,
        *,
        guard_event_queue_limit: int = 1000,
        prime_policy_integrity: bool = True,
        allow_system_keyring: bool = False,
        daemon_managed_schema: bool = False,
        source: str = "default",
    ) -> None:
        self.guard_home = guard_home
        self.guard_home.mkdir(parents=True, exist_ok=True)
        _set_private_mode_compat(self.guard_home, _GUARD_STORE_PRIVATE_DIR_MODE)
        from .extension_builder.native_executable_root import use_guard_home

        use_guard_home(self.guard_home)
        self.__oauth_secret_store = _OAUTH_SECRET_STORE_UNSET
        self.__policy_integrity_secret_store = _POLICY_INTEGRITY_SECRET_STORE_UNSET
        self._cached_oauth_secret_payload: tuple[str, str, str] | None = None
        self._cached_policy_integrity_secret_material: tuple[str | None, float, tuple[bytes, str]] | None = None
        self._cached_policy_integrity_control_state: tuple[str | None, float, dict[str, object]] | None = None
        self._startup_prefetched_policy_integrity_secret_material: object | tuple[bytes | None, str | None] = (
            _POLICY_INTEGRITY_LOOKUP_UNSET
        )
        self._startup_prefetched_policy_integrity_trusted_state: object | dict[str, object] | None = (
            _POLICY_INTEGRITY_LOOKUP_UNSET
        )
        self._startup_prefetched_policy_integrity_repair_failed = False
        self._policy_integrity_state_listener: Callable[[dict[str, object]], None] | None = None
        self._policy_integrity_notification_local = threading.local()
        self._policy_integrity_key_ref = self._build_scoped_secret_ref(_POLICY_INTEGRITY_KEY_REF)
        self._policy_integrity_control_ref = self._build_scoped_secret_ref(_POLICY_INTEGRITY_CONTROL_REF)
        self._guard_source = _normalize_source_name(source)
        if self._guard_source == "default":
            oauth_ref_prefix = _OAUTH_LOCAL_CREDENTIALS_REF
            oauth_state_key = _OAUTH_LOCAL_CREDENTIALS_STATE_KEY
        else:
            oauth_ref_prefix = f"{_OAUTH_LOCAL_CREDENTIALS_REF}:{self._guard_source}"
            oauth_state_key = f"{_OAUTH_LOCAL_CREDENTIALS_STATE_KEY}:{self._guard_source}"
        self._oauth_local_credentials_ref = self._build_scoped_secret_ref(oauth_ref_prefix)
        self._oauth_local_credentials_state_key = oauth_state_key
        self._guard_event_queue_limit = max(1, guard_event_queue_limit)
        self._prime_policy_integrity_on_initialize = prime_policy_integrity
        self._allow_system_keyring = allow_system_keyring
        self._daemon_managed_schema = daemon_managed_schema
        self.path = self.guard_home / "guard.db"
        self._initialize_serialized()

    def set_policy_integrity_state_listener(
        self,
        listener: Callable[[dict[str, object]], None] | None,
    ) -> None:
        self._policy_integrity_state_listener = listener

    def _queue_policy_integrity_state_notification(
        self,
        connection: sqlite3.Connection,
        payload: dict[str, object],
    ) -> None:
        pending = getattr(self._policy_integrity_notification_local, "pending", None)
        if not isinstance(pending, dict):
            pending = {}
            self._policy_integrity_notification_local.pending = pending
        pending[id(connection)] = dict(payload)

    def _take_policy_integrity_state_notification(
        self,
        connection: sqlite3.Connection,
    ) -> dict[str, object] | None:
        pending = getattr(self._policy_integrity_notification_local, "pending", None)
        if not isinstance(pending, dict):
            return None
        payload = pending.pop(id(connection), None)
        return payload if isinstance(payload, dict) else None

    def _publish_policy_integrity_state_notification(self, payload: dict[str, object]) -> None:
        listener = self._policy_integrity_state_listener
        if listener is not None:
            listener(dict(payload))

    @property
    def guard_source(self) -> str:
        """Return the normalized connection source bound to this store view."""
        return self._guard_source

    @property
    def _oauth_secret_store(self) -> SecretStore:
        secret_store = getattr(self, "_StoreSecretPolicyIntegrityMixin__oauth_secret_store", _OAUTH_SECRET_STORE_UNSET)
        if secret_store is _OAUTH_SECRET_STORE_UNSET:
            secret_store = _build_oauth_secret_store_compat(
                self.guard_home,
                allow_system_keyring=self._allow_system_keyring,
            )
            self.__oauth_secret_store = secret_store
        return cast(SecretStore, secret_store)

    @_oauth_secret_store.setter
    def _oauth_secret_store(self, value: SecretStore | object) -> None:
        self.__oauth_secret_store = value

    @property
    def _policy_integrity_secret_store(self) -> SecretStore | None:
        secret_store = getattr(
            self,
            "_StoreSecretPolicyIntegrityMixin__policy_integrity_secret_store",
            _POLICY_INTEGRITY_SECRET_STORE_UNSET,
        )
        if secret_store is _POLICY_INTEGRITY_SECRET_STORE_UNSET:
            secret_store = _build_policy_integrity_secret_store_compat(
                self.guard_home,
                allow_system_keyring=self._allow_system_keyring,
            )
            self.__policy_integrity_secret_store = secret_store
        return cast(SecretStore | None, secret_store)

    @_policy_integrity_secret_store.setter
    def _policy_integrity_secret_store(self, value: SecretStore | object | None) -> None:
        self.__policy_integrity_secret_store = value

    def _build_scoped_secret_ref(self, prefix: str) -> str:
        scoped_home = str(self.guard_home.expanduser().resolve())
        scoped_hash = sha256(scoped_home.encode("utf-8")).hexdigest()[:16]
        return f"{prefix}:{scoped_hash}"

    @staticmethod
    def _versioned_secret_ref(base_ref: str, value_hash: str) -> str:
        return f"{base_ref}:{value_hash[:16]}"

    def _mirror_oauth_secret_to_fallback(self, secret_id: str, value: str) -> None:
        secret_store = self._oauth_secret_store
        if not isinstance(secret_store, FallbackSecretStore):
            return
        if not isinstance(secret_store.fallback, EncryptedFileSecretStore):
            return
        fallback_value = self._get_secret_from_store(secret_store.fallback, secret_id)
        if fallback_value == value:
            return
        try:
            secret_store.fallback.set_secret(secret_id, value)
        except Exception:
            _store_logger.warning(
                "Failed to mirror OAuth credentials into encrypted fallback store; "
                "headless environments may not be able to read credentials."
            )
            return

    def _assert_oauth_secret_persisted(self, secret_id: str, value: str) -> None:
        secret_store = self._oauth_secret_store
        if sys.platform == "darwin" and isinstance(secret_store, SystemKeyringSecretStore):
            persisted_value = self._get_secret_from_primary_store(secret_store, secret_id)
            if persisted_value == value:
                return
            if self._oauth_primary_direct_test_reads_are_safe() and secret_store.get_secret(secret_id) == value:
                return
            raise RuntimeError("Guard could not persist local Guard Cloud authorization securely.")
        if sys.platform == "darwin" and isinstance(secret_store, FallbackSecretStore):
            primary = secret_store.primary
            if isinstance(primary, SystemKeyringSecretStore):
                persisted_value = self._get_secret_from_primary_store(primary, secret_id)
                if persisted_value == value:
                    return
                if self._oauth_primary_direct_test_reads_are_safe() and primary.get_secret(secret_id) == value:
                    return
                if isinstance(secret_store.fallback, EncryptedFileSecretStore):
                    fallback_value = self._get_secret_from_store(secret_store.fallback, secret_id)
                    if fallback_value == value:
                        return
                raise RuntimeError("Guard could not persist local Guard Cloud authorization securely.")
        if isinstance(secret_store, UnavailableSecretStore):
            raise RuntimeError(
                "Guard local credentials require an available OS credential store. "
                "Fix the system credential store, then sign in again."
            )
        if isinstance(secret_store, FallbackSecretStore) and isinstance(
            secret_store.fallback,
            EncryptedFileSecretStore,
        ):
            fallback_value = self._get_secret_from_store(secret_store.fallback, secret_id)
            if fallback_value == value:
                return
            raise RuntimeError(
                "Guard could not persist local Guard Cloud authorization into the encrypted local store."
            )
        persisted_value = self._get_secret_from_store(secret_store, secret_id)
        if persisted_value == value:
            return
        raise RuntimeError("Guard could not persist local Guard Cloud authorization securely.")

    def _get_secret_from_store(self, store: SecretStore, secret_id: str) -> str | None:
        try:
            return store.get_secret(secret_id)
        except Exception:
            return None

    def _get_secret_from_primary_store(self, store: SecretStore, secret_id: str) -> str | None:
        if isinstance(store, SystemKeyringSecretStore):
            return store.get_secret_with_timeout(
                secret_id,
                timeout_seconds=_OAUTH_PRIMARY_SECRET_TIMEOUT_SECONDS,
            )
        return self._get_secret_from_store(store, secret_id)

    @staticmethod
    def _get_secret_from_system_keyring_strict(store: SystemKeyringSecretStore, secret_id: str) -> str | None:
        """Read the primary keyring behind a process timeout for strict state reads.

        A strict read runs while the integrity generation lock is held. The
        normal keyring helper is intentionally compatible with test backends,
        but can call a platform keyring synchronously outside macOS. The
        disposable process gives every production backend the same bounded
        outcome. A timeout or crashed child raises so callers never interpret
        an unavailable keyring as an absent control state.
        """

        if store._test_keyring_module() is not None:
            return store.get_secret(secret_id)
        if sys.platform == "darwin":
            return store.get_secret_with_timeout(
                secret_id,
                timeout_seconds=_POLICY_INTEGRITY_PRIMARY_SECRET_TIMEOUT_SECONDS,
            )
        worker = (
            "import json,sys,keyring\n"
            "try:\n"
            "    value=keyring.get_password(sys.argv[1],sys.argv[2])\n"
            "    print(json.dumps({'status':'found','value':value} if value else "
            "{'status':'missing'},separators=(',',':')))\n"
            "except Exception:\n"
            "    print(json.dumps({'status':'unavailable'},separators=(',',':')))\n"
            "    sys.exit(2)"
        )
        environment = {
            key: value
            for key, value in os.environ.items()
            if key
            in {
                "HOME",
                "LANG",
                "LC_ALL",
                "LOGNAME",
                "PATH",
                "TMPDIR",
                "USER",
                "DBUS_SESSION_BUS_ADDRESS",
                "XDG_RUNTIME_DIR",
                "DISPLAY",
                "PYTHON_KEYRING_BACKEND",
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
                "SYSTEMROOT",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
            }
            or key.startswith("LC_")
        }
        try:
            completed = subprocess.run(
                [sys.executable, "-I", "-c", worker, store.service_name, secret_id],
                check=False,
                capture_output=True,
                env=environment,
                stdin=subprocess.DEVNULL,
                timeout=max(_POLICY_INTEGRITY_PRIMARY_SECRET_TIMEOUT_SECONDS, 0.1),
            )
        except subprocess.TimeoutExpired as error:
            raise RuntimeError("policy_integrity_secret_read_timeout") from error
        except OSError as error:
            raise RuntimeError("policy_integrity_secret_read_unavailable") from error
        try:
            payload = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError("policy_integrity_secret_read_unavailable") from error
        if not isinstance(payload, dict):
            raise RuntimeError("policy_integrity_secret_read_unavailable")
        status = payload.get("status")
        if status == "missing":
            return None
        if status == "found" and isinstance(payload.get("value"), str) and payload["value"]:
            return payload["value"]
        raise RuntimeError("policy_integrity_secret_read_unavailable")

    def _get_policy_integrity_secret_from_store(self, secret_id: str, *, strict: bool = False) -> str | None:
        secret_store = self._policy_integrity_secret_store
        if secret_store is None:
            return None
        if strict:
            if isinstance(secret_store, FallbackSecretStore):
                fallback_value = self._get_secret_from_store(secret_store.fallback, secret_id)
                if fallback_value is not None:
                    return fallback_value
                if isinstance(secret_store.primary, SystemKeyringSecretStore):
                    return self._get_secret_from_system_keyring_strict(secret_store.primary, secret_id)
                return secret_store.primary.get_secret(secret_id)
            if isinstance(secret_store, SystemKeyringSecretStore):
                return self._get_secret_from_system_keyring_strict(secret_store, secret_id)
            return secret_store.get_secret(secret_id)
        if isinstance(secret_store, MirroredPolicyIntegritySecretStore):
            return secret_store.get_secret(secret_id)
        if isinstance(secret_store, WindowsPolicyIntegritySecretStore):
            return self._get_secret_from_store(secret_store, secret_id)
        if isinstance(secret_store, FallbackSecretStore):
            fallback_value = self._get_secret_from_store(secret_store.fallback, secret_id)
            if fallback_value is not None:
                return fallback_value
            primary_value = self._get_secret_from_primary_store(secret_store.primary, secret_id)
            if primary_value is None:
                return None
            try:
                secret_store.fallback.set_secret(secret_id, primary_value)
            except Exception:
                return None
            return primary_value
        if isinstance(secret_store, SystemKeyringSecretStore):
            return secret_store.get_secret_with_timeout(
                secret_id,
                timeout_seconds=_POLICY_INTEGRITY_PRIMARY_SECRET_TIMEOUT_SECONDS,
            )
        return self._get_secret_from_store(secret_store, secret_id)

    @staticmethod
    def _policy_integrity_secret_store_is_unavailable(secret_store: SecretStore | None) -> bool:
        if isinstance(secret_store, SystemKeyringSecretStore):
            return secret_store._is_unavailable()
        if isinstance(secret_store, FallbackSecretStore):
            primary = secret_store.primary
            return isinstance(primary, SystemKeyringSecretStore) and primary._is_unavailable()
        return False

    @staticmethod
    def _should_skip_policy_integrity_keychain_access(secret_store: SecretStore) -> bool:
        return (
            isinstance(secret_store, SystemKeyringSecretStore)
            and sys.platform == "darwin"
            and secret_store._test_keyring_module() is None
            and not secret_store._supports_native_macos_security_reads()
        )

    def _clear_policy_integrity_cache(self) -> None:
        self._cached_policy_integrity_secret_material = None
        self._cached_policy_integrity_control_state = None

    def _oauth_primary_reads_are_no_ui_safe(self) -> bool:
        secret_store = self._oauth_secret_store
        if isinstance(secret_store, FallbackSecretStore):
            secret_store = secret_store.primary
        if not isinstance(secret_store, SystemKeyringSecretStore):
            return False
        if sys.platform != "darwin":
            return False
        return secret_store._supports_native_macos_security_reads() or self._oauth_primary_reads_are_test_safe()

    def _oauth_primary_reads_are_repair_safe(self) -> bool:
        secret_store = self._oauth_secret_store
        if isinstance(secret_store, FallbackSecretStore):
            secret_store = secret_store.primary
        if not isinstance(secret_store, SystemKeyringSecretStore):
            return False
        if sys.platform != "darwin":
            return True
        return secret_store._supports_native_macos_security_reads() or self._oauth_primary_reads_are_test_safe()

    def _oauth_primary_reads_are_test_safe(self) -> bool:
        if os.environ.get("PYTEST_CURRENT_TEST", "").strip() == "":
            return False
        secret_store = self._oauth_secret_store
        if isinstance(secret_store, FallbackSecretStore):
            secret_store = secret_store.primary
        if not isinstance(secret_store, SystemKeyringSecretStore):
            return False
        return secret_store._load_keyring_module_or_none() is not None

    def _oauth_primary_direct_test_reads_are_safe(self) -> bool:
        if os.environ.get("PYTEST_CURRENT_TEST", "").strip() == "":
            return False
        secret_store = self._oauth_secret_store
        if isinstance(secret_store, FallbackSecretStore):
            secret_store = secret_store.primary
        if not isinstance(secret_store, SystemKeyringSecretStore):
            return False
        test_keyring = SystemKeyringSecretStore._test_keyring_module()
        if test_keyring is None:
            return False
        return secret_store._load_keyring_module_or_none() is test_keyring

    def _oauth_primary_secret_definitely_missing(self, secret_ref: str) -> bool:
        secret_store = self._oauth_secret_store
        if isinstance(secret_store, FallbackSecretStore):
            secret_store = secret_store.primary
        if not isinstance(secret_store, SystemKeyringSecretStore):
            return False
        if not self._oauth_primary_reads_are_repair_safe():
            return False
        return secret_store.get_secret(secret_ref) is None

    def _oauth_fallback_recovery_allowed(self) -> bool:
        return sys.platform != "darwin"

    def _get_secret_candidates(
        self,
        secret_store: SecretStore,
        secret_id: str,
        expected_hash_value: str | None,
        *,
        prefer_fallback_first: bool = False,
        fallback_token_hint: str | None = None,
    ) -> list[str]:
        if isinstance(secret_store, FallbackSecretStore):
            if prefer_fallback_first and isinstance(secret_store.fallback, EncryptedFileSecretStore):
                fallback_token = fallback_token_hint
                if fallback_token is None:
                    fallback_token = self._get_secret_from_store(secret_store.fallback, secret_id)
                if fallback_token is not None and (
                    expected_hash_value is None or _secret_matches_hash(fallback_token, expected_hash_value)
                ):
                    return [fallback_token]
                primary_token = self._get_secret_from_primary_store(secret_store.primary, secret_id)
                if primary_token is not None and (
                    expected_hash_value is None or _secret_matches_hash(primary_token, expected_hash_value)
                ):
                    return [primary_token]
                if fallback_token is not None and expected_hash_value is not None:
                    return []
            primary_token = self._get_secret_from_primary_store(secret_store.primary, secret_id)
            if primary_token is not None:
                if expected_hash_value is None or _secret_matches_hash(primary_token, expected_hash_value):
                    return [primary_token]
                fallback_token = self._get_secret_from_store(secret_store.fallback, secret_id)
                if fallback_token is None or fallback_token == primary_token:
                    return [primary_token]
                return [primary_token, fallback_token]
            fallback_token = self._get_secret_from_store(secret_store.fallback, secret_id)
            if fallback_token is None:
                return []
            return [fallback_token]
        token = self._get_secret_from_primary_store(secret_store, secret_id)
        if token is None:
            return []
        return [token]

    def _policy_integrity_backend_name(self) -> str:
        secret_store = self._policy_integrity_secret_store
        if secret_store is None or self._policy_integrity_secret_store_is_unavailable(secret_store):
            return "unavailable"
        if isinstance(secret_store, WindowsPolicyIntegritySecretStore):
            return _secret_store_backend_name(secret_store.fallback)
        return _secret_store_backend_name(secret_store)

    def _policy_integrity_secret_material(self, *, create: bool) -> tuple[bytes | None, str | None]:
        cached = self._cached_policy_integrity_secret_material
        marker = self._policy_integrity_cache_marker()
        now = time.monotonic()
        if cached is not None and cached[0] == marker and (now - cached[1]) < _POLICY_INTEGRITY_CACHE_TTL_SECONDS:
            return cached[2]
        secret_store = self._policy_integrity_secret_store
        if secret_store is None:
            return None, None
        if self._should_skip_policy_integrity_keychain_access(secret_store):
            return None, None
        encoded_key = self._get_policy_integrity_secret_from_store(self._policy_integrity_key_ref)
        if encoded_key is None and create:
            from .native_command_control_authority import AUTHORITY_FILE_NAME
            from .native_policy_snapshot_constants import (
                NATIVE_POLICY_VERIFIER_KEY_NAME,
                NATIVE_RUNTIME_STATE_DIRECTORY,
            )

            native_state = self.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY
            key_ref = self._policy_integrity_key_ref

            def _native_controls_armed() -> bool:
                # A different process may have armed native controls with an
                # inaccessible keyring key. Never mint a second signing key.
                return any(
                    os.path.lexists(native_state / name)
                    for name in (AUTHORITY_FILE_NAME, NATIVE_POLICY_VERIFIER_KEY_NAME)
                )

            minted = native_mint_for_store(self.guard_home, secret_store)
            if minted in {"armed", "busy"}:
                return None, None
            if minted == "present":
                # The native mint stored or found a key. A reread that finds
                # nothing is an unreadable copy, not a missing key, so minting
                # here would replace it.
                encoded_key = self._get_policy_integrity_secret_from_store(key_ref)
                if encoded_key is None:
                    return None, None
            try:
                encoded_key = encoded_key or mint_policy_integrity_key_once(
                    self.guard_home,
                    read_key=lambda: self._get_policy_integrity_secret_from_store(key_ref),
                    write_key=lambda value: secret_store.set_secret(key_ref, value),
                    native_controls_armed=_native_controls_armed,
                )
            except Exception:
                return None, None
        if encoded_key is None:
            return None, None
        try:
            raw_key = base64.urlsafe_b64decode(encoded_key.encode("ascii"))
        except Exception:
            return None, None
        if len(raw_key) != 32:
            return None, None
        key_id = self._versioned_secret_ref(self._policy_integrity_key_ref, sha256(raw_key).hexdigest())
        self._cached_policy_integrity_secret_material = (marker, now, (raw_key, key_id))
        return raw_key, key_id

    @staticmethod
    def _default_policy_integrity_control_state() -> dict[str, object]:
        return {
            "cutover_complete": False,
            "generation": 0,
            "pending_generation": None,
            "version": _POLICY_INTEGRITY_CONTROL_VERSION,
        }

    @staticmethod
    def _normalize_policy_integrity_control_state(payload: object) -> dict[str, object] | None:
        if not isinstance(payload, dict):
            return None
        version = payload.get("version")
        generation = payload.get("generation")
        pending_generation = payload.get("pending_generation")
        cutover_complete = payload.get("cutover_complete")
        if version != _POLICY_INTEGRITY_CONTROL_VERSION:
            return None
        if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
            return None
        if pending_generation is not None and (
            isinstance(pending_generation, bool)
            or not isinstance(pending_generation, int)
            or pending_generation <= generation
        ):
            return None
        if not isinstance(cutover_complete, bool):
            return None
        return {
            "cutover_complete": cutover_complete,
            "generation": generation,
            "pending_generation": pending_generation,
            "version": version,
        }

    def _load_policy_integrity_control_state(self, *, create: bool) -> dict[str, object] | None:
        cached = self._cached_policy_integrity_control_state
        marker = self._policy_integrity_cache_marker()
        now = time.monotonic()
        if cached is not None and cached[0] == marker and (now - cached[1]) < _POLICY_INTEGRITY_CACHE_TTL_SECONDS:
            return dict(cached[2])
        payload = self._read_policy_integrity_control_state_uncached()
        if payload is not None:
            self._cached_policy_integrity_control_state = (marker, now, dict(payload))
        if payload is not None or not create:
            return payload
        payload = self._default_policy_integrity_control_state()
        if not self._store_policy_integrity_control_state(payload):
            return None
        return self._load_policy_integrity_control_state(create=False)

    def _read_policy_integrity_control_state_uncached(self, *, strict: bool = False) -> dict[str, object] | None:
        """Read the secret-backed generation without consulting the cache."""

        secret_store = self._policy_integrity_secret_store
        if secret_store is None:
            if strict:
                raise RuntimeError("policy_integrity_secret_store_unavailable")
            return None
        if self._should_skip_policy_integrity_keychain_access(secret_store):
            if strict:
                raise RuntimeError("policy_integrity_secret_store_unavailable")
            return None
        payload_json = StoreSecretPolicyIntegrityMixin._get_policy_integrity_secret_from_store(
            self,
            self._policy_integrity_control_ref,
            strict=strict,
        )
        payload: dict[str, object] | None = None
        if payload_json is not None:
            try:
                payload = self._normalize_policy_integrity_control_state(json.loads(payload_json))
            except json.JSONDecodeError:
                payload = None
        return payload

    def _store_policy_integrity_control_state(self, payload: Mapping[str, object]) -> bool:
        secret_store = self._policy_integrity_secret_store
        if secret_store is None:
            return False
        normalized = self._normalize_policy_integrity_control_state(payload)
        if normalized is None:
            return False
        self._cached_policy_integrity_control_state = None
        try:
            secret_store.set_secret(
                self._policy_integrity_control_ref,
                json.dumps(normalized, sort_keys=True, separators=(",", ":")),
            )
        except Exception:
            return False
        self._cached_policy_integrity_control_state = (
            self._policy_integrity_cache_marker(),
            time.monotonic(),
            dict(normalized),
        )
        return True

    def _finalize_policy_integrity_control_state(
        self, payload: Mapping[str, object], *, deadline: float | None = None
    ) -> bool:
        """Adopt a native generation, or leave its pending marker for recovery.

        Callers must stop reporting success when this returns ``False``. The
        next store refresh reconciles a still-pending generation against the
        committed rows before allowing another protected write.
        """

        normalized = self._normalize_policy_integrity_control_state(payload)
        if normalized is None:
            return False
        from .native_context import ensure_resident_prerequisite

        lock_options: dict[str, float] = {}
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            lock_options["timeout_seconds"] = min(remaining, _POLICY_INTEGRITY_GENERATION_LOCK_TIMEOUT_SECONDS)
        with self.hold_policy_integrity_generation_lock(**lock_options):
            if deadline is not None and time.monotonic() >= deadline:
                return False
            try:
                current = self._read_policy_integrity_control_state_uncached(strict=True)
            except Exception:
                return False
            # Setup can reach finalization before the publisher starts.
            # Provision the resident from this store's own secret backend.
            if not ensure_resident_prerequisite(self.guard_home, store=self):
                return False
            try:
                next_state = native_policy_integrity_finalization(
                    self.guard_home, current=current, proposed=normalized, deadline=deadline
                )
            except NativePolicyIntegrityUnavailableError:
                return False
            return next_state is not None and self._store_policy_integrity_control_state(next_state)

    def _policy_integrity_path_warnings(self) -> list[str]:
        warnings: list[str] = []
        if self.guard_home.is_symlink():
            warnings.append(POLICY_INTEGRITY_REASON_GUARD_HOME_SYMLINK)
        if self.path.exists() and self.path.is_symlink():
            warnings.append(POLICY_INTEGRITY_REASON_GUARD_DB_SYMLINK)
        if os.name == "nt":
            return warnings
        try:
            if self.guard_home.stat().st_mode & 0o077:
                warnings.append(POLICY_INTEGRITY_REASON_GUARD_HOME_PERMISSIONS)
        except OSError:
            warnings.append(POLICY_INTEGRITY_REASON_GUARD_HOME_INACCESSIBLE)
        if not self.path.exists():
            return warnings
        try:
            if self.path.stat().st_mode & 0o077:
                warnings.append(POLICY_INTEGRITY_REASON_GUARD_DB_PERMISSIONS)
        except OSError:
            warnings.append(POLICY_INTEGRITY_REASON_GUARD_DB_INACCESSIBLE)
        return warnings

    @staticmethod
    def _load_policy_integrity_state(connection: sqlite3.Connection) -> dict[str, object] | None:
        row = connection.execute(
            "select payload_json from sync_state where state_key = ?",
            (_POLICY_INTEGRITY_STATE_KEY,),
        ).fetchone()
        if row is None:
            return None
        try:
            payload = json.loads(str(row["payload_json"]))
        except json.JSONDecodeError:
            return None
        return payload if isinstance(payload, dict) else None

    @staticmethod
    def _load_policy_integrity_state_cache_marker(connection: sqlite3.Connection) -> str | None:
        row = connection.execute(
            "select payload_json from sync_state where state_key = ?",
            (_POLICY_INTEGRITY_STATE_KEY,),
        ).fetchone()
        if row is None:
            return None
        payload_json = row["payload_json"]
        return str(payload_json) if isinstance(payload_json, str) and payload_json else None

    def _policy_integrity_cache_marker(self) -> str | None:
        with self._connect() as connection:
            return self._load_policy_integrity_state_cache_marker(connection)

    @staticmethod
    def _store_policy_integrity_state(
        connection: sqlite3.Connection,
        payload: Mapping[str, object],
        *,
        now: str,
    ) -> None:
        connection.execute(
            """
            insert into sync_state (state_key, payload_json, updated_at)
            values (?, ?, ?)
            on conflict(state_key) do update set
              payload_json = excluded.payload_json,
              updated_at = excluded.updated_at
            """,
            (
                _POLICY_INTEGRITY_STATE_KEY,
                json.dumps(payload, sort_keys=True, separators=(",", ":")),
                now,
            ),
        )

    @staticmethod
    def _count_legacy_local_policy_rows(connection: sqlite3.Connection) -> int:
        row = connection.execute(
            f"""
            select count(*) as total
            from policy_decisions
            where source not in {_REMOTE_POLICY_SOURCE_PLACEHOLDERS}
              and (
                integrity_version is null
                or integrity_version != {POLICY_INTEGRITY_VERSION}
                or payload_hash is null
                or payload_mac is null
                or integrity_key_id is null
                or signed_at is null
              )
            """,
            _REMOTE_POLICY_SOURCE_PARAMS,
        ).fetchone()
        return int(row["total"]) if row is not None else 0

    def _begin_policy_integrity_generation(self, trusted_state: Mapping[str, object]) -> int:
        """Persist the pending generation; return the one it advances from.

        The pending state lands before any row is signed, so an interrupted
        advance leaves a generation the next start reconciles instead of a
        trusted set that moved only halfway.
        """

        current_generation = _mapping_int(trusted_state, "generation")
        if current_generation is None:
            raise RuntimeError("Guard policy integrity control state is invalid.")
        pending_state: dict[str, object] = {
            "cutover_complete": True,
            "generation": current_generation,
            "pending_generation": current_generation + 1,
            "version": _POLICY_INTEGRITY_CONTROL_VERSION,
        }
        if not self._store_policy_integrity_control_state(pending_state):
            raise RuntimeError("Guard could not persist the policy integrity control state.")
        return current_generation

    def _advance_policy_integrity_generation(
        self,
        connection: sqlite3.Connection,
        *,
        now: str,
        key: bytes,
        key_id: str,
        trusted_state: dict[str, object],
        force_sign_decision_ids: set[int] | None = None,
        harness: str | None = None,
    ) -> dict[str, object]:
        current_generation = self._begin_policy_integrity_generation(trusted_state)
        next_generation = current_generation + 1
        sign_ids = force_sign_decision_ids or set()
        rows = [_row_mapping(row) for row in self._load_local_policy_rows(connection, harness=harness)]
        unforced = [row for row in rows if int(row["decision_id"]) not in sign_ids]
        verified = self._verify_policy_rows(
            [PolicyRowVerifyItem(row, degraded_mode=False, trusted_generation=current_generation) for row in unforced],
            key=key,
            key_id=key_id,
        )
        still_valid = {
            int(row["decision_id"]) for row, result in zip(unforced, verified, strict=True) if result.status == "valid"
        }
        to_sign = [row for row in rows if int(row["decision_id"]) in sign_ids or int(row["decision_id"]) in still_valid]
        signatures = native_sign_policy_rows(
            guard_home=self.guard_home,
            items=[PolicyRowSignItem(row, generation=next_generation, signed_at=now) for row in to_sign],
            key=key,
            key_id=key_id,
        )
        for row, signed in zip(to_sign, signatures, strict=True):
            decision_id = int(row["decision_id"])
            connection.execute(
                """
                update policy_decisions
                set integrity_version = ?,
                    integrity_generation = ?,
                    payload_hash = ?,
                    payload_mac = ?,
                    integrity_key_id = ?,
                    signed_at = ?
                where decision_id = ?
                """,
                (
                    signed["integrity_version"],
                    signed["integrity_generation"],
                    signed["payload_hash"],
                    signed["payload_mac"],
                    signed["integrity_key_id"],
                    signed["signed_at"],
                    decision_id,
                ),
            )
        return {
            "cutover_complete": True,
            "generation": next_generation,
            "pending_generation": None,
            "version": _POLICY_INTEGRITY_CONTROL_VERSION,
        }

    def _reconcile_policy_integrity_pending_generation(
        self,
        connection: sqlite3.Connection,
        *,
        key: bytes,
        key_id: str,
        trusted_state: dict[str, object],
        generation_lock_held: bool = False,
    ) -> dict[str, object] | None:
        if trusted_state.get("pending_generation") is None:
            return trusted_state
        with ExitStack() as recovery:
            if not generation_lock_held:
                if store_connection_scope.owns_scope(cast("GuardStore", self)):
                    return None
                try:
                    recovery.enter_context(self.hold_policy_integrity_generation_lock(timeout_seconds=0))
                except OSError:
                    # A native writer may be between the pending marker and
                    # its SQL commit. Do not recover or publish around it.
                    return None
            current = self._read_policy_integrity_control_state_uncached()
            if current is None:
                raise RuntimeError("Guard policy integrity control state is invalid.")
            if current["pending_generation"] is None:
                return current
            # Use the caller's transaction. A separate reader could miss its
            # writes or observe rows from a different generation.
            next_state = native_reconcile_policy_integrity_generation(
                guard_home=self.guard_home,
                key=key,
                key_id=key_id,
                trusted_state=current,
                rows=[_row_mapping(row) for row in self._load_local_policy_rows(connection)],
            )
            if next_state != current and not self._store_policy_integrity_control_state(next_state):
                raise RuntimeError("Guard could not persist the policy integrity control state.")
            return next_state

    def _refresh_policy_integrity_state(
        self,
        connection: sqlite3.Connection,
        *,
        now: str,
        create_key: bool,
        secret_material: tuple[bytes | None, str | None] | None = None,
        allow_cutover_resign: bool = True,
        generation_lock_held: bool = False,
    ) -> dict[str, object]:
        existing = self._load_policy_integrity_state(connection) or {}
        warnings = self._policy_integrity_path_warnings()
        prefetched_trusted_state = getattr(
            self,
            "_startup_prefetched_policy_integrity_trusted_state",
            _POLICY_INTEGRITY_LOOKUP_UNSET,
        )
        using_prefetched_trusted_state = prefetched_trusted_state is not _POLICY_INTEGRITY_LOOKUP_UNSET
        if using_prefetched_trusted_state:
            trusted_state = cast(dict[str, object] | None, prefetched_trusted_state)
        else:
            trusted_state = self._load_policy_integrity_control_state(create=create_key)
        if using_prefetched_trusted_state and getattr(
            self,
            "_startup_prefetched_policy_integrity_repair_failed",
            False,
        ):
            trusted_state = None
            warnings.append(POLICY_INTEGRITY_REASON_CONTROL_UNAVAILABLE)
        prefetched_secret_material = getattr(
            self,
            "_startup_prefetched_policy_integrity_secret_material",
            _POLICY_INTEGRITY_LOOKUP_UNSET,
        )
        using_prefetched_secret_material = prefetched_secret_material is not _POLICY_INTEGRITY_LOOKUP_UNSET
        if secret_material is not None:
            raw_key, key_id = secret_material
        elif using_prefetched_secret_material:
            raw_key, key_id = cast(tuple[bytes | None, str | None], prefetched_secret_material)
        else:
            raw_key, key_id = self._policy_integrity_secret_material(create=create_key)
        secret_store = self._policy_integrity_secret_store
        if secret_store is None or self._policy_integrity_secret_store_is_unavailable(secret_store):
            warnings.append(POLICY_INTEGRITY_REASON_SYSTEM_KEYRING_UNAVAILABLE)
        elif raw_key is None or key_id is None:
            warnings.append(POLICY_INTEGRITY_REASON_KEY_UNAVAILABLE)
        if trusted_state is None:
            warnings.append(POLICY_INTEGRITY_REASON_CONTROL_UNAVAILABLE)
        recovery_deferred = False
        if (
            not warnings
            and trusted_state is not None
            and raw_key is not None
            and key_id is not None
            and not using_prefetched_trusted_state
        ):
            try:
                reconciled = self._reconcile_policy_integrity_pending_generation(
                    connection,
                    key=raw_key,
                    key_id=key_id,
                    trusted_state=trusted_state,
                    generation_lock_held=generation_lock_held,
                )
                if reconciled is None:
                    recovery_deferred = True
                else:
                    trusted_state = reconciled
            except RuntimeError:
                warnings.append(POLICY_INTEGRITY_REASON_CONTROL_UNAVAILABLE)
        has_only_signed_rows = self._count_legacy_local_policy_rows(connection) == 0
        if (
            not warnings
            and trusted_state is not None
            and not bool(trusted_state.get("cutover_complete"))
            and has_only_signed_rows
            and not using_prefetched_trusted_state
            and not recovery_deferred
        ):
            next_trusted_state = dict(trusted_state)
            next_trusted_state["cutover_complete"] = True
            if not self._store_policy_integrity_control_state(next_trusted_state):
                warnings.append(POLICY_INTEGRITY_REASON_CONTROL_UNAVAILABLE)
            else:
                trusted_state = next_trusted_state
        mode = POLICY_INTEGRITY_MODE_PROTECTED if not warnings else POLICY_INTEGRITY_MODE_DEGRADED
        cutover_complete = bool(trusted_state.get("cutover_complete")) if trusted_state is not None else False
        enforcement = POLICY_INTEGRITY_ENFORCEMENT_ENFORCE
        payload: dict[str, object] = {
            "backend": self._policy_integrity_backend_name(),
            "cutover_complete": cutover_complete,
            "degraded_reasons": list(dict.fromkeys(warnings)),
            "enforcement": enforcement,
            "generation": trusted_state.get("generation") if trusted_state is not None else None,
            "key_id": key_id,
            "mode": mode,
        }
        if payload != existing and not recovery_deferred:
            self._store_policy_integrity_state(connection, payload, now=now)
            self._queue_policy_integrity_state_notification(connection, payload)
        return payload

    def _prepare_startup_prefetched_policy_integrity_state(self) -> None:
        try:
            self._prepare_startup_prefetched_policy_integrity_state_with_resident()
        except NativePolicyIntegrityUnavailableError:
            # No row was verified, so the prefetched state is never trusted.
            self._startup_prefetched_policy_integrity_repair_failed = True

    def _prepare_startup_prefetched_policy_integrity_state_with_resident(self) -> None:
        prefetched_trusted_state = getattr(
            self,
            "_startup_prefetched_policy_integrity_trusted_state",
            _POLICY_INTEGRITY_LOOKUP_UNSET,
        )
        prefetched_secret_material = getattr(
            self,
            "_startup_prefetched_policy_integrity_secret_material",
            _POLICY_INTEGRITY_LOOKUP_UNSET,
        )
        if (
            prefetched_trusted_state is _POLICY_INTEGRITY_LOOKUP_UNSET
            or prefetched_secret_material is _POLICY_INTEGRITY_LOOKUP_UNSET
        ):
            return
        trusted_state = cast(dict[str, object] | None, prefetched_trusted_state)
        if trusted_state is None:
            return
        raw_key, key_id = cast(tuple[bytes | None, str | None], prefetched_secret_material)
        if raw_key is None or key_id is None:
            return

        def compute_prepared_state(base_state: dict[str, object]) -> tuple[dict[str, object], bool]:
            with self._hold_storage_gate(exclusive=False):
                connect_timeout_seconds = sqlite_connect_timeout_seconds()
                connection = sqlite3.connect(self.path, timeout=connect_timeout_seconds)
                try:
                    connection.execute(f"pragma busy_timeout={int(connect_timeout_seconds * 1000)}")
                    local_row = connection.execute(
                        "select 1 from policy_decisions "
                        f"where source not in {_REMOTE_POLICY_SOURCE_PLACEHOLDERS} limit 1",
                        _REMOTE_POLICY_SOURCE_PARAMS,
                    ).fetchone()
                finally:
                    connection.close()
                if local_row is None:
                    return _prepared_state_without_local_rows(base_state), True
                return native_prepare_policy_integrity_generation(
                    guard_home=self.guard_home,
                    store_path=self.path,
                    key=raw_key,
                    key_id=key_id,
                    trusted_state=base_state,
                )

        prepared_state, still_matches = compute_prepared_state(trusted_state)
        current_trusted_state = self._load_policy_integrity_control_state(create=False)
        if current_trusted_state is None:
            if prepared_state == trusted_state and still_matches:
                self._startup_prefetched_policy_integrity_trusted_state = trusted_state
                return
            self._startup_prefetched_policy_integrity_repair_failed = True
            return
        if current_trusted_state != trusted_state:
            trusted_state = dict(current_trusted_state)
            prepared_state, _ = compute_prepared_state(trusted_state)
        if prepared_state == trusted_state:
            self._startup_prefetched_policy_integrity_trusted_state = trusted_state
            return
        if self._store_policy_integrity_control_state(prepared_state):
            self._startup_prefetched_policy_integrity_trusted_state = prepared_state
            return
        self._startup_prefetched_policy_integrity_repair_failed = True

    def _policy_integrity_result_for_row(
        self,
        row: sqlite3.Row,
        *,
        mode: str,
        key: bytes | None,
        key_id: str | None,
        trusted_generation: int | None = None,
    ) -> PolicyIntegrityVerificationResult:
        return self._policy_integrity_results_for_rows(
            [row],
            mode=mode,
            key=key,
            key_id=key_id,
            trusted_generation=trusted_generation,
        )[0]

    def _policy_integrity_results_for_rows(
        self,
        rows: Sequence[sqlite3.Row],
        *,
        mode: str,
        key: bytes | None,
        key_id: str | None,
        trusted_generation: int | None = None,
    ) -> list[PolicyIntegrityVerificationResult]:
        """One result per row; remote rows are valid, local rows go to the resident in one batch."""

        local = [
            _row_mapping(row)
            for row in rows
            if not is_remote_policy_source(str(row["source"]) if row["source"] is not None else None)
        ]
        verified = iter(
            self._verify_policy_rows(
                [
                    PolicyRowVerifyItem(row, degraded_mode=mode != "protected", trusted_generation=trusted_generation)
                    for row in local
                ],
                key=key,
                key_id=key_id,
            )
        )
        return [
            PolicyIntegrityVerificationResult(status="valid")
            if is_remote_policy_source(str(row["source"]) if row["source"] is not None else None)
            else next(verified)
            for row in rows
        ]

    def _verify_policy_rows(
        self,
        items: Sequence[PolicyRowVerifyItem],
        *,
        key: bytes | None,
        key_id: str | None,
    ) -> list[PolicyIntegrityVerificationResult]:
        return native_verify_policy_rows(guard_home=self.guard_home, items=items, key=key, key_id=key_id)

    def _repair_store_permissions(self) -> None:
        _set_private_mode_compat(self.guard_home, _GUARD_STORE_PRIVATE_DIR_MODE)
        for candidate in (
            self.path,
            self.guard_home / "guard.db-journal",
            self.guard_home / "guard.db-shm",
            self.guard_home / "guard.db-wal",
        ):
            if candidate.exists():
                _set_private_mode_compat(candidate, _GUARD_STORE_PRIVATE_FILE_MODE)


def _prepared_state_without_local_rows(trusted_state: dict[str, object]) -> dict[str, object]:
    """Startup's control state for a store with no local rows: a pending
    generation completes and cutover is complete, as no row could disagree."""

    generation = _mapping_int(trusted_state, "generation")
    pending_generation = trusted_state.get("pending_generation")
    if generation is not None and isinstance(pending_generation, int) and pending_generation > generation:
        return {
            "cutover_complete": True,
            "generation": pending_generation,
            "pending_generation": None,
            "version": _POLICY_INTEGRITY_CONTROL_VERSION,
        }
    return {**trusted_state, "cutover_complete": True}
