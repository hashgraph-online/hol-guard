from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, suppress
from hashlib import sha256
from pathlib import Path

import pytest

# Hold on to the top-level ``ci`` folder. It has no ``__init__.py``, so once a
# test puts ``scripts`` on the import path, a first import would find ``scripts/ci``.
import ci  # noqa: F401
from tests.daemon_control_patching import patch_daemon_global
from tests.disk_sync import skip_disk_flushes
from tests.durable_fixture_root import durable_tmp_path  # noqa: F401
from tests.guard_test_invariants import TEST_INVARIANTS, invariant_markers_for_nodeid
from tests.home_isolation import isolate_user_home
from tests.outbound_network_guard import outbound_network_attempts

# Before any Guard module computes a default home or a test spawns a helper.
isolate_user_home()
skip_disk_flushes()

pytest_plugins = [
    "tests.bundle_first_cloud",
    "tests.approval_mode_fixtures",
    "tests.approval_reuse_fixtures",
    "tests.containment_resident",
    "tests.hook_environment_fixtures",
    "tests.native_runtime_fixtures",
    "tests.native_object_runtime",
    "tests.native_resident_teardown",
    "tests.optional_command_catalog_fixtures",
    "tests.network_trust_fixtures",
    "tests.cloud_json_request_fixtures",
]

SRC_PATH = Path(__file__).resolve().parents[1] / "src"
SUPPORT_PATH = Path(__file__).resolve().parent / "support"

use_installed_package = os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") == "1"
if not use_installed_package and str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))
if str(SUPPORT_PATH) not in sys.path:
    sys.path.insert(0, str(SUPPORT_PATH))


# `scripts/ci` is a regular package and the root `ci` is not, so once a test puts
# `scripts` on the path a later `import ci.gauntlet` would find the wrong one.
import ci.native_runtime  # noqa: E402, F401

# The runtime refuses to compile an uninstalled bundle unless a caller that owns
# a checkout stages it. The suite runs against this checkout, so it registers one.
from tests.development_authoring_staging import register_checkout_staging  # noqa: E402

register_checkout_staging()

existing_pythonpath = os.environ.get("PYTHONPATH", "")
pythonpath_entries = [entry for entry in existing_pythonpath.split(os.pathsep) if entry]
source_paths = (SUPPORT_PATH,) if use_installed_package else (SUPPORT_PATH, SRC_PATH)
pythonpath_prefix = [str(path) for path in source_paths if str(path) not in pythonpath_entries]
if pythonpath_prefix:
    os.environ["PYTHONPATH"] = os.pathsep.join([*pythonpath_prefix, *pythonpath_entries])

# Unit tests must never open real browser tabs. The flag is assigned at import
# time so it is also inherited by helpers spawned from session-scoped fixtures,
# and so an inherited value cannot silently re-enable launches.
os.environ["HOL_GUARD_TEST_DISABLE_BROWSER_OPEN"] = "1"
os.environ.pop("HOL_GUARD_TEST_ALLOW_BROWSER_OPEN", None)

# Fixtures carry production Guard Cloud URLs and tokens that are not valid
# there, so no test may reach a public host. Inside this process the socket
# guard below refuses it; a fake that stands in for the transport never opens a
# socket and is unaffected. The flag carries the rule to supply-chain egress in
# helpers a test spawns, and to archive fetches the native runtime makes, which
# no Python socket guard can see. Tests that need Cloud answers serve them from loopback.
os.environ["HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY"] = "1"

_session_network_guard = ExitStack()


def pytest_sessionstart(session: pytest.Session) -> None:
    # Session-wide rather than per test: background threads a test leaves
    # running are still covered after its own fixtures are torn down.
    _session_network_guard.enter_context(outbound_network_attempts())


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    _session_network_guard.close()


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "native_route_unpinned: exercise the real route transport, skipping the default-off route pinning",
    )
    config.addinivalue_line(
        "markers",
        "native_launcher_unpinned: exercise real native launcher selection, skipping the built-runtime test pin",
    )


@pytest.fixture(autouse=True)
def _default_unit_test_native_mode(monkeypatch: pytest.MonkeyPatch) -> bool:
    """Use the compiled authority in native regression jobs.

    A caller's explicit mode is preserved, including deliberate unavailable
    runtime tests. Regression CI supplies an exact native binary; defaulting
    those jobs to ``auto`` would not pin the implementation they must test.
    Ordinary isolated unit runs retain the explicit fail-safe surface.
    """

    monkeypatch.setenv("HOL_GUARD_TEST_MODE", "1")
    monkeypatch.setenv("HOL_GUARD_NATIVE_DIAGNOSTIC", "1")
    monkeypatch.setenv("HOL_GUARD_RESIDENT_TEST_SEAMS", "1")
    # Catalog sync ships on. Tests that exercise it opt in explicitly, so the
    # rest keep a runtime session without catalog posture.
    if "GUARD_EXTENSION_CATALOG_SYNC_V1" not in os.environ:
        monkeypatch.setenv("GUARD_EXTENSION_CATALOG_SYNC_V1", "false")
    if "HOL_GUARD_NATIVE" not in os.environ:
        regression = os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1"
        monkeypatch.setenv("HOL_GUARD_NATIVE", "force" if regression else "auto")
        return not regression
    return False


@pytest.fixture(autouse=True)
def _fresh_alpha_tag_answers() -> Iterator[None]:
    """Start each test without alpha tag answers remembered by an earlier one."""
    from codex_plugin_scanner.guard.cli.update_alpha_tag_lookup import forget_alpha_tag_answers

    forget_alpha_tag_answers()
    yield
    forget_alpha_tag_answers()


@pytest.fixture(autouse=True)
def _offline_core_build_lookup(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Leave Core build availability unknown, so no test asks GitHub about it."""
    from codex_plugin_scanner.guard.cli import update_desktop_core_published as published

    published.forget_core_build_answers()
    monkeypatch.setattr(published, "lookup_core_build", lambda _url, _policy, *, deadline: None)
    yield
    published.forget_core_build_answers()


@pytest.fixture(autouse=True)
def _fresh_verified_runtime_copy() -> Iterator[None]:
    """Start each test without the process's reused runtime copy."""
    from codex_plugin_scanner.guard.extension_builder import native_executable_root

    native_executable_root.release_copies()
    yield
    native_executable_root.release_copies()


@pytest.fixture(autouse=True)
def _fresh_command_queue_auth_context() -> Iterator[None]:
    """Resolve the command queue's Cloud sign-in afresh in each test."""
    from codex_plugin_scanner.guard.runtime import command_queue_auth

    command_queue_auth.clear_command_queue_auth_context_cache()
    yield
    command_queue_auth.clear_command_queue_auth_context_cache()


@pytest.fixture(autouse=True)
def _checkout_runtime_judges_distribution(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let a source checkout validate distribution roots with the pinned runtime."""
    from tests.native_distribution_support import route_distribution

    route_distribution(monkeypatch)


@pytest.fixture(autouse=True)
def _no_fleet_runtime_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep receipt-sync tests off the real runtime probe; its own tests stub ``_observe``."""
    from codex_plugin_scanner.guard.runtime import fleet_posture_runtimes

    def unavailable(_context: object, _now: object) -> None:
        raise RuntimeError("runtime probe disabled in tests")

    monkeypatch.setattr(fleet_posture_runtimes, "_observe", unavailable)


@pytest.fixture(autouse=True)
def _ungated_background_loops(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run background loops as if no runtime ledger answered.

    The ledger outlives a test's process state, so a test that runs a loop
    twice would otherwise see the second run held back. Its own tests install
    a ledger of their own.
    """
    from codex_plugin_scanner.guard.runtime_health import background_loop_gate

    monkeypatch.setattr(background_loop_gate, "_ask", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(background_loop_gate, "_settled", set())


@pytest.fixture(autouse=True)
def _fresh_native_answer_caches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep reused native answers from crossing tests that stub native replies."""
    from codex_plugin_scanner.guard.catalog_delivery import installed_bundle, object_native

    for module in (installed_bundle, object_native):
        monkeypatch.setattr(module, "_ANSWERS", type(module._ANSWERS)())


@pytest.fixture(autouse=True)
def _fresh_resident_health_circuit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start each test with a closed resident circuit.

    Health is keyed by runtime digest and Guard home, and tests that share the
    default home would otherwise inherit failures an earlier test recorded.
    """
    from codex_plugin_scanner.guard import native_runtime_resilience

    monkeypatch.setattr(native_runtime_resilience, "_STATES", type(native_runtime_resilience._STATES)())


@pytest.fixture(autouse=True)
def _runtime_session_over_urllib(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Send the runtime session upload through the urllib a test fakes.

    Mark a test ``native_runtime_session`` to post it with the native command.
    Guard events and pain signals answer as an empty queue unless the test is
    marked ``native_guard_events``.
    """

    native_session = request.node.get_closest_marker("native_runtime_session") is not None
    native_events = request.node.get_closest_marker("native_guard_events") is not None
    if native_session and native_events:
        return
    from codex_plugin_scanner.guard.runtime import cloud_bundle_sync
    from tests.support.runtime_session_transport import runtime_session_over_urllib

    monkeypatch.setattr(
        cloud_bundle_sync,
        "cloud_event_sync",
        runtime_session_over_urllib(
            cloud_bundle_sync.cloud_event_sync,
            native_session=native_session,
            native_events=native_events,
        ),
    )


@pytest.fixture(autouse=True)
def _receipt_upload_over_urllib(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Send the receipt upload through the urllib a test fakes.

    Mark a test ``native_receipt_upload`` to upload with the native command.
    """

    if request.node.get_closest_marker("native_receipt_upload") is not None:
        return
    from codex_plugin_scanner.guard.runtime import cloud_bundle_sync
    from tests.support.receipt_upload_transport import receipt_upload_over_urllib

    monkeypatch.setattr(
        cloud_bundle_sync,
        "cloud_receipt_upload",
        receipt_upload_over_urllib(cloud_bundle_sync.cloud_receipt_upload),
    )


@pytest.fixture(autouse=True)
def _python_cursor_hook_bridge(monkeypatch: pytest.MonkeyPatch) -> None:
    """Install Cursor hooks with the Python bridge argv.

    Subprocess installers copy os.environ and do not see a monkeypatched
    function, so the launcher reads this value as the Python bridge pin.
    """

    monkeypatch.setenv("HOL_GUARD_CURSOR_HOOK_BRIDGE", "python")


@pytest.fixture(autouse=True)
def _fetch_pi_hook_bridge(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Generate Pi and Oh My Pi extensions that post to the daemon themselves.

    Pi extension tests stub the extension's ``fetch``. Tests marked
    ``native_pi_hook_bridge`` keep the native runtime selection.
    """

    if request.node.get_closest_marker("native_pi_hook_bridge") is not None:
        return
    # Subprocess installers copy os.environ and do not see a monkeypatched
    # function, so the generated source pins the daemon request by value.
    monkeypatch.setenv("HOL_GUARD_PI_HOOK_BRIDGE", "fetch")


@pytest.fixture(autouse=True)
def _python_mcp_proxy_launcher(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Install MCP proxies with the Python launcher argv unless a test opts in.

    Most install and refresh tests pin the Python proxy entry. Tests marked
    ``native_mcp_relay`` keep the native relay selection. The native runtime
    picks the relay from the runtime the caller stamp reports, so the stamp
    stops advertising the relay feature.
    """

    if request.node.get_closest_marker("native_mcp_relay") is not None:
        return
    from codex_plugin_scanner.guard import native_caller

    advertised = native_caller._native_runtime

    def without_relay(deadline: float | None = None) -> dict[str, object] | None:
        runtime = advertised(deadline)
        if runtime is None:
            return None
        features = [
            feature
            for feature in runtime["features"]  # type: ignore[union-attr]
            if feature not in {"mcp-stdio-relay-v1", "mcp-stdio-relay-no-python-handoff-v1"}
        ]
        return {**runtime, "features": features}

    monkeypatch.setattr(native_caller, "_native_runtime", without_relay)


_session_daemon_runtime_fingerprint: list[str] = []
_daemon_runtime_fingerprint_attempts: list[None] = []


@pytest.fixture(autouse=True)
def _pinned_daemon_runtime_fingerprint(monkeypatch: pytest.MonkeyPatch) -> None:
    """Answer the daemon runtime identity from one measurement per session.

    The runtime measures it with a native call, which a test that fakes
    ``subprocess.Popen`` would intercept. The measurement runs before the
    test's own fakes and is retried by the next few tests when a loaded
    runner times it out: a stand-in digest would never match the identity a
    real daemon child measures, so a failed measurement leaves the memo for
    the daemon code to fill. Tests of the measurement reset the memo
    themselves.
    """
    from codex_plugin_scanner.guard import native_daemon_manage as manager

    if not _session_daemon_runtime_fingerprint:
        if len(_daemon_runtime_fingerprint_attempts) >= 3:
            return
        _daemon_runtime_fingerprint_attempts.append(None)
        monkeypatch.setattr(manager, "_runtime_fingerprint_cache", None)
        try:
            fingerprint = manager._current_guard_daemon_runtime_fingerprint()
        except (OSError, RuntimeError, ValueError):
            return
        _session_daemon_runtime_fingerprint.append(fingerprint)
    monkeypatch.setattr(manager, "_runtime_fingerprint_cache", _session_daemon_runtime_fingerprint[0])


@pytest.fixture(autouse=True)
def _reset_registry_cache() -> None:
    """A registry document one test cached must not answer another test."""
    from codex_plugin_scanner.guard.native_supply_chain_registry_cache import REGISTRY_CACHE

    REGISTRY_CACHE.clear()


@pytest.fixture(autouse=True)
def _reset_last_bound_digest_home(monkeypatch: pytest.MonkeyPatch) -> None:
    """A guard home one test bound must not answer another test's unbound digests.

    The remembered home outlives its test's temporary directory; a later test
    that binds none would otherwise ask the resident about a deleted home.
    """
    from codex_plugin_scanner.guard import native_context

    monkeypatch.setattr(native_context, "_last_bound_home", None)


@pytest.fixture(autouse=True)
def _default_off_daemon_route_policy(
    request: pytest.FixtureRequest,
    _default_unit_test_native_mode: bool,
) -> None:
    """Keep daemon route and Origin policy native in default-off local runs.

    The daemon's route policy is resident-owned and fails closed without a
    runtime, which is correct for production and for tests that pin ``off``
    explicitly (those use ``native_route_policy_with_hooks_off`` themselves).
    A local run that merely inherited the conftest ``off`` default and names a
    runtime binary gets the same route-transport pinning, so daemon tests that
    do not care about hook mode still reach their assertions. Without a
    binary nothing is pinned and the gate still fails closed.
    """

    binary = os.environ.get("HOL_GUARD_NATIVE_BINARY")
    if request.node.get_closest_marker("native_route_unpinned"):
        return
    if _default_unit_test_native_mode and binary and os.path.isfile(binary):
        request.getfixturevalue("native_route_policy_with_hooks_off")


@pytest.fixture(autouse=True)
def _isolate_native_resident_launch(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the native resident's process launch independent of test doubles.

    Daemon tests replace ``subprocess.Popen`` on the shared module to fake the
    process they spawn, while lifecycle decisions ask the native resident, which
    is itself launched through ``subprocess``. Give the resident client a
    private snapshot taken before any double is installed so only the code
    under test sees the fake. Native transport tests own that surface and
    patch it deliberately.
    """

    if request.module.__name__.rsplit(".", 1)[-1].startswith("test_native"):
        return
    import subprocess
    import types

    from codex_plugin_scanner.guard import native_resident_stream

    monkeypatch.setattr(native_resident_stream, "subprocess", types.SimpleNamespace(**vars(subprocess)))


@pytest.fixture(autouse=True)
def _scoped_guard_cli_facade_test_overrides(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    from tests.guard_cli_facade_isolation import scoped_guard_cli_overrides

    with scoped_guard_cli_overrides(monkeypatch, request.module):
        yield


class _GuardCommandsProxy:
    """Patch target that rebinds a symbol in every loaded guard module.

    The hook pipeline is split across ``commands_*``/``commands_support_*``
    modules that share bindings through the ``commands_support`` union, so a
    name patched on ``cli.commands`` alone would never reach the moved call
    sites. ``monkeypatch.setattr(guard_commands_module, name, value)`` fans
    the rebind out to every loaded ``codex_plugin_scanner`` module that holds
    the same object, and restores through the same fan-out on teardown.
    """

    @staticmethod
    def _original(name: str) -> object:
        sentinel = object()
        commands = sys.modules.get("codex_plugin_scanner.guard.cli.commands")
        if commands is not None:
            value = getattr(commands, name, sentinel)
            if value is not sentinel:
                return value
        for module in list(sys.modules.values()):
            if not getattr(module, "__name__", "").startswith("codex_plugin_scanner"):
                continue
            value = getattr(module, name, sentinel)
            if value is not sentinel:
                return value
        raise AttributeError(name)

    def __getattr__(self, name: str) -> object:
        return self._original(name)

    def __setattr__(self, name: str, value: object) -> None:
        original = self._original(name)
        for module in list(sys.modules.values()):
            if not getattr(module, "__name__", "").startswith("codex_plugin_scanner"):
                continue
            if getattr(module, name, None) is original:
                setattr(module, name, value)


guard_commands_module = _GuardCommandsProxy()


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--validate-test-invariants",
        action="store_true",
        default=False,
        help="fail collection when a protected invariant no longer resolves to a concrete test",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    fault_injection_enabled = os.environ.get("GUARD_FAULT_INJECTION") == "1"
    for item in items:
        for marker in invariant_markers_for_nodeid(item.nodeid):
            item.add_marker(marker)
        if not fault_injection_enabled and item.get_closest_marker("fault_injection") is not None:
            item.add_marker(pytest.mark.skip(reason="requires GUARD_FAULT_INJECTION=1"))

    if not config.getoption("--validate-test-invariants"):
        return
    collected = {item.nodeid for item in items}
    missing = [
        invariant
        for invariant in TEST_INVARIANTS
        if not any(nodeid == invariant.selector or nodeid.startswith(f"{invariant.selector}[") for nodeid in collected)
    ]
    if missing:
        details = ", ".join(f"{invariant.invariant_id} ({invariant.selector})" for invariant in missing)
        raise pytest.UsageError(f"Protected test invariants are missing from collection: {details}")


_DAEMON_HOME_MARKERS = frozenset({"daemon-state.json", "daemon-wake-reservation.json"})


def _test_guard_homes_with_daemon_state(root: Path) -> set[Path]:
    guard_homes: set[Path] = set()
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False) and entry.name in _DAEMON_HOME_MARKERS:
                            guard_homes.add(Path(entry.path).parent)
                    except OSError:
                        continue
        except OSError:
            continue
    return guard_homes


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_teardown(item: pytest.Item, nextitem: pytest.Item | None) -> Iterator[None]:
    """Retire Guard daemons launched from the completed test's temporary tree."""
    del nextitem
    test_tmp_path = item.funcargs.get("tmp_path")
    yield
    if not isinstance(test_tmp_path, Path):
        return

    from codex_plugin_scanner.guard.native_daemon_lifecycle import NativeDaemonLifecycleError
    from codex_plugin_scanner.guard.native_daemon_manage import (
        guard_daemon_retirement_is_complete,
        retire_all_guard_daemons_for_home,
    )

    # The per-test native mode is already undone here; the lifecycle decisions
    # that identify the daemons to retire need the same compiled authority.
    guard_homes = sorted(_test_guard_homes_with_daemon_state(test_tmp_path))
    deadline = time.monotonic() + _DAEMON_WAKE_SETTLE_SECONDS
    woken_homes = _wait_for_detached_daemon_wakes(guard_homes, deadline)
    retirement = _DaemonRetirement(
        retire_all_guard_daemons_for_home,
        guard_daemon_retirement_is_complete,
        NativeDaemonLifecycleError,
        woken_homes,
        deadline,
    )
    if guard_homes and "HOL_GUARD_NATIVE" not in os.environ and os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        os.environ["HOL_GUARD_NATIVE"] = "force"
        os.environ["HOL_GUARD_TEST_MODE"] = "1"
        try:
            retirement.run(guard_homes)
        finally:
            os.environ.pop("HOL_GUARD_NATIVE", None)
            os.environ.pop("HOL_GUARD_TEST_MODE", None)
        return
    retirement.run(guard_homes)


# A hook that finds no live daemon reserves a detached `guard daemon ensure`
# and returns at once. That launch can finish after the test does, so
# retirement waits for the reservation to clear and then retries until no
# daemon, pending launch or process remains for that home.
_DAEMON_WAKE_SETTLE_SECONDS = 15.0


def _wait_for_detached_daemon_wakes(guard_homes: list[Path], deadline: float) -> frozenset[Path]:
    woken = frozenset(guard_home for guard_home in guard_homes if _daemon_wake_reserved(guard_home))
    waking = list(woken)
    while waking and time.monotonic() < deadline:
        time.sleep(0.1)
        waking = [guard_home for guard_home in waking if _daemon_wake_reserved(guard_home)]
    return woken


def _daemon_wake_reserved(guard_home: Path) -> bool:
    try:
        reservation = json.loads((guard_home / "daemon-wake-reservation.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(reservation, dict) and bool(reservation.get("token"))


class _DaemonRetirement:
    def __init__(
        self,
        retire: Callable[[Path], object],
        is_complete: Callable[[Path], bool],
        unavailable: type[Exception],
        woken_homes: frozenset[Path],
        deadline: float,
    ) -> None:
        self._retire = retire
        self._is_complete = is_complete
        self._unavailable = unavailable
        self._woken_homes = woken_homes
        self._deadline = deadline

    def run(self, guard_homes: list[Path]) -> None:
        for guard_home in guard_homes:
            self._retire_home(guard_home)

    def _retire_home(self, guard_home: Path) -> None:
        # Best-effort cleanup: an unavailable native authority must not mask the test result.
        with suppress(self._unavailable):
            self._retire(guard_home)
            # Only a home a detached wake touched is retried: fixture state
            # files with made-up pids never read as retired.
            while guard_home in self._woken_homes and not self._is_complete(guard_home):
                if time.monotonic() >= self._deadline:
                    return
                time.sleep(0.2)
                self._retire(guard_home)


@pytest.fixture(autouse=True)
def _reset_guard_sync_resolver_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """Undo any _resolve_guard_sync_auth_context override leaked by _seed_guard_cloud."""
    from codex_plugin_scanner.guard.runtime import runner as guard_runner_module

    monkeypatch.setattr(
        guard_runner_module,
        "_resolve_guard_sync_auth_context",
        guard_runner_module._resolve_guard_sync_auth_context,
    )
    guard_runner_module._test_sync_auth_context_override = None


@pytest.fixture(autouse=True)
def _isolate_lifecycle_authority_home(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    """Keep lifecycle authorization independent from the developer's real Guard state."""
    from codex_plugin_scanner.guard.cli import commands_lifecycle_gate

    node_digest = sha256(request.node.nodeid.encode()).hexdigest()[:24]
    user_home = tmp_path_factory.getbasetemp() / "lifecycle-authority" / node_digest
    monkeypatch.setattr(commands_lifecycle_gate, "trusted_user_home", lambda: user_home)


@pytest.fixture(autouse=True)
def _isolate_trust_attestation_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear trust attestation env vars so tests don't inherit the developer's shell config."""
    for key in (
        "GUARD_AIBOM_TRUST_ATTESTATION_V2",
        "GUARD_AIBOM_TRUST_ATTESTATION_PRIVATE_KEY",
        "GUARD_AIBOM_TRUST_ATTESTATION_KEY_ID",
        "GUARD_AIBOM_TRUST_ATTESTATION_HEADLESS_SHORT_LIVED",
    ):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture(autouse=True)
def _isolate_daemon_headless_queue(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Queue headless Cloud sync only in tests that exercise it."""
    if request.node.get_closest_marker("daemon_headless_queue") is None:
        patch_daemon_global(
            monkeypatch,
            "_queue_headless_cloud_sync",
            lambda *, store: {
                "status": "not_configured",
                "message": "Cloud sync is isolated for this test.",
            },
        )


class _FakeSystemKeyringModule:
    def __init__(self) -> None:
        self._secrets: dict[tuple[str, str], str] = {}
        self._lock: threading.RLock = threading.RLock()

    @staticmethod
    def _store_path() -> Path | None:
        value = os.environ.get("HOL_GUARD_TEST_KEYRING_FILE", "").strip()
        return Path(value) if value else None

    def _load(self) -> dict[tuple[str, str], str]:
        store_path = self._store_path()
        if store_path is None or not store_path.is_file():
            return dict(self._secrets)
        payload = json.loads(store_path.read_text(encoding="utf-8"))
        return {
            (str(service_name), str(secret_id)): str(secret_value)
            for service_name, secrets in payload.items()
            if isinstance(service_name, str) and isinstance(secrets, dict)
            for secret_id, secret_value in secrets.items()
            if isinstance(secret_id, str) and isinstance(secret_value, str)
        }

    def _persist(self, secrets: dict[tuple[str, str], str]) -> None:
        self._secrets = dict(secrets)
        store_path = self._store_path()
        if store_path is None:
            return
        payload: dict[str, dict[str, str]] = {}
        for (service_name, secret_id), secret_value in secrets.items():
            payload.setdefault(service_name, {})[secret_id] = secret_value
        store_path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = store_path.with_name(f".{store_path.name}.{os.getpid()}.{id(self)}.tmp")
        try:
            _ = temporary_path.write_text(
                json.dumps(payload, sort_keys=True, separators=(",", ":")),
                encoding="utf-8",
            )
            _ = temporary_path.replace(store_path)
        finally:
            temporary_path.unlink(missing_ok=True)

    @staticmethod
    def get_keyring():
        class _Backend:
            priority = 1

        return _Backend()

    def set_password(self, service_name: str, secret_id: str, value: str) -> None:
        with self._lock:
            secrets = self._load()
            secrets[(service_name, secret_id)] = value
            self._persist(secrets)

    def get_password(self, service_name: str, secret_id: str) -> str | None:
        with self._lock:
            return self._load().get((service_name, secret_id))

    def delete_password(self, service_name: str, secret_id: str) -> None:
        with self._lock:
            secrets = self._load()
            secrets.pop((service_name, secret_id), None)
            self._persist(secrets)


@pytest.fixture
def simulated_native_posture_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    """Model the posture receipts in tests whose synthetic resident only returns in-memory ACKs."""
    from codex_plugin_scanner.guard import native_policy_snapshot_publication as publication

    from .native_resident_confirmation_support import resident_confirmed

    def commit(_path, home, *, postures, resident_confirmation, **_kwargs):
        samples = resident_confirmation["before"] or resident_confirmation["observed"]
        if samples and not resident_confirmed(home, **resident_confirmation):
            raise publication.NativePolicySnapshotError("native_policy_snapshot_resident_changed")
        return postures

    monkeypatch.setattr(publication, "posture_commit_runtime", lambda path, _features: path)
    monkeypatch.setattr(publication, "sidecar_generation_to_retire", lambda *_a, **_kw: None)
    monkeypatch.setattr(publication, "commit_native_harness_postures", commit)


@pytest.fixture
def install_fake_system_keyring(monkeypatch: pytest.MonkeyPatch) -> Callable[[], _FakeSystemKeyringModule]:
    from codex_plugin_scanner.guard.store import SystemKeyringSecretStore

    def _install() -> _FakeSystemKeyringModule:
        module = _FakeSystemKeyringModule()
        monkeypatch.setattr(SystemKeyringSecretStore, "_load_keyring_module", staticmethod(lambda: module))
        monkeypatch.setattr(
            SystemKeyringSecretStore,
            "_macos_default_keychain_is_usable",
            classmethod(lambda cls: True),
        )
        return module

    return _install


@pytest.fixture
def allow_transient_shell_profile_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import shims as guard_shims_module

    monkeypatch.setattr(guard_shims_module, "_is_transient_path", lambda _path: False)


_FAKE_SYSTEM_KEYRING_DISABLED_FILES = {
    "test_guard_store_migrations.py",
}


@pytest.fixture(autouse=True)
def _policy_integrity_keyring_for_selected_tests(
    request: pytest.FixtureRequest,
    install_fake_system_keyring,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    if request.node.path.name in _FAKE_SYSTEM_KEYRING_DISABLED_FILES:
        return
    monkeypatch.setenv("HOL_GUARD_TEST_KEYRING_FILE", str(tmp_path / "fake-system-keyring.json"))
    install_fake_system_keyring()


@pytest.fixture
def seed_connected_oauth_without_entitlement() -> Callable[[object], None]:
    from codex_plugin_scanner.guard.store import GuardStore

    def _seed(store: GuardStore) -> None:
        store.set_oauth_local_credentials(
            issuer="https://hol.org",
            client_id="guard-local-daemon",
            refresh_token="refresh-token-1",
            dpop_private_key_pem="private-key",
            dpop_public_jwk={"kty": "EC", "crv": "P-256", "x": "x-value", "y": "y-value"},
            dpop_public_jwk_thumbprint="thumbprint-1",
            grant_id="grant-1",
            machine_id="machine-1",
            workspace_id="workspace-1",
            now="2026-06-05T01:39:51+00:00",
        )
        store.record_guard_connect_pairing_completed(
            sync_url="https://hol.org/api/guard/receipts/sync",
            allowed_origin="https://hol.org",
            now="2026-06-05T01:39:51+00:00",
            request_id="connect-1",
        )

    return _seed
