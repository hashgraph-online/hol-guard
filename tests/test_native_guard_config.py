"""Parity and fail-closed behavior of the native Guard configuration loader."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_guard_config
from codex_plugin_scanner.guard.config import ConfigFileTrustError, load_guard_config
from codex_plugin_scanner.guard.native_guard_config import load_native_guard_config

_CASES = json.loads((Path(__file__).parent / "fixtures" / "guard_config_parity.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _fresh_memo() -> None:
    with native_guard_config._MEMO_LOCK:
        native_guard_config._MEMO.clear()
        native_guard_config._RESOLVE_MEMO.clear()


def _prepare(root: Path, case: dict[str, object]) -> tuple[Path, Path | None]:
    (root / "home").mkdir()
    (root / "ws").mkdir()
    files = case["files"]
    assert isinstance(files, dict)
    for relative, text in files.items():
        (root / relative).write_text(text, encoding="utf-8")
    workspace = root / "ws" if any(key.startswith("ws/") for key in files) else None
    return root / "home", workspace


@pytest.mark.parametrize("case", _CASES, ids=[case["name"] for case in _CASES])
def test_native_loader_matches_recorded_python_results(tmp_path: Path, case: dict[str, object]) -> None:
    guard_home, workspace = _prepare(tmp_path, case)
    expected = case["expected"]
    assert isinstance(expected, dict)
    if "config" in expected:
        loaded = load_native_guard_config(
            guard_home, workspace, require_canonical_workspace=False, managed=case["managed"]
        )
        assert loaded == expected["config"]
    else:
        with pytest.raises(ConfigFileTrustError):
            load_native_guard_config(guard_home, workspace, require_canonical_workspace=False, managed=case["managed"])


def test_load_guard_config_builds_dataclass_from_native_fields(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text('mode = "enforce"\nsecurity_level = "strict"\n', encoding="utf-8")

    config = load_guard_config(tmp_path)

    assert config.mode == "enforce"
    assert config.security_level == "strict"
    assert isinstance(config.runtime_detector_disabled_ids, tuple)


def test_loader_fails_closed_when_runtime_is_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("codex_plugin_scanner.guard.native_runtime._run_native_process", lambda *a, **k: None)
    with pytest.raises(ConfigFileTrustError):
        load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)


def test_loader_rejects_malformed_native_responses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for output in (
        "not json",
        "[]",
        '{"ok":true}',
        '{"ok":true,"config":[]}',
        '{"ok":false,"error":"config_malformed"}',
    ):
        monkeypatch.setattr(
            "codex_plugin_scanner.guard.native_runtime._run_native_process", lambda *a, _o=output, **k: _o
        )
        with pytest.raises(ConfigFileTrustError):
            load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)


def _age_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend a minute has passed so freshly written files leave the racy window."""

    real = time.time_ns
    monkeypatch.setattr(
        native_guard_config, "time", SimpleNamespace(time_ns=lambda: real() + 60_000_000_000, monotonic=time.monotonic)
    )


def test_unchanged_old_config_is_served_from_memo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path = tmp_path / "config.toml"
    config_path.write_text('mode = "enforce"\n', encoding="utf-8")
    _age_clock(monkeypatch)
    calls: list[str] = []
    real_spawn = native_guard_config._spawn

    def counting_spawn(request_text: str, *args: object) -> dict[str, object]:
        calls.append(request_text)
        return real_spawn(request_text, *args)

    monkeypatch.setattr(native_guard_config, "_spawn", counting_spawn)

    first = load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)
    second = load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)
    second["mode"] = "mutated"
    third = load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)

    assert len(calls) == 1
    assert first["mode"] == "enforce"
    assert third["mode"] == "enforce"

    config_path.write_text('mode = "observe"\n', encoding="utf-8")
    changed = load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)
    assert changed["mode"] == "observe"
    assert len(calls) == 2


def test_concurrent_first_loads_share_one_native_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from concurrent.futures import ThreadPoolExecutor

    (tmp_path / "config.toml").write_text('mode = "enforce"\n', encoding="utf-8")
    _age_clock(monkeypatch)
    calls: list[str] = []
    real_spawn = native_guard_config._spawn

    def slow_spawn(request_text: str, *args: object) -> dict[str, object]:
        # A background thread left by an earlier test on this worker can load its
        # own Guard home through the same patched spawn; count only this test's.
        if json.loads(request_text)["guard_home"] == str(tmp_path):
            calls.append(request_text)
            time.sleep(0.2)
        return real_spawn(request_text, *args)

    monkeypatch.setattr(native_guard_config, "_spawn", slow_spawn)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(
            pool.map(
                lambda _: load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None),
                range(8),
            )
        )

    assert len(calls) == 1
    assert all(result["mode"] == "enforce" for result in results)


def test_freshly_written_config_is_never_memoized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "config.toml").write_text('mode = "enforce"\n', encoding="utf-8")
    calls: list[str] = []
    real_spawn = native_guard_config._spawn
    monkeypatch.setattr(
        native_guard_config, "_spawn", lambda text, *rest: (calls.append(text), real_spawn(text, *rest))[1]
    )

    load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)
    load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)

    # A daemon thread left by an earlier test on this worker may load its own
    # home meanwhile; count only this test's loads.
    own = [text for text in calls if json.loads(text).get("guard_home") == str(tmp_path)]
    assert len(own) == 2


def test_unreadable_config_metadata_is_never_memoized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path = tmp_path / "config.toml"
    config_path.write_text('mode = "enforce"\n', encoding="utf-8")
    _age_clock(monkeypatch)
    real_lstat = os.lstat

    def denied_lstat(path: object, *args: object, **kwargs: object) -> os.stat_result:
        if Path(path) == config_path:
            raise PermissionError(path)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(native_guard_config.os, "lstat", denied_lstat)

    assert native_guard_config._signatures(tmp_path, None) is None


def test_memo_hit_still_requires_the_native_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "config.toml").write_text('mode = "enforce"\n', encoding="utf-8")
    _age_clock(monkeypatch)
    assert (
        load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)["mode"] == "enforce"
    )

    def unavailable(deadline_monotonic: float) -> tuple[Path, str]:
        raise ConfigFileTrustError("native_guard_config_unavailable")

    monkeypatch.setattr(native_guard_config, "_runtime_identity", unavailable)
    with pytest.raises(ConfigFileTrustError, match="native_guard_config_unavailable"):
        load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory permissions")
def test_directory_permission_change_invalidates_memo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "config.toml").write_text('mode = "enforce"\n', encoding="utf-8")
    _age_clock(monkeypatch)
    calls: list[str] = []
    real_spawn = native_guard_config._spawn
    monkeypatch.setattr(
        native_guard_config, "_spawn", lambda text, *rest: (calls.append(text), real_spawn(text, *rest))[1]
    )
    load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)
    tmp_path.chmod(0o711)
    try:
        load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)
    finally:
        tmp_path.chmod(0o755)
    assert len(calls) == 2


def test_every_harness_id_and_alias_keeps_its_posture_override(tmp_path: Path) -> None:
    from codex_plugin_scanner.guard.setup_contracts import HARNESS_CONTRACTS, contract_for

    names = {contract.harness for contract in HARNESS_CONTRACTS}
    for contract in HARNESS_CONTRACTS:
        names.update(contract.install_aliases)
    assert all(contract_for(name) is not None for name in names)
    toml = "[harness_postures]\n" + "".join(f'"{name}" = "watch"\n' for name in sorted(names))
    (tmp_path / "config.toml").write_text(toml, encoding="utf-8")
    loaded = load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)
    canonical = {contract.harness for contract in HARNESS_CONTRACTS}
    assert set(loaded["harness_postures"]) == canonical


def test_concurrent_identical_resolutions_share_one_native_process(monkeypatch: pytest.MonkeyPatch) -> None:
    from concurrent.futures import ThreadPoolExecutor

    calls: list[str] = []

    def slow_resolve(request_text: str, *_args: object) -> dict[str, object]:
        calls.append(request_text)
        time.sleep(0.2)
        return {"risk_actions": {}}

    monkeypatch.setattr(native_guard_config, "_runtime_identity", lambda *_a: (Path("/runtime"), "sha"))
    monkeypatch.setattr(native_guard_config, "_spawn_resolve", slow_resolve)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(
            pool.map(
                lambda _: native_guard_config.resolve_native_guard_config("risk_actions", {"harness": "codex"}),
                range(8),
            )
        )

    assert len(calls) == 1
    assert all(result == {"risk_actions": {}} for result in results)


def _answer_with(monkeypatch: pytest.MonkeyPatch, result: dict[str, object]) -> None:
    from codex_plugin_scanner.guard import config as config_module

    monkeypatch.setattr(config_module, "resolve_native_guard_config", lambda _op, _fields: result)


def _full_risk_actions() -> dict[str, str]:
    from codex_plugin_scanner.guard.config_constants import VALID_RISK_ACTION_KEYS

    return dict.fromkeys(VALID_RISK_ACTION_KEYS, "review")


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(
            {key: value for key, value in _full_risk_actions().items() if key != "low_trust_artifact"},
            id="missing-class",
        ),
        pytest.param({**_full_risk_actions(), "network_egress": ["block"]}, id="array-action"),
        pytest.param({**_full_risk_actions(), "network_egress": {"action": "block"}}, id="object-action"),
    ],
)
def test_risk_action_answer_must_cover_every_class_with_an_action(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: dict[str, object]
) -> None:
    from codex_plugin_scanner.guard.config import GuardConfig, resolve_risk_action

    _answer_with(monkeypatch, {"risk_actions": answer})

    with pytest.raises(ConfigFileTrustError, match="native_guard_config_invalid"):
        resolve_risk_action(GuardConfig(guard_home=tmp_path, workspace=None), "low_trust_artifact", harness=None)


def test_a_complete_risk_action_answer_resolves(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.config import GuardConfig, resolve_risk_action

    _answer_with(monkeypatch, {"risk_actions": _full_risk_actions()})

    assert (
        resolve_risk_action(GuardConfig(guard_home=tmp_path, workspace=None), "low_trust_artifact", harness=None)
        == "review"
    )


def _overlay_answer(config: object) -> dict[str, object]:
    from codex_plugin_scanner.guard.config import _OVERLAID_FIELDS

    answer = {name: getattr(config, name) for name in _OVERLAID_FIELDS}
    answer["risk_actions"] = {}
    answer["harness_risk_actions"] = {}
    return answer


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("risk_actions", ["block"]),
        ("harness_risk_actions", {"codex": ["block"]}),
        ("default_action", "explode"),
        ("mode", 1),
        ("telemetry", "yes"),
        ("protection_posture", "relaxed-ish"),
    ],
)
def test_overlay_answer_with_a_malformed_field_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str, value: object
) -> None:
    from codex_plugin_scanner.guard.config import GuardConfig, overlay_synced_guard_policy

    config = GuardConfig(guard_home=tmp_path, workspace=None)
    _answer_with(monkeypatch, {"config": {**_overlay_answer(config), field: value}})

    with pytest.raises(ConfigFileTrustError, match="native_guard_config_invalid"):
        overlay_synced_guard_policy(config, {})


def test_a_well_formed_overlay_answer_is_applied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.config import GuardConfig, overlay_synced_guard_policy

    config = GuardConfig(guard_home=tmp_path, workspace=None)
    _answer_with(monkeypatch, {"config": {**_overlay_answer(config), "mode": "enforce"}})

    assert overlay_synced_guard_policy(config, {}).mode == "enforce"


def _resident_double(monkeypatch: pytest.MonkeyPatch, reply: bytes | None) -> tuple[list[dict], list[str]]:
    from codex_plugin_scanner.guard import native_resident_client, native_runtime

    sent: list[dict] = []
    spawned: list[str] = []
    status = SimpleNamespace(
        available=True,
        compatible=True,
        identity=SimpleNamespace(path=Path("/runtime"), sha256="a" * 64),
        capabilities=SimpleNamespace(
            features=(
                native_guard_config.GUARD_CONFIG_LOAD_FEATURE,
                native_guard_config.GUARD_CONFIG_LOAD_RESIDENT_FEATURE,
            )
        ),
    )
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: status)

    def request(**kwargs: object) -> bytes | None:
        assert kwargs["idle_only"] is True
        sent.append(json.loads(kwargs["payload"]))  # type: ignore[arg-type]
        return reply

    def run(_path: Path, args: tuple[str, ...], *, input_text: str, **_kwargs: object) -> str:
        spawned.append(args[0])
        return json.dumps({"ok": True, "config": {"mode": "spawned"}})

    monkeypatch.setattr(native_resident_client, "native_resident_client_request", request)
    monkeypatch.setattr(native_runtime, "_run_native_process", run)
    return sent, spawned


def test_an_idle_resident_loads_the_config_without_a_spawn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sent, spawned = _resident_double(monkeypatch, b'{"ok":true,"config":{"mode":"resident"}}')

    config = load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)

    assert config == {"mode": "resident"}
    assert spawned == []
    assert sent[0]["operation"] == "guard_config_load"
    assert sent[0]["request"]["guard_home"] == str(tmp_path)


@pytest.mark.parametrize("reply", [None, b'{"error":"native_guard_config_resident_required"}', b"[]", b'{"ok":true}'])
def test_the_loader_spawns_when_the_resident_cannot_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: bytes | None
) -> None:
    _sent, spawned = _resident_double(monkeypatch, reply)

    config = load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)

    assert config == {"mode": "spawned"}
    assert spawned == [native_guard_config.GUARD_CONFIG_LOAD_COMMAND]


def test_a_resident_load_failure_fails_closed_like_the_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _sent, spawned = _resident_double(monkeypatch, b'{"ok":false,"error":"config_malformed"}')

    with pytest.raises(ConfigFileTrustError, match="config_malformed"):
        load_native_guard_config(tmp_path, None, require_canonical_workspace=False, managed=None)
    assert spawned == []


@pytest.mark.parametrize("budget", [0.2, 10.0])
def test_a_silent_resident_leaves_time_for_the_config_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, budget: float
) -> None:
    from codex_plugin_scanner.guard import native_resident_client, native_resident_command

    _sent, spawned = _resident_double(monkeypatch, None)
    now = [100.0]
    clock = SimpleNamespace(monotonic=lambda: now[0])
    deadline = now[0] + budget
    monkeypatch.setattr(native_guard_config, "time", clock)
    monkeypatch.setattr(native_resident_command, "time", clock)

    def silent(*, deadline_monotonic: float, **_kwargs: object) -> None:
        now[0] = deadline_monotonic

    monkeypatch.setattr(native_resident_client, "native_resident_client_request", silent)
    config = native_guard_config._spawn("{}", Path("/runtime"), "a" * 64, deadline, tmp_path)

    assert config == {"mode": "spawned"}
    assert spawned == [native_guard_config.GUARD_CONFIG_LOAD_COMMAND]
    assert now[0] == pytest.approx(100.0 + min(0.25, budget / 4))
