"""Running runtime instances: probe bridge and posture.

A process keeps the build it started from. Replacing the runtime on disk must
not rewrite what an old process reports, and a process that exits is reported
exited, never silently dropped.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import runtime_identity_probe, runtime_posture
from codex_plugin_scanner.guard.models import GuardArtifact, HarnessDetection
from codex_plugin_scanner.guard.runtime_identity_assessment import RuntimeIdentityError
from codex_plugin_scanner.guard.runtime_identity_candidates import RuntimeCandidates
from codex_plugin_scanner.guard.runtime_identity_probe import (
    RuntimeInstanceCounts,
    RuntimeProbe,
    probe_runtime_launches,
)
from codex_plugin_scanner.guard.runtime_posture import build_runtime_posture

NOW = "2026-01-01T00:00:00+00:00"
INSTANCE_STORE_NAME = "runtime-instances.json"
LAUNCH = [{"command": "node", "launch_dir": "/"}]
ARTIFACT: dict[str, object] = {
    "artifact_id": "artifact:node",
    "family": "node",
    "vendor": None,
    "version": "20.11.1",
    "build_id": None,
    "os": "linux",
    "arch": "x86_64",
    "executable_sha256": "a" * 64,
    "component_identity_sha256": None,
    "identity_assurance": "self_reported",
}


def _instance(state: str = "running", *, pid: int = 7, location_id: str | None = "path:node") -> dict[str, object]:
    return {
        "instance_id": f"instance:{pid}",
        "boot_identity": "boot:1",
        "pid": pid,
        "start_identity": f"posix:{pid}",
        "artifact_id": ARTIFACT["artifact_id"],
        "location_id": location_id,
        "state": state,
        "coverage": "observed_only",
    }


def _reply(*, instances: list[dict[str, object]] | None = None) -> dict[str, object]:
    result: dict[str, object] = {
        "schema": "guard.runtime-identity-probe.v1",
        "artifacts": [ARTIFACT],
        "locations": [{"location_id": "path:node", "artifact_id": ARTIFACT["artifact_id"], "state": "present"}],
        "observations": [],
        "launches": [{"index": 0, "state": "resolved", "lookup": "path", "targets": []}],
        "candidate_limit_reached": False,
    }
    if instances is not None:
        result.update(instances=instances, unbound_processes=0, instance_limit_reached=False)
    return {"ok": True, "result": result}


def _probe(calls: list[tuple[str, dict[str, object]]], monkeypatch: pytest.MonkeyPatch, answer) -> None:
    def fake(feature: str, command: str, request: dict[str, object], **_: object) -> dict[str, object]:
        calls.append((feature, request))
        return answer(feature, request)

    monkeypatch.setattr(runtime_identity_probe, "run_native_identity_command", fake)


def test_the_native_probe_owns_the_instance_record(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, object]]] = []
    _probe(calls, monkeypatch, lambda feature, request: _reply(instances=[]))

    probe = probe_runtime_launches(LAUNCH, environment={}, candidate_limit=8, instance_home=tmp_path)

    assert probe.instances == ()
    [(feature, request)] = calls
    assert feature == "runtime-identity-instance-store-v1"
    assert request["instances"] is True
    assert request["instance_home"] == str(tmp_path.absolute())
    assert "known_instances" not in request


@pytest.mark.parametrize(
    "row",
    [
        {**_instance(), "artifact_id": "artifact:missing"},
        {**_instance(), "location_id": "path:elsewhere"},
        {**_instance(), "pid": True},
        {**_instance(), "state": "fixed"},
        {**_instance(), "coverage": "bound_launch"},
    ],
)
def test_an_instance_row_the_reply_cannot_back_is_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, row: dict[str, object]
) -> None:
    _probe([], monkeypatch, lambda feature, request: _reply(instances=[row]))

    with pytest.raises(RuntimeIdentityError):
        probe_runtime_launches(LAUNCH, environment={}, candidate_limit=8, instance_home=tmp_path)


def test_posture_uses_native_instance_tallies_without_recounting(monkeypatch, tmp_path) -> None:
    response = _reply(instances=[_instance(), _instance("exited", pid=8), _instance("unknown", pid=9)])
    result = response["result"]
    assert isinstance(result, dict)
    result["instance_counts"] = {"running": 1, "exited": 1, "unidentified": 0}
    _probe([], monkeypatch, lambda *_: response)
    probe = probe_runtime_launches(LAUNCH, environment={}, candidate_limit=8, instance_home=tmp_path)
    assert probe.instance_counts == RuntimeInstanceCounts(running=1, exited=1, unidentified=0)

    def no_recount(*_: object) -> RuntimeInstanceCounts:
        pytest.fail("the posture report should use the native instance counts")

    monkeypatch.setattr(runtime_posture, "_legacy_instance_counts", no_recount)
    summary = runtime_posture._instance_summary(probe, None)
    assert (summary["running"], summary["exited"], summary["unidentified"]) == (1, 1, 0)
    assert isinstance(rows := summary["rows"], list) and len(rows) == 3


@pytest.mark.parametrize(
    "counts",
    [
        None,
        {"running": True, "exited": 0, "unidentified": 0},
        {"running": -1, "exited": 0, "unidentified": 0},
        {"running": 1, "exited": 1, "unidentified": 0},
        {"running": 0, "exited": 0, "unidentified": 1},
    ],
)
def test_invalid_native_instance_tallies_are_rejected(monkeypatch, tmp_path, counts) -> None:
    response = _reply(instances=[_instance()])
    result = response["result"]
    assert isinstance(result, dict)
    result["instance_counts"] = counts
    _probe([], monkeypatch, lambda *_: response)
    with pytest.raises(RuntimeIdentityError, match="runtime_identity_probe_failed"):
        probe_runtime_launches(LAUNCH, environment={}, candidate_limit=8, instance_home=tmp_path)


def _detection() -> HarnessDetection:
    artifact = GuardArtifact(
        artifact_id="claude-code:files",
        name="files",
        harness="claude-code",
        artifact_type="mcp_server",
        source_scope="project",
        config_path="config.json",
        command="node",
        args=(),
        transport="stdio",
        metadata={"env": {}},
    )
    return HarnessDetection("claude-code", True, True, ("config.json",), (artifact,))


def _install(node: Path, source: str) -> None:
    node.parent.mkdir(parents=True, exist_ok=True)
    staged = node.with_name("node.staged")
    shutil.copyfile(source, staged)
    staged.chmod(0o755)
    staged.replace(node)


@pytest.fixture
def running_node(tmp_path: Path) -> Iterator[tuple[Path, subprocess.Popen[bytes]]]:
    node = tmp_path / ".nvm" / "versions" / "node" / "v20.11.1" / "bin" / "node"
    _install(node, "/bin/sleep")
    # The probe binds a process to the file only when it started a whole second after the last change.
    time.sleep(2.1)
    child = subprocess.Popen([str(node), "30"])
    try:
        yield node, child
    finally:
        child.kill()
        child.wait()


@pytest.mark.skipif(sys.platform == "win32", reason="replaces a running executable in place")
def test_a_replaced_runtime_still_reports_its_old_process(
    native_hook_force: Path, tmp_path: Path, running_node: tuple[Path, subprocess.Popen[bytes]]
) -> None:
    node, child = running_node
    home = tmp_path / "guard-home"

    def posture() -> dict[str, object]:
        return build_runtime_posture(
            [_detection()], generated_at=NOW, environment={"PATH": str(node.parent)}, instance_home=home
        )

    def mine(payload: dict[str, object]) -> dict[str, object]:
        instances = payload["instances"]
        assert isinstance(instances, dict)
        rows = instances["rows"]
        assert isinstance(rows, list)
        [row] = [row for row in rows if row["pid"] == child.pid]
        return row

    first = posture()
    coverage = first["coverage"]
    assert isinstance(coverage, dict) and coverage["instances_enumerated"] is True
    assert (mine(first)["state"], mine(first)["version"], mine(first)["identified"]) == ("running", "20.11.1", True)

    _install(node, "/bin/cat")
    replaced = posture()
    assert mine(replaced)["instance_id"] == mine(first)["instance_id"]
    assert mine(replaced)["state"] == "running"
    assert mine(replaced)["artifact_id"] == mine(first)["artifact_id"]
    assert mine(replaced)["version"] == "20.11.1"
    runtimes = replaced["runtimes"]
    assert isinstance(runtimes, list)
    [runtime] = runtimes
    assert runtime["artifact_id"] != mine(first)["artifact_id"]

    child.kill()
    child.wait()
    gone = posture()
    assert mine(gone)["state"] == "exited"
    assert mine(gone)["artifact_id"] == mine(first)["artifact_id"]
    stored = json.loads((home / INSTANCE_STORE_NAME).read_text(encoding="utf-8"))
    assert all(item["pid"] != child.pid for item in stored["instances"])


@pytest.mark.skipif(sys.platform == "win32", reason="uses a synthetic POSIX executable")
def test_runtime_posture_cli_reports_native_tallies(
    native_hook_force: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from codex_plugin_scanner.guard import mcp_discovery_client

    # Use a real executable that was never launched. The CLI must report an
    # observed empty instance set, not fall back or imply that it was not probed.
    node = tmp_path / ".nvm" / "versions" / "node" / "v20.11.1" / "bin" / "node"
    _install(node, "/bin/sleep")
    detection = _detection()
    [artifact] = detection.artifacts
    detected = replace(detection, artifacts=(replace(artifact, command=str(node)),))
    monkeypatch.setattr(mcp_discovery_client, "configured_harness_detections", lambda *_a, **_k: [detected])
    (tmp_path / "workspace").mkdir()

    def no_recount(*_: object) -> RuntimeInstanceCounts:
        pytest.fail("CLI did not receive instance counts from the native probe")

    monkeypatch.setattr(runtime_posture, "_legacy_instance_counts", no_recount)
    args = [
        "guard",
        "runtime",
        "posture",
        "--instances",
        "--home",
        str(tmp_path / "home"),
        "--workspace",
        str(tmp_path / "workspace"),
        "--guard-home",
        str(tmp_path / "guard-home"),
    ]
    assert main([*args, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["scope_complete"] is False
    assert payload["instances"]["enumerated"] is True
    assert payload["instances"]["running"] == 0
    assert payload["instances"]["exited"] == 0
    assert payload["instances"]["unidentified"] == 0
    assert payload["instances"]["rows"] == []

    assert main(args) == 0
    output = capsys.readouterr().out
    assert "Running processes seen: 0." in output
    assert "Unknown versions stay unknown." in output


def test_processes_the_assessment_refuses_cost_only_themselves(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    probe = RuntimeProbe(
        artifacts=(ARTIFACT,),
        locations=({"location_id": "path:node", "artifact_id": ARTIFACT["artifact_id"], "state": "present"},),
        observations=(),
        instances=(_instance(),),
    )
    requests: list[dict[str, object]] = []

    def assess(request: dict[str, object]) -> SimpleNamespace:
        requests.append(request)
        if "instances" in request:
            raise RuntimeIdentityError("runtime_identity_artifact_invalid")
        return SimpleNamespace(advisory_source=None, artifacts=(), advisories=())

    monkeypatch.setattr(
        runtime_posture, "collect_runtime_candidates", lambda *_, **__: (RuntimeCandidates((), (), False), probe)
    )
    monkeypatch.setattr(runtime_posture, "assess_runtime_identity", assess)
    payload = build_runtime_posture(
        [_detection()], generated_at=NOW, environment={}, instance_home=tmp_path, advisory_bundle={"fixture": True}
    )

    assert "instances" in requests[0]
    assert "instances" not in requests[-1]
    assert payload["status"] == "ok"
    coverage = payload["coverage"]
    instances = payload["instances"]
    assert isinstance(coverage, dict) and coverage["instances_enumerated"] is True
    assert isinstance(instances, dict) and instances["enumerated"] is True
    assert instances["assessed"] is False
    assert instances["assessment_error"] == "runtime_identity_artifact_invalid"


def test_posture_without_a_guard_home_enumerates_nothing(native_hook_force: Path, tmp_path: Path) -> None:
    node = tmp_path / ".nvm" / "versions" / "node" / "v20.11.1" / "bin" / "node"
    _install(node, "/bin/sleep" if sys.platform != "win32" else sys.executable)

    payload = build_runtime_posture([_detection()], generated_at=NOW, environment={"PATH": str(node.parent)})

    coverage = payload["coverage"]
    instances = payload["instances"]
    assert isinstance(coverage, dict) and coverage["instances_enumerated"] is False
    assert isinstance(instances, dict) and instances["enumerated"] is False
