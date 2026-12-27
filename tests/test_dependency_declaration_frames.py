"""Bounded multi-frame direct dependency evidence, without raw references on the wire."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from itertools import groupby
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from codex_plugin_scanner import dependency_declarations as module
from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

_Feature = "native-dependency-declarations-v1"


def _large_manifest(root: Path) -> None:
    (root / ".codex-plugin").mkdir()
    _ = (root / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"offline-fixture","version":"1.0.0","description":"Public fixture"}', encoding="utf-8"
    )
    names = [f"x{index:05x}" for index in range(60_000)]
    manifest = {
        "dependencies": dict.fromkeys(names, ""),
        "devDependencies": dict.fromkeys(names[:256], "*"),
        "optionalDependencies": {"synthetic-local-reader": "file:./synthetic-local-reference"},
    }
    encoded = json.dumps(manifest, separators=(",", ":")).encode()
    assert len(encoded) < module._MAX_MANIFEST_BYTES
    _ = (root / "package.json").write_bytes(encoded)


def test_large_valid_manifest_keeps_first_128_and_incomplete_on_public_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if not runtime_offers(_Feature):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("Matching native dependency projection required")
        pytest.skip("Matching native dependency projection unavailable")
    _large_manifest(tmp_path)
    original: Callable[..., dict[str, object] | None] = module.runtime_answer

    def old_without_feature(*_args: object, **_kwargs: object) -> None:
        return None

    args = ["scan", str(tmp_path), "--format", "json", "--cisco-mcp-scan", "off", "--cisco-skill-scan", "off"]

    def scan_graph() -> dict[str, object]:
        assert main(args) == 0
        return cast(dict[str, object], json.loads(capsys.readouterr().out)["universal"]["artifactGraph"])

    with monkeypatch.context() as old:
        old.setattr(module, "runtime_answer", old_without_feature)
        expected = scan_graph()

    frames: list[str] = []
    deadlines: list[float] = []

    def record(
        feature: str, command: str, prepare: Callable[[], str | None], *, deadline: float, **kwargs: object
    ) -> dict[str, object] | None:
        deadlines.append(deadline)

        def get_frame() -> str | None:
            wire = prepare()
            if wire is not None:
                frames.append(wire)
            return wire

        return original(feature, command, get_frame, deadline=deadline, **kwargs)

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("matching runtime must own large dependency projection")

    monkeypatch.setattr(module, "runtime_answer", record)
    monkeypatch.setattr(module, "_compatibility_projection", no_legacy)
    actual = scan_graph()
    assert actual == expected and actual["truncated"] is True
    assert len([node for node in cast(list[dict[str, object]], actual["nodes"]) if node["kind"] == "dependency"]) == 128
    assert len(frames) == len(deadlines) and frames
    observed: set[tuple[str, str]] = set()
    for _, group in groupby(zip(deadlines, frames, strict=True), key=lambda pair: pair[0]):
        batch = [wire for _, wire in group]
        # A scanner run may project the manifest once per detected ecosystem.
        # Each projection is two frames with its own key and shared deadline.
        assert len(batch) == 2
        assert sum(map(len, batch)) > module._MAX_WIRE_BYTES
        for frame in batch:
            assert len(frame) <= module._MAX_WIRE_BYTES
            assert "synthetic-local-reader" not in frame and "synthetic-local-reference" not in frame
            rows = cast(list[tuple[str, str, str]], json.loads(frame)["manifests"][0]["entries"])
            ids = {(ecosystem, token) for ecosystem, token, _ in rows}
            assert not observed.intersection(ids)
            assert all(len(token) == 64 for _, token, _ in rows)
            observed.update(ids)


@pytest.mark.parametrize("failure", ["refusal", "malformed", "deadline"])
def test_later_frame_failure_discards_earlier_public_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    _ = (tmp_path / "package.json").write_text(
        '{"dependencies":{"fixture-a":"","fixture-b":"","fixture-c":""}}', encoding="utf-8"
    )
    monkeypatch.setattr(module, "_MAX_TOKEN_ROWS", 1)
    clock = [10.0]
    monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    calls: list[float] = []

    def send(
        _feature: str,
        _command: str,
        prepare: Callable[[], str | None],
        *,
        deadline: float,
        on_dispatch: Callable[[], None],
        **_kwargs: object,
    ) -> dict[str, object] | None:
        calls.append(deadline)
        assert prepare() is not None
        on_dispatch()
        if len(calls) == 2:
            return (
                {"schema": module._SCHEMA, "declarations": [["npm", ["unknown"]]], "incomplete": False}
                if (failure == "malformed")
                else None
            )
        if failure == "deadline":
            clock[0] = deadline
        return {"schema": module._SCHEMA, "declarations": [["npm", ["runtime"]]], "incomplete": False}

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("selected runtime failure must not use compatibility or publish partial rows")

    monkeypatch.setattr(module, "runtime_answer", send)
    monkeypatch.setattr(module, "_compatibility_projection", no_legacy)
    assert module.read_dependency_declarations(tmp_path) == ((), True)
    assert calls == ([15.0] if failure == "deadline" else [15.0, 15.0])


def test_global_cap_and_public_multiplicity_across_uncapped_frames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ = (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {f"synthetic-{index}": "" for index in range(130)}}), encoding="utf-8"
    )
    monkeypatch.setattr(module, "_MAX_TOKEN_ROWS", 80)

    def send(
        _feature: str,
        _command: str,
        prepare: Callable[[], str | None],
        *,
        on_dispatch: Callable[[], None],
        **_kwargs: object,
    ) -> dict[str, object]:
        wire = prepare()
        assert wire is not None
        on_dispatch()
        rows = cast(list[object], json.loads(wire)["manifests"][0]["entries"])
        return {
            "schema": module._SCHEMA,
            "declarations": [["npm", ["runtime"]] for _ in rows],
            "incomplete": False,
        }

    monkeypatch.setattr(module, "runtime_answer", send)
    declarations, incomplete = module.read_dependency_declarations(tmp_path)
    assert incomplete is True
    assert declarations == (module.DependencyDeclaration("npm", ("runtime",)),) * 128
