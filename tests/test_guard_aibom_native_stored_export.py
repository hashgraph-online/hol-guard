"""Native stored artifact export accepts only evidence for captured rows."""

from __future__ import annotations

import json
from datetime import datetime, tzinfo
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from codex_plugin_scanner.guard import aibom_cli, native_aibom_stored_export
from codex_plugin_scanner.guard.harness_context import HarnessContext

_SCHEMA = "guard.aibom-stored-export.v1"
_GENERATED = "2030-01-01T00:00:00Z"


class CapturedStore:
    def __init__(self, row: dict[str, object]) -> None:
        self.row = row
        self.reads = 0

    def list_inventory(self) -> list[dict[str, object]]:
        self.reads += 1
        return [dict(self.row)]


def _row(home: Path) -> dict[str, object]:
    return {
        "harness": "sample",
        "artifact_id": "notes",
        "artifact_name": "Fixture Notes",
        "artifact_type": "skill_file",
        "config_path": str(home / "notes.md"),
        "present": True,
    }


@pytest.mark.parametrize("mismatch", [False, True])
def test_projected_rows_only_enrich_the_captured_skill(
    mismatch: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = CapturedStore(_row(tmp_path))
    context = HarnessContext(tmp_path, None, tmp_path)
    requests: list[dict[str, object]] = []
    observed: list[object] = []
    nonce = "a" * 64

    def report(_feature: str, _command: str, wire: str, **_kwargs: object) -> dict[str, object]:
        request = cast("dict[str, object]", json.loads(wire))
        requests.append(request)
        if len(requests) == 1:
            artifact = {
                "artifact_id": "notes",
                "name": "Fixture Notes",
                "artifact_type": "skill_file",
                "config_path": str(tmp_path / ("different.md" if mismatch else "notes.md")),
            }
            return {
                "schema": _SCHEMA,
                "result": "needs_local_trust",
                "binding": nonce,
                "requests": [{"index": 0, "artifact": artifact}],
            }
        assert request == {
            "schema": _SCHEMA,
            "action": {
                "kind": "complete",
                "batch": cast("dict[str, object]", requests[0]["action"])["batch"],
                "binding": nonce,
                "evidence": [{"index": 0, "metadata": '{"versionInfo":{"label":"fixture"}}'}],
            },
        }
        projected = {**store.row, "config_path": "{home}/notes.md", "trust_verdict": "unknown"}
        return {"schema": _SCHEMA, "result": "complete", "rows": [projected]}

    def enrich(artifact: SimpleNamespace, **_kwargs: object) -> dict[str, object]:
        observed.append(artifact)
        return {"versionInfo": {"label": "fixture"}}

    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature: True)
    monkeypatch.setattr(native_aibom_stored_export, "runtime_answer", report)
    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)
    if mismatch:
        with pytest.raises(native_aibom_stored_export.NativeStoredExportError):
            native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
        assert observed == [] and len(requests) == 1
    else:
        rows = native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
        assert rows and rows[0]["config_path"] == "{home}/notes.md"
        assert len(requests) == 2 and len(observed) == 1
        assert str(tmp_path) not in json.dumps(rows)
    assert store.reads == 1


def test_capable_stored_export_refuses_a_wrong_result_without_rereading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = CapturedStore(_row(tmp_path))
    context = HarnessContext(tmp_path, None, tmp_path)
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature: True)
    monkeypatch.setattr(
        native_aibom_stored_export,
        "runtime_answer",
        lambda *_args, **_kwargs: {"schema": _SCHEMA, "result": "complete", "rows": []},
    )
    with pytest.raises(native_aibom_stored_export.NativeStoredExportError):
        native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    assert store.reads == 1


def test_older_runtime_does_not_read_store_in_compatibility_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = CapturedStore(_row(tmp_path))
    context = HarnessContext(tmp_path, None, tmp_path)
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature: False)
    assert native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED) is None
    assert store.reads == 0


def test_matching_native_runtime_completes_the_same_stored_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-aibom-stored-export-v1"):
        pytest.skip("matching native stored export runtime is not installed")
    row = {
        **_row(tmp_path),
        "source_scope": "user",
        "last_policy_action": "allow",
        "launch_command": f"python {tmp_path}/sample.py",
    }
    (tmp_path / "notes.md").write_text("# A synthetic note\n", encoding="utf-8")
    store = CapturedStore(row)
    context = HarnessContext(tmp_path, None, tmp_path)
    enrichment_inputs: list[str] = []

    def enrich(artifact: SimpleNamespace, **_kwargs: object) -> dict[str, object]:
        path = str(artifact.config_path)
        enrichment_inputs.append(path)
        return {"versionInfo": {"label": "native fixture"}}

    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)
    expected = aibom_cli._artifact_rows_from_store(  # pyright: ignore[reportPrivateUsage]
        store, (), context=context, generated_at=_GENERATED
    )

    def cannot_fallback(*_args: object, **_kwargs: object) -> None:
        pytest.fail("matching native runtime used Python's stored-report fallback")

    monkeypatch.setattr(native_aibom_stored_export, "_legacy", cannot_fallback)
    generated = native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    assert generated == expected and generated is not None
    assert generated[0]["config_path"] == "{home}/notes.md"
    assert str(tmp_path) not in json.dumps(generated)
    assert enrichment_inputs == [str(tmp_path / "notes.md")] * 2
    assert store.reads == 2


def test_public_aibom_export_matches_legacy_json_content_and_markdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from codex_plugin_scanner.cli import main
    from codex_plugin_scanner.guard.cli import _commands_shared
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
    from codex_plugin_scanner.guard.models import GuardArtifact
    from codex_plugin_scanner.guard.store import GuardStore

    if not runtime_offers("native-aibom-stored-export-v1"):
        pytest.skip("matching native stored export runtime is not installed")

    home = tmp_path / "fixture-home"
    home.mkdir()
    guard_home = tmp_path / "guard"
    store = GuardStore(guard_home)
    for item in ("first", "second"):
        store.record_inventory_artifact(
            artifact=GuardArtifact(
                artifact_id=item,
                name=item,
                harness="codex",
                artifact_type="skill_file",
                source_scope="global",
                config_path=str(home / f"{item}.md"),
            ),
            artifact_hash=f"sample-{item}",
            policy_action="allow",
            changed=False,
            now=_GENERATED,
            approved=True,
        )
    (home / "first.md").write_text("# A synthetic local note\n", encoding="utf-8")
    monkeypatch.setattr(aibom_cli, "collect_aibom_snapshots", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(aibom_cli, "_resolve_trust_attestation_context", lambda *_args, **_kwargs: {})

    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            stamp = datetime.fromisoformat(_GENERATED)
            return stamp.astimezone(tz) if tz is not None else stamp.replace(tzinfo=None)

    monkeypatch.setattr(_commands_shared, "datetime", FixedDatetime)

    def enrich(_artifact: object, **_kwargs: object) -> dict[str, object]:
        return {"versionInfo": {"label": "sample installed skill"}}

    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)

    def invoke(fmt: str) -> str:
        code = main(
            [
                "guard",
                "aibom",
                "export",
                "--home",
                str(home),
                "--guard-home",
                str(guard_home),
                "--workspace",
                str(home),
                "--format",
                fmt,
            ]
        )
        captured = capsys.readouterr()
        assert code == 0, captured.err
        return captured.out

    with monkeypatch.context() as prior:
        prior.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature: False)
        old_json = invoke("json")
        old_markdown = invoke("markdown")

    def cannot_fallback(*_args: object, **_kwargs: object) -> None:
        pytest.fail("matching runtime used the legacy stored rows")

    monkeypatch.setattr(aibom_cli, "_artifact_rows_from_store", cannot_fallback)
    current = invoke("json")
    assert json.loads(current) == json.loads(old_json)
    assert invoke("markdown") == old_markdown
    assert str(home) not in current
    payload = json.loads(current)
    assert [item["present"] for item in payload["artifacts"]] == [True, False]
    assert all(item["present"] is True for item in store.list_inventory())


@pytest.mark.parametrize(
    ("config_path", "legacy"),
    [
        (r"~another\notes.md", True),
        (r"C:notes.md", True),
        (r"\notes.md", True),
        (r"~\notes.md", False),
        (r"C:\Sample\notes.md", False),
        ("notes.md", False),
    ],
)
def test_windows_paths_requiring_the_callers_profile_keep_legacy_expansion(
    config_path: str, legacy: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import PureWindowsPath

    monkeypatch.setattr(native_aibom_stored_export, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(native_aibom_stored_export, "Path", PureWindowsPath)
    context = HarnessContext(tmp_path, None, tmp_path)
    row = {**_row(tmp_path), "config_path": config_path}
    assert (
        native_aibom_stored_export._needs_legacy_paths(  # pyright: ignore[reportPrivateUsage]
            [row], context, tmp_path
        )
        is legacy
    )


class CapturedRows:
    def __init__(self, rows: list[dict[str, object]]) -> None:
        self.rows = rows
        self.reads = 0

    def list_inventory(self) -> list[dict[str, object]]:
        self.reads += 1
        return [dict(row) for row in self.rows]


def _multiple_skills(root: Path, count: int) -> CapturedRows:
    rows: list[dict[str, object]] = []
    for index in range(count):
        label = f"sample-{index:02}"
        path = root / f"{label}.md"
        path.write_text("# Synthetic local note\n", encoding="utf-8")
        rows.append({**_row(root), "artifact_id": label, "artifact_name": label, "config_path": str(path)})
    return CapturedRows(rows)


def test_matching_runtime_splits_large_skill_evidence_and_preserves_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-aibom-stored-export-v1"):
        pytest.skip("matching native stored export runtime is not installed")
    store = _multiple_skills(tmp_path, 8)
    context = HarnessContext(tmp_path, None, tmp_path)
    enrichment: list[str] = []
    transmitted: list[tuple[int, int]] = []
    answer = native_aibom_stored_export._answer  # pyright: ignore[reportPrivateUsage]

    def enrich(artifact: SimpleNamespace, **_kwargs: object) -> dict[str, object]:
        enrichment.append(str(artifact.artifact_id))
        return {"versionInfo": {"label": ("ordinary synthetic evidence\n" * 7000)}}

    def observe(action: dict[str, object]) -> dict[str, object]:
        if action["kind"] == "complete":
            items = cast("list[dict[str, object]]", action["evidence"])
            transmitted.append((len(items), sum(len(cast("str", item["metadata"])) for item in items)))
        return answer(action)

    def reject_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("large multi-skill report should stay on the native path")

    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)
    monkeypatch.setattr(native_aibom_stored_export, "_answer", observe)
    monkeypatch.setattr(native_aibom_stored_export, "_legacy", reject_legacy)
    result = native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    expected = [row["artifact_id"] for row in store.rows]
    assert result is not None and [row["artifact_id"] for row in result] == expected
    assert store.reads == 1 and enrichment == expected
    assert len(transmitted) > 1 and sum(count for count, _ in transmitted) == len(expected)
    assert all(size <= 1024 * 1024 for _, size in transmitted)


def test_a_late_native_subbatch_failure_never_returns_partial_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _multiple_skills(tmp_path, 2)
    context = HarnessContext(tmp_path, None, tmp_path)
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature: True)
    monkeypatch.setattr(native_aibom_stored_export, "_BATCH_BYTES", 1400)
    enriched: list[str] = []
    completed: list[str] = []

    def enrich(artifact: SimpleNamespace, **_kwargs: object) -> dict[str, object]:
        enriched.append(str(artifact.artifact_id))
        return {"versionInfo": {"label": "fixture " * 105}}

    def answer(action: dict[str, object]) -> dict[str, object]:
        batch = cast("dict[str, object]", json.loads(cast("str", action["batch"])))
        rows = cast("list[dict[str, object]]", batch["rows"])
        if action["kind"] == "prepare":
            return {
                "schema": _SCHEMA,
                "result": "needs_local_trust",
                "binding": "a" * 64,
                "requests": [
                    {
                        "index": index,
                        "artifact": {
                            "artifact_type": "skill_file",
                            "artifact_id": row["artifact_id"],
                            "name": row["artifact_name"],
                            "config_path": row["config_path"],
                        },
                    }
                    for index, row in enumerate(rows)
                ],
            }
        assert len(rows) == 1
        assert [item["index"] for item in cast("list[dict[str, object]]", action["evidence"])] == [0]
        completed.append(cast("str", rows[0]["artifact_id"]))
        if len(completed) == 2:
            return {"schema": _SCHEMA, "result": "unavailable"}
        return {"schema": _SCHEMA, "result": "complete", "rows": [{**rows[0], "trust_verdict": "unknown"}]}

    def reject_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("an unavailable later batch must not cause fallback")

    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)
    monkeypatch.setattr(native_aibom_stored_export, "_answer", answer)
    monkeypatch.setattr(native_aibom_stored_export, "_legacy", reject_legacy)
    with pytest.raises(native_aibom_stored_export.NativeStoredExportError):
        native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    assert completed == enriched == ["sample-00", "sample-01"] and store.reads == 1


@pytest.mark.parametrize("missing", ["present", "artifact_name"])
def test_capable_stored_export_rejects_omitted_original_fields(
    missing: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = CapturedStore(_row(tmp_path))
    context = HarnessContext(tmp_path, None, tmp_path)
    row = {key: value for key, value in store.row.items() if key != missing}
    row["trust_verdict"] = "unknown"
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature: True)
    monkeypatch.setattr(
        native_aibom_stored_export,
        "runtime_answer",
        lambda *_args, **_kwargs: {"schema": _SCHEMA, "result": "complete", "rows": [row]},
    )
    with pytest.raises(native_aibom_stored_export.NativeStoredExportError):
        native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    assert store.reads == 1


@pytest.mark.parametrize("path_kind", ["cwd", "report_home", "user_home"])
def test_non_utf8_caller_paths_use_the_same_captured_rows(
    path_kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    if os.name == "nt":
        pytest.skip("Unix path decoding keeps undecodable bytes as surrogates")
    caller_path = tmp_path / os.fsdecode(b"sample-\xff")
    if path_kind == "cwd":
        try:
            caller_path.mkdir()
            monkeypatch.chdir(caller_path)
        except OSError:
            # Some Unix filesystems reject such a name, but the caller wire
            # validation still has to recognize a surrogate from another host.
            monkeypatch.setattr(Path, "cwd", classmethod(lambda _cls: caller_path))
    if path_kind == "user_home":
        monkeypatch.setenv("HOME", str(caller_path))
    context = HarnessContext(caller_path if path_kind == "report_home" else tmp_path, None, tmp_path)
    store = CapturedStore({**_row(tmp_path), "artifact_type": "plugin"})
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature: True)

    def no_dispatch(*_args: object, **_kwargs: object) -> None:
        pytest.fail("surrogate caller path reached the native wire")

    monkeypatch.setattr(native_aibom_stored_export, "runtime_answer", no_dispatch)
    expected = aibom_cli._artifact_rows_from_store(  # pyright: ignore[reportPrivateUsage]
        CapturedStore(store.row), (), context=context, generated_at=_GENERATED
    )
    assert native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED) == expected
    assert store.reads == 1


def test_public_aibom_follows_actual_inventory_pages_and_rejects_a_late_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import sqlite3

    from codex_plugin_scanner.cli import main
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
    from codex_plugin_scanner.guard.models import GuardArtifact
    from codex_plugin_scanner.guard.store import GuardStore

    if not runtime_offers("native-aibom-stored-export-v1"):
        pytest.skip("matching native stored export runtime is not installed")

    home = tmp_path / "home"
    home.mkdir()
    guard_home = tmp_path / "guard"
    store = GuardStore(guard_home)
    for artifact_id, name in (("c", "Beta"), ("b", "Alpha"), ("a", "Alpha"), ("d", "Gamma")):
        store.record_inventory_artifact(
            artifact=GuardArtifact(
                artifact_id=artifact_id,
                name=name,
                harness="codex",
                artifact_type="plugin",
                source_scope="global",
                config_path=str(home / f"{artifact_id}.json"),
                # Four distinct rows exceed the native store's 1 MiB page.
                publisher="ordinary sample " * 23_000,
            ),
            artifact_hash=f"sample-{artifact_id}",
            policy_action="allow",
            changed=False,
            now=_GENERATED,
            approved=True,
        )
    expected = [row["artifact_id"] for row in store.list_inventory()]
    assert expected == ["a", "b", "c", "d"]
    calls: list[dict[str, object]] = []
    dispatches: list[str] = []
    fail_later = False
    real_call = GuardStore._native_store_call  # pyright: ignore[reportPrivateUsage]
    real_answer = native_aibom_stored_export._answer  # pyright: ignore[reportPrivateUsage]

    def observe(
        owner: GuardStore, method: str, args: dict[str, object], *, busy_timeout_seconds: float | None = None
    ) -> object:
        if method == "list_artifact_inventory":
            calls.append(args)
            if fail_later and "after" in args:
                raise sqlite3.DatabaseError("synthetic interrupted later inventory read")
        return real_call(owner, method, args, busy_timeout_seconds=busy_timeout_seconds)

    def answer(action: dict[str, object]) -> dict[str, object]:
        dispatches.append(str(action["kind"]))
        return real_answer(action)

    def no_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("page handling should not reread or use the legacy exporter")

    monkeypatch.setattr(GuardStore, "_native_store_call", observe)
    monkeypatch.setattr(aibom_cli, "collect_aibom_snapshots", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(aibom_cli, "_resolve_trust_attestation_context", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(native_aibom_stored_export, "_answer", answer)
    monkeypatch.setattr(aibom_cli, "_artifact_rows_from_store", no_legacy)
    argv = ["guard", "aibom", "export", "--home", str(home), "--guard-home", str(guard_home), "--format", "json"]
    assert main(argv) == 0
    output = json.loads(capsys.readouterr().out)
    assert [item["artifact_id"] for item in output["artifacts"]] == expected
    assert len(calls) >= 2 and all("after" in page for page in calls[1:])
    assert "after" not in calls[0] and dispatches.count("prepare") >= 2

    calls.clear()
    dispatches.clear()
    fail_later = True
    assert main(argv) == 1
    output = json.loads(capsys.readouterr().out)
    assert output == {"error": "native_aibom_stored_export_unavailable"}
    assert len(calls) == 2 and "after" not in calls[0] and "after" in calls[1]
    assert not dispatches
