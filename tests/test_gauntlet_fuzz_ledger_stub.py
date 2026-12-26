import json
from pathlib import Path

import pytest

from ci.gauntlet.fuzz_ledger_stub import append_entries, artifacts_in, entry_stub, main
from ci.gauntlet.hole_ledger import SCHEMA, ledger_errors, load_ledger, open_entries

ROOT = Path(__file__).resolve().parents[1]
CRASH = b"synthetic crash input \x00\xff"


def _artifact(root: Path, target: str, name: str = "crash-0001", data: bytes = CRASH) -> Path:
    folder = root / target
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(data)
    return path


def _ledger(path: Path) -> Path:
    path.write_text(json.dumps({"schema": SCHEMA, "entries": []}) + "\n", encoding="utf-8")
    return path


def test_a_crash_becomes_an_open_entry_the_ledger_accepts(tmp_path):
    entry = entry_stub("broker_database_protocol", _artifact(tmp_path, "broker_database_protocol"))
    assert entry["status"] == "open"
    assert entry["cases"] == []
    assert "broker_database_protocol" in entry["summary"]
    assert "rust/fuzz/corpus/broker_database_protocol/" in entry["owed"]
    assert ledger_errors([entry], set(), set()) == []
    assert open_entries([entry]) == [entry["id"]]


def test_the_entry_names_a_digest_and_never_the_input(tmp_path):
    entry = entry_stub("shell_command", _artifact(tmp_path, "shell_command"))
    assert str(len(CRASH)) in entry["summary"]
    assert "synthetic crash input" not in json.dumps(entry)
    assert entry == entry_stub("shell_command", _artifact(tmp_path / "again", "shell_command"))


def test_two_different_crashes_get_two_ids(tmp_path):
    first = entry_stub("shell_command", _artifact(tmp_path, "shell_command", "crash-1", b"one"))
    second = entry_stub("shell_command", _artifact(tmp_path, "shell_command", "crash-2", b"two"))
    assert first["id"] != second["id"]


@pytest.mark.parametrize("target", ["", "../escape", "Upper", "a b", "x" * 80])
def test_a_name_that_is_not_a_fuzz_target_is_refused(tmp_path, target):
    artifact = _artifact(tmp_path, "shell_command")
    with pytest.raises(ValueError):
        entry_stub(target, artifact)


def test_every_target_folder_in_an_artifact_directory_is_read(tmp_path):
    _artifact(tmp_path, "shell_command", "crash-a", b"a")
    _artifact(tmp_path, "broker_http_head", "crash-b", b"b")
    assert [target for target, _ in artifacts_in(tmp_path)] == ["broker_http_head", "shell_command"]
    assert artifacts_in(tmp_path / "missing") == []


def test_append_adds_each_entry_once(tmp_path):
    ledger = _ledger(tmp_path / "ledger.json")
    entry = entry_stub("shell_command", _artifact(tmp_path, "shell_command"))
    assert append_entries([entry], ledger) == [entry["id"]]
    assert append_entries([entry], ledger) == []
    entries = load_ledger(ledger)
    assert [held["id"] for held in entries] == [entry["id"]]
    assert ledger_errors(entries, set(), set()) == []


def test_the_command_prints_stubs_and_appends_on_request(tmp_path, capsys):
    ledger = _ledger(tmp_path / "ledger.json")
    artifacts = tmp_path / "artifacts"
    _artifact(artifacts, "broker_git_transport")
    assert main(["--artifact-dir", str(artifacts), "--ledger", str(ledger)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert len(printed) == 1
    assert load_ledger(ledger) == []
    assert main(["--artifact-dir", str(artifacts), "--ledger", str(ledger), "--append"]) == 0
    capsys.readouterr()
    assert [held["id"] for held in load_ledger(ledger)] == [printed[0]["id"]]


def test_an_empty_artifact_directory_prints_an_empty_list_and_changes_nothing(tmp_path, capsys):
    ledger = _ledger(tmp_path / "ledger.json")
    assert main(["--artifact-dir", str(tmp_path / "none"), "--ledger", str(ledger), "--append"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert load_ledger(ledger) == []


def test_the_scheduled_fuzz_lane_drafts_a_stub_for_every_crash():
    workflow = (ROOT / ".github" / "workflows" / "fuzz.yml").read_text(encoding="utf-8")
    assert "ci.gauntlet.fuzz_ledger_stub" in workflow
    assert "--artifact-dir rust/fuzz/artifacts" in workflow


def test_a_repeated_artifact_in_one_batch_is_added_once(tmp_path):
    ledger = _ledger(tmp_path / "ledger.json")
    entry = entry_stub("shell_command", _artifact(tmp_path, "shell_command"))
    assert append_entries([entry, dict(entry)], ledger) == [entry["id"]]
    entries = load_ledger(ledger)
    assert [held["id"] for held in entries] == [entry["id"]]
    assert ledger_errors(entries, set(), set()) == []
