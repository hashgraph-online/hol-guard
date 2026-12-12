"""Exercise scanner CI setup through its normal command-line entry point."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
import yaml

from codex_plugin_scanner.cli import main

WORKFLOW = Path(".github/workflows/plugin-scanner.yml")


def test_init_ci_outputs_the_same_pinned_workflow_without_writing_in_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])
    monkeypatch.chdir(tmp_path)
    assert main(["init-ci", "--stdout"]) == 0
    preview = capsys.readouterr().out
    workflow = yaml.load(preview, Loader=yaml.BaseLoader)
    assert list(tmp_path.iterdir()) == []
    assert workflow["name"] == "Plugin Scanner"
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["on"] == ["pull_request", "workflow_dispatch"]
    checkout, scanner = workflow["jobs"]["scan"]["steps"]
    assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", checkout["uses"])
    assert checkout["with"] == {"persist-credentials": "false"}
    assert re.fullmatch(r"hashgraph-online/ai-plugin-scanner-action@[0-9a-f]{40}", scanner["uses"])
    assert scanner["with"] == {"pr_comment": "off", "fail_on_severity": "none"}

    assert main(["init-ci"]) == 0
    target = tmp_path / WORKFLOW
    before = target.stat()
    assert target.read_bytes() == preview.encode()
    assert main(["init-ci"]) == 0
    assert "already configured" in capsys.readouterr().out
    assert target.stat().st_mtime_ns == before.st_mtime_ns


def test_init_ci_preserves_a_workflow_already_using_its_filename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])
    target = tmp_path / WORKFLOW
    target.parent.mkdir(parents=True)
    target.write_text("name: Existing scan\n", encoding="utf-8")

    assert main(["init-ci", str(tmp_path)]) == 1
    assert "already exists" in capsys.readouterr().err
    assert target.read_text(encoding="utf-8") == "name: Existing scan\n"


def test_init_ci_refuses_a_linked_workflow_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["plugin-scanner"])
    project = tmp_path / "project"
    linked = tmp_path / "another-directory"
    project.mkdir()
    linked.mkdir()
    try:
        (project / ".github").symlink_to(linked, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Symlinks are unavailable: {exc}")

    assert main(["init-ci", str(project)]) == 1
    assert "Refusing to write through a link" in capsys.readouterr().err
    assert list(linked.iterdir()) == []
