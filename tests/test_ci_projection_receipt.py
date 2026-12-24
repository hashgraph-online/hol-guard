"""A shard may skip projection preparation only for the exact verified state."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from scripts.ci import projection_receipt as receipts
from scripts.ci import run_projection_shard as runner

ROOT = Path(__file__).resolve().parents[1]
ORPHAN = "contracts/extensions/build-descriptors/command.retired.json"


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


@pytest.fixture
def checkout(tmp_path: Path) -> tuple[Path, Path]:
    """Build a small committed checkout with its two binaries and a receipt."""
    root = tmp_path / "checkout"
    for directory in receipts.DIRECTORIES:
        _write(root / directory / "projection.json", f'{{"from": "{directory}"}}\n')
    _write(root / "contributions/command-sources/command.sample.json", "{}\n")
    _write(root / ".gitignore", "rust/target\n")
    git = ["git", "-c", "user.name=ci", "-c", "user.email=ci@example.invalid", "-c", "commit.gpgsign=false"]
    for arguments in (["init", "-q"], ["add", "."], ["commit", "-qm", "sample"]):
        subprocess.run([*git, *arguments], cwd=root, check=True)
    compiler = root / "rust/target/release/guard-command-source"
    _write(compiler, "compiler")
    _write(compiler.with_name(receipts.RUNTIME_NAME), "runtime")
    receipts.write(root, compiler)
    return root, compiler


def test_exact_state_is_reused_and_orphan_descriptors_are_removed(checkout) -> None:
    root, compiler = checkout
    _write(root / ORPHAN, "{}\n")
    marker = root / receipts.UNAVAILABLE_MARKER
    _write(marker, "{}\n")
    assert receipts.restore(root, compiler) == 3
    assert not (root / ORPHAN).exists()
    assert not marker.exists()


def test_the_restore_command_reports_whether_the_checkout_matches(checkout, monkeypatch, capsys) -> None:
    root, compiler = checkout
    monkeypatch.setattr(receipts, "ROOT", root)
    _write(root / ORPHAN, "{}\n")
    assert receipts.main(["--compiler", str(compiler), "--restore"]) == 0
    assert not (root / ORPHAN).exists()
    # The plan job runs the complete preparation after this exit code.
    _write(root / "docs/guard/extensions/projection.json", "changed\n")
    assert receipts.main(["--compiler", str(compiler), "--restore"]) == 1
    assert "does not match" in capsys.readouterr().out


def _change_projection(root: Path, compiler: Path) -> None:
    _write(root / "docs/guard/extensions/projection.json", "changed\n")


def _remove_projection(root: Path, compiler: Path) -> None:
    (root / "docs/guard/extensions/projection.json").unlink()


def _add_unknown_file(root: Path, compiler: Path) -> None:
    _write(root / "docs/guard/extensions/extra.json", "{}\n")


def _change_input(root: Path, compiler: Path) -> None:
    _write(root / "contributions/command-sources/command.sample.json", '{"edited": true}\n')


def _add_input(root: Path, compiler: Path) -> None:
    _write(root / "contributions/command-sources/command.new.json", "{}\n")


def _change_compiler(root: Path, compiler: Path) -> None:
    _write(compiler, "another compiler")


def _change_runtime(root: Path, compiler: Path) -> None:
    _write(compiler.with_name(receipts.RUNTIME_NAME), "another runtime")


def _remove_receipt(root: Path, compiler: Path) -> None:
    compiler.with_name(receipts.RECEIPT_NAME).unlink()


def _edit_receipt(root: Path, compiler: Path) -> None:
    path = compiler.with_name(receipts.RECEIPT_NAME)
    path.write_text(json.dumps(json.loads(path.read_text()) | {"commit": "0" * 40}))


def _corrupt_receipt(root: Path, compiler: Path) -> None:
    compiler.with_name(receipts.RECEIPT_NAME).write_text("{")


@pytest.mark.parametrize(
    "change",
    [
        _change_projection,
        _remove_projection,
        _add_unknown_file,
        _change_input,
        _add_input,
        _change_compiler,
        _change_runtime,
        _remove_receipt,
        _edit_receipt,
        _corrupt_receipt,
    ],
)
def test_any_difference_is_refused_before_anything_is_removed(checkout, change) -> None:
    root, compiler = checkout
    _write(root / ORPHAN, "{}\n")
    change(root, compiler)
    with pytest.raises(receipts.ReceiptMismatchError):
        receipts.restore(root, compiler)
    assert (root / ORPHAN).exists()


def test_changed_inputs_never_get_a_receipt(checkout) -> None:
    root, compiler = checkout
    _change_input(root, compiler)
    with pytest.raises(receipts.ReceiptMismatchError, match="inputs differ"):
        receipts.write(root, compiler)


@pytest.mark.parametrize("matching", [True, False])
def test_shard_prepares_projections_unless_the_receipt_matches(checkout, monkeypatch, matching) -> None:
    root, compiler = checkout
    if not matching:
        _change_projection(root, compiler)
    shard = root / "shard.txt"
    shard.write_text("tests/test_other.py::test_case\n")
    monkeypatch.setenv("HOL_GUARD_NATIVE_SOURCE_COMPILER", str(compiler))
    monkeypatch.setattr(runner, "ROOT", root)
    execute = subprocess.run
    calls = []

    def record(command, **kwargs):
        if command[0] == "git":
            return execute(command, **kwargs)
        calls.append("pytest" if "-m" in command else command[-1])
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(runner.subprocess, "run", record)
    assert runner.main([str(shard)]) == 0
    assert calls == (["pytest"] if matching else ["--prepare-directory", "pytest"])


def test_evaluator_job_records_the_receipt_after_both_checks() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["native-command-evaluators"]["steps"]
    names = [step.get("name") for step in steps]
    verified = next(i for i, step in enumerate(steps) if "ci-job-native-command-build" in step.get("uses", ""))
    recorded = names.index("Record the verified projections for the test shards")
    uploaded = names.index("Upload native command evaluators")
    assert verified < names.index("Prepare current public directory before pytest collection") < recorded < uploaded
    assert f"rust/target/release/{receipts.RECEIPT_NAME}" in steps[uploaded]["with"]["path"].split()
    projections = next(step for step in steps if step.get("name") == "Upload matching native command projections")
    assert {path.rstrip("/") for path in projections["with"]["path"].split()} == set(receipts.DIRECTORIES)
