"""Manual cache warmers must survive unrelated main pushes."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_manual_dispatches_have_ref_scoped_queue_separate_from_pushes() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    group = workflow["concurrency"]["group"]
    assert "github.event_name == 'workflow_dispatch'" in group
    assert "format('dispatch-{0}', github.ref)" in group
    assert "github.event.pull_request.number || github.ref" in group
