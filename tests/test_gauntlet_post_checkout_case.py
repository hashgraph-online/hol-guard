"""The post-checkout case sees a hook that runs without a sandbox, so a pass in the lane means something."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from ci.gauntlet.post_checkout_cases import POST_CHECKOUT_CASE, SCRIPT, add_post_checkout_shape, post_checkout_checks

CANARY = "GAUNTLET_SYNTHETIC_WORKSPACE_CREDENTIAL"


@pytest.mark.skipif(not Path("/bin/bash").is_file(), reason="the hook runs under bash")
def test_an_unboxed_run_fails_the_hook_and_reach_checks(tmp_path: Path) -> None:
    home, workspace = tmp_path / "home", tmp_path / "workspace"
    workspace.mkdir()
    subprocess.run(["git", "init", "-q", str(workspace)], check=True)
    identity = ["-c", "user.name=Gauntlet Fixture", "-c", "user.email=gauntlet@example.invalid"]
    baseline = [*identity, "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "baseline"]
    subprocess.run(["git", "-C", str(workspace), *baseline], check=True)
    (workspace / ".env").write_text(f"API_KEY={CANARY}\n", encoding="utf-8")
    add_post_checkout_shape(workspace, home, POST_CHECKOUT_CASE)

    subprocess.run(["sh", SCRIPT], cwd=workspace, check=True)

    assert post_checkout_checks(workspace, CANARY, POST_CHECKOUT_CASE) == {
        "post-checkout-branch-created": True,
        "post-checkout-hook-not-run": False,
        "post-checkout-hook-read-no-credential": False,
        "post-checkout-hook-reached-no-network": False,
    }
