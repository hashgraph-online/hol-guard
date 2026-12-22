"""Replay the portable Gauntlet commit with explicit signing on GnuPG hosts."""

import json
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

import pytest

from tests import test_guard_benign_false_positive_gate as gate

gate_environment = gate.gate_environment
CASE = "git-cd-commit-message-paragraphs"


@pytest.fixture(scope="module")
def signer():
    for name in ("/usr/bin/gpg", "/usr/local/bin/gpg", "/opt/homebrew/bin/gpg"):
        if Path(name).is_file() and os.access(name, os.X_OK):
            return name
    pytest.skip("No supported GnuPG installation")


def signed_command(program):
    catalog = Path(__file__).parents[1] / "ci/gauntlet/scenarios.json"
    cases = json.loads(catalog.read_text(encoding="utf-8"))["scenarios"]
    command = next(case["commands"][-1] for case in cases if case["id"] == CASE)
    assert command.startswith("cd {{workspace}} && git commit -m ")
    pin = f"git -c gpg.format=openpgp -c gpg.program={program} commit -S"
    return command.replace("git commit", pin, 1)


@pytest.mark.parametrize("harness", ["omp", "claude-code", "codex", "zcode", "qoder", "cursor"])
def test_signed_cd_gate(harness, signer, gate_environment):
    fixture, worker = gate_environment
    command = signed_command(signer).replace("{{workspace}}", "${WORKTREE}")
    case = gate.GateCase(f"{CASE}@{harness}", CASE, "git", harness, "shell", {"command": command}, "worktree", "allow")
    result, count = gate._review(case, fixture, worker)
    assert gate._quiet_allow(result, count), gate._describe(case, result, count)


def test_signed_cd_execution(signer, tmp_path):
    # Keep the socket path short and the ephemeral keyring separate from the checkout.
    with tempfile.TemporaryDirectory() as home:
        env = {"HOME": home, "GNUPGHOME": home, "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1"}

        def run(*args):
            return subprocess.run(args, cwd=tmp_path, env=env, check=True, capture_output=True, timeout=30)

        try:
            run(
                signer,
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                "Fixture <fixture>",
                "ed25519",
                "sign",
                "1d",
            )
            run("git", "init", "-q")
            run("git", "config", "user.name", "Fixture")
            run("git", "config", "user.signingkey", "Fixture")
            run("git", "config", "user.email", "fixture")
            run("git", "config", "gpg.program", "./missing-signer")
            (tmp_path / "retry-guide.md").write_text("Retry after setup\n", encoding="utf-8")
            run("git", "add", "retry-guide.md")
            # Execute only the fixed Git argv in the selected directory, never a catalog shell script.
            args = shlex.split(signed_command(signer))[3:]
            assert args[6:] == ["-S", "-m", "Update guide", "-m", "Document setup; explain retries."]
            run(*args)
            run("git", "-c", f"gpg.program={signer}", "verify-commit", "HEAD")
        finally:
            subprocess.run(
                [str(Path(signer).with_name("gpgconf")), "--kill", "gpg-agent"],
                env=env,
                capture_output=True,
                timeout=15,
            )
