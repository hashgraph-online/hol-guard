"""The observer records the payload Guard reviewed when the extension sends it by reference."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

OBSERVER = Path(__file__).resolve().parents[1] / "ci/gauntlet/observer.ts"

# Seals the payload the way the Oh My Pi extension's referencedPayload does:
# AES-256-GCM ciphertext with the tag appended, written to a private file.
SEAL = """
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
function sealed(inner, path, tamper) {
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(inner), 'utf8'), cipher.final(), cipher.getAuthTag()]);
  writeFileSync(path, ciphertext, { mode: 0o600 });
  const sha256 = createHash('sha256').update(ciphertext).digest('hex');
  return {
    hook_event_name: inner.hook_event_name,
    tool_name: inner.tool_name,
    is_error: false,
    guard_payload_ref: {
      version: 1, path, encoding: 'json', encryption: 'aes-256-gcm',
      sha256: tamper ? '0'.repeat(64) : sha256,
      key: key.toString('base64url'), nonce: nonce.toString('base64url'),
    },
  };
}
"""


def _row(tmp_path: Path, *, tamper: bool) -> dict[str, object]:
    bun = shutil.which("bun")
    if bun is None:
        pytest.skip("the real TypeScript observer requires Bun")
    runtime = tmp_path / "runtime"
    runtime.write_text('#!/bin/sh\ncat >/dev/null\nprintf %s \'{"status":200,"body":"{}"}\'\n')
    runtime.chmod(0o755)
    inner = {
        "hook_event_name": "PostToolUse",
        "tool_name": "bash",
        "tool_call_id": "call-1",
        "tool_input": {"command": "node --help"},
        "tool_response": "x" * 30_000,
    }
    script = (
        SEAL
        + f"import install from {json.dumps(str(OBSERVER))};\n"
        + "import { spawn } from 'node:child_process';\n"
        + "install({ on: () => {} });\n"
        + f"const request = sealed({json.dumps(inner)}, {json.dumps(str(tmp_path / 'payload.json'))}, {json.dumps(tamper)});\n"
        + f"const child = spawn({json.dumps(str(runtime))}, ['pi-hook-bridge', '{{}}']);\n"
        + "child.stdin.end(JSON.stringify(request) + '\\n');\n"
    )
    log = tmp_path / "hooks.jsonl"
    subprocess.run(
        [bun, "-e", script],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env={"PATH": os.environ["PATH"], "HOME": str(tmp_path), "GUARD_GAUNTLET_OBSERVER_LOG": str(log)},
    )
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(rows) == 1
    return rows[0]


def test_referenced_payload_records_the_reviewed_tool_input(tmp_path: Path) -> None:
    row = _row(tmp_path, tamper=False)
    assert json.loads(row["input_json"]) == {"command": "node --help"}
    assert row["tool_call_id"] == "call-1"


def test_unverifiable_reference_keeps_the_missing_input(tmp_path: Path) -> None:
    row = _row(tmp_path, tamper=True)
    assert json.loads(row["input_json"]) is None
