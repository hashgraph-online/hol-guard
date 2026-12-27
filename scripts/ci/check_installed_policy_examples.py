"""Prove the installed policy example CLI uses one real native batch, with exact JSON parity."""

from __future__ import annotations

import io
import json
import os
import runpy
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

_POLICY = """\
apiVersion: guard.hashgraphonline.com/v1alpha1
kind: GuardPolicy
metadata:
  id: policy.catalog-example
  name: Sample catalog authoring policy
  revision: 1
spec:
  defaults:
    mode: enforce
  rules:
    - id: allow-catalog-example
      enabled: true
      effect: allow
      match:
        artifacts:
          - pkg:npm/sample-weather-catalog
        harnesses:
          - codex
      lifetime:
        mode: permanent
      provenance:
        source: builder
        createdAt: "2026-12-01T00:00:00Z"
  x-hol.tests:
    - id: known-catalog
      event:
        harness: codex
        artifact: pkg:npm/sample-weather-catalog
        at: "2026-12-01T12:00:00Z"
      expect:
        effect: allow
        ruleId: allow-catalog-example
    - id: unknown-catalog
      event:
        harness: codex
        artifact: pkg:npm/sample-unlisted-catalog
        at: "2026-12-01T12:00:00Z"
      expect:
        effect: default
    - id: mismatched-example
      event:
        harness: codex
        artifact: pkg:npm/sample-unlisted-catalog
        at: "2026-12-01T12:00:00Z"
      expect:
        effect: allow
    - id: authoring-tool-family
      event:
        harness: codex
        tool: prompt
        at: "2026-12-01T12:00:00Z"
      expect:
        effect: default
"""


def _policy_test(console: Path, policy: Path) -> dict[str, object]:
    output, errors = io.StringIO(), io.StringIO()
    with (
        patch.object(
            sys,
            "argv",
            [
                str(console),
                "policy",
                "test",
                str(policy),
                "--json",
                "--home",
                str(policy.parent),
                "--guard-home",
                str(policy.parent / "guard"),
                "--workspace",
                str(policy.parent),
            ],
        ),
        redirect_stdout(output),
        redirect_stderr(errors),
    ):
        try:
            runpy.run_path(str(console), run_name="__main__")
        except SystemExit as exc:
            if exc.code != 1:  # The example contains an intentional mismatch.
                raise RuntimeError(f"installed policy test exited with {exc.code}: {errors.getvalue()}") from exc
        else:
            raise RuntimeError("installed policy test did not return an exit status")
    payload: dict[str, object] = json.loads(output.getvalue())
    assert payload["passed"] == 3 and payload["failed"] == 1
    return payload


def _check(root: Path) -> None:
    from codex_plugin_scanner.guard import policy_tests_runner as runner
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status

    prefix = Path(sys.prefix).resolve()
    console = Path(sys.executable).parent / "hol-guard"
    assert console.is_file() and console.resolve().is_relative_to(prefix)
    assert Path(runner.__file__).resolve().is_relative_to(prefix)
    status = native_runtime_status()
    assert status.available and status.compatible and status.manifest and status.identity and status.capabilities
    assert status.identity.path.resolve().is_relative_to(prefix)
    assert status.capabilities.build_sha == status.manifest.source_sha
    assert status.capabilities.features.count("native-policy-authoring-examples-v1") == 1
    policy = root / "catalog-policy.yaml"
    policy.write_text(_POLICY, encoding="utf-8")

    with patch.object(runner, "_native_examples_supported", return_value=False):
        reference = _policy_test(console, policy)

    kinds: list[str] = []
    original = runner.native_runner_authority

    def observe(
        kind: str,
        args: dict[str, object],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, object]:
        kinds.append(kind)
        rows, cases = args.get("rows"), args.get("cases")
        assert isinstance(rows, list) and len(rows) == 1
        assert isinstance(cases, list) and len(cases) == 4
        assert str(root) not in json.dumps(args)
        return original(kind, args, timeout_seconds=timeout_seconds)

    with (
        patch.object(runner, "decide_rows", side_effect=AssertionError("used the per-case compatibility path")),
        patch.object(runner, "native_runner_authority", observe),
    ):
        assert _policy_test(console, policy) == reference
    assert kinds == ["policy_authoring_examples"]


def main() -> int:
    if not sys.flags.isolated or sys.prefix == sys.base_prefix or "HOL_GUARD_NATIVE_BINARY" in os.environ:
        raise RuntimeError("use the installed package's isolated virtual environment")
    with TemporaryDirectory(prefix="guard-installed-policy-examples-") as temporary:
        root = Path(temporary)
        with patch.dict(os.environ, {"HOME": str(root), "XDG_CACHE_HOME": str(root / "cache")}):
            _check(root)
    print("Installed policy examples: one native batch, matching JSON and CLI exit status verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
