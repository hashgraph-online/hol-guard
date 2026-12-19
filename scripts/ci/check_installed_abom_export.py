"""Check public ABOM and stored AIBOM exports with the CI wheel runtime."""

from __future__ import annotations

import io
import json
import os
import runpy
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile


def _console(console: Path, home: Path, *options: str, expected: int = 0) -> str:
    output, errors = io.StringIO(), io.StringIO()
    argv = [str(console), "abom", "--guard-home", str(home), *options]
    with patch.object(sys, "argv", argv), redirect_stdout(output), redirect_stderr(errors):
        try:
            runpy.run_path(str(console), run_name="__main__")
        except SystemExit as exc:
            if exc.code != expected:
                raise RuntimeError(f"ABOM exited with {exc.code}; expected {expected}") from exc
        else:
            raise RuntimeError("installed console script did not exit")
    if expected:
        assert not output.getvalue()
        assert "native_abom_export_unavailable" in errors.getvalue()
    return output.getvalue()


def _installed_subprocess(console: Path, root: Path, home: Path, *options: str) -> str:
    result = subprocess.run(
        [str(console), "abom", "--guard-home", str(home), *options],
        cwd=root,
        env={**os.environ, "PYTHONPATH": "", "PYTHONNOUSERSITE": "1"},
        capture_output=True,
        encoding="utf-8",
        timeout=20,
        check=True,
    )
    return result.stdout


def _report_without_clock(output: str) -> dict[str, object]:
    report: dict[str, object] = json.loads(output)
    timestamp = report.pop("generated_at")
    assert isinstance(timestamp, str) and timestamp
    return report


def _check(root: Path, wheel: Path) -> None:
    import codex_plugin_scanner
    from codex_plugin_scanner.guard import native_aibom_stored_export
    from codex_plugin_scanner.guard.cli import abom_export
    from codex_plugin_scanner.guard.models import GuardArtifact
    from codex_plugin_scanner.guard.store import GuardStore

    prefix = Path(sys.prefix).resolve()
    console = Path(sys.executable).parent / "hol-guard"
    module = Path(abom_export.__file__).resolve()
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    native_root = package / "_native"
    assert console.is_file() and console.resolve().is_relative_to(prefix)
    assert module.is_relative_to(package) and native_root.is_relative_to(prefix)
    manifest_file = native_root / "runtime-manifest.json"
    rubric = package / "guard/contracts/data/trust/mcp-baseline.v1.json"
    with ZipFile(wheel) as archive:
        for installed in (module, manifest_file, rubric, Path(native_aibom_stored_export.__file__).resolve()):
            member = f"codex_plugin_scanner/{installed.relative_to(package).as_posix()}"
            assert installed.read_bytes() == archive.read(member), member
    status = abom_export.native_runtime_status()
    manifest, capabilities, identity = status.manifest, status.capabilities, status.identity
    assert status.mode == "auto" and status.available and status.compatible
    assert manifest is not None and capabilities is not None and identity is not None
    assert identity.path.resolve().is_relative_to(native_root)
    assert identity.sha256 == manifest.runtime_sha256
    assert capabilities.build_sha == manifest.source_sha
    assert capabilities.runtime_version == manifest.package_version
    assert "abom-export-fragment-v1" in capabilities.features
    assert capabilities.features.count("native-aibom-stored-export-v1") == 1

    home = root / "guard"
    store = GuardStore(home)
    marker = "sk-" + "syntheticmarker" * 2
    for harness, name in (("codex", "sample | 🧭"), ("opencode", "other sample")):
        store.record_inventory_artifact(
            artifact=GuardArtifact(
                artifact_id=f"synthetic:{harness}",
                name=name,
                harness=harness,
                artifact_type="plugin",
                source_scope="global",
                config_path=str(root / f"{marker}.json"),
            ),
            artifact_hash="a" * 64,
            policy_action="allow",
            changed=False,
            now="2026-10-01T12:00:00+00:00",
            approved=True,
        )
    assert marker in str(store.list_inventory())
    plain_markdown = _installed_subprocess(console, root, home)
    plain_json = _installed_subprocess(console, root, home, "--format", "json")
    calls: list[bool] = []
    refuse_second = False
    real_call = abom_export._run_native_process

    def observe(
        path: Path, args: tuple[str, ...], *, input_text: str, timeout_seconds: float, output_limit: int
    ) -> str | None:
        assert path == identity.path and args == ("abom-export-fragment", "--stdin")
        assert marker not in input_text
        frame = json.loads(input_text)
        calls.append(frame["header"])
        result = real_call(
            path, args, input_text=input_text, timeout_seconds=timeout_seconds, output_limit=output_limit
        )
        assert result
        return None if refuse_second and len(calls) == 2 else result

    with (
        patch.object(abom_export, "_run_native_process", observe),
        patch.object(abom_export, "_legacy_payload", side_effect=AssertionError("installed legacy fallback")),
    ):
        markdown = _console(console, home)
        assert markdown == plain_markdown
        assert markdown.startswith("# HOL Guard ABOM\n\n") and markdown.endswith("\n\n")
        assert "| sample | 🧭 | codex | plugin | global | allow | yes |" in markdown
        for options in (("--format", "json"), ("--format", "markdown", "--json")):
            string = _console(console, home, *options)
            assert _report_without_clock(string) == _report_without_clock(plain_json)
            payload = json.loads(string)
            assert marker not in string and "*****" in payload["artifacts"][0]["config_path"]
            assert payload["artifact_count"] == 2
            assert [row["trust_verdict"] for row in payload["artifacts"]] == ["allow", "allow"]
            assert payload["markdown"] + "\n" == markdown
        assert calls == [True, True, True]

        calls.clear()
        refuse_second = True
        with patch.object(abom_export, "_BATCH_BYTES", 1):
            _console(console, home, "--json", expected=1)
        assert calls == [True, False]

    _check_stored_aibom(console, root)
    _check_stored_aibom(console, root, large=True)
    _check_instruction_trust(root, capabilities.features)
    _check_mcp_surface_trust(root, home, capabilities.features)


def _check_stored_aibom(console: Path, root: Path, *, large: bool = False) -> None:
    from codex_plugin_scanner.guard import aibom_cli, native_aibom_stored_export
    from codex_plugin_scanner.guard.models import GuardArtifact
    from codex_plugin_scanner.guard.store import GuardStore

    scope = root / ("aibom-large" if large else "aibom-small")
    home, guard = scope / "fixture-home", scope / "aibom-guard"
    home.mkdir(parents=True)
    store = GuardStore(guard)
    names = ["first", "second"]
    if large:
        names.extend(f"sample-{index:02}" for index in range(7))
    present_names = [name for name in sorted(names) if name != "second"]
    label = "ordinary synthetic evidence\n" * 7000 if large else "synthetic evidence"
    for name in names:
        if name in present_names:
            (home / f"{name}.md").write_text("# A synthetic local note\n", encoding="utf-8")
        store.record_inventory_artifact(
            artifact=GuardArtifact(
                artifact_id=name,
                name=name,
                harness="codex",
                artifact_type="skill_file",
                source_scope="global",
                config_path=str(home / f"{name}.md"),
            ),
            artifact_hash="a" * 64,
            policy_action="allow",
            changed=False,
            now="2026-10-01T12:00:00+00:00",
            approved=True,
        )

    phases: list[object] = []
    enriched: list[str] = []
    answer = native_aibom_stored_export._answer

    def observe(action: dict[str, object]) -> dict[str, object]:
        phases.append(action["kind"])
        return answer(action)

    def trust(artifact: GuardArtifact, **_kwargs: object) -> dict[str, object]:
        assert artifact.artifact_id in present_names
        assert artifact.config_path == str(home / f"{artifact.artifact_id}.md")
        enriched.append(artifact.artifact_id)
        return {"versionInfo": {"label": label}}

    def invoke(form: str) -> str:
        out, err = io.StringIO(), io.StringIO()
        argv = [
            str(console),
            "guard",
            "aibom",
            "export",
            "--home",
            str(home),
            "--guard-home",
            str(guard),
            "--workspace",
            str(home),
            "--format",
            form,
        ]
        with patch.object(sys, "argv", argv), redirect_stdout(out), redirect_stderr(err):
            try:
                runpy.run_path(str(console), run_name="__main__")
            except SystemExit as exc:
                assert exc.code == 0, err.getvalue()
            else:
                raise RuntimeError("installed AIBOM console did not exit")
        assert str(home) not in out.getvalue()
        return out.getvalue()

    with (
        patch.object(aibom_cli, "collect_aibom_snapshots", return_value=()),
        patch.object(aibom_cli, "_resolve_trust_attestation_context", return_value={}),
        patch.object(aibom_cli, "apply_local_trust_metadata", side_effect=trust),
        patch.object(aibom_cli, "_artifact_rows_from_store", side_effect=AssertionError("legacy rows used")),
        patch.object(native_aibom_stored_export, "_legacy", side_effect=AssertionError("legacy export used")),
        patch.object(native_aibom_stored_export, "_answer", observe),
    ):
        report = json.loads(invoke("json"))
        markdown = "" if large else invoke("markdown")
    rows = report["artifacts"]
    assert [row["artifact_id"] for row in rows] == sorted(names)
    assert [row["artifact_id"] for row in rows if row["present"]] == present_names
    assert rows[0]["config_path"] == "{home}/first.md"
    assert all(row["versionInfo"]["label"] == label for row in rows if row["present"])
    assert all(row["present"] is True for row in store.list_inventory())
    if large:
        assert len(label.encode("utf-8")) * len(present_names) > 1024 * 1024
        assert phases.count("complete") > 1 and enriched == present_names
    else:
        assert "| first |" in markdown and "| second |" in markdown
        assert enriched == ["first", "first"]
        assert phases == ["prepare", "complete", "prepare", "complete"]


def _check_instruction_trust(root: Path, features: tuple[str, ...]) -> None:
    from codex_plugin_scanner.guard import aibom_trust_metadata as trust
    from codex_plugin_scanner.guard.models import GuardArtifact

    assert features.count("aibom-instruction-trust-claims-v2") == 1
    source = root / "DESIGN.md"
    source.write_text(
        "# Design notes\n\u1c8ascope: summarize sample weather.\n"
        "Review the public reference.\nThe maintainer owns this draft.\n",
        encoding="utf-8",
    )
    artifact = GuardArtifact(
        artifact_id="synthetic:instruction:design",
        name="DESIGN.md",
        harness="codex",
        artifact_type="instruction",
        source_scope="project",
        config_path=str(source),
    )

    def evaluate() -> dict[str, object]:
        return trust.apply_local_trust_metadata(
            artifact,
            captured_at="2026-12-01T12:00:00Z",
            item_kind="overlay",
            metadata={"instructionRole": "design_md"},
            workspace_dir=root,
        )

    with patch.object(trust, "_supports_native_instruction_trust", return_value=False):
        reference = evaluate()
    assert isinstance(reference.get("trustResolution"), dict) and reference.get("trustLayers")

    real_call = trust.native_runner_authority
    calls: list[str] = []

    def observe(kind: str, args: dict[str, object]) -> dict[str, object]:
        assert str(root) not in json.dumps(args)
        assert args.get("domain") is None and isinstance(args.get("instruction"), dict)
        calls.append(kind)
        return real_call(kind, args)

    with (
        patch.object(trust, "native_runner_authority", observe),
        patch.object(trust, "legacy_instruction_domain", side_effect=AssertionError("legacy instruction scoring")),
    ):
        assert evaluate() == reference
    assert calls == ["aibom_instruction_trust_claims"]


def _check_mcp_surface_trust(root: Path, home: Path, features: tuple[str, ...]) -> None:
    from codex_plugin_scanner.guard import aibom_trust_metadata as trust
    from codex_plugin_scanner.guard.aibom_mcp_surface_runtime import mcp_surface_claims_scope
    from codex_plugin_scanner.guard.native_context import bound_context_digest_home

    assert features.count("aibom-mcp-surface-trust-claims-v1") == 1
    config = root / "fixture-mcp-tool.json"
    config.write_text("{}", encoding="utf-8")
    artifact = SimpleNamespace(artifact_type="mcp_tool", config_path=str(config))
    calls: list[str] = []
    real_call = trust.native_runner_authority

    def evaluate() -> dict[str, object]:
        return trust.apply_local_trust_metadata(
            artifact,
            captured_at="2026-12-01T12:00:00Z",
            item_kind="mcp_tool",
            metadata={"toolName": "Fixture Notes", "serverCommand": "fixture-inert-tool", "serverTransport": "stdio"},
            workspace_dir=root,
        )

    def observe(kind: str, args: dict[str, object], *, guard_home: Path) -> dict[str, object]:
        assert kind == "aibom_mcp_surface_trust_claims" and guard_home == home
        assert "fixture-inert-tool" not in json.dumps(args) and str(root) not in json.dumps(args)
        assert args["surface"] == {
            "label": "Fixture Notes",
            "has_command": True,
            "has_endpoint": False,
            "secure_endpoint": False,
            "transport": "stdio",
        }
        calls.append(kind)
        return real_call(kind, args, guard_home=guard_home)

    with bound_context_digest_home(home):
        # The existing route also leaves a live resident for the positive probe.
        reference = evaluate()
        assert isinstance(reference.get("trustResolution"), dict) and reference.get("trustLayers")
        with (
            mcp_surface_claims_scope(home),
            patch.object(trust, "native_runner_authority", observe),
            patch.object(
                trust, "build_mcp_surface_domain_from_facts", side_effect=AssertionError("legacy MCP scoring")
            ),
        ):
            assert evaluate() == reference
    assert calls == ["aibom_mcp_surface_trust_claims"]


def main() -> int:
    if not sys.flags.isolated or sys.prefix == sys.base_prefix:
        raise RuntimeError("use the installed virtual environment's Python -I")
    if "HOL_GUARD_NATIVE_BINARY" in os.environ:
        raise RuntimeError("ABOM check must use the wheel's native runtime")
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_file():
        raise RuntimeError("supply exactly one same-run wheel archive")
    wheel = Path(sys.argv[1]).resolve()
    with TemporaryDirectory(prefix="guard-installed-abom-") as temporary:
        root = Path(temporary)
        with patch.dict(os.environ, {"HOME": str(root), "XDG_CACHE_HOME": str(root / "cache")}):
            _check(root, wheel)
    print("Installed ABOM: native text and JSON parity, redaction, and atomic late failure verified.")
    print(
        "Installed stored AIBOM: native Markdown and JSON, bounded evidence batches, and unchanged inventory verified."
    )
    print("Installed instruction trust: matching native claim, evidence hash and one request verified.")
    print("Installed MCP surface trust: packaged rubric, dedicated Rust claim and exact legacy parity verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
