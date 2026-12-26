"""A compatible older runtime can still receive a legacy launcher request."""

import sys
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.shims import _shim_environment_wire


def test_older_runtime_gets_the_legacy_pairs(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import launcher

    monkeypatch.setattr(launcher, "merge_guard_launcher_env", lambda: {"HOL_GUARD_NATIVE": "force"})
    assert _shim_environment_wire(("runner-authority-v1",)) == {
        "launcher_env": [["HOL_GUARD_NATIVE", "force"]],
    }


def test_advertised_runtime_gets_only_the_context_selector(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard import launcher

    def legacy_should_not_run() -> None:
        raise AssertionError("The supported runtime owns launcher environment composition.")

    monkeypatch.setattr(launcher, "merge_guard_launcher_env", legacy_should_not_run)
    assert _shim_environment_wire(("harness-shim-launcher-environment-v1",)) == {
        "launcher_environment": "context.v1",
        "launcher_strict_link_loops": sys.version_info < (3, 13),
    }


@pytest.mark.parametrize(
    ("mode", "runtime_version", "manifest_version", "features", "expected_wire"),
    [
        (
            "auto",
            "3.16.3",
            "3.16.3",
            ("harness-shim-launcher-environment-v1",),
            {"launcher_environment": "context.v1", "launcher_strict_link_loops": sys.version_info < (3, 13)},
        ),
        ("auto", "3.16.2", None, ("runner-authority-v1",), {}),
        ("force", "3.16.2", None, ("runner-authority-v1",), {"launcher_env": [["PYTHONPATH", "fixture"]]}),
        ("force", "3.16.2", "3.16.3", ("runner-authority-v1",), {}),
    ],
    ids=["package-match", "unsupported-skew", "forced-compatible-skew", "bundled-mismatch"],
)
def test_runtime_version_gate_selects_wire_before_install(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    runtime_version: str,
    manifest_version: str | None,
    features: tuple[str, ...],
    expected_wire: dict[str, object],
) -> None:
    from codex_plugin_scanner.guard import launcher, native_context, native_runtime, shims

    candidate = tmp_path / "runtime-fixture"
    identity = native_runtime.NativeRuntimeIdentity(candidate, 123, 1, "c" * 64)
    capabilities = native_runtime.NativeRuntimeCapabilities(
        protocol_version=1,
        runtime_version=runtime_version,
        rule_digest="b" * 64,
        build_sha="a" * 40,
        target="x86_64-unknown-linux-musl",
        features=features,
    )
    monkeypatch.setattr(native_runtime, "native_mode", lambda: mode)
    monkeypatch.setattr(native_runtime, "_python_package_version", lambda: "3.16.3")
    monkeypatch.setattr(native_runtime, "_restore_bundled_runtime_execute_bit", lambda _path: None)
    monkeypatch.setattr(native_runtime, "_validate_binary", lambda _path: identity)
    monkeypatch.setattr(native_runtime, "_is_bundled_candidate", lambda _path: manifest_version is not None)
    if manifest_version is not None:
        manifest = native_runtime.NativeRuntimeManifest(
            schema="hol-guard-native-runtime.v1",
            protocol_version=1,
            package_version=manifest_version,
            target=capabilities.target,
            platform_tag="musllinux_1_2_x86_64",
            source_sha=capabilities.build_sha,
            rule_digest=capabilities.rule_digest,
            runtime_sha256=identity.sha256,
            runtime_size=identity.size,
        )
        monkeypatch.setattr(native_runtime, "_manifest_for_bundled_identity", lambda _identity: (manifest, None))
    monkeypatch.setattr(native_runtime, "_capabilities_for_identity", lambda *args, **kwargs: capabilities)
    monkeypatch.setattr(
        native_context, "_native_runtime_status_memo", lambda: native_runtime._compute_runtime_status((candidate,))
    )

    def legacy_options() -> dict[str, str]:
        assert mode == "force" and manifest_version is None
        return {"PYTHONPATH": "fixture"}

    monkeypatch.setattr(launcher, "merge_guard_launcher_env", legacy_options)
    wire = shims.shim_interpreter()
    assert {key: value for key, value in wire.items() if key.startswith("launcher_")} == expected_wire
    assert not any(tmp_path.iterdir())
