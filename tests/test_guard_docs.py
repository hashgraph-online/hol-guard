"""Generated Guard install/connect docs contract tests."""

from __future__ import annotations

import json
import sys
from importlib.resources import files
from pathlib import Path

import pytest

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard.cli import install_connect_guide

REPO_ROOT = Path(__file__).resolve().parents[1]


def _read_repo_file(relative_path: str) -> str:
    return (REPO_ROOT / relative_path).read_text(encoding="utf-8")


def _packaged_text() -> str:
    return (
        files("codex_plugin_scanner.guard.contracts")
        .joinpath("data")
        .joinpath("guides")
        .joinpath("install-connect.v1.json")
        .read_text(encoding="utf-8")
    )


@pytest.mark.parametrize("runtime_mode", ["auto", "off", "force"])
def test_explain_install_connect_is_available_without_a_native_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], runtime_mode: str
) -> None:
    monkeypatch.setenv("HOL_GUARD_NATIVE", runtime_mode)
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(tmp_path / "absent-runtime"))
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "120")
    args = [
        "guard",
        "explain",
        "install-connect",
        "--home",
        str(tmp_path / "home"),
        "--workspace",
        str(tmp_path / "workspace"),
        "--guard-home",
        str(tmp_path / "guard"),
    ]
    assert main([*args, "--json"]) == 0
    output = capfd.readouterr().out
    assert output == _packaged_text()
    payload = json.loads(output)
    assert payload["share_commands"]["terminal"] == "hol-guard explain install-connect"
    assert payload["share_commands"]["cloud"] == "hol-guard connect status"

    assert main(args) == 0
    rendered = capfd.readouterr().out
    # Rich can pad lines to the console width; its order and content stay the same.
    assert "\n".join(line.rstrip() for line in rendered.splitlines()) == output.rstrip()
    assert not (tmp_path / "guard").exists()


@pytest.mark.parametrize(
    "contents",
    [None, b"invalid-json", b" " * (16 * 1024 + 1), b'{"target":"install-connect"}'],
    ids=["missing", "bad-json", "oversized", "incomplete"],
)
def test_explain_install_connect_fails_cleanly_on_a_bad_package_resource(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], contents: bytes | None
) -> None:
    resource = tmp_path / "data/guides/install-connect.v1.json"
    resource.parent.mkdir(parents=True)
    if contents is not None:
        resource.write_bytes(contents)
    monkeypatch.setattr(install_connect_guide, "files", lambda _package: tmp_path)
    assert (
        main(
            [
                "guard",
                "explain",
                "install-connect",
                "--json",
                "--home",
                str(tmp_path / "home"),
                "--workspace",
                str(tmp_path / "workspace"),
                "--guard-home",
                str(tmp_path / "guard"),
            ]
        )
        == 1
    )
    captured = capfd.readouterr()
    assert captured.out == ""
    assert "Guard's offline install/connect guide is unavailable." in captured.err
    assert str(tmp_path) not in captured.err


def test_nearby_targets_still_require_native_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HOL_GUARD_NATIVE", "force")
    monkeypatch.setenv("HOL_GUARD_NATIVE_BINARY", str(tmp_path / "absent-runtime"))
    args = ["--home", str(tmp_path / "home"), "--guard-home", str(tmp_path / "guard"), "--json"]
    assert main(["guard", "explain", " INSTALL-CONNECT ", *args]) == 0
    assert json.loads(capfd.readouterr().out)["target"] == "install-connect"

    assert main(["guard", "explain", "install-connect-extra", *args]) == 1
    captured = capfd.readouterr()
    assert captured.out == ""
    assert "native_guard_config_unavailable" in captured.err


def test_static_docs_include_canonical_install_connect_commands() -> None:
    docs_text = "\n".join(
        [
            _read_repo_file("README.md"),
            _read_repo_file("docs/guard/get-started.md"),
            _read_repo_file("docs/guard/local-vs-cloud.md"),
            _read_repo_file("docs/guard/testing-matrix.md"),
        ]
    )

    for item in json.loads(_packaged_text())["commands"]:
        assert item["command"] in docs_text


def test_static_docs_make_init_the_first_run_path() -> None:
    readme_text = _read_repo_file("README.md")
    get_started_text = _read_repo_file("docs/guard/get-started.md")

    readme_quickstart = readme_text.split("## Install HOL Guard", 1)[1].split(
        "## What HOL Guard Protects",
        1,
    )[0]
    everyday_flow = get_started_text.split("## The everyday flow", 1)[1].split(
        "## Which command should I use?",
        1,
    )[0]
    first_step = everyday_flow.split("2. Alternatively", 1)[0]

    assert "hol-guard init" in readme_quickstart
    assert "hol-guard init" in first_step
    assert "hol-guard bootstrap" not in first_step
    assert "first-run" in readme_text.lower()
    assert "first-run" in get_started_text.lower()
    assert "asks before each setup change" in readme_text
    assert "Nothing opens or changes until you approve" in get_started_text
    assert "reports completion before the next prompt appears" in get_started_text
    assert "hol-guard init --yes" in get_started_text
    assert "desktop notification" in get_started_text.lower()


def test_static_docs_explain_safe_decode_sandbox_guarantee() -> None:
    docs_text = "\n".join(
        [
            _read_repo_file("docs/guard/architecture.md"),
            _read_repo_file("docs/guard/local-vs-cloud.md"),
        ]
    ).lower()

    assert "safe decode" in docs_text
    assert "never executes decoded payloads" in docs_text
    assert "base64" in docs_text
    assert "powershell" in docs_text


def test_static_docs_cover_supply_chain_support_levels() -> None:
    docs_text = "\n".join(
        [
            _read_repo_file("docs/guard/get-started.md"),
            _read_repo_file("docs/guard/testing-matrix.md"),
        ]
    ).lower()

    assert "hol-guard cloud sync-intel" in docs_text
    assert "protected" in docs_text
    assert "beta" in docs_text
    assert "monitor-only" in docs_text


def test_static_docs_cover_local_supply_chain_firewall_commands() -> None:
    docs_text = "\n".join(
        [
            _read_repo_file("README.md"),
            _read_repo_file("docs/guard/get-started.md"),
            _read_repo_file("docs/guard/local-vs-cloud.md"),
        ]
    ).lower()

    assert "hol-guard supply-chain scan" in docs_text
    assert "hol-guard supply-chain explain" in docs_text
    assert "hol-guard protect" in docs_text


def test_static_docs_cover_ci_wrapper_examples() -> None:
    docs_text = "\n".join(
        [
            _read_repo_file("README.md"),
            _read_repo_file("docs/guard/get-started.md"),
            _read_repo_file("docs/guard/testing-matrix.md"),
        ]
    ).lower()

    assert "hol-guard protect -- npm ci" in docs_text
    assert "install dependencies through hol guard" in docs_text
    assert ".github/workflows" in docs_text


def test_static_docs_include_skill_guidance_for_package_install_workflows() -> None:
    docs_text = "\n".join(
        [
            _read_repo_file("docs/guard/SKILL.md"),
            _read_repo_file("docs/guard/get-started.md"),
        ]
    ).lower()

    assert "before package installs" in docs_text
    assert "hol-guard protect --dry-run -- npm install" in docs_text
    assert "hol-guard supply-chain audit --json" in docs_text


def test_release_checklist_mentions_oauth_only_connect_and_token_retirement() -> None:
    release_checklist = _read_repo_file("docs/guard/release-checklist.md").lower()

    assert "hol-guard connect" in release_checklist
    assert "oauth" in release_checklist
    assert "token" in release_checklist
    assert "retired" in release_checklist


def test_project_metadata_declares_apache_license() -> None:
    license_text = _read_repo_file("LICENSE")
    pyproject_text = _read_repo_file("pyproject.toml")
    readme_text = _read_repo_file("README.md")

    assert "Apache License" in license_text
    assert "Version 2.0, January 2004" in license_text
    pyproject_data = tomllib.loads(pyproject_text)
    assert pyproject_data.get("project", {}).get("license") == "Apache-2.0"
    readme_parts = readme_text.split("## License", 1)
    assert len(readme_parts) == 2, "README.md is missing a '## License' section"
    assert "Apache-2.0" in readme_parts[1]


def test_static_docs_do_not_claim_mit_license_for_hol_guard() -> None:
    docs_text = "\n".join(
        [
            _read_repo_file("README.md"),
            _read_repo_file("docs/guard/get-started.md"),
            _read_repo_file("docs/guard/local-vs-cloud.md"),
            _read_repo_file("docs/guard/architecture.md"),
            _read_repo_file("docs/guard/SKILL.md"),
        ]
    )

    forbidden_claims = (
        "published under MIT",
        "MIT licensed",
        "licensed under MIT",
        "hol-guard is MIT",
        "HOL Guard is MIT",
    )
    for claim in forbidden_claims:
        assert claim.lower() not in docs_text.lower()


def test_static_docs_cover_false_positive_remediation_and_incident_response() -> None:
    docs_text = "\n".join(
        [
            _read_repo_file("docs/guard/remediation.md"),
            _read_repo_file("docs/guard/incident-response.md"),
            _read_repo_file("docs/guard/get-started.md"),
        ]
    ).lower()

    assert "verified false positive" in docs_text
    assert "expiring exception" in docs_text
    assert "blocked malware" in docs_text
    assert "supply-chain audit --json" in docs_text
