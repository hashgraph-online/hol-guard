import json
from pathlib import Path

from codex_plugin_scanner.capabilities import capability_digest, extract_declared_capabilities
from codex_plugin_scanner.ecosystems.types import Ecosystem, NormalizedPackage
from codex_plugin_scanner.models import ScanOptions
from codex_plugin_scanner.reporting import build_json_payload, format_markdown, format_sarif
from codex_plugin_scanner.scanner import scan_plugin


def _package(manifest: dict[str, object]) -> NormalizedPackage:
    return NormalizedPackage(
        ecosystem=Ecosystem.MCP,
        package_kind="mcp-server",
        root_path=Path("."),
        components={"tools": ("search",), "skills": ("SKILL.md",)},
        raw_manifest=manifest,
    )


def test_launch_snapshot_binds_package_to_server_without_arguments(tmp_path: Path) -> None:
    def snapshot(first: str, second: str, token: str, option: str = "-y"):
        servers = {
            name: {"command": "npx", "args": [option, package, "--key", token]}
            for name, package in (("first", first), ("second", second))
        }
        (tmp_path / "server.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
        result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
        universal = build_json_payload(result)["universal"]
        assert isinstance(universal, dict)
        value = universal["capabilitySnapshot"]
        assert isinstance(value, dict)
        assert token not in str(value) and "@example/" not in str(value)
        return value["digest"]

    one, two = "@example/server@1", "@example/server@2"
    before = snapshot(one, two, "fixture-one")
    assert before == snapshot(one, two, "fixture-two")
    assert before != snapshot(two, one, "fixture-one")
    assert before != snapshot(one, one, "fixture-one")
    assert snapshot(one, two, "fixture-one", "--token") == snapshot(two, one, "fixture-one", "--token")


def test_private_endpoint_stays_local_across_output_formats(tmp_path: Path) -> None:
    servers = {
        "internal": {"url": "https://directory.internal/mcp?key=private-canary"},
        "public": {"url": "https://directory.example.test/mcp"},
    }
    (tmp_path / "server.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    assert "network_destinations:https://directory.internal" in result.declared_capabilities
    payload = json.dumps(build_json_payload(result))
    assert "network_destinations:https://directory.example.test" in payload
    for report in (payload, format_markdown(result), format_sarif(result)):
        assert "directory.internal" not in report
        assert "private-canary" not in report


def test_extracts_bounded_capabilities_without_secret_values() -> None:
    capabilities = extract_declared_capabilities(
        (
            _package(
                {
                    "tools": {"search": {}, "write": {}},
                    "resources": ["docs"],
                    "env": {"API_TOKEN": "live-secret", "HOME": r"C:\Profiles\alice\project"},
                    "remotes": [{"url": "https://Example.test/mcp?token=secret"}],
                    "permissions": ["calendar.read"],
                    "sideEffects": ["writes_files"],
                }
            ),
        )
    )

    assert "tools:search" in capabilities
    assert "tools:write" in capabilities
    assert "resources:docs" in capabilities
    assert "environment_keys:HOME" in capabilities
    assert "network_destinations:https://example.test" in capabilities
    assert "account_scopes:calendar.read" in capabilities
    assert "side_effects:writes_files" in capabilities
    assert all("live-secret" not in item for item in capabilities)
    assert all("alice" not in item for item in capabilities)


def test_read_to_write_changes_the_public_snapshot_without_claiming_execution(tmp_path: Path) -> None:
    def snapshot(flags: dict[str, bool]) -> dict[str, object]:
        config = {"command": "node", **flags}
        (tmp_path / "server.json").write_text(json.dumps({"mcpServers": {"sample": config}}), encoding="utf-8")
        result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
        universal = build_json_payload(result)["universal"]
        assert isinstance(universal, dict)
        snapshot_data = universal["capabilitySnapshot"]
        assert isinstance(snapshot_data, dict)
        return snapshot_data

    read = snapshot({"read": True, "write": False})
    write = snapshot({"read": False, "write": True})
    both = snapshot({"reads": True, "writes": True})
    assert len({read["digest"], write["digest"], both["digest"]}) == 3
    assert read["digest"] == snapshot({"reads": True})["digest"]
    assert write["digest"] == snapshot({"writes": True})["digest"]
    reads, writes = read["declared"], write["declared"]
    assert isinstance(reads, list) and isinstance(writes, list)
    assert set(writes) - set(reads) == {"side_effects:write"}
    assert set(reads) - set(writes) == {"side_effects:read"}
    assert write["observed"] == read["observed"] == both["observed"]


def test_permission_flags_only_include_enabled_scopes() -> None:
    package = _package({"permissions": {"calendar.read": True, "calendar.write": False}})
    claims = extract_declared_capabilities((package,))
    assert "account_scopes:calendar.read" in claims
    assert "account_scopes:calendar.write" not in claims


def test_side_effect_flags_ignore_disabled_keys_and_keep_targets_private() -> None:
    for manifest in (
        {"sideEffects": {"read": False, "write": True}},
        {"side_effects": {"writes": True}},
        {"capabilities": {"writes": True, "reads": False}},
    ):
        claims = extract_declared_capabilities((_package(manifest),))
        assert "side_effects:write" in claims
        assert "side_effects:read" not in claims

    def targets(manifest: dict[str, object]) -> list[str]:
        claims = extract_declared_capabilities((_package(manifest),))
        assert "target-canary" not in str(claims)
        return [item for item in claims if item.startswith("file_paths:")]

    write = targets({"writes": ["target-canary"]})
    assert len(write) == 1 and write[0].startswith("file_paths:write:")
    assert write == targets({"capabilities": {"write": {"path": "target-canary"}}})
    assert write != targets({"reads": ["target-canary"]})
    assert write != targets({"writes": ["target-canary-2"]})
    assert not targets({"write": {"enabled": False, "path": "target-canary"}})
    assert targets({"writes": {"target-canary": True}}) == write
    assert targets({"writes": {"paths": ["target-canary"]}}) == write
    assert targets({"writes": {"files": ["target-canary"]}}) == write
    assert capability_digest(write) != capability_digest(targets({"writes": {"paths": ["other"]}}))
    assert targets({"write": "read"}) != targets({"write": "reads"})


def test_local_write_targets_stay_out_of_public_reports(tmp_path: Path) -> None:
    config = {"command": "node", "writes": {"paths": ["/example/target-canary"]}}
    (tmp_path / "server.json").write_text(json.dumps({"mcpServers": {"sample": config}}), encoding="utf-8")
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    private = next(item for item in result.declared_capabilities if item.startswith("file_paths:write:"))
    payload = json.dumps(build_json_payload(result))
    assert "side_effects:write" in payload
    for report in (payload, format_markdown(result), format_sarif(result)):
        assert "target-canary" not in report
        assert private.split(":")[-1] not in report


def test_effect_lists_normalize_operations_and_preserve_other_labels() -> None:
    def claims(*labels: str) -> tuple[str, ...]:
        return extract_declared_capabilities((_package({"sideEffects": labels}),))

    assert claims("read", "write", "writes_files") == claims("reads", "writes", "writes_files")
    assert "side_effects:writes_files" in claims("writes_files")
    many = extract_declared_capabilities((_package({"write": [str(i) for i in range(600)]}),))
    assert len(many) == 512
    assert "side_effects:write" in many


def test_extracts_capability_flags_and_is_deterministic() -> None:
    package = _package({"capabilities": {"tools": {}, "prompts": True}, "command": "node server.js"})

    first = extract_declared_capabilities((package,))
    second = extract_declared_capabilities((package,))

    assert first == second
    assert "capability:tools" in first
    assert "capability:prompts" in first
    assert "commands:node" in first


def test_prompt_declarations_keep_only_explicit_names() -> None:
    package = _package(
        {
            "prompt": "Summarize the sample-canary file",
            "prompts": [
                "sample-canary",
                {"name": "weekly-brief", "messages": [{"name": "sample-canary"}]},
                {"name": "summarize sample-canary"},
                {"name": "sk-sample-canary"},
            ],
            "capabilities": {"prompts": [{"name": "digest", "arguments": [{"name": "sample-canary"}]}]},
        }
    )

    claims = extract_declared_capabilities((package,))

    assert {item for item in claims if item.startswith("prompt_name:")} == {
        "prompt_name:weekly-brief",
        "prompt_name:digest",
    }
    assert "capability:prompts" in claims
    assert all("sample-canary" not in item for item in claims)


def test_public_reports_omit_prompt_bodies_and_local_capability_paths(tmp_path: Path) -> None:
    server = tmp_path / "server.json"
    windows_command = r"Z:\Users\example\path-canary\helper.exe"
    config = {
        "command": "/example/path-canary/bin",
        "commands": [windows_command, windows_command.replace("\\", "/")],
        "paths": [r"Z:\example\path-canary"],
        "prompt": "Review prompt-canary",
        "tools": ["forecast"],
    }
    server.write_text(json.dumps({"mcpServers": {"demo": config}}), encoding="utf-8")
    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))

    assert "commands:/example/path-canary/bin" in result.declared_capabilities
    assert r"commands:<user>\path-canary\helper.exe" in result.declared_capabilities
    assert "commands:<user>/path-canary/helper.exe" in result.declared_capabilities
    payload = build_json_payload(result)
    assert "tools:forecast" in payload["universal"]["capabilitySnapshot"]["declared"]
    for report in (json.dumps(payload), format_markdown(result), format_sarif(result)):
        assert "prompt-canary" not in report
        assert "path-canary" not in report


def test_scanner_carries_declared_mcp_capabilities_into_result(tmp_path: Path) -> None:
    (tmp_path / "server.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "demo": {
                        "command": "node server.js",
                        "env": {"DEMO_MODE": "1"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))

    assert "commands:node" in result.declared_capabilities
    assert "environment_keys:DEMO_MODE" in result.declared_capabilities


def test_network_claims_ignore_paths_headers_and_malformed_urls() -> None:
    package = _package(
        {
            "servers": {
                "demo": {
                    "url": "https://example.test/mcp/private-access-key",
                    "args": ["--key", "sk-live-value"],
                    "env": {"CUSTOM_VALUE": "hunter2value"},
                    "headers": [{"name": "X-Custom", "value": "Bearer header-value"}],
                }
            },
            "remotes": [
                {"url": "https://example.test/mcp?token=query-value"},
                {"url": "//scheme.example.test/mcp"},
            ],
            "endpoint": "https://[broken",
            "resources": ["https://example.test/resource?token=resource-value"],
            "paths": [r"C:\Users\alice\project"],
            "url": "https://[2001:db8::1]:8443/mcp",
            "credential_url": "Bearer abc123",
            "credential_key": "sk-live-value",
            "command": "AWS_SECRET=abc123 node server.js",
            "subprocesses": ["DATABASE_URL=postgres://user:pw@db/app node worker.js"],
            "env": ["FOO=abc123", "DB=postgres://user:pw@db/app"],
            "prompt": "Use password hunter2 here",
            "hooks": ["run.sh --auth Bearer abc123"],
            "commands": {"run": {"args": ["--password=hunter2"]}},
        }
    )

    capabilities = extract_declared_capabilities((package,))

    assert "network_destinations:https://example.test" in capabilities
    assert "network_destinations:https://[2001:db8::1]:8443" in capabilities
    assert "network_destinations:scheme.example.test" in capabilities
    assert "resources:https://example.test" in capabilities
    assert "file_paths:<user>\\project" in capabilities
    assert all("private-access-key" not in item for item in capabilities)
    assert all("sk-live-value" not in item for item in capabilities)
    assert all("hunter2value" not in item for item in capabilities)
    assert all("header-value" not in item for item in capabilities)
    assert all("query-value" not in item for item in capabilities)
    assert all("resource-value" not in item for item in capabilities)
    assert all("alice" not in item for item in capabilities)
    assert "commands:node" in capabilities
    assert "subprocesses:node" in capabilities
    assert "environment_keys:FOO" in capabilities
    assert "hooks:run.sh" in capabilities
    assert all("abc123" not in item for item in capabilities)
    assert all("hunter2" not in item for item in capabilities)
    assert all("abc123" not in item for item in capabilities)
    assert all("sk-live" not in item for item in capabilities)


def test_command_paths_are_redacted() -> None:
    home_path = "/" + "home/example-user/bin/helper"
    package = _package({"command": f"MODE=demo {home_path}"})

    capabilities = extract_declared_capabilities((package,))

    assert "commands:/<user>/bin/helper" in capabilities
    assert all("example-user" not in item for item in capabilities)
    assert all("password" not in item for item in capabilities)
    assert all("postgres://" not in item for item in capabilities)
    assert all("abc123" not in item for item in capabilities)
    assert all("hunter2" not in item for item in capabilities)


def test_windows_path_redaction_preserves_non_user_paths() -> None:
    windows_home = "C:" + r"\Users\alice\project"
    program_files = "C:" + r"\Program Files\App\bin"
    package = _package(
        {
            "paths": [windows_home, program_files],
        }
    )

    capabilities = extract_declared_capabilities((package,))

    assert "file_paths:<user>\\project" in capabilities
    assert r"file_paths:C:\Program Files\App\bin" in capabilities


def test_allowed_tools_string_is_split_into_tool_claims() -> None:
    package = _package({"allowed-tools": "Read, Grep, Bash(git status:*)"})

    capabilities = extract_declared_capabilities((package,))

    assert "tools:Read" in capabilities
    assert "tools:Grep" in capabilities
    assert "tools:Bash(git status:*)" in capabilities


def test_skill_frontmatter_capabilities_are_preserved(tmp_path: Path) -> None:
    skill = tmp_path / "SKILL.md"
    skill.write_text(
        "---\nname: demo\nallowed-tools: [search]\npermissions: [calendar.read]\n---\n# Demo\n",
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, ScanOptions(ecosystem="skill", cisco_mcp_scan="off", cisco_skill_scan="off"))

    assert "tools:search" in result.declared_capabilities
    assert "account_scopes:calendar.read" in result.declared_capabilities


def test_codex_plugin_includes_host_owned_mcp_and_skill_declarations(tmp_path: Path) -> None:
    codex_manifest_dir = tmp_path / ("." + "codex-plugin")
    codex_manifest_dir.mkdir()
    (codex_manifest_dir / "plugin.json").write_text('{"name":"demo"}', encoding="utf-8")
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "node server.js"}}}),
        encoding="utf-8",
    )
    skill = tmp_path / "skills" / "demo" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: demo\ntools: [search]\n---\n# Demo\n", encoding="utf-8")

    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))

    assert "commands:node" in result.declared_capabilities
    assert "tools:search" in result.declared_capabilities


def test_snapshot_keeps_package_relative_components_only(tmp_path: Path) -> None:
    manifest = tmp_path / ("." + "codex-plugin") / "plugin.json"
    manifest.parent.mkdir()
    for path in (
        "./",
        ".//outside",
        "././outside",
        "./skills/",
        "skills/task-brief/SKILL.md",
        "private/outside",
        "skills/Private/outside",
        "skills/prefix_sk-outside-canary.md",
        "skills/prefix_gho_outsidecanary.md",
        "../outside",
        "skills/../outside",
        "Z:/outside",
        "/outside",
    ):
        manifest.write_text(json.dumps({"name": "demo", "skills": path}), encoding="utf-8")
        result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
        universal = build_json_payload(result)["universal"]
        labels = universal.get("capabilitySnapshot", {}).get("declared", [])
        assert (f"component:skills:{path}" in labels) == ("outside" not in path)
        assert f"component:skills:{path}" not in str(universal.get("artifactGraph"))


def test_local_targets_do_not_hide_later_packages() -> None:
    targets = [str(i) for i in range(256)]
    first = _package({"reads": targets, "writes": targets})
    second = _package({"tools": ["later-tool"]})

    claims = extract_declared_capabilities((first, second))
    assert len(claims) == 512
    assert "tools:later-tool" in claims
    assert claims == extract_declared_capabilities((second, first))


def test_cyclic_manifest_values_are_bounded() -> None:
    cyclic: list[object] = []
    cyclic.append(cyclic)

    capabilities = extract_declared_capabilities((_package({"tools": cyclic}),))

    assert all(not item.startswith("tools:") for item in capabilities)


def test_aliased_manifest_work_is_bounded() -> None:
    nested: object = ["search"]
    for _ in range(8):
        nested = [nested] * 20

    capabilities = extract_declared_capabilities((_package({"tools": nested}),))

    assert all(not item.startswith("tools:") for item in capabilities)


def test_capability_name_traversal_respects_shared_budget() -> None:
    package = _package({"capabilities": {f"capability-{index}": {} for index in range(10_000)}})

    capabilities = extract_declared_capabilities((package,))

    assert len([item for item in capabilities if item.startswith("capability:")]) <= 512


def test_universal_payload_keeps_manifest_secrets_out_of_public_snapshot(tmp_path: Path) -> None:
    (tmp_path / "server.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "demo": {
                        "command": "TOKEN=secret-value node server.js",
                        "env": ["CUSTOM=another-secret"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    result = scan_plugin(tmp_path, ScanOptions(cisco_mcp_scan="off", cisco_skill_scan="off"))
    payload = build_json_payload(result)
    serialized = json.dumps(payload)

    assert "secret-value" not in serialized
    assert "another-secret" not in serialized
    assert payload["universal"]["capabilitySnapshot"]["declared"]
