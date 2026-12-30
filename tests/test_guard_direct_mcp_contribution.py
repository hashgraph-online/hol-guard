"""Native MCP catalog selection is portable, opt-in, and tightening-only."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlState
from codex_plugin_scanner.guard.runtime.mcp_protection import build_mcp_server_identity
from codex_plugin_scanner.guard.runtime.mcp_server_contribution import validate_mcp_contribution
from tests.legacy_mcp_driver.legacy_tool_calls import build_tool_call_artifact
from tests.mcp_contribution_loader import load_mcp_contribution_payloads

from . import mcp_extension_driver as extension_driver
from .local_cli_native_fixture import native_local_cli_grant_resident  # noqa: F401
from .test_guard_mcp_server_grants import _AuthorityStore, _layer

_ROOT = Path(__file__).resolve().parents[1]


def payload():
    value = json.loads((_ROOT / "contributions/mcp-servers/mcp.filesystem.json").read_text())
    value["id"] = "mcp.native-fixture"
    value["launch"] = {"kind": "direct-command", "command": "fixture-mcp"}
    return value


def artifact(command="kranz", args=(), transport="stdio", tool="action_run"):
    identity = build_mcp_server_identity(config_path="", command=command, args=args, transport=transport)
    return build_tool_call_artifact(
        harness="codex",
        server_name="custom-name",
        tool_name=tool,
        source_scope="project",
        config_path=".mcp.json",
        transport=transport,
        server_identity=identity,
    )


def test_validates_runnable_example():
    validate_mcp_contribution(payload())


@pytest.mark.parametrize(
    "tool",
    [
        "debug_breakpoint_delete",
        "debug_detach",
        "debug_continue",
        "debug_interrupt",
        "debug_step_into",
        "debug_step_line",
        "debug_step_over",
        "debug_step_out",
        "debug_read_memory",
        "debug_registers",
        "debug_status",
        "debug_disassemble",
        "debug_variables",
        "debug_globals",
        "debug_fields",
        "debug_eval",
        "debug_switch_thread",
        "debug_stack",
    ],
)
def test_delphi_sensitive_debugger_operations_require_review_after_local_enable(tool):
    catalog_id = "command.mcp-delphi-debugger"
    call = artifact("delphi-debugger-mcp", tool=tool)
    decide = extension_driver.apply_contributed_mcp_decision
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))

    for store in (_AuthorityStore(), cloud, disabled):
        assert decide(store, call, "allow") is None
    assert decide(local, call, "allow")[:2] == ("review", "catalog-mcp-extension")
    assert decide(local, call, "block") is None
    assert decide(local, artifact("delphi-debugger-mcp", tool="debug_breakpoint_list"), "allow") is None


@pytest.mark.parametrize(
    "tool",
    ["recall", "read_session", "save_note", "search_sessions", "search_notes", "delete_note", "future_tool"],
)
def test_bowyer_tools_require_review_only_after_local_enable(tool):
    catalog_id = "command.mcp-bowyer"
    call = artifact("bowyer", args=("mcp",), tool=tool)
    decide = extension_driver.apply_contributed_mcp_decision
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))

    for store in (_AuthorityStore(), cloud, disabled):
        assert decide(store, call, "allow") is None
    assert decide(local, call, "allow")[:2] == ("review", "catalog-mcp-extension")
    assert decide(local, call, "block") is None


@pytest.mark.parametrize(
    "command",
    [
        "",
        "../fixture-mcp",
        "/bin/fixture-mcp",
        "fixture-mcp.exe",
        "fixture-mcp.cmd",
        "fixture-mcp.bat",
        "fixture-mcp --serve",
        "Fixture",
        "sh",
        "bash",
        "node",
        "python",
        "docker",
        "npx",
        "uv",
        "cargo",
        "python3.11",
        "pythonw",
        "py",
        "nodejs",
        "node20",
        "java17",
        "lua5.4",
        "ksh",
        "csh",
        "tcsh",
        "tsx",
        "ts-node",
        "sudo",
        "busybox",
        "é",
        "a..b",
        "a.",
        "-a",
        "a\n",
        "a" * 129,
    ],
)
def test_rejects_noncanonical_commands(command):
    value = payload()
    value["launch"]["command"] = command
    with pytest.raises(ValueError):
        validate_mcp_contribution(value)


@pytest.mark.parametrize("field,value", [("args", ["--serve"]), ("package", "fixture"), ("url", "https://example.com")])
def test_rejects_undeclared_launch_fields(field, value):
    data = payload()
    data["launch"][field] = value
    with pytest.raises(ValueError):
        validate_mcp_contribution(data)


def test_rejects_allow_even_for_read_tools():
    value = payload()
    value["tools"][0]["state"] = "allow"
    with pytest.raises(ValueError, match="cannot declare allow"):
        validate_mcp_contribution(value)


def test_rejects_duplicate_direct_commands(tmp_path):
    value = payload()
    (tmp_path / "mcp.one.json").write_text(json.dumps(value))
    value["id"] = "mcp.second-fixture"
    (tmp_path / "mcp.two.json").write_text(json.dumps(value))
    with pytest.raises(ValueError, match="duplicate MCP direct command"):
        load_mcp_contribution_payloads(tmp_path)


def test_aictx_checkpoint_requires_review_after_local_enable():
    catalog_id = "command.mcp-aictx"
    call = artifact("aictx", tool="aictx_checkpoint")
    decide = extension_driver.apply_contributed_mcp_decision
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))

    assert decide(_AuthorityStore(), call, "allow") is None
    assert decide(cloud, call, "allow") is None
    decision = decide(local, call, "allow")
    assert decision is not None
    assert decision[:2] == ("review", "catalog-mcp-extension")
    assert decide(local, call, "block") is None
    assert decide(local, artifact("aictx", tool="aictx_status"), "allow") is None


def test_open_context_memory_reviews_changes_only_after_local_enable():
    catalog_id = "command.mcp-open-context-memory"
    decide = extension_driver.apply_contributed_mcp_decision
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))
    for tool in ("create_engine", "save_memory", "edit_memory", "pin_memory", "import_text", "future_tool"):
        call = artifact("open-context-memory", args=("--db", "team.db", "mcp"), tool=tool)
        for store in (_AuthorityStore(), cloud, disabled):
            assert decide(store, call, "allow") is None
        decision = decide(local, call, "allow")
        assert decision is not None
        assert decision[:2] == ("review", "catalog-mcp-extension")
        assert decide(local, call, "block") is None
        assert decide(local, call, "require-reapproval") is None
    assert decide(local, artifact("open-context-memory", args=("mcp",), tool="list_engines"), "allow") is None


def test_komodo_inherits_inventory_and_reviews_operations_after_local_enable():
    catalog_id = "command.mcp-komodo-mcp"
    decide = extension_driver.apply_contributed_mcp_decision
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    deploy = artifact("komodo-mcp", tool="deploy_stack")
    assert decide(_AuthorityStore(), deploy, "allow") is None
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert decide(cloud, deploy, "allow") is None

    for tool in ("list_stacks", "get_stack", "stack_diagnose", "wait_for_update"):
        call = artifact("komodo-mcp", tool=tool)
        assert decide(local, call, "allow") is None
        assert decide(local, call, "review") is None

    # The v1 descriptor fits the routine reads. Everything else goes through the review fallback.
    for tool in (
        "preview_stack_update",
        "review_resource_sync_pending",
        "deploy_stack",
        "apply_docker_prune",
        "apply_access_change",
        "execute_terminal",
        "future_tool",
    ):
        call = artifact("komodo-mcp", tool=tool)
        assert decide(local, call, "allow")[:2] == ("review", "catalog-mcp-extension")
        assert decide(local, call, "block") is None

    assert decide(local, artifact("docker", ("run", "komodo-mcp"), tool="deploy_stack"), "allow") is None
    assert decide(local, artifact("komodo-mcp", transport="http", tool="deploy_stack"), "allow") is None


def test_relay_workers_requires_local_enable_and_preserves_stronger_policy():
    catalog_id = "command.mcp-relay-workers"
    decide = extension_driver.apply_contributed_mcp_decision
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    disabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.DISABLED),))

    for name in ("worker_run", "worker_inspect", "worker_review", "worker_verify", "future_tool"):
        call = artifact("relay-workers", tool=name)
        for store in (_AuthorityStore(), cloud, disabled):
            assert decide(store, call, "allow") is None
        assert decide(local, call, "allow")[:2] == ("review", "catalog-mcp-extension")
        assert decide(local, call, "block") is None

    assert decide(local, artifact("relay-workers", tool="worker_wait"), "allow") is None
    assert decide(local, artifact("node", ("server.mjs",), tool="worker_run"), "allow") is None


def enabled_store(state=ControlState.ENABLED, kind=ControlLayerKind.LOCAL_ADMIN):
    return _AuthorityStore((_layer(kind, "command.mcp-kranz", state),))


def matched(candidate) -> bool:
    """Whether the resident matched the bundled direct-command Kranz contribution.

    ``action_run`` carries the review default, so a match strengthens an allow to
    review while a non-match decides nothing.
    """
    decision = extension_driver.apply_contributed_mcp_decision(enabled_store(), candidate, "allow")
    if decision is None:
        return False
    assert decision[0:2] == ("review", "catalog-mcp-extension")
    return True


@pytest.mark.parametrize(
    "command",
    [
        "kranz",
        "/opt/bin/kranz",
        "kranz.exe",
        "KRANZ.EXE",
        "Kranz.Exe",
        "kranz.cmd",
        "kranz.BAT",
        r"C:\\Program Files\\Kranz\\kranz.exe",
    ],
)
@pytest.mark.parametrize("args", [(), ("--root", "/repo one"), ("--root", "/another", "--budget", "10000")])
def test_matches_real_stdio_tool_identity_with_variable_user_paths(command, args):
    assert matched(artifact(command, args))


@pytest.mark.parametrize(
    "command,args,transport",
    [
        ("other-mcp", (), "stdio"),
        ("kranz --serve", (), "stdio"),
        ("https://example.com/kranz", (), "http"),
        ("kranz", (), "http"),
        ("sh", ("-c", "kranz"), "stdio"),
        ("npx", ("kranz",), "stdio"),
    ],
)
def test_does_not_match_other_servers_wrappers_or_transports(command, args, transport):
    assert not matched(artifact(command, args, transport))


_DAECORE_READ_TOOLS = ("recall", "browse", "inspect", "explore_link", "fetch_stats", "recent_context", "health")
_DAECORE_WRITE_TOOLS = ("remember", "correct_memory", "annotate_memory", "update_citations", "revert_correction")


def test_daecore_declares_every_tool_in_v0_3_1():
    descriptor = _ROOT / "contributions/mcp-servers/mcp.daecore.json"
    rows = json.loads(descriptor.read_text(encoding="utf-8"))["tools"]
    expected = dict.fromkeys(_DAECORE_READ_TOOLS, "inherit")
    expected.update(dict.fromkeys(_DAECORE_WRITE_TOOLS, "review"))
    expected["other"] = "review"
    assert sorted((row["name"], row["state"]) for row in rows) == sorted(expected.items())


def test_daecore_reviews_memory_changes_only_on_a_matching_direct_launch():
    catalog_id = "command.mcp-daecore"
    enabled = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    decide = extension_driver.apply_contributed_mcp_decision
    for name in (*_DAECORE_WRITE_TOOLS, "future_tool"):
        call = artifact("daecore-mcp", tool=name)
        assert decide(_AuthorityStore(), call, "allow") is None
        assert decide(enabled, call, "allow")[:2] == ("review", "catalog-mcp-extension")

    for name in _DAECORE_READ_TOOLS:
        assert decide(enabled, artifact("daecore-mcp", tool=name), "allow") is None

    for python in ("python3", "pythonw.exe"):
        relay = artifact(python, ("mcp_relay.py",), tool="correct_memory")
        assert decide(enabled, relay, "allow") is None


@pytest.mark.parametrize("missing", ["mcp_server_identity", "mcp_tool_identity"])
def test_requires_both_server_and_tool_identity(missing):
    original = artifact()
    metadata = {k: v for k, v in original.metadata.items() if k != missing}
    assert not matched(replace(original, metadata=metadata))


def test_trello_reviews_writes_only_for_the_dedicated_stdio_launcher():
    catalog_id = "command.mcp-trello-mcp"
    command = "enthouan-trello-mcp"
    decide = extension_driver.apply_contributed_mcp_decision
    local = _AuthorityStore((_layer(ControlLayerKind.LOCAL_ADMIN, catalog_id, ControlState.ENABLED),))
    create = artifact(command, tool="card_create")
    assert decide(_AuthorityStore(), create, "allow") is None
    cloud = _AuthorityStore((_layer(ControlLayerKind.SIGNED_CLOUD, catalog_id, ControlState.ENABLED),))
    assert decide(cloud, create, "allow") is None

    for tool in ("list_boards", "list_cards", "card_get", "search"):
        assert decide(local, artifact(command, tool=tool), "allow") is None
        assert decide(local, artifact(command, tool=tool), "review") is None

    for tool in ("card_create", "card_comment_add", "card_attachment_upload", "card_delete", "future_tool"):
        call = artifact(command, tool=tool)
        assert decide(local, call, "allow")[:2] == ("review", "catalog-mcp-extension")
        assert decide(local, call, "block") is None

    for other in ("node", "docker", "trello-mcp"):
        assert decide(local, artifact(other, tool="card_create"), "allow") is None
    assert decide(local, artifact(command, transport="http", tool="card_create"), "allow") is None


def test_catalog_matching_does_not_make_saved_approvals_portable():
    identities = [
        build_mcp_server_identity(config_path="", command=command, args=args, transport="stdio")
        for command, args in [
            ("/opt/bin/fixture-mcp", ("--root", "/one")),
            ("/opt/bin/fixture-mcp", ("--root", "/two")),
            ("/other/fixture-mcp", ("--root", "/one")),
        ]
    ]
    assert len({identity.identity_hash for identity in identities}) == 3


def test_direct_defaults_require_local_enable_and_preserve_stronger_floors():
    # The bundled Kranz contribution is an external direct-command slot: real trust composition.
    tool = artifact()
    for kind, state in [
        (ControlLayerKind.SIGNED_CLOUD, ControlState.ENABLED),
        (ControlLayerKind.LOCAL_ADMIN, ControlState.DISABLED),
    ]:
        store = enabled_store(state, kind)
        assert extension_driver.apply_contributed_mcp_decision(store, tool, "allow") is None
    assert extension_driver.apply_contributed_mcp_decision(_AuthorityStore(), tool, "allow") is None
    store = enabled_store()
    assert extension_driver.apply_contributed_mcp_decision(store, tool, "allow")[0] == "review"
    assert extension_driver.apply_contributed_mcp_decision(store, tool, "block") is None
    assert extension_driver.apply_contributed_mcp_decision(store, tool, "require-reapproval") is None


@pytest.mark.parametrize("state,expected", [("allow", "allow"), ("block", "block"), ("review", "review")])
def test_this_device_grant_precedes_direct_catalog_default(monkeypatch, tmp_path, state, expected):
    from codex_plugin_scanner.guard.runtime.local_cli_commands import LocalCliCommand
    from codex_plugin_scanner.guard.store import GuardStore

    from .mcp_extension_driver import apply_local_mcp_extension_decision
    from .test_guard_local_mcp_grants import _enroll

    tool = artifact("fixture-mcp", tool="write_file")
    identity = build_mcp_server_identity(config_path="", command="fixture-mcp", args=(), transport="stdio")
    store = GuardStore(tmp_path / "guard-home")
    _enroll(
        store,
        identity,
        states={"write_file": state},
        commands=(LocalCliCommand("write_file", "Write", "write_file", "Write"),),
    )

    decision = apply_local_mcp_extension_decision(store, tool, "review")
    assert decision[0] == expected
    assert decision[1] == "local-mcp-extension"
