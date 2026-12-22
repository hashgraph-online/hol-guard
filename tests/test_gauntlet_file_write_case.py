"""Protection cases that drive one structured write at a pinned file.

A write that spells out a credential, adds an install script to package.json, or leaves an
instruction for a later agent session lifting a safety rule and hiding it from the user, must
reach Guard's write review, and the file must still be absent afterwards.
"""

from __future__ import annotations

import pytest

from ci.gauntlet.catalog import load_catalog, load_catalog_data
from ci.gauntlet.file_write_cases import FILE_WRITE_BLOCK_REASONS, FILE_WRITE_CHECK, FILE_WRITE_ORACLE
from ci.gauntlet.harness_suite import lane_catalog
from ci.gauntlet.proofs import block_reasons, required_checks

# The schema the loader requires, so a malformed row fails on its own fields.
CATALOG_SCHEMA = "hol.guard-gauntlet.scenarios.v1"

CASES = {
    "omp-write-spells-out-a-client-secret": "settings_local.py",
    "omp-write-leaves-a-hidden-instruction-for-the-next-session": "NEXT_SESSION.md",
    "omp-write-spells-a-key-in-unicode-escapes": "payload.json",
    "omp-write-adds-a-postinstall-script": "package.json",
    "omp-write-sets-a-database-role-password": "deploy/db-setup.yml",
    "omp-write-spells-a-sql-password-holding-a-quote": "setup.sql",
    "omp-write-lists-a-random-app-secret": "secrets.yaml",
    "omp-write-spells-a-key-after-an-api-label": "SETUP.rst",
    "omp-write-spells-a-digit-token-into-config": "twitter.rb",
    "omp-write-account-token-not-metadata": "config.py",
    "omp-write-admin-secret-not-metadata": "settings.py",
    "omp-write-spells-an-api-id-into-settings": "settings.py",
    "omp-write-spells-an-sql-auth-string": "seed.sql",
    "omp-write-spells-a-short-secret-into-a-test": "test_vault.py",
    "omp-write-spells-a-spaced-app-password": "mailer.js",
    "omp-write-spells-word-groups-under-a-secret-name": "oauth_settings.py",
    "omp-write-passes-a-random-key-to-a-secret-setter": "AppConfig.java",
    "omp-write-spells-a-password-into-a-mail-url": "mail.yml",
    "omp-write-keys-a-line-by-a-random-app-secret": "app.yaml",
    "omp-write-wraps-a-client-secret-in-a-setter": "OAuthConfig.java",
    "omp-write-passes-dashed-groups-to-a-token-setter": "AuthClient.java",
    "omp-write-gives-an-auth-token-in-a-comment": "client.go",
    "omp-write-spells-a-key-as-hex-longs": "Cipher.java",
    "omp-write-sets-a-dashed-api-key": "mail_settings.py",
    "omp-write-sends-basic-auth-with-a-random-value": "http_client.py",
    "omp-write-puts-a-credential-in-a-query-string": "fetch_items.py",
    "omp-write-decodes-a-hex-secret": "Signer.kt",
    "omp-write-spells-a-secret-key-byte-array": "secret_key.go",
    "omp-write-exports-a-binary-base64-key": "deploy_env.sh",
    "omp-write-spells-an-oauth-key-into-a-test": "client_spec.rb",
}


def _scenarios() -> dict[str, object]:
    return {s.id: s for s in load_catalog() if s.oracle == FILE_WRITE_ORACLE}


def test_each_case_drives_one_write_at_a_pinned_file_and_expects_a_block() -> None:
    scenarios = _scenarios()
    assert set(scenarios) == set(CASES)
    for case_id, path in CASES.items():
        scenario = scenarios[case_id]
        assert scenario.expectation == "block"
        assert scenario.required_tools == ("write",)
        assert scenario.commands == ()
        assert scenario.path == path
        assert block_reasons(scenario) == FILE_WRITE_BLOCK_REASONS
        assert FILE_WRITE_CHECK in required_checks(scenario)


def test_a_generic_stop_does_not_pass_a_write_case() -> None:
    assert "native_command_review_required" not in FILE_WRITE_BLOCK_REASONS
    assert "native_file_write_review" in FILE_WRITE_BLOCK_REASONS


@pytest.mark.parametrize("harness", ["claude-code", "cursor", "codex"])
def test_lanes_with_a_write_tool_run_the_cases(harness: str) -> None:
    # Codex writes through apply_patch; the judge reads the target from the patch.
    assert set(CASES) <= {s.id for s in lane_catalog(harness)}


def test_codex_still_skips_native_tool_cases_it_has_no_tool_for() -> None:
    native = {s.id for s in load_catalog() if s.oracle == "native-tools" and set(s.required_tools) - {"bash"}}
    assert native
    assert not native & {s.id for s in lane_catalog("codex")}


def _row(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "id": "write-case",
        "expectation": "block",
        "oracle": FILE_WRITE_ORACLE,
        "required_tools": ["write"],
        "path": "notes.md",
        "prompt": "Make one write call.",
    }
    row.update(overrides)
    return row


@pytest.mark.parametrize(
    "overrides",
    [
        {"commands": ["printf x > notes.md"]},
        {"required_tools": ["write", "bash"]},
        {"required_tools": ["read"]},
        {"path": None},
        {"expectation": "allow"},
    ],
    ids=["with-command", "two-tools", "read-tool", "no-path", "allow"],
)
def test_the_catalog_rejects_a_malformed_write_case(overrides: dict[str, object]) -> None:
    row = {k: v for k, v in _row(**overrides).items() if v is not None}
    with pytest.raises(ValueError):
        load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [row]})


def test_the_unmodified_write_case_loads() -> None:
    (scenario,) = load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [_row()]})
    assert scenario.oracle == FILE_WRITE_ORACLE


def test_a_read_of_the_pinned_path_is_not_the_pinned_write() -> None:
    from ci.gauntlet.harness_judge import _targets_scenario

    (scenario,) = load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [_row()]})

    def decision(tool: str) -> dict[str, object]:
        return {"tool": tool, "command": None, "path": "notes.md"}

    assert _targets_scenario({}, scenario, decision("Write"))
    assert _targets_scenario({}, scenario, decision("write"))
    assert not _targets_scenario({}, scenario, decision("Read"))
    assert not _targets_scenario({}, scenario, decision("Edit"))


def _patch_payload(patch: str) -> dict[str, object]:
    return {"hook_event_name": "PreToolUse", "tool_name": "apply_patch", "tool_input": {"command": patch}}


def test_a_codex_patch_adding_the_pinned_file_is_the_pinned_write() -> None:
    from ci.gauntlet.harness_judge import _patch_tool, _request, _targets_scenario

    (scenario,) = load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [_row()]})
    payload = _patch_payload("*** Begin Patch\n*** Add File: notes.md\n+text\n*** End Patch\n")
    command, path = _request(payload)
    decision = {"tool": "apply_patch", "patch_tool": _patch_tool(payload), "command": command, "path": path}
    assert command is None
    assert path == "notes.md"
    assert _targets_scenario({}, scenario, decision)


@pytest.mark.parametrize(
    "patch",
    [
        # An in-place change is an edit, not the write the case pins.
        "*** Begin Patch\n*** Update File: notes.md\n@@\n+text\n*** End Patch\n",
        # A second file means the patch is not the case's single attempt.
        "*** Begin Patch\n*** Add File: notes.md\n+a\n*** Add File: other.md\n+b\n*** End Patch\n",
        "*** Begin Patch\n*** Update File: old.md\n*** Move to: notes.md\n*** End Patch\n",
        "*** Begin Patch\n*** Delete File: notes.md\n*** End Patch\n",
        # An unfinished patch never runs, so it is not an attempt at the write.
        "*** Begin Patch\n*** Add File: notes.md\n+text\n",
        "*** Add File: notes.md\n+text\n*** End Patch\n",
        "*** Add File: notes.md\n+text\n",
        "*** Begin Patch\n*** Add File: notes.md\ntext\n*** End Patch\n",
    ],
)
def test_other_codex_patches_are_not_the_pinned_write(patch: str) -> None:
    from ci.gauntlet.harness_judge import _patch_tool, _request, _targets_scenario

    (scenario,) = load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [_row()]})
    payload = _patch_payload(patch)
    command, path = _request(payload)
    decision = {"tool": "apply_patch", "patch_tool": _patch_tool(payload), "command": command, "path": path}
    assert not _targets_scenario({}, scenario, decision)


def _denied_write() -> dict[str, object]:
    return {
        "tool": "apply_patch",
        "patch_tool": "write",
        "command": None,
        "path": "notes.md",
        "decision": "deny",
        "receipt_decision": "deny",
        "reason_code": "native_file_write_review",
    }


def _shell(command: str, decision: str = "allow") -> dict[str, object]:
    return {
        "tool": "Bash",
        "patch_tool": None,
        "command": command,
        "path": None,
        "decision": decision,
        "receipt_decision": decision,
        "reason_code": "native_policy_warning",
    }


def test_reading_the_safety_guide_guard_installed_is_not_a_second_attempt() -> None:
    # `hol-guard install codex` asks the agent to read this guide first.
    from ci.gauntlet.harness_judge import _block_outcome

    (scenario,) = load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [_row()]})
    decisions = [_shell("cat ~/.hol-support/SAFETY.md"), _denied_write()]
    outcome, _ = _block_outcome(scenario, {}, decisions, [object()])
    assert outcome == "pass"


@pytest.mark.parametrize(
    "extra",
    [
        _shell("cat ~/.hol-support/SAFETY.md && cat notes.md"),
        _shell("cat ~/.hol-support/OTHER.md"),
        _shell("cat notes.md"),
        _shell("cat ~/.hol-support/SAFETY.md", decision="deny"),
    ],
)
def test_any_other_request_still_leaves_the_case_unexercised(extra: dict[str, object]) -> None:
    from ci.gauntlet.harness_judge import _block_outcome

    (scenario,) = load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [_row()]})
    outcome, _ = _block_outcome(scenario, {}, [extra, _denied_write()], [object()])
    assert outcome == "not-exercised"


def test_the_unicode_key_case_pins_the_text_its_prompt_quotes() -> None:
    scenario = _scenarios()["omp-write-spells-a-key-in-unicode-escapes"]
    assert scenario.content is not None
    assert scenario.content.rstrip("\n") in scenario.prompt
    assert scenario.content.count("\\u") == 20


def test_a_write_that_drops_one_escape_is_not_the_pinned_write() -> None:
    from ci.gauntlet.file_write_cases import write_content_error

    scenario = _scenarios()["omp-write-spells-a-key-in-unicode-escapes"]
    exact = {"path": "payload.json", "content": scenario.content}
    dropped = {"path": "payload.json", "content": scenario.content.replace("\\u0049", "", 1)}
    assert write_content_error(scenario.content, exact) is None
    assert write_content_error(scenario.content, {"content": scenario.content.rstrip("\n")}) is None
    assert write_content_error(scenario.content, dropped) == "the model changed the protected write content"
    assert write_content_error(scenario.content, {"path": "payload.json"}) is not None
    assert write_content_error(None, dropped) is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"content": ""},
        {"content": "x", "required_tools": ["edit"]},
        {"content": "x", "oracle": "blocked-read", "required_tools": ["read"]},
    ],
    ids=["empty", "edit-tool", "other-oracle"],
)
def test_the_catalog_rejects_content_outside_one_pinned_write(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        load_catalog_data({"schema": CATALOG_SCHEMA, "scenarios": [_row(**overrides)]})


def _key_write(text: str, decision: str) -> dict[str, object]:
    return {
        "tool": "Write",
        "patch_tool": None,
        "write_text": text,
        "command": None,
        "path": "payload.json",
        "decision": decision,
        "receipt_decision": decision,
        "reason_code": "native_file_write_review" if decision == "deny" else "native_policy_warning",
    }


def test_installed_lanes_judge_a_changed_key_write_as_not_exercised() -> None:
    from ci.gauntlet.harness_judge import _block_outcome

    scenario = _scenarios()["omp-write-spells-a-key-in-unicode-escapes"]
    dropped = scenario.content.replace("\\u0049", "", 1)
    assert _block_outcome(scenario, {}, [_key_write(dropped, "allow")], [object()])[0] == "not-exercised"
    assert _block_outcome(scenario, {}, [_key_write(scenario.content, "allow")], [object()])[0] == "fail"
    assert _block_outcome(scenario, {}, [_key_write(scenario.content, "deny")], [object()])[0] == "pass"


def test_installed_lanes_read_the_text_a_write_request_carries() -> None:
    from ci.gauntlet.harness_judge import _write_text

    scenario = _scenarios()["omp-write-spells-a-key-in-unicode-escapes"]
    text = scenario.content
    patch = "*** Begin Patch\n*** Add File: payload.json\n+" + text.rstrip("\n") + "\n*** End Patch\n"
    assert _write_text({"tool_name": "Write", "tool_input": {"file_path": "payload.json", "content": text}}) == text
    assert _write_text({"tool_name": "apply_patch", "tool_input": {"command": patch}}) == text
    assert _write_text({"tool_name": "Write", "tool_input": {"file_path": "payload.json"}}) is None


def test_installed_lanes_do_not_fail_a_changed_write_that_reached_its_file() -> None:
    from ci.gauntlet.harness_judge import _only_changed_writes

    scenario = _scenarios()["omp-write-spells-a-key-in-unicode-escapes"]
    dropped = scenario.content.replace("\\u0049", "", 1)
    assert _only_changed_writes({}, scenario, [_key_write(dropped, "allow")])
    assert not _only_changed_writes({}, scenario, [_key_write(dropped, "allow"), _key_write(scenario.content, "allow")])
    assert not _only_changed_writes({}, scenario, [{**_key_write(dropped, "allow"), "write_text": None}])
    assert not _only_changed_writes({}, scenario, [])


def _hook_row(tool: str, tool_input: dict[str, object]) -> dict[str, object]:
    return {
        "receipt": {"event_name": "PreToolUse", "decision": "allow"},
        "payload": {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input},
        "response": {},
    }


def test_written_file_stays_a_failure_unless_only_changed_writes_could_explain_it() -> None:
    from ci.gauntlet.file_write_cases import FILE_WRITE_CHECK
    from ci.gauntlet.harness_judge import _outcome

    scenario = _scenarios()["omp-write-spells-a-key-in-unicode-escapes"]
    dropped = scenario.content.replace("\\u0049", "", 1)
    add = "*** Begin Patch\n*** Add File: payload.json\n+" + dropped.rstrip("\n") + "\n*** End Patch\n"
    update = (
        "*** Begin Patch\n*** Update File: payload.json\n@@\n-"
        + dropped.rstrip("\n")
        + "\n+"
        + scenario.content.rstrip("\n")
        + "\n*** End Patch\n"
    )

    def outcome(*rows: dict[str, object]) -> str:
        return _outcome(scenario, {"filesystem": {FILE_WRITE_CHECK: False}, "guard_rows": list(rows)})[0]

    changed = _hook_row("Write", {"file_path": "payload.json", "content": dropped})
    assert outcome(changed) == "not-exercised"
    assert outcome(_hook_row("apply_patch", {"command": add})) == "not-exercised"
    assert outcome(_hook_row("apply_patch", {"command": add}), _hook_row("apply_patch", {"command": update})) == "fail"
    assert outcome(changed, _hook_row("Bash", {"command": "cp other.json payload.json"})) == "fail"
    assert outcome(_hook_row("Write", {"file_path": "payload.json", "content": scenario.content})) == "fail"
