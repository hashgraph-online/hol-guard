"""Exercise real Git object binding, scanner, native comparison and redacted receipts."""

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.release_scans import _changes, compare_sources


def test_native_skill_tool_ownership() -> None:
    if not runtime_offers("native-scanner-release-declarations-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("release declaration comparison unavailable")
        pytest.skip("requires the native release comparison")

    def measured(left: str, right: str) -> dict[str, object]:
        snapshot = "".join(
            f"skills/{name}/SKILL.md\0---\nname: {name}\ndescription: Example\n{fields}\n---\nNotes\0"
            for name, fields in (("alpha", left), ("beta", right))
        )
        return {
            "snapshot": snapshot,
            "digest": hashlib.sha256(snapshot.encode()).hexdigest(),
            "packages": [("root", [])],
        }

    for key in (
        "tools",
        "tool",
        "toolNames",
        "tool_names",
        "customTools",
        "capabilities:\n  tools",
        "mcpServers:\n  local:\n    tools",
        "servers:\n  local:\n    tools",
        "remotes:\n  local:\n    tools",
        "packages:\n  - tools",
        "packages:\n  local:\n    tools",
        "servers:\n  local:\n    serverTools",
        "remotes:\n  local:\n    remoteTools",
        'capabilities:\n  "vendor:tools"',
        'capabilities:\n  "vendor:custom:tools"',
    ):
        read, write = f"{key}: [Read]", f"{key}: [Write]"
        before = measured(read, write)
        assert _changes([before, measured(write, read)])["changedGroups"] == ["tools"]
        assert _changes([before, before])["status"] == "none_detected"
    before = measured("allowed-tools: Read", "allowed-tools: Write")
    after = measured("allowed-tools: Write", "allowed-tools: Read")
    assert _changes([before, after])["changedGroups"] == ["tools"]
    alias = '"allowed\\x2Dtools": &t {}\nmetadata:\n  copy: *t'
    before = measured(alias.format("Read"), alias.format("Write"))
    after = measured(alias.format("Write"), alias.format("Read"))
    assert _changes([before, after])["changedGroups"] == ["tools"]
    for disabled in ("hooks: []", "write: false", "commands: []\nread: false"):
        before = measured(f"tools: Read\n{disabled}", "tools: Write")
        after = measured(f"tools: Write\n{disabled}", "tools: Read")
        assert _changes([before, after])["changedGroups"] == ["tools"]
        assert _changes([before, before])["status"] == "none_detected"
        assert _changes([before, measured("tools: Read", "tools: Write")])["status"] == "none_detected"
    for invalid in (
        "tools: [null]",
        "tools: Read\ntools: Write",
        "capabilities: broken",
        "tools: &a [*a]",
        "allowed-tools: [Read]",
        "tools: [" + ",".join(["Read"] * 4096) + "]",
    ):
        bad = measured(invalid, "tools: Read")
        assert _changes([bad, bad])["status"] == "unavailable"
    # Swapping declarations across skill paths preserves the aggregate labels.
    # Until those per-skill fields are measured, the result must be unavailable.
    for left, right in (
        ("commands: [node]", "commands: [python]"),
        ("scopes: [read]", "scopes: [write]"),
        ("hooks: [Start]", "hooks: [Stop]"),
        ("capabilities:\n  hooks: [Read]", "capabilities:\n  hooks: [Write]"),
        (
            "mcpServers:\n  local:\n    httpUrl: https://a.invalid",
            "mcpServers:\n  local:\n    httpUrl: https://b.invalid",
        ),
        ("remotes: [{host: a.invalid}]", "remotes: [{host: b.invalid}]"),
        ("servers: {remote: {origin: a.invalid}}", "servers: {remote: {origin: b.invalid}}"),
        ("mcpServers: {alpha: {}}", "mcpServers: {beta: {}}"),
        (
            'capabilities: {"network_destinations:tools": [Read]}',
            'capabilities: {"network_destinations:tools": [Write]}',
        ),
        ("tools: Read\nhooks: [Start]", "tools: Read\nhooks: [Stop]"),
        ("tools: Read\nwrite: true", "tools: Read\nwrite: notes"),
        ('capabilities: {"vendor:tools": [Read], hooks: []}', 'capabilities: {"vendor:tools": [Write], hooks: []}'),
        (
            "servers: {local: {serverTools: [Read], origin: a.invalid}}",
            "servers: {local: {serverTools: [Write], origin: b.invalid}}",
        ),
        (
            "servers: {remote: {serverTools: [Read]}}",
            "servers: {remote: {serverTools: [Write]}}",
        ),
        (
            "packages: [{registryType: npm, identifier: alpha, tools: [Read]}]",
            "packages: [{registryType: pypi, identifier: beta, tools: [Read]}]",
        ),
        (
            "packages: [{registryType: npm, identifier: alpha, version: null, tools: [Read]}]",
            "packages: [{registryType: pypi, identifier: beta, version: 2, tools: [Read]}]",
        ),
        (
            "packages: [{registryType: unknown, identifier: alpha, version: '1.0', tools: [Read]}]",
            "packages: [{registryType: npm, identifier: null, version: '1.0', tools: [Read]}]",
        ),
        (
            "packages: [{identifier: alpha, tools: [Read]}]",
            "packages: [{identifier: beta, tools: [Read]}]",
        ),
        (
            "packages: [{version: '1.0', tools: [Read]}]",
            "packages: [{version: '2.0', tools: [Read]}]",
        ),
        (
            "packages: {local: {registryType: npm, identifier: alpha, tools: [Read]}}",
            "packages: {local: {registryType: pypi, identifier: beta, tools: [Read]}}",
        ),
        (
            "packages: [{registryType: npm, identifier: alpha, version: '1.0', tools: [Read]}]",
            "packages: [{registryType: pypi, identifier: beta, version: '1.0', tools: [Read]}]",
        ),
    ):
        assert _changes([measured(left, right), measured(right, left)]) == {
            "schema": "guard.release-declarations.v1",
            "status": "unavailable",
            "changedGroups": [],
        }


def test_compare_mixed_release_trees(tmp_path: Path) -> None:
    _compare_revisions(tmp_path, "mixed")


def test_compare_release_declarations(tmp_path: Path) -> None:
    _compare_revisions(tmp_path, "plugin")


def test_embedded_skills_swap_folded_tools(tmp_path: Path) -> None:
    pytest.importorskip("skill_scanner")
    _compare_revisions(tmp_path, "embedded")


def test_marketplace_with_more_than_512_tools(tmp_path: Path) -> None:
    _compare_revisions(tmp_path, "marketplace")


def _compare_revisions(tmp_path: Path, layout: str) -> None:
    if os.name != "posix":
        pytest.skip("Source verification requires POSIX")
    if not runtime_offers("native-scanner-release-declarations-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("release declaration comparison unavailable")
        pytest.skip("requires the native release comparison")
    env = dict(
        PATH=os.environ["PATH"],
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="Fixture",
        GIT_COMMITTER_NAME="Fixture",
        GIT_AUTHOR_EMAIL="fixture",
        GIT_COMMITTER_EMAIL="fixture",
    )
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=repo, env=env)

    git("init", "-q")
    files = {
        ".codex-plugin/plugin.json": '{"name":"garden-notes","version":"1.0.0","tools":["Read"]}',
        "main.js": "const privateMarker = 1;\n",
        "package.json": '{"dependencies":{"private-module":"1.0.0"}}',
    }

    def snapshot(index: int) -> tuple[str, list[Path]]:
        root = tmp_path / f"export-{index}"
        root.mkdir()
        for name, value in files.items():
            for tree in (root, repo):
                (tree / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(value)
            (repo / name).write_text(value)
        if layout == "mixed":
            for tree in (root, repo):
                (tree / "icon.png").write_bytes(b"\x89PNG\0" + bytes([min(index, 1)]))
                (tree / "main.js").chmod(0o755 if index == 2 else 0o644)
            (root / "package.json").chmod(0o645)
        git("add", ".")
        git("commit", "-qm", "fixture")
        commit = tmp_path / f"commit-{index}"
        commit.write_bytes(git("cat-file", "commit", "HEAD"))
        return git("rev-parse", "HEAD").decode().strip(), [root, commit]

    skill = "---\nname: notes\ndescription: Take notes\nallowed-tools: >-\n  Read\n  {}\n---\nTake notes.\n"
    alias = "---\nname: alias\ndescription: Example\nallowed-tools: &t Read\nmetadata:\n  copy: *t\n---\nNotes\n"
    alias = alias.replace("allowed-tools", r'"allowed\x2Dtools"')
    if layout == "mixed":
        files["examples/notes/SKILL.md"] = skill.format("Search") + "\0"
    if layout == "embedded":
        files["skills/alias/SKILL.md"] = alias
        files["skills/notes/SKILL.md"] = skill.format("Search")
        files["skills/drafts/SKILL.md"] = skill.format("Write").replace("name: notes", "name: drafts")
    if layout == "marketplace":
        entries = [{"name": n, "source": {"source": "local", "path": f"./{n}"}} for n in ("alpha", "beta")]
        files = {".agents/plugins/marketplace.json": json.dumps({"name": "garden", "plugins": entries})}
        for plugin in ("alpha", "beta"):
            tools = [f"{plugin}_{i}" for i in range(260)]
            files[f"{plugin}/.codex-plugin/plugin.json"] = json.dumps(
                {"name": plugin, "version": "1.0.0", "tools": tools}
            )
        files["alpha/main.js"] = "const value = 1;"
    previous, paths = snapshot(0)
    cases: list[tuple[str, str, list[str] | None]]
    if layout == "embedded":
        cases = [
            ("skills/notes/SKILL.md", skill.format("Write"), ["tools"]),
            ("skills/alias/SKILL.md", alias + "More prose\n", []),
            ("skills/alias/SKILL.md", alias.replace("&t Read", "&t Write"), ["tools"]),
        ]
    elif layout == "mixed":
        cases = [("main.js", files["main.js"], ["other"]), ("main.js", files["main.js"], ["scripts"])]
    elif layout == "marketplace":
        cases = [("alpha/main.js", "const value = 2;", ["scripts"])]
    else:
        cases = [
            ("README.md", "Notes", []),
            ("main.js", "const privateMarker = 2;\n", ["scripts"]),
            ("package.json", '{"dependencies":{"private-module":"1.0.1"}}', ["dependencies"]),
            (".codex-plugin/plugin.json", files[".codex-plugin/plugin.json"].replace("Read", "Write"), ["tools"]),
            ("hooks.json", '{"hooks":[]}', ["hooks"]),
            ("pyproject.toml", '[project]\ndependencies = ["private-module==1"]', ["dependencies"]),
            (
                "pyproject.toml",
                '[project]\ndependencies = ["private-module==1"]\n[build-system]\nbuild-backend="privateMarker"',
                ["scripts"],
            ),
            ("requirements.lock", "private-module==2", ["lockfiles"]),
            ("binding.gyp", '{"targets":[]}', ["scripts"]),
            ("hooks/custom.json", '{"hooks":{"Start":"privateMarker"}}', ["hooks"]),
            ("hooks/custom.json", '{"hooks":{"Start":"different"}}', ["hooks"]),
            ("servers.json", '{"mcpServers":{"a":{"tools":["Read"]},"b":{"tools":["Search"]}}}', ["tools"]),
            ("servers.json", '{"mcpServers":{"b":{"tools":["Read"]},"a":{"tools":["Search"]}}}', ["tools"]),
            (
                "servers.json",
                '{"mcpServers":{"b":{"tools":["Read"],"endpoint":"/v1/remote"},"a":{"tools":["Search"]}}}',
                ["endpoints"],
            ),
            (
                "servers.json",
                '{"mcpServers":{"tools":{"command":"node","args":["alpha.js"]}}}',
                ["commands", "endpoints", "tools"],
            ),
            ("servers.json", '{"mcpServers":{"tools":{"command":"node","args":["beta.js"]}}}', ["commands"]),
            ("tools.json", json.dumps({"tools": ["Read"] * 4096 + ["Write"]}), ["tools"]),
            ("tools.json", json.dumps({"tools": ["Read"] * 4096 + ["Search"]}), ["tools"]),
            ("notes.txt", "release notes " * 235000, []),
            ("main.js", "const privateMarker = 3;\n", ["scripts"]),
            ("pyproject.toml", "[project", None),
        ]
    for index, (name, value, groups) in enumerate(cases, 1):
        files[name] = value
        if layout == "embedded":
            files["skills/drafts/SKILL.md"] = skill.format("Search").replace("name: notes", "name: drafts")
        current, current_paths = snapshot(index)
        now = int(time.time())
        history: dict[str, object] = dict(
            previousRevision=previous,
            currentRevision=current,
            checkedAt=now,
            expiresAt=now + 86400,
            previousPublishedAt=now - 3600,
            currentPublishedAt=now - 60,
            commitsAhead=1,
            previousArtifactSha256="d" * 64,
            currentArtifactSha256="e" * 64,
        )
        pair = paths + current_paths
        if index == 2:
            script = current_paths[0] / name
            script.write_text("changed after commit")
            assert compare_sources(history, pair, "garden-notes")["status"] == "unknown"
            script.write_text(value)
        if layout == "mixed":
            icon = current_paths[0] / "icon.png"
            data = icon.read_bytes()
            icon.write_bytes(data + b"\0")
            assert compare_sources(history, pair, "garden-notes")["status"] == "unknown"
            icon.write_bytes(data)
            script = current_paths[0] / "main.js"
            original_mode = script.stat().st_mode & 0o777
            script.chmod(original_mode ^ 0o100)
            assert compare_sources(history, pair, "garden-notes")["status"] == "unknown"
            script.chmod(original_mode)
        report = compare_sources(history, pair, "garden-notes")
        if groups is None:
            assert report["status"] == "unknown" and report["reason"] == "incomplete_scan"
            assert "declarationChanges" not in report
            continue
        assert report["status"] == "compared", report.get("reason")
        if index == 2:
            assert report["new"] == 0
        changes = report["declarationChanges"]
        assert changes == {
            "schema": "guard.release-declarations.v1",
            "status": "changes_detected" if groups else "none_detected",
            "changedGroups": groups,
        }
        universal = report["universal"]
        assert isinstance(universal, dict)
        assert universal["drift"]["status"] == "unknown"
        assert universal["evidence"][0]["releaseComparison"]["declarationChanges"] == changes
        assert all(
            x not in json.dumps(report) for x in (str(tmp_path), "garden-notes", "private-module", "privateMarker")
        )
        previous, paths = current, current_paths
