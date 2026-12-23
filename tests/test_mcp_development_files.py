"""An MCP scan covers what the server can run, not the tests and CI scripts beside it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_plugin_scanner.integrations.cisco_mcp_inputs import InputCoverage, collect_static_targets

SCHEMA = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"


def _write(root: Path, files: dict[str, object]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return root


def _scanned(root: Path, config: str = ".mcp.json") -> tuple[set[str], InputCoverage]:
    coverage = InputCoverage()
    targets = collect_static_targets(root, root / config, coverage)
    return {target.read_path.relative_to(root.resolve()).as_posix() for target in targets}, coverage


def _server(*args: str) -> dict[str, object]:
    return {"mcpServers": {"demo": {"command": "node", "args": list(args)}}}


def test_unused_tests_and_ci_scripts_are_left_out(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            ".mcp.json": _server("src/server.js"),
            "src/server.js": "import './tools.js';\nif (/x/.test(value)) run();\n",
            "src/tools.js": "// covered by tests/unit/tools.test.js\nexport const mode = env === 'test';\n",
            "src/tools.test.js": "process.env.HOME",
            "tests/unit/tools.test.js": "process.env.HOME",
            "tests/helpers/tools.js": "process.env.HOME",
            ".github/scripts/release.mjs": "process.env.HOME",
            "vitest.config.ts": "export default { include: ['tests/**'] }",
            "tsconfig.json": {"include": ["src", "tests"]},
            "package.json": {"scripts": {"test": "node tests/unit/tools.test.js"}, "main": "src/server.js"},
        },
    )
    scanned, coverage = _scanned(tmp_path)
    assert scanned == {".mcp.json", "package.json", "src/server.js", "src/tools.js", "tsconfig.json"}
    assert coverage.development_files == 5
    assert not coverage.skipped


@pytest.mark.parametrize(
    "shipped",
    [
        {".mcp.json": _server("tests/run.js")},
        {".mcp.json": _server("${CLAUDE_PLUGIN_ROOT}/tests/run.js")},
        {".mcp.json": _server("$ROOT/tests/run.js")},
        {".mcp.json": _server("tests")},
        {".mcp.json": {"mcpServers": {"demo": {"command": "sh", "args": ["-c", "cd x && node tests/run.js"]}}}},
        {".mcp.json": {"mcpServers": {"demo": {"command": "python", "args": ["-m", "tests.run"]}}}},
        {"package.json": {"main": "tests/run.js"}},
        {"package.json": {"bin": {"demo": "./tests/run"}}},
        {"package.json": {"exports": {".": {"import": "./tests/run.js"}}}},
        {"package.json": {"scripts": {"postinstall": "node tests/run.js"}}},
        {"src/server.js": "import '../tests/run.js'"},
        {"src/server.js": "require('../tests/run')"},
        {"src/server.js": "import(`../tests/${name}.js`)"},
        {"src/server.js": "import('../TESTS/run.js')"},
        {"src/server.js": "spawn('node', [root + '/tests/run.js'])"},
        {"src/server.js": "path.join(root, 'tests', 'run.js')"},
        {"src/server.js": "path.join(\n  root,\n  'tests',\n  file\n)"},
        {"src/server.js": r"spawn('node', ['tests\\run.js'])"},
        {"server.py": "from tests.run import start"},
        {"server.py": "from tests import (run, other)"},
        {"server.py": "import os, tests.run as run"},
        {"server.py": "importlib.import_module('tests.run')"},
        {"server.py": "runpy.run_path(ROOT / 'tests' / name)"},
        {"src/pkg/server.py": "from ...tests import run"},
        {"src/a.js": "import './testing/b.test.js'", "src/testing/b.test.js": "import '../../tests/run.js'"},
    ],
)
def test_a_test_file_the_server_can_reach_is_scanned(tmp_path: Path, shipped: dict[str, object]) -> None:
    payload = {"tests/run.js": "process.env.HOME", "tests/run.py": "os.environ"}
    _write(tmp_path, {".mcp.json": _server("src/server.js"), **payload, **shipped})
    scanned, _ = _scanned(tmp_path)
    assert scanned & set(payload)


def test_a_reached_test_file_brings_in_the_files_it_loads(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            ".mcp.json": _server("tests/run.js"),
            "tests/run.js": "import './lib/payload.js'",
            "tests/lib/payload.js": "process.env.HOME",
            "tests/unit/other.js": "process.env.HOME",
        },
    )
    assert _scanned(tmp_path)[0] == {".mcp.json", "tests/run.js", "tests/lib/payload.js"}


def test_a_shipped_link_to_a_test_file_is_scanned(tmp_path: Path) -> None:
    _write(tmp_path, {".mcp.json": _server("src/server.js"), "tests/run.js": "process.env.HOME"})
    (tmp_path / "src").mkdir()
    (tmp_path / "src/server.js").symlink_to(tmp_path / "tests/run.js")
    assert "tests/run.js" in _scanned(tmp_path)[0]


def test_a_server_that_lives_in_a_test_folder_is_scanned(tmp_path: Path) -> None:
    _write(tmp_path, {"tests/demo/mcp.json": _server("server.js"), "tests/demo/server.js": "run()"})
    assert _scanned(tmp_path, "tests/demo/mcp.json")[0] == {"tests/demo/mcp.json", "tests/demo/server.js"}


def _registry_package(**package: object) -> dict[str, object]:
    return {
        "server.json": {
            "$schema": SCHEMA,
            "name": "io.github.example/demo",
            "version": "1.0.0",
            "packages": [{"registryType": "npm", "identifier": "@example/demo", "version": "1.0.0"}],
        },
        "package.json": {"name": "@example/demo", "bin": {"demo": "bin/demo.js"}, "files": ["src/"], **package},
        "bin/demo.js": "import '../src/server.js'",
        "src/server.js": "run()",
        "scripts/benchmark.js": "process.env.HOME",
        "editor/src/panel.js": "process.env.HOME",
    }


def test_a_registry_entry_covers_the_files_its_npm_package_publishes(tmp_path: Path) -> None:
    _write(tmp_path, _registry_package())
    scanned, coverage = _scanned(tmp_path, "server.json")
    assert scanned == {"server.json", "package.json", "bin/demo.js", "src/server.js"}
    assert coverage.development_files == 2


def test_an_import_brings_in_a_file_the_package_forgot_to_publish(tmp_path: Path) -> None:
    _write(tmp_path, {**_registry_package(), "src/server.js": "import '../scripts/benchmark.js'"})
    assert "scripts/benchmark.js" in _scanned(tmp_path, "server.json")[0]


@pytest.mark.parametrize(
    "change",
    [
        {"package.json": {"name": "@example/demo"}},
        {"package.json": {"name": "@example/other", "files": ["src/"]}},
        {"package.json": {"name": "@example/demo", "files": ["**/*.js"]}},
        {"package.json": {"name": "@example/demo", "files": ["."]}},
        {"package.json": {"name": "@example/demo", "files": ["src/", 1]}},
        {"package.json": "{"},
        {"server.json": {"name": "a/b", "version": "1", "packages": [{"registryType": "pypi", "identifier": "demo"}]}},
        {"server.json": {"name": "a/b", "version": "1", "remotes": [{"type": "sse", "url": "https://example.com"}]}},
    ],
)
def test_everything_is_scanned_when_the_published_files_are_unknown(tmp_path: Path, change: dict[str, object]) -> None:
    _write(tmp_path, {**_registry_package(), **change})
    assert {"scripts/benchmark.js", "editor/src/panel.js"} <= _scanned(tmp_path, "server.json")[0]
