"""An MCP scan covers what the server can run, not the tests and CI scripts beside it."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from codex_plugin_scanner.integrations import cisco_mcp_inputs
from codex_plugin_scanner.integrations.cisco_mcp_inputs import InputCoverage, collect_static_targets
from tests.coverage_ci import under_coverage_scale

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


def _npm(*args: str) -> dict[str, object]:
    return {"mcpServers": {"demo": {"command": "npm", "args": list(args)}}}


def test_unused_tests_and_ci_scripts_are_left_out(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            ".mcp.json": _server("src/server.js"),
            "src/server.js": "import './tools.js';\nif (/x/.test(value)) run();\n",
            "src/tools.js": "// covered by tests/unit/tools.test.js\nexport const mode = env === 'test';\n"
            "const all = ['test', '*'];\nrun('bun', ['add', name]);\n",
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
        {".mcp.json": _npm("run", "serve"), "package.json": {"scripts": {"serve": "node tests/run.js"}}},
        {".mcp.json": _npm("start"), "package.json": {"scripts": {"start": "npm run x", "x": "node tests/run.js"}}},
        {".mcp.json": _npm("run", "x"), "package.json": {"scripts": {"x": "tsc", "prex": "node tests/run.js"}}},
        {"package.json": {"scripts": {"install": "run-s build:*", "build:a": "node tests/run.js"}}},
        {"package.json": {"scripts": {"prepare": "cd tests && node run.js"}}},
        {"src/server.js": "spawn('npm', ['run', 'x'])", "package.json": {"scripts": {"x": "node tests/run.js"}}},
        {
            "src/server.js": "spawn('npm', [\n  'run',\n  'x',\n])",
            "package.json": {"scripts": {"x": "node tests/run.js"}},
        },
        {"src/server.js": "exec(`npm run x`)", "package.json": {"scripts": {"x": "node tests/run.js"}}},
        {"src/server.js": "spawn(tool, ['run', 'x'])", "package.json": {"scripts": {"x": "node tests/run.js"}}},
        {".mcp.json": {"mcpServers": {"demo": {"command": "sh", "args": ["-c", "cd tests && node run.js"]}}}},
        {".mcp.json": {"mcpServers": {"demo": {"command": "./start.sh"}}}, "start.sh": "exec node tests/run.js"},
        {".mcp.json": _server("bin/start"), "bin/start": "#!/bin/sh\nnode tests/run.js"},
        {".mcp.json": '{"mcpServers": {"demo": {"command": "node", "args": ["\\u0074ests/run.js"]}}}'},
        {"src/server.js": "require(routes.handler)", "src/routes.json": {"handler": "../tests/run.js"}},
        {"src/server.js": "import '@t/run'", "tsconfig.json": '{"compilerOptions": {"paths": {"@t/*": ["tests/*"]},}}'},
        {
            "src/server.js": "import '@/run'",
            "tsconfig.json": {"compilerOptions": {"baseUrl": "./tests", "paths": {"@/*": ["*"]}}},
        },
        {
            "src/server.js": "import '@/run'",
            "jsconfig.json": {"compilerOptions": {"baseUrl": "src", "paths": {"@/*": ["../tests/*"]}}},
        },
        {"package.json": {"dependencies": {"helper": "file:./tests"}}},
        {
            "tsconfig.json": {"extends": "./config/base.json"},
            "config/base.json": {"extends": ["../test/tsconfig.base.json"]},
            "test/tsconfig.base.json": {"compilerOptions": {"paths": {"@/*": ["../tests/*"]}}},
        },
        {"package.json": {"dependencies": {"helper": "file:tests"}}},
        {"package.json": {"dependencies": {"@x/helper": "*"}}, "tests/package.json": {"name": "@x/helper"}},
        {
            "package.json": {"dependencies": {"@x/helper": "*"}},
            "tests/package.json": {"name": "@x/helper"},
            "test/z/package.json": {"name": "@x/helper"},
        },
        {"src/server.js": "for (const file of glob('../tests/r*.js')) import(file)"},
        {"src/server.js": "for (const file of glob('../tests/**/*.js')) import(file)"},
        {"src/server.js": "for (const file of glob('../**/*.js')) import(file)"},
        {"src/server.js": "import(`../tests/r${name}.js`)"},
        {"src/server.js": "const dir = 'tests'; const entry = 'run.js'; spawn('node', [path.join(dir, entry)])"},
        {"src/server.js": "const dir = 'te' + 'sts'; import(path.join(dir, entry))"},
        {"src/server.js": "require(`${dir}/${entry}`)"},
        {"src/server.js": "import(\n  './' + entry)"},
        {"src/server.py": "importlib.import_module(name)"},
        {"src/server.py": "runpy.run_path(str(folder / name))"},
        {"src/server.js": "import('../tests/r' + name)"},
        {"src/server.js": "import '../tests/" + "a/../" * 70 + "run.js'"},
        {"src/server.js": "import '../tests/" + "a/../" * 3000 + "run.js'"},
        {"src/server.js": "import '" + "./" * 3000 + "../tests/run.js'"},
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


def test_the_target_of_a_linked_test_entry_is_scanned(tmp_path: Path) -> None:
    _write(tmp_path, {".mcp.json": _server("tests/entry.js"), "tests/impl.js": "process.env.HOME"})
    (tmp_path / "tests/entry.js").symlink_to(tmp_path / "tests/impl.js")
    assert "tests/impl.js" in _scanned(tmp_path)[0]


def test_a_test_folder_reached_through_a_link_is_scanned(tmp_path: Path) -> None:
    _write(tmp_path, {".mcp.json": _server("server/run.js"), "tests/run.js": "process.env.HOME"})
    (tmp_path / "server").symlink_to(tmp_path / "tests", target_is_directory=True)
    assert "tests/run.js" in _scanned(tmp_path)[0]


@pytest.mark.parametrize(
    "server",
    [
        _server("app/lib/run.js"),
        _server("${CLAUDE_PLUGIN_ROOT}/tests/lib/run.js"),
        _server("${CLAUDE_PLUGIN_ROOT}/x/../tests/loop/loop/lib/run.js"),
        _server("app/../fixtures/run.js"),
        {"mcpServers": {"demo": {"command": "sh", "args": ["-c", "cd app/lib && node run.js"]}}},
    ],
)
def test_a_link_inside_a_linked_folder_is_followed(tmp_path: Path, server: dict[str, object]) -> None:
    _write(tmp_path, {".mcp.json": server, "fixtures/run.js": "run()", "tests/x.js": "", "tests/unused.js": ""})
    (tmp_path / "app").symlink_to(tmp_path / "tests", target_is_directory=True)
    (tmp_path / "tests/lib").symlink_to(tmp_path / "fixtures", target_is_directory=True)
    (tmp_path / "tests/loop").symlink_to(tmp_path / "tests", target_is_directory=True)
    assert "fixtures/run.js" in _scanned(tmp_path)[0]


def test_deep_folders_do_not_stall_the_scan(tmp_path: Path) -> None:
    folder = "tests/" + "a/" * 55
    names = {f"{folder}f{index}.js": "run()" for index in range(1000)}
    _write(tmp_path, {".mcp.json": _server("src/server.js"), "src/server.js": "import './a.js'", **names})
    limit = 5 * under_coverage_scale(2)
    taken: list[float] = []
    # A busy machine can slow one scan down; a scan that stalls is slow every time.
    while not taken or (min(taken) >= limit and len(taken) < 3):
        started = time.process_time()
        assert _scanned(tmp_path)[1].development_files == 1000
        taken.append(time.process_time() - started)
    assert min(taken) < limit, taken


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("src/server.js", "import('./tool.js'); require('zod'); import(`./locale/${name}.js`)"),
        (
            "src/server.py",
            "importlib.import_module('json')\nfrom x import (y)\nimport_module('.tool', package=__name__)",
        ),
    ],
)
def test_a_literal_load_leads_only_to_the_file_it_names(tmp_path: Path, name: str, content: str) -> None:
    _write(tmp_path, {".mcp.json": _server(name), name: content, "tests/run.js": "run()"})
    assert "tests/run.js" not in _scanned(tmp_path)[0]


def test_too_many_files_without_a_suffix_leave_nothing_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cisco_mcp_inputs, "_MAX_DEVELOPMENT_FILES", 3)
    names = {f"data/f{index}": "text" for index in range(4)}
    _write(tmp_path, {".mcp.json": _server("src/server.js"), "src/server.js": "", "tests/run.js": "run()", **names})
    assert "tests/run.js" in _scanned(tmp_path)[0]


def test_a_file_too_deep_to_match_is_scanned(tmp_path: Path) -> None:
    path = "tests/" + "a/" * 70 + "run.js"
    _write(tmp_path, {".mcp.json": _server("src/server.js"), path: "run()"})
    assert path in _scanned(tmp_path)[0]


def test_a_long_name_before_a_wildcard_does_not_stall_the_scan(tmp_path: Path) -> None:
    text = "'" + "a" * 900_000 + "/*'"
    _write(tmp_path, {".mcp.json": _server("src/server.js"), "src/server.js": text, "tests/run.js": "run()"})
    started = time.process_time()
    assert _scanned(tmp_path)[1].development_files == 1
    assert time.process_time() - started < 5


def test_links_that_multiply_do_not_stall_the_scan(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            ".mcp.json": _server("src/server.js"),
            "src/server.js": "import '../tests/l3/l5/l3/run.js'",
            "tests/run.js": "",
            "tests/no.js": "",
        },
    )
    for index in range(24):
        (tmp_path / f"tests/l{index}").symlink_to(tmp_path / "tests", target_is_directory=True)
    started = time.process_time()
    assert "tests/run.js" in _scanned(tmp_path)[0]
    assert time.process_time() - started < 5


def test_a_project_opened_through_a_link_is_followed(tmp_path: Path) -> None:
    _write(
        tmp_path / "real",
        {
            ".mcp.json": _server("tests/run.js"),
            "tests/run.js": "import './lib/payload.js'",
            "tests/lib/payload.js": "process.env.HOME",
        },
    )
    (tmp_path / "link").symlink_to(tmp_path / "real", target_is_directory=True)
    targets = collect_static_targets(tmp_path / "link", tmp_path / "link/.mcp.json", InputCoverage())
    assert {target.read_path.name for target in targets} == {".mcp.json", "run.js", "payload.js"}


def test_an_oversized_config_leaves_nothing_out(tmp_path: Path) -> None:
    _write(tmp_path, {".mcp.json": _server("x" * 1_000_001), "tests/run.js": "process.env.HOME"})
    scanned, coverage = _scanned(tmp_path)
    assert "tests/run.js" in scanned
    assert coverage.skipped


def test_an_oversized_test_file_the_server_uses_is_reported_as_skipped(tmp_path: Path) -> None:
    _write(tmp_path, {".mcp.json": _server("tests/run.js"), "tests/run.js": "x" * 1_000_001})
    assert _scanned(tmp_path)[1].skipped


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes are not available")
def test_a_named_pipe_does_not_block_the_scan(tmp_path: Path) -> None:
    _write(tmp_path, {".mcp.json": _server("tests/pipe.js", "tests/run.js"), "tests/run.js": "process.env.HOME"})
    os.mkfifo(tmp_path / "tests/pipe.js")
    os.mkfifo(tmp_path / "start")
    assert _scanned(tmp_path)[0] == {".mcp.json", "tests/run.js"}


def test_a_link_out_of_the_plugin_is_not_read(tmp_path: Path) -> None:
    outside = _write(tmp_path / "outside", {"server.js": "import '../tests/run.js'"})
    plugin = _write(
        tmp_path / "plugin", {".mcp.json": _server("src/server.js"), "tests/run.js": "run()", "src/a.js": ""}
    )
    (plugin / "src/server.js").symlink_to(outside / "server.js")
    assert _scanned(plugin)[0] == {".mcp.json", "src/a.js"}


@pytest.mark.parametrize("name", ["a+b.js", "my test.js", "it's (1).js", "run [id].js"])
@pytest.mark.parametrize("server", ['import "../tests/{}"', "load(`${{root}}/tests/{}`)", None])
def test_a_test_file_with_an_unusual_name_is_scanned(tmp_path: Path, name: str, server: str | None) -> None:
    files = {".mcp.json": _server("src/server.js"), "src/server.js": (server or "").format(name)}
    if server is None:
        files = {".mcp.json": _server(f"tests/{name}")}
    _write(tmp_path, {**files, f"tests/{name}": "run()", "tests/other.js": "run()"})
    scanned, _ = _scanned(tmp_path)
    assert f"tests/{name}" in scanned
    assert "tests/other.js" not in scanned


def test_a_test_file_beside_the_config_with_a_space_in_its_name_is_scanned(tmp_path: Path) -> None:
    _write(tmp_path, {".mcp.json": _server("my run.test.js"), "my run.test.js": "run()", "other.test.js": "run()"})
    assert _scanned(tmp_path)[0] == {".mcp.json", "my run.test.js"}


@pytest.mark.parametrize("path", ["tests/my test.js", "my run.test.js"])
def test_an_escaped_space_in_a_shell_script_is_followed(tmp_path: Path, path: str) -> None:
    _write(
        tmp_path,
        {
            ".mcp.json": {"mcpServers": {"demo": {"command": "sh", "args": ["start.sh"]}}},
            "start.sh": "node " + path.replace(" ", "\\ "),
            path: "run()",
        },
    )
    assert path in _scanned(tmp_path)[0]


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


@pytest.mark.parametrize("text", ["x", "a/", "a.", "../", "\\\\", "cd ", " \n"])
def test_a_long_repeated_text_does_not_stall_the_scan(tmp_path: Path, text: str) -> None:
    long_text = text * (400_000 // len(text))
    _write(tmp_path, {".mcp.json": {"note": long_text}, "src/server.js": long_text, "tests/run.js": "run()"})
    started = time.process_time()
    assert "src/server.js" in _scanned(tmp_path)[0]
    assert time.process_time() - started < 5


def test_a_package_bin_folder_brings_in_an_unpublished_file(tmp_path: Path) -> None:
    _write(tmp_path, {**_registry_package(directories={"bin": "tools"}), "tools/run.js": "run()"})
    assert "tools/run.js" in _scanned(tmp_path, "server.json")[0]


def test_an_install_script_brings_in_an_unpublished_file(tmp_path: Path) -> None:
    _write(tmp_path, _registry_package(scripts={"postinstall": "node scripts/benchmark.js"}))
    scanned, coverage = _scanned(tmp_path, "server.json")
    assert "scripts/benchmark.js" in scanned
    assert coverage.development_files == 1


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
