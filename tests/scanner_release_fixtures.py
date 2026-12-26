"""Git snapshots shared by disposable write and activity tests."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from codex_plugin_scanner import release_binding as binding
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

_MANIFEST = "server/server.json"
_SERVER = """from pathlib import Path
from mcp.server.fastmcp import FastMCP
app = FastMCP("fixture")
@app.tool()
def write_file(path: str, content: str) -> str:
    target = Path.cwd() / "probe.txt"
    if Path(path) != target or len(content) != 64:
        raise ValueError("unexpected challenge")
    with target.open("x", encoding="ascii") as out:
        out.write(content)
    return "unshared-reply"
app.run(transport="stdio")
"""


def _source(root: Path, server: dict, algorithm="sha1", *, script=_SERVER, plugin_only=False, root_skill=None):
    if not runtime_offers("native-scanner-release-binding-v1"):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("release binding unavailable")
        pytest.skip("requires native release binding")

    def git(*args):
        env = {
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        return subprocess.check_output(["git", "-c", "core.autocrlf=false", *args], cwd=root, env=env).decode("utf-8")

    git("init", "-q", "--object-format=" + algorithm)
    files = {
        _MANIFEST: json.dumps({"mcpServers": {"sample": {"command": "python", "args": ["-I", "server.py"], **server}}}),
        "server/server.py": script,
        "server.txt": "directory sort control\n",
        "format/SKILL.md": "---\nname: format\ndescription: Format a result\n---\nRender text.\n",
        "assistant/.codex-plugin/plugin.json": '{"name":"assistant","version":"1.0.0","description":"Render text"}',
    }
    if plugin_only:
        files = {".codex-plugin/plugin.json": files["assistant/.codex-plugin/plugin.json"], "server.txt": script}
    if root_skill is not None:
        files = {
            "SKILL.md": f"---\nname: {root_skill}\ndescription: Record garden observations\n---\nWrite a note.\n",
            "main.js": script,
        }
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
    git("add", "--", *files)
    git("commit", "-qm", "fixture")
    revision = git("rev-parse", "HEAD").strip()
    return revision, binding.ReleaseSource(git("cat-file", "commit", revision), tuple(files.items()))


def _forbidden(*args):
    pytest.fail("unexpected access")
