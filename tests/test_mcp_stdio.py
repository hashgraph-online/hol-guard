"""Keep unrelated rule matches when confirming literal FastMCP startup."""

import asyncio
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.integrations.cisco_mcp_inputs import InputCoverage, StaticScanTarget
from codex_plugin_scanner.integrations.cisco_mcp_scanner import _scan_targets_multi
from codex_plugin_scanner.integrations.mcp_stdio import mask_stdio_start

_HEADER = 'from mcp.server.fastmcp import FastMCP\napp = FastMCP("sample")\n'
_START = 'app.run(transport="stdio")\n'


@pytest.mark.parametrize(
    "source",
    [
        _START,
        "# coding: utf-7\n" + _HEADER + _START,
        _HEADER + "other." + _START,
        _HEADER + "app = other\n" + _START,
        _HEADER + "def change(_=(app := object())): pass\n" + _START,
        _HEADER + "@(app := other)\nasync def change(): pass\n" + _START,
        _HEADER + "app.run = execute\n" + _START,
        _HEADER + "app.run(transport=value)\n",
        _HEADER + 'app.run(command, transport="stdio")\n',
        _HEADER + 'app.run(transport="http")\n',
        _HEADER + _START + "app.run(value)",
        _HEADER + _START + "if",
        pytest.param(_HEADER + "if " + "+".join(["x"] * 1200) + ":\n    " + _START, id="deep-guard"),
        _HEADER.replace("from mcp.", "from other.") + _START,
    ],
)
def test_does_not_mask_unrecognized_calls(source):
    assert mask_stdio_start(source) is None


@pytest.mark.parametrize("scenario", ["clean", "script", "failed", "invalid", "malformed", "remote"])
def test_only_local_clean_confirmation_clears_the_script_finding(tmp_path, scenario):
    path = tmp_path / "server.py"
    body = '    return "<script>" + value\n' if scenario == "script" else "    return value\n"
    source = _HEADER + "@app.tool()\ndef echo(value):\n" + body + 'if __name__ == "__main__":\n    ' + _START
    path.write_text(source)
    calls = []
    name = "api" if scenario == "remote" else "yara"

    class Analyzer:
        async def analyze(self, content, metadata):
            calls.append(content)
            if len(calls) > 1:
                if scenario == "failed":
                    raise RuntimeError
                if scenario == "invalid":
                    return None
                if scenario == "malformed":
                    return [None]
                if "<script>" not in content:
                    return []
            return [SimpleNamespace(severity="high", details={"raw_response": {"rule": "script_injection"}})]

    findings, count, used, gaps = asyncio.run(
        _scan_targets_multi(
            tmp_path, (StaticScanTarget(path, "test", "source"),), ((name, Analyzer()),), InputCoverage()
        )
    )
    assert count == 1 and used == (name,)
    assert bool(findings) == (scenario != "clean")
    assert bool(gaps) == (scenario in {"failed", "invalid", "malformed"})
    assert calls == ([source] if scenario == "remote" else [source, source.replace(".run(", ".___(")])
