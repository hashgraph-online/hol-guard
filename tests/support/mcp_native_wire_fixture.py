"""Test-only expected starter frames, recorded before removing the old parser."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from codex_plugin_scanner.version import __version__

_FIXTURE = json.loads((Path(__file__).parent.parent / "fixtures" / "mcp_native_modern_wire.json").read_text())


def probe_input(protocol: str) -> str:
    assert protocol == _FIXTURE["protocol"]
    return _FIXTURE["initial"].replace('"version":"3.63.0"', f'"version":"{__version__}"')


def request_metadata(protocol: str) -> dict:
    assert protocol == _FIXTURE["protocol"]
    result = copy.deepcopy(_FIXTURE["metadata"])
    result["_meta"]["io.modelcontextprotocol/clientInfo"]["version"] = __version__
    return result
