"""Native redaction transport used by the MCP remote proxy."""

from __future__ import annotations

from typing import Any


def _redact_json(value: Any) -> Any:
    """Redact recorded traffic for display; native authority only.

    The resident `mcp_redact_json` op owns the scalar/query/map-key fragment
    tables. A native failure is terminal — silent Python fallback could persist
    secrets unredacted.
    """
    from ..native_context import context_mcp_redact_json

    return context_mcp_redact_json(value)
