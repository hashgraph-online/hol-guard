"""Command-control fence failures the resident reports verbatim.

These mirror ``NATIVE_COMMAND_CONTROL_ERROR_CODES`` in
``rust/crates/guard-contracts/src/native_command_controls.rs`` exactly. A code
missing here is rewritten by ``resident_protocol::safe_error_response`` into
``native_request_invalid_json``, which hides the real admission failure from
every diagnostic that reads the wire code.

Keep them diagnostic-only: the hook bridge still rejects their error envelopes
as authoritative decisions.
"""

from __future__ import annotations

from .native_refusal_catalog import HOST_REFUSAL_CATALOG

NATIVE_COMMAND_CONTROL_ERROR_CODES = HOST_REFUSAL_CATALOG.command_control
