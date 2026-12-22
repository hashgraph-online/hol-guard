"""Test-only drivers of the retired Python MCP proxy interface.

These drivers exercise the existing Rust operations and construct historical
fixtures for the native policy tests. They are not installed or used by the
production relay, whose end-to-end gates remain separate.
"""
