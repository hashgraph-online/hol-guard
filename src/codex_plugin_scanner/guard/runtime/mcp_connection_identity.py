"""Configured connection identity, separate from provider/server identity."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class McpConnectionIdentity:
    host: str
    source_scope: str
    configuration_hash: str
    server_identity_hash: str
    identity_hash: str
