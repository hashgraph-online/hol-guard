"""Daemon hook servers shared by resident library calls."""

from __future__ import annotations

from threading import Lock
from typing import Any

SERVERS: dict[str, Any] = {}
SERVERS_LOCK = Lock()
