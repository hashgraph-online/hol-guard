"""Private, passive same-process compatibility history for deep JSON frames.

This only replays parser observations in memory. It never starts a process,
sends a frame or retries a native request. The caller must separately retain
the existing bounded transport and use the final historical projection.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .integrations.scanner_process_io import ScannerProcessResult
from .mcp_stdio_capabilities import (
    MCP_PROTOCOL_VERSIONS,
    SESSION_VERSIONS,
    _valid_legacy_mcp_initialization,
    _valid_modern_mcp_discovery,
)
from .mcp_stdio_protocol import (
    _lifecycle_result,
    _mcp_probe_messages,
    _mcp_responses_by_id,
    _McpDiscoveryPages,
    _parse_mcp_messages,
)
from .verification_case import RuntimeTrace, VerificationCase

MAX_CAPTURE = 256 * 1024
MAX_HISTORY = 1024
MAX_WRITES = 256 * 1024
MAX_REPLAY_BYTES = 2 * 1024 * 1024


class DepthCursor:
    """Track JSON body depth across append-only captures, ignoring frame headers."""

    _PREFIX = b"content-length:"
    _LENGTH = re.compile(r"(?im)^content-length:\s*(\d+)\s*$")

    def __init__(self):
        self.size = 0
        self.depth = 0
        self.quoted = False
        self.escaped = False
        self.deep = False
        self.mode = "boundary"
        self.header = bytearray()
        self.remaining = 0

    def _json(self, byte: int) -> None:
        if self.quoted:
            if self.escaped:
                self.escaped = False
            elif byte == 92:
                self.escaped = True
            elif byte == 34:
                self.quoted = False
        elif byte == 34:
            self.quoted = True
        elif byte in (91, 123):
            self.depth += 1
            self.deep = self.depth >= 129
        elif byte in (93, 125):
            self.depth = max(0, self.depth - 1)

    def _header_byte(self, byte: int) -> None:
        self.header.append(byte)
        if len(self.header) <= len(self._PREFIX):
            if not self._PREFIX.startswith(self.header.lower()):
                self.mode = "invalid"
            return
        if not self.header.endswith((b"\r\n\r\n", b"\n\n")):
            return
        separator = 4 if self.header.endswith(b"\r\n\r\n") else 2
        raw = self.header[:-separator]
        match = self._LENGTH.search(raw.decode("ascii")) if raw.isascii() else None
        try:
            length = int(match.group(1)) if match else 0
        except ValueError:
            length = 0
        self.header.clear()
        if not 0 < length <= MAX_CAPTURE:
            self.mode = "invalid"
            return
        self.remaining = length
        self.mode = "framed"

    def inspect(self, capture: bytes) -> bool:
        if len(capture) < self.size:
            raise ValueError("Discovery capture shrank before observation")
        if not self.deep and self.mode != "invalid":
            for byte in capture[self.size :]:
                if self.mode == "boundary":
                    # The historical raw decoder strips Unicode whitespace.
                    # Non-ASCII boundary bytes only influence this provisional
                    # depth signal; restore still validates the exact UTF-8 JSON.
                    if byte >= 128 or chr(byte).isspace():
                        continue
                    if byte in (ord("C"), ord("c")):
                        self.mode = "header"
                    elif byte in (91, 123):
                        self.mode = "raw"
                    else:
                        self.mode = "invalid"
                        break
                if self.mode == "header":
                    self._header_byte(byte)
                    if self.mode == "invalid":
                        break
                    continue
                self._json(byte)
                if self.deep:
                    break
                if self.mode == "framed":
                    self.remaining -= 1
                    if self.remaining == 0:
                        self.mode = "boundary"
                        self.depth = 0
                        self.quoted = False
                        self.escaped = False
                elif self.depth == 0 and not self.quoted:
                    self.mode = "boundary"
        self.size = len(capture)
        return self.deep


def deep_json(capture: bytes) -> bool:
    """Positive syntax-only signal before asking the native parser."""
    return DepthCursor().inspect(capture)


class CaptureBinding:
    """Reject any changed capture after the same-process compatibility switch."""

    def __init__(self):
        self.size = 0
        self.digest = hashlib.sha256(b"").digest()

    def observe(self, capture: bytes) -> None:
        if len(capture) < self.size or hashlib.sha256(capture[: self.size]).digest() != self.digest:
            raise ValueError("Discovery capture changed after compatibility transition")
        self.size = len(capture)
        self.digest = hashlib.sha256(capture).digest()


@dataclass(frozen=True)
class Observation:
    size: int
    digest: bytes
    write: bytes
    done: bool


class PassiveHistory:
    def __init__(self):
        self.observations: list[Observation] = []
        self.write_bytes = 0
        self.replay_bytes = 0
        self.available = True
        self.depth = DepthCursor()
        self.binding = CaptureBinding()

    def remember(self, capture: bytes, response: tuple[bytes, bool]) -> None:
        write, done = response
        if not self.available or len(capture) > MAX_CAPTURE:
            self.available = False
            self.observations.clear()
            return
        self.binding.observe(capture)
        self.depth.inspect(capture)
        # A partial frame cannot change the historical page state: the parser
        # raises before returning any messages. Only omit an observation that
        # issued nothing and ended inside a syntactically incomplete frame.
        # The final full parse and bound prefix still have to agree.
        incomplete = not self.depth.deep and (
            self.depth.mode in {"header", "framed"} or (self.depth.mode == "raw" and self.depth.depth > 0)
        )
        if not write and not done and incomplete and not (self.observations and self.observations[-1].done):
            return
        if (
            len(self.observations) >= MAX_HISTORY
            or self.write_bytes + len(write) > MAX_WRITES
            or self.replay_bytes + len(capture) > MAX_REPLAY_BYTES
        ):
            self.available = False
            self.observations.clear()
            return
        self.observations.append(Observation(len(capture), hashlib.sha256(capture).digest(), write, done))
        self.write_bytes += len(write)
        self.replay_bytes += len(capture)

    def restore(self, capture: bytes, protocol: str, skill_uri: str | None):
        if not self.available or len(capture) > MAX_CAPTURE or not self.depth.inspect(capture):
            return None
        self.binding.observe(capture)
        try:
            _parse_mcp_messages(capture, session=protocol in SESSION_VERSIONS)
        except (ValueError, RecursionError):
            return None
        pages = _McpDiscoveryPages(protocol, skill_uri=skill_uri)
        terminal = False
        for row in self.observations:
            previous = capture[: row.size]
            if len(previous) != row.size or hashlib.sha256(previous).digest() != row.digest:
                raise ValueError("Observed MCP capture changed before compatibility transition")
            if terminal or pages.advance(previous) != (row.write, row.done):
                raise ValueError("Historical discovery state disagrees with issued frames")
            terminal = row.done
        return pages

    def transition(self, capture: bytes, protocol: str, skill_uri: str | None):
        pages = self.restore(capture, protocol, skill_uri)
        if pages is None:
            return None
        if self.observations and self.observations[-1].done:
            raise ValueError("Cannot continue completed discovery")
        # Every earlier outgoing frame was already issued exactly once.
        # Only the new observation is advanced; no prior output is returned.
        return pages, pages.advance(capture)


def project_observed_stdio(
    result: ScannerProcessResult,
    pages: _McpDiscoveryPages,
    attempted: str,
    name: str,
    skill_uri: str | None,
    origin: str | None,
) -> tuple[list[VerificationCase], RuntimeTrace]:
    """Project one already captured process; never launch or negotiate again here."""
    modern = attempted == MCP_PROTOCOL_VERSIONS[0]
    messages = _mcp_probe_messages(result, session=not modern)
    replies = _mcp_responses_by_id(messages)
    init_result = _lifecycle_result(replies)
    protocol_version = None
    if modern and _valid_modern_mcp_discovery(init_result):
        protocol_version = MCP_PROTOCOL_VERSIONS[0]
    elif not modern and _valid_legacy_mcp_initialization(init_result):
        assert init_result is not None
        protocol_version = str(init_result["protocolVersion"])
    from .mcp_stdio_verification import _project_capture

    return _project_capture(
        result,
        pages,
        messages,
        replies,
        init_result,
        protocol_version,
        name,
        skill_uri,
        origin,
    )
