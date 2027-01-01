"""Private native MCP passive exchange transport. No server launch."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from functools import partial

from codex_plugin_scanner.guard.strict_json_pairs import unique_json_object

from .mcp_skill_integrity import _skill_path, _skill_resource_address
from .mcp_stdio_capabilities import SESSION_VERSIONS

SCHEMA = "guard.scanner-mcp-discovery-session.v1"
MAX_CAPTURE = 256 * 1024
MAX_WIRE = 2 * 1024 * 1024
ALLOWED_METHODS = frozenset(
    (
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/list",
        "resources/list",
        "prompts/list",
        "tasks/list",
        "skills/list",
        "skills/get",
        "resources/read",
    )
)


unique = partial(unique_json_object, duplicate_error="Duplicate native response field")


def reject_constant(_):
    raise ValueError("Invalid numeric value")


def _ping_state_key(identifier: int | str) -> tuple[str, int | str]:
    if type(identifier) is int and abs(identifier) < 2**53:
        return "Number", identifier
    if isinstance(identifier, str) and len(identifier) <= 128:
        # State uses the native lossless JSON string encoding. Genuine
        # escape prefixes are doubled; lone surrogate code units are mapped.
        encoded = []
        for char in identifier:
            code = ord(char)
            if 0xD800 <= code <= 0xDFFF:
                encoded.extend(("\U000f0800", chr(0xF0000 + code - 0xD800)))
            elif code == 0xF0800:
                encoded.extend((char, char))
            else:
                encoded.append(char)
        return "Text", "".join(encoded)
    raise ValueError("Invalid passive ping identifier")


class NativeDiscoveryExchange:
    def __init__(
        self,
        call: Callable[[bytes], bytes],
        protocol: str,
        version: str,
        skill_uri: str | None = None,
    ):
        self.call = call
        self.skill_uri = skill_uri
        self.protocol = protocol
        self.version = version
        self.sent_ids: set[int] = set()
        self.ping_ids: set[tuple[str, int | str]] = set()
        self.list_cursors: dict[str, set[str | None]] = {}
        self.initialized = False
        self.skill_request_id: int | None = None
        self.skill_reads: dict[int, str] = {}
        self.skill_read_claims: dict[int, tuple[str, int]] = {}
        self.state = None
        self.finished = False
        self.initial = self._exchange(
            {
                "schema": SCHEMA,
                "operation": "begin",
                "protocol": protocol,
                "version": version,
                "skill_uri": skill_uri,
            },
            b"",
            False,
        )[0]

    def _exchange(self, request, capture, advancing):
        wire = json.dumps(request, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        if len(wire) > MAX_WIRE:
            raise ValueError("Native MCP request too large")
        raw = self.call(wire)
        if not isinstance(raw, bytes) or len(raw) > MAX_WIRE:
            raise ValueError("Native MCP response too large")
        reply = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)
        if (
            not isinstance(reply, dict)
            or set(reply) != {"schema", "request_sha256", "body"}
            or reply["schema"] != SCHEMA
            or reply["request_sha256"] != hashlib.sha256(wire).hexdigest()
        ):
            raise ValueError("Native MCP response binding invalid")
        body = reply["body"]
        if (
            not isinstance(body, dict)
            or set(body) != {"operation", "state", "write", "done"}
            or body["operation"] != ("advance" if advancing else "begin")
            or type(body["done"]) is not bool
            or (not advancing and body["done"])
            or not isinstance(body["write"], str)
        ):
            raise ValueError("Native MCP response invalid")
        state = body["state"]
        if (
            not isinstance(state, dict)
            or set(state) != {"page", "captured_bytes", "captured_sha256"}
            or type(state["captured_bytes"]) is not int
            or state["captured_bytes"] != len(capture)
            or state["captured_sha256"] != hashlib.sha256(capture).hexdigest()
            or not isinstance(state["page"], dict)
        ):
            raise ValueError("Native MCP state invalid")
        out = body["write"].encode("ascii")
        if len(out) > MAX_CAPTURE:
            raise ValueError("Native MCP frame budget invalid")
        # The transport accepts only native-owned passive discovery methods,
        # never a tool call, write, or arbitrary command.
        sent_ids = set(self.sent_ids)
        ping_ids = set(self.ping_ids)
        initialized = self.initialized
        skill_request_id = self.skill_request_id
        skill_reads = dict(self.skill_reads)
        list_cursors = {method: set(cursors) for method, cursors in self.list_cursors.items()}
        for line in out.splitlines():
            message = json.loads(line, object_pairs_hook=unique, parse_constant=reject_constant)
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                raise ValueError("Invalid passive frame")
            if "method" not in message:
                identifier = message.get("id")
                if (
                    set(message) != {"jsonrpc", "id", "result"}
                    or message["result"] != {}
                    or not (
                        (type(identifier) is int and abs(identifier) < 2**53)
                        or (isinstance(identifier, str) and len(identifier) <= 128)
                    )
                    or not advancing
                    or self.protocol == "2026-07-28"
                ):
                    raise ValueError("Unexpected discovery reply")
                key = _ping_state_key(identifier)
                if key in ping_ids or len(ping_ids) >= 8:
                    raise ValueError("Repeated or excessive passive ping reply")
                ping_ids.add(key)
                continue
            method = message["method"]
            if not isinstance(method, str) or method not in ALLOWED_METHODS:
                raise ValueError("Unexpected discovery method")
            if method == "notifications/initialized":
                if (
                    set(message) != {"jsonrpc", "method"}
                    or not advancing
                    or initialized
                    or self.protocol == "2026-07-28"
                ):
                    raise ValueError("Unexpected discovery notification")
                initialized = True
                continue
            identifier = message.get("id")
            if (
                set(message) != {"jsonrpc", "id", "method", "params"}
                or type(identifier) is not int
                or not 1 <= identifier < 2**53
                or identifier in sent_ids
                or not isinstance(message["params"], dict)
            ):
                raise ValueError("Invalid discovery request")
            if advancing:
                if method in ("initialize", "server/discover"):
                    raise ValueError("Unexpected repeated discovery handshake")
            elif identifier != 1 or method != ("server/discover" if self.protocol == "2026-07-28" else "initialize"):
                raise ValueError("Invalid initial discovery handshake")
            self._check_passive_params(method, message["params"])
            self._check_skill_scope(message)
            if method.endswith("/list"):
                if (method == "tasks/list" and self.protocol == "2026-07-28") or (
                    method == "skills/list" and self.protocol != "2026-07-28"
                ):
                    raise ValueError("Unsupported discovery list for protocol")
                cursor = message["params"].get("cursor")
                prior = list_cursors.setdefault(method, set())
                if (
                    len(prior) >= 4
                    or cursor in prior
                    or (not prior and cursor is not None)
                    or (prior and cursor is None)
                ):
                    raise ValueError("Repeated or excessive discovery page")
                prior.add(cursor)
            if method == "skills/get":
                if skill_request_id is not None or self.protocol != "2026-07-28":
                    raise ValueError("Repeated or unsupported skill request")
                skill_request_id = identifier
            elif method == "resources/read":
                uri = message["params"]["uri"]
                if skill_request_id is None or uri in skill_reads.values() or len(skill_reads) >= 8:
                    raise ValueError("Unbound or repeated skill resource request")
                skill_reads[identifier] = uri
            sent_ids.add(identifier)
        if not advancing and sent_ids != {1}:
            raise ValueError("Missing discovery handshake")
        page = state["page"]
        negotiated = page.get("protocol")
        if self.protocol == "2026-07-28":
            if negotiated != self.protocol:
                raise ValueError("Modern discovery protocol changed")
        elif (
            negotiated not in SESSION_VERSIONS
            or (not initialized and negotiated != self.protocol)
            or (self.initialized and self.state is not None and negotiated != self.state["page"]["protocol"])
        ):
            raise ValueError("Legacy discovery protocol changed after initialization")
        native_sent = page.get("sent")
        native_pings = page.get("pings")
        if not isinstance(native_pings, list) or len(native_pings) != len(ping_ids):
            raise ValueError("Unexpected native ping state")
        observed_pings = set()
        for entry in native_pings:
            if not isinstance(entry, dict) or len(entry) != 1:
                raise ValueError("Malformed native ping state")
            kind, value = next(iter(entry.items()))
            if not (
                (kind == "Number" and type(value) is int and abs(value) < 2**53)
                or (kind == "Text" and isinstance(value, str) and len(value) <= 256)
            ):
                raise ValueError("Malformed native ping state")
            observed_pings.add((kind, value))
        if observed_pings != ping_ids:
            raise ValueError("Native ping state disagrees with issued frames")
        skill = page.get("skill")
        if (
            not isinstance(native_sent, list)
            or any(type(identifier) is not int for identifier in native_sent)
            or len(native_sent) != len(sent_ids)
            or set(native_sent) != sent_ids
            or page.get("version") != self.version
            or not isinstance(skill, dict)
            or "uri" not in skill
            or skill["uri"] != self.skill_uri
            or (not advancing and page.get("protocol") != self.protocol)
        ):
            raise ValueError("Native discovery state disagrees with issued frames")
        if (
            "request_id" not in skill
            or skill["request_id"] != skill_request_id
            or (skill_request_id is not None and type(skill["request_id"]) is not int)
            or not isinstance(skill.get("reads"), dict)
        ):
            raise ValueError("Native skill request binding mismatch")
        frontmatter = skill.get("frontmatter")
        previous_frontmatter = None if self.state is None else self.state["page"]["skill"].get("frontmatter")
        if (
            (frontmatter is not None and (not isinstance(frontmatter, str) or len(frontmatter) > MAX_WIRE))
            or (previous_frontmatter is not None and frontmatter != previous_frontmatter)
            or (bool(skill_reads) != (frontmatter is not None))
        ):
            raise ValueError("Native skill metadata binding mismatch")
        native_reads = skill["reads"]
        if set(native_reads) != {str(identifier) for identifier in skill_reads}:
            raise ValueError("Native skill read binding mismatch")
        total_size = 0
        read_claims: dict[int, tuple[str, int]] = {}
        for identifier, uri in skill_reads.items():
            read = native_reads[str(identifier)]
            if (
                not isinstance(read, dict)
                or set(read) != {"uri", "digest", "size"}
                or read["uri"] != uri
                or not isinstance(read["digest"], str)
                or not read["digest"].startswith("sha256:")
                or len(read["digest"]) != 71
                or any(c not in "0123456789abcdefABCDEF" for c in read["digest"][7:])
                or type(read["size"]) is not int
                or read["size"] < 0
            ):
                raise ValueError("Malformed native skill read receipt")
            claim = (read["digest"], read["size"])
            if identifier in self.skill_read_claims and self.skill_read_claims[identifier] != claim:
                raise ValueError("Native skill resource claim changed after issue")
            read_claims[identifier] = claim
            total_size += read["size"]
        if total_size > 65536:
            raise ValueError("Native skill resource budget exceeded")
        self.skill_request_id = skill_request_id
        self.skill_reads = skill_reads
        self.skill_read_claims = read_claims
        self.sent_ids = sent_ids
        self.ping_ids = ping_ids
        self.list_cursors = list_cursors
        self.initialized = initialized
        self.state = state
        self.finished = body["done"]
        return out, self.finished

    def _check_passive_params(self, method, params):
        if method == "initialize":
            expected = {
                "protocolVersion": self.protocol,
                "capabilities": {},
                "clientInfo": {"name": "hol-plugin-scanner", "version": self.version},
            }
            if params != expected:
                raise ValueError("Unexpected initialization parameters")
            return
        allowed = {"_meta"} if self.protocol == "2026-07-28" else set()
        if method.endswith("/list"):
            allowed.add("cursor")
            if "cursor" in params and (not isinstance(params["cursor"], str) or len(params["cursor"]) > 1024):
                raise ValueError("Invalid passive discovery cursor")
        elif method in ("skills/get", "resources/read"):
            allowed.add("uri")
            if not isinstance(params.get("uri"), str):
                raise ValueError("Invalid skill resource parameter")
        if set(params) - allowed:
            raise ValueError("Unexpected passive discovery parameters")
        if self.protocol == "2026-07-28":
            expected = {
                "io.modelcontextprotocol/protocolVersion": self.protocol,
                "io.modelcontextprotocol/clientInfo": {
                    "name": "hol-plugin-scanner",
                    "version": self.version,
                },
                "io.modelcontextprotocol/clientCapabilities": {"extensions": {"io.modelcontextprotocol/skills": {}}},
            }
            if params.get("_meta") != expected:
                raise ValueError("Unbound passive discovery metadata")

    def _check_skill_scope(self, message):
        method = message["method"]
        if method not in ("skills/get", "resources/read"):
            return
        params = message.get("params")
        uri = params.get("uri") if isinstance(params, dict) else None
        selected = _skill_resource_address(self.skill_uri)
        target = _skill_resource_address(uri)
        selected_path = _skill_path(selected) if selected is not None else None
        target_path = _skill_path(target) if target is not None else None
        if (
            selected_path is None
            or selected_path[-1] != "SKILL.md"
            or target_path is None
            or selected is None
            or target is None
            or (target.scheme, target.netloc) != (selected.scheme, selected.netloc)
            or target_path[: len(selected_path) - 1] != selected_path[:-1]
            or len(target_path) < len(selected_path)
            or (method == "skills/get" and uri != self.skill_uri)
        ):
            raise ValueError("Unexpected skill discovery scope")

    def advance(self, capture: bytes):
        if self.finished:
            raise ValueError("Discovery session already finished")
        if not isinstance(capture, bytes):
            raise ValueError("Invalid discovery capture bytes")
        if len(capture) > MAX_CAPTURE:
            self.finished = True
            return b"", True
        if (
            self.state is None
            or len(capture) < self.state["captured_bytes"]
            or hashlib.sha256(capture[: self.state["captured_bytes"]]).hexdigest() != self.state["captured_sha256"]
        ):
            raise ValueError("Discovery capture changed after observation")
        return self._exchange(
            {
                "schema": SCHEMA,
                "operation": "advance",
                "state": self.state,
                "capture_base64": base64.b64encode(capture).decode("ascii"),
            },
            capture,
            True,
        )
