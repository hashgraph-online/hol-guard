"""MCP stdio framing and bounded discovery requests."""

from __future__ import annotations

import hashlib
import json
import math
import re

from .guard.strict_json_pairs import unique_json_object
from .integrations.scanner_subprocess import ScannerProcessResult
from .mcp_skill_integrity import SkillFile, has_skill_manifest
from .mcp_tool_schema import has_tool_schema
from .version import __version__

MCP_PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25")
_DISCOVERY_FIELDS = ("tools", "resources", "prompts")
_SKILLS_EXTENSION = "io.modelcontextprotocol/skills"
_MAX_DISCOVERY_PAGES = 4
_MAX_CURSOR_LENGTH = 1024
_MAX_DISCOVERY_OUTPUT_BYTES = 256 * 1024
_MAX_LEGACY_PING_REPLIES = 8
_MAX_PING_ID_LENGTH = 128
_MAX_SKILL_FILES = 8
_MAX_SKILL_BYTES = 64 * 1024


def _mcp_request(request_id: int, method: str, params: dict[str, object] | None = None) -> dict[str, object]:
    request: dict[str, object] = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        request["params"] = params
    return request


def _mcp_request_metadata(protocol_version: str) -> dict[str, object]:
    client_info = {"name": "hol-plugin-scanner", "version": __version__}
    if protocol_version == MCP_PROTOCOL_VERSIONS[0]:
        return {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": protocol_version,
                "io.modelcontextprotocol/clientInfo": client_info,
                "io.modelcontextprotocol/clientCapabilities": {"extensions": {_SKILLS_EXTENSION: {}}},
            },
        }
    return {}


def _mcp_frame(message: dict[str, object]) -> str:
    return json.dumps(message, separators=(",", ":")) + "\n"


def _mcp_probe_input(protocol_version: str) -> str:
    if protocol_version == MCP_PROTOCOL_VERSIONS[0]:
        return _mcp_frame(_mcp_request(1, "server/discover", _mcp_request_metadata(protocol_version)))
    return _mcp_frame(
        _mcp_request(
            1,
            "initialize",
            {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "hol-plugin-scanner", "version": __version__},
            },
        )
    )


class _DiscoveryValueError(ValueError):
    """A complete value violates the discovery contract."""


def _finite_number(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("MCP stdio output contains a non-finite number")
    return value


def _parse_mcp_messages(stdout: str | bytes) -> list[dict[str, object]]:
    """Parse MCP stdio while honoring Content-Length in bytes, not characters."""

    raw = stdout.encode("utf-8") if isinstance(stdout, str) else stdout
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("MCP stdio output is not valid UTF-8") from exc
    messages: list[dict[str, object]] = []
    decoder = json.JSONDecoder(
        object_pairs_hook=unique_json_object, parse_constant=_finite_number, parse_float=_finite_number
    )
    cursor = 0
    frames_seen = 0
    max_frames = (len(_DISCOVERY_FIELDS) + 3) * 8
    parse_budget = max(1, len(raw) * 2)
    while cursor < len(raw):
        parse_budget -= 1
        if parse_budget < 0:
            raise ValueError("MCP stdio output exceeded the parser work budget")
        while cursor < len(raw) and raw[cursor] in b" \t\r\n":
            cursor += 1
        if cursor >= len(raw):
            break
        frames_seen += 1
        if frames_seen > max_frames:
            raise ValueError("MCP stdio output exceeded the message budget")
        crlf_end = raw.find(b"\r\n\r\n", cursor)
        lf_end = raw.find(b"\n\n", cursor)
        if crlf_end < 0 or (0 <= lf_end < crlf_end):
            header_separator = b"\n\n"
            header_end = lf_end
        else:
            header_separator = b"\r\n\r\n"
            header_end = crlf_end
        if header_end >= 0 and raw[cursor : cursor + 15].lower().startswith(b"content-length:"):
            try:
                header = raw[cursor:header_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("MCP stdio Content-Length header is not ASCII") from exc
            length_match = re.search(r"(?im)^content-length:\s*(\d+)\s*$", header)
            cursor = header_end + len(header_separator)
            if length_match is None:
                raise ValueError("MCP stdio Content-Length header is invalid")
            length = int(length_match.group(1))
            candidate_bytes = raw[cursor : cursor + length]
            if len(candidate_bytes) != length:
                raise ValueError("MCP stdio Content-Length frame is truncated")
            try:
                candidate = candidate_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("MCP stdio Content-Length frame is not valid UTF-8") from exc
            cursor += length
        else:
            try:
                suffix = raw[cursor:].decode("utf-8")
                leading = len(suffix) - len(suffix.lstrip())
                value, next_cursor = decoder.raw_decode(suffix.lstrip())
            except json.JSONDecodeError:
                raise ValueError("MCP stdio output contains a non-JSON message") from None
            except ValueError as exc:
                raise _DiscoveryValueError("Invalid MCP stdio JSON field or number") from exc
            consumed_text = suffix[: leading + next_cursor]
            cursor += len(consumed_text.encode("utf-8"))
            if isinstance(value, dict) and value.get("jsonrpc") == "2.0":
                messages.append(value)
                continue
            raise ValueError("MCP stdio output contains an invalid JSON-RPC message")
        try:
            value = decoder.decode(candidate)
        except json.JSONDecodeError:
            raise ValueError("MCP stdio Content-Length frame is not valid JSON") from None
        except ValueError as exc:
            raise _DiscoveryValueError("Invalid MCP stdio JSON field or number") from exc
        if isinstance(value, dict) and value.get("jsonrpc") == "2.0":
            messages.append(value)
            continue
        raise ValueError("MCP stdio Content-Length frame is not a JSON-RPC message")
    return messages


def _declared_effect(annotations: object) -> str:
    """Hints describe claims only. No hint authorizes a tool call."""
    if not isinstance(annotations, dict):
        return "unknown"
    read = annotations.get("readOnlyHint")
    destructive = annotations.get("destructiveHint")
    if destructive is True:
        return "destructive"
    if any(key in annotations and type(annotations[key]) is not bool for key in ("readOnlyHint", "destructiveHint")):
        return "unknown"
    if read is True:
        return "readOnly"
    if read is False and destructive is False:
        return "write"
    return "unknown"


def _tool_inventory(replies: dict[int, dict[str, object]], requests: list[int]) -> tuple[str, dict[str, int]]:
    """Summarize a validated, complete list across pages without retaining tool text."""
    contracts = []
    counts: dict[str, int] = {}
    for request in requests:
        result = replies[request]["result"]
        assert isinstance(result, dict)
        for tool in result["tools"]:
            effect = _declared_effect(tool.get("annotations"))
            counts[effect] = counts.get(effect, 0) + 1
            contract = {
                key: tool[key]
                for key in ("name", "description", "inputSchema", "outputSchema", "annotations", "execution")
                if key in tool
            }
            encoded = json.dumps(contract, sort_keys=True, separators=(",", ":")).encode("ascii")
            contracts.append(hashlib.sha256(encoded).digest())
    digest = hashlib.sha256(b"mcp-tools.v1\0" + b"".join(sorted(contracts)))
    return digest.hexdigest(), counts


def _mcp_trace_summary(
    messages: list[dict[str, object]],
    skill_requests: set[int],
    first_tools_request: int,
    inventory: tuple[str, dict[str, int]] | None,
) -> str:
    allowed_result_keys = {
        "protocolVersion",
        "supportedVersions",
        "capabilities",
        "tools",
        "resources",
        "prompts",
        "tasks",
        "extensions",
    }
    allowed_capabilities = {"tools", "resources", "prompts", "logging", "completions", "tasks", "extensions"}
    summary: list[dict[str, object]] = []
    for message in messages:
        if "method" in message:
            continue
        entry: dict[str, object] = {}
        if isinstance(message.get("id"), int):
            entry["id"] = message["id"]
        if inventory is not None and entry.get("id") == first_tools_request:
            entry["toolInventory"] = {"sha256": inventory[0], "declaredEffects": inventory[1]}
        error = message.get("error")
        if isinstance(error, dict):
            error_code = error.get("code")
            if isinstance(error_code, int):
                entry["errorCode"] = error_code
        result = message.get("result")
        if isinstance(result, dict):
            entry["resultKeys"] = sorted(str(key) for key in result if str(key) in allowed_result_keys)
            if "resultType" in result:
                entry["resultComplete"] = result["resultType"] == "complete"
            if result.get("nextCursor") is not None:
                entry["hasNextPage"] = True
            for field in ("tools", "resources", "prompts", "tasks", "extensions"):
                value = result.get(field)
                if isinstance(value, list):
                    entry[f"{field}Count"] = len(value)
            skills = result.get("skills")
            if type(message.get("id")) is int and message["id"] in skill_requests and isinstance(skills, list):
                entry["skillsCount"] = len(skills)
            capabilities = result.get("capabilities")
            if isinstance(capabilities, dict):
                entry["capabilities"] = sorted(str(key) for key in capabilities if str(key) in allowed_capabilities)
            protocol = result.get("protocolVersion")
            if isinstance(protocol, str) and protocol in MCP_PROTOCOL_VERSIONS:
                entry["protocolVersion"] = protocol
            supported_versions = result.get("supportedVersions")
            if isinstance(supported_versions, list):
                entry["supportedVersions"] = [
                    version for version in MCP_PROTOCOL_VERSIONS if version in supported_versions
                ]
        summary.append(entry)
    return json.dumps(summary, sort_keys=True, separators=(",", ":"))


def _valid_server_capabilities(capabilities: object, *, modern: bool) -> bool:
    """Check known declarations without closing the map to custom capabilities."""
    if not isinstance(capabilities, dict):
        return False
    for name in (*_DISCOVERY_FIELDS, "logging", "completions"):
        declaration = capabilities.get(name, {})
        if not isinstance(declaration, dict):
            return False
        if name in _DISCOVERY_FIELDS and not isinstance(declaration.get("listChanged", False), bool):
            return False
        if name == "resources" and not isinstance(declaration.get("subscribe", False), bool):
            return False
    maps = ("experimental", "extensions") if modern else ("experimental",)
    for name in maps:
        entries = capabilities.get(name, {})
        if not isinstance(entries, dict) or not all(isinstance(value, dict) for value in entries.values()):
            return False
    if modern:
        return True
    tasks = capabilities.get("tasks", {})
    if not isinstance(tasks, dict) or any(not isinstance(tasks.get(k, {}), dict) for k in ("list", "cancel")):
        return False
    for key in ("requests", "tools", "call"):
        tasks = tasks.get(key, {})
        if not isinstance(tasks, dict):
            return False
    return True


def _valid_legacy_mcp_initialization(result: object) -> bool:
    return (
        isinstance(result, dict)
        and result.get("protocolVersion") == MCP_PROTOCOL_VERSIONS[1]
        and _valid_server_capabilities(result.get("capabilities"), modern=False)
    )


def _valid_modern_mcp_discovery(result: object) -> bool:
    if not isinstance(result, dict):
        return False
    supported_versions = result.get("supportedVersions")
    return (
        result.get("resultType") == "complete"
        and _valid_server_capabilities(result.get("capabilities"), modern=True)
        and isinstance(supported_versions, list)
        and all(isinstance(version, str) for version in supported_versions)
        and MCP_PROTOCOL_VERSIONS[0] in supported_versions
    )


def _advertises_skills(result: dict[str, object] | None) -> bool:
    capabilities = result.get("capabilities") if result else None
    if not isinstance(capabilities, dict) or not isinstance(capabilities.get("resources"), dict):
        return False
    extensions = capabilities.get("extensions")
    skills = extensions.get(_SKILLS_EXTENSION) if isinstance(extensions, dict) else None
    return isinstance(skills, dict) and isinstance(skills.get("directoryRead", False), bool)


def _mcp_responses_by_id(messages: list[dict[str, object]]) -> dict[int, dict[str, object]]:
    responses: dict[int, dict[str, object]] = {}
    for message in messages:
        request_id = message.get("id")
        if "method" not in message and type(request_id) is int:
            # Duplicate replies cannot establish a result for this request.
            responses[request_id] = {} if request_id in responses else message
    return responses


def _complete_list_result(response: dict[str, object], field: str, protocol: str) -> dict[str, object] | None:
    result = response.get("result")
    default_type = "complete" if protocol == MCP_PROTOCOL_VERSIONS[1] else None
    if not isinstance(result, dict) or "error" in response or result.get("resultType", default_type) != "complete":
        return None
    items = result.get(field)
    if not isinstance(items, list):
        return None
    modern = protocol == MCP_PROTOCOL_VERSIONS[0]
    if field == "tools" and not all(has_tool_schema(tool, modern=modern) for tool in items):
        return None
    if field == "skills":
        ttl = result.get("ttlMs")
        if type(ttl) is not int or ttl < 0 or result.get("cacheScope") not in ("public", "private"):
            return None
        if not all(has_skill_manifest(skill) for skill in items):
            return None
    return result


def _lifecycle_result(replies: dict[int, dict[str, object]]) -> dict[str, object] | None:
    response = replies.get(1, {})
    result = response.get("result")
    return result if isinstance(result, dict) and "error" not in response else None


def _mcp_probe_messages(process_result: ScannerProcessResult) -> list[dict[str, object]]:
    output = process_result.stdout_bytes or process_result.stdout.encode()
    if len(output) > _MAX_DISCOVERY_OUTPUT_BYTES:
        raise ValueError("MCP stdio discovery output exceeded the probe limit")
    return _parse_mcp_messages(output)


class _McpDiscoveryPages:
    """Follow advertised list results within the same contained MCP process."""

    def __init__(self, protocol: str, *, skill_uri: str | None = None) -> None:
        self.protocol = protocol
        self.requests = {field: [index] for index, field in enumerate(_DISCOVERY_FIELDS, start=2)}
        self.cursors: dict[str, set[str]] = {field: set() for field in self.requests}
        self.next_id = len(self.requests) + 2
        self.sent_ids = {1}
        self.early_replies: set[int] = set()
        self.legacy_ping_ids: set[int | str] = set()
        self.skill_uri = skill_uri
        self.skill_request_id: int | None = None
        self.skill_reads: dict[int, SkillFile] = {}
        self.skill_frontmatter: dict[str, object] | None = None
        self.skill_status = "unavailable"

    def _issue(self, method: str, params: dict[str, object]) -> str:
        self.sent_ids.add(self.next_id)
        request = _mcp_request(self.next_id, method, {**_mcp_request_metadata(self.protocol), **params})
        self.next_id += 1
        return _mcp_frame(request)

    def _read_skill_manifest(self, replies: dict[int, dict[str, object]]) -> list[str]:
        request_id = self.skill_request_id
        if request_id is None or request_id in self.early_replies:
            return []
        response = replies[request_id]
        result = response.get("result")
        if "error" in response or not isinstance(result, dict) or result.get("resultType") != "complete":
            return []
        ttl = result.get("ttlMs")
        if type(ttl) is not int or ttl < 0 or result.get("cacheScope") not in ("public", "private"):
            return []
        skill = result.get("skill")
        if not isinstance(skill, dict) or skill.get("uri") != self.skill_uri or not has_skill_manifest(skill):
            return []
        resources = skill["resources"]
        if resources == "dynamic":
            self.skill_status = "dynamic"
            return []
        if len(resources) > _MAX_SKILL_FILES or sum(item["size"] for item in resources) > _MAX_SKILL_BYTES:
            self.skill_status = "over-budget"
            return []
        self.skill_frontmatter = skill["frontmatter"]
        requests: list[str] = []
        for resource in resources:
            file = SkillFile(resource["uri"], resource["digest"], resource["size"])
            self.skill_reads[self.next_id] = file
            requests.append(self._issue("resources/read", {"uri": file.uri}))
        return requests

    def skill_integrity(self, replies: dict[int, dict[str, object]]) -> str:
        if not self.skill_reads:
            return self.skill_status
        if self.skill_request_id is None or not replies.get(self.skill_request_id):
            return "mismatch"
        if not all(
            request_id not in self.early_replies
            and file.matches(
                replies.get(request_id, {}), frontmatter=self.skill_frontmatter if file.uri == self.skill_uri else None
            )
            for request_id, file in self.skill_reads.items()
        ):
            return "mismatch"
        return "verified"

    def _legacy_ping_replies(self, messages: list[dict[str, object]]) -> list[str]:
        replies: list[str] = []
        for message in messages:
            if len(self.legacy_ping_ids) >= _MAX_LEGACY_PING_REPLIES:
                break
            if message.get("method") != "ping":
                continue
            identifier = message.get("id")
            valid_id = (type(identifier) is int and abs(identifier) < 2**53) or (
                isinstance(identifier, str) and len(identifier) <= _MAX_PING_ID_LENGTH
            )
            if valid_id and isinstance(identifier, (int, str)) and identifier not in self.legacy_ping_ids:
                self.legacy_ping_ids.add(identifier)
                replies.append(_mcp_frame({"jsonrpc": "2.0", "id": identifier, "result": {}}))
        return replies

    def advance(self, stdout: bytes) -> tuple[bytes, bool]:
        if len(stdout) > _MAX_DISCOVERY_OUTPUT_BYTES:
            return b"", True
        try:
            messages = _parse_mcp_messages(stdout)
        except _DiscoveryValueError:
            return b"", True
        except (ValueError, RecursionError):
            # A read can end in the middle of a frame.
            return b"", False
        replies = _mcp_responses_by_id(messages)
        self.early_replies.update(replies.keys() - self.sent_ids)
        outgoing = self._legacy_ping_replies(messages) if self.protocol == MCP_PROTOCOL_VERSIONS[1] else []
        if 1 not in replies:
            return "".join(outgoing).encode("utf-8"), False
        handshake = _lifecycle_result(replies)
        if self.protocol == MCP_PROTOCOL_VERSIONS[0]:
            if not _valid_modern_mcp_discovery(handshake):
                return b"", True
        elif not _valid_legacy_mcp_initialization(handshake):
            return b"", True
        if len(self.sent_ids) == 1:
            if self.protocol == MCP_PROTOCOL_VERSIONS[1]:
                outgoing.append(_mcp_frame({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            elif _advertises_skills(handshake):
                self.requests["skills"] = [self.next_id]
                self.cursors["skills"] = set()
                self.next_id += 1
            params = _mcp_request_metadata(self.protocol)
            for field, (request_id,) in self.requests.items():
                outgoing.append(_mcp_frame(_mcp_request(request_id, f"{field}/list", params)))
                self.sent_ids.add(request_id)
            if "skills" in self.requests and self.skill_uri is not None:
                self.skill_request_id = self.next_id
                outgoing.append(self._issue("skills/get", {"uri": self.skill_uri}))
            return "".join(outgoing).encode("utf-8"), False
        waiting = False
        for field, chain in self.requests.items():
            if chain[-1] not in replies:
                waiting = True
                continue
            result = (
                None
                if chain[-1] in self.early_replies
                else _complete_list_result(replies[chain[-1]], field, self.protocol)
            )
            token = result.get("nextCursor") if result is not None else None
            if (
                isinstance(token, str)
                and len(token) <= _MAX_CURSOR_LENGTH
                and len(chain) < _MAX_DISCOVERY_PAGES
                and token not in self.cursors[field]
            ):
                params = _mcp_request_metadata(self.protocol)
                params["cursor"] = token
                request = _mcp_request(self.next_id, f"{field}/list", params)
                outgoing.append(_mcp_frame(request))
                self.cursors[field].add(token)
                chain.append(self.next_id)
                self.sent_ids.add(self.next_id)
                self.next_id += 1
                waiting = True
        if self.skill_request_id is not None:
            if self.skill_request_id in replies and not self.skill_reads:
                outgoing.extend(self._read_skill_manifest(replies))
            waiting = waiting or self.skill_request_id not in replies or not self.skill_reads.keys() <= replies.keys()
        return "".join(outgoing).encode("utf-8"), not waiting

    def completed_fields(self, replies: dict[int, dict[str, object]]) -> set[str]:
        completed: set[str] = set()
        for field, chain in self.requests.items():
            if any(request_id in self.early_replies for request_id in chain):
                continue
            results = [_complete_list_result(replies.get(request_id, {}), field, self.protocol) for request_id in chain]
            if field == "skills" and len({result.get("cacheScope") for result in results if result is not None}) > 1:
                continue
            if all(
                result is not None and (result.get("nextCursor") is not None) == (index < len(chain) - 1)
                for index, result in enumerate(results)
            ):
                completed.add(field)
        return completed
