"""Operator-side isolation for a pinned, single-file Python MCP write check."""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import partial
from pathlib import Path, PurePosixPath

from mcp.types import CallToolResult, InitializeResult

from codex_plugin_scanner.guard.schemas.release_scan import _files, _read
from codex_plugin_scanner.mcp_stdio_protocol import (
    _MAX_CURSOR_LENGTH,
    _MAX_DISCOVERY_PAGES,
    _complete_list_result,
    _parse_mcp_messages,
    _tool_inventory,
)
from codex_plugin_scanner.mcp_tool_schema import valid_tool_schemas
from codex_plugin_scanner.release_binding import compare_release_write
from codex_plugin_scanner.release_measurement import ReleaseSource

# The operator supplies an audited Linux image ID. No host paths, package
# installation, Docker socket or environment are passed to the container.
_DAEMON: ContextVar[str | None] = ContextVar("disposable_daemon", default=None)
_LIMITS = (
    "--pull=never",
    "--cgroupns=private",
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--pids-limit=16",
    "--cpus=1",
    "--memory=256m",
    "--memory-swap=256m",
    "--user=65533:65533",
    "--ipc=none",
    "--ulimit=nofile=128:128",
    "--ulimit=core=0:0",
    "--log-driver=none",
    "--no-healthcheck",
    "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
    "--entrypoint=/usr/local/bin/python3",
)

# Check the applied limits before sending any release bytes. Use a private
# cgroup namespace. Only the idle init process and our check may be present.
_CHECK = """
import os
from pathlib import Path
def require(ok):
    if not ok:
        raise SystemExit(1)
def stat(name):
    return (Path('/sys/fs/cgroup') / name).read_text().strip()
require(stat('pids.current') == '2' and stat('pids.max') == '16')
require(stat('memory.max') == '268435456' and stat('memory.swap.max') == '0')
require(all(int(line.split()[1]) == 0 for line in stat('memory.events').splitlines() if line.startswith('oom')))
require(stat('pids.events').splitlines()[0] == 'max 0')
quota, period = stat('cpu.max').split()
require(int(quota) == int(period))
require(os.getuid() == 65534 and os.getgid() == 65534)
fields = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
require(int(fields['CapEff'],16) == 0 and int(fields['NoNewPrivs']) == 1 and int(fields['Seccomp']) == 2)
links = {p.parent.name: int(p.read_text(),16) for p in Path('/sys/class/net').glob('*/flags')}
require('lo' in links and all(name == 'lo' or flags & 1 == 0 for name, flags in links.items()))
require(os.statvfs('/').f_flag & os.ST_RDONLY)
scratch = os.statvfs('/tmp')
require(0 < scratch.f_blocks * scratch.f_frsize <= 16 * 1024 * 1024)
require(all(scratch.f_flag & flag for flag in (os.ST_NOEXEC,os.ST_NODEV,os.ST_NOSUID)))
"""
_BOOT = """
import base64, os, sys
os.chdir('/tmp')
with open('server.py', 'xb') as f:
    f.write(base64.b64decode(sys.stdin.buffer.readline(400000).strip(), validate=True))
print('ready', flush=True)
os.execve('/usr/local/bin/python3', ['python','-I','server.py'], {'HOME':'/tmp','PATH':'/usr/bin','LANG':'C.UTF-8'})
"""
_READ = (
    _CHECK
    + """
import hashlib, stat, sys
os.chdir('/tmp')
names = set(os.listdir())
require(names in ({'server.py'}, {'server.py','probe.txt'}))
def regular(name, limit):
    info = os.lstat(name)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit)
    return Path(name).read_bytes()
require(hashlib.sha256(regular('server.py',262144)).hexdigest() == sys.argv[1])
if 'probe.txt' in names:
    sys.stdout.buffer.write(b'1'+regular('probe.txt',64))
else:
    sys.stdout.buffer.write(b'0')
"""
)


def _entrypoint(source: ReleaseSource, manifest: str) -> bytes:
    files = dict(source.files)
    servers = json.loads(files[manifest])["mcpServers"]
    (server,) = servers.values()
    # Do not attest to a different invocation by silently dropping launch settings.
    if set(server) - {"command", "args", "tools", "write"}:
        raise ValueError("unsupported disposable settings")
    if server["command"] != "python" or server["args"] != ["-I", "server.py"]:
        raise ValueError("unsupported disposable command")
    script = files[str(PurePosixPath(manifest).with_name("server.py"))].encode()
    if not 0 < len(script) <= 262144:
        raise ValueError("unsupported entrypoint size")
    return script


async def _start(*args: str):
    env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"]}
    daemon = _DAEMON.get()
    if daemon is not None:
        env["DOCKER_HOST"] = daemon
    elif args[:2] != ("context", "inspect"):
        raise RuntimeError("local daemon required")
    return await asyncio.create_subprocess_exec(
        "docker",
        *args,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE if args[:2] == ("exec", "-i") else asyncio.subprocess.DEVNULL,
        limit=65536,
        env=env,
    )


async def _stop(process):
    if process.returncode is None:
        process.kill()
        await asyncio.wait_for(process.communicate(), 2)


async def _control_reply(process) -> bytes:
    process.stdin.close()
    data = bytearray()
    while chunk := await process.stdout.read(8192):
        if len(data) + len(chunk) > 65536:
            raise RuntimeError("disposable control output limit")
        data.extend(chunk)
    if await process.wait():
        raise RuntimeError("disposable worker unavailable")
    return bytes(data)


async def _docker(*args: str) -> bytes:
    process = await _start(*args)
    try:
        return await asyncio.wait_for(_control_reply(process), 5)
    finally:
        await _stop(process)


def _reply(line: bytes, expected: str) -> dict[str, object]:
    (message,) = _parse_mcp_messages(line)
    if (
        not line.endswith(b"\n")
        or set(message) != {"jsonrpc", "id", "result"}
        or (message["jsonrpc"] != "2.0" or message["id"] != expected or not isinstance(message["result"], dict))
    ):
        raise ValueError("unexpected response")
    return message["result"]


def _frame(method: str, params: dict[str, object], request: str | None = None) -> bytes:
    message = {"jsonrpc": "2.0", "method": method, "params": params}
    if request:
        message["id"] = request
    return json.dumps(message).encode() + b"\n"


async def _count_diagnostics(process) -> int:
    total = 0
    while chunk := await process.stderr.read(8192):
        total += len(chunk)
        if total > 65536:
            if process.returncode is None:
                process.kill()
            raise RuntimeError("diagnostic output limit")
    return total


def _supports_challenge(tool: dict) -> bool:
    # Accept a narrow contract without evaluating guest patterns or fetching references.
    schema = tool["inputSchema"]
    properties = schema.get("properties")
    fields = {"path", "content"}
    return (
        tool.get("execution", {}).get("taskSupport", "forbidden") in ("optional", "forbidden")
        and not tool.get("annotations", {}).get("readOnlyHint")
        and not schema.keys() - {"type", "title", "description", "properties", "required", "additionalProperties"}
        and isinstance(properties, dict)
        and fields.issubset(properties)
        and set(schema.get("required", [])) <= fields
        and all(
            isinstance(properties[key], dict)
            and properties[key].get("type") == "string"
            and not properties[key].keys() - {"type", "title", "description"}
            for key in fields
        )
    )


def _compare_tools(names: set[str], declared: object) -> str:
    if (
        not isinstance(declared, list)
        or not all(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name) for name in declared)
        or len(set(declared)) != len(declared)
    ):
        return "unknown"
    return "matched" if names == set(declared) else "changed"


class _Session:
    def __init__(self, process, root: Path):
        self.process = process
        self.root = root
        self.called = False
        self.tools: set[str] = set()
        self.inventory = ""
        self.stdout_bytes = 0
        self.diagnostics = asyncio.create_task(_count_diagnostics(process))

    async def _receive(self, request: str):
        line = await self.process.stdout.readline()
        self.stdout_bytes += len(line)
        if self.stdout_bytes > 65536:
            raise RuntimeError("protocol output limit")
        return _reply(line, request)

    async def initialize(self, script: bytes):
        request = secrets.token_hex(16)
        self.process.stdin.write(base64.b64encode(script) + b"\n")
        await self.process.stdin.drain()
        if await self.process.stdout.readline() != b"ready\n":
            raise RuntimeError("missing startup acknowledgement")
        self.process.stdin.write(
            _frame(
                "initialize",
                {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "disposable-probe", "version": "1"},
                },
                request,
            )
        )
        await self.process.stdin.drain()
        result = InitializeResult.model_validate(await self._receive(request), strict=True)
        if result.protocolVersion != "2025-11-25" or result.capabilities.tools is None:
            raise ValueError("unsupported MCP session")
        self.process.stdin.write(_frame("notifications/initialized", {}))
        await self.process.stdin.drain()

    async def discover(self) -> str:
        pages: dict[int, dict[str, object]] = {}
        tools = {}
        cursors: set[str] = set()
        params: dict[str, object] = {}
        for page in range(_MAX_DISCOVERY_PAGES):
            request = secrets.token_hex(16)
            self.process.stdin.write(_frame("tools/list", params, request))
            await self.process.stdin.drain()
            response: dict[str, object] = {"result": await self._receive(request)}
            result = _complete_list_result(response, "tools", "2025-11-25")
            if result is None:
                raise ValueError("invalid tool list")
            pages[page] = response
            items = result["tools"]
            if not isinstance(items, list):
                raise ValueError("invalid tool list")
            for tool in items:
                name = tool["name"]
                if name in tools or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
                    raise ValueError("ambiguous tool name")
                tools[name] = tool
            cursor = result.get("nextCursor")
            if cursor is None:
                break
            if not isinstance(cursor, str) or len(cursor) > _MAX_CURSOR_LENGTH or cursor in cursors:
                raise ValueError("invalid pagination")
            cursors.add(cursor)
            params = {"cursor": cursor}
        else:
            raise ValueError("incomplete tool list")
        if "write_file" not in tools or not valid_tool_schemas(list(tools.values())):
            raise ValueError("missing tool or invalid schemas")
        if not _supports_challenge(tools["write_file"]):
            raise ValueError("unsupported write contract")
        digest, _ = _tool_inventory(pages, list(pages))
        self.tools = set(tools)
        return digest

    async def call_tool(self, name: str, arguments: dict[str, object]) -> CallToolResult:
        if self.called or name != "write_file" or name not in self.tools:
            raise ValueError("unexpected tool")
        if arguments.get("path") != str(self.root / "probe.txt"):
            raise ValueError("unexpected probe")
        content = arguments.get("content")
        if (
            set(arguments) != {"path", "content"}
            or not isinstance(content, str)
            or not re.fullmatch("[0-9a-f]{64}", content)
        ):
            raise ValueError("expected a disposable challenge")
        self.called = True
        request = secrets.token_hex(16)
        self.process.stdin.write(
            _frame(
                "tools/call",
                {
                    "name": name,
                    "arguments": {**arguments, "path": "/tmp/probe.txt"},
                },
                request,
            )
        )
        await self.process.stdin.drain()
        reply = await self._receive(request)
        return CallToolResult.model_validate(reply, strict=True)

    async def close(self):
        self.process.stdin.close()
        if not self.called or await self.process.stdout.read(1) or await self.process.wait():
            raise RuntimeError("incomplete shutdown")
        await self.diagnostics


async def _finish(session, container, script):
    await session.close()
    data = await _docker(
        "exec",
        "--user=65534:65534",
        container,
        "/usr/local/bin/python3",
        "-ISc",
        _READ,
        hashlib.sha256(script).hexdigest(),
    )
    if data == b"0":
        return
    if data[:1] != b"1" or len(data) > 65:
        raise RuntimeError("unavailable readback")
    # Copy the measured bytes, never the reply or the expected challenge.
    with (session.root / "probe.txt").open("xb") as stream:
        stream.write(data[1:])


async def _remove_probe(container: str) -> None:
    # After a create timeout the daemon can finish reserving the name *after*
    # the first removal. Retry cleanup only, never start a late container.
    delays = (0, 1, 2, 4, 8, 8, 8) if container.startswith("guard-probe-") else (0,)
    for delay in delays:
        if delay:
            await asyncio.sleep(delay)
        try:
            removed = await _docker("rm", "--force", container)
            # Docker can exit successfully for an absent name with --force.
            if removed.strip() == container.encode("ascii"):
                return
        except (RuntimeError, asyncio.TimeoutError):
            continue
    raise RuntimeError("disposable cleanup unavailable")


@dataclass
class ProbeDiagnostics:
    stage: str = "source"
    process: dict[str, int] | None = None
    discovery: dict[str, object] | None = None


@asynccontextmanager
async def isolated_write_session(
    source: ReleaseSource, manifest: str, root: Path, *, image: str, diagnostics: ProbeDiagnostics | None = None
):
    """Use only as the trusted host callback to compare_release_write. No dry-run support."""
    status = diagnostics if diagnostics is not None else ProbeDiagnostics()
    status.process = None
    status.discovery = None
    status.stage = "launch-settings"
    if not re.fullmatch("sha256:[0-9a-f]{64}", image):
        raise ValueError("require an immutable local image")
    script = _entrypoint(source, manifest)
    # A local CLI can point to a remote daemon. Keep every operation,
    # including cleanup, on the same local endpoint for this session.
    status.stage = "context"
    endpoint = await _docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    daemon = endpoint.decode().rstrip("\r\n")
    if not re.fullmatch(r"unix:///[A-Za-z0-9._/ -]+", daemon):
        raise ValueError("local Docker socket required")
    previous_context = _DAEMON.set(daemon)
    try:
        async with _run_container(script, root, image, status) as session:
            yield session
        status.stage = "comparison"
        (server,) = json.loads(dict(source.files)[manifest])["mcpServers"].values()
        status.discovery = {
            "toolCount": len(session.tools),
            "inventorySha256": session.inventory,
            "declarations": _compare_tools(session.tools, server.get("tools")),
        }
        status.process = {
            "stdoutBytes": session.stdout_bytes,
            "stderrBytes": session.diagnostics.result(),
            "exitCode": session.process.returncode,
        }
    finally:
        _DAEMON.reset(previous_context)


@asynccontextmanager
async def _run_container(script: bytes, root: Path, image: str, status: ProbeDiagnostics):
    status.stage = "image"
    # Docker can omit the Volumes key entirely on images without mounts.
    metadata = await _docker("image", "inspect", "--format", '{{.Os}} {{json (index .Config "Volumes")}}', image)
    if metadata.strip() != b"linux null":
        raise ValueError("require a Linux image without volumes")
    # Creation can time out after the daemon reserves the name but before we get an ID.
    container = "guard-probe-" + secrets.token_hex(24)
    try:
        status.stage = "create"
        result = await _docker(
            "create", "--name", container, "--rm", *_LIMITS, image, "-ISc", "import time;time.sleep(30)"
        )
        identifier = result.decode().strip()
        if not re.fullmatch("[0-9a-f]{64}", identifier):
            raise RuntimeError("invalid container")
        container = identifier
        # Check the effective configuration before starting even the idle process.
        # The scratch tmpfs is configured separately from persistent mounts.
        status.stage = "isolation"
        isolation = await _docker(
            "container",
            "inspect",
            "--format",
            "{{.HostConfig.NetworkMode}} {{.HostConfig.Privileged}} {{.HostConfig.ReadonlyRootfs}} "
            "{{.HostConfig.CgroupnsMode}} {{len .Mounts}}",
            container,
        )
        if isolation.strip() != b"none false true private 0":
            raise RuntimeError("disposable isolation unavailable")
        status.stage = "start"
        await _docker("start", container)
        status.stage = "preflight"
        await _docker("exec", "--user=65534:65534", container, "/usr/local/bin/python3", "-ISc", _CHECK)
        status.stage = "initialize"
        process = await _start("exec", "-i", "--user=65534:65534", container, "/usr/local/bin/python3", "-ISc", _BOOT)
        try:
            session = _Session(process, root)
            try:
                await asyncio.wait_for(session.initialize(script), 5)
                status.stage = "discovery"
                session.inventory = await asyncio.wait_for(session.discover(), 5)
                status.stage = "call"
                yield session
                status.stage = "readback"
                await asyncio.wait_for(_finish(session, container, script), 5)
            finally:
                session.diagnostics.cancel()
                await asyncio.gather(session.diagnostics, return_exceptions=True)
        finally:
            await _stop(process)
    finally:
        try:
            await asyncio.wait_for(_remove_probe(container), 40)
        except Exception:
            status.stage = "cleanup"
            raise


def _snapshot(root: Path, commit: Path) -> ReleaseSource:
    return ReleaseSource(_read(str(commit), 65536), _files(root))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--scan", type=Path, required=True)
    parser.add_argument("--launch", type=Path, required=True)
    parser.add_argument("--commit-body", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--allow-disposable-write", action="store_true", required=True)
    args = parser.parse_args(argv)
    diagnostics = ProbeDiagnostics()
    try:
        if args.scan.samefile(args.launch):
            raise ValueError("separate snapshots required")
        outcome, comparison = asyncio.run(
            compare_release_write(
                revision=args.revision,
                manifest=args.manifest,
                read_scan_source=partial(_snapshot, args.scan, args.commit_body),
                read_launch_source=partial(_snapshot, args.launch, args.commit_body),
                open_isolated_session=partial(isolated_write_session, image=args.image, diagnostics=diagnostics),
                allow_disposable_write=args.allow_disposable_write,
            )
        )
    except Exception:
        outcome, comparison = "unavailable", None
    report: dict[str, object] = {"outcome": outcome, "comparison": comparison}
    if outcome == "unavailable":
        report["unavailableAt"] = diagnostics.stage
    elif diagnostics.process is not None:
        report["process"] = diagnostics.process
        report["discovery"] = diagnostics.discovery
    print(json.dumps(report, sort_keys=True))
    if outcome in {"false-success", "tool-error", "unexpected-write"}:
        return 1
    if outcome != "verified" or not comparison:
        return 2
    if comparison.get("status") == "review" or (diagnostics.discovery or {}).get("declarations") == "changed":
        return 1
    if (diagnostics.discovery or {}).get("declarations") != "matched":
        return 2
    effects = comparison.get("effects")
    if not isinstance(effects, dict) or effects.get("calls") != "matched" or effects.get("writes") != "matched":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
