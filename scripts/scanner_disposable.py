"""Operator-side isolation for a pinned, single-file Python MCP write check."""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import importlib.util
import json
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import partial
from pathlib import Path, PurePosixPath

from mcp.types import CallToolResult, InitializeResult

from codex_plugin_scanner.guard.schemas.release_scan import _files, _source
from codex_plugin_scanner.native_mcp_discovery_transport import PinnedDiscoveryTransport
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

_BOOT = """
import base64, os, sys
os.chdir('/tmp')
with open('server.py', 'xb') as f:
    f.write(base64.b64decode(sys.stdin.buffer.readline(400000).strip(), validate=True))
print('ready', flush=True)
python = '/usr/local/bin/python3'
os.execve(python, [python,'-I','server.py'], {'HOME':'/tmp','PATH':'/usr/bin','LANG':'C.UTF-8'})
"""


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


def _load_sibling(name):
    # Isolated mode excludes the script directory. Load only this trusted
    # sibling without adding any search paths for later imports.
    path = Path(__file__).resolve().with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError("probe module unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_discovery = _load_sibling("scanner_discovery")
_observer = _load_sibling("scanner_observer")


class _Session:
    def __init__(self, process, root: Path, transport: PinnedDiscoveryTransport):
        self.process = process
        self.root = root
        self.transport = transport
        self.deadline = time.monotonic() + 5
        self.called = False
        self.tools: set[str] = set()
        self.inventory = ""
        self.stdout_bytes = 0
        self.diagnostics = asyncio.create_task(_count_diagnostics(process))

    async def _capture(self, request: str):
        line = await self.process.stdout.readline()
        self.stdout_bytes += len(line)
        if self.stdout_bytes > 65536:
            raise RuntimeError("protocol output limit")
        return _discovery.capture(line, request)

    async def _receive(self, request: str):
        raw = await self._capture(request)
        return await asyncio.to_thread(_discovery.reply, self.transport, self.deadline, raw)

    async def initialize(self, script: bytes):
        self.deadline = time.monotonic() + 5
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

    async def _list_page(self, params: dict[str, object]) -> tuple[dict, dict[str, str]]:
        request = secrets.token_hex(16)
        self.process.stdin.write(_frame("tools/list", params, request))
        await self.process.stdin.drain()
        raw = await self._capture(request)
        result = await asyncio.to_thread(_discovery.reply, self.transport, self.deadline, raw, list_page=True)
        return result, raw

    async def discover(self) -> str:
        self.deadline = time.monotonic() + 5
        self.tools, digest = await _discovery.discover(self._list_page, self.transport, self.deadline)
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
        self.deadline = time.monotonic() + 5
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
    observations: dict | None = None


@asynccontextmanager
async def isolated_write_session(
    source: ReleaseSource,
    manifest: str,
    root: Path,
    *,
    image: str,
    diagnostics: ProbeDiagnostics | None = None,
):
    """Use only as the trusted host callback to compare_release_write. No dry-run support."""
    status = diagnostics if diagnostics is not None else ProbeDiagnostics()
    status.process = None
    status.observations = None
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
            "declarations": _discovery.compare_tools(session.tools, server.get("tools")),
        }
        status.observations = session.observations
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
    metadata = await _docker(
        "image",
        "inspect",
        "--format",
        '{{.Os}} {{json (index .Config "Volumes")}}',
        image,
    )
    if metadata.strip() != b"linux null":
        raise ValueError("require a Linux image without volumes")
    # Creation can time out after the daemon reserves the name but before we get an ID.
    container = "guard-probe-" + secrets.token_hex(24)
    try:
        status.stage = "create"
        result = await _docker(
            "create",
            "--name",
            container,
            "--rm",
            *_LIMITS,
            image,
            "-ISc",
            "import time;time.sleep(30)",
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
            "{{.HostConfig.CgroupnsMode}} {{len .Mounts}} {{json .HostConfig.PidMode}} "
            "{{.HostConfig.IpcMode}} {{.HostConfig.LogConfig.Type}} {{.Image}}",
            container,
        )
        if not _observer.matches_isolation(isolation, image):
            raise RuntimeError("disposable isolation unavailable")
        status.stage = "start"
        await _docker("start", container)
        status.stage = "preflight"
        await _docker(
            "exec",
            "--user=65534:65534",
            container,
            "/usr/local/bin/python3",
            "-ISc",
            _observer.CHECK,
        )
        status.stage = "validator"
        transport = await asyncio.to_thread(_discovery.check_validator)
        status.stage = "observer"
        async with _observer.observe(container, _start, _stop, _control_reply) as finish:
            status.stage = "initialize"
            process = await _start(
                "exec",
                "-i",
                "--user=65534:65534",
                container,
                "/usr/local/bin/python3",
                "-ISc",
                _BOOT,
            )
            try:
                session = _Session(process, root, transport)
                try:
                    await asyncio.wait_for(session.initialize(script), 5)
                    status.stage = "discovery"
                    session.inventory = await asyncio.wait_for(session.discover(), 5)
                    status.stage = "call"
                    yield session
                    status.stage = "shutdown"
                    await asyncio.wait_for(session.close(), 5)
                    status.stage = "observer"
                    session.observations = await asyncio.wait_for(finish(), 5)
                    status.stage = "readback"
                    await asyncio.wait_for(_observer.readback(session, container, script, _docker), 5)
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
    return _source(commit, _files(root))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--scan", type=Path, required=True)
    parser.add_argument("--launch", type=Path, required=True)
    parser.add_argument("--commit-body", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--allow-disposable-write", action="store_true", required=True)
    code, report = _run_probe(parser.parse_args(argv))
    print(json.dumps(report, sort_keys=True))
    return code


def _run_probe(args: argparse.Namespace) -> tuple[int, dict[str, object]]:
    diagnostics = ProbeDiagnostics()
    receipts: list[bytes] = []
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
                record_observation=receipts.append,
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
        report["observations"] = diagnostics.observations
        if len(receipts) == 1:
            report["writeObservation"] = json.loads(receipts[0])
            report["probe"] = {
                "version": "linux-write.v2",
                "image": args.image,
                "protocol": "2025-11-25",
                "policySha256": _observer.policy_digest(_LIMITS, _BOOT),
            }
            canonical = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("ascii")
            report["evidenceSha256"] = hashlib.sha256(canonical).hexdigest()
    return _exit_code(outcome, comparison, diagnostics, receipts), report


def _exit_code(outcome, comparison, diagnostics, receipts):
    if outcome in {"false-success", "tool-error", "unexpected-write"}:
        return 1
    if outcome != "verified" or not comparison or diagnostics.observations is None:
        return 2
    if _observer.needs_review(diagnostics.observations):
        return 1
    if comparison.get("status") == "review" or (diagnostics.discovery or {}).get("declarations") == "changed":
        return 1
    if len(receipts) != 1 or (diagnostics.discovery or {}).get("declarations") != "matched":
        return 2
    effects = comparison.get("effects")
    if not isinstance(effects, dict) or effects.get("calls") != "matched" or effects.get("writes") != "matched":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
