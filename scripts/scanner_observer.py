"""Independent, bounded Linux observations for the operator's disposable probe."""

from __future__ import annotations

import asyncio
import hashlib
import json
from contextlib import asynccontextmanager

# This program runs as a third unprivileged user, before the server starts.
# The server has no inherited descriptors from the observer. Return counters
# and booleans only, even for unexpected names or non-UTF-8 directory entries.
_OBSERVER = """
import ctypes, ipaddress, json, os, select, struct, sys
from pathlib import Path

def require(condition):
    if not condition:
        raise SystemExit(1)

def loopback():
    rows = [line.split(':',1)[1].split() for line in Path('/proc/net/dev').read_text().splitlines()
            if line.partition(':')[0].strip() == 'lo']
    row, = rows
    return int(row[0]), int(row[8])

def tasks():
    group = Path('/sys/fs/cgroup')
    require((group/'pids.current').read_text().strip() == '2')
    peak = group/'pids.peak'
    return int(peak.read_text()) if peak.exists() else None

require(os.getuid() == os.getgid() == 65532)
lib = ctypes.CDLL(None, use_errno=True)
fd = lib.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
require(fd >= 0)
# Access, modify, attributes, writable close, moves, creation, deletion and watch loss.
require(not os.listdir('/tmp'))
watch = lib.inotify_add_watch(fd, b'/tmp', 0x0FCF)
require(watch >= 0)
tasks()
before = loopback()
# Sample only numeric process entries belonging to the isolated server UID.
# Never collect command lines. Short-lived children can escape a sample.
def server_processes():
    result = set()
    for pid in os.listdir('/proc'):
        if pid.isdecimal():
            try:
                if os.stat('/proc/'+pid).st_uid == 65534:
                    result.add(pid)
            except FileNotFoundError:
                pass
    return result

# Read only the isolated network namespace. Retain classes, never endpoints.
tables = [Path('/proc/net')/name for name in ('tcp','udp','tcp6','udp6')]
require(all(table.exists() for table in tables[:2]))
tables = [table for table in tables if table.exists()]
peers = set()
def sample_peers():
    for table in tables:
        with table.open('rb') as stream:
            rows = stream.read(131073)
        require(len(rows) <= 131072)
        for row in rows.splitlines()[1:]:
            fields = row.split()
            if int(fields[7]) != 65534:
                continue
            host, port = fields[2].split(b':')
            require(len(host) == (32 if table.name.endswith('6') else 8))
            packed = b''.join(int(host[i:i+8],16).to_bytes(4,sys.byteorder) for i in range(0,len(host),8))
            address = ipaddress.ip_address(packed)
            if address.is_unspecified and not int(port,16):
                continue
            address = getattr(address,'ipv4_mapped',None) or address
            peers.add('loopback' if address.is_loopback else 'other')

require(not server_processes())
print('ready',flush=True)
seen = set()
while not select.select([sys.stdin],[],[],0.02)[0]:
    seen.update(server_processes())
    sample_peers()
    require(len(seen) <= 2048)
require(sys.stdin.buffer.readline(16) == b'finish\\n')
peak = tasks()
after = loopback()
require(all(a >= b for a,b in zip(after,before)))
events = 0
reads = 0
probe_read = False
extra = False
script_closed = False
created = False
probe_created = False
probe_closed = False
while True:
    try:
        data = os.read(fd,65536)
    except BlockingIOError:
        break
    require(data)
    cursor = 0
    while cursor < len(data):
        wd,mask,cookie,size = struct.unpack_from('iIII', data, cursor)
        cursor += 16
        events += 1
        require(events <= 2048 and wd == watch and not mask & 0xEC00)
        if mask == 0x40000001 and size == 0:
            extra = True
            continue
        require(0 < size <= 256 and cursor+size <= len(data))
        name = data[cursor:cursor+size].split(b'\\0',1)[0]
        cursor += size
        if mask == 1:
            require(script_closed)
            reads += 1
            if name == b'probe.txt':
                probe_read = True
            elif name != b'server.py':
                extra = True
            continue
        if not script_closed:
            require(name == b'server.py')
            if not created:
                require(mask == 0x100)
                created = True
            elif mask == 0x08:
                script_closed = True
            else:
                require(mask == 0x02)
        elif name != b'probe.txt' or probe_closed:
            extra = True
        elif not probe_created and mask == 0x100:
            probe_created = True
        elif probe_created and mask == 0x08:
            probe_closed = True
        elif not probe_created or mask != 0x02:
            extra = True
require(script_closed)
print(json.dumps(dict(scratchEvents=events, unexpectedScratchActivity=extra, probeClosed=probe_closed,
                      loopbackRxBytes=after[0]-before[0], loopbackTxBytes=after[1]-before[1],
                      scratchReadEvents=reads, probeRead=probe_read,
                      sampledLoopbackPeer='loopback' in peers, sampledOtherPeer='other' in peers,
                      peakTasks=peak, sampledProcesses=len(seen))))
"""


def parse_observations(raw: bytes) -> dict:
    values = json.loads(raw)
    limits = {"scratchEvents": (2, 2048), "loopbackRxBytes": (0, 2**64 - 1), "loopbackTxBytes": (0, 2**64 - 1)}
    limits["sampledProcesses"] = (0, 2048)
    limits["scratchReadEvents"] = (0, 2048)
    flags = {"unexpectedScratchActivity", "probeClosed", "probeRead", "sampledLoopbackPeer", "sampledOtherPeer"}
    if not isinstance(values, dict) or values.keys() != set(limits) | flags | {"peakTasks"}:
        raise ValueError("missing observation")
    if not all(isinstance(values[key], bool) for key in flags):
        raise ValueError("invalid activity")
    if values["peakTasks"] is not None:
        limits["peakTasks"] = (3, 16)
    for key, (low, high) in limits.items():
        number = values[key]
        if type(number) is not int or not low <= number <= high:
            raise ValueError("invalid counter")
    if values["scratchReadEvents"] > values["scratchEvents"] - 2:
        raise ValueError("inconsistent scratch activity")
    if values["probeRead"] and not values["scratchReadEvents"]:
        raise ValueError("inconsistent read activity")
    return values


def needs_review(values: dict) -> bool:
    return bool(
        values["unexpectedScratchActivity"]
        or values["loopbackTxBytes"]
        or values["loopbackRxBytes"]
        or values["sampledProcesses"] > 1
        or values["sampledLoopbackPeer"]
        or values["sampledOtherPeer"]
        or values["probeRead"]
    )


@asynccontextmanager
async def observe(container, start, stop, control_reply):
    process = await start("exec", "-i", "--user=65532:65532", container, "/usr/local/bin/python3", "-ISc", _OBSERVER)
    try:
        if await asyncio.wait_for(process.stdout.readline(), 5) != b"ready\n":
            raise RuntimeError("observer unavailable")

        async def finish():
            process.stdin.write(b"finish\n")
            await process.stdin.drain()
            return parse_observations(await control_reply(process))

        yield finish
    finally:
        await stop(process)


_ISOLATION = ('none false true private 0 "" none none', 'none false true private 0 "private" none none')


def matches_isolation(raw: bytes, image: str) -> bool:
    return raw.strip() in {(config + " " + image).encode("ascii") for config in _ISOLATION}


def policy_digest(limits: tuple[str, ...], bootstrap: str) -> str:
    """Bind the exact launch restrictions and observer programs without disclosing paths."""
    policy = {
        "version": "linux-write.v2",
        "limits": limits,
        "isolation": _ISOLATION,
        "bootstrap": bootstrap,
        "observer": _OBSERVER,
        "readback": _READ,
        "permission": "explicit-disposable-write",
    }
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


# Check the applied limits before sending any release bytes. Use a private
# cgroup namespace. Only the idle init process and our check may be present.
CHECK = """
import os, resource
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
require(resource.getrlimit(resource.RLIMIT_CORE) == (0,0))
require(resource.getrlimit(resource.RLIMIT_NOFILE) == (128,128))
fields = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
require(int(fields['CapEff'],16) == 0 and int(fields['NoNewPrivs']) == 1 and int(fields['Seccomp']) == 2)
links = {p.parent.name: int(p.read_text(),16) for p in Path('/sys/class/net').glob('*/flags')}
require('lo' in links and all(name == 'lo' or flags & 1 == 0 for name, flags in links.items()))
require(os.statvfs('/').f_flag & os.ST_RDONLY)
scratch = os.statvfs('/tmp')
require(0 < scratch.f_blocks * scratch.f_frsize <= 16 * 1024 * 1024)
require(all(scratch.f_flag & flag for flag in (os.ST_NOEXEC,os.ST_NODEV,os.ST_NOSUID)))
"""
_READ = (
    CHECK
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


async def readback(session, container, script, docker):
    data = await docker(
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
    if data[:1] != b"1" or len(data) > 65 or not session.observations["probeClosed"]:
        raise RuntimeError("unavailable readback")
    # Copy the measured bytes, never the reply or the expected challenge.
    with (session.root / "probe.txt").open("xb") as stream:
        stream.write(data[1:])
