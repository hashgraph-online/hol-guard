# Did write_file save the expected bytes?

Use this Python check in a trusted local test of a filesystem MCP server.
It sends one real `write_file` request. The scanner creates an empty temporary
directory and gives your fixture its path. Your fixture must restrict the server
to that directory and stop the server before it exits. A temporary directory
alone provides no isolation. Never point this check at a production session.

In your async test, supply a factory that takes the directory as a `Path` and
returns an async context manager yielding an initialized MCP `ClientSession`.
Set startup and shutdown limits in your fixture. The tool call has a five-second
timeout and the check never retries it.

```python
from codex_plugin_scanner.mcp_write_verification import verify_disposable_write


async def test_persists_file(local_session_factory):
    outcome = await verify_disposable_write(
        local_session_factory,
        allow_disposable_write=True,
    )
    assert outcome == "verified", outcome
```

See the [working in-memory MCP test](../../tests/test_mcp_write_verification.py)
for a server and session fixture. Run it with
`python -m pytest tests/test_mcp_write_verification.py` in the test environment.

| Outcome | What the check observed |
| --- | --- |
| `verified` | The tool reported success and the file contained exactly the random challenge after shutdown. |
| `unexpected-write` | The requested bytes persisted, but another entry appeared in the disposable directory at reply or shutdown. |
| `false-success` | The tool reported success but the file was missing or the bytes differed. |
| `tool-error` | The tool returned an error. A partial write is possible. |
| `unavailable` | The check could not establish the result. Examples include a timeout, a link, or a system without safe directory cleanup. |

The check requires POSIX directory descriptors. It returns only the outcome.
Your session and server may log payloads independently. Keep their logs private.
The result describes one test write. It grants no permission, changes no trust
score and does not establish durability after a machine crash. Ordinary scans
and `verify --behavior` never run this test.

When using `compare_disposable_write`, Guard checks release identity and
freshness before opening the session and again after shutdown. If the first
check fails, Guard leaves the session closed. If the second check fails, the
server may already have written the file. Guard returns the probe outcome
even when it cannot compare that outcome with the release declarations.
The caller must ensure the fixture launches the measured bytes.

## Check a server's dry-run promise

For a trusted fixture whose `write_file` tool accepts a boolean `dry_run`, use
the same isolated session factory. The server might ignore the flag, so you
must still permit a disposable write. The check never retries without the flag.

```python
outcome = await verify_disposable_write(
    local_session_factory,
    allow_disposable_write=True,
    dry_run=True,
)
assert outcome == "observed-no-op", outcome
```

`observed-no-op` means the call succeeded and the initially empty directory
was still empty with unchanged modification and status timestamps at reply
and shutdown. `unexpected-write` means a directory entry or timestamp changed,
even if the reply was lost, the tool timed out or shutdown failed. A timestamp change alone warrants review.
Short-lived changes can escape detection on coarse clocks. This check cannot
observe network activity or changes outside the directory. It never classifies
other calls as safe based on the tool name, annotations or this result.

## Compare the write with one scanned package

### Check a pinned Git release

Use this check when a trusted test host can read the exact source at
scan time and again at launch. Pin the full commit ID independently of both
reads. Each reader returns a `ReleaseSource` with the raw UTF-8 Git commit
body and an immutable tuple of `(relative_path, text)` pairs for the entire
tree. Include hidden files and preserve line endings. The native runtime
rebuilds the Git blobs and trees and checks both commit IDs. It also compares
the SHA-256 of the framed text with the measurement made by the host.

```python
from codex_plugin_scanner.release_binding import compare_release_write

outcome, comparison = await compare_release_write(
    revision=pinned_commit,
    manifest="server/server.json",
    read_scan_source=read_reviewed_source,
    read_launch_source=read_isolated_source,
    open_isolated_session=open_fixture,
    allow_disposable_write=True,
)
```

The host can set `runtime_max_age_hours=2` to expire the observation two
hours after the initial measurement. The default is 24 hours. Only whole
hours from 1 through 24 are accepted. The probe checks the deadline again
after shutdown. A write at or beyond the cutoff cannot produce a receipt.
Check that the receiver accepts shorter windows before changing the default.

The trusted `open_fixture(source, manifest, work)` factory receives the
checked launch snapshot, the selected manifest path and a fresh directory.
Use an isolated runner with a fixed test command and only the checked bytes.
The comparison does not execute the manifest command, attest to the runner,
check the interpreter or installed dependencies, or authorize a release.

The first version supports complete non-executable Git text trees with up
to 2,048 regular files, portable ASCII paths and a 4 MiB encoded request.
It rejects partial trees, submodules, links, binary content containing NUL
bytes, executable modes and ambiguous paths. It reads one stdio declaration
under `mcpServers` with a command and optional arguments, tool list and
boolean `write`. Omitting `write` gives `writes: unknown` even when a declared
tool matches and the overall status is `compared`. The probe stops before
launch if the manifest produces 512 or more capability labels.
An explicit `false` and a confirmed write trigger review. A second server or
an unsupported field prevents the probe. Missing native support, a changed
file or a mismatched revision returns `unavailable` before a session opens.

### Run one disposable Python server

Use a trusted checkout of this repository and a matching installed scanner
with the native release checks and MCP dependencies. Run this command on a
dedicated test host with a trusted local Docker daemon. Never run a copy of
the checker from the server under test. Keep access to Docker away from the
server, and supply the image and commit pins independently of its manifest.

Keep `scanner_disposable.py`, `scanner_discovery.py` and `scanner_observer.py`
together in the trusted scripts directory outside both snapshots. The host needs two
separate, complete snapshots with the same Git contents
and the raw commit body outside both directories. Use the same text and path
restrictions as the release scan. The check supports one server with
`"command": "python"` and `"args": ["-I", "server.py"]`. Only that sibling
script enters the container. Only the command, arguments and optional
`tools` and `write` declarations are supported. Other settings, such as
`env` or `cwd`, leave the check unavailable because the runner cannot
reproduce that launch. No dependencies are installed. Use a reviewed
Linux image with Python at `/usr/local/bin/python3`, no embedded credentials
and no volumes. Supply its full local image ID. The runner never pulls an image.
The runner passes the absolute interpreter path as the first argument so
servers can launch helpers with `sys.executable` even with `PATH=/usr/bin`.
The launch policy digest covers this bootstrap code. Review and regenerate
the expected policy digest independently before accepting receipts from an
updated launcher. Never copy the expected digest from a submitted receipt.

The active Docker context must use a local Unix socket. The runner keeps that
endpoint through cleanup and requests a private cgroup namespace. It accepts
Linux images that omit the volume field and rejects declared image volumes.
Before starting the container it checks that Docker applied the network,
privilege, read-only root and cgroup settings and attached no persistent mounts.

```sh
python -I scripts/scanner_disposable.py \
  --scan "$SCAN_COPY" --launch "$LAUNCH_COPY" --commit-body "$COMMIT_BODY" \
  --revision "$REVISION" --manifest server/server.json --image "$IMAGE_ID" \
  --allow-disposable-write
```

The probe negotiates MCP 2025-11-25 over newline-delimited stdio and accepts
one correlated reply per request. Before sending a challenge, it follows
up to four pages of `tools/list` within five seconds. Missing or duplicate
tools, incomplete pagination and invalid schemas stop the check at discovery.
The runner supports a direct `write_file` with plain string `path` and
`content` properties, no other required fields and no read-only hint.
It skips contracts that require evaluating patterns or following references.

After cleanup, `discovery` reports the tool count, the order-independent
`mcp-tools.v1` inventory digest and whether the names matched the manifest.
An extra or missing advertised tool warrants review even when the write
succeeds. Advertising a tool provides no evidence that it ran. Tool names,
descriptions, schemas and pagination cursors stay out of the local report.

All replies together may use up to
65,536 bytes including line endings. The separate diagnostic stream has
the same limit. After successful shutdown, readback and cleanup, the
local command reports `process.stdoutBytes` for the replies,
`process.stderrBytes` for diagnostics from the execution command and
`process.exitCode`. These counts exclude the startup acknowledgment.
No stream contents enter the report. Overflow or abnormal exit makes
the check unavailable and prevents a write observation. The local
`unavailableAt` field identifies the last stage reached without exposing
exception text or attributing a host failure to the server.
It calls only `write_file` with a random
challenge in a private temporary filesystem. After the server exits, a
separate process checks for surviving tasks, unexpected entries and changes
to the script. It reads at most 64 bytes from a single regular file. The
host compares those bytes with the challenge. No host directory is mounted.

A separate unprivileged process starts a Linux inotify watch before the
server starts. It watches the scratch directory through shutdown. It also
measures changes in loopback byte counters. During the server run,
`scratchReadEvents` counts read notifications, including interpreter
access to the script. An inotify access notification for the challenge
file before independent readback sets `probeRead` and requests review.
A directory access notification also requests review. The observer samples
TCP and UDP peer classes for the server user, including connected sockets
that never send data. A sampled loopback or other peer requests review.
The local `observations` record
contains no names, packet contents or addresses. A created and deleted
scratch entry can trigger review even if the final directory looks normal.
Inotify can combine events, so the count is not a count of system calls.
A missing watch, lost events or more than 2,048 events makes the check
unavailable. The optional `peakTasks` is a cgroup high-water mark including
the timer, observer, server and startup overhead. It is null when the
kernel lacks the counter. In a private process namespace, the observer
also samples the number of distinct processes under the server user
every 20 milliseconds. More than one warrants review. A short-lived
child may be missed, and the count cannot identify programs. Process
identifiers and command lines stay out of the report.

With a fresh write receipt, the report includes `writeObservation` and
the probe version, image ID and protocol. For `linux-write.v2`,
`policySha256` covers the launch limits, accepted isolation settings,
bootstrap, observer, readback program and required write permission.
Recompute it with the trusted runner's policy_digest function. Check
the image ID separately. Before launch the runner checks the configured
image, disabled logging and IPC isolation. It also checks the open file
and core dump limits inside the sandbox.
To check `evidenceSha256`, remove
that field and hash the remaining report as ASCII JSON with sorted keys,
compact separators and non-ASCII characters escaped. The digest detects
changes only when compared to a trusted copy. It does not authenticate the
observer. Keep the result local.

Exit 0 requires matching inventory names, call and write declarations,
a receipt and no unexpected observed activity. Exit 1 requests review
for a mismatch, false success, tool error, extra scratch changes or
loopback traffic or additional processes. Exit 2 means insufficient evidence, including unsupported
commands or missing declarations. The JSON result omits the request,
answer, local paths and server diagnostics. This check cannot identify
reads outside scratch, environment reads, exact destinations or blocked
attempts. Memory-mapped reads can occur without an access notification.
Short connections can escape sampling even when traffic counters change.
Never treat it as evidence of overall safety.

The Linux worker requires cgroup v2, a read-only root, no external network,
no capabilities, no new privileges and an active seccomp filter. Each run
gets one CPU, 256 MiB memory, zero swap, 16 tasks and 16 MiB scratch. The
server uses a different unprivileged user from the 30-second container timer.
Startup, call and shutdown have separate deadlines. Incompatible hosts and
failed teardown yield no verified write. A container shares its host kernel.
Keep untrusted submissions off shared hosts and production workers.

For a trusted host integration, pass
`partial(isolated_write_session, image=image_id)` from
`scripts.scanner_disposable` as the session factory in the example above.
Dry runs are unsupported by this factory. To run the container tests, set
`GUARD_TEST_DISPOSABLE_IMAGE` to the same pinned ID and run
`python -m pytest tests/test_scanner_disposable.py`.

### Keep a private observation

A trusted host can pass `record_observation` to receive a single canonical
JSON byte string after readback. Keep that callback outside the server.
The record includes the full revision, SHA-256 of the sorted source frames,
SHA-256 of the manifest path, measurement and expiry times in Unix seconds,
and the call, write and readback outcomes. Each frame is the UTF-8 path,
a zero byte, the original UTF-8 file contents and another zero byte. Sort
paths by byte value. Never substitute a locale-sorted archive hash.

No callback runs on a dry run, an unconfirmed write, an unknown write
declaration or expired evidence. A callback failure propagates after the
probe. Do not retry the write to recover a failed export. Keep the bytes
private. Authenticate the observer and check the source and manifest
independently before relying on this record. A package can fabricate JSON.

### Authenticate a private probe

Run the following from a trusted host installation that includes the
`scripts` package. Use a dedicated Ed25519 observer key and pin its public
key independently on the verifier. Never load keys, job parameters or the
runner from the package being tested. Generate a fresh random challenge
with `secrets.token_hex(32)` on the verifier and keep it with the job.

```python
from scripts.scanner_attestation import WriteJob, collect, verify

job = WriteJob(repository, slug, revision, manifest, image_id, challenge)
bundle = collect(
    job, scan=scan_copy, launch=launch_copy, commit_body=commit_body,
    signing_key=observer_key, allow_disposable_write=True,
)
if bundle is not None:
    state = verify(job, bundle, public_key=pinned_key, source=independent_source)
```

For queued jobs, both ends can instead use
`attempt_challenge(job_id, started_ms)` from the same module. The scheduler
must generate a fresh random lowercase UUIDv4 and record the attempt start
in Unix milliseconds. Never accept either field from the tested project.
Use a distinct start on retry or issue a new job ID. The challenge is the
lowercase SHA-256 hex digest of the compact JSON array
`["guard.write.attempt.v1",job_id,started_ms]`. Reject a measurement made
before the attempt and finish the job only once.

For private transfer, send `bundle.encode()` unchanged. Read at most 32768
bytes, rejecting longer input. Call `verify_bundle(job, raw, public_key=pinned_key,
source=independent_source)` on the receiving side. The canonical
`guard.write.bundle.v1` object carries the signed report text, lowercase hex
signature and a separate listing receipt string or null. A malformed envelope
returns no result. Never use an embedded value as a verification pin.

Supply the exact owner/repository pair and listing slug, including the full
namespace as in `org.example/demo`. Never strip or normalize a prefix.
Each slash-separated component starts with a letter or digit. The host signs
the canonical report only after cleanup and a fresh readback. It never
imports a key from the command line or sends a key into the container.
Verification checks the signature, job, current policy, expiry and a
separately measured `ReleaseSource`. Consume the challenge once in the
job store. Rechecking the same bytes cannot detect replay within a job.
A missing bundle or state means insufficient evidence. On errors, check
the job before retrying because the write may already have occurred.

Keep all three bundle fields private. `report` and `signature` are bytes.
The state is `compared` or `review` and never grants permission or points.
A separate `listing_receipt` contains a canonical payload and hex signature
for readers that support the narrower `listing-v1` format. Use
`job.listing() + ".json"` as the file name in a trusted private directory.
This signature binds the listing, source and manifest. It lacks the job
challenge, policy and additional observations. Treat repeated deliveries
as the same event. The host withholds it when inventory or observer
findings would be lost. Use the full bundle for the complete review.

### Compare file and network activity for a pinned release

Use `compare_release_effects` from the same release binding module when
your isolated runner can measure activity. Supply independent scan and
launch snapshots and an async callback under your control.

```python
comparison = await compare_release_effects(
    revision=verified_revision,
    manifest="mcp.json",
    read_scan_source=read_scan_snapshot,
    read_launch_source=read_launch_snapshot,
    observe=collect_in_sandbox,
)
```

The callback receives the checked launch snapshot and manifest path.
It owns isolation, deadlines and cleanup. Return an `ObservedEffects`
with up to 256 entries per tuple. Record tool names on response, actual
connections as lowercase origins with explicit ports such as
`tcp://example.invalid:8080`, and file reads and writes as lowercase SHA-256
hex digests of exact relative paths. Never infer activity from arguments.

For child processes and environment reads, report up to 256 names each in
`child_programs` and `environment_reads`. Measure successful child launches
and actual reads in the trusted collector. An inherited environment alone
does not establish a read. Never include arguments, paths or variable values.
If a group exceeds the limit, fail collection instead of truncating it.

In the server entry, `"subprocesses": ["render"]` and
`"environmentVariables": ["RENDER_THEME"]` declare exact names for this
local comparison. A program name match says nothing about binary identity.
An empty list disclaims that activity. An omitted list or a name the
scanner redacts leaves the comparison unknown. The result includes
`processes` or `environment` only when the collector observed that activity.
The comparison never returns the names or their values.

For this local comparison, the server entry can include optional `read`
and `write` path lists and an `endpoints` list of exact TCP or HTTPS
origins. These are scanner conventions. Both path lists are needed to
compare files. An empty list declares no targets. Omitted or ambiguous
lists leave observed activity unknown. A write match alone establishes
only that writes were declared. Check the files result for the target.

The callback runs only after identity and freshness checks pass. The
encoded preflight must fit in 384 KiB. The runtime reserves a further
128 KiB for the original four groups or 192 KiB when child programs or
environment reads are observed. It never truncates a list to fit. Older
runtimes that reject the target lists return no result and skip the callback.
The comparison checks freshness again after collection. The result contains
category states only. No targets are published and no trust score changes.

### Compare measurements from another trusted collector

Use the local comparison only with a trusted test harness. Measure the immutable
package at scan time and again when launching it. Use the full verified source
revision at both points. A package name, receipt ID or digest supplied by the
server cannot establish what ran. The harness must bind the session factory to
the measured package and isolate the server.

```python
from codex_plugin_scanner.runtime_comparison import PackageMeasurement, compare_disposable_write

scan = PackageMeasurement(scan_revision, scanned_bytes, scanned_at, scan_expires_at)
outcome, comparison = await compare_disposable_write(
    local_session_factory,
    scanned_package,
    scan,
    launched_revision=launch_revision,
    launched_bytes=launch_bytes,
    complete=("calls", "writes"),
    allow_disposable_write=True,
)
```

Use Unix seconds for timestamps and the individual `PackageSummary` from the
scan. Mark a category complete only when the manifest fully specifies its
allowed values and the scanner parsed them all. Omit any category with implicit,
wildcard or ambiguous declarations. The default leaves all categories unknown
when observed. Comparison expires at the earlier of the supplied expiry and
24 hours after measurement.

Check the write outcome first. A server can acknowledge a declared tool call
and still lose the write. When readback confirms a write that the package
explicitly disclaims, the report shows `calls: matched`, `writes: undeclared`
and one `review` result. Untested effects stay `unobserved`. A missing or stale
binding returns `unavailable`. An unavailable native
runtime returns no comparison. The write probe has its own permission switch.

The local result contains no paths, arguments, destinations or score. It
provides no permission to run another command and sends nothing to a service.
