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
    enabled=True,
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
binding returns `unavailable`. A disabled comparison or unavailable native
runtime returns no comparison. The write probe has its own permission switch.

The local result contains no paths, arguments, destinations or score. It
provides no permission to run another command and sends nothing to a service.
