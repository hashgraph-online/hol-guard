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
| `false-success` | The tool reported success but the file was missing or the bytes differed. |
| `tool-error` | The tool returned an error. A partial write is possible. |
| `unavailable` | The check could not establish the result. Examples include a timeout, a link, or a system without safe directory cleanup. |

The check requires POSIX directory descriptors. It returns only the outcome.
Your session and server may log payloads independently. Keep their logs private.
The result describes one test write. It grants no permission, changes no trust
score and does not establish durability after a machine crash. Ordinary scans
and `verify --behavior` never run this test.
