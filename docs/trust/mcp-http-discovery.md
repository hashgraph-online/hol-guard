# Check one MCP endpoint over HTTPS

With HOL Guard installed, use `hol-guard scanner` in place of `plugin-scanner`.
Run `hol-guard scanner verify --help` to see the supported dates.
The separate `hol-guard scan` command keeps its existing options.

A server may accept POST requests while declining GET with HTTP 405.
In that case `plugin-scanner verify . --online` reports `discovery-skipped`
and emits no discovery evidence. A successful GET checks reachability only.

For a server you control or have permission to test, choose the protocol
version it offers. Set `MCP_ENDPOINT` to the exact URL in the
`remotes` array in `.mcp.json`. Keep credentials out of paths and command
history. Never derive the command from an untrusted pull request.

```sh
plugin-scanner verify . --mcp-discovery "$MCP_ENDPOINT" 2026-07-28 --format json
```

Select the session protocol the server advertises. HTTPS discovery never retries with another version.

```sh
plugin-scanner verify . --mcp-discovery "$MCP_ENDPOINT" 2025-11-25 --format json
```

For an earlier session, replace the date with `2025-06-18` or `2025-03-26`.
If the server replies with a different version, the check stops before
sending the initialized notification or requesting lists. Only the
November session version supports task listing.

The selected check sends anonymous POST requests to one validated
public address. It follows no redirects. It runs discovery and requests
advertised lists, including skills or November 2025 task metadata when
available. It never calls tools or reads resource contents. MCP 2025
initialization can create a server session. Its identifier stays in
memory for this check. A timeout closes the stream and allows up to one
extra second to send a session list cancellation.

The check allows 12 seconds, four pages per list and a 256 KiB transcript.
It supports JSON and single response events over SSE. It stops on
interactive requests, unsupported streams and inconsistent pages. An
incomplete result warrants investigation. A successful result describes
only this discovery exchange. It gives no runtime credit or security
score and does not verify the rest of the plugin.

See the Streamable HTTP sections of the MCP specifications for
2026-07-28, 2025-11-25, 2025-06-18 and 2025-03-26.
