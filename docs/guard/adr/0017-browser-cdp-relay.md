# ADR 0017: Browser DevTools protocol relay

Status: accepted. Relay work (BP-T082 to BP-T087) may start. The relay stays behind a flag and is off by default.

## Context

Some browser drivers are invisible to Guard's tool-call layer: scripts, command-line tools and hosted sessions that
speak the DevTools protocol (CDP) directly to a browser's debugging endpoint. Guard can classify the shell launch that
opens a debugging port, and it can classify a driver's `cdpPassthrough` tool through the method table, but it cannot
see the individual protocol commands those drivers send. A cookie read and a screenshot look the same from outside.

The [browser protection design](../browser-protection-prd.md), section 5.6, proposes a Guard-owned loopback relay
between such a driver and the browser. This record decides whether and how to build it.

## Threat model

- The agent controls the driver and can choose any endpoint it can reach. A relay only governs connections that go
  through it. Managed mode (rewriting a recognized driver's endpoint flag at MCP admission) and the launch-layer rule
  that reviews unrelayed debugging ports are what route traffic to it.
- Frames arrive from the agent side and are untrusted: oversize frames, malformed JSON, unknown methods, interleaved
  sessions, and floods meant to exhaust memory or the approval queue.
- The browser side is trusted for transport but its events can carry page-controlled strings (URLs, titles). Those
  are facts for display, never instructions.
- The relay listens on loopback only and must not become an open proxy for other local processes. Each listening
  socket is bound to one upstream endpoint and one Guard session, and only the client that session launched may use
  it.

## Decision

Build the relay as a new crate, `rust/crates/guard-browser-relay`, owning WebSocket framing, discovery endpoint
rewriting (`/json/version`, `/json/list`) and target tracking (`Target.attachedToTarget`, `Page.frameNavigated`) so
each command has a current origin. Every decision is delegated to `guard-runtime` through the same browser action
model as the tool-call layer. Nothing in this layer is Python.

- Command frames (`id`, `method`, `params`, `sessionId`) are classified through
  `contracts/browser-drivers/cdp-methods.v1.json`. An unknown method is `Other`, intent `browser.privileged`.
- An allowed frame is forwarded unchanged. A held or denied frame is answered with
  `{"id": <id>, "error": {"code": -32000, "message": "Held by HOL Guard: <short reason>"}}`.
- Events are forwarded untouched. Only the fields needed for target tracking are read.
- Client authentication: each listener mints a random capability of at least 128 bits. Discovery endpoints and the
  WebSocket upgrade are served only under a path containing it; anything else is refused before a frame is read.
  Managed mode hands the capability to the one driver it launches through the driver's endpoint flag, and manual mode
  prints it once to the invoking terminal. One client connection at a time per listener. Where the platform reports
  the peer's user, a different user's connection is refused. Limit: a process of the same user can read another
  process's arguments, so the capability keeps out other users and sandboxed processes, not same-user code, which can
  already drive the browser without the relay.
- Origins are tracked per target and per frame. URL-bearing commands (`Page.navigate`, `Target.createTarget` with a
  URL) are classified and decided on their destination origin before they are forwarded. While a navigation is in
  flight on a target, or when a command's frame has no known origin, the command has no site and no grant covers it,
  so it is reviewed.
- Bounds: frame size cap, per-connection memory cap, command queue cap. Screenshots and response bodies are forwarded,
  never stored.
- Budget: routine verbs under a live grant are answered from memory, p95 under 1 ms per forwarded frame.
- Fail direction: relay failure closes the connection. It never falls through to an unproxied connection.
- The relay ships behind a flag, off by default. Managed mode is a separate opt-in setting.

### WebSocket implementation

The resident is synchronous and has no async runtime. Adding one for the relay would change the resident's failure
and resource model. Options to review before acceptance:

| Option | Notes |
| --- | --- |
| A small synchronous WebSocket library over `std::net` | Fits the resident model. Needs a dependency review: license, size, maintenance, `unsafe` use, frame-size limits, permessage-deflate handling (refuse it). |
| A minimal in-tree implementation of the RFC 6455 subset the relay needs | No new dependency. Needs fuzz tests for the frame parser and a review of masking, fragmentation and close handling. |
| An async library with its own runtime | Rejected unless the other two fail review: it adds a runtime to a process that has none. |

Chosen: the minimal in-tree implementation. The relay adds no new crate to the lock file. The opening handshake uses
the workspace's existing `sha1` and `base64` crates and `httparse`, which today is only a transitive dependency of
`ureq-proto`. The relay promotes `httparse` to a direct dependency pinned to an exact version, because it parses
untrusted upgrade requests from the driver and the browser; that promotion is the dependency review this record
requires. Client masking keys come from the existing `getrandom`. The crate declares `#![forbid(unsafe_code)]`.

The subset is:

- Server side, toward the driver: the HTTP/1.1 upgrade on the capability path, unmasked server frames, and client
  frames that must be masked (an unmasked client frame closes the connection with status 1002).
- Client side, toward the browser: the upgrade to the discovered debugging URL, masked client frames, and server frames
  that must be unmasked.
- Opcodes: text, binary, continuation, close, ping and pong. Fragmented messages are reassembled up to the message
  cap. Control frames must be final and at most 125 bytes. A reserved bit or a reserved opcode closes the connection.
- Extensions are never negotiated. The relay declines any extension a driver offers (`permessage-deflate`
  included), offers none upstream, and refuses an upstream answer that selects one.
- A non-UTF-8 text message closes the connection with status 1007.

The frame parser is a pure function over a byte buffer and has property tests for split reads, every length encoding,
masking, fragmentation, oversize headers and truncated input.

### Caps

| Cap | Value | On breach |
| --- | --- | --- |
| Message size, after reassembly | 64 MiB | Close with status 1009 |
| Buffered bytes per connection, both directions | 128 MiB | Close the connection |
| Commands awaiting a reply per connection | 256 | Answer the new command with the hold error, forward nothing |
| Commands awaiting a decision per connection | 32 | Answer the new command with the hold error, forward nothing |
| Tracked targets per connection | 512 | Untracked targets have no site, so their commands are reviewed |
| Tracked frames per target | 256 | Same as above |

The 64 MiB cap is sized for full-page screenshots, which the protocol returns as base64 in one message.

### Hosted sessions with their own authentication

Some hosted browsers require a header on the WebSocket upgrade. The relay accepts the header's name and the name of an
environment variable that holds its value (`--upstream-header <name> --upstream-header-env <variable>`). It reads the
value once at start, keeps it only in memory for the life of the listener, sends it only on the upstream upgrade, and
never writes it to a log, receipt, approval row or crash report. The value is not accepted as a command-line argument,
because other processes can read arguments. Managed mode passes it through the launched driver's environment.

## Consequences

Drivers that only speak the protocol become governable per message, and the page script set becomes available as a
fact for providers that answer `browser.script-integrity`.

The relay adds a long-lived listener and a per-frame decision path. It must meet the frame budget, and its soak and
latency evidence is part of the phase that ships it.

An in-tree parser is code Guard must maintain. The subset above is small on purpose, and the relay closes the
connection whenever a peer goes outside it.
