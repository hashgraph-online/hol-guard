# ADR 0017: Browser DevTools protocol relay

Status: accepted. Relay work (BP-T082 to BP-T087) may start. The relay is on by default for the
two drivers Guard connects (see [Default for connected drivers](#default-for-connected-drivers)). Every other use
stays behind a flag.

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
- The relay ships behind a flag, off by default. Managed mode is a separate opt-in setting. The section below changes
  this for the two drivers Guard connects.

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

### Default for connected drivers

Added with BPN-T054 to BPN-T057. When Guard's MCP relay starts exactly the command `hol-guard browser connect` writes
for Playwright MCP or Chrome DevTools MCP, it also binds a protocol relay and points the driver at it.

- **Scope.** The pinned version, the exact arguments and an `npx` command. Any other launch keeps its own browser,
  because Guard has not tested which options it needs.
- **Guard starts the browser.** Chrome runs from its installer's fixed path, with a new profile folder. It starts when the driver first connects and stops, with its profile removed, when that connection
  ends.
- **No debugging port.** Since BPN-T054b that Chrome opens none. Guard talks to it over the debugging pipe it holds, so
  a program that skips the relay finds nothing to connect to. The page gate and the driver share the one pipe: each
  gets its own browser session, and a command that names a session of the other is refused. On Windows Guard makes the
  pipe and names its two handles with `--remote-debugging-io-pipes`; Chrome inherits only those and its standard
  handles. A browser the person started keeps its own port.
- **Decisions.** The relay shares the MCP relay's process, so it knows which tool call is in flight. A command is
  forwarded when it is connection setup, or when it stays inside what that call was allowed to do. Anything else goes
  to the same resident decision as before.
- **Failure.** The browser is a throwaway, so a relay that cannot start falls back to the driver's own browser, with a
  notice, and the tool calls are still decided. A driver attached to a browser the person uses
  (`HOL_GUARD_BROWSER_RELAY=managed`) does not start. After the driver is running the relay never falls back: a failure
  closes the connection.
- **Switch.** `HOL_GUARD_BROWSER_RELAY=off` in the entry's environment turns it off. An unknown value counts as the
  default, so a typing mistake does not remove protection.
- **Latency.** `scripts/bench_browser_relay.py` sends matched pairs of commands through the relay and straight to the
  same kind of browser, and reports the difference at the 95th percentile against a 2 ms target. It also drives both
  real drivers through the relay. The warm-path latency workflow runs it.
- **Gap.** Claude Code has no MCP relay lane, so its drivers are decided at the tool call only. The Browser area says
  "not available" there.

### Page loads

Added with BPN-T058 to BPN-T061, for browsers Guard starts. The measurements behind it are in ADR 0026 section 1.

- **Where.** Guard opens a second connection to the browser and pauses top-level page loads there. The driver's own
  connection, and any interception it sets up, is left alone. Guard attaches before the driver is connected. If it
  cannot attach, or its connection ends, the driver loses the browser.
- **What is decided.** Each load is decided as the driver's own call to open that page. Link clicks, timed and script
  moves, every redirect hop, popups and new tabs all take this path. Loads inside a frame continue.
- **Forms.** A form that posts to another site sends the page's data there, so it is decided as an acting step and not
  as a page to read. A request whose origin is missing or hidden counts as coming from another site.
- **Read list.** Approving a navigation adds its site to a list for that agent session. Opening, reading, screenshots
  and scrolling on the site are then quiet. Clicking and typing still need their own approval. The list is kept in
  memory, and losing it only adds reviews.
- **Not covered.** A browser attached by address, going back to a page the browser kept in memory, and a page that
  replaces itself with inline data. Pages prepared ahead of time by the browser, and loads a site's own service worker
  answers, are unverified.

### Site grants belong to the agent

A site grant is filed under the identity of the driver that asked. One agent can reach the same browser through the
relay, through its own hook or through a second entry, and each has its own driver identity. The person was therefore
asked again for a site they had already allowed. Guard now also finds a grant the same agent saved through another
driver (`browser_agent_site_grants.rs`). This is safe for these reasons:

- The selectors searched for are the ones the call may already use. The risk tier, the hard exclusions and the profile
  checks all run first.
- The site, session, category and verb parts must be equal, and the grant must be for the same agent. Only a durable
  site-verb grant names the profile mode.
- A call that may drive the user's own browser (a shared or remote-debugging profile, or a hook that names no launch) is
  offered only grants for this session, and those name no profile. Such a call takes no grant from another driver, so
  a grant given in a separate profile never answers it.
- Every grant found is checked for its signature and expiry like any other.
- A grant under a retired driver identity is never found.
- Site blocks still come first. Starting a new server is a separate decision that a site grant never answers.

## Consequences

Drivers that only speak the protocol become governable per message, and the page script set becomes available as a
fact for providers that answer `browser.script-integrity`.

The relay adds a long-lived listener and a per-frame decision path. It must meet the frame budget, and its soak and
latency evidence is part of the phase that ships it.

An in-tree parser is code Guard must maintain. The subset above is small on purpose, and the relay closes the
connection whenever a peer goes outside it.
