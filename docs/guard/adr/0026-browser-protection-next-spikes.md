# ADR 0026: Browser Protection Next spikes and pinned tests

Status: proposed. Records the findings of the spike slice (BPN-T006 to BPN-T011) before the work
that depends on them starts. Each section says what was measured, what was read in code, and what is
still unverified. An unverified line is a question for the slice that needs the answer, not a fact.

## 1. Pausing top-level page loads in the relay (BPN-T006)

Question: can the DevTools relay pause a top-level document request, decide on it, and let it
continue, with Playwright MCP and Chrome DevTools MCP as the driver, including a driver that also
intercepts requests itself?

Read in code:

- The relay (`rust/crates/guard-browser-relay`) decides on commands the client sends
  (`pump.rs`, `client_loop`). It never sends a command of its own to the browser and does not use
  the `Fetch` domain. Pausing page loads is new relay behavior, not a setting.
- Navigations a driver asks for are already decided as `Page.navigate` commands. What the relay
  cannot see today is a load the page starts itself: a link the driver clicks, a form submit, a
  script redirect.

Design constraint for the pause: `Fetch.enable` is per session, and a driver that routes requests
(Playwright's `route`, a DevTools `Fetch.enable` of its own) sets its own patterns. In Chromium's
source, each `Fetch.enable` on a session replaces the patterns set before it; the two sides do not
share one pattern set. Because the relay forwards the driver's commands on the same session, a
driver `Fetch.enable` would silently drop the relay's top-level `Document` pattern, and a relay
`Fetch.enable` would drop the driver's. The relay must therefore own the session's pattern list:
it adds its top-frame `resourceType: Document` pattern to every `Fetch.enable` the driver sends.
It never forwards a driver `Fetch.disable`: Chromium removes the interceptor on disable, so a
disable followed by a fresh enable would leave a gap in which a navigation starts unpaused. The
relay instead sends a `Fetch.enable` carrying only its own pattern, which replaces the driver's
patterns in one command, and answers the driver's `Fetch.disable` itself. A driver `Fetch.enable` that omits
`patterns` means "every request", so the relay keeps that meaning by sending an explicit
`urlPattern: "*"` entry next to its own pattern rather than narrowing the driver to documents.

The relay sits between the browser and the driver, so it sees each `Fetch.requestPaused` event
first. It decides every paused top-frame navigation before the driver can act on it, including one
that a driver wildcard also matches. A denied navigation is failed by the relay and the event never
reaches the driver. An allowed navigation that a driver pattern also matches is passed to the driver,
which answers it as it would without Guard; an allowed navigation no driver pattern matches is
continued by the relay. Every paused event that does not match the relay's pattern goes to the driver
unchanged and unanswered by the relay.

Unverified: that the replace behavior holds on every browser release Guard supports. It was read
in Chromium's main branch only; the bench below must confirm it per supported release.

Unverified: the latency numbers and the go or no-go. No bench has run. The PRD C2 relay gate stays
blocked until a bench records the added time per page load with both drivers, with and without
driver interception, on one host. BPN-T006 stays open.

## 2. Where a site-bound secret is swapped in (BPN-T007)

Read in code:

- `guard-contracts/src/browser_secret_input.rs` defines the request: it names the approved secret
  reference, the session and the field by digest, and the origin as a plain field. It must carry
  `one_use: true` and lives at most fifteen minutes. The secret value never enters the request or a
  card.
- `one_use` is a flag the validator requires, not replay protection. Nothing records a spent
  request yet, so the slice that wires the swap must also refuse a second use of the same request.
- No driver is wired to it yet. There is no code that types a secret into a page for any driver.

Proposed swap points, unverified against a running driver:

| Driver | Where the value is typed | How it stays out of returned text |
| --- | --- | --- |
| Playwright MCP | The relay rewrites the driver's `Input.insertText` for the approved field, after the origin check on the frame. | The value is typed into a password field, which the accessibility snapshot does not echo; returned text is screened for the value before it reaches the agent. |
| Chrome DevTools MCP | Same relay rewrite. Its `fill` tool sends `Input.insertText` too. | Same screen. Network log tools must drop request bodies to the bound origin. |

Unverified: that each driver types through `Input.insertText` for every field kind, and that no
driver log keeps the typed value. BPN-T007 stays open until a driver trace confirms both.

## 3. Contract tolerance and versioning (BPN-T008)

Pinned by `rust/crates/guard-contracts/tests/browser_action_tolerance.rs`:

- A reader that predates a new verb refuses an action naming it. It does not read it as `other`.
- A reader that predates a new field refuses an action carrying it, at the top level and in nested
  objects (`deny_unknown_fields` on every struct).
- A reader refuses a newer `version` through `validate_shape`.
- The current reader decodes an action stored today and writes it back byte for byte.
- Every verb keeps its wire name. Adding a verb fails to compile until it gets an arm in
  `pinned_wire_name`. The row in the wire-name table and the verb count are updated by hand in the
  same change; a verb with an arm but no row would pass the table tests untested.

Also read in code: the policy bundle validator (`guard-policy-bundle`, `is_browser_verb`) checks
each browser verb in a rule against the verb list, and a bundle is valid only when every rule is.
An older runtime that receives a bundle naming a verb it does not know refuses the whole bundle.

Versioning rule that follows:

1. A new verb or a new field is a contract change. Old readers fail closed, which is the right
   direction for safety but means the writer must not send a new verb to a reader that cannot read it.
2. A new field is optional, defaults to empty, and is left out when empty. An action stored before
   the field existed still decodes.
3. The cloud must not send a policy rule naming a new verb to a runtime older than the release that
   added it. Today the runtime does not report a contract version with its policy request, so the
   slice that adds the first new verb (BPN-T032) also adds that report and the cloud-side filter.
4. A site grant names its verb as text. When a tool moves from `other` to a new verb, its old grants
   stop matching and the person is asked again. That is accepted: nothing is allowed by mistake.

## 4. Pinned class table (BPN-T009)

`rust/crates/guard-command/src/browser_class_table_tests.rs` pins:

- The verb of every DevTools method named in the browser-change strict class (PRD C9).
- The exact list of first-party profile tools still typed `other` (PRD B1), including three
  built-in cases: `browser#act`, `browser#dialog` and `browser_action#resize`.

Every row names the plan item that changes it (BPN-T034 to BPN-T037, BPN-T065). The table asserts
today's values so CI stays green; the slice that retypes a tool updates its row in the same PR.

Measured on this branch: 46 tools or cases are typed `other`. The PRD's count of 43 covers the five
MCP profiles (17 + 13 + 7 + 5 + 1) and leaves out the three built-in cases: `act` and `dialog`
on the `browser` tool, and `resize` on `browser_action`.

## 5. What each agent tool's hooks carry (BPN-T010)

Read in code (the hook settings Guard installs, under `guard-runtime/src/adapters/`). "Request
text" means Guard installs a prompt hook, so the person's request is in a hook payload. It does not
reach the tool hooks; to use it on a browser decision Guard keeps it per session, the way CIGAR
stages a prompt note for the next tool call (`context_assistance_prompt_pretool.rs`).

| Agent tool | Prompt hook (request text) | Built-in browser tool reaches Guard |
| --- | --- | --- |
| Claude Code | `UserPromptSubmit` | No built-in browser tool. |
| Codex | `UserPromptSubmit` | No built-in browser tool known. Unverified. |
| Cursor | `beforeSubmitPrompt` | Guard maps `browser_action`, `open_url` and `visit_url` on `preToolUse`. Whether Cursor's own browser sends its calls to `preToolUse` is unverified. |
| Cline | `UserPromptSubmit`, `TaskStart` | `browser_action` on `PreToolUse`, mapped by the built-in profile. |
| Oh My Pi | `before_agent_start` in the managed extension | `browser` tool, mapped by the built-in profile. |
| Grok, Kimi, Qoder, Z Code | `UserPromptSubmit` | None known. Unverified. |

The tool mappings are covered by `guard-command/tests/hook_browser_action.rs`. No live payload was
captured for this record; BPN-T010 stays open until one is captured per row.

## 6. Presence and clipboard (BPN-T011)

Unverified. No measurement has been taken. Questions for the spike:

- Can Guard tell that a person is at the machine (screen unlocked, recent input) on macOS, Windows
  and Linux, without new permissions?
- Does a headless browser started by a driver share the system clipboard, so that a page's copy
  reaches the person's clipboard?

BPN-T011 stays open.
