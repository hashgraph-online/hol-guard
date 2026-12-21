# ADR 0026: Browser Protection Next spikes and pinned tests

Status: proposed. Records the findings of the spike slice (BPN-T006 to BPN-T011) before the work
that depends on them starts. Each section says what was measured, what was read in code, and what is
still unverified. An unverified line is a question for the slice that needs the answer, not a fact.

## 1. Pausing top-level page loads in the relay (BPN-T006)

Question: can the DevTools relay pause a top-level document request, decide on it, and let it
continue, with Playwright MCP and Chrome DevTools MCP as the driver, including a driver that also
intercepts requests itself?

Decision: **go**, for browsers Guard starts. Guard opens a second DevTools connection of its own to
that browser and pauses page loads there. The driver's connection is left alone.

Measured on 2026-12-15 on one macOS host with headless Chrome 159.0.8154.59, Playwright MCP 0.0.86
and Chrome DevTools MCP 1.14.0. The pause was driven by a small lab script, not by the Rust relay.

How the pause works:

- Request interception belongs to the connection that asked for it. A driver that turns `Fetch` on or
  off on its own session does not change Guard's, so the relay never merges pattern lists and never
  rewrites a driver's `Fetch` commands. An earlier version of this section proposed sharing one
  session and one pattern list; that is not needed.
- Guard's connection sends `Target.setAutoAttach` with `waitForDebuggerOnStart` and `flatten`. Each new
  tab starts halted. Guard sends `Fetch.enable` for `Document` requests on its session, then
  `Runtime.runIfWaitingForDebugger`, so no load of that tab starts before the pause is in place.
- Each top-level load arrives as `Fetch.requestPaused` with a `frameId` equal to the tab's target id.
  Guard answers with `Fetch.continueRequest` or `Fetch.failRequest`. Frames inside a page have another
  `frameId` and are continued. Each hop of a server redirect pauses again and names the request it
  came from.

Loads that were paused, and that sent nothing to the other site when failed: a link click, a script
move, a timed move, a meta refresh, each hop of a redirect chain, a cross-site form post, a
`window.open` popup, a `target=_blank` link with and without an opener, a blank popup that moves
later, and `Page.navigate`.

Both drivers kept working with loads paused, including Playwright with its own request blocking on. A
step whose load was failed returned normally, and a direct navigation returned
`net::ERR_BLOCKED_BY_CLIENT`.

What a pause cannot do:

- **`Target.createTarget` with an address loads before the pause is ready.** One request reached the
  other site. Neither driver opens a tab that way: both open `about:blank` and then navigate. The
  relay must refuse an address in that command on a browser Guard started.
- Going back to a page Chrome kept in memory is not a request, and neither is a `data:` or `blob:`
  move. None of them pauses.
- A pause must not wait for a person. A load held for 12 seconds made Playwright's click fail at its
  5 second limit, and the page still loaded afterwards. A load held for 3 seconds was fine with both
  drivers. Guard therefore fails a load that needs a review at once and leaves the review open.
- Pausing every load of a browser the person also uses would pause their own tabs. Attaching to such
  a browser needs its own design, so the go does not cover it.

Added time per page load, 60 loads with the pause and 60 without for each driver, alternated:

| Driver | Added at p50 | Added at p95 | Median of the paired differences |
| --- | --- | --- | --- |
| Playwright MCP | -3.8 ms | -7.0 ms | -0.6 ms |
| Playwright MCP with its own request blocking | +4.2 ms | -7.2 ms | +3.6 ms |
| Chrome DevTools MCP | +11.1 ms | +4.1 ms | +7.0 ms |

The host was busy during the run, so differences of a few milliseconds either way are noise. The
result supports "no large cost", not an exact figure.

Unverified: other Chrome releases and other platforms, a browser with a visible window, pages Chrome
prerenders (the lab page asked for a prerender and saw neither a pause nor a request, which does not
show that one was tried), and the time the Rust relay adds. The relay bench covers the last one.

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
