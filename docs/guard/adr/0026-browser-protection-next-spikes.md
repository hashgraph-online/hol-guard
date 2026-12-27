# ADR 0026: Browser Protection Next spikes and pinned tests

Status: proposed. Records the findings of the spike slice (BPN-T006 to BPN-T011) before the work
that depends on them starts, and two later decisions (BPN-T102 and BPN-T103). Each section says what was measured, what was read in code, and what is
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

Decided from protocol traces of both pinned drivers (Playwright MCP 0.0.86 and Chrome DevTools MCP
1.14.0) typing into text, password, `textarea` and `contenteditable` fields of a synthetic page in
headless Chrome.

The agent types the placeholder `{{guard:<name>}}`. The value goes in at the protocol relay, on the
last hop to the browser, so neither the driver process nor the agent ever holds it.

| Driver and tool | What it sends to the browser | What it answers |
| --- | --- | --- |
| Playwright MCP `browser_type`, `browser_fill_form` | One `Runtime.callFunctionOn` with the text in its arguments, then one `Input.insertText` with the whole text. | Echoes the text it was given. |
| Playwright MCP `browser_type` with `slowly` | One key press per character, no `Input.insertText`. | Echoes the text it was given. |
| Chrome DevTools MCP `fill` | Two `Runtime.callFunctionOn` with the text in their arguments, and one key press per character. | Does not echo it. |
| Chrome DevTools MCP `type_text` | One key press per character. | Echoes the text it was given. |

So the first proposal, to rewrite `Input.insertText` alone, was not enough. The relay
(`guard-browser-relay/src/fills.rs`) handles both forms: a whole placeholder in `Input.insertText`,
and a placeholder that arrives one key press at a time, which it holds back until it is complete.

What keeps the value out of returned text and logs:

- The driver only knows the placeholder, so its answers, its log and its trace files hold the
  placeholder.
- The relay reads the page's origin again at the moment of the swap and compares it exactly with
  the site the secret is bound to. On any other site it types nothing.
- What the browser sends back while the secret is in use is screened for the value, and the tool's
  answer is screened once more before it reaches the agent.
- The value is read from the system keychain in the relay process after the call was allowed. It is
  never written to Guard's store, an approval card or a receipt.

- The value goes only into a password field, so a screenshot shows dots. Once the page shows the
  value as plain text, screenshots and page prints are held.

Limits: a script on the bound page can read the field, as it can when a person types there. A
browser Guard did not start has no relay on its connection, so a fill there is refused.

`guard-contracts/src/browser_secret_input.rs` describes an older request shape for the same purpose.
Nothing uses it for this path.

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
| Claude Code | `UserPromptSubmit` | Two product browsers, the browser pane and Claude in Chrome, call through MCP tool names. The profiles `browser.claude-browser-pane` and `browser.claude-in-chrome` read them. |
| Codex | `UserPromptSubmit` | No built-in browser tool known. Unverified. |
| Cursor | `beforeSubmitPrompt` | Guard maps `browser_action`, `open_url` and `visit_url` on `preToolUse`. Whether Cursor's own browser sends its calls to `preToolUse` is unverified. |
| Cline | `UserPromptSubmit`, `TaskStart` | `browser_action` on `PreToolUse`, mapped by the built-in profile. |
| Oh My Pi | `before_agent_start` in the managed extension | `browser` tool, mapped by the built-in profile. |
| Grok, Kimi, Qoder | `UserPromptSubmit` | None known. Unverified. |
| Z Code | `UserPromptSubmit` | An official `browser-use` plugin with a `control-browser` skill appears in Guard's inventory. Which tool names its calls carry is unverified. |

The tool mappings are covered by `guard-command/tests/hook_browser_action.rs`. No live payload was
captured for this record; BPN-T010 stays open until one is captured per row.

## 6. Presence and clipboard (BPN-T011)

**Presence.** Two different questions, with different answers:

| System | Is somebody probably there? | Confirm that the owner is there |
| --- | --- | --- |
| macOS | Console session, screen lock and seconds since the last input can all be read. No permission was asked for. Measured on one host with an unlocked screen; the locked state was not tried. | The system's own prompt for a fingerprint or the account password |
| Windows | Not measured | The Windows Hello prompt |
| Linux | Not measured | None that the Desktop app can use, so it reports "unavailable" |

Decision: only the system's own prompt counts as a person. Recent input proves nothing, because a
program can send input too. The Desktop app already asks this way before it opens a strict card from
a notification. The third column is read from its code; the prompts were not clicked for this record.

**Clipboard.** Measured on 2026-12-23 on one macOS host, and on 2026-12-24 on one Windows and one
Linux host. A page on a loopback address had clipboard permission. It reported only the length of the
text it read, which was compared with the system's. The Windows and Linux tests ran twice with the
same result.

| Browser | Page can read the system clipboard | A page's copy reaches the system clipboard |
| --- | --- | --- |
| Playwright headless shell 148.0.7778.96 | No, it reads empty text | No |
| Chromium 148.0.7778.96, new headless mode | No, it reads empty text | No |
| Installed Chrome 159.0.8154.113, headless | No, it reads empty text | No |
| Chromium 148.0.7778.96 with a window (control) | Yes | Not tried |
| Windows: Edge 159.0.4402.78, headless | No, it reads empty text | No |
| Windows: Edge 159.0.4402.78 with a window (control) | Yes | Yes |
| Linux: Chromium 156.0.8078.159, new headless mode | No, it reads empty text | No |
| Linux: Chromium 156.0.8078.159 with a window (control) | Yes | Yes |

In each headless browser the page read its own copied text back, so the copy worked inside that
browser only. On all three systems, then, a clipboard step matters to the person only when the browser
has a window. Guard does not relax the clipboard rules for this: a call does not prove which mode its
browser runs in.

Limits: the Windows test ran in a remote session with nobody signed in at the screen, and the Linux
test ran in a container on an X11 virtual display. Wayland, and the Playwright headless shell on
Windows and Linux, were not tried.

## 7. The companion extension: go or no-go (BPN-T102)

Question: now that the relay, the driver profiles and the own-browser gate exist, is the extension
designed in [ADR 0020](0020-browser-companion-extension.md) worth building?

Decision: **no-go for this program.** ADR 0020 stays accepted as a design. No extension code is
written, and no store listing is made.

The numbers from phases 3 and 4:

| What the extension would add | What covers it now | Measured |
| --- | --- | --- |
| Which page an action lands on, in a browser Guard starts | The relay's own page connection | At most 11 ms median added per page load on a busy host (section 1) |
| What a protocol call does, in a browser Guard starts | The relay's per-command decision | 0.150 ms and 0.109 ms added per round trip at the 95th percentile, against a 2 ms target (BPN-T056) |
| That a field is a password field, in a browser Guard starts | The relay reads the field before it types a saved password (BPN-T074) | Tested on real Chrome; no time was recorded |
| The same facts in the person's own browser | The own-browser gate, and a card for each strict step | Not measured. This is the gap that remains |

Why no-go:

- **It would help in one place only.** The relay already answers these questions for browsers Guard
  starts. The extension would matter only for the person's own browser when Guard did not start it.
- **It could not remove a card there.** A fact from the extension can only tighten a decision. The
  person's own browser already asks before its first use and at every strict step.
- **It costs more than it returns.** It is code running in every page of a real profile, with its own
  update channel, store reviews and signing keys.

What this decision does not rest on: nobody has measured how often a person's own browser is used
through an agent, or how often a page fact would have changed a decision there.

Look at it again if either of these becomes true:

1. The fatigue table (BPN-T108) shows that the person's own browser is a large share of browser work.
2. A reported miss in the person's own browser could have been stopped only by a fact from the page.

## 8. A browser inside the Silent Sandbox box (BPN-T103)

Question: can Guard start the driver's browser inside the box that contained commands use, with its
network going only through Guard's egress broker?

Decision: **possible on macOS with the headless shell build, not ready to plan.** No code in this
program. The sandbox program's owner has not reviewed this record yet.

Measured on 2026-12-22 on one macOS host. The profile was written by hand after Guard's own: deny by
default, read access to system folders and the browser, write access to one work folder, and network
to one loopback port. It is not the profile Guard composes. The browsers were Playwright's headless
shell 148.0.7778.96 and installed Chrome 159.0.8154.113. Each row is a single run.

| Run | Result |
| --- | --- |
| Headless shell, box that allows everything, browser sandbox on | Fails: "sandbox initialization failed: Operation not permitted" |
| Headless shell, box that allows everything, browser sandbox off | Page loads |
| Headless shell, deny-by-default box, browser sandbox off | Crashes at start |
| The same, plus the two rules below | Page loads, and the DevTools pipe answers in 0.26 s |
| The same, page on the internet, no proxy | Blocked. The page loads when the box allows everything |
| Boxed headless shell, loopback proxy set | Plain and secure requests both arrive at the proxy, without proxy credentials |
| Installed Chrome, three variants of the box | Does not start. It starts outside the restrictions in 1.9 s |

The two extra rules are looking up and registering Mach service names that start with
`org.chromium.` or `com.google.`, and opening the power management user client
(`RootDomainUserClient`).

What stands in the way:

- **The browser's own sandbox has to be off on macOS.** A process that is already in a Seatbelt box
  cannot start a second one. Every page would then run with the rights of the whole box, so one
  broken page could read all that the box can read. The box would need a profile of its own, with no
  workspace in it.
- **The broker expects a credential per session.** Chrome did not send one by itself. Guard would
  have to answer the proxy's challenge over the DevTools connection, or give the browser a listener
  of its own.
- **The broker's web-read rule does not fit a browser.** For a host the project has not pinned, it
  admits one bounded `GET` or `HEAD` per connection and drops upgrade headers. Forms, sign-ins and
  web sockets need a pin, and the browser would have to trust the box's own certificate authority.

Unverified:

- Installed Chrome, which most drivers use, inside any restricted profile.
- Linux. The box there uses namespaces, and whether Chrome's sandbox can nest in it was not tried.
- Windows, which has no box for workspace writes yet.
- A real driver, downloads, and a window that a person can see.

Before a slice is planned, the sandbox program would have to agree on a browser profile and a broker
route that lets a listed site do more than read.

## 9. A relay lane for Claude Code (BPN-T054a)

**Decision, changed 2026-12-25: Claude Code gets the relay, through its own commands.** The first
decision was "no relay lane in this program", because an install that edits Claude Code's settings file
is not safe. Guard still never edits that file. `hol-guard install claude-code` now asks Claude Code to
do it: `claude mcp remove -s user <name>`, then `claude mcp add-json -s user <name> -`, with the entry
on standard input.

What the first decision said, and why it no longer stands in the way:

- **The file is not only a list of servers.** Claude Code keeps its running state in the same file and
  rewrites it while it works, so a file edit could lose to a running session and a restored file would
  put old state back. Claude Code's own commands change one entry. Guard keeps a copy of that one entry
  in its own folder, never of the whole file for this purpose, and gives the entry back the same way.
- **Servers also come from other places.** This is still true. Guard moves only the browser servers in
  the user scope. The install, `hol-guard status` and `hol-guard doctor` name every browser server that a
  single folder, a project's `.mcp.json` or a plugin starts, so nothing says "on" for a part that is not
  covered. Guard's hooks keep checking those.
- **A page memory in the hook is weaker, not equal.** Also still true, and the reason the relay is worth
  having: the relay knows which page a click lands on.

Rules the lane keeps:

- Only a known browser driver in the user scope is moved. Every other entry keeps its value.
- The new entry needs Guard's native relay. A Guard without it changes nothing and says so.
- When the new entry is refused, the earlier one goes back at once. When that fails too, the message
  names the copy.
- Uninstall takes out only entries that start Guard's relay.
- A name that Claude Code's commands do not take is left alone and named.

Measured here with Claude Code 2.1.358 in an empty home: `add-json` refuses a name that exists, reads the
entry from standard input when the last argument is `-`, keeps extra members such as `timeout`, and puts
the entry last in the list. The other entries were the same in value before and after. Claude Code
itself adds members to the file and rewrites numbers at its first start.

A process that is already running does not take the new entry. Measured here with Claude Code 2.1.358 in
its streaming print mode: a server added between two messages was not in the server list of the second
one. Setup therefore asks once for a restart. The interactive screen was not measured.

Not measured: which entry wins when the same name is in more than one scope.
