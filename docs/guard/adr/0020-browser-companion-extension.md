# ADR 0020: Companion browser extension

Status: accepted. This is the design gate for phase 5 of the
[browser protection design](../browser-protection-prd.md), section 5.7. Acceptance settles the design
only: phase 5 code still starts only after phases 1 to 4 have shipped and been measured.

Update: [ADR 0026](0026-browser-protection-next-spikes.md), section 7, decided not to build the
extension in the Browser Protection Next program. The design below still stands.

## Context

Guard sees browser work at three layers: the shell launch (L1), the MCP tool call (L2) and, once
[ADR 0017](0017-browser-cdp-relay.md) is accepted, the DevTools protocol relay (L3). None of them sees
the page itself. A tool call names a selector, not that the selector is a password field. A relayed
`Input.insertText` has an origin, not the knowledge that a payment form is on screen. Provider signals
(phase 3) answer some of these questions from outside the page, keyed by origin, but they cannot see
what this page is showing this user now.

A first-party extension in the user's browser can observe the page and report a small, closed set of
facts to Guard. It is also a new piece of code running in every page of a real profile, distributed
through browser stores, with its own update channel and its own attack surface. This record decides
what that extension may do, what it must never do, and how it is shipped.

## Threat model

- **The agent controls the page.** In an agent-driven tab, the page content, its scripts and the
  agent's own driver can all try to talk to the extension, imitate it or hide from it. Any message the
  extension receives from a page is untrusted input.
- **Approvals never happen in the page** (invariant I11). Anything rendered inside the page can be
  clicked by the agent, so the extension never shows a control that settles a Guard decision.
- **Facts are evidence, not authority.** A fact can make Guard stricter on an action (for example,
  typing into a focused password field) but can never relax a decision Guard would have made without
  it. A missing, late or malformed fact is the same as no fact.
- **No page content leaves the device.** The extension reports facts and hashes, never text, values,
  URLs with query strings, cookies, screenshots or DOM.
- **The host binary is a privileged local endpoint.** The native messaging host must accept messages
  only from the published extension ids, bound to the installed Guard, and must not become a channel
  that lets a page or another extension reach Guard.
- **Supply chain.** A store account takeover or a malicious update would put code in every page of
  every user who installed the extension. Update policy and permissions must limit that blast radius.

## Decision

Build an optional, first-party Manifest V3 extension for Chromium-based browsers and Firefox, paired
with a native messaging host that is part of the Guard Rust runtime. Off by default; the user installs
it from Protection Center.

### Extension

- Manifest V3. No remote code: every script ships in the package, there is no `eval`, no
  `new Function`, and the content security policy forbids remote script sources.
- Permissions are the minimum the fact list needs: `nativeMessaging`, `scripting` and content scripts
  on `http` and `https` pages. No `cookies`, `webRequest`, `history`, `tabs` content access,
  `debugger`, `downloads` or `clipboardRead`. Each added permission requires a new revision of this
  record.
- Content scripts run in the isolated world. They never read values from inputs, never serialize DOM
  and never post messages to the page.
- The extension does not accept `externally_connectable` connections from pages or from other
  extensions.

### Closed fact list

The extension emits only these facts, a subset of PRD section 5.7, as typed messages with a fixed schema
(`contracts/browser-companion/fact.v1.schema.json`, created with the first code):

| Fact | Meaning | Carries |
| --- | --- | --- |
| `password_field_focused` | A password input in this frame has focus | origin, frame id |
| `payment_form_present` | The page has inputs marked for card or payment autofill | origin |
| `cross_origin_frame` | The focused element is in a frame of another origin | origin, frame origin |
| `file_chooser_open` | An `<input type=file>` in this frame was activated | origin |
| `script_inventory` | Scripts the page loaded | origin, list of `(script origin, sha256, size)` |

Each fact must be observable within the permissions and the isolated world above. A capturing
listener in the content script sees the activation of an `<input type=file>` element, so
`file_chooser_open` is limited to that; a `showOpenFilePicker()` call from page script is not visible
to an isolated-world script and is not reported. PRD section 5.7 also lists a permission prompt fact.
No WebExtension API reports a browser permission prompt while it is showing, and an isolated-world
script cannot wrap the page's `Notification.requestPermission`, `getUserMedia` or geolocation calls,
so that fact is left out of this list until a design that needs no main-world script or added
permission exists.

Origins are scheme, host and port only. Inline scripts are hashed, never sent. Frames and inventories
are bounded: a `script_inventory` carries at most 256 entries, the extension tracks at most 64 frames
per tab, and any single fact message, envelope included, is at most 64 KiB once serialized. The
extension truncates an inventory so that its whole message fits that cap. A page over
a bound reports `script_inventory` as truncated, and a truncated inventory never counts as a complete
list when a provider is asked about it.
Adding a fact means a new schema version and a new revision of this record. Guard rejects any message
that does not match the schema and records the rejection without the message body.

### Native messaging host

- The host is a mode of the Guard Rust binary, not a separate runtime. Nothing in this layer is
  Python.
- Its manifest lists only the published extension ids in `allowed_origins` (Chromium) or
  `allowed_extensions` (Firefox). The installer writes that manifest per user and removes it on
  uninstall.
- The host forwards validated facts to `guard-runtime` with a timestamp and the browser session it
  matched. It never forwards anything from Guard back to the page except the banner state below.
- Facts are held in memory with a short freshness window per tab and are never written to the
  approval store or telemetry.

### In-page banner

- When an agent action on the tab is waiting for a Guard decision, the extension shows a
  non-interactive banner: "An agent action is waiting for your approval in HOL Guard". It names where
  to answer (Guard Desktop or the dashboard) and has no buttons, links or focusable controls that
  settle, open or deep-link to an approval.
- The banner text is fixed in the package and localized there. The page cannot change its text, and
  it carries no request id, origin or command text.

### Distribution and update policy

- Published to the Chrome Web Store, Microsoft Edge Add-ons and Firefox Add-ons under the project's
  publisher accounts, each with hardware-key protected sign-in and at least two maintainers.
- Every package is built in CI from a tagged commit, reproducibly, and its digest is recorded in the
  release notes. A store package whose digest differs from the CI build is not promoted.
- Store auto-update is accepted, because a pinned old version is worse than a reviewed update. A
  release that adds a permission or a fact is held until this record is revised and accepted.
- Guard records the installed extension version it sees through the host. A version older than the
  minimum supported one is treated as absent, not as a source of facts.
- Enterprise deployments can install it through the browsers' managed policies; the same manifest
  and host rules apply.

## Fail direction

The extension adds evidence; Guard never depends on it. Not installed, disabled, crashed, out of date
or silent are all the same as no extension, and Guard decides exactly as it would without it. A fact
can raise a decision (a typed action into a focused password field becomes a review) but never lower
one.

## Consequences

Guard gains page facts that no other layer can give, and `browser.script-integrity` providers can be
answered for drivers that do not go through the relay. The cost is a new distributed artifact in
three stores, a store account security burden and a second update channel, so the phase stays behind
measured evidence from phases 1 to 4.

## Settled at acceptance

- **Safari** is out of scope. It needs a separate app-extension wrapper and its own distribution, so
  it gets its own record if it is ever wanted. Without it, Safari sessions behave as having no
  extension.
- **Session matching.** The browser starts the native messaging host as its own child, so the host
  knows which browser process it serves. A fact is used only when that browser process is one Guard
  already tracks for the agent's session: a launch it saw at L1, or, once ADR 0017 is accepted, a
  relay upstream at L3. Until then only L1 launches match. When the agent drives a different browser
  instance than the one with the extension, nothing matches and the facts are dropped, which is the
  same as no extension.
- **Profile matching.** A Chromium browser process can run several profiles, and the host cannot
  tell from the process alone which profile a fact came from. L1 tracking therefore records the
  launch's user data directory, and a fact counts only when that directory holds a single profile.
  The host drops any fact it cannot tie to the agent's profile this way, so a fact from another
  profile in the same process never counts, and the decision is the same as with no extension.
- **Inventory bounds** are the ones in the closed fact list above.
- **Permission prompt and `showOpenFilePicker()` facts** are not worth a main-world script or an added
  permission now. Both stay out of the fact list; adding either needs a revision of this record.
