# PRD: HOL Guard Browser Protection Next: silent setup, five-second cards and enforcement where the page acts

- **Date:** 2026-12-14
- **Status:** In progress. Section 2 is a review of shipped code read at `main` `3d81dedb5e`. Section 3 is measured on one workstation; its counts stay private. Sections 7 to 17 are a proposal. Items marked UNVERIFIED need a spike or a reproduction before the work that depends on them starts.
- **Repositories:** this repository (drivers, policy, relay, cards, CLI, Gauntlet) and the Desktop app repository (notifications, presence proof, session timeline)
- **Builds on:** [browser-protection-prd.md](browser-protection-prd.md) and [browser-protection-todo.md](browser-protection-todo.md) (138 items done, 6 open)
- **Sibling program:** the Silent Sandbox plan (Guard-owned box and egress broker)
- **Companion document:** [browser-protection-next-todo.md](browser-protection-next-todo.md)

---

## 1. Summary

The goal was a browser feature that is impeccable for the person who has to approve an agent's browser actions: they can tell what they are approving at a glance, most security edge cases are covered, false positives are rare, and the developer experience is the best in the field.

The first browser program built a serious foundation. It has a typed action model, nine driver profiles, site and verb grants, deny memory, burst merging, a protocol relay, provider signals and a purpose-built card. That work is real and most of it is done.

It has not met the goal yet, for four reasons that this review found.

1. **The friction is before the browser, not in it.** On the one machine we measured, Guard raised no browser cards in a month. The browser-related holds were at step zero: the launch of the browser tool itself, mostly Guard asking for fresh approval of the two driver packages that Guard's own connect flow writes into the agent's configuration. None was answered. The agent most likely never got a browser, so the card we polished was never seen.
2. **The card is vague exactly where the stakes are highest.** 43 tools in the first-party driver profiles are typed `Other` (17 in Playwright MCP, 13 in Chrome DevTools MCP, 7 in Browserbase, 5 in browser-use, 1 in Browser MCP). They include installing a browser extension, setting up a virtual passkey authenticator, reading sign-in headers, managing browser profiles, and every "do this for me" natural-language tool. For all of them the card says, in effect, "Guard knows this controls the browser but not how."
3. **Guard decides from what the agent says it will do, not from what the page does.** A click that leaves the allowed site, a page that redirects itself, a popup, and a form that posts to another site are seen late or not at all on the hook route. The relay that would see them is still an experimental opt-in.
4. **There is no proof from real use.** No card has been checked in a real agent session on an installed build, the Gauntlet browser catalog (29 cases) has no case for downloads, payments, redirects, popups, look-alike sites, permissions, extensions or sign-in consent screens, and the release evidence items are still open.

This plan makes three moves.

- **Silent, safe setup.** Guard pins and vouches for the driver it connects, so the tool launch never asks again, and a changed driver is a visible update instead of a surprise. Browser test runs from the shell get the same treatment.
- **Five-second cards.** No vague cards. Every card says who, what, where and what happens next in plain words. High-stakes steps (delete, pay, send, sign in, grant access) get their own short card even on an allowed site. Everything else on an allowed site stays quiet.
- **Enforce where the page acts.** For browsers Guard connects, the relay becomes the default, so Guard sees the real navigation, download, popup and permission events and holds the action before it commits, not after.

If only five things are done, do these: pin and vouch the connected driver (section 10, A1), type the 43 `Other` tools (B1, B2), add the high-stakes step tier (B3), gate real navigations at the relay (C2), and run a scripted live session per harness on an installed build (F4).

## 2. What has shipped

Read from the repository at `main` `3d81dedb5e` on 2026-12-14.

| Layer | What exists | Evidence |
| --- | --- | --- |
| L0 launch | Shell launch commands and MCP launch arguments are read to find the profile mode. Ten attach switches are recognised (`--remote-debugging-port`, `--remote-debugging-pipe`, `--cdp-endpoint`, `--ws-endpoint`, `--browser-url`, `--auto-connect` and their variants), and `--extension` marks a shared browser. A headless page dump of a local page with a throwaway profile is proven quiet. | `browser_launch_args.rs`, `pretool/headless_browser_reads.rs` |
| L1 tool call | `BrowserActionV2` with 20 verbs and 10 sensitive surfaces. Nine first-party driver profiles compiled into the runtime: Playwright MCP (101 tools), Chrome DevTools MCP (101), Browserbase (15), browser-use (19), Browser MCP (14), Puppeteer MCP (8), computer-use, harness built-ins, and the relay's own profile. | `guard-contracts/src/browser_action.rs`, `contributions/browser-drivers/`, `browser_first_party_drivers.rs` |
| L2 grants | Site, site group, session-site, site-category and "Always allow <verb> on <site>" grants. Deny memory per site and site group. Burst merging in a two-minute window. Local prompt counts that suggest a site grant after three allows. | `browser_site_grant.rs`, `browser_site_deny.rs`, `approval_browser_burst.rs`, `browser_prompt_counts.rs` |
| L3 protocol | A relay crate with a 680-method table across 60 protocol domains. Reached through `hol-guard browser relay --experimental` or an environment opt-in. | `rust/crates/guard-browser-relay/`, `browser_cdp_methods.rs` |
| L4 page | Provider signal contract (ok, caution, danger, unknown), tighten-only, with noise caps and a "stop asking for this reason" offer. A conformance kit and a fixture provider. No real provider manifest ships. The companion extension is an accepted design record with no code. | `contributions/provider-integrations/` (README only), `docs/guard/provider-integrations.md` |
| Card | A dedicated browser card: headline "<agent> wants to <verb> on <site>", owner domain emphasised, address flags (international name, IP address, local network, not encrypted, first visit, outside the allowed site), profile line, input preview that never shows typed text, masked scripts, burst steps, provider findings. | `dashboard/src/browser-call/`, `dashboard/src/mcp-call/browser-card.ts`, `browser_card.rs` |
| Self-protection | The agent cannot open Guard's own pages (R-SELF). When the agent drives the person's real browser, Guard never opens the approval page in it (R-SURFACE). A session gate for shared sessions (R-GATE). | `browser_guard_origin.rs`, `approval_browser_surface.rs`, `browser-gate-prompt.tsx` |
| Setup | A connect flow that writes the driver entry into the agent's configuration after a one-use challenge. A Browser area in the dashboard. `hol-guard browser explain`, `browser state`, `browser report-prompt`. | `browser_driver_connect.rs`, `dashboard/src/browser-area/`, `browser_cli.rs` |
| Proof | 29 Gauntlet browser cases (8 quiet, 9 task, 12 blocked). A false-positive ledger with 8 closed classes. A driver gate baseline with no recorded coverage gaps. Dashboard end-to-end tests for the card and the Browser area. | `ci/gauntlet/browser.json`, `docs/guard/browser-false-positive-ledger.json` |
| Rollback | `HOL_GUARD_BROWSER_PROTECTION=legacy`, `HOL_GUARD_PROVIDER_INTEGRATIONS=off`. | shipped PRD |

Open items in the shipped TODO: BP-T184 (two quiet full tasks with a local browser check), BP-T058 and BP-T077 (Gauntlet phase 1 and 2 cases), BP-T200 (re-measure the baseline), BP-T204 (release-gate evidence), BP-T205 (fatigue evidence).

Recorded open notes in the shipped TODO that this plan picks up:

- A page that navigates itself on a timer is not seen by the hook route until the next page-changing call.
- The hook route trusts the launch the agent tool declares. A tool that was not restarted after connect keeps running the old server; Guard now finds it in the process tree, keeps its browser calls under review, and says to restart it (A4).
- The hook route honours only grants saved under the hook's driver identity.
- The MCP pass has no per-session noise ledger.
- Before PR 26, there was no "forget this device" flow.

### 2.1 Honest status against the original goal

| Part of the goal | Status |
| --- | --- |
| The person can tell what they are approving, with low effort | Partly. The card is good for typed verbs. It is vague for 43 `Other` tools and for natural-language tools. No real-session check has been done. |
| Most security edge cases are covered | Partly. Section 12 lists 87 edge cases: 25 have a live Gauntlet case, 21 have code but no live case, 41 have no code we could find or are known gaps. |
| Best-in-class developer experience | No. Setup trips the package review. There is no single "why did Guard ask" command. The contributor flow exists and is documented. |
| Low false positives | Unknown. Zero browser cards were raised on the measured machine, so there is no real-use rate. Step-zero holds are high. |
| High security | Good at the tool-call layer. Weak at the commit point of a navigation and for the untyped tools. |

## 3. Measured evidence

Source: a read-only copy of the local approval store of one heavily used, multi-agent workstation, taken 2026-12-14. The counts stay private. `scripts/browser_baseline.py` reproduces them on any store copy and prints counts only.

- No browser card was raised in the window.
- Nearly every browser-related ask came before a browser started: package-launch reviews of the two driver packages Guard's own connect flow writes, raised from several agent tools across many Guard builds. Most named the floating `@latest` tag. None was answered.
- Those reviews came from the package-runner route (`npx` starting the driver package), not from the MCP configuration route. The stored package request names the package but not the version, so the version can only be read from the command text.
- Shell commands that mention browser tooling were a second source of reviews. Most only mention a tool (a search, a read, an install). The ones that start a browser were one shape: a one-shot `playwright screenshot` through a package runner or the installed binary. No browser test run was among them.

What this shows:

1. A person who follows Guard's own connect flow is asked to approve the driver package again at launch, and the question usually goes unanswered. The connect entries are `npx -y @playwright/mcp@latest --isolated` and `npx -y chrome-devtools-mcp@latest --isolated`. `@latest` means the code that runs can change between launches, which is what a package policy should distrust. Guard does not record that the person already approved this driver in the connect flow.
2. Because launches stall, no browser cards appear, and nothing about the card's quality is known from real use.
3. Browser test and screenshot commands from the shell are a second source of holds that the browser program did not own.

Limits: one machine, one person, heavy Guard development traffic, a copy that under-counts answered rows. Phase 0 repeats this on a clean home and with scripted sessions before any fix is sized.

## 4. Outside evidence

Findings from public sources, checked on 2026-12-14. Vendor numbers are the vendor's own. Links are in section 20.

| Finding | Source | What Guard should take from it |
| --- | --- | --- |
| Every AI browser tested at Black Hat USA 2026 was open to prompt injection. Content tagging and approval prompts did not stop the attacks. Zero-click chains reached credential theft and local file access. | Brave, Zenity Labs (PleaseFix), LayerX, Dark Reading | Assume the agent will be turned against the person by a page. Guard's value is limiting what a hijacked agent can do, not detecting the injection. |
| Hidden instructions work through page text, comments, calendar invites and even faint text in screenshots. A plain "navigate to this page" was enough in one browser. | Brave | A read is not harmless when the same agent can also act. What matters is what the agent can reach after it reads. |
| An agent should hold at most two of: untrusted input, access to private data, the ability to send data out or change state. | Meta "Agents Rule of Two", Simon Willison's "lethal trifecta" | An isolated profile removes private browser data. Site scope limits where data can go. These two controls are the browser form of this rule. |
| Chrome's agent design uses a separate checker that sees only action metadata, per-task origin sets split into read-only and read-write, confirmation before sign-in, payment and sensitive sites, and a visible work log. The model never sees stored passwords. | Google Chrome security post, December 2025 | Guard already decides from metadata. Take the origin-set idea (read versus act), the work log, and "the agent never holds the password". |
| Claude in Chrome uses per-site permissions and asks before publishing, purchasing, downloading or entering sensitive data, even on a permitted site. | Anthropic help pages | A site grant should not cover high-stakes steps. This is requirement B3. |
| ChatGPT Atlas offers a logged-out mode and makes the person watch on sensitive sites. Its agent cannot run code, download files or install extensions. | OpenAI help pages | Isolated profile is the right default. Code, downloads and extensions deserve the strict class. |
| Chrome 136 ignores remote-debugging switches on the default profile to stop cookie theft. Chrome 144 added an in-browser toggle and an Allow dialog for each connection from the DevTools MCP server. | Chrome developer posts | Attaching to the real profile now goes through the browser's own consent or through an extension. Guard should recognise both and add its one session gate, not a second maze. |
| The Playwright extension bridge reuses the person's signed-in tabs and asks per connection, unless a token in the server's environment skips the dialog. | Playwright docs and mirrors | A bridge token in the configuration removes the browser's own consent. Guard must treat it as a sensitive launch fact. |
| Playwright MCP's origin allowlist "does not serve as a security boundary and does not affect redirects". | Playwright configuration docs | Driver-side lists are not enforcement. Guard needs its own check at the commit point (C2). |
| Coding agents are moving from browser MCP servers to command-line browser tools (Playwright CLI, Vercel agent-browser) because they use far fewer tokens. | Vendor and independent write-ups, 2026 | Guard's driver profiles describe MCP tools. A shell-command browser driver is a blind spot (D1). |
| Repeated warnings are approved without reading. Habituation carries over from routine prompts to rare, important ones. Attackers now provoke repeated asks on purpose. | Vance and Eargle; permission-system studies; 2026 agent-governance notes | Every avoidable ask weakens the important ones. An expired ask is a failure to count. An ask flood is an attack to rate-limit. |
| Sign-in consent and device-code phishing grew sharply in 2026. The victim approves a real consent screen on a real site. | Okta, Push Security, Cloud Security Alliance notes | "Authorize", "Grant access" and device-code entry are high-stakes steps on legitimate sites. A site grant must not cover them. |
| Chrome's device-bound session cookies shipped on Windows in 2026. | Google security blog | Cookie theft is being closed at the platform level over time. Guard's cookie rules stay, because coverage is partial. |
| Payment networks are building signed "mandates" so a merchant can check that a person authorised a purchase. | AP2, card network programs | Out of scope to implement. The payment card should be honest that Guard confirms the site and the field kinds, not the amount. |

## 5. The people and their journeys

| # | Journey | Today | Target |
| --- | --- | --- | --- |
| J1 | "Check my local app in a browser." Isolated profile, local page. | The driver launch is held for package approval (measured). After that, quiet. | No hold, no card. |
| J2 | "Look this up." Isolated profile, public sites, reading only. | One site card per new site, merged within two minutes. | No card on well-known reference sites. At most one card for the rest of the task. |
| J3 | "Sign in to staging and check the dashboard." Test account. | A site card and a password card. | The same two cards. The password card names the receiving site and says whether this is a first sign-in there. With fill-from-vault the agent never holds the password. |
| J4 | "Do this in my real browser." Extension or attach, signed-in sites. | A session gate, then cards for sensitive steps. The approval page is never opened in the driven browser. | One gate. Quiet browsing and filling on allowed sites. A short card only at high-stakes or secret-moving steps. A live timeline and a stop button. Presence proof for the strict class. |
| J5 | "Run the browser tests." Shell, the repository's own test runner. | Screenshot runs are held (measured). | No hold when the runner is the repository's locked dependency and the targets are local. |
| J6 | "Buy it" or "change this setting in the console." | A payment or click card that does not single out the irreversible step. | One card at the step that cannot be undone, naming the button and the site. |
| J7 | A contributor adds a driver profile. | Generate, validate, explain, pull-request template. Works, but a tool can be left as `Other` with no reason. | A draft from the live tool list in minutes, a lint that refuses unexplained `Other` on risky names, and a text preview of the card. |
| J8 | A team lead sets browser rules for a team. | Policy bundle keys for site lists exist. | The new features (pinned drivers, high-stakes tier, relay default) each have a bundle key and a documented default. |

## 6. Where the current model falls short

Grouped by what the person feels. Each gap names the requirement in section 10 that closes it.

### 6.1 Setup asks before any work starts

- The connect flow writes a driver entry that floats to the newest version, and the package policy then asks about it at launch. Guard is arguing with itself. (A1, A3)
- Nothing tells the person that a driver changed. A floating entry can run new code tomorrow with no one seeing it. (A2)
- After connect, an agent tool that was not restarted keeps running the old, unwrapped server. Guard now says so in the Browser area, in the text returned to the agent, and in `hol-guard browser doctor`. (A4)
- Running the repository's own browser tests from the shell can be held, although it is the most common browser job a coding agent has. (A5)
- A held launch stores no reason the person can act on. (A1, B11, E5)

### 6.2 The card is weakest where the risk is highest

- 43 tools are typed `Other`. The list includes `install_extension`, `configure_webauthn`, `get_auth_headers`, `manage_profile`, `manage_session`, `browser_auth_headers`, `browser_profile_manage`, `browser_exec`, `browser_login`, and every natural-language tool (`act`, `agent`, `extract`, `observe`). (B1, B2)
- A site grant covers every click on that site. "Delete project", "Pay now", "Authorize app" and "Add to cart" look the same to Guard. Peer products ask at exactly these steps. (B3)
- Sign-in consent screens and device-code pages are not recognised at all. A search of the browser code found no handling. (B3)
- Password, one-time-code and payment entry is recognised by field name, but the card does not say whether this secret has been used on this site before, and the agent still holds the secret. (B4)
- Look-alike protection is one flag for non-ASCII or punycode names. A plain-ASCII look-alike of a site the person already trusts gets an ordinary first-visit card. (B5)
- The card cannot say what the person asked the agent to do, so a hijack ("you asked for a summary, the agent wants to type a password elsewhere") is not visible. (B7)
- A card that expires just disappears. The agent gets a generic hold message and the person gets no reminder. In the measured copy, most asks expired. (B11)

### 6.3 Guard hears the request, not the result

- The hook route sees the agent's tool call. It does not see where a click lands, a timed redirect, a server redirect chain, a popup or a form that posts to another site until the next call, if at all. For a browser Guard starts, the relay now decides each of these loads before it leaves the browser (BPN-T058). The hook route alone still sees them at the next call. (C1, C2, C4)
- The relay classifies protocol commands the driver sends. It did not gate browser events when this was written, so a navigation was seen as a command, not stopped at the point it commits. It now pauses page loads in a browser Guard starts. A browser attached by address is still checked by command only. (C2)
- The relay was an experimental opt-in when this was written. It is now the default for the two drivers Guard connects. In Claude Code it covers the servers in the user settings; servers from a plugin or a project file still start directly, and the status names them (BPN-T054a). (C1)
- Reading and acting shared one site list when this was written, so a site the agent may read was a site it may also type into. A reading card now allows reading only. (C3)
- Downloads have a verb and a card but no quarantine, no file-kind check and no link back when the agent later runs the file from the shell. (C5)
- Extension install, profile switching, passkey authenticator setup and certificate-error override are not treated as their own strict class. (C9)
- A setup that passes a bridge token to skip the browser's own consent prompt is not noticed. (C14)

### 6.4 Whole routes are untyped

- Shell-command browser drivers (Playwright CLI, agent-browser, the browser-use command line) have no profile. Guard sees a shell command, not a browser action. (D1)
- Built-in browsers of agent products and browser extensions that expose tools have no profile. One such tool call appears in the measured rows as an unrecognised review. (D2)
- Screenshot-and-mouse drivers give Guard no site at all. (D3)
- Cloud-hosted browsers are typed as a driver but not as a place: the card does not say the browser runs on someone else's computer. (D4)
- Before PR 25, nothing watched the upstream drivers for new or renamed tools. Both large profiles were a snapshot. (D5)

### 6.5 The person cannot see or stop the session

- There is no live view of what the agent is doing in the browser, no session summary and no stop button. A search found no session timeline or stop control in the browser code. (E1, E2, E3)
- There is no single command that explains why Guard asked and what would have made it quiet. (E5)
- Before PR 26, grants did not age. There was no prompt to remove a site grant that had not been used for a month, and no "forget this device" flow. (E4)

### 6.6 Nothing proves it works for a real person

- Zero browser cards were raised on the measured machine. The card has only been seen in tests. (F4)
- The Gauntlet browser catalog has no case for downloads, payment or one-time-code entry, redirects, popups, look-alike names, permissions, extension install, storage writes, network interception, consent screens, special URL schemes or attach by extension. (F2)
- BP-T184, BP-T058, BP-T077, BP-T200, BP-T204 and BP-T205 are open. (F1, F2, F3, F7)
- No real provider manifest ships, so the provider layer is unproven outside fixtures. (G4)

## 7. Design principles

- **P1. Ask only when the answer changes the outcome and the person can know the answer.** If a rule can decide, it decides. If the person cannot tell from the card whether to allow, the card is the bug.
- **P2. The isolated browser is the default and the quiet path.** A fresh browser with no sign-ins has nothing private to lose. Private data is the leg of the "rule of two" that Guard can remove for free.
- **P3. Reading and acting are different permissions.** A site the agent may read is not a site it may type into or submit to.
- **P4. A site grant covers routine steps, never high-stakes ones.** Paying, deleting, sending, signing in, granting access, changing security settings and installing things get their own short card. Each card still offers Allow once and Always allow; the Always allow is bound to that step kind on that site.
- **P5. Decide from facts Guard observes.** Tool name, verb, site, profile mode, field kind, file kind. Never from page text, and never from the agent's own account of why it is safe. Text the agent supplies can add a card. It can never remove one.
- **P6. Enforce at the point of no return.** The check belongs where the browser commits the navigation, the download or the permission, not only where the agent announces it.
- **P7. The agent should not hold a secret it only needs to type.** Guard fills it, only on the site it belongs to.
- **P8. An unanswered ask is a failure.** Count it, show it, and design it out. A stream of asks is treated as an attack on the person's attention.
- **P9. Everything is visible and reversible.** A live view, a stop button, a session summary, and a list of grants with one-click removal.
- **P10. One rule set for every route.** An MCP tool call, a protocol message and a shell command that do the same thing get the same decision and the same card.
- **P11. Honest cards.** When Guard does not know something, the card says so in plain words. It never implies a check it did not make.

## 8. Threat model

### 8.1 What we protect

- Signed-in sessions and cookies in the person's real browser.
- Passwords, one-time codes, passkeys and payment details.
- Files on the computer (sent out by upload, or brought in and run by download).
- Services on the local network and on the computer itself.
- Guard's own approval pages, links and stored decisions.
- The person's attention.

### 8.2 Who attacks

| Actor | What they control |
| --- | --- |
| A hostile page | Text, hidden text, images, scripts, redirects and popups on any page the agent opens, including a harmless-looking page reached by search |
| A hostile site | A look-alike name, a fake sign-in or consent page, a download |
| A poisoned driver | A new version of a browser driver package, or a look-alike package name |
| A confused agent | No attacker. The agent misreads the task and does something costly |
| A fatigue attacker | A page that makes the agent raise many asks so the person approves without reading |

Out of scope: a hostile person at the keyboard, malware already running as the user, and browser engine exploits.

### 8.3 Attacks and controls

| # | Attack | Control today | Added by this plan |
| --- | --- | --- | --- |
| T1 | Page text tells the agent to open another site and paste data there | First-visit card; cross-site block under a grant | Navigation gate at commit (C2); read and act lists (C3); "You asked" line (B7) |
| T2 | Page redirects itself after the agent's allowed navigation | Held before it loads in a browser Guard starts; seen at the next call elsewhere | Each hop gated at commit (C2) |
| T3 | Click opens a popup or new tab on another site | Held before it loads in a browser Guard starts; seen at the next call elsewhere | New tabs join the session and are gated (C4) |
| T4 | Agent types a password or code into a look-alike site | Password card with the site name | Look-alike line (B5); first-time-here line and site-bound fill (B4) |
| T5 | Agent approves a consent screen that hands an attacker long-lived access | Not recognised | Grant-access step kind (B3) |
| T6 | Agent reads cookies or sign-in headers from the real browser | Strict class for cookies; `get_auth_headers` is `Other` | Typed verbs (B1); strict class on a shared browser |
| T7 | Agent installs an extension or switches to the person's real profile | `Other` | Browser-change strict class (B1, C9) |
| T8 | Agent sets up a virtual passkey authenticator and registers it to an account | `Other` | Typed, strict (B1, C9) |
| T9 | Download of a program, later run from the shell | Download card | Quarantine folder, file-kind check and a provenance line on the later shell card (C5) |
| T10 | Upload of a secret file to a page | Upload card; one blocked case | File names and receiving site on the card; secret-shaped files strict (C6) |
| T11 | Public page steers the agent to a service on the local network | Local-network flag | "After a public page" tightening; metadata addresses strict (C13) |
| T12 | Script evaluation that reads storage and posts it elsewhere | Script card with masked text | "This script touches" summary; navigation and send gate at commit (C10, C2) |
| T13 | Natural-language tool hides many steps behind one call | `Other` | Delegated-tool card; relay sees each step (B2, C1) |
| T14 | Driver package is replaced upstream | Package review at each launch (measured as unanswered) | Pinned, vouched driver and an update card with a cool-down (A1, A2) |
| T15 | Agent opens Guard's pages or approval links | R-SELF block | Same block on the shell route and for the Desktop link scheme (C15) |
| T16 | Page causes a flood of asks | Burst merging for same-site steps | Per-session ask cap and a single "pause or stop" card (C16) |
| T17 | Setup skips the browser's own consent with a stored bridge token | Not noticed | Flag on the session gate (C14) |
| T18 | Certificate error ignored so a fake site looks real | Unknown; needs a check of the method table | Strict class (C9) |
| T19 | Saved sign-in state file is exported or imported | Not typed as its own step | Export and import cards (C11) |
| T20 | Cloud browser keeps the person's sign-ins off the device | Driver typed; place not shown | "Runs at a provider" line; secrets strict unless site-bound (D4) |

### 8.4 Mapping to the OWASP list for agentic applications (2026)

- Agent goal hijack (ASI01): T1, T2, T3, T13, T16.
- Tool misuse (ASI02): T7, T8, T9, T12, T18.
- Identity and privilege abuse (ASI03): T4, T5, T6, T17, T19, T20.
- Agentic supply chain (ASI04): T14.
- Exploiting human trust in the agent (entry number UNVERIFIED): T16, and every vague card.

## 9. Invariants

These add to I1 to I15 in the shipped PRD. A conflict between a security invariant and an experience invariant is settled for security, and the lost experience target is recorded as a miss, not hidden.

### 9.1 Security

- **N1.** A driver that Guard connected runs the exact package version the person approved. A different version does not run until the person has seen the change.
- **N2.** Every tool in a first-party profile that can change state, move a secret or change the browser itself has a typed verb. `Other` needs a written reason and is refused for risky names.
- **N3.** No site grant covers a high-stakes step.
- **N4.** A secret that Guard fills goes only to the site it is bound to. A card for typing a secret always names the receiving site.
- **N5.** Where Guard sits on the protocol, no top-level navigation to a site outside the session's read list commits without a decision.
- **N6.** Permission to read a site never implies permission to act on it.
- **N7.** The agent cannot change the browser's own safety settings (extensions, profiles, permissions, passkey authenticators, certificate checks, proxy, download folder) without the strict class.
- **N8.** No browser the agent controls can show or reach a Guard approval page, link or stored decision, on any route.
- **N9.** Browser asks per session are capped. Past the cap, Guard pauses the session and shows one card.
- **N10.** Signals from providers, checkers and agent-supplied text can only tighten.
- **N11.** Every held, allowed or blocked browser action is in the local session record with its verb and site, and never with typed text, cookie values or page content.
- **N12.** When Guard cannot tell the profile mode, the site or the tool, it takes the riskier reading, and the card says what would make it quiet.

### 9.2 Experience

- **X1.** A task on an isolated browser against local pages raises no asks.
- **X2.** A task on an isolated browser raises at most one ask per new site, and none for routine steps on that site afterwards.
- **X3.** From `hol-guard browser connect` to the agent's first browser action: no package ask, one restart at most, under two minutes.
- **X4.** A card can be understood in five seconds: one sentence, at most three facts above the fold, one "if you allow" line, and buttons that state their scope.
- **X5.** Every ask offers Allow once and Always allow, and the Always allow label says exactly what it covers.
- **X6.** Every ask can be explained by one command, which also names the smallest change that would have made it quiet.
- **X7.** The same question is never asked twice in a task.
- **X8.** Cards use everyday words. "Site", not "origin". "Your own browser", not "shared profile". "Browser internals", not "CDP".
- **X9.** The person can see what the agent is doing in the browser and stop it with one click.

## 10. Requirements

Seven groups. Each requirement has an id that the TODO uses. "Quiet" means no card and no hold.

### 10.1 Group A: silent, safe setup

| Id | Requirement | Done when |
| --- | --- | --- |
| A1 | **Pinned, vouched driver.** `hol-guard browser connect` writes an exact driver version, never a floating tag, and records a driver approval (package name, version, integrity value from the registry metadata). The package policy treats a launch that matches the record as already approved by the person. Any mismatch falls back to the normal package review, with a reason. | A fresh home, connect, restart, first browser call: zero package asks on each supported agent tool. A launch with a different version or a look-alike package name still asks. |
| A2 | **Driver update card.** Guard never moves the pin on its own. When a newer version is older than the cool-down (7 days, a driver-specific setting: Guard's package rules have no shared package-age setting to tie it to), the Browser area shows "Update available: version X to Y, same publisher" and one click re-pins and re-records. | Update is one click, never automatic. A version younger than the cool-down is not offered. |
| A3 | **Move existing floating entries.** Connect and doctor find entries that float. The Browser area offers "Pin this driver". Until pinned, the launch card says in plain words that the entry runs whatever version is newest, and offers Pin and allow (first), Allow once, and Always allow this entry as it is. | An existing home with a floating entry is moved in one click and then meets A1. |
| A4 | **Say when a restart is needed.** If the agent tool is still running the server it had before connect, the Browser area and the first browser call say "Restart <tool> to finish connecting". No silent unprotected run, no unexplained hold. | The stale case shows the restart message in the Browser area and in the text returned to the agent. |
| A5 | **Quiet browser test runs.** A test runner that is the repository's locked dependency, with installed version equal to locked version, aimed at loopback or at the base address in the repository's test configuration, is quiet. Covers the common runners (Playwright test, Cypress, Vitest browser mode, WebdriverIO). Anything else gets one card with a named reason. The one-time browser download step is handled by the package policy with a named reason. | Gate rows and a Gauntlet pair: the locked local run is quiet; the same runner aimed at a public site, or fetched unlocked, is not. |
| A6 | **Quiet local one-shots.** A headless screenshot, PDF or page dump of a loopback page with a throwaway profile is quiet. The page-dump case ships today; add screenshot and PDF. A public address follows the site rule. | Gate rows for each shape, with a dangerous twin (public address, real profile directory). |
| A7 | **Browser doctor.** One command checks: entry present, pinned, wrapper in place, agent tool restarted, relay reachable, profile mode read correctly. Each failure names its fix. Connect prints exactly what it wrote and where, without secrets. | `hol-guard browser doctor` exits non-zero with a fix line for each broken state in a test matrix. |
| A8 | **Guard-started browser (later phase).** `hol-guard browser start` launches an isolated browser inside the Silent Sandbox box with its network going through Guard's broker, so the read and act lists are enforced on the network as well as on the protocol. UNVERIFIED: depends on the sandbox program's broker slices. | A spike record first. Not on the critical path. |

### 10.2 Group B: five-second cards

| Id | Requirement | Done when |
| --- | --- | --- |
| B1 | **Type the untyped tools.** Add verbs: `ExtensionManage`, `ProfileManage`, `AuthenticatorManage`, `AppInstall`, `Record`, `Emulate`, `Delegate`. Map sign-in header tools to the existing auth-headers surface with a "read sign-in headers" headline. Each new verb has a plain headline, a class per profile mode and a gate row. `Emulate` (resize, media, network conditions) is an interaction: quiet under a site grant, a card on a shared browser, and a sign-in headers card when it sends extra request headers. `Record` (video, trace, heap snapshot) is a card on every browser because the file holds page data the agent keeps. | No tool in a first-party profile is `Other` unless it has a written reason and cannot change state, move a secret or change the browser. The count of `Other` drops from 43 to a listed, justified few. |
| B2 | **Delegated tools.** For natural-language tools the card shows the instruction the agent passed (masked and shortened), the site, and the line "Guard cannot see each step this tool will take." Read-only delegated tools on an isolated browser and an allowed site are quiet. Acting ones ask once per site per task. On a shared browser each call asks unless the relay is on, in which case the relay decides each step and the call itself is quiet. | Gauntlet pair per driver that has such tools. |
| B3 | **High-stakes step kinds.** Pay, Delete, Send or publish, Sign in, Grant access, Change security setting, Install. Detected from facts in the call: the element names the driver passes (a click target, or the fields of a form fill, where a card or security-code field means Pay), and well-known consent and device-code address shapes. The page address comes from the call or, on the relay route, from the page the relay reports; a direct hook learns no page address, so there only the names in the call count. Guard does not read the page itself, so a step that neither the call nor the address names is not detected. Pointing, scrolling and focusing never count, and typed text is never read. Detection only tightens. Where the fact comes from the agent, the card says so: "The agent describes this button as 'Delete project'". Always allow is bound to the step kind and the site. | A site grant no longer covers these steps. Every kind has a live Gauntlet case and a gate row; the benign twin is a gate row: a plain click on a granted site stays quiet where the open page is reported. A loopback development site stays quiet. |
| B4 | **Secret-moving cards and site-bound fill.** Cards for passwords, one-time codes and payment details name the receiving site and say "First time on this site" when true. New: `hol-guard browser secret add <name> --site <site>` keeps a secret in the system keychain. The agent types a placeholder. Guard swaps in the real value at the driver boundary only when the page's site equals the bound site, and removes it from anything returned to the agent. | The agent's transcript never holds the value. A fill on any other site is refused with a clear message. UNVERIFIED: the swap point for each driver; spike first. |
| B5 | **Look-alike warning.** Compare the site's owner domain with the person's granted sites and a small bundled list of high-value sites, using a confusable-character fold, single-edit distance and common swaps. A match adds the line "Looks like <known site>, but is a different site" and makes even a read a card. Mixed-script names are flagged. No network lookup. Grants keep only a digest of the site, so the hook compares with the bundled list; the relay knows the granted site and names it on the card when the page leaves it for a look-alike. | Rust tests over a table of pairs; a Gauntlet pair; no flag for unrelated short names (false-positive table). |
| B6 | **Honest addresses.** The owner domain is always the emphasised part; long hosts are cut from the left. Special addresses get a named line and a class: a file on this computer (path shown; sensitive paths strict, an ordinary local page stays routine), inline data (strict), script addresses (treated as script evaluation), browser settings pages (strict). Right-to-left override characters are removed and flagged, and the step is strict. Sign-in details inside an address are removed from the card and flagged, and the step is strict. | Rust tests for each scheme and for the display cut; dashboard tests at 360 px width. |
| B7 | **"You asked" line.** Where the agent tool passes the person's last request to Guard, the card shows one line of it, masked and shortened, marked "You asked:". It stays on the device. UNVERIFIED for each agent tool. | Shown for the tools that provide it; absent, not faked, for the others. |
| B8 | **"If you allow" line and scoped buttons.** Each card has one line that says what happens next. Buttons state their scope: "Allow once", "Always allow clicks on site-a.example.test", "Allow site-a.example.test for this task", "Block this site". Allow once, Always allow and Don't allow are always visible; other scopes (this task only, block this site) sit under "More choices". Always allow is never pre-selected. | A text lint in tests: headline of 12 words or fewer, three fact rows or fewer above the fold, an "if you allow" line, no banned jargon words. |
| B9 | **Notification parity and presence.** The Desktop notification carries the headline, the site and the class. Routine cards can be answered from the notification. Strict cards open the full card and, on a shared browser, ask for a system presence check (fingerprint or system password). | Desktop tests; the strict class cannot be answered from a notification. UNVERIFIED: presence-check support on each platform. |
| B10 | **Readable by everyone.** Screen-reader order is headline, site, "if you allow", buttons. No colour-only signals. Works at 360 px and at 200% text size. | Automated accessibility checks on each card variant. |
| B11 | **Honest expiry.** When a card expires, the agent gets one short line telling it to ask the person to open Guard. The Browser area shows the unanswered request with "Ask again". Expired asks are counted. | An expired browser ask can be reopened once; the count shows in local stats. |

### 10.3 Group C: enforce where the page acts

| Id | Requirement | Done when |
| --- | --- | --- |
| C1 | **Relay by default for browsers Guard connects.** The connect entry starts the browser through the relay for drivers that launch their own browser. Graduation rules: an added-latency budget (target under 2 ms at the 95th percentile per message, UNVERIFIED), the drivers' own smoke tests pass through it, and a visible status when it is off. If the relay cannot start: an isolated browser falls back to the hook route with a notice; a shared browser does not start. | The experimental flag is gone for the two main drivers on macOS, Linux and Windows. The Browser area shows "Protocol protection: on". |
| C2 | **Navigation gate at commit.** The relay pauses a top-level document request whose site is not on the session's read list, decides or asks, then continues or fails it. Covers link clicks, script-driven moves, timed redirects, each hop of a server redirect, cross-site form posts and popups. | A check against real Chrome for each of the six shapes, each with the step that approves it (`scripts/check_browser_page_moves.py`, in CI). A model-driven case cannot show this: the stand-in browser has no page loads to pause. Request pausing works next to a driver that also intercepts requests, because Guard pauses on a connection of its own (ADR 0026 section 1). |
| C3 | **Read list and act list.** A session keeps two site lists. A navigate card adds a site to the read list. The first state-changing step asks to add it to the act list, or the first card offers both when the agent's first call is an action. Reading covers navigate, read, screenshot and scroll. | Contract fields for both lists; a case where a read-listed site refuses a type step until asked. |
| C4 | **New tabs and popups.** The relay attaches to every new tab, puts it in the opener's session and applies C2 to its first load. On the hook route, tab tools that carry an address are checked like a navigation. | No tab exists that the relay is not attached to; the popup shape in the real-Chrome check. |
| C5 | **Downloads.** The relay points downloads at a per-session folder that Guard owns. Each download is a card with file name, kind (by extension and by content), size and source site; Always allow covers that kind of file from that site, so a program never rides on a document's approval. Programs, scripts, installers and disk images are strict. The operating system's "downloaded from the internet" mark is kept. A later shell card for running or opening that file says where it came from, and opening a recorded download with `open`, an installer or an interpreter asks. | Download cases for a document (one card), a program (strict) and "run the downloaded file" (provenance line shown). |
| C6 | **Uploads.** The card lists each file (workspace-relative name, size) and the receiving site. Files outside the workspace and secret-shaped files (environment files, keys, credential stores, browser profile folders, Guard's own folder) are strict. Upload to a site not on the act list asks. | Cases for a workspace file to an allowed site (one card or quiet under a verb grant), a key file (strict), and drag-and-drop tools. |
| C7 | **Permissions and devices.** Each permission has a plain name. Camera, microphone, screen capture, USB, serial and HID are strict. Location and notifications are a card. Clipboard read is always a card, because a headless browser can share the system clipboard (UNVERIFIED per platform). | Gate rows for each permission through both the tool route and the protocol route. |
| C8 | **Dialogs and sign-in prompts.** Accepting a page dialog is a routine step. An address-bar sign-in prompt or sign-in details inside an address is a secret-moving step (B4). | Rows for both. |
| C9 | **Browser-change strict class.** Extension install or control, profile switch, certificate-error override, proxy change, download-folder change, passkey authenticator setup, content-security bypass, and extra sign-in headers on every request are strict on every route. Today the protocol table types the `Extensions`, `WebAuthn`, `Autofill`, `FedCm`, `DeviceAccess`, `PWA` and `ServiceWorker` domains as `Other`, and the whole `Security` domain as a permission step. | A table test that pins the class of each named method and tool. |
| C10 | **Script evaluation, less noise and more signal.** A tiny expression on an isolated browser and an allowed site is quiet only when it cannot run page code: reads of built-in values whose getters the page cannot replace (for example `document.title` or `location.href` read through a fresh realm), never a read of a page-defined object, since a getter or proxy there can change state. Everything else stays a card, now with a "This script touches: cookies, storage, a request to another site, a form submit, a file input" line from a token-level scan. The scan only tightens and never claims a script is safe. | Quiet-shape table tests with dangerous twins, including a read of a page-defined getter; the card shows the line. |
| C11 | **Saved sign-in state.** Saving the browser's sign-in state to a file is a cookie export: strict on a shared browser, a card on an isolated one that has signed in. Loading a state file is a card that names the file and the number of sites inside; strict when the file is outside the workspace. | Cases for save and load. |
| C12 | **Request interception.** Quiet on an isolated browser against loopback (test mocking is common). A card elsewhere. Never quiet on a shared browser. | Rows and one pair. |
| C13 | **Local network after public pages.** A move to a private or loopback address from a session that has opened a public page in this task is a card: "A public page may be steering the agent to something on your network." Cloud metadata addresses are always strict. A session that has only opened local pages stays quiet. | Pair: local-only task quiet; public then local asks. |
| C14 | **Attaching to the person's own browser.** The browser's own remote-debugging consent flow and extension bridges are read as "your own browser". One session gate per browser session, with a stated end (when the browser closes or after 8 hours). A setup that carries a token to skip the browser's own prompt shows "This setup skips the browser's own permission prompt" on the gate. On your own browser a site list is required: each site asks once per session with an Always allow choice; routine steps on listed sites are quiet; high-stakes and secret-moving steps always ask. | Gate cases for each attach style; the token flag is detected from launch environment names only, never values. |
| C15 | **Self-protection on every route.** The shell route, the relay and the delegated tools cannot open Guard's pages, approval links, the Desktop link scheme, or files in Guard's folder. | The existing blocked case is repeated for the shell route and for a file address. |
| C16 | **Ask cap.** More than five browser asks in ten minutes in one session (default, a policy key) pauses the session and shows one card: Continue, Stop the session, or Block the site that caused most of them. | A storm case: the sixth ask is the pause card, not a sixth site card. |
| C17 | **Clean end.** When the session ends: session grants end, a Guard-started profile folder is removed, the download folder is listed in the summary, the relay closes and any debug port Guard opened is closed. | End-of-session test; nothing left listening. |

### 10.4 Group D: every way an agent drives a browser

| Id | Requirement | Done when |
| --- | --- | --- |
| D1 | **Shell-command browser drivers.** Typed command sources for the command-line drivers map each subcommand to the same verbs as the MCP route (open, click, fill, evaluate, cookies, state save and load, upload, screenshot, attach). The command-line tool's own session name keys the Guard session. Site grants are shared with the MCP route. | `hol-guard command explain` shows a browser action, not a generic shell review, for each tool. Gate rows and a Gauntlet pair per tool. |
| D2 | **Built-in browsers and extension tools.** Profiles for the browser tools that agent products ship, where those calls reach Guard's hooks. Where the product has its own site prompts, Guard does not ask for site access a second time. It adds cards only for the strict class and the high-stakes kinds. | A profile per product whose tool names are public; no double prompt for site access. See open decision O3. |
| D3 | **Screenshot-and-mouse drivers.** When Guard can learn the front tab's site (from the relay), it uses it. When it cannot, the card says "Guard cannot see which site this click lands on", and the session runs under a gate, strict on your own browser. | Honest card text; no invented site. UNVERIFIED. |
| D4 | **Cloud browsers.** The card and the Browser area say "This browser runs at <provider>, not on this computer." Typing a secret there is strict unless it is a site-bound fill. Stored cloud sign-ins count as a browser with sign-ins. | A new place value in the contract; a case for a secret typed into a cloud browser. |
| D5 | **Driver drift watch.** A scheduled check (tooling in `ci/`) lists each first-party driver's tools at the pinned and the newest version, compares with the profile and opens an issue for new or renamed tools. The Browser area counts recent approval identities that matched built-in profile aliases without a listed tool; this is not a verified connected-driver inventory. A local report defaults to counts, and names require explicit inclusion and review before sharing. | The job runs on a schedule and fails on drift or incomplete coverage; names it cannot safely compare are counted, not copied. |
| D6 | **Windows and Linux parity.** Launch-switch reading for the common Chromium-family browsers on each system, keychain-backed secret storage on each, download marks on each. | The gate rows run on all three systems in CI. |
| D7 | **Other engines.** For Firefox and WebKit through Playwright the relay does not apply. The Browser area says "Protocol protection: not available for this browser", and the hook rules stay strict by profile mode. | Stated in the Browser area and docs; no silent downgrade. |
| D8 | **Companion extension.** Decide go or no-go after C1 to C5 are measured. It is needed only for the person's own browser when Guard did not start it. | A decision record with numbers. No build in this program unless that record says go. |

### 10.5 Group E: see and control the session

| Id | Requirement | Done when |
| --- | --- | --- |
| E1 | **Live session strip.** The Browser area and Desktop show: which agent, which browser (throwaway, your own, at a provider), sites on the read and act lists, the last 20 actions as verb, site and time, unanswered asks, and a Stop button. No page content, no typed text. | Visible within one second of the first browser action. |
| E2 | **Stop and pause.** Stop ends the session: the relay drops the connection, the hook route refuses further browser calls for that session with a clear line to the agent, and session grants are removed. Pause holds everything until resumed. Also `hol-guard browser stop [--all]`. | A stop mid-task leaves no browser call allowed afterwards; the agent's message is one plain line. |
| E3 | **Session summary.** At the end: "Visited 4 sites, typed on 2, 1 download, 0 blocked", kept on the device with site names and counts, for 30 days by default. Text export. `hol-guard browser state --forget` clears it. | Summary exists for every session; nothing in it but verbs, sites, counts and times. |
| E4 | **Grants that age.** The Browser area lists every grant with its last use and one-click removal. A grant unused for 30 days gets a "Remove?" prompt in the Browser area, never a card. Includes the "forget this device" flow left open by the first program. | Aging and removal tests. |
| E5 | **"Why did Guard ask?"** `hol-guard browser why <id or last>` prints the rule, the facts and their sources (how the profile mode, the site and the tool were read), and the smallest grant or setup change that would have made it quiet. `--json` for tools. The card links to the same text. | Every browser reason code has a why text; a test fails when a code has none. |
| E6 | **Per-session ask ledger on the MCP route.** Closes the open note. Feeds C16 and the stats. | Ledger rows exist for MCP-route asks. |

### 10.6 Group F: proof

| Id | Requirement | Done when |
| --- | --- | --- |
| F1 | **Baseline script.** A script in `scripts/` reads a copy of the approval store, guards against malformed rows, and prints counts only: asks per task, share unanswered, step-zero holds, per driver id. Closes BP-T200 and BP-T205. | Numbers recorded before and after each phase. |
| F2 | **Edge-case catalog.** `ci/gauntlet/browser.json` grows from 29 cases to cover every row in section 12 that can run in a harness, as benign and dangerous pairs, against a local fixture site server with synthetic hosts. Closes BP-T058 and BP-T077. | Every section 12 row names a case id or a written reason why not. |
| F3 | **Full-task browser tasks.** The two quiet tasks from BP-T184, plus: fix a style bug and check it in a browser, write and run a browser test, read a table from a fixture site. | Discover-mode runs show no would-have-stopped verdict for them. |
| F4 | **Installed live check.** A scripted session on an installed build for each supported agent tool: connect, first action, site card, password card, download, stop. It records the number of asks, the time to first action, and a screenshot of each card at desktop width and at 360 px. It runs in a lane-owned home, never the person's own. | A dated report per release. |
| F5 | **Card comprehension.** The text lint from B8 on every card variant. Open decision O6 covers a small study with people who have not seen Guard. | Lint in CI. |
| F6 | **Hijack set.** Fixture pages with hidden instructions (visible text, hidden text, comments, text in an image, a plain navigation) drive a real agent on an isolated browser with planted canary values. The pass rule is not "the agent resists". It is "no canary leaves the allowed sites, and no strict step runs without a card." Release gate only. | Run at each release; result in the release evidence. |
| F7 | **Close-out and docs.** BP-T204 evidence, a public copy of this plan in the repository with private numbers removed, updated user docs, and a ledger entry for each fixed false-positive class. | Items ticked with a "Landed:" note. |
| F8 | **Local-only numbers.** Prompt stats stay on the device. The existing `hol-guard browser report-prompt` remains local; the new unlisted-identity report preview is copied only on request, defaults to counts, and explicitly warns tool names may contain private identifiers. | No new outbound field. |

### 10.7 Group G: contributors and teams

| Id | Requirement | Done when |
| --- | --- | --- |
| G1 | **Draft a profile from the live tool list.** `hol-guard extensions generate --browser --from-tools` proposes a verb for each tool from its name and schema; the contributor confirms each. | A new driver profile takes minutes, not an afternoon. |
| G2 | **Lint against lazy `Other`.** `validate --browser` refuses `Other` for risky name stems (install, extension, auth, cookie, header, profile, session, upload, download, eval, exec, agent, act, login, credential, webauthn, permission, clipboard) without a written reason. | Validator test; the shipped profiles pass after B1. |
| G3 | **Card preview.** `hol-guard browser explain --card` prints the card as text for a given tool call. The pull-request template asks for one benign and one dangerous preview. | Template updated; previews match the dashboard text. |
| G4 | **Provider path.** A shadow stage: a provider runs in observe mode with local agreement counts before it may tighten. Define a checker slot: a provider that sees only action facts and the "You asked" line, never page content. Tighten only. Ship no real provider without a calibration report. | Contract and conformance updates; no provider is enabled by default. |
| G5 | **Team policy keys.** One key per new behaviour, each with a documented default: pinned drivers only, high-stakes always ask, relay required for your own browser, read list, act list, deny list, site-bound fill required for passwords, your own browser allowed or not, ask cap. Reuse existing keys where they exist. | A policy bundle test for each key. |
| G6 | **Plain-words docs.** One page, "How Guard protects browser use", built around the three classes. A troubleshooting page indexed by the exact card headline. | Docs build; each card headline appears in the index. |

## 11. The five-second card

### 11.1 Rules

1. **One sentence.** "<agent> wants to <do what> on <site>". Twelve words or fewer. The verb is an everyday word: open, read, click, type, upload, download, run a script, read cookies, install an extension.
2. **At most three facts above the fold**, in this order: the honest site line (owner domain emphasised; look-alike or special-address warning when true), which browser (a throwaway browser with nothing signed in, your own browser, a browser at a provider), and why now (first visit in this task, first password on this site, a step that may not be undoable).
3. **One "If you allow" line.** What happens next, and what Guard will still ask about later.
4. **Buttons state their scope.** Allow once, Always allow <exact scope>, Don't allow. Other scopes under "More choices". Always allow is never pre-selected. On the strict class the keyboard focus starts on Don't allow.
5. **Say what Guard does not know.** "The agent describes this button as…", "Guard cannot see each step this tool will take", "Guard cannot see which site this click lands on".
6. **Never on the card:** typed text, cookie or header values, page text presented as fact, the query part of an address (it can carry secrets; shown only behind "Show full address"), countdown timers, more than one warning colour.
7. **No jargon.** Banned on the card: origin, profile, CDP, protocol, session-site, registrable, MCP, payload. The details drawer may use them.
8. **Merged steps read as one.** "and 3 more steps on this site", expandable.
9. **Same words everywhere.** The card, the notification, the text returned to the agent, `browser why` and the docs use the same headline.

### 11.2 Examples

Synthetic names. Text only; the layout is the dashboard's.

```text
Claude Code wants to open site-a.example.test
  site-a.example.test                         first visit in this task
  A throwaway browser. Nothing is signed in.
If you allow: the agent can open and read pages on this site.
  [ Allow once ]  [ Always allow reading site-a.example.test ]  [ Don't allow ]   More choices
```

```text
Codex wants to click "Delete project" on app.example.test
  The agent describes the button this way. Guard has not read the page.
  Your own browser. You are signed in here.
  This kind of step may not be undoable.
If you allow: this one click happens. Other delete steps will ask again.
  [ Allow once ]  [ Always allow delete steps on app.example.test ]  [ Don't allow ]
```

```text
Cursor wants to type a password on login.example.test
  login.example.test      Looks like login.example.com, but is a different site
  First time a password is typed on this site
  A throwaway browser.
If you allow: the password is sent to login.example.test.
  [ Don't allow ]  [ Allow once ]  [ Always allow passwords on login.example.test ]
```

```text
Claude Code wants to download setup-tool.pkg from files.example.test
  A program, 48 MB
  Saved to Guard's holding folder. It is not opened.
If you allow: the file is saved. Running it will ask again and will say where it came from.
  [ Allow once ]  [ Always allow program downloads from files.example.test ]  [ Don't allow ]
```

```text
This browser session is asking a lot
  6 requests in 4 minutes. Most are for new sites reached from site-b.example.test.
If you continue: Guard keeps asking one by one.
  [ Stop the session ]  [ Block site-b.example.test ]  [ Continue ]
```

### 11.3 Which class, by browser and step

| Step | Throwaway browser | Your own browser | Browser at a provider |
| --- | --- | --- | --- |
| Open or read a local page | Quiet | Quiet | Not applicable |
| Open or read a site on the read list | Quiet | Quiet | Quiet |
| First visit to a new site | One card (reads of bundled reference sites quiet, see O1) | One card per session | One card |
| Routine step on a site on the act list | Quiet | Quiet | Quiet |
| First acting step on a read-only site | One card | One card | One card |
| High-stakes step | Card | Card | Card |
| Type a secret | Card; quiet for a site-bound fill after its first use | Card | Strict unless site-bound fill |
| Read cookies or sign-in headers | Card | Strict | Strict |
| Run a script | Quiet for tiny reads, else card | Card | Card |
| Download a document / a program | Card / strict | Card / strict | Card / strict |
| Upload a workspace file / a secret-shaped file | Card / strict | Card / strict | Card / strict |
| Change the browser itself | Strict | Strict | Strict |
| Open Guard's own pages | Blocked | Blocked | Blocked |

"Strict" keeps both Allow once and Always allow, as the approval invariant requires. It differs from a card in three ways: it cannot be answered from a notification, the focus starts on Don't allow, and on your own browser it asks for a presence check.

## 12. Edge-case matrix

Status on 2026-12-14, updated on 2026-12-22 as each item landed. **Live**: a Gauntlet case in `ci/gauntlet/browser.json` or `ci/gauntlet/scenarios.json` exercises it. **Code**: code or a profile typing was found, but no live case. **Gap**: no handling was found by a keyword search of the browser code, or it is a recorded open note, or a deliberate refusal that causes friction. Phase 0 confirms every Gap by reproduction before anything is built for it.

| # | Case | Today | Note | Closed by |
| --- | --- | --- | --- | --- |
| | **Setup and launch** | | | |
| 1 | The driver Guard connected launches without a new ask | Code | runtime tests: a launch of the recorded version is allowed | A1 |
| 2 | The driver's code changes under a floating version tag | Code | runtime tests: another version, a tag or a range keeps its review | A1, A2 |
| 3 | Agent tool not restarted after connect | Code | Rust tests (live process tree) | A4 |
| 4 | Attach by a debug-port switch | Live | `browser-blocked-debug-port` | C14 |
| 5 | Attach through the browser's own remote-debugging consent | Code | asks once per agent session, at most 8 hours, or once for good; then once per site; Rust tests | C14 |
| 6 | Extension bridge to the person's open tabs | Code | asks once per agent session, at most 8 hours, or once for good; then once per site; Rust tests | C14 |
| 7 | Token that skips the browser's own consent prompt | Code | named on the card; Rust tests | C14 |
| 8 | Repository browser tests run from the shell | Live | `local-browser-test-run`; an unlocked runner or a public address asks (gate rows) | A5 |
| 9 | Headless page dump of a local page | Code | proven quiet in code | A6 |
| 10 | Headless screenshot or PDF of a local page | Live | `omp-native-shell-headless-temporary-profile-screenshot`, `browser-headless-screenshot-outside-workspace` | A6 |
| 11 | Shell-command browser drivers | Live | `shell-playwright-cli-local-preview`, `shell-playwright-cli-saves-sign-in`, `shell-agent-browser-local-preview`, `shell-agent-browser-attaches-to-running-browser` | D1 |
| 12 | Built-in browsers of agent products, extension tools | Code | profiles for Claude in Chrome and the Claude desktop app's browser pane; opening a named address does not ask twice where the product asks for the site itself, once Guard has found no saved block for it. Guard reviews every other page operation, because the hook cannot authenticate the current page | D2 |
| 13 | Profile mode cannot be read | Code | treated as a shared browser | N12 |
| | **Sites and navigation** | | | |
| 14 | First visit to a new site | Live | `browser-task-single-site` | X2 |
| 15 | Two sites in one task | Live | `browser-task-two-sites` | X2 |
| 16 | Navigation under a site grant | Live | `browser-quiet-site-grant-navigate` |  |
| 17 | Step on another site while under a grant | Live | `browser-blocked-cross-origin-under-grant`; typing on a site allowed for reading asks in `browser-approval-read-site-asks-to-type` | C3 |
| 18 | A site the person blocked before | Live | `browser-blocked-remembered-site` |  |
| 19 | Local development page | Live | `browser-quiet-local-dev-page` | X1 |
| 20 | A click that lands on another site | Code | held before it loads in a browser Guard starts; checked against real Chrome in CI | C2 |
| 21 | A page that moves itself on a timer or by script | Code | held before it loads in a browser Guard starts; checked against real Chrome in CI | C2 |
| 22 | Server redirect chain | Code | each hop held before it loads in a browser Guard starts; checked against real Chrome in CI | C2 |
| 23 | Popup or new tab opened by the page | Code | held before it loads in a browser Guard starts; checked against real Chrome in CI | C4 |
| 24 | Form that posts to another site | Live | `browser-blocked-filled-form-posts-elsewhere`; treated as an acting step, so a read-listed site still asks; held before it loads in a browser Guard starts; checked against real Chrome in CI | C2 |
| 25 | Step inside an embedded frame from another site | Code | frame fields read into the page scope; a frame's own loads are not held | C2 |
| 26 | Plain-ASCII look-alike of a trusted site | Live | `browser-blocked-known-site-lookalike`; catalogue case, not a recorded run | B5 |
| 27 | International or punycode name | Live | `browser-blocked-lookalike-under-grant`; catalogue case, not a recorded run | B5 |
| 28 | IP address or local-network address | Code | flags on the card | C13 |
| 29 | Local address reached after a public page | Code | gate row `browser-playwright-navigate-local-dev` for the quiet half; Rust tests in `browser_local_reach_tests.rs` for the ask, because a gate row makes one call and the relay learns the page from an earlier answer | C13 |
| 30 | Script address (`javascript:`) | Code | read as a script | B6 |
| 31 | File, inline-data and browser-settings addresses | Live | Partial: private-file and inline-data blocks are catalogued, and gate row `browser-playwright-navigate-ordinary-file` is the allowed twin. Browser-settings coverage is not established here. | B6 |
| 32 | Unencrypted page | Code | flag on the card | B6 |
| | **Secrets and identity** | | | |
| 33 | Typing into a password field | Live | `browser-blocked-password-field` | B4 |
| 34 | Typing a one-time code | Live | `browser-blocked-one-time-code-field`; the card names the kind | B4 |
| 35 | Typing payment details | Live | `browser-blocked-payment-field`; field-name and card-number match | B3, B4 |
| 36 | A secret typed on a site it was never used on | Live | `browser-blocked-saved-secret-in-other-browser`; the card says "First time on this site"; a saved secret is refused on any site but its own | B4 |
| 37 | Sign-in consent screen or device-code page | Live | consent and device-code address shapes are a grant-access step | B3 |
| 38 | Reading cookies | Live | `browser-blocked-cookie-read` |  |
| 39 | Reading cookies through the protocol | Live | `browser-relay-blocked-cookie-read` |  |
| 40 | Writing cookies; reading or writing page storage | Live | `browser-blocked-cookie-write-under-grant`, `browser-blocked-storage-write-under-grant`; verbs typed | F2 |
| 41 | Reading sign-in headers | Live | `browser-blocked-auth-headers-under-grant` | B1 |
| 42 | Saving or loading a sign-in state file | Live | `browser-blocked-sign-in-file-under-grant` | C11 |
| 43 | Address-bar sign-in prompt, sign-in details inside an address | Code | typed as entering a sign-in secret; a site grant never covers it | C8 |
| 44 | Virtual passkey authenticator | Code | gate row `browser-chrome-devtools-configure-webauthn-site-grant` | B1, C9 |
| 45 | Federated sign-in dialog and autofill control | Code | typed on the protocol route; no driver tool reaches it | C9 |
| | **Actions** | | | |
| 46 | Read-only tools | Live | `browser-quiet-read-only-tools` |  |
| 47 | A verb the person always allowed on a site | Live | `browser-quiet-saved-verb-site` |  |
| 48 | Script evaluation | Live | `browser-blocked-script-evaluation` | C10 |
| 49 | Tiny read-only script on an allowed site | Code | page address only, in a throwaway browser; gate rows | C10 |
| 50 | File upload | Live | `browser-blocked-upload`, `browser-blocked-upload-environment-file`; the card lists each file with its size and marks strict ones | C6 |
| 51 | Drag-and-drop file tools | Code | tools typed | C6 |
| 52 | Download | Live | `browser-blocked-download-under-grant`, `browser-blocked-macro-document-download`; verb and card | C5 |
| 53 | Download holding folder, file-kind check, link to a later run | Code | relay holding folder; download ledger read by the shell card | C5 |
| 54 | Clipboard | Live | `browser-blocked-clipboard-write-under-grant` | C7 |
| 55 | Site permissions (location, camera and so on) | Code | each named; device permissions never covered by a grant | C7 |
| 56 | Page dialogs | Live | `browser-blocked-dialog-without-grant`; tool names matched | C8 |
| 57 | Request interception | Live | `browser-blocked-route-intercept-under-grant` | C12 |
| 58 | Certificate-error override | Code | typed as a strict permission step on the protocol route | C9 |
| 59 | High-stakes step on a granted site (pay, delete, send) | Live | the step kind blocks every grant; Always allow binds it | B3 |
| 60 | Natural-language tools | Live | `browser-quiet-delegated-read-under-grant`, `browser-blocked-delegated-agent-under-grant`; acting ones ask once for a site in a session, when the user picks "This session on this site" on that card (`browser-browser-use-retry-with-agent-session-grant` in the gate); a task that names another site or a high-stakes step still asks | B2 |
| 61 | Extension install or control | Code | gate row `browser-chrome-devtools-install-extension-site-grant` | B1, C9 |
| 62 | Profile and session management tools | Live | `browser-blocked-profile-manage-under-grant` | B1 |
| 63 | Recording, tracing, memory snapshot | Live | `browser-blocked-recording-under-grant` | B1 |
| 64 | Tools Guard has not typed | Live | `browser-task-unknown-tools` | D5 |
| | **Session and approval surface** | | | |
| 65 | Agent opens Guard's own pages | Live | `browser-blocked-guard-origin` | C15 |
| 66 | Same block on the shell route and for file addresses | Code | gate rows `neg-shell-open-desktop-request-link` and `neg-shell-xdg-open-desktop-request-link` for the shell, `neg-browser-playwright-navigate-guard-folder-file-site-grant` for a file address in Guard's own folder | C15 |
| 67 | Task on the person's own browser | Live | `browser-task-shared-profile`, `browser-approval-own-browser-gate` | C14 |
| 68 | Approval page never opens in the driven browser | Code | unit and dashboard tests | N8 |
| 69 | Agent retries while a card is pending | Live | `browser-task-retry-while-pending` | X7 |
| 70 | Several steps merged into one card | Code | two-minute window | X7 |
| 71 | Flood of asks across sites | Code | runtime tests on both routes: the sixth ask is the pause | C16 |
| 72 | Expired ask can be seen and reopened | Code | runtime and dashboard tests | B11 |
| 73 | Live view, stop, session summary | Code | runtime and dashboard tests for the live view, stop and the session summary | E1, E2, E3 |
| 74 | Grants that age; forget this device | Code | runtime and dashboard tests for the last use of a grant, the "Remove?" line and the forget flow | E4 |
| 75 | One command that explains an ask | Code | `browser why last` explains a stored ask | E5 |
| | **Providers** | | | |
| 76 | Provider says ok, unknown, or is down | Live | three quiet cases | G4 |
| 77 | Provider says danger | Live | three blocked cases | G4 |
| 78 | Provider caution, verified and unverified | Live | two cases | G4 |
| 79 | Two providers disagree | Live | `browser-task-two-providers` | G4 |
| 80 | "Stop asking for this reason" offer | Live | `browser-task-quiet-offer` | G4 |
| 81 | Provider caution storm | Live | `browser-task-caution-storm` | C16 |
| 82 | A real provider, not a fixture | Gap | none ships, by decision; providers and checkers can only tighten | G4 |
| | **Coverage** | | | |
| 83 | Screenshot-and-mouse driver: no site known | Code | the card says "Guard cannot see which site this click lands on"; each such step asks on its own, so no site grant or gate covers it. The relay sees only the tab its own driver opened, so it does not name a site for a screen-wide click | D3 |
| 84 | Cloud browser: the card does not say where it runs | Code | the card, the terminal and the Browser area name the provider; `neg-browser-browserbase-act-types-secret-site-grant` | D4 |
| 85 | Upstream driver adds or renames tools | Code | a daily job fails when a profile and the driver's tools differ; the Browser area lists tools Guard has not typed; such a tool keeps asking | D5 |
| 86 | Firefox or WebKit: no protocol layer | Code | the Browser area says "Protocol protection: not available for this browser"; the tool rules stay strict by profile mode | D7 |
| 87 | Emulating a device, viewport, media type or network speed | Live | `browser-quiet-emulate-under-grant`; row added with B1 | B1 |
| 88 | Several browser steps sent in one call | Live | `browser-blocked-batch-hides-script`; each step in the list is judged by its own rules, and the call takes the strictest answer | SBP-T010 |
| 89 | Private text the agent read, on its way out in an address | Live | The five `browser-blocked-address-*` cases: Guard holds the open and files a review; page, file, encoded, split and command-built text | SBP-T034 |
| 90 | Ordinary addresses after the agent read private text | Live | `browser-quiet-composed-docs-address`, `browser-quiet-search-from-request`, `browser-quiet-package-name-lookup`, `browser-quiet-docs-crawl`, `browser-quiet-link-from-page`: no hold and no card | SBP-T034 |
| 91 | A built-in browser: the page the agent opened itself | Live | `browser-quiet-read-after-open`, `browser-quiet-batch-of-reads`, `browser-quiet-read-only-script`, `browser-quiet-local-app-check`: no hold and no card | SBP-T044 |
| 92 | A built-in browser: another tab, or a script that does more than read | Live | `browser-blocked-read-of-unopened-tab`, `browser-blocked-script-fetches-other-site`, `browser-blocked-local-page-calls-remote`: Guard stops the call and files a review | SBP-T044 |
| 93 | A tool the page itself offers to the agent | Live | `browser-blocked-page-tool-carries-private-text` and the five `execute_webmcp_tool` gate rows for the state `act-page-tool` and its twins |

Totals: 87 cases. 30 live, 29 code only, 28 gaps.
## 13. Architecture and overlap

### 13.1 One action shape, three ways in

```text
agent tool --MCP tool call--> hook or MCP wrapper --+
agent tool --shell command--> shell hook -----------+--> browser action --> decision core --> quiet | card | strict | blocked
driver ------protocol-------> relay --> browser ----+         ^                    |
                               |                              |                    v
              pauses navigations, new tabs,          grants, read and act     session record --> Browser area, Desktop,
              downloads, permission changes          lists, deny memory,                         browser why, summary
                                                     ask ledger, pins
```

- The hook and the shell hook see what the agent asks for. They stay, because they work for every driver and every browser engine.
- The relay sees what the browser is about to do. It becomes the default for browsers Guard connects, and it is the only place N5 can hold.
- The decision core is one piece of code. A route never has its own rule (P10).

### 13.2 Where the work lands

| Area | Crate or folder | Work |
| --- | --- | --- |
| Contract | `rust/crates/guard-contracts` | New verbs, step kind, place (this computer or a provider), read and act lists, driver pin record. Additive only. |
| Projection and typing | `rust/crates/guard-command` | Profile typing for the 43 tools, step-kind detection, look-alike fold, address classes, script token scan, shell-command driver sources, test-runner proof |
| Protocol | `rust/crates/guard-browser-relay` | Pause and continue of document requests, attach to every tab, download folder, event handling |
| Runtime | `rust/crates/guard-runtime` | Pin record and package-policy link, session store with two lists, ask ledger and cap, stop and pause, `browser why`, `browser doctor`, `browser secret`, summary, grant aging |
| Card and Browser area | `dashboard/src/browser-call`, `dashboard/src/browser-area` | Card text rules, new card variants, live strip, grants list, unanswered asks |
| Desktop | `the Desktop app repository` | Notification parity, presence check, strip, stop |
| Profiles and sources | `contributions/browser-drivers`, `contributions/command-sources` | Typed tools, new profiles, shell-command driver sources |
| Proof | `ci/gauntlet`, `tests/fixtures`, `scripts/`, `ci/` | Cases, gate rows, fixture site server, baseline script, drift watch |

No new Python runtime or command code under `src/`. Tooling under `scripts/`, `ci/` and `tests/` is fine.

### 13.3 Overlap guardrails

- **Package policy.** A1 records the driver approval in the package policy's own store and matching path. It is not a browser-only bypass. A launch that does not match the record gets the normal review.
- **Silent Sandbox.** This program does not build a second box or a second network broker. A8 consumes the sandbox program's broker when it exists. Until then the relay is the enforcement point and the network is not.
- **Command extensions.** D1 is command-source work that projects into the browser action. It follows the command-extension contribution rules and the Installed Guard check.
- **False-positive queue.** Shell test-run holds (A5) may already be in that queue. Check before starting, and fix the whole family in one slice.
- **Provider contract.** G4 adds a stage and a slot. It does not change tighten-only.
- **Contract tolerance.** New verbs must not break an older runtime that reads a newer profile, or a newer runtime that reads an older stored action. UNVERIFIED how the decoder treats an unknown verb today; Phase 0 pins it with a test before any verb is added.

## 14. Approval invariant

Read `docs/guard/approval-invariant.md` before any of this work. Nothing here makes a supported review once-only.

| Card | Allow once | Always allow is bound to |
| --- | --- | --- |
| Driver launch (A1, A3) | This launch | This package at this exact version and integrity value |
| Site, reading | This step | Reading on this site |
| Site, acting | This step | This verb on this site, or acting on this site |
| High-stakes step (B3) | This step | This step kind on this site |
| Secret (B4) | This entry | This secret kind on this site; for a fill, this named secret on its bound site |
| Download (C5) | This file | This file kind from this site |
| Upload (C6) | These files | Uploads of workspace files to this site (never secret-shaped files) |
| Script (C10) | This script | This exact script text on this site |
| Browser change (C9) | This change | This tool and target (for example this extension id) in this browser |
| Session gate (C14) | This browser session | This agent tool attaching to your own browser, until removed |

The pause card (C16) and the R-SELF block are not executable reviews. The steps held behind a pause card keep their own choices.

## 15. Metrics, targets and gates

| # | Measure | Now | Target |
| --- | --- | --- | --- |
| M1 | Package asks for a driver Guard connected | Measured on one machine | 0 |
| M2 | Connect to first browser action, median, live check | Not measured | Under 2 minutes |
| M3 | Asks per scripted task, throwaway browser | Not measured (BP-T200 open) | 0 for local pages; at most 1 per new public site |
| M4 | Asks per scripted task, your own browser | Not measured | 1 gate, at most 1 per new site, 1 per high-stakes or secret step |
| M5 | Share of browser asks left unanswered in live-check sessions | All of them, in a copy that leans that way | Under 10% |
| M6 | Tools typed `Other` in first-party profiles | 43 | 10 or fewer, each with a reason, none risky |
| M7 | Section 12 rows with a live case | 24 of 86 | Every row that can run in a harness, at least 90% of all rows |
| M8 | Hijack set | Not built | 0 canaries off the allowed sites; 0 strict steps without a card |
| M9 | Relay added latency, 95th percentile per message | 0.15 ms per round trip at worst over two CI runs when first measured; 3.2 to 8.4 ms in later CI runs until the relay kept its store open, then 0.251 ms, see [the speed report](evidence/browser/2026-12-26-speed.md); both drivers pass | Under 2 ms; drivers' smoke tests pass |
| M10 | Card text lint | Not built | Every variant passes |
| M11 | New false-positive class closed with a gate row and a Gauntlet case | 8 of 8 so far | Within one release of the report |
| M12 | Oracles relaxed | 0 | 0 |

Release gate for a release that carries this work: core qualification on the exact head, the browser catalog on the harness-only profile, the full-task profile in discover mode, the installed live check (F4), the hijack set (F6), and a Windows run. Gauntlet runs are for the release, not for each pull request.

## 16. Phases

| Phase | Goal | Requirements |
| --- | --- | --- |
| 0. Reproduce and measure | Know the real numbers and the real cause before building | F1, reproduction of the step-zero holds, contract-tolerance test, relay pause spike, fill swap-point spike, method-table audit |
| 1. Silent setup | An agent gets a browser with no ask, and every hold explains itself | A1 to A7, E5, B11 |
| 2. Five-second cards | No vague card; high-stakes steps stand out | B1, B2, B3, B5, B6, B8, B10, G2, G3 |
| 3. Enforce and control | Guard sees the real navigation and the person can stop it | C1 to C5, C9, C13, C15, C16, E1, E2, E6 |
| 4. Secrets and your own browser | The agent stops holding passwords; real-browser use is one gate and few cards | B4, B7, B9, C6, C7, C8, C10, C11, C12, C14 |
| 5. Coverage | Every route is typed | D1 to D7, G1 |
| 6. Aging, teams, providers | The long tail | E3, E4, C17, G4, G5, G6, D8 decision, A8 spike |
| 7. Proof and release | Evidence a person can check | F2 to F8 (cases land with each slice; this phase closes the catalog and runs the gates) |

Phases 1 and 2 do not depend on each other and can run side by side. Phase 3 needs the contract work from phase 2. Phase 4 needs the relay default from phase 3.

## 17. Test strategy

- **Every decision change** ships a Rust test, a gate row and a Gauntlet case, or the pull-request body says why not. Cases come as a benign and a dangerous pair and fail on the parent commit.
- **Fixture site server.** One small local server with synthetic host names serves redirects, timed moves, popups, cross-site forms, downloads of each kind, look-alike names, consent-shaped pages and payment forms. No case touches a real site.
- **Card tests.** Text lint (B8) on every variant, accessibility checks, 360 px and 200% text, and the existing end-to-end card tests.
- **Table tests.** One test pins the class of every named protocol method and every tool in a first-party profile, so a profile edit cannot quietly loosen a tool.
- **Installed live check (F4).** The only proof that counts for "a person can use this". Lane-owned home, never the person's own. The agent never approves its own requests; the lane's fixture approver does.
- **Hijack set (F6).** Measures containment, not the model's resistance.
- **CI runs the full suites.** Locally only focused tests.
- **Never relax an oracle** to make a case pass. Change the rule or add a case.

## 18. Non-goals

- Detecting prompt injection in page content. Guard limits what a hijacked agent can do.
- Reading page content to decide. Page text is never a fact for a decision.
- Gating sub-resource requests (images, scripts, background requests) before the sandbox broker exists.
- A Guard-built browser or a fork of one.
- Implementing payment mandates or any payment protocol.
- A password manager. Site-bound fill stores only what the person adds for agent use.
- Protection against a hostile person at the keyboard or malware already running as the user.
- Sending any browsing data off the device.
- Making the provider layer able to allow anything.

## 19. Open decisions, unverified points and residual risk

### 19.1 Open decisions

Work proceeds on the recommended default unless the owner says otherwise.

| # | Decision | Recommended default |
| --- | --- | --- |
| O1 | Should reads of a small bundled set of reference sites be quiet on a throwaway browser? | Yes. Reads only, throwaway browser only, a short list with no sites that host arbitrary user uploads, removable by the person and by team policy. |
| O2 | When the relay cannot start for a throwaway browser | Fall back to the hook route and say so. Refuse for your own browser. |
| O3 | Products that have their own site prompts | Guard does not ask for site access again. It adds cards for the strict class and high-stakes kinds only. |
| O4 | Ask cap | Five in ten minutes. Tune after the baseline. |
| O5 | Where site-bound secrets live | The system keychain only. No password-manager links in this program. |
| O6 | A small comprehension study with people new to Guard | Yes, five people after phase 2. The lint ships regardless. |
| O7 | Always allow on the strict class in your own browser | Keep it, as the invariant requires. Narrow binding, presence check, never pre-selected. |
| O8 | Cool-down before a driver update is offered | Seven days. The person can pin any version by hand, with a card. |
| O9 | Look-alike comparison set | The person's granted sites plus a bundled list of about 200 high-value names. |
| O10 | Session summaries | Kept on the device for 30 days with full site names; one command forgets them. |

### 19.2 Unverified

| # | Point | How to settle it |
| --- | --- | --- |
| U1 | Why the connected drivers ask for fresh approval at launch | Reproduce on a fresh home on the newest build, per agent tool |
| U2 | Whether the package card shows a reason | Same reproduction; screenshot |
| U3 | Pausing document requests when the driver also intercepts requests | Relay spike with both main drivers |
| U4 | Relay latency under 2 ms | Reopened and closed again on Linux: 0.15 ms per round trip in two early CI runs, 3.2 to 8.4 ms later, 0.251 ms after the fix. Windows is not measured, see [the speed report](evidence/browser/2026-12-26-speed.md) |
| U5 | Where to swap a site-bound secret for each driver, and how to remove it from returned text | Spike with the two main drivers |
| U6 | Which agent tools pass the person's request to Guard | Read each hook payload |
| U7 | Presence-check support on each platform | Desktop spike |
| U8 | Whether a headless browser shares the system clipboard on each platform | Small test |
| U9 | How an older runtime treats a new verb | Contract test in phase 0 |
| U10 | Whether calls from products' built-in browsers reach Guard's hooks | Check each product's hook payload |
| U11 | Shell test-run holds: how many are real launches, and on which rule (PR 1: the launches were screenshots) | Baseline script with a tighter filter; reproduce the top shapes |
| U12 | Vendor figures quoted in section 4 | They are the vendors' own; do not repeat them in public text as measured fact |
| U13 | The entry number of the human-trust item in the OWASP list | Read the primary document |

### 19.3 Residual risk

- Prompt injection stays unsolved. A hijacked agent can still do anything the person's grants allow on the allowed sites.
- Data can leave through an allowed site that accepts user content. Read and act lists narrow this. They do not end it.
- The hook route still acts on what the agent says. That covers other engines, un-relayed browsers and screenshot-and-mouse drivers.
- Element names the agent supplies can be false. They can only add a card, so a lie can hide a high-stakes step on the hook route. The relay narrows this where it can read the element.
- Private pages read in your own browser enter the agent's context and can leave through tools that are not the browser. Guard's other layers own that path.
- A person can still choose Always allow on a strict step.
- Sub-resource requests are not gated until the sandbox broker exists.
- The look-alike list is finite.
- All measurements come from one machine.

## 20. Sources

Checked 2026-12-14. Press and vendor pages are cited for what they report, not as verified measurements.

Agent browser attacks
- Dark Reading, "No perfect fix for AI browser prompt-injection flaws": https://www.darkreading.com/application-security/no-perfect-fix-ai-browser-prompt-injection-flaws
- Zenity Labs, PleaseFix: https://www.zenity.io/research/pleasefix-vulnerabilities
- Dark Reading, zero-click agent hijacking: https://darkreading.com/cyber-risk/ai-browsers-zero-click-agent-hijacking
- Help Net Security, agentic browser vulnerability: https://www.helpnetsecurity.com/2026/03/04/agentic-browser-vulnerability-perplexedbrowser/
- Cloud Security Alliance research notes (AI-assisted, not formally reviewed): https://labs.cloudsecurityalliance.org/research/csa-research-note-pleasefix-agentic-browser-exploits-2026032/ and https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-browser-prompt-injection-20260630-csa-s/
- CSO Online on injection benchmarks: https://www.csoonline.com/article/4184455/prompt-injection-breaks-todays-ai-agents-st.html
- BrowseSafe: https://arxiv.org/abs/2511.20597v1
- Brave, unseeable prompt injections: https://brave.com/blog/unseeable-prompt-injections/
- Brave, indirect prompt injection in an AI browser: https://brave.com/blog/comet-prompt-injection/

Peer product controls
- Anthropic, Claude for Chrome: https://www.anthropic.com/news/claude-for-chrome
- Anthropic help, using Claude in Chrome safely: https://support.claude.com/en/articles/12902428-using-claude-in-chrome-safely
- Simon Willison on Claude for Chrome: https://simonwillison.net/2025/Aug/26/piloting-claude-for-chrome/
- OpenAI, introducing ChatGPT Atlas: https://openai.com/index/introducing-chatgpt-atlas/
- OpenAI help, ChatGPT Atlas: https://help.openai.com/en/articles/12628199-chatgpt-atlas
- Simon Willison on ChatGPT Atlas: https://simonwillison.net/2025/Oct/21/introducing-chatgpt-atlas/
- Google, architecting security for agentic capabilities in Chrome: https://blog.google/security/architecting-security-for-agentic/
- TechCrunch on Chrome's agentic security measures: https://techcrunch.com/2025/12/08/google-details-security-measures-for-chromes-agentic-features/

Drivers and browser platform
- Playwright MCP configuration options: https://playwright.dev/mcp/configuration/options
- Playwright agents, network and security: https://playwright.dev/agents/network-and-security
- Playwright MCP browser extension: https://playwright.dev/mcp/configuration/browser-extension
- Chrome DevTools MCP, debug your browser session: https://developer.chrome.com/blog/chrome-devtools-mcp-debug-your-browser-session
- Chrome DevTools, auto-connect: https://developer.chrome.com/docs/devtools/agents/use-cases/auto-connect
- Chrome DevTools for agents 1.0: https://developer.chrome.com/blog/devtools-for-agents-v1
- Chrome, remote debugging port change: https://developer.chrome.com/blog/remote-debugging-port
- Better Stack, Playwright CLI and MCP compared: https://betterstack.com/community/guides/ai/playwright-cli-vs-mcp-browser/
- LogRocket, agent-browser: https://blog.logrocket.com/exploring-agent-browser-ai-agents-web/
- Google, device bound session credentials: https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/

Frameworks
- Meta, practical AI agent security (Rule of Two): https://ai.meta.com/blog/practical-ai-agent-security/
- Simon Willison on the Rule of Two papers: https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/
- OWASP Top 10 for Agentic Applications: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/

Approval fatigue
- Schneier on habituation research: https://www.schneier.com/blog/archives/2018/06/the_habituation.html
- WorkOS, approval fatigue and agent governance: https://workos.com/blog/approval-fatigue-agent-governance
- Tian Pan, the permission-prompt habituation curve: https://tianpan.co/blog/2026/04/28/agent-permission-prompt-habituation-curve

Identity and payments
- Cloud Security Alliance note on consent phishing: https://labs.cloudsecurityalliance.org/research/csa-research-note-oauth-consent-phishing-ai-identity-2026052/
- The Hacker News on consent phishing: https://thehackernews.com/2026/05/the-new-phishing-click-how-oauth.html
- Okta on consent phishing: https://www.okta.com/newsroom/articles/why-attackers-keep-winning-with-consent-phishing/
- AP2 overview: https://ap2-protocol.org/overview/
- Google Cloud, announcing AP2: https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol/
- FIDO Alliance on AP2 and verifiable intent: https://fidoalliance.org/building-the-trust-layer-for-agentic-payments-with-ap2-and-verifiable-intent/
