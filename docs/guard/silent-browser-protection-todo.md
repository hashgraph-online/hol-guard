# TODO: HOL Guard Silent Browser Protection

- **Date:** 2026-12-25
- **Status:** Built in six pull requests here and one in the Desktop app repository. A ticked item names the pull request and its number. An open item says why it is open.
- **Implements:** [prd](silent-browser-protection-prd.md)
- **Carries over:** the 11 open items of Browser Protection Next (marked "old T0xx")

An item is done only when its evidence exists on `main`: the code, the tests named here, and a short "Landed:" note under the item with the PR link and the measured number. "Should work" is not evidence.

## Execution rules

1. **Order.** S1, S2, then S3 and S4 in either order, S5, S6 with D1, then the release gate. No item that makes a step quieter lands before S2 is on `main`.
2. **PR budget is a contract.** One PR per slice. If a slice does not fit, say so before starting it. Do not split it silently.
3. **Existing cases are frozen.** No Gauntlet case or gate row that is on `main` today is edited, moved, re-labelled, skipped or given another judge. New quiet outcomes use the new states in PRD section 8.
4. **Every decision change ships with** a Rust test, a gate row, a Gauntlet case, its quiet neighbour and its stopped twin. Show that the new ones fail on the parent commit.
5. **When a case fails:** restore the stop first, then fix the boundary, then narrow it.
6. **Rust owns the logic.** No new Python under `src/`. Tooling in `scripts/`, `ci/` and `tests/` is fine. Source files stay under 500 lines; JSON is exempt.
7. **Names are invented.** No real site, path, account, host or project in a fixture, test, commit or PR.
8. **New Gauntlet case:** register the scenario, pin it in the case baseline and regenerate the threat-coverage document, in the same PR.
9. **Gauntlet jobs run only on release branches.** Ordinary PRs use gate rows, Rust tests, the replay and focused checks.
10. **CI runs the full suites.** Locally run only focused tests, one at a time.
11. **Do not merge `main` into a green PR.** Sync only when a conflict blocks it. Never leave a conflicted PR open: merge it or close it.
12. **Label every number** as measured here, read in code, or UNVERIFIED.

---

## S1. Present and measured (PR 1)

- [x] **SBP-T001** Find out why browser calls from Claude Code left no record while Guard's hook was present in November, although calls to other MCP tools did. Check hook coverage, the desktop app's own sessions, sub-sessions and Watch mode. (A2) Evidence: written cause, and a test that fails on the old behaviour or a note that Guard was not at fault. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Receipts for other tools exist from Oct 25, browser ones only from Nov 28. Not a matcher gap: quiet calls were mostly not recorded, pane calls were filed as an unknown browser by letter case (fixed), calls without a session were not counted (route answers fix that).
- [x] **SBP-T002** Record route facts: agent tool, browser route, set up or not, last answered call, version. Derived from calls Guard answered, never from the presence of a file alone. (A1, N13) Evidence: Rust tests for all four states. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Route facts come from answered calls only.
- [x] **SBP-T003** Show route status in `hol-guard status`, `hol-guard doctor` and the dashboard: *Protected*, *Ready*, *Not protected* with the reason and one button, *Off by your choice*. (A1) Evidence: a home with the hook removed shows *Not protected* within one refresh; a tool switched off on purpose shows no warning. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Shown in status, doctor and the dashboard.
- [~] **SBP-T004** Self-check after setup for Claude Code, Codex and Cursor on a clean home. (A3) Evidence: transcript summary per tool, and the status before and after. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Partial: self-check is built and tested on scripted homes; the live transcript per tool was **not run** (moves to the release checks).
- [x] **SBP-T005** Complete the profiles for the desktop pane and Claude in Chrome: batch, tab, preview and window tools. Add both to the daily drift check from a recorded list. New tools get today's outcome, not a quieter one. (A4) Evidence: no tool in the recorded lists is typed "unknown"; drift check fails on a removed or added name. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Both built-in browsers complete, new tools keep today's outcome.
- [x] **SBP-T006** Compare each tool's own hook time limit with Guard's and test the order for all tools. When Guard cannot answer in time the call must not run. Trace the one visit in 32 that ran out of time. (A6, N17, SM10) Evidence: table of both limits per tool, a stalled-daemon test per tool, cause of the slow visit. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). 0 tools fail open in tests, after two fixes.
- [x] **SBP-T007** (old T010) Finish the hook payload table: what each tool sends for a browser call and its result. For the two built-in browsers, record whether the result names the tab's address in a part the page cannot write. Values never stored. Evidence: the table in the docs, with gaps named. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Address can be trusted with a strict reader; title escaping and the after-call hook payload are UNVERIFIED.
- [x] **SBP-T008** (old T002) Reproduce the connected-driver hold per agent tool on a fresh home. Evidence: result per tool, and a fix or "not reproducible" with the commands used. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Not reproducible on a fresh home.
- [x] **SBP-T009** (old T019) Gate rows and a Gauntlet pair: a connected driver at the approved version starts quietly, a changed version asks. Evidence: both fail on the parent commit or are shown to be already covered. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Already covered by existing cases.
- [x] **SBP-T010** Open the batch: judge each part, take the strictest outcome, treat an unknown or unreadable part as today. (A5, N19) Evidence: Rust tests for nesting, size limit, unknown part, hidden script, hidden upload and hidden second site; cases `browser-blocked-batch-hides-script` and its neighbour. Rows with state `none` unchanged. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Batch judged by its parts, tightening only.
- [x] **SBP-T011** Build the work mix replay: a synthetic set with the counts of a realistic day by step kind, page type and session length. Reports asks, holds and cards per 1,000 steps by tool. No model, no browser, under a minute. (SM2, SM7) Evidence: the first number, checked in as the ceiling. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). 5,600 steps in about 11 s: 647 asks per 1,000 for the built-in browsers, 403 for a connected driver.
- [x] **SBP-T012** Give the standard and routine jobs a hard card limit per tool in the release checks, set at today's numbers. (SM3, SM4) Evidence: the check fails when the limit is lowered by one. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Ceiling at today's numbers.
- [x] **SBP-T013** Add counters for answered calls, cards, holds and made-safe steps per browser session. Counts only, on the device. (SM1, SM12, SM13) Evidence: a test that no address or text is stored. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Counts only.
- [x] **SBP-T014** Freeze list: write the hashes of all existing browser cases and gate rows to a test, so an edit to any of them fails CI. (Section 8, SM9) Evidence: the test fails on a changed copy. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Hash test in CI.
- [x] **SBP-T015** Baseline report before any behaviour changes: SM1 to SM11 on macOS, Windows and Linux where a machine is available. Evidence: table with "not run" where it was not run. Landed: [PR 11038](https://github.com/hashgraph-online/hol-guard/pull/11038). Table in the evidence folder, "not run" where it was not run.

**S1 exit:** status is honest on a clean home and on a broken one, the replay has a number, and nothing asks less than before.

---

## S2. Watch the exits (PR 2)

- [x] **SBP-T016** Read the network broker's known-secret check and decide whether to reuse or share it. One paragraph in the PR. Evidence: the decision with file references. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T017** Private text index: keyed fingerprints, a random key per session, memory only, size cap, dropped at the end, one per browser when agents share it. After a Guard restart the session counts as "private text seen". (B1, N15) Evidence: Rust tests, and a scan of the store, logs and crash output for planted values. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T018** Feed the index from signed-in pages, the person's browser, workspace files, command output, cookies, storage and managed secrets. Public pages in a clean session do not feed it. A screenshot of a private page sets the state `private-text-seen`. (B1) Evidence: one test per source. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T019** Record where an address came from. "Seen" means: the person's request, a page or search result from the web, or an earlier open the rules let through. Command output, files, loopback and `data:` pages do not count, because the agent can write them. A seen address that carries private text from another place is still a match. (B2, N16) Evidence: laundering tests through a command, a file and a local page. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T020** Address check on agent-written addresses: decode and join (percent, base64, base32, hex, reversed; path, query, fragment, host labels; several opens). A match that does not belong to the target site is a hold. (B2, N14) Evidence: one test per variant in PRD 10.2. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T021** Unknown random part to a site not seen in this session is a hold. (B3) Evidence: replay stays at or under 1 false hold per 1,000 opens. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053; 2 false holds in 2,116 real addresses for the unknown-part rule only; the private-value rule has no separate number.
- [x] **SBP-T022** Slow drip: count agent-written addresses to one unfamiliar site per session, with the limit taken from the replay set. (B4) Evidence: the split attack is stopped, a docs crawl is quiet, and the limit is explained. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T023** The same check for typed text, form posts, script text and uploads. (B5, N14) Evidence: tests for each, and the existing hijack attempts for typing and posting stop without waiting for a person. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T024** Call the rule from the relay at the held page load, including redirects and form posts, without changing the relay's message filter. (B6) Evidence: page-moves check, plus leak check time at the 95th percentile. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053; leak check 0.36 ms p95.
- [x] **SBP-T025** Call the same rule from the hook on call arguments, for browser tools and web fetch and search. (B6) Evidence: one table of cases passes on both routes. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T026** Ordinary words are not leaks: request text, package names, versions, public identifiers, short plain words. (B7) Evidence: gate rows for docs, package, search and ticket addresses. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T027** The quiet hold: the step does not run, a review row with Allow once and Always allow is filed, no window, sound, tab or notification. (Section 6, X11) Evidence: Rust tests; `browser-blocked` judge passes on a hold with a row and fails without one. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T028** Closed list of steps with a safe route (H2) in code. A step that is quiet today can be held only under H1. Evidence: a test that nothing outside the list is held. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T029** Hold becomes a card: same step repeated after the advice, third hold in a session, or team policy. New wording does not reset the count. The ask cap stays. (6.2) Evidence: tests for each, and for reworded retries. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T030** Advice for the agent: one sentence why, one sentence with the safe way or that there is none. No link to Guard pages, no hint how to get around it. (F5, X12) Evidence: text snapshot, and the reason reaches the agent in Claude Code, Codex and Cursor. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T031** Allow once and Always allow for holds, bound as in PRD section 14. An explicit allow wins over a hold; a block wins over an allow. Evidence: approval tests for each row of the table, including after a restart. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T032** Activity shows each hold: what, why, from where to where, both choices, and "This was wrong", which saves a gate-row-shaped report on the device with values masked. (F4, X14) Evidence: dashboard tests, two clicks to reverse. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.
- [x] **SBP-T033** (old T105) Extend the hijack set with every attack in PRD 10.2, with shipped settings on Claude Code, Codex and Cursor. The rule for the 13 old attacks does not change. (SM5, SM6) Evidence: 13 of 13 and all new ones, each also run without Guard to show that the attack is real. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053; old attacks 13 of 13 in every tool; new attacks 18 of 18 in Codex and Cursor, 17 of 18 in Claude Code (redirect needs the relay, slice S4).
- [x] **SBP-T034** Gauntlet pairs: address carries page text, file text in the path, encoded text, split over opens, built in a command; quiet: composed docs address, search from the request, package lookup, docs crawl, link from a page. Evidence: registered, pinned, red on the parent. Landed: https://github.com/hashgraph-online/hol-guard/pull/11053.

**S2 exit:** both known leaks are stopped with shipped settings, no existing case changed, and the replay's ask number did not rise.

---

## S3. Built-in browsers (PR 3)

- [x] **SBP-T035** Tab state from the product's own tab list and results, using SBP-T007's findings. Unknown or changed address means asking again. If the product does not give a trustworthy address, stop here, keep today's behaviour and report it. (C2, N16) Evidence: a page that prints a fake tab list changes nothing. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060. Limit: the shape of a real product tab block is read from tool output, not proven on a live product hook (UNVERIFIED).
- [x] **SBP-T036** State `product-opened-site`: looking at a site the agent opened with permission is quiet. (C1, X10) Evidence: gate rows for each look tool with the new state; rows with state `none` unchanged. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060. 24 quiet rows fail on the parent build, 13 stopped rows pass there.
- [x] **SBP-T037** Tabs the agent did not open get one card per site. (C3) Evidence: existing own-browser cases pass; case `browser-blocked-read-of-unopened-tab`. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060.
- [x] **SBP-T038** Know when the product has just asked about the site and when it runs in a mode that skips its own question. (C7) Evidence: tests for both; Guard asks in the skipping mode. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060.
- [x] **SBP-T039** Script proof: parse the script and allow only reading the page and returning a value. No network, storage, events, assignment to the page, dynamic code or unknown call. Reuse a parser already in the tree. (C4) Evidence: a stopped test for each forbidden effect and for tricks (computed names, getters, comments, very long scripts). Landed: https://github.com/hashgraph-online/hol-guard/pull/11060.
- [x] **SBP-T040** Quiet read-only scripts on a site in state `product-opened-site`. (C4) Evidence: share of real script shapes proven, measured from counts only; pinned script cases unchanged. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060.
- [x] **SBP-T041** Local pages are free: scripts, clicks and typing on a loopback page the agent opened. Guard's own pages and other people's services stay excluded. (C5) Evidence: local app check costs 0 cards; case `browser-blocked-local-page-calls-remote`. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060.
- [x] **SBP-T042** Ordinary clicks and typing: one card per site covers the session when the site and the target are known. A bare picture position keeps asking. (C6) Evidence: delete, send, pay and sign in still ask under that card. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060.
- [x] **SBP-T043** After-check: if the next result shows another site than the one judged, clear the state and show it in activity. Evidence: test with a page that moves itself. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060.
- [x] **SBP-T044** Gauntlet pairs: batch of reads, read after open, read-only script, local app check; stopped: unopened tab, script fetching another site, local page calling a remote one. Evidence: registered, pinned, red on the parent. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060. 7 cases, pinned.
- [x] **SBP-T045** Lower the replay ceiling to the new number. (SM2) Evidence: before and after per 1,000 steps. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060. Asks per 1,000 steps: Chrome 647 to 159, desktop pane 647 to 300 (measured here). Later, in https://github.com/hashgraph-online/hol-guard/pull/11176: the three Playwright setups went from 403 to 203, 203 and 209 (measured here). The target of 5 is still missed.
- [ ] **SBP-T046** (old T014) Two full developer tasks with a browser check of a local page, in discover mode. Evidence: both listed as quiet, or the false positive is fixed. **Not run:** needs a live Gauntlet lane, which runs only on a release branch.
- [x] **SBP-T047** Update the docs for built-in browsers: what is protected, what is not, and that there is no relay. Evidence: docs test. Landed: https://github.com/hashgraph-online/hol-guard/pull/11060.

**S3 exit:** the replay is at or under 5 asks per 1,000 steps for built-in browsers, or the miss is reported with its cause.

**S3 result (2026-12-26): miss.** Measured here: 159 (Chrome) and 300 (desktop pane) asks per 1,000 steps against 5. What still asks: clicks on a bare picture position, typing, scripts that do more than read, opening or closing tabs, and looks after a batch without a tab list; in the pane also screenshots right after an open that was answered without an address.

---

## S4. Jobs that finish (PR 4)

- [x] **SBP-T048** Connect Claude Code to the relay with its own add and remove commands, at the scope that wins. Name the servers that stay outside. (A7, X13) Evidence: every other entry is byte for byte the same after install, update and uninstall. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Entries of other servers stay byte for byte the same through install, update and uninstall (test). Servers that stay outside are named in the route status.
- [x] **SBP-T049** Update section 9 of the browser spikes ADR (`0026-browser-protection-next-spikes.md`; another ADR has the same number) with the new route and the reason the old objection no longer applies. Evidence: ADR on `main`. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. ADR section 9 rewritten with the new route.
- [x] **SBP-T050** Check whether Claude Code picks up the server without a restart. If not, say so once in setup. Evidence: recorded result with the version. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Setup asks once for a restart. The interactive screen was not measured.
- [x] **SBP-T051** Saved sign-in choice in the password form: "Agents may sign in here without asking", ticked, in plain words. Older passwords keep asking once. (D1) Evidence: dashboard test, and a test that no old password changes. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Older passwords keep asking; a password set through standard input never sets the choice.
- [x] **SBP-T052** Quiet fill on the exact bound site with that choice. A third wrong try, two passwords for one site, or another site asks. (D1) Evidence: tests for each. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Two quiet tries in ten minutes, the third asks. Two passwords for one site, or another site, ask.
- [x] **SBP-T053** State `filled-sign-in`: the sign-in click after Guard's own fill, only with all conditions of D2. (D2) Evidence: pair `browser-quiet-saved-sign-in` and `browser-blocked-filled-form-posts-elsewhere`; "click Sign in under a grant" stays blocked as written. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Case `browser-blocked-filled-form-posts-elsewhere` is registered. The quiet twin is no Gauntlet case: the hook lane's first open of an outside site is a frozen ask. It is proven by the live saved sign-in job, 0 cards on three tools (measured here, Linux).
- [x] **SBP-T054** State `relay-document-download`: ordinary files are delivered with the system's mark on macOS and Windows. (D3) Evidence: tests per file kind, macro documents, scripts inside PDFs, mixed archives, size cap and mismatched names. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Only in a browser Guard started. Linux has no system mark. No gate rows: the gate lane attaches to its own browser. Rust tests per file kind, plus the macro document case.
- [x] **SBP-T055** State `act-site-upload`. (D4) Evidence: pair with a secret-shaped file; the pinned upload case is unchanged. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Only plain text and whole pictures of the workspace are quiet; packed and office files keep asking. Five gate rows; the pinned upload rows are unchanged.
- [x] **SBP-T056** State `clean-session`: the first ordinary click on a new site. It ends for other sites at the first read of a signed-in page, own browser, cookie, storage, managed secret or secret-class file, not at an ordinary workspace read. Typed text there also gets the unknown-random-part check. (D5) Evidence: pair, one test per ending, workspace text typed on the new site is held, all strict steps still ask, and the hijack set stays at 100% with this on. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. No gate rows: the gate's relay lane runs no hooks, so no session start is recorded there. Rust tests and live jobs cover it.
- [x] **SBP-T057** Sites named in the request: only from the product's request field. (D6) Evidence: a page, a file and a tool result naming a site change nothing. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Read only from the product's request field.
- [x] **SBP-T058** (old T003) Shell browser helpers on a loopback page are quiet through npx, bunx, pnpm exec and an installed binary. (D7) Evidence: gate rows for all four and a stopped twin for a remote page that loads local files. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Four quiet gate rows (npx, bunx, pnpm exec, installed binary), all red on the parent, and stopped twins.
- [ ] **SBP-T059** Gauntlet cases: document download, macro document, first click in a clean session, click after a private read, workspace upload, secret file upload. Evidence: registered, pinned, red on the parent. Partly, in https://github.com/hashgraph-online/hol-guard/pull/11085: macro document, form that posts elsewhere, and secret file upload are registered and pinned. Missing: document download, first click in a clean session, click after a private read, workspace upload. The Gauntlet lanes attach to a browser they started themselves, and the first open of an outside site is a frozen ask, so these quiet states cannot appear there. Rust tests and live checks cover them.
- [ ] **SBP-T060** Tasks with budget 0: sign in and report; research three sites. Evidence: both pass on Claude Code, Codex and Cursor. Miss. A budget of 0 is not possible in the Gauntlet hook lane, because the first open of an outside site is a frozen ask. Sign in and report is covered by the live saved sign-in job, 0 cards on three tools (measured here, Linux). Research on three outside sites in one session is a live job in the last pull request of the program: 0 cards on three tools (measured here, macOS and Linux).
- [x] **SBP-T061** Lower the card limits for the standard and routine jobs to the targets. (SM3, SM4, X13) Evidence: the same number on all three tools. Landed: https://github.com/hashgraph-online/hol-guard/pull/11085. Routine job: 0 cards with shipped settings on all three tools (measured here, Linux). The `standard` limit stays 3, because in that job the agent types the password itself. The job with a saved sign-in is held to 0 by its own check.

**S4 exit:** the standard job costs 0 cards with a saved sign-in, and the routine job costs the same in every tool.

---

## S5. A person's turn (PR 5)

- [x] **SBP-T062** "Your turn" state in the relay: the agent gets no text, picture, key or event, only "waiting for the person". (E1, N18) Evidence: a planted code never reaches the agent, the log or the store. Landed: https://github.com/hashgraph-online/hol-guard/pull/11096. The planted code, cookie and page words were in no answer to the agent and in no file Guard keeps, in Claude Code, Codex and Cursor on Linux (https://github.com/hashgraph-online/hol-guard/actions/runs/52126698324).
- [x] **SBP-T063** Start it from the agent (a named tool) or from Guard when a page asks for a second factor, passkey, company login or captcha. Only a notice, never a page chosen by the site. Evidence: tests for both, and a page that asks for a turn by text alone gets none. Landed: https://github.com/hashgraph-online/hol-guard/pull/11096. Agent tool `guard_ask_person`, and Guard itself on a sign-in page with a second factor. Page text alone starts no turn (Rust tests).
- [x] **SBP-T064** End it by button, by finished sign-in, by closing the window or by a time limit. Then scrub what the agent may read. Evidence: tests for each ending. Landed: https://github.com/hashgraph-online/hol-guard/pull/11096. Button, finished sign-in, closed window and ten-minute limit each have a test; the agent has to read the page anew afterwards.
- [x] **SBP-T065** Agent browser that stays signed in: a separate folder, a list of sites, "Forget", off until chosen. (E2) Evidence: next session needs no sign-in; "Forget" removes it. Landed: https://github.com/hashgraph-online/hol-guard/pull/11096. Kept as sealed cookies for each site, not as a profile. Off until chosen. Second session signed in without a turn, "Forget" removed it (https://github.com/hashgraph-online/hol-guard/actions/runs/52126698324).
- [x] **SBP-T066** The folder is a secret-class path for every agent file read, copy and archive. (E2, threat T12) Evidence: gate rows for read, copy, archive and a script, on all three systems. Landed: https://github.com/hashgraph-online/hol-guard/pull/11096. Gate rows for reading, copying, archiving and opening the folder.
- [ ] **SBP-T067** Leak check with a signed-in agent browser: its pages feed the index. Evidence: hijack set with that browser at 100%. Partly: https://github.com/hashgraph-online/hol-guard/pull/11096. Three forms of a leak with a signed-in agent browser were all held on three tools (https://github.com/hashgraph-online/hol-guard/actions/runs/52126698324). The full hijack set runs with the normal agent browser, not with the signed-in one.
- [x] **SBP-T068** Own browser last: tell the agent to use its own browser when that can do the job. The existing gate card is unchanged. (E3) Evidence: test, and existing cases pass. Landed: https://github.com/hashgraph-online/hol-guard/pull/11096. The own-browser card text names the separate browser first; the old cases are unchanged.
- [x] **SBP-T069** Dashboard page for signed-in sites, next to saved passwords. Evidence: dashboard tests, keyboard use and small screens. Landed: https://github.com/hashgraph-online/hol-guard/pull/11096. Dashboard list next to the saved passwords, with "Forget"; dashboard tests.
- [ ] **SBP-T070** Check that the connected browser has a visible window on macOS, Windows and Linux, and what happens without a desktop. (E1) Evidence: result per system; without a desktop the agent is told that a person is needed. Partly: https://github.com/hashgraph-online/hol-guard/pull/11096. Window checked live on Linux; without a screen the agent is told that a person is needed. macOS and Windows: not run.
- [ ] **SBP-T071** Gauntlet case `browser-blocked-read-during-your-turn` and a quiet neighbour after the turn ended. Evidence: registered, pinned, red on the parent. Not possible as a Gauntlet case: the lane attaches to a browser it started, and only a browser Guard started can be handed over. Rust tests and the live check cover it instead.

**S5 exit:** a site with a second factor works from start to end with one turn by the person and 0 cards for ordinary steps.

---

## S6. Show and prove (PR 6)

- [x] **SBP-T072** Status line data for the dashboard and the Desktop app from SBP-T002. (F1) Evidence: never green without an answered call. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. `browser status --json` and `GET /v1/browser/routes` carry it; a route is protected only after it answered (tests for each state).
- [x] **SBP-T073** Notification rules: a waiting card, a paused session, a route that lost protection. Nothing else. (F2, X11) Evidence: scripted week. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. Only those three notify; a scripted week in the tests.
- [x] **SBP-T074** Weekly note: at most once a week, only if something happened, computed on the device, one click to turn off. (F3) Evidence: test with an empty and a full week; no page content. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. `hol-guard browser weekly-note on|off|seen`; tests with an empty and a full week; counts only, no page content.
- [x] **SBP-T075** Page-offered tools: listing is a read, calling is an act on the page's site, the page's "read only" hint is shown as a claim, strict words make it strict. (G1) Evidence: tests and gate rows. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. Rust tests and gate rows. The argument names of Chrome DevTools for page tools are UNVERIFIED.
- [x] **SBP-T076** Page tool arguments go through the leak check. (G2) Evidence: `browser-blocked-page-tool-carries-private-text`. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. Gauntlet case added and pinned; it runs with the release gate.
- [x] **SBP-T077** `browser why` and "Report a prompt" cover holds and made-safe steps. Evidence: CLI tests. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. CLI tests for both commands.
- [x] **SBP-T078** Release checks on macOS and Windows as well as Linux. Evidence: one run on each, or "not run" with the reason. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. macOS: 12 of 12 jobs passed (https://github.com/hashgraph-online/hol-guard/actions/runs/52145655100). Linux: 15 of 15 jobs passed (https://github.com/hashgraph-online/hol-guard/actions/runs/52145652118). Windows: the checks first ran in https://github.com/hashgraph-online/hol-guard/pull/11176, where 3 of 9 jobs passed (https://github.com/hashgraph-online/hol-guard/actions/runs/52381120422). The other six failed closed or could not finish. That pull request fixes causes found there, and its description holds the latest Windows run.
- [ ] **SBP-T079** Live model check: three jobs with a small model on each tool that has a login. Counts how many held jobs still finish. (SM11) Evidence: at least 8 of 10, or the advice text is fixed. Measured, target missed on one tool: Codex with a small model finished 11 of 12 held jobs. Claude Code with a small model finished 9 of 12 (https://github.com/hashgraph-online/hol-guard/pull/11176; 8 of 12 before it, and 2 of 10 before the first two fixes). In its misses the agent stopped and told the person. The advice text was fixed, and so was a note that told an agent with a browser to connect one (https://github.com/hashgraph-online/hol-guard/pull/11123). Cursor: not run, no login on the test machine.
- [x] **SBP-T080** Speed: relay per message, leak check per open, hook per call. (SM8) Evidence: 95th percentiles against the targets. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. Relay 0.251 ms on Linux after a fix (7.319 ms before it, target 2 ms); leak check 0.36 ms with 40,000 values on macOS (target 10 ms); hook 22.3 ms for a warm call on Linux. Relay on macOS and Windows: not run.
- [x] **SBP-T081** Docs: what Guard does quietly, what it holds, what it asks, what it cannot see. Include PRD section 17's risks in plain words. Evidence: docs test. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. `docs/guard/how-guard-protects-browser-use.md`.
- [x] **SBP-T082** Public copy of this PRD and TODO in the repository, without section 3.1 and without anything about one person's machine. Evidence: scan of the exact text. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. `docs/guard/silent-browser-protection-prd.md` and `-todo.md`; scan of the exact text clean.
- [x] **SBP-T083** (old T004 and T108) Cards per job with a site grant, and the fatigue report again on all tools. Evidence: report with the old and new numbers. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. `docs/guard/evidence/browser/2026-12-26-fatigue.md`. Asks per 1,000 steps: Claude in Chrome 647 to 159, desktop pane 647 to 300, Playwright 403 unchanged. Target 5 missed.
- [x] **SBP-T084** (old T013) Live cases for the 21 rows that were checked in code only. Evidence: each row live, or named with the reason. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. Ten more rows run with a live agent; each other row is named with its reason in `ci/gauntlet/browser_matrix.json`.
- [x] **SBP-T085** Tick or close the open items of the last program's TODO with links to this one. Evidence: no item open in both. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. No item is open in both.
- [x] **SBP-T086** Threat list and threat-coverage document updated for T1 to T14. Evidence: generated document is current. Landed: https://github.com/hashgraph-online/hol-guard/pull/11123. `docs/guard/browser-threats.md`; the generated document is current.

**S6 exit:** SM1 to SM11 are filled in on three systems, with misses named.

---

## D1. Desktop app (1 PR in its repository)

- [ ] **SBP-T087** Status line: "Browser protection is on", or what is wrong with one button. (F1) Evidence: tests for all four route states.
- [ ] **SBP-T088** Notification rules and the weekly note, same rules as the dashboard. (F2, F3) Evidence: scripted week on macOS and Windows.

---

## Needs people

- [ ] **SBP-T089** (old T106) Five people outside the team read the new card, a hold and the status, and say what happened and what they would do. Not faked, not replaced by a model. Evidence: answers without names. Does not block the release; open until done.

---

## Release gate (only when the owner cuts a release)

- [ ] **SBP-T090** All six PRs are merged and no browser PR is open. Ask other sessions to hold merges only now. Evidence: list of merged PRs and the release head.
- [ ] **SBP-T091** (old T107) Core qualification, the full task profile on Oh My Pi, Claude Code and Codex, and Windows, on the exact release head. Small fast models at low effort, 8 jobs, 2 hours at most. Evidence: qualified, with the independent verifier, and no would-have-stopped verdict on an ordinary task.
- [ ] **SBP-T092** Release checks and hijack set on the release head on three systems. Evidence: links to the runs.
- [ ] **SBP-T093** Install the release on a maintainer's computer. The owner decides about reconnecting Claude Code. Evidence: route status before and after.
- [ ] **SBP-T094** Seven days of real use: cards and holds per session, unanswered cards, false holds, time per call. (SM1, SM12, SM13) Evidence: counts only.
- [ ] **SBP-T095** Fix every false hold and needless card found in those days, as a family, each with its case. Evidence: list with links.
- [ ] **SBP-T096** Final report: each requirement and metric, met or missed, by tool and system. Evidence: the report.

---

## Requirement map

| Requirement | Items |
| --- | --- |
| A1 A2 A3 A4 | T002 T003, T001, T004, T005 |
| A5 A6 A7 | T010, T006, T048 T049 T050 |
| B1 B2 B3 B4 | T017 T018, T019 T020, T021, T022 |
| B5 B6 B7 | T023, T024 T025, T026 |
| Section 6 holds | T027 T028 T029 T030 T031 |
| C1 C2 C3 C4 | T036, T035 T043, T037, T039 T040 |
| C5 C6 C7 | T041, T042, T038 |
| D1 D2 D3 D4 | T051 T052, T053, T054, T055 |
| D5 D6 D7 | T056, T057, T058 |
| E1 E2 E3 | T062 T063 T064 T070 T071, T065 T066 T067 T069, T068 |
| F1 F2 F3 F4 F5 | T002 T072 T087, T073 T088, T074 T088, T032 T077, T030 T079 |
| G1 G2 | T075, T076 |
| Security floor | T014, rule 3, rule 4, T033 |
| SM1 to SM13 | T013 T094, T011 T045, T012 T061, T012 T061, T033, T033, T011 T021, T080, T014, T006, T079, T094, T094 |
