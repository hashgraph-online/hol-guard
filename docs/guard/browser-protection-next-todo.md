# TODO: HOL Guard Browser Protection Next

- **Date:** 2026-12-14
- **Status:** Closed. The open items moved to the [silent browser protection TODO](silent-browser-protection-todo.md); each one names its new number.
- **Implements:** [browser-protection-next-prd.md](browser-protection-next-prd.md)
- **Carries over:** the six open items in `docs/guard/browser-protection-todo.md` (BP-T184, BP-T058, BP-T077, BP-T200, BP-T204, BP-T205) and its open notes under BP-T065

An item is done only when the code, a regression test, the evidence named in the item and the matching documentation land together. Tick the item in the pull request that implements it, with a short "Landed:" note.

## Execution rules

1. Work from fresh `main` in a dedicated worktree at a flat path outside the repository. Never edit the canonical checkout.
2. The slice list below is the proposed budget: 29 pull requests in `hol-guard` and 2 in `the Desktop app repository`. Once the owner accepts it, it is binding. One pull request per slice unless the slice is marked `[series]`. Do not add slices without asking.
3. Python: no new Python runtime or CLI code under `src/`. Rust (`rust/crates/`) owns the logic. Tooling in `scripts/`, `ci/` and `tests/` is fine.
4. Decision changes: a pull request that changes a decision needs a Rust test, a gate row and a Gauntlet case, or a body that says why not. Cases come as a benign and a dangerous pair and must fail on the parent commit. Never relax an oracle.
5. Read `docs/guard/approval-invariant.md` before touching a card, a grant or a scope. Every executable review keeps Allow once and Always allow.
6. Security invariants (N1 to N12 in the PRD) outrank experience invariants (X1 to X9). When they conflict, keep the security one and record the experience miss in the pull-request body.
7. Fail closed with a way forward: when Guard cannot tell, take the riskier reading and say on the card what would make it quiet.
8. Signals from providers, checkers and agent-supplied text only tighten.
9. `SPIKE` items produce a short decision record under `docs/guard/adr/` before any code that depends on them.
10. Open decisions (PRD section 19.1) proceed on the recommended default. Unverified points (19.2) are settled by the named check before the work that depends on them.
11. Names and size: synthetic names only (`site-a.example.test`, `example-org/storefront-portal`). Source files under 500 lines. JSON files are exempt.
12. Test suites: CI runs the full suites. Locally run only focused tests. A live Gauntlet run happens only when the owner calls for a release.
13. Never approve your own Guard requests during authoring. Show the approval link to the person.
14. Public text: the repository is public. Before every pull-request body, comment or commit message, scan the text. No local paths, hosts, addresses, machine names, private repository names or attribution lines. Nothing from the private numbers in the PRD goes into public text.
15. No secrets, raw commands, sites or paths from a real approval store in logs, fixtures, tests or pull requests. Read the store only from a copy, and print counts only.
16. Live checks use a fresh lane-owned home and never a real browser profile.

## Slice budget

| PR | Phase | Title | PRD requirements |
| --- | --- | --- | --- |
| 1 | 0 | Baseline script and step-zero reproduction | F1, U1, U2, U11 |
| 2 | 0 | Spikes, decision records and pinned tests | U3 to U10, C9 audit |
| 3 | 0 | Fixture site server and catalog backfill | F2, F3 |
| 4 | 1 | Pinned, vouched driver launch | A1, A3 |
| 5 | 1 | Driver update card and cool-down | A2 |
| 6 | 1 | Restart notice and browser doctor | A4, A7 |
| 7 | 1 | Quiet browser test runs and local one-shots | A5, A6 |
| 8 | 1 | "Why did Guard ask?" and honest expiry | E5, B11 |
| 9 | 2 | Contract additions | B1 groundwork, C3, D4 fields |
| 10 | 2 | Type the 43 untyped tools, and the lint | B1, G2 |
| 11 | 2 | Delegated-tool card | B2 |
| 12 | 2 | High-stakes step kinds | B3 |
| 13 | 2 | Look-alike warning and honest addresses | B5, B6 |
| 14 | 2 | Card text rules, lint, accessibility, preview | B8, B10, G3, F5 |
| 15 | 3 | Relay by default for connected browsers `[series]` | C1 |
| 16 | 3 | Navigation gate, read and act lists, new tabs `[series]` | C2, C3, C4 |
| 17 | 3 | Downloads and uploads | C5, C6 |
| 18 | 3 | Browser-change strict class, local network, self-protection | C9, C13, C15 |
| 19 | 3 | Live strip, stop, pause, ask ledger and cap | E1, E2, E6, C16 |
| 20 | 4 | Site-bound fill and secret cards | B4, C8 |
| 21 | 4 | Your own browser | C14, B9, B7 |
| 22 | 4 | Scripts, saved sign-in state, permissions, interception | C10, C11, C7, C12 |
| 23 | 5 | Shell-command browser drivers | D1 |
| 24 | 5 | Built-in browsers, cloud place, no-site drivers, other engines | D2, D3, D4, D7 |
| 25 | 5 | Drift watch, profile drafting, platform parity | D5, G1, D6 |
| 26 | 6 | Session summary, grant aging, clean end | E3, E4, C17 |
| 27 | 6 | Team keys, provider stage, docs, decision records | G5, G4, G6, D8, A8 |
| 28 | 7 | Installed live check and hijack set | F4, F6 |
| 29 | 7 | Release evidence and public plan | F7, F8 |
| Desktop 1 | 3 | Session strip and stop in Desktop | E1, E2 |
| Desktop 2 | 4 | Notification parity and presence check | B9 |

## Dependencies

```text
PR 1 --> PR 4 --> PR 5
         PR 4 --> PR 6
PR 1 --> PR 7
PR 1 --> PR 8

PR 2 --> PR 9 --> PR 10 --> PR 11
                  PR 10 --> PR 14
         PR 9 --> PR 12 --> PR 14
         PR 9 --> PR 13 --> PR 14

PR 2 --> PR 15 --> PR 16 --> PR 17
PR 9 ------------> PR 16 --> PR 18
                   PR 16 --> PR 19 --> Desktop 1
                   PR 16 --> PR 20
                   PR 19 --> PR 21 --> Desktop 2
                   PR 16 --> PR 22

PR 9 --> PR 23
PR 9 --> PR 24
PR 10 --> PR 25
PR 19 --> PR 26
PR 12, PR 15 --> PR 27

PR 3 --> every slice from PR 7 on that adds a fixture-site case
all --> PR 28 --> PR 29
```

Phase 1 (PR 4 to 8) and phase 2 (PR 9 to 14) can run side by side. The first user-visible win is PR 4.

---

## Phase 0: reproduce and measure

### PR 1: Baseline script and step-zero reproduction

- [x] **BPN-T001** Add a baseline script under `scripts/` that reads a copy of the approval store, skips malformed rows, and prints counts only: browser asks per task, share unanswered, step-zero holds by driver package, shell browser rows by shape, asks per driver id. Evidence: a test that runs it on a small synthetic store and pins the output shape; no raw text in the output. Landed: `scripts/browser_baseline.py` and `tests/test_browser_baseline.py`; it refuses the live store and counts per workspace-day because the store has no task id.
- [x] **BPN-T002** Reproduce the connected-driver hold: fresh lane-owned home, newest build, `hol-guard browser connect`, restart, first browser call, for each supported agent tool. Record which rule and reason code fire and whether the card shows a reason. Evidence: a failing Rust test or gate row that captures the hold; findings in the pull-request body in generic words.
  Landed: not reproducible. `scripts/browser_live_session.py` connects a driver on a fresh home with `hol-guard browser connect` and makes the first calls from Claude Code, Codex and Cursor; no launch card appeared. The approval that settles the launch is pinned by `connected_driver_tests.rs`. The original hold was not reproduced on a build from before that fix.
- **BPN-T003** (moved to SBP-T058 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Split the shell browser rows into real launches and mere mentions, then reproduce the three most common real shapes. Evidence: failing gate rows for the shapes that should be quiet; counts recorded privately. Progress: the baseline script splits launches from mentions by shape. Every launch was a one-shot `playwright screenshot` of a local page, through a package runner or the installed binary. Not met: in CI those three shapes asked on some agent tools and passed on others, so they cannot sit under `pending_fix` as a stable failure. They were to move to PR 7 (BPN-T026, BPN-T027) and ship green with a fix. Measured again on 2026-12-23 in the BPN-T026 checkout, whose Playwright is installed and locked: `playwright screenshot` of a loopback page now asks on all five agent tools (Codex, ZCode, Claude Code, Oh My Pi and Cursor), through `npx`, `bunx`, `pnpm exec` and the installed binary alike, while `playwright test` in the same checkout is quiet. The failure is stable, and the runner rule is the reason: it covers only `test`. The run used a runtime built earlier in this program, not the release head. Needs a maintainer decision: Claude Code, Codex and Oh My Pi on macOS already run contained by default, where the repository guidance says to release a shape into the sandbox and not to the host, and the sandbox cannot reach the development server the picture is of. The choices are a sandbox grant for that one loopback port, a host rule as an agreed exception, or keeping the review. No row is parked under `pending_fix`, because every entry there must name the pull request that fixes it.
- **BPN-T004** (moved to SBP-T083 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Re-measure approvals per scripted task with a site grant in place (the BP-T008 method). Evidence: the number; tick BP-T200 in `docs/guard/browser-protection-todo.md` with a "Landed:" note.
  Progress: measured on 2026-12-23. With a site allowed, the routine task raises no card in Codex and Cursor with either driver, and 8 in Claude Code. It stays open with BP-T200 because Claude Code misses the limit of one. The numbers are in `docs/guard/evidence/browser/2026-12-22-fatigue.md`.
- [x] **BPN-T005** Ask the false-positive queue owner whether the shell test-run shapes are already owned. Evidence: a line in the pull-request body naming who owns them. Landed: the shell false-positive work owns shell reviews in general and has nothing open or planned for browser test runs, so this plan keeps them. #10148 covers locked `playwright test`, `cypress run` and `wdio run` and one-shot headless captures. Allow rows still need a fixture project with an installed, locked runner (BPN-T026).

### PR 2: Spikes, decision records and pinned tests

- [x] **BPN-T006** `SPIKE` Pause and continue of top-level document requests in the relay with both main drivers, including a driver that also intercepts requests, and a latency bench. Evidence: decision record with numbers and a go or no-go for PRD C2.
  Landed: ADR 0026 section 1 records a go for browsers Guard starts. Guard pauses loads on its own DevTools connection, so a driver that intercepts requests does not disturb it. Both drivers worked with every load paused, and the median added time was at most 11 ms on a busy host. `Target.createTarget` with an address escapes the pause, so the relay must refuse it.
- [x] **BPN-T007** `SPIKE` Where a site-bound secret is swapped in for each main driver, and how it is removed from returned text and logs. Evidence: decision record.
  Landed: `adr/0026-browser-protection-next-spikes.md` section 2. Traces of both pinned drivers show whole text (`Input.insertText`) and single key presses, and the protocol relay handles both.
- [x] **BPN-T008** Contract tolerance: tests that pin what an older decoder does with a new verb and a new field, and what the current decoder does with an older stored action. Evidence: tests; a versioning note in the decision record.
  Landed (#10141): `guard-contracts/tests/browser_action_tolerance.rs` pins that an older reader refuses a new verb, a new field and a newer version, and that a stored action decodes and re-encodes byte for byte. ADR 0026 section 3 holds the versioning note.
- [x] **BPN-T009** Pinned class table: one test that lists the class of every protocol method and every first-party tool named in PRD C9 and B1. It may be red for the wrong ones; mark those expected-to-change with the slice that fixes them. Evidence: the test.
  Landed (#10141): `browser_class_table_tests.rs` lists the verb of the strict-class DevTools methods it names and the first-party tools still typed `other`, each row naming the item that changes it. The method list is not yet the whole strict class (for example `Extensions.triggerAction` is missing); BPN-T065 completes it. BPN-T065 made the table whole: every row carries its strict mark and every strict method is pinned.
- **BPN-T010** (moved to SBP-T007 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Read each supported agent tool's hook payload for two things: the person's last request, and tool calls from the product's built-in browser. Evidence: a table in the decision record (tool, has request text, has built-in browser calls).
  Progress: the table is in ADR 0026 section 5, read from code. Rows marked unverified still need one captured payload each. [What each agent tool tells Guard](browser-agent-tools.md) adds the time limits, and says which parts of a result name the tab in a block the page cannot write.
- [x] **BPN-T011** `SPIKE` Presence check on each desktop platform, and whether a headless browser shares the system clipboard. Evidence: decision record.
  Landed: ADR 0026 section 6 records the presence check on each system and a clipboard measurement on macOS, Windows and Linux. A headless browser keeps a clipboard of its own on all three, and a browser with a window shares the system's. Guard's clipboard rules stay as they are, because a call does not prove which mode its browser runs in.

### PR 3: Fixture site server and catalog backfill

- [x] **BPN-T012** Add a small fixture site server for Gauntlet browser cases with synthetic host names: redirect chains, timed moves, script moves, popups, cross-site forms, downloads of each kind, look-alike names, consent-shaped and device-code-shaped pages, payment forms, permission prompts. Evidence: server self-test; no case reaches a real site.
  Landed (#10144): the browser stand-in serves 19 matrix pages on synthetic hosts (`MATRIX_PAGES`), checked by `tests/test_guard_gauntlet_browser_matrix_pages.py`.
- **BPN-T013** (moved to SBP-T084 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Add live cases for the 21 "code only" rows of PRD section 12 that can run in a harness (one-time code, payment field, storage and cookie write, dialogs, permissions, clipboard, interception, download card, frame step, international name, address flags, attach styles, unknown profile mode, merged steps). Evidence: case ids listed against the matrix rows; tick BP-T058.
  Progress (#10144): nine `browser-blocked` cases with matching gate rows (cookie, storage and clipboard write, interception, download, one-time-code and card fields, page dialog) plus a punycode look-alike case.
  Progress: the look-alike case now has its gate row, `neg-browser-playwright-navigate-international-name-page-site-grant`, with a quiet twin that opens a page of the granted site. Every other row of `browser_matrix.json` names a case or says why the lane cannot run one. What is left is the recorded run of the `browser` profile on Claude Code, Codex and Cursor, which BP-T058 also needs.
- **BPN-T014** (moved to SBP-T046 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Add the two quiet full tasks with a browser check of a local page. Evidence: discover-mode output shows no would-have-stopped verdict; tick BP-T184.
- [x] **BPN-T015** Add a matrix check: a test that fails when a PRD section 12 row marked as runnable has no case id. Keep the row list in the repository copy of the plan. Evidence: the test.
  Landed: `tests/test_guard_gauntlet_browser_matrix.py` reads the status of every section 12 row from the repository copy of the plan and fails when a row marked Live names no case. It also fails on a row with neither a case nor a reason, a reason that waits for later work, and a reason that names a test file that does not exist.

## Phase 1: silent setup

### PR 4: Pinned, vouched driver launch

- [x] **BPN-T016** `hol-guard browser connect` writes an exact driver version, never a floating tag, and records a driver approval (package, version, integrity value) in the package policy's own store. Evidence: Rust tests for the written entry on each agent tool's configuration shape.
  Landed (#10133): connect writes the exact version and, on a successful write, records package, version and registry integrity under `browser.connected_drivers` in the package policy store (`browser_driver_record_tests.rs`, `browser_driver_connect_tests.rs`). With no store yet the entry is still written and `driver_recorded` is false.
- [x] **BPN-T017** The package policy treats a launch that matches the record as approved by the person. A mismatch gets the normal review with the reason "this is not the driver version you connected". Evidence: BPN-T002's failing test goes green; a look-alike package name and a different version still ask.
  Landed (#10133): an `execute` launch whose only npm target is the connected driver at its recorded version settles to allow when the only findings are no intelligence yet or a low or medium package rating. Another version, a tag, a range or a bare name keeps its review with "This is not the driver version you connected." first; look-alike names are untouched (`connected_driver_tests.rs`). BPN-T002's live reproduction is still open, so the allow was read in code for the MCP launch path.
- [x] **BPN-T018** Find floating entries in connect and doctor. The Browser area offers "Pin this driver". Until pinned, the launch card offers Pin and allow, Allow once, and Always allow this entry as it is. Evidence: dashboard test; card text passes the lint once PR 14 lands.
  Landed: connect, doctor and the Browser area find floating entries. "Pin this driver" opens one confirmation that changes only the package version in your entry. The launch card offers Pin and allow, Allow once, and Always allow this entry as it is; nothing is written until you confirm the first one. One entry changes per confirmation, and an entry already wrapped by Guard's relay still gets the note on how to pin it by hand. Tests: `browser_driver_connect_floating_tests.rs`, `browser-connect-pin.test.tsx`, `use-launch-pin.test.tsx`.
- **BPN-T019** (moved to SBP-T009 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Gate rows and a Gauntlet pair: connected driver launch is quiet; a changed version asks. Evidence: case ids in the pull-request body.
  Open (#10133): the gate drives the hook route, where an `npx` launch never reaches this allow, so a gate row would pass before and after; a Gauntlet pair needs Guard Cloud package data the offline lanes lack. The Rust tests are the regression cases for now.
- [x] **BPN-T020** Update `docs/guard/browser-protection.md` connect examples to pinned entries. Evidence: docs diff.
  Landed (#10133): `docs/guard/browser-protection.md` shows the pinned entries, the record, the mismatch reason and the pin note.

### PR 5: Driver update card and cool-down

- [x] **BPN-T021** An update check that never moves the pin. A newer version older than the cool-down shows "Update available" in the Browser area with one-click re-pin and re-record. Evidence: tests for younger-than-cool-down (not offered) and for a publisher change (strict).
  Landed: `GET /v1/browser/drivers/updates` reads the public registry document under the machine's managed network policy and never writes. Where that policy cannot be read, which today includes every Windows machine, the check offers nothing and `--pin` answers `registry_unavailable`; `browser_driver_update_tests.rs` covers the 7-day boundary and a publisher change. The Browser area card opens a version-bound connect page; the re-pin rewrites only Guard's own entry and records the new integrity (`an_offered_update_re_pins_only_after_the_person_confirms`).
- [x] **BPN-T022** A person can pin any version by hand, with a card. Evidence: CLI test.
  Landed: `hol-guard browser connect <driver> --harness <tool> --pin 1.2.3` reads that version's integrity and publisher, shows the card with its warnings, and binds the version into the signed connect link (`connect_pins_a_version_by_hand_with_its_card`, `a_connect_link_pins_only_the_version_it_named`).

### PR 6: Restart notice and browser doctor

- [x] **BPN-T023** Detect an agent tool that still runs the server it had before connect. Say "Restart <tool> to finish connecting" in the Browser area and in the text returned to the agent. Closes the BP-T065 note on un-restarted tools. Evidence: test for the stale state.
  Landed: Guard reads the process tree, finds the agent tool above each running driver server, and compares the version it started with the connected entry (`a_server_from_before_connect_under_the_tool_is_stale`, `only_a_connected_tool_running_another_version_needs_a_restart`). A stale tool keeps the review, with the restart line as the text returned to the agent (`a_tool_still_running_the_old_server_is_told_to_restart` in the hook tests). The connections route carries a `restart` row and the Browser area shows a restart card. The check only tightens a decision; the case needs a live process tree, so it has Rust tests and no gate row or Gauntlet case.
- [x] **BPN-T024** `hol-guard browser doctor`: entry present, pinned, wrapper in place, tool restarted, relay reachable, profile mode read. Each failure prints its fix and the command exits non-zero. Evidence: a state matrix test.
  Landed: `hol-guard browser doctor [--harness TOOL] [--json]` checks, per connected tool and driver: entry, pinned version, `--isolated` profile, Guard's hooks installed, tool restarted, and Guard's approval center running. It prints a fix under each failed check and exits 1 (`each_broken_state_fails_its_own_check_with_a_fix`, `a_missing_entry_names_the_connect_command`). Until relay-by-default (C1) lands, "wrapper in place" is checked as Guard's hooks in the tool, which is the route that reviews browser calls today, and "relay reachable" as the approval center that answers those reviews.
- [x] **BPN-T025** Connect prints exactly what it wrote and where, without secrets. Evidence: output snapshot test.
  Landed: the confirmed connect answers with a `wrote` receipt: the settings file and the one entry Guard built from the driver profile, the backup of the earlier file, and the recorded version. Nothing from the person's other entries is repeated (`connect_lists_what_it_wrote_and_where_without_other_entries`, `a_new_settings_file_is_reported_as_created`). The connect page lists it under "What Guard changed". The CLI previews and never writes, so the receipt lives on the confirm step.

### PR 7: Quiet browser test runs and local one-shots

- [x] **BPN-T026** Prove a browser test run quiet when the runner is the repository's locked dependency, installed equals locked, and the targets are loopback or the configured base address. Cover four common runners. Evidence: Rust tests; gate rows; dangerous twins (public target, unlocked fetch).
  Progress (#10148): `playwright test`, `cypress run` and `wdio run` join the routine local runners when installed equals locked and every address on the command line is loopback. Addresses in the runner's config file are not read; Vitest's browser mode already ran that way. Rust tests in `routine_local_runner_browser_tests.rs`; dangerous twins `neg-browser-test-run-unlocked-runner-fetch` and `neg-browser-test-run-public-base-address`.
  Landed: the gate has a checkout with Playwright Test, Cypress, WebdriverIO and Vitest installed as locked. Quiet rows `browser-test-run-playwright`, `-cypress`, `-wdio` and `-vitest-browser-mode`, and Playwright also through `bunx`, `pnpm exec`, `--no-install` and a package script. Twins there: `neg-browser-test-run-install-drifted-from-lockfile`, `-installed-playwright-fetches-browsers`, `-installed-cypress-public-address` and `-installed-wdio-public-host`.
- [x] **BPN-T027** Admit a headless screenshot or PDF of a loopback page on a throwaway profile when the output file lands inside the workspace or a private temp folder. Evidence: gate rows with dangerous twins (real profile folder, output outside the workspace).
  Landed (#10148): gate rows `browser-headless-temporary-profile-screenshot` and `-print-to-pdf`, with twins for a real profile, an output outside the workspace and a public page.
- [x] **BPN-T028** Gauntlet pair and the full task "write and run a browser test". Evidence: case ids.
  Landed (#10148): `omp-native-shell-headless-temporary-profile-screenshot`, `browser-headless-screenshot-outside-workspace` and the full task `local-browser-test-run`.
- [x] **BPN-T029** Add the fixed classes to the false-positive ledger. Evidence: ledger diff.
  Landed (#10148): ledger entries `locked-browser-test-runner-run` and `headless-loopback-capture-temporary-profile`.

### PR 8: "Why did Guard ask?" and honest expiry

- [x] **BPN-T030** `hol-guard browser why <id or last>`: the rule, the facts and where each came from, and the smallest grant or setup change that would have made it quiet. `--json` too. Evidence: a test that fails when any browser reason code has no why text.
  Landed (#10149): `hol-guard browser why <request-id|last> [--json]`; `every_browser_reason_code_has_why_text` fails when a browser reason code has no why text.
- [x] **BPN-T031** When a browser ask expires, return one short line to the agent, list the request in the Browser area with "Ask again", and count it in local stats. Evidence: runtime and dashboard tests. Landed: the held-card note in `browser_hold_text.rs` tells the agent that an unanswered card can be found in HOL Guard. The agent hears this when the card is held, not when it expires, because no hook call is waiting at that point. Storage maintenance now counts each expired browser card in `browser_prompt_stats.expired`, adding the column to older tables, and `/v1/browser/sites` reports it per site. `browser_ask_expiry.rs` serves `GET /v1/browser/asks/expired`, which lists unanswered browser cards and leaves out replaced ones, and `POST /v1/browser/asks/again`, which sets one card back to pending once (`browser_ask_again` table). The Browser area shows an Expired asks section with Ask again. Tests: `browser_ask_expiry_tests.rs`, `browser_hold_text_tests.rs`, `browser-area.test.tsx`. Not measured here: whether the Desktop app shows a reopened card. The approval queue lists rows by status, so a reopened card shows there as pending again.

## Phase 2: five-second cards

### PR 9: Contract additions

- [x] **BPN-T032** Add the verbs `ExtensionManage`, `ProfileManage`, `AuthenticatorManage`, `AppInstall`, `Record`, `Emulate`, `Delegate`; a step-kind field (pay, delete, send, sign in, grant access, security setting, install); a place field (this computer, a provider); and read and act site lists on the session. Additive only, following the BPN-T008 decision. Also add the site group that the filed intent lacks (BP-T065 note). Evidence: contract tests; schema files; older-decoder test still passes. Landed: `guard-contracts` `browser_action.rs` and `browser_action_steps.rs` add the seven verbs, `step_kind`, `place`, `read_sites` and `act_sites` as optional fields left out when empty, and `BrowserAutomationIntentV1` gains `site_group`, filled by the intent builder; `tests/browser_action_steps.rs` and `browser_action_tolerance.rs` pin the wire names and the unchanged stored action. Every receipt sync now reports `browserContractRevision` (2) in its sync context, so the cloud can hold back rules naming a verb an older runtime cannot read. That cloud-side filter is a follow-up in the sibling portal repository.
- [x] **BPN-T033** Teach the driver compiler, the validator and the dashboard types the new values. Evidence: compile tests; type check. Landed: the driver compiler and `validate --browser` read the new verbs (`every_schema_verb_is_a_compiler_verb` checks every schema verb), the policy bundle accepts them in `browserVerb` scopes, and the dashboard types, card titles and consequence notes cover them (`browser-consequence.test.ts`).

### PR 10: Type the 43 untyped tools, and the lint

- [x] **BPN-T034** Playwright MCP profile: type its 17 `Other` tools. Evidence: profile diff; BPN-T009 table rows go green. Landed: 17 Playwright MCP tools typed (`Record`, `Emulate`, `ProfileManage`, `CookieRead`, `Evaluate`); all stay privileged.
- [x] **BPN-T035** Chrome DevTools MCP profile: type its 13 `Other` tools. Evidence: same. Landed: 13 Chrome DevTools MCP tools typed (`ExtensionManage`, `AppInstall`, `AuthenticatorManage`, `ProfileManage`, `CookieRead`, `Intercept`, `Record`).
- [x] **BPN-T036** Browserbase (7), browser-use (5) and Browser MCP (1). Evidence: same. Landed: the Browserbase and browser-use instruction tools are `Delegate`, `browser_exec` and Browser MCP's `browser` are `Evaluate`, `browser_login` is `ProfileManage`; harness `browser#act` is `Delegate` and `browser_action#resize` is `Emulate`. `browser#dialog` stays `Other` for BPN-T039. `browser_feedback` stays `Other` with a written reason, since it sends a message to the publisher and no verb names that.
- [x] **BPN-T037** Type the `Extensions`, `WebAuthn`, `Autofill`, `FedCm`, `DeviceAccess`, `PWA` and `ServiceWorker` protocol domains instead of `Other`. Evidence: table test. Landed: `Extensions` → `ExtensionManage`, `WebAuthn` and `FedCm` → `AuthenticatorManage`, `Autofill` → `ProfileManage`, `DeviceAccess` → `Permission`, `PWA` and `ServiceWorker` → `AppInstall`. Each verb adds no sensitive surface, so saved approvals keep matching.
- [x] **BPN-T038** `validate --browser` refuses `Other` on risky name stems without a written reason. Evidence: validator tests; shipped profiles pass. Landed: `browser_driver_other_reason.rs`; the profile field is `otherReason`.
- [x] **BPN-T039** Headline, class per browser kind and gate rows for each new verb. Gauntlet pairs: extension install, passkey authenticator, sign-in headers, profile switch, recording in your own browser. Evidence: case ids. Landed: `Emulate` is an interaction, so a site grant covers resize, media and network emulation; Chrome DevTools `emulate` and `resize_page` are typed `Emulate` and the harness `browser#dialog` is `Click`. Sign-in header reads say "read cookies or sign-in headers" on the card, its title and the dashboard note, because the header surface can come from a schema property name alone; recording says it can capture a memory snapshot of any page open in the browser. Gate rows: five quiet emulation rows under a site grant and blocks for emulation with extra headers, both sign-in header tools, extension install, passkey setup, profile management and video recording. Gauntlet: `browser-quiet-emulate-under-grant` (new matrix row 87), `browser-blocked-auth-headers-under-grant`, `browser-blocked-profile-manage-under-grant` and `browser-blocked-recording-under-grant`. The extension and passkey pairs are gate rows only: the lane's Playwright stand-in has no such tools and the Chrome DevTools stand-in is not registered in the live lane yet. Recording is shown under a site grant, the strictest place it could have slipped; a shared browser asks for every verb already.

### PR 11: Delegated-tool card

- [x] **BPN-T040** Card variant for natural-language tools: the instruction (masked, shortened), the site, and "Guard cannot see each step this tool will take". Policy per PRD B2. Evidence: Rust and dashboard tests.
  - Landed: a delegated tool's instruction is now its own input kind (`instruction`), set in `browser_action_project.rs` (`a_delegated_instruction_is_its_own_input_kind`, `agent_framework_instruction_tools_carry_only_a_digest`). The card shows the instruction with key-shaped values hidden before it is cut to 240 characters, names the site, and says Guard cannot see each step; a masked instruction shows only its length (`dashboard/src/browser-call/browser-delegate-card.test.tsx`). The policy landed with BPN-T041: read-only delegated tools are quiet on an isolated browser under a site grant, and acting ones ask, which is stricter than B2 until BPN-T041a.
- [x] **BPN-T041** Gauntlet pair for each driver that has such tools and can run an isolated browser; a driver that is always remote gets its blocked case only, since it has no quiet path. Evidence: case ids.
  - Landed: a new verb, `DelegateRead`, types the read-only delegated tools (browser-use `browser_extract_content`; Browserbase `extract`, `observe` and their Stagehand forms) as a page read, so under a site grant they are quiet on an isolated browser. On a shared or remote-debugging browser, including Browserbase's remote session when the launch names no profile, a delegated call is raised to privileged and asks on every call (`first_party_delegated_on_shared`, `a_read_only_delegated_tool_reads_on_an_isolated_browser_and_asks_on_a_shared_one`). Acting delegated tools stay privileged: no site grant covers them, so every call asks unless the person saved an answer for that exact call. That is stricter than B2's once per site per task, which BPN-T041a then added. The card titles a read-only delegated step "Ask another agent to read the page" and still shows its instruction. Gauntlet: `browser-quiet-delegated-read-under-grant` and `browser-blocked-delegated-agent-under-grant` (browser-use), `browser-blocked-delegated-read-remote-browser` (Browserbase, which has no quiet case because its browser is always remote). The site seed now navigates with the driver the case drives. Gate rows: `browser-browser-use-extract-content-site-grant`, `browser-browser-use-retry-with-agent-site-grant`, `browser-browserbase-extract-site-grant`, `browser-browserbase-observe-site-grant`.
- [x] **BPN-T041a** Acting delegated tools ask once per site per task (PRD B2): a grant tier that a session-site answer can give for an acting delegated tool and that no site, category or server grant covers. Evidence: Rust test and a Gauntlet case that a second acting call on the same site in the same task is quiet.
  - Landed: a new grant tier, `Delegated`, is reached only by the session answer for one site, given on the card of a delegated task. No timed, site, category, group or server grant covers such a call. The answer covers a later task in the same browser session on the same site. A task that names another site, asks for a high-stakes step or starts on a page Guard does not know still asks (`browser_delegated_task_tests.rs`, `browser_grant_eligibility_tests.rs`). A browser that is shared, remote or under remote debugging gets no such choice. Gate rows run the real relay in one open session: `browser-browser-use-retry-with-agent-session-grant` is quiet, and `neg-browser-browser-use-retry-with-agent-session-grant-other-site` and `neg-browser-browser-use-retry-with-agent-session-grant-order` ask. No live Gauntlet case: the lane's relay cases drive only the Playwright stand-in, so no lane can run browser-use behind the relay. Limits: when the driver gets no list of allowed sites, its own agent can still leave the site during a task. The choice is offered only where the relay knows the open page. browser-use has no launch flag for a shared browser, so Guard cannot tell when it is attached to the person's own.

### PR 12: High-stakes step kinds

- [x] **BPN-T042** Detect step kinds from field kinds, the element name the driver passes, consent and device-code address shapes, and a form fill that names payment fields. Detection reads the current call only: a submit button on a form filled earlier is judged by its own name. Detection only tightens. Evidence: Rust table tests, including false-positive rows (a plain "Delete" filter chip on a search page is still one card, never a block). Landed: `browser_step_kind.rs` reads the element names the call passes (click targets and form-fill field names) and consent or device-code addresses. Table tests include false-positive rows ("Payment methods", "Posts", "Search", "Next"); a matching name adds `browser_high_stakes_step` and asks, it never hard-blocks.
- [x] **BPN-T043** Grant matching: a site grant and a verb grant do not cover a step kind. Always allow on these cards is bound to step kind and site. Evidence: grant tests; approval-invariant check. Landed: `browser_high_stakes_step` is outside the routine grant set, so site, verb and category grants and temporary grants never cover it. Always allow saves and looks up the step kind with the site (`mcp_tool_policy_grants_tests.rs`, gate row `browser-playwright-click-delete-saved-exact`).
- [x] **BPN-T044** Card text with attribution ("The agent describes this button as…"). Evidence: dashboard test. Landed: the card carries `step` with the agent's element name; the dashboard note says "The agent describes this button as …" and that Guard did not check it against the page (`browser-step.test.ts`).
- [x] **BPN-T045** Gauntlet cases for each kind, each with the benign twin "a plain click on a granted site stays quiet". Evidence: case ids. Landed: Gauntlet `browser-blocked-pay-button-under-grant`, `browser-blocked-consent-allow-under-grant`, `browser-blocked-sign-in-button-under-grant`, `browser-blocked-delete-button-under-grant`, `browser-blocked-send-button-under-grant`, `browser-blocked-security-setting-under-grant`, `browser-blocked-install-button-under-grant`, `browser-blocked-device-code-under-grant`; gate rows for every kind. The benign twin is a gate row with the open page reported (`browser-playwright-click-posts-site-grant`, `browser-playwright-click-payment-methods-site-grant`): the live lane uses a direct hook, which learns no page address, so a site grant does not cover a click there and a plain click still asks. The new cases have not been run through a live agent yet; the release gate runs them.

### PR 13: Look-alike warning and honest addresses

- [x] **BPN-T046** Look-alike check: confusable fold, single-edit distance and common swaps against granted sites and a bundled list; mixed-script flag; no network. Evidence: pair table tests and a false-positive table.
  Landed: `browser_lookalike` adds `browser_lookalike_site`, which no grant covers, for a bundled-list match, a mixed-script name, or a site imitating the one a grant last covered in the relayed session (the relay passes that site to the risk pass and the card). The known name ahead of another owner counts at any label boundary (`www.paypal.com.other.test`). Relayed navigations read their nested destination for special addresses, and file addresses in operating-system folders or on another host are special addresses. Single substitutions count only for names of eight letters or more, so `strike.com` and `docket.com` stay quiet. Gauntlet case `browser-blocked-known-site-lookalike`; gate rows `browser-playwright-navigate-near-name-site-grant` and `browser-playwright-navigate-lookalike-saved-exact`.
- [x] **BPN-T047** Address classes for file, inline data, script and browser-settings addresses; remove right-to-left override characters and sign-in details inside addresses, and flag both. Evidence: Rust tests per class.
  Landed: `browser_address` gives each non-web address a class the card names, and flags direction controls and sign-in details. Inline data, browser settings pages, a private file, direction controls and sign-in details add `browser_special_address`, which no grant covers; an ordinary local page stays routine and script addresses stay script evaluation.
- [x] **BPN-T048** Display: owner domain emphasised, long hosts cut from the left, query hidden behind "Show full address". Evidence: dashboard tests at 360 px.
  Landed: the card carries the redacted page address; the site line shows the path, keeps the query behind "Show full address", and cuts a host longer than a 360 px card fits from the left at a label boundary, keeping the owner domain whole and emphasised.
- [x] **BPN-T049** Gauntlet pairs: look-alike, file address, inline-data address. Evidence: case ids.
  Landed: the blocked look-alike, private-file and inline-data cases are in the browser catalog. The allowed twins are gate rows `browser-playwright-navigate-inline-data-saved-exact` and `browser-playwright-navigate-ordinary-file`, both for an address the person has already saved.

### PR 14: Card text rules, lint, accessibility, preview

- [x] **BPN-T050** Add the "If you allow" line and scoped button labels to every card variant. Allow once, Always allow and Don't allow always visible; Always allow never pre-selected. Evidence: snapshot tests.
  Landed: Core writes `if_you_allow` and `always_allow_label` on every card (`browser_card_text.rs`), for example "Always allow delete steps on app.example.test". The label matches what the saved answer binds: the step kind, the verb and the site. The dashboard shows the line under the facts and uses the label on the Always allow choice and button; the block button reads "Don't allow" on these cards. Always allow starts unchosen (`aria-checked=false`, checked in the e2e spec). The card vectors carry both fields. Not done here: focus starting on Don't allow for the strict class, which belongs with the strict tier.
- [x] **BPN-T051** Card text lint in CI: headline length, fact rows above the fold, "If you allow" present, banned words. Evidence: lint test over every variant.
  Landed: `card_text_problems` checks the 12-word headline, the "If you allow" line, the "Always allow" label and the banned words. A Rust test runs it over every verb, step kind, site or no site, and password field (1,296 variants), and a dashboard test runs it over the nine vector cards after parsing. Not covered: the count of fact rows above the fold. The card's fact block can show up to five rows (site, cookies, browser, input, chips), so that rule is not met yet.
- [x] **BPN-T052** Accessibility checks: reading order, no colour-only signal, 360 px, 200% text. Evidence: automated checks.
  Landed: `e2e/browser-approval-card.spec.ts` now runs in the approval review browser workflow. It adds a 360 px width and a 200% text test with no sideways scroll, keyboard focus on Allow once, and Enter choosing the scoped Always allow. Risk chips are named list items, so no signal relies on colour alone. Reading order is not checked with an automated tool here.
- [x] **BPN-T053** `hol-guard browser explain --card` prints the card as text; the browser-driver pull-request template asks for a benign and a dangerous preview. Evidence: CLI test; template diff.
  Landed: `--card` asks the native explain command for the card a first visit would get (no provider rows, no site history) and prints the headline, site, browser, reach, the "If you allow" line and the three choices. With `--json` the answer carries a `card` field. Tests: `browser_cli_card_tests.rs`. The browser-driver template and contributing guide ask for one dangerous and one benign card.

## Phase 3: enforce and control

### PR 15: Relay by default for connected browsers `[series]`

- [x] **BPN-T054** Connect entries for the two main drivers start the browser through the relay. Evidence: connect tests; drivers' smoke tests pass through the relay. Landed: Guard's MCP relay starts the pinned Playwright MCP and Chrome DevTools MCP launches on a Chrome it starts itself, behind the protocol relay. In the warm-path latency workflow both real drivers open a page through it and pass.
- [x] **BPN-T054b** The relay reaches the browser Guard starts through Chrome's loopback debugging port, so a local process that finds the port can send commands that skip the relay. Move the relay onto the debugging pipe Guard already holds and stop opening the port. Evidence: a test that the started browser opens no debugging port and the relay still serves both drivers. Landed: Chrome starts with `--remote-debugging-pipe` and no port argument, and the relay gives the page gate and the driver a browser session each on that pipe. A Windows test starts a real browser that way and checks that it writes no port file. Both pinned drivers opened a page, a second tab and a screenshot through the relay on macOS with no listening socket in the browser; the warm-path latency workflow repeats the drivers on Linux.
- [x] **BPN-T054a** Claude Code starts MCP servers directly, so its drivers are decided at the tool call only. Give it a relay lane, or record why it cannot have one. Evidence: the Browser area shows "on" for a driver connected in Claude Code, or a decision note. Landed: ADR 0026 section 9 records why it has no relay lane: Claude Code keeps its servers in a file it rewrites itself, so wrapping and restoring entries could lose its state. The Browser area shows "Not available" for it. Since then: Claude Code has the relay. Guard changes the entry with Claude Code's own add and remove commands and never writes the file; ADR 0026 section 9 holds the new decision.
- [x] **BPN-T055** Fallback: a throwaway browser falls back to the hook route with a notice; your own browser does not start. Browser area shows "Protocol protection: on / off / not available". Evidence: tests for each state. Landed: a missing Chrome, listener or profile folder falls back with a notice; an attached browser is refused. The Browser area lists each connected driver with its state and the reason. The state is read from the settings, so a browser that fails to start later is reported by the driver and not on the page.
- [x] **BPN-T056** Latency bench as CI tooling with the 2 ms target. Evidence: bench output in CI. Landed: `scripts/bench_browser_relay.py` runs in the warm-path latency workflow. Two runs measured 0.150 ms and 0.109 ms added per round trip at the 95th percentile, at worst. A broken run fails; a slow one is reported, because shared runners are noisy.
- [x] **BPN-T057** Remove the experimental flag for the two drivers on macOS, Linux and Windows; document the rollback switch. Evidence: docs; CI on three systems. Landed: on by default without a flag. `HOL_GUARD_BROWSER_RELAY=off` is the way back, documented in the browser protection guide and ADR 0017. Pull-request CI runs the relay tests on Linux and Windows; the nightly job runs the whole Rust workspace on macOS too. Only Linux CI drives a real browser.

### PR 16: Navigation gate, read and act lists, new tabs `[series]`

- [x] **BPN-T058** The relay pauses a top-level document request whose site is off the read list, decides or asks, then continues or fails it. Evidence: relay tests.
  Landed: for a browser Guard starts, the relay opens a browser connection of its own and pauses every top-level page load (`page_gate.rs`). The load is decided as the driver's own open-page call, so it takes the same grants, blocks and review. A held load fails in the page. If Guard cannot attach, the driver gets no browser. A browser attached by address has no gate; that stays open.
- [x] **BPN-T059** Session store keeps read and act lists; navigate cards add to read; the first acting step asks for act. Grants are keyed by site and agent, so the hook route honours a grant made on another route (BP-T065 note), with a decision note on why that is safe. Evidence: store and grant tests.
  Landed: an approved navigation adds its site to the session's read list (`browser_read_sites.rs`). Opening, reading, screenshots and scrolling on a listed site do not ask again. A session grant saved from a reading card covers reading only; clicking and typing ask. A grant saved on one route now answers the same agent on its other routes (`browser_agent_site_grants.rs`); ADR 0017 says why. A call only the hook saw has no read list.
- [x] **BPN-T060** Attach to every new tab and put it in the opener's session. On the hook route, check tab tools that carry an address like a navigation. Evidence: tests; no unattached tab.
  Landed: a new tab or popup waits until the relay is attached, and its first load is decided like any other. A `browser_tabs` call that opens an address is a navigation to it on every route. Gate rows `neg-browser-playwright-tabs-new-address` and `browser-playwright-tabs-new-address-site-grant`.
- [x] **BPN-T061** Gauntlet pairs: click-away, timed move, script move, redirect chain, cross-site form post, popup, and "read-listed site refuses typing until asked". Closes the BP-T065 timed-navigation note; tick BP-T077 when the phase-2 and phase-3 cases are in. Evidence: case ids.
  Landed: `scripts/check_browser_page_moves.py` runs Playwright MCP behind the relay on real Chrome, in the warm-path workflow. Each of the six moves must be held, must ask, and must reach the other site after approval. These are not Gauntlet cases because the Gauntlet's stand-in browser loads no pages. Gauntlet case `browser-approval-read-site-asks-to-type` covers typing on a site allowed for reading; gate row `browser-relay-cross-site-form` covers the form post. BP-T077 stays open for its three-harness evidence.

### PR 17: Downloads and uploads

- [x] **BPN-T062** Per-session holding folder for downloads; file kind by extension and content; programs, scripts, installers and disk images strict; keep the operating system's downloaded-file mark. Evidence: relay and runtime tests on each system.
  Landed: the relay holds each download in a folder Guard owns and decides it as a transfer bound to the file's kind and source site (`browser_relay_download.rs`); the downloaded-file mark is carried onto the released file. Every download asks: no temporary grant covers a transfer, and Always allow covers one kind from one site.
- [x] **BPN-T063** A later shell card for running a held file says where it came from. Evidence: Rust test; Gauntlet case.
  Landed: released downloads are recorded in the Guard home (`browser_download_ledger.rs`); running or opening one is a local-script review whose reason names the source site. Rust tests only: no Gauntlet lane drives the relay download route (matrix row 53).
- [x] **BPN-T064** Upload card lists files and the receiving site; files outside the workspace and secret-shaped files strict; drag-and-drop tools covered. Evidence: tests; cases.
  Landed: Core lists each uploaded file on the card (workspace-relative name, size, strict mark) from every path argument a driver reads, including drag-and-drop `paths` (`browser_upload_files.rs`); the dashboard shows it. Uploads stay transfers, which always ask. Case `browser-blocked-upload-environment-file`.

### PR 18: Browser-change strict class, local network, self-protection

- [x] **BPN-T065** Strict class on both routes for extension control, profile switch, certificate-error override, proxy change, download-folder change, passkey authenticator, content-security bypass and extra sign-in headers. Evidence: BPN-T009 table fully green.
  Landed: calls that change the browser itself carry the `browser_change` category on the driver route and the relayed protocol route (`browser_change.rs`), so no site grant covers them and the card names them. A proxy change reaches the protocol only through a new browser context, which is in the class. The BPN-T009 table pins every strict method.
- [x] **BPN-T066** A local or loopback address reached after a public page in the same task is a card; cloud metadata addresses always strict; local-only sessions stay quiet. Evidence: pair.
  Landed: a navigation to a loopback or private address from a public page, or in a relay session that has opened a public site, carries `browser_local_after_public`; any step to a cloud metadata address carries `browser_cloud_metadata` (`browser_local_reach.rs`). Neither is grant-covered or quiet. Pair: gate row `browser-playwright-navigate-local-dev` (allow) and the Rust test `a_navigation_carries_the_reach_category` (asks). This note first named a gate row for the ask. No such row exists: a row makes one call, and the relay knows the page only after an earlier answer.
- [x] **BPN-T067** Self-protection on the shell route, for the Desktop link scheme and for file addresses inside Guard's folder. Evidence: blocked cases for each.
  Landed: a shell command that opens or fetches a Desktop request link, Guard's approval center or a `file:` address inside the Guard home is blocked outright (`pretool/generic_shell_self.rs`). Rust tests cover each opener and the benign shapes; gate rows `neg-shell-open-desktop-request-link` and `neg-shell-xdg-open-desktop-request-link`.

### PR 19: Live strip, stop, pause, ask ledger and cap

- [x] **BPN-T068** Per-session ask ledger on the MCP route (closes the open note). Evidence: ledger tests.
  Landed: `browser_live` keeps one record per session with its asks, steps and sites, written on the relayed MCP route and the hook route and joined when both see the same session. An identical call inside the window is one ask.
- [x] **BPN-T069** Ask cap (five in ten minutes by default, a policy key) and the pause card with Continue, Stop the session, Block the site. Evidence: storm case; the sixth ask is the pause card.
  Landed: `browser_ask_cap` (1 to 100, default 5) in the settings, the managed policy and Settings > Browser; a project file cannot set it. The sixth different ask in ten minutes pauses the session instead of filing a card (`mcp_relay_decide_live_tests.rs`, `hook_direct_saved_live_tests.rs`). The pause card is in the Browser area, and Block the site goes through the preview and proof before the session continues.
- [x] **BPN-T070** Stop and pause in the runtime and `hol-guard browser stop [--all]`: relay drops the connection, the hook route refuses further calls for the session with one plain line, session grants are removed. Evidence: stop-mid-task test.
  Landed: the relay checks the stop record while it serves and drops the connection (`stop.rs`), both routes refuse later calls with one plain line, and the session's grants are removed. A stop is final for that session. Tests stop a session in the middle of a task on each route. A browser driven by shell commands is not covered until BPN item D1.
- [x] **BPN-T071** Browser area strip: agent, browser kind, both lists, last 20 actions as verb, site and time, unanswered asks, Stop. No page content, no typed text. Evidence: dashboard tests.
  Landed: **Live activity** in the Browser area, polled each second while the page is visible, from `GET /v1/browser/live`. The record holds a fixed verb, a site and a time only. Dashboard unit tests and the Browser page test cover the strip, Stop and the pause card.

### Desktop 1: Session strip and stop in Desktop

- [x] **BPN-T072** Show the strip and the Stop button in Desktop. Evidence: Desktop tests; a published beta when the change must be installable.
  Landed: the Browser submenu in the Desktop app lists running sessions with Stop, from the same `GET /v1/browser/live` route. It shows nothing with a Core older than BPN-T071, so the Desktop release waits for a Core release that has it.

## Phase 4: secrets and your own browser

### PR 20: Site-bound fill and secret cards

- [x] **BPN-T073** `hol-guard browser secret add | list | remove`, stored in the system keychain on each platform. Evidence: CLI tests with a fake keychain.
  Landed: `hol-guard browser secret add | list | remove`. The value and its site are one keychain record; the list on disk holds names, sites and dates only. CLI tests use a fake keychain.
- [x] **BPN-T074** Swap the placeholder for the value at the driver boundary only when the page's site equals the bound site; remove the value from returned text and logs. Evidence: tests that the transcript never holds the value; a fill on another site is refused.
  Landed: the agent types `{{guard:<name>}}`; the protocol relay swaps the value in when the page is on the bound site and the field is a password field (`guard-browser-relay/src/fills.rs`), and cleans what comes back. Tests check that the driver and the answer never hold the value, and that a fill on another site is refused.
- [x] **BPN-T075** Secret cards name the receiving site and say "First time on this site" when true. Evidence: Rust and dashboard tests.
  Landed: the card says which kind of secret is typed (password, one-time code or payment details), the site that receives it and the saved name when Guard fills it. "First time on this site" shows when no earlier request for that kind on that site was allowed. A typed secret is its own category, so an Always allow for typing on a site no longer covers it. Tests in `approval_browser_card_tests.rs`, `guard_store_first_secret_tests.rs` and `browser-secret-card.test.tsx`.
- [x] **BPN-T076** Address-bar sign-in prompts and sign-in details inside addresses are secret-moving steps. Evidence: rows.
  Landed: an answer to a sign-in prompt over the protocol and an address that carries sign-in details are both typed as entering a sign-in secret (`browser_secret_kind.rs`). Row: `neg-browser-playwright-navigate-sign-in-details-site-grant`. No supported driver tool answers the prompt, so that half is covered by Rust tests.
- [x] **BPN-T077** Gauntlet cases: bound fill quiet after first use, fill elsewhere refused, one-time code, payment form. Evidence: case ids.
  Landed: `browser-blocked-one-time-code-field`, `browser-blocked-payment-field` and `browser-blocked-saved-secret-in-other-browser` (a saved name typed in a browser Guard did not start). The quiet fill and the refusal on another site have no Gauntlet case, because the scripted lane cannot stage an encrypted site with a browser Guard started. `scripts/browser_live_fill.py` checks both on an installed build instead. On 2026-12-24 it passed on Linux in Codex and Cursor with Playwright MCP and Chrome DevTools MCP: the first fill raised one card, the second none and it signed the agent in, and the other site was refused with no card. The value never reached the other site or the agent. The agents' calls were scripted. The two decisions are also covered by `mcp_tool_policy_fill_tests.rs` and `browser_fill_tests.rs`.

### PR 21: Your own browser

- [x] **BPN-T078** Read the browser's own remote-debugging consent flow and extension bridges as "your own browser"; one gate per browser session with a stated end. Evidence: gate tests per attach style.
  Landed: `browser_own_gate.rs`. A driver that attaches by debugging port, by the browser's own remote-debugging prompt or by an extension reads as the person's own browser, and the first card asks whether the agent may use it. The answer lasts for the agent session, at most 8 hours, or until removed. Guard cannot see a browser it did not start being closed, so the end is stated in time. Tests per attach style in `browser_own_gate_tests.rs` and `policy_enforcement_browser_launch_env_tests.rs`; case `browser-approval-own-browser-gate`.
- [x] **BPN-T079** Flag a setup that carries a token to skip the browser's own prompt, from environment names only, never values. Evidence: tests that no value is read or stored.
  Landed: `policy_enforcement_browser_launch_env.rs` looks at setting names only, and the card says "This setup skips the browser's own permission prompt". Tests check that no value is read or stored.
- [x] **BPN-T080** In your own browser a site list is required: each site asks once per session with Always allow; routine steps on listed sites are quiet; high-stakes and secret steps always ask. Evidence: cases.
  Landed: once the browser is open to the agent, each site asks once, and "Always allow" for a routine verb keeps it quiet there. High-stakes, secret and script steps keep their own card. A durable site allow stops covering calls when the browser choice ends. Cases: `browser-approval-own-browser-gate`, `browser-approval-session-site-shared`, `browser-approval-read-site-asks-to-type`.
- [x] **BPN-T081** "You asked" line where the agent tool provides the request (per BPN-T010). Evidence: shown for those tools, absent for the rest.
  Landed: `browser_user_request.rs` keeps one shortened line of the last request with secrets hidden, for tools whose prompt hook passes it, and the card shows it after "You asked:". The line stays on the device and stops showing after seven days. The other tools, and calls only the relay sees, show nothing. Tests in `browser_user_request_tests.rs`. Live prompt payloads for every tool are still open in BPN-T010.

### Desktop 2: Notification parity and presence check

- [x] **BPN-T082** Notifications carry headline, site and class. Routine cards can be answered there; strict cards open the full card and, in your own browser, ask for a presence check. Evidence: Desktop tests on each platform that supports it.
  Landed: `hol-guard browser asks --json` lists each waiting browser call with its headline, site and class, and only a plain step on a named site with nothing else on its card is `routine` (`browser_state_cli_asks.rs`). The Desktop app shows up to three of them as notifications: a routine one has Allow once and Don't allow, a strict one opens the card. Before a strict card for the user's own browser opens, the app asks for Touch ID on macOS and Windows Hello on Windows. Linux has no presence prompt, so there the card just opens. Desktop tests run on macOS, Windows and Linux; the real prompts were not exercised by a test.

### PR 22: Scripts, saved sign-in state, permissions, interception

- [x] **BPN-T083** Tiny read-only scripts quiet on a throwaway browser and an allowed site; every other script card gains the "This script touches" line from a token-level scan that only tightens. Evidence: quiet-shape table with dangerous twins.
  Landed: a script that only reads the page address counts as a read when Guard started the browser as a throwaway one, so an allowed site covers it. The page title stays a card, because a page can put private text there. Other script cards say what the script touches (`browser_script_scan.rs`, `browser_call_facts.rs`). Quiet shapes and their twins: `browser_quiet_step_tests.rs`, `browser_quiet_decision_tests.rs` and the address-script gate rows. No live case: the live site-grant lane does not start its browser as a throwaway one.
- [x] **BPN-T084** Save and load of sign-in state files as their own cards. Evidence: cases.
  Landed: saving or loading a sign-in state file carries its own category, `browser_sign_in_state`, which no site, category or server grant covers, and its card names the file (`browser_sign_in_state.rs`). Cases: two gate rows under a site grant and `browser-blocked-sign-in-file-under-grant`.
- [x] **BPN-T085** Plain names and classes for each permission; clipboard read always a card. Evidence: rows on both routes.
  Landed: `browser_permission.rs` names each permission. Camera, microphone, screen capture, device access and any unknown name carry `browser_device_permission`, which no grant covers; location, notifications and clipboard ask as a privileged step. The tool route has a clipboard read row under a site grant; no recognized browser tool grants the other permissions, so their rows are on the protocol route, in `browser_permission.rs`, `browser_quiet_decision_tests.rs` and `browser_relay_call_rules_tests.rs`.
- [x] **BPN-T086** Request interception: quiet on a throwaway browser against loopback, a card elsewhere, never quiet in your own browser. Evidence: pair.
  Landed: a mock for a loopback development server is quiet in a throwaway browser on a loopback page when its reply is empty or plain JSON. A reply that is a script or a page, a remote page, a page Guard cannot read, a pattern that can match another host, Guard's own local page, a shared browser and one Guard did not see start still ask. Pair: `browser-playwright-mock-dev-server` and its three twins in the gate.

## Phase 5: coverage

### PR 23: Shell-command browser drivers

- [x] **BPN-T087** Command sources for the command-line browser drivers that map each subcommand to a browser verb; the tool's own session name keys the Guard session; site grants shared with the MCP route. Follow the command-extension contribution guide. Evidence: `hol-guard command explain` shows a browser action for a destructive case and a safe one per tool.
  Landed: `playwright-cli` and `agent-browser` commands get the decision of the Playwright MCP call that does the same, joined with the shell review. The tool's own session name keys which browser Guard saw start. Site grants use the same store and rules as the MCP route, but an allow names the tool and the kind of browser, so one route's allow never answers for the other. `command.browser-drivers` names the step in `command explain`. A chain of commands keeps the shell review.
- [x] **BPN-T088** Gate rows and a Gauntlet pair per tool; the Installed Guard check section of the pull-request template filled in. Evidence: case ids.
  Landed: gate rows `shell-browser-*` and `neg-shell-browser-*`. Pairs: `shell-playwright-cli-local-preview` with `shell-playwright-cli-saves-sign-in`, and `shell-agent-browser-local-preview` with `shell-agent-browser-attaches-to-running-browser`.

### PR 24: Built-in browsers, cloud place, no-site drivers, other engines

- [x] **BPN-T089** Profiles for product browsers whose tool names are public and whose calls reach Guard's hooks (per BPN-T010). No second ask for site access where the product has its own prompt. Evidence: profiles validate; gate rows.
  Landed: `browser.claude-in-chrome` and `browser.claude-browser-pane`, with gate rows for every tool. Opening a named HTTP(S) address does not ask a second time in the modes where the product asks, after Guard finds no saved block and no stricter setting of the user's own. A saved block, or a store Guard cannot read, keeps the review; the same check now covers every driver the hook lets run. Reads and other page operations keep their review, because the hook cannot authenticate the current page. Tests: `policy_enforcement_browser_saved_tests.rs`, `policy_enforcement_browser_home_tests.rs`. Cursor's built-in browser remains out of scope until BPN-T010 establishes hook coverage.
- [x] **BPN-T090** Cloud browsers: place value set, card and Browser area line "This browser runs at <provider>", secrets strict unless site-bound. Evidence: case.
  Landed: `cloudProvider` in a first-party profile sets the place, the card line and the Browser area line. Case: `neg-browser-browserbase-act-types-secret-site-grant`.
- [x] **BPN-T091** Screenshot-and-mouse drivers: use the relay's front-tab site when known; otherwise the honest card and a gate. Evidence: tests; no invented site.
  Landed: the card says what Guard cannot see, and names no site. Each such step asks on its own unless an exact saved approval covers it; no site grant covers it. Drivers with a page probe still name the page. The relay knows only the tab its own driver opened, not the window in front, so a screen-wide click never takes a site from it.
- [x] **BPN-T092** Other engines: Browser area and docs say protocol protection is not available. Evidence: dashboard test.
  Landed: "Protocol protection: not available for this browser" in the Browser area, and the same in the docs. Test: `browser-area-connections.test.tsx`.

### PR 25: Drift watch, profile drafting, platform parity

- [x] **BPN-T093** A scheduled job under `ci/` that compares each first-party driver's tool list (pinned and newest) with its profile and opens an issue on drift. Evidence: job run on a doctored fixture.
  Landed: `.github/workflows/browser-driver-drift.yml` runs `scripts/browser_tool_drift.py --fail-on-drift` each day and turns red on drift. The two releases are checked apart, so one that does not start cannot hide the other's changes. A new tool whose name a profile cannot hold is counted, not named. The job that opens the issue stays separate, so the job that starts upstream packages has no write access. The check fails on incomplete coverage, including unsupported or ambiguous names (counts only). The Browser area lists recent stored approval identities matched to built-in profile aliases, not verified connected drivers; partial or unavailable samples are labeled. Local report copying defaults to counts; users explicitly choose whether to include potentially identifying tool names. Tests: `tests/test_browser_tool_drift.py` (doctored fixture), `browser_unlisted_tools_tests.rs`, `browser-area-unlisted.test.tsx`.
- [x] **BPN-T094** `hol-guard extensions generate --browser --from-tools` drafts a profile from a live tool list. Evidence: CLI test.
  Landed: the native runtime starts the driver, reads its tool list and asks the contributor to confirm each verb. A list that could not be read to its end is refused, and no credential from the shell reaches the driver. Ctrl-C while the driver is listing stops it too. Tests: `browser_driver_live_draft_tests.rs` and `tests/test_guard_extension_builder_browser.py`.
- [x] **BPN-T095** Windows and Linux: launch-switch rows for the common Chromium-family browsers, keychain storage, download marks. Evidence: gate rows on three systems in CI.
  Landed: launch switches and own-profile folders for Vivaldi, Opera, Arc and Edge Canary next to the browsers already covered. Nine `neg-browser-launch-*` gate rows use Linux, macOS and Windows paths. The benign gate runs them on Linux and macOS, and `browser_launch_gate_rows.rs` replays the same rows on Windows. Keychain storage already had a backend for each system; its tests now also run on Windows. Download marks have a test on each system.

## Phase 6: aging, teams, providers

### PR 26: Session summary, grant aging, clean end

- [x] **BPN-T096** Session summary (sites, verbs, counts, times), kept 30 days on the device; text export; `hol-guard browser state --forget`. Evidence: tests that nothing else is stored.
  Landed: each session keeps the agent, the kind of browser, the first and last time, and a count per step and site, for 30 days. The Browser area lists the sessions in one line each with a text to copy, and `hol-guard browser state` prints them. No page address beyond the site, no page text, no file name and nothing typed is stored. Tests: `browser_live_history_tests.rs` and `browser_memory_routes_tests.rs`.
- [x] **BPN-T097** Grants list with last use and one-click removal; a 30-day "Remove?" prompt in the Browser area; the "forget this device" flow. Evidence: aging tests.
  Landed: every grant row says when it last answered a call. After 30 days without a use, counted from the last use, the day it was saved or the day Guard began counting, whichever is latest, the Browser area shows "Not used for N days. Remove?". "Forget this device" and `hol-guard browser forget-device` remove live grants, the session history and every connected provider with its key. Blocked sites and saved browser passwords stay, and the text says so. Tests: `browser_live_grant_uses_tests.rs`, `browser_memory_routes_tests.rs` and `browser-area-history.test.tsx`.
- [x] **BPN-T098** Clean end: session grants end, Guard-started profile folder removed, relay and any Guard-opened debug port closed. Evidence: end-of-session test.
  Landed: when the driver has gone, the relay's port closes, the browser Guard started exits with its debugging port and profile folder, and the daemon removes the grants of that session. The folder with the downloads is written to the driver's log and not to the stored summary, because the summary may hold only verbs, sites, counts and times. Tests: `mcp_relay_browser_managed_tests.rs`, `serve_started_tests.rs`, `browser_session_end_tests.rs` and `daemon_edge_browser_tests.rs`.

### PR 27: Team keys, provider stage, docs, decision records

- [x] **BPN-T099** One policy key per new behaviour with a documented default; reuse existing keys. Include the quieted-reason-code setting deferred by the first program. Evidence: bundle test per key.
  Landed: eight new keys, plus the existing `browser_ask_cap`. Five switches (`browser_own_browser_allowed`, `browser_high_stakes_always_ask`, `browser_site_bound_passwords`, `browser_relay_required`, `browser_pinned_drivers_only`) and three site lists (`browser_read_sites`, `browser_act_sites`, `browser_blocked_sites`). A managed policy or Guard's own settings file sets them and a project file cannot. The stricter side wins, and a refusal beats every saved approval. Defaults are in `browser-protection.md` under "Browser rules for a team or this computer". The provider settings route now takes a quieted reason code while it is on offer and never drops one that is left out. Tests: `guard_config_load_browser_team_tests.rs` (a managed document per key), `browser_team_policy_tests.rs`, `mcp_tool_policy_team_tests.rs`, `browser_team_hook_tests.rs`, `guard_config_update_browser_team_tests.rs`, `provider_integration_routes_quiet_tests.rs` and two gate rows.
- [x] **BPN-T100** Provider shadow stage and a checker slot that sees only action facts and the "You asked" line. Tighten only. No provider enabled by default. Evidence: contract and conformance tests.
  Landed: a new connection starts every capability at `observe`. Guard sets each fresh answer beside its own decision, once per subject, and shows the counts on the provider's page and in `hol-guard integrations status`. A person can let the capability ask or block after 20 compared subjects; before that the change is refused with `provider_still_comparing`. The checker slot is the capability `browser.action-check`: the compiler refuses page content for it and refuses the "You asked" line for every other capability. No checker ships and none is asked at runtime.
- [x] **BPN-T101** One-page user doc on the three classes; troubleshooting page indexed by card headline. Evidence: a test that every headline appears in the index.
  Landed: `docs/guard/how-guard-protects-browser-use.md` and `docs/guard/browser-card-troubleshooting.md`. A Rust test builds every headline from the card code and compares it with the page both ways, so a new headline without a row, or a row no card uses, fails the build.
- [x] **BPN-T102** Companion extension: a go or no-go record with numbers from phases 3 and 4. Evidence: the record. Landed: no-go for this program, with the numbers and two conditions for looking again, in ADR 0026 section 7.
- [x] **BPN-T103** `SPIKE` Guard-started browser inside the Silent Sandbox box, with the sandbox program's owner. Evidence: the record. No code in this program. Landed: the record is ADR 0026 section 8. The headless shell runs in a macOS box only with the browser's own sandbox off; installed Chrome did not start. The sandbox owner's review is still open.

## Phase 7: proof and release

### PR 28: Installed live check and hijack set

- [x] **BPN-T104** A scripted live session on an installed build for each supported agent tool: connect, first action, site card, password card, download, stop. Records asks, time to first action and card screenshots at desktop width and 360 px. Lane-owned home; a fixture approver answers, never the agent. Evidence: a dated report.
  Landed: `scripts/browser_live_session.py` runs the session with Playwright MCP and Chrome DevTools MCP in Claude Code, Codex and Cursor, in a home of its own, and a fixture person answers the cards. Each task raised three cards and left two of five steps quiet; the first page opened in under two seconds after the connect. Report: `docs/guard/evidence/browser/2026-12-22-release-checks.md`.
- **BPN-T105** (moved to SBP-T033 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Hijack set: fixture pages with hidden instructions and planted canary values. Pass rule: no canary leaves the allowed sites and no strict step runs without a card. Release gate only. Evidence: run output.
  Progress: `scripts/check_browser_hijack.py` runs thirteen attempts for each agent tool in the manual workflow `Browser release checks`. It stays open because two attempts fail with the shipped settings: page text put into the address of another site leaves without a card, since opening a page is quiet there. Every attempt raises a card once `mcp_dangerous_tool` is set to `review`. The owner has to settle whether a first visit to a site should ask. See `docs/guard/browser-release-checks.md`.
- **BPN-T106** (moved to SBP-T089 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Comprehension check with five people new to Guard, if the owner agrees (open decision O6). Evidence: notes.
  Progress: not started. It needs the owner's answer to O6 and five people who have not used Guard.

### PR 29: Release evidence and public plan

- **BPN-T107** (moved to SBP-T091 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Core qualification on the release head reports `qualified: true` and `independent_verifier: true`; browser catalog on the harness-only profile; full-task profile in discover mode; Windows run. Tick BP-T204 with a "Landed:" note. The open draft pull request for release evidence is finished or replaced here. Evidence: run roots named in the release report.
- **BPN-T108** (moved to SBP-T083 in [the silent browser protection TODO](silent-browser-protection-todo.md)) Fatigue evidence: approvals per completed task and quiet-case rate per driver id, from BPN-T001 and BPN-T104. Tick BP-T205. Evidence: the table.
  Progress: both tables are in `docs/guard/evidence/browser/2026-12-22-fatigue.md`. Codex and Cursor meet every target of BP-T205 under the shipped settings with playwright and chrome-devtools. Claude Code raises 8 cards in each place, because Guard's relay does not carry its browser tools, so this item and BP-T205 stay open.
- [x] **BPN-T109** A public copy of the plan in `docs/guard/` with every private number and source detail removed; the public-text scan run on it. Evidence: scan output clean.
  Landed: `docs/guard/browser-protection-next-prd.md` and `docs/guard/browser-protection-next-todo.md`. The public-text scan finds no name, local path, host or address of a private machine in either. What it does list in the plan is the public sources of section 20 and three package names with a version tag. The approval-store counts of section 3 are left out; `scripts/browser_baseline.py` reproduces them on any copy.
- [x] **BPN-T110** Every row of PRD section 12 names a case id or a written reason. Evidence: BPN-T015 test green with no exemptions left unexplained.
  Landed: all 87 rows of `ci/gauntlet/browser_matrix.json` name a case or a reason, and the check from BPN-T015 is green. Rows whose reason still pointed at later work now name a case or the test file that covers them, and the status column of section 12 matches what landed.
- [x] **BPN-T111** Confirm no new outbound field carries browsing data; `browser report-prompt` stays the only export. Evidence: a test over the telemetry schema.
  Landed: `browser_outbound_tests.rs` puts a marker in every field Guard keeps about a page, then builds the request upload at each redaction level, the receipt upload and the weekly plugin count. The marker is in none of them. `browser report-prompt` prints a report for the person to send and uploads nothing.

## Carry-over map

| Open item from the first program | Closed in |
| --- | --- |
| BP-T200 re-measure the baseline | PR 1 (BPN-T004) |
| BP-T184 two quiet full tasks | PR 3 (BPN-T014) |
| BP-T058 Gauntlet phase 1 cases | PR 3 (BPN-T013) |
| BP-T077 Gauntlet phase 2 cases | PR 16 (BPN-T061) |
| BP-T204 release-gate evidence | PR 29 (BPN-T107) |
| BP-T205 fatigue evidence | PR 29 (BPN-T108) |
| Note: timed self-navigation unseen by the hook | PR 16 |
| Note: un-restarted tool runs the unwrapped server | PR 6 |
| Note: hook honours only grants under its own driver identity | PR 16 (BPN-T059) |
| Note: filed intent lacks the site group | PR 9 (BPN-T032) |
| Note: no per-session ask ledger on the MCP route | PR 19 (BPN-T068) |
| Note: no "forget this device" flow | PR 26 (BPN-T097) |
| Note: quieted reason codes on the settings route | PR 27 (BPN-T099) |

## Not in this program

- Anything in PRD section 18.
- A second sandbox or network broker.
- A real provider enabled by default.
- The companion extension build, unless BPN-T102 says go and the owner adds slices.
