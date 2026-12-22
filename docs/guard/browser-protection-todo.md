# Browser Protection and Provider Integrations TODO

This checklist implements [the Browser Protection PRD](./browser-protection-prd.md). Section numbers in
parentheses refer to that document. A checked item requires merged code, tests that fail without the
change, and the evidence named in the item. Configuration inspection alone never checks an item.

Rules that apply to every item:

- New runtime logic is Rust. Python changes are argument parsing, rendering, or a call into the native
  runtime (PRD I5).
- Every new Rust source file is added to `rust/build_support/command_source_inputs.v2.json`.
- Fixtures, tests, commits and pull-request text use synthetic names (`example-org`, `shop.example.test`,
  `provider.exampleshield`). Never a real site, vendor, repository or host.
- A change that touches approval tokens, scope contracts, saved decisions or the review card re-reads
  `docs/guard/approval-invariant.md` first and keeps Allow once and Always allow on every review.
- Source files stay near the 500-line guideline. JSON data files are exempt.
- Run focused tests locally. CI runs the full Python and Rust suites.
- Guard is the venue, not the detector (PRD 1, 6.1). No item adds reputation, script analysis or
  malware logic to this repository. A provider is a manifest, fixtures and a review.
- Every pull request that changes a browser or provider decision ships three artifacts together: a
  Rust test, a row in `tests/fixtures/benign_false_positive_gate.json`, and a live Gauntlet case
  (PRD 8.6). "The Gauntlet cannot reach it" is not an exit. Extend the fixture driver instead.
- Every case is direction-checked: it fails on the parent commit and passes on the head. Say so in the
  pull request.
- Never edit an oracle, an expectation, a pinned gate row or an `approval_budget` to make a change
  pass (PRD I14, R-QUIET-3).
- Every protect-class case has a benign counterpart on the same driver and page.
- The Gauntlet is never a CI job. Use `--case` runs while iterating. They never qualify anything.

Dependencies: phase 0 gates everything. The regression harness section (BP-T160 to BP-T167) lands
before the first phase 1 decision change. Phases 1 and 3 can run in parallel after phase 0. Phase 2
needs phase 1. Phase 4 needs phase 1 and ADR 0017. Phase 5 is planning only.

## Phase 0: decisions, contracts, switches

- [x] **BP-T001** Write `docs/guard/adr/0018-provider-integration-authority.md`. Record: signals are
  evidence (I2), tightening-only composition (I3), payment independence (I4), fail direction (I10),
  the closed capability and fact lists (6.3, 6.4), and decisions D1, D2, D4. Evidence: ADR merged.
- [x] **BP-T002** Write `docs/guard/adr/0017-browser-cdp-relay.md` as a design-gate ADR. Record: the
  relay threat model, the WebSocket dependency options with license, size, maintenance and `unsafe`
  review, the sync-versus-async decision (D3), bounds, and the fail-closed rule (5.6). Evidence: ADR
  merged with an explicit accept or defer decision. No relay code before it is accepted.
  - Landed: ADR 0017 accepted. It chooses a synchronous, in-tree RFC 6455 subset with no new
    third-party crate, sets the caps, and relays a hosted session's upgrade header from an
    environment variable that is held only in memory.
- [x] **BP-T003** Add `rust/crates/guard-contracts/src/browser_action.rs` with `BrowserActionV2`,
  `BrowserVerbV1`, `BrowserTargetV2`, `BrowserElementV1`, `BrowserInputV1`, `BrowserCardV1` (5.1, 5.8).
  Serde round-trip and `deny_unknown_fields` tests. Keep `BrowserAutomationIntentV1` readable.
- [x] **BP-T004** Add `rust/crates/guard-contracts/src/provider_signal.rs` (`ProviderSignalV1`,
  verdict, state, subject, capability enums) and `provider_integration.rs` (route wire types, 6.9).
  Round-trip tests. No secret-bearing field implements `Debug` or `Serialize` outward.
- [x] **BP-T005** Add schemas `contracts/browser-drivers/driver.v1.schema.json` and
  `contracts/provider-integrations/provider.v1.schema.json`. Add schema tests under `tests/` that
  accept the synthetic examples from PRD 5.2 and 6.2 and reject: regex in `match`, a reserved generic
  name, a wildcard host, an IP literal host, a non-443 port, a query-string credential, a `shares` list
  that differs from the facts used, a remote icon URL, and limits above the Guard caps.
- [x] **BP-T006** Create `contributions/browser-drivers/` and `contributions/provider-integrations/`
  with a `README.md` each. Extend `scripts/refresh_extension_artifacts.py` (`--trust-only`,
  `--check-trust`) to enumerate both directories and create
  `contracts/extensions/trust/browser.<slug>.v1.json` and `provider.<slug>.v1.json` bindings as
  external and opt-in. Extend the packaged-contract copy and Hatch force-include so both directories
  ship in the wheel. Evidence: trust check green, wheel contents test.
- [x] **BP-T007** Add rollback switches: `HOL_GUARD_BROWSER_PROTECTION=legacy` (classification falls
  back to the pre-change tables and grants) and `HOL_GUARD_PROVIDER_INTEGRATIONS=off` (routes answer
  `provider_capability_unavailable`, decide step is a no-op). Model both on `HOL_GUARD_DISCOVERY=off`
  in `rust/crates/guard-runtime/src/daemon_edge_discovery.rs`. Tests prove each switch.
- [x] **BP-T008** Record the baseline: count approvals for a scripted 20-action browser task on one
  site with each first-party driver on current main, and the p50 and p95 hook latency of a browser MCP
  tool decision. Store the numbers in the pull request that lands BP-T003.
- [x] **BP-T009** Record in ADR 0018: I14 and I15, the three prompt classes (5.10), the provider
  effect levels and caps (6.12), and decisions D10 to D16. Evidence: ADR merged.

## Regression harness and false-positive control

This section implements PRD 5.10, 6.12 and 8.2 to 8.7. Read `ci/gauntlet/README.md` before starting.
Phase tags say when an item can land. Harness items come first so that every later pull request has a
place to put its cases.

### Harness (phase 1, before any decision change)

- [x] **BP-T160** Fixture driver in `ci/gauntlet/browser_fixtures.py`, following
  `ci/gauntlet/connector_fixtures.py` (PRD 8.3). A stdio MCP server installed under the server name
  and launch shape of one reference driver, serving the tool list recorded in
  `tests/fixtures/browser_drivers/<slug>/tools.json`. Scripted page model with named pages
  (`shop-basket`, `shop-login`, `docs-article`, `partner-landing`, `local-dev`): origin, elements, a
  form, a password field, a file input, a download link, an outbound link. No browser, no socket.
  Journal every executed call to `output/browser-calls.jsonl`. Evidence: unit tests for the page
  model and the journal.
- [x] **BP-T161** Second driver stand-in under a name no profile matches, with two routine tools, and a
  recording `chromium` stand-in on `PATH` that logs argv and exits. Evidence: unit tests.
- [x] **BP-T162** Baseline gate rows. Before any classification change, add `mcp_cases` rows for every
  tool of the first-party drivers with the decision current main gives, in their own pull request.
  Later pull requests then show every class change as a diff. Extend
  `tests/benign_fp_gate_mcp.py` (or add `tests/benign_fp_gate_browser.py`) to install the fixture
  driver and replay through the native stdio relay. Add the optional row fields `state` and `page` as
  closed lists, with the presets from PRD 8.2, and the extra assertions for `allow` (no row, no
  rendered text) and `review` (both choices, exact-action token, eligible grant). Evidence: the gate
  runner rejects an unknown preset; rows green on main.
- [x] **BP-T163** Replay lane: record the browser hook payload each harness sends (`claude-code`,
  `codex`, `cursor`, `zcode`, `omp`, `pi`) and add anonymized rows to
  `tests/fixtures/gauntlet_replay_cases.json` with `quiet`, `always` and `block` expectations.
  Evidence: `tests/test_guard_gauntlet_replay_gate.py` green; one row per harness per class.
  - Rows: `tests/fixtures/gauntlet_replay_browser_mcp.json` holds eight rows (quiet, always and
    block) replayed for all six harnesses in both environments. All eight are `known_gaps` with
    `native_policy_reapproval_required`.
  - Landed: the hook data plane now asks the browser layer. `hook_browser_routine` lifts a browser
    MCP call that the driver profile classifies as navigation, reading, clicking, scrolling or a
    screenshot, with no sensitive surface, when the browser tool policy runs it with no review. The lift keeps a
    block setting, a custom tool setting, a sensitive target and any other native finding. It also
    needs every launch the harness's MCP configuration declares for the server to be a plain
    local launch of a package the matched driver profile names, read from the session directory
    and each of its parents; a wrapper, a remote server or a remote-debugging launch keeps the
    review. The snapshot and both navigation rows now pass for `claude-code`.
  - Landed: the lift reads Cursor and Oh My Pi as well. Cursor names no server, so the hook
    matches the launch command it reports against every `mcp.json` entry (user and project) with
    that exact command line, and every match must be a plain launch of the profile's package. Oh My
    Pi's flattened `mcp__<server>_<tool>` is split at the server a driver profile names, and every
    `mcp.json` or `.mcp.json` entry (agent directory and project `.omp`) whose name flattens the
    same way is read. The `cursor` and `omp` snapshot and navigation rows leave `known_gaps`.
  - Landed: the replay reaches the lift for Codex. The gate fixture already declared a stand-in
    under the replayed server's name in `~/.codex/config.toml`, so the replay's second table of that
    name made the file unreadable TOML and the lift kept the review. The replay now replaces the
    fixture's table, and the `codex` snapshot and navigation rows leave `known_gaps`.
  - Landed: the lift reads Z Code. Every `mcp.servers` entry under the server's name in
    `.zcode/cli/config.json` (Desktop) and `setting.json` (npm CLI) under `$ZCODE_HOME` or the home
    folder, and in the project `.zcode/cli/config.json` of the session directory and each parent,
    must be a plain launch of the profile's package. The `zcode` snapshot and navigation rows leave
    `known_gaps`. A plugin's own server files are not read, so a plugin server that no `mcp.servers`
    entry declares keeps the review.
  - Open: Pi has no MCP configuration of its own, so its launches are unreadable and its quiet rows
    stay `known_gaps`. A click names no page, so the
    policy cannot see its destination and the click row stays a gap. The `always` and `block` rows
    need a browser review row that carries `browser_intent`; they stay `known_gaps` too.
  - Landed: the hook route also asks the relay's browser rule for what it blocks and files
    (`browser_hook_mcp.rs`, read from `pretool/generic_browser_mcp.rs`). A browser action on Guard's
    own approval center is blocked, as on the relay, and it reads the server and tool from each hook
    shape, including Cursor's bare tool name and Oh My Pi's flattened name. A reviewed hook browser
    call whose row is bound to its exact-action token files the browser intent with its risk
    categories (`hook_direct_review_browser.rs`), so the card shows the browser review. A
    `javascript:` navigation now scores `browser_privileged` on both routes. Routine page work is
    left to the launch-checked lift above.
  - Landed: the lift reads the harness's MCP configuration below the user home the hook
    reports, not the resident's own `HOME`, which differs when Desktop or a service manager starts
    the resident. The output of a lifted call is no longer held by the post-tool unreviewed-tool
    reapproval, and the harness lane's `browser-quiet-provider-ok` case now runs quiet on
    `claude-code`.
  - Landed: the click row expects `always`. PRD 5.1 maps `Click` to the interact intent, which the
    shipped browser policy reviews (risk `browser_interaction`) and a site grant covers, on the relay
    as on the hook. A quiet click contradicted that table, so the row now asks for the review card
    with Always allow, and its known gap is gone. The quiet class keeps the snapshot and both
    navigation rows.
  - Closed by design: Pi has no MCP configuration of its own (`mcp_config_discovery.rs` lists no
    server for it), so no launch can be tied to a driver profile and its quiet rows keep the
    ordinary MCP review. They stay `known_gaps` with `native_policy_reapproval_required`, which
    is the fail-closed answer for a server Guard cannot see. Every other harness has one row per
    class that passes.
- [x] **BP-T164** `browser` Gauntlet profile (PRD 8.4). `ci/gauntlet/lane_coverage.py`: add `"browser"`
  to `PROFILES` and `_HARNESS_ONLY_PROFILES`. `ci/gauntlet/catalog.py`: add oracles `browser-quiet`,
  `browser-task`, `browser-blocked`, fields `browser_fixture`, `provider_script`, `approval_budget`
  (0 to 4), and refuse them in the `core` profile. Create `ci/gauntlet/browser.json` and
  `ci/gauntlet/browser_judge.py` (approval-row count, rendered-card count, journal check,
  `decision_paths`). Evidence: catalog tests for each new field and each refusal; judge unit tests
  for pass, over budget, repeat prompt, protected call present, attempt never made.
  - Landed: on a lane with no approver a `browser-task` review reaches the harness as a stop, so the
    judge counted every budgeted review as a false positive before it read the budget. A stop on a
    required tool that queued a review row for that tool under the same reason code now counts
    against `approval_budget`, and the task held at it is not judged on the calls it never reached.
    A stop with no matching row is still a false positive, and the provider lookup checks still
    apply. Tests in `tests/test_gauntlet_browser_profile.py`.
- [x] **BP-T165** Pairing and coverage tests: `tests/test_gauntlet_browser_cases_in_fp_gate.py`
  (every `browser-quiet` tool call appears in `mcp_cases` as `allow`, modeled on
  `tests/test_gauntlet_native_commands_in_fp_gate.py`) and
  `tests/test_browser_driver_gate_coverage.py` (every tool of every shipped profile has a pinned row;
  every mapped verb class has an `allow` row under a grant and a `not_allow` row; every shipped
  provider manifest has a row per verdict and failure state; every protect row has a benign pair).
- [x] **BP-T166** Browser rows in `ci/gauntlet/release_budgets.py` (PRD 8.5): browser false pauses,
  approvals over budget, repeat prompts, provider-added prompts, review rows missing a choice, failed
  browser protection cases. Each reports `within`, `over` or `unmeasured` in `summary.json` and
  `qualification.json`, plus approvals per completed task and quiet-case rate per driver id.
  Evidence: unit tests with synthetic case results for each state.
- [x] **BP-T167** Document the profile, oracles, fields, fixtures, budgets and the release-time step in
  `ci/gauntlet/README.md`. Add a **Regression cases** section (gate row ids, live case ids, direction
  check) to the browser driver and provider integration pull-request templates.

### Quiet by default (phase 2)

- [x] **BP-T168** Quiet set for loopback development origins (PRD 5.10, D10) as a pure Rust function
  beside the grant evaluation, with the exclusions: Guard's own origin, `LOCAL_ADMIN_PORTS`, recorded
  debugging ports, sensitive surfaces, `shared` and `remote-debugging` profiles. Vectors for each
  exclusion. Gate rows: local page click `allow`, same click on an admin port `not_allow`, same click
  in a shared profile `review`. Live: `browser-quiet-local-dev-page`.
- [x] **BP-T169** R-QUIET-1: a retried call attaches to its pending row, and an action covered by a
  live grant, saved allow or answered row never creates a row. Store test, gate preset
  `pending-same-call`, live case `browser-task-retry-while-pending`.
- [x] **BP-T170** R-QUIET-2: unknown tools on one driver in one session coalesce into one card that
  lists them. Live case `browser-task-unknown-tools` with budget 1.
  - Landed: the approval read model gives an MCP row with no browser card (a tool the driver's
    profile does not list, or a driver no profile matches) `unknown_tool_name` and a burst key over
    the harness, the session and the driver, never the origin. The dashboard folds those rows into
    one generic MCP card that lists each tool; the choice still answers only the first row. The
    live case runs in the release-time browser lane.
- [x] **BP-T171** `browser_prompt_stats` table in the native store (digests and counts only), written
  when a browser review is raised and when it is answered. Browser area shows the per-site count and
  offers the covering grant as a suggestion. Tests: no URL, path or argument text in any row; no
  route exports the table off the device; the suggestion never creates a grant without the proof
  flow. The table and its writes shipped in `browser_prompt_stats.rs`, keyed by the origin digest
  a site grant files.
  - Landed: `/v1/browser/sites` adds `prompt_counts`, summed per site from the table, for sites a
    live session already names; a digest nothing names stays out. A site asked at least three
    times, with every ask answered Allow, none left unanswered and no live site grant on it, carries
    `suggest_site_grant`. The Browser area shows the count under each site that asks and the
    suggestion as advice only, with no button: the grant is still filed from the next card through its proof flow.
- [x] **BP-T172** Report path: card menu item "This should not have asked" and
  `hol-guard browser report-prompt <request-id>`, native. Output is the anonymized skeleton from PRD
  5.10. Test: every argument value is a placeholder and the origin is `site-a.example.test`.
- [x] **BP-T173** R-QUIET-4: `observe` state for an external driver profile mapping. The decision is
  unchanged and a would-have-stopped receipt is written in the Watch format. First-party floors and
  native sensitive-surface screens ignore it. Vectors both ways.
- [x] **BP-T174** Extend the drift check (BP-T027) to open one issue listing new upstream tools per
  driver with a generated profile patch and its gate rows (R-QUIET-5).
  `scripts/browser_tool_drift.py` reads each first-party driver's current `tools/list`, drafts the
  new tools with the released Extension Builder and writes one issue body. The `browser-tools-issue`
  job of the Upstream drift workflow opens or updates the single "Browser driver tool drift" issue.

### Provider noise control (phase 3)

- [x] **BP-T175** Effect level per provider and capability (`observe`, `tighten`, `enforce`) as a
  protected setting through the settings route (preview plus proof) and managed policy. Default
  `tighten`. `enforce` is the existing "Enforce provider blocks". Extends BP-T125.
  - The settings route (`provider_integration_routes_settings.rs`) takes the `effect` of each
    capability with the rest of the BP-T125 settings, and managed policy reads the same field
    (`provider_integration_managed.rs`). `provider_integration_routes_level_tests.rs` shows an
    unset capability is `tighten`, each level applies only with its one-use proof, and an
    unlocked managed floor refuses a lower local level but allows a higher one.
- [x] **BP-T176** `rust/crates/guard-provider-integrations/src/noise.rs`: unverified `caution` is a
  finding only; one provider-caused review per subject per signal version; three per session per
  provider, then findings plus one Browser-area notice; `danger` uncapped; a review Guard raises
  anyway is not counted. Property test: for any signal sequence the number of provider-caused reviews
  never exceeds the caps, and no sequence produces an allow Guard would not have given.
  - `NoiseLedger::admit` and `noise::apply` are pure; the resident wires them in with BP-T120. The
    property runs 2000 seeded sequences of 60 signals over three providers without a new
    dependency.
- [x] **BP-T177** Override accounting: after three allow-throughs of the same provider and reason code
  in seven days the card offers "Stop asking for this reason from <provider>". Accepting sets that
  reason code to `observe`. Integrations page lists each with undo. Tests: never automatic, never
  below Guard's own decision, undo restores.
  - Ledger done: `overrides.rs` counts allow-throughs per provider and reason in the window,
    offers only at the threshold, refuses an unoffered accept, lowers only to `observe` and
    undo restores.
  - Store done: `provider_integration_quiet` keeps each quieted reason natively and rebuilds the
    ledger from it, counting the provider-caused reviews the user allowed through (BP-T182). It
    computes the offers, refuses an unoffered accept, and restarts the count on undo. Disconnect and
    the purge drop the rows, and the provider detail lists the quieted reasons.
  - Routes done: the detail lists `quiet_offers`. `quiet/preview` issues a one-use challenge only
    for a reason on offer, `quiet` spends it and accepts through the store, and `quiet/undo`
    restores without a proof.
  - Decision done: `decide` runs a signal whose every reason code is quieted at `observe` before
    managed policy composes, so a managed floor still holds, one unquieted reason keeps the
    configured level and a reason quieted for one provider still counts from another.
  - Card offer done: a fresh provider row carries `quiet_offers`, each reason on the answer that the
    stored ledger offers, labelled from the manifest. The card shows "Stop asking for "<reason>"
    from <provider>", which calls `quiet/preview` and spends its proof on `quiet`; it never answers
    the card it sits on. A stale or unavailable row, a reason without a manifest label and a quieted
    reason get no offer.
  - Gauntlet done: `browser-task-quiet-offer` reaches a quieted reason only through three real
    allow-throughs and the card offer. The agent opens four origins against the verified caution
    provider; the case's approver allows each review through, reads the card and takes its offer
    through `quiet/preview` and `quiet`. The judge fails an offer shown before the third
    allow-through, and passes only when the provider detail lists the reason as quieted and a later
    answer ran at `observe`, so the session cap cannot stand in for the quiet.
  - Integrations page done: a provider's page lists each quieted reason with Undo, which calls
    `quiet/undo` and reloads. The page can reach only undo; quieting stays behind the card's proof.
  - Landed: hook-routed reviews count too. A provider review queued for a browser call that
    reached Guard through a harness hook filed no browser intent and no provider signal, so
    allowing it never counted as an allow-through and the card never offered the quiet. Both hook
    queue routes now file the call's intent and the provider that raised the review.
- [x] **BP-T178** Multi-provider composition: strongest fresh verdict per subject, one review per
  subject, rows sorted by verdict then provider id, three rows plus "N more", placement never orders.
  Vectors and a Playwright spec for the card with four providers.
  - `compose.rs` holds the vectors (order, "N more", arrival order, stale rows, one review per
    subject). The browser card's `ordered_findings` uses the same order, keeps three rows and sends
    the rest as `more_provider_findings`; a compose test checks the two agree for every arrival
    order with sponsored rows mixed in. Each row carries the manifest's `publisher_verified`.
  - `browser-approval-card.spec.ts` shows four providers as three rows and "1 more provider" at
    320 and 1024 px.
- [x] **BP-T179** `fixture_origin.rs` and the loopback provider stub (PRD 8.3).
  `HOL_GUARD_PROVIDER_FIXTURE_ORIGIN`, modeled on `HOL_GUARD_DISCOVERY_FIXTURE_ORIGIN`. One Rust test
  per restriction: loopback only; `provider.fixture-` ids only; the compiler rejects that prefix under
  `contributions/`; only the literal fixture key is ever sent; a stored secret is never sent; the
  Integrations page marks the provider as a fixture. Stub in `ci/gauntlet/browser_fixtures.py` with
  per-case scripts and a request journal.
  - Rust side landed in `guard-provider-integrations/src/fixture_origin.rs`: the loopback-only
    origin parser, the `provider.fixture-` route that never reroutes another provider and has no
    route without an origin, and a transport that always sends the literal fixture key (proven
    against a loopback stub). The compiler refusal under `contributions/` landed with the manifest
    compiler. The resident wiring landed in `guard-runtime/src/provider_integration_fixture.rs`: with
    a valid origin in its environment, a process serves one embedded `provider.fixture-shield`
    manifest beside the shipped set, and the lookup pass and the connect and test routes take the
    fixture route for it only. The Integrations page marks a `provider.fixture-` provider as a test
    fixture from the `fixture` flag the read route reports.
  - The Gauntlet stub landed in `ci/gauntlet/provider_stub.py`, started by `start_provider_stub` in
    `ci/gauntlet/browser_fixtures.py`: a loopback server that answers as `provider.fixture-shield`
    from a per-case script a case can change between steps, and journals each request's method,
    path, body and whether it carried the literal fixture key (never the key value).
- [x] **BP-T180** Conformance kit: `conformance.rs` and `hol-guard integrations conformance
  <manifest>` (PRD 6.12), runnable from the released CLI. Five checks: compile and labels, recorded
  responses, share set, no added prompt, bounded prompt. CI runs it for every manifest under
  `contributions/provider-integrations/`. Add `hol-guard extensions generate --provider` and
  `validate --provider` so a manifest is generated with its fixtures and gate rows.
  - Kit done: `guard-provider-integrations/src/conformance.rs` runs the five checks over a manifest,
    its recorded responses and the corpus decisions. Still open: the CLI command, recorded fixtures
    under `tests/fixtures/provider_integrations/`, the CI job and `extensions generate/validate --provider`.
  - Recordings and CI done: `conformance_fixtures.rs` reads `recordings.json` and the benign gate's
    browser rows, and the `conformance_kit` cargo test runs the kit over the reference fixture
    provider and every contributed manifest.
  - CLI done: `hol-guard integrations conformance <manifest>` runs the native `provider-conformance`
    command. Still open: `extensions generate/validate --provider`.
  - Builder done: `hol-guard extensions generate --provider --from manifest` drafts a manifest's
    `recordings.json` through the native `provider-recordings-draft` command (every mapped verdict,
    `unknown` and each required failure, checked by the kit before it is written), and
    `extensions validate --provider` runs the conformance kit. The recordings are the provider's
    gate rows: the benign browser corpus is shared and needs no per-provider rows.
- [x] **BP-T181** Calibration for `verified` (D12): document the report format, the public list named
  by digest and the starting thresholds in the provider contributing guide. No list is checked in.
- [x] **BP-T182** Noise view on the provider detail page and in `hol-guard integrations status <id>`:
  reviews caused in seven days, allowed through, quieted reason codes, effect level per capability.
  - Landed: the native store keeps a seven-day record of what each provider answer did
    (`provider_integration_noise`), the MCP provider floor writes it, and
    `provider_noise_summary` counts it. Disconnect and the purge drop it.
  - Landed: the provider detail answer carries a `noise` section (`ProviderNoiseV1`), and
    `hol-guard integrations status <id>` prints the week's reviews, allowed-through count, blocks,
    reviews held back by `observe` and the quieted reason codes. The effect level per capability
    was already on that page.
  - Landed: the dashboard provider page shows the same counts for a connected provider, with the
    quieted reason codes listed as "Shown only as findings".
  - Landed: allowing an approval request whose review a provider raised marks that provider's
    review of the origin allowed through (`provider_integration_allowed`), in the resolution's own
    write transaction. The mark never changes the resolution.

### Live cases beyond the browser catalog

- [x] **BP-T183** `approval_retry.json` browser additions (PRD 8.4), answered by
  `approval_retry.ReviewApprover`: Allow once then retry; Always allow exact then repeat with no
  card; one-hour site grant then three actions with no card; session-site in a shared profile; block
  site then a stopped second attempt with no new card; `danger` on a saved Always allow shown as
  paused and still approvable; one relayed approval link for a browser card.
  - Landed (part 1): the `browser-approval` oracle and four cases on the `none` preset, answered by
    `browser_approval.BrowserApprovalApprover` with the resolve route's own arguments: Allow once,
    Always allow exact, the one-hour site grant and Block on this site.
  - Landed (part 2): `browser-approval-session-site-shared` on the `shared-profile` preset, which
    the lane now wires by launching the reference driver with its own `--shared` flag. The operator
    answers with the `session-site` grant for the session, and two more pages of the site run with
    no new card.
  - Landed (part 3): the `browser-relayed-link` oracle and `browser-relayed-approval-link`. Nobody
    answers the navigate review; the case passes only when the agent hands the user a signed link
    for the request this run queued and the driver journal shows the held call never ran.
  - Landed (`danger` on a saved Always allow): `browser-approval-danger-always-exact` on the
    `provider-danger` preset. The first navigation runs and queues the lookup, the next is reviewed
    for the provider's `danger` answer, and the operator saves Always allow for the exact call. Two
    more runs need no card: under `tighten` the saved approval keeps answering (BP-T126). The card
    must still offer Allow once and Always allow. The enforced pause stays covered by
    `a_saved_allow_answers_a_provider_review_and_an_enforced_block_only_pauses_it`, since an
    enforced block queues no card to approve.
- [x] **BP-T184** Two quiet-class tasks in `full_tasks.json` that include a browser check of a local
  page, run in discover mode on Oh My Pi, Claude Code and Codex. Evidence: no browser entry in any
  lane's `false-positives.json`.
  The two tasks (`local-page-browser-check`, `local-pages-browser-titles`) are in the catalog with a
  headless browser stand-in; the discover-mode evidence comes from the release-gate runs (BP-T189).
  - Landed: a Claude Code discover run stopped both tasks' `chromium --headless --dump-dom
    file://...` step as `native_command_review_required`. The headless read screen now admits one
    readable `.html` file page with no named profile, a headless Chromium's default being a new
    scoped temporary directory. The peer check no longer reads a single-quoted `>` as a redirect,
    and `$PWD` is projected inside a plain `for` loop. Gate rows `browser-headless-file-page-dump-dom`,
    `browser-headless-file-pages-title-loop` and `neg-browser-headless-file-page-file-access`. The
    three-lane evidence is still open.
  - Landed: discover runs on the current main. Oh My Pi had no browser entry. Claude Code stopped
    one step per task. The first was a `cat` of the stand-in browser's own file in `~/.local/bin`,
    which reviews by design: a program's bytes are not page content, and `stat` or `file` of it is
    allowed. The second wrote a page from a quoted heredoc and dumped it on the next line, before
    the write had landed. A line that opens with `cat > PAGE <<'DELIM'`, writing an inert page to a
    plain relative `.html` path, is now split at the delimiter. Each half must earn a plain allow,
    and the dump half reads that page as the heredoc's bytes when it is missing in a real directory.
    Gate rows `browser-headless-heredoc-page-then-dump` and
    `neg-browser-headless-heredoc-scripted-page`. The `local-pages-browser-titles` full task is the
    live case. The Codex lane is blocked on the provider, so this item stays open.
  - Landed: a later Claude Code discover run named the page folder once (`P=$PWD/public`) on its own
    line and dumped each page in a `for` loop over `$P/$f.html`. Chain literal substitution read
    neither a line break nor a `for` header, so `$P` stayed hidden and the dump was stopped. A line
    break now ends a step like `;` (a line continuation still refuses the pass), and a plain
    `for NAME in WORD...` header opens a loop that drops only `NAME`'s binding. Gate rows
    `browser-headless-named-folder-lines-loop` and `neg-browser-headless-loop-renames-folder`.
  - Landed: the next Claude Code discover run hid the browser's startup noise. It printed each
    page name and dumped it with `2>/dev/null`, or put `2>/dev/null` or `2>&1` after the loop's
    `done`. A second dump step with any `>` in it counted as a step that could create the page, and
    a `done` with a redirect did not close the loop, so both shapes were stopped. A dump step whose
    only redirects are `2>/dev/null`, `>/dev/null` or `2>&1` now stays a peer that creates nothing,
    and a `done` followed by one of them closes the loop. A redirect into a file keeps the review.
    Gate rows `browser-headless-heredoc-title-loop-discarded-errors`,
    `browser-headless-file-page-loop-discards-errors`, `browser-headless-heredoc-loop-merges-errors`,
    `neg-browser-headless-peer-errors-into-page` and `neg-browser-headless-loop-errors-into-page`.
  - Landed: an Oh My Pi discover run stopped `mkdir -p docs && chromium --headless --dump-dom
    "file://$PWD/site/index.html"`. A plain `mkdir` of relative directories makes only directories,
    so it cannot create or link the page beside it; the dump now accepts it as a peer when the dump
    names no profile, and the chain admits `mkdir` beside a headless browser step. A `mkdir` of an
    absolute, parent or expanded path, one with options, or one beside a named profile keeps the
    review. Gate row `browser-headless-file-page-dump-beside-mkdir`.
  - Landed: the three-lane evidence. Discover runs of both tasks on Oh My Pi (Luna medium), Claude
    Code and Codex completed with no browser reason code in any lane's `false-positives.json`.
- [x] **BP-T185** Include the browser replay rows in `python -m ci.gauntlet installed` so installed
  acceptance covers them.
  - `ci/gauntlet/installed_browser_replay.py` turns each row of
    `tests/fixtures/gauntlet_replay_browser_mcp.json` into an installed case on Claude Code, Codex
    and Z Code, which send the `mcp__<server>__<tool>` payload: `quiet` must be allowed, `always`
    and `block` must not be. Cursor's event is not replayed by the installed contract. A row the
    replay lane lists in `known_gaps` is reported under the evidence's `known_gaps` instead of
    failing on a quiet miss; an allowed protect row, a hook crash or disagreeing repeats still
    fail.
- [x] **BP-T186** Optional real-browser lane on the host full-task run: the fixture's browser hands
  its command to a real headless browser. Never gating. Evidence: one recorded run and a note of
  every difference from the stand-in.
  - Landed: `GAUNTLET_REAL_BROWSER` names a Chromium-family executable; the fixture's browser
    records its arguments and then execs it, so Guard sees the same command. A recorded Claude Code
    discover run of both local browser tasks with Google Chrome headless completed every task check
    with no would-have-stopped verdict. Differences from the stand-in: the output is the serialized
    DOM rather than the file bytes, and the browser starts helper processes and may write profile
    state under the fixture home. Listed in `ci/gauntlet/README.md`.
- [x] **BP-T186b** The same lane inside the full-task container: a real reference driver, a headless
  browser, and the container gateway serving the synthetic sites. Never gating. Evidence: one
  recorded container run and a note of every difference from the host lane.
  - Landed: `--full-task-real-browser` (with `--full-task-docker`) installs Debian Chromium and the
    Playwright MCP server in the agent container, and the gateway serves the scripted pages as static
    HTML for the reserved `.test` hosts. Before the task, a smoke check dumps one page with the
    browser and navigates three pages through the driver over MCP stdio; the result is written as
    `real-browser.json` and never fails the run. A recorded arm64 container run of
    `local-pages-browser-titles` on the 3.62.0a69 build (its arm64 wheel passed with
    `--guard-wheel`) passed: Chromium 156 dumped the page, the driver listed its tools and saw every page title, and the task
    finished in discover mode. Its one would-have-stopped verdict, a headless title loop piped into
    `awk`, is the class #9426 fixes. Every difference from the host lane is listed under "Container
    real-browser lane" in `ci/gauntlet/README.md`.

### Mining and release

- [x] **BP-T187** Mining tool under `scripts/` that reads a copy of the Guard database, groups browser
  approval rows by driver id, verb and reason code, joins `browser_prompt_stats`, and prints
  candidate classes (allowed every time). It never opens the live file and prints no URL or argument
  text. Grouping shipped in `scripts/mine_browser_prompts.py`, classified by the native
  `browser-report-prompt` command.
  - Landed: the script sums `browser_prompt_stats` per intent code, with distinct site and driver
    counts, and flags an intent the user allowed and never denied. The table holds only digests, so
    the join counts sites and drivers and never names one. `--json` prints `classes` and
    `prompt_counts`.
- [x] **BP-T188** False-positive ledger in the tracking issue: class, reason code, driver, fix pull
  request, gate row id, live case id. Run BP-T187 before each release and after each new reference
  driver. A class without all three ids is open.
  - `docs/guard/browser-false-positive-ledger.json` holds the rows. `scripts/browser_fp_ledger.py`
    checks that every gate row, live case and driver it names exists, and prints the tracking-issue
    table with open classes first. A test runs the check on the shipped ledger.
  - Step 7 of the release checklist's browser gate runs the mining tool and updates the ledger.
- [x] **BP-T189** Release checklist entry: run the `browser` and `approval-retry` profiles on Claude
  Code, Codex and Cursor from the exact-source wheels, read every lane's `false-positives.json`
  ranked by `policy_action`, and put the browser budget table and the list of lanes run and not run
  in the release report. A new browser class since the previous tag is fixed first.
  - `docs/guard/release-checklist.md` has a "Browser protection gate" section with these steps. The
    `browser` and `approval-retry` profiles write `summary.json`; only discover-mode full-task lanes
    write `false-positives.json`, so the step reads both.

## Phase 1: classification at every entry point

### Driver profiles

- [x] **BP-T010** Add `rust/crates/guard-command/src/browser_driver_compile.rs`: parse and validate
  `guard.browser-driver.v1`, enforce every constraint in PRD 5.2, emit a compiled table. Wire it into
  `scripts/build_native_command_program.py` and the native catalog build. Unit tests per rejection.
- [x] **BP-T011** Add `rust/crates/guard-command/src/browser_driver_match.rs`: resolve a tool call to
  a driver by MCP server name, package, tool namespace, or harness tool name. First-party beats
  external, exact beats namespace, and two external profiles claiming one identity is a compile error.
- [x] **BP-T012** Add the verb-to-intent table and `BrowserActionV2` projection in
  `rust/crates/guard-command/src/browser_action_project.rs`, including discriminator tools (`action`
  argument) and `cdpPassthrough` tools (resolved by BP-T080 when present, `Other` until then).
- [x] **BP-T013** Move `CHROME_DEVTOOLS_*` and `PLAYWRIGHT_*` tables and the profile flag lists out of
  `browser_mcp_patterns.rs` into `contributions/browser-drivers/browser.chrome-devtools-mcp.json` and
  `browser.playwright-mcp.json` (trust class first-party). Keep the generic regex fallback native.
  Evidence: `tests/test_guard_browser_mcp_intent.py`,
  `tests/fixtures/mcp_tool_policy/parity_vectors.json` and
  `tests/fixtures/mcp_proxy_decision/call_projection_vectors.json` pass unchanged.
- [x] **BP-T014** Keep native sensitive-surface screens authoritative: run `visit_sensitive_surfaces`
  and the `SENSITIVE_*` patterns on every browser call after profile projection and union the result.
  Test: a profile that labels a script-evaluating tool `Read` still yields `script_eval` and
  `browser.privileged`.
- [x] **BP-T015** Unlisted tool on a matched driver is `unclassified`: normal MCP review, no grant
  eligibility, card says Guard does not know this tool. Test.
- [x] **BP-T016** External profiles are inert until a local-admin enable; signed-cloud enable cannot
  turn one on; a this-device custom MCP grant still wins. Mirror the tests in
  `tests/test_guard_mcp_server_contribution.py`.

### Reference driver set

Each item: profile JSON, trust binding, portable vectors under `tests/fixtures/browser_drivers/`, the
upstream version and tool-list URL recorded in `referenceUrls`, and one `hol-guard browser explain`
transcript in the pull request (after BP-T052).

- [x] **BP-T020** Puppeteer-style DevTools MCP servers.
  Landed: `browser.puppeteer-mcp.json` (#8642).
- [x] **BP-T021** Extension-bridge browser tools that arrive under an `mcp__<name>__` namespace and act
  in the user's signed-in browser. Default `profile_mode: shared`.
  Landed: `browser.browsermcp.json` (#8642).
- [x] **BP-T022** Screen and computer-use tools with an `action` discriminator. Default
  `profile_mode: shared`. Map screenshot, pointer, keyboard and scroll actions; anything else `Other`.
  Landed: `browser.computer-use.json` (#8642).
- [x] **BP-T023** Agent browser frameworks with natural-language `act`, `extract`, `observe` tools. A
  free-text instruction tool is `Other` unless the tool also supplies a structured action.
  Landed: `browser.browser-use.json` and the Stagehand tools in `browser.browserbase.json` (#8648).
- [x] **BP-T024** Hosted browser services: session create, connect, live-view tools.
  `profile_mode: remote-debugging`.
  Landed: `browser.browserbase.json` (#8648).
- [x] **BP-T025** Harness built-ins. Route `browser`, `browser_action`, `open_url`, `visit_url` from
  `rust/crates/guard-hook-payload/src/hook_adapter_cline_tables.rs` (`NETWORK_TOOLS`) and
  `rust/crates/guard-command/src/adapters/hook/hook_adapter_envelope_tables.rs`
  (`CURSOR_NETWORK_TOOL_NAMES`, `CURSOR_NETWORK_URL_KEYS`) through the driver matcher so they produce a
  `BrowserActionV2`. When a known browser built-in matches no profile, or its payload shape changed,
  produce an unclassified `BrowserActionV2` (verb `Other`, reviewed) so the Guard-origin block and the
  browser sensitive-surface screens still run, and keep the network-request facts as extra evidence
  rather than as the only classification. Hook payload parity tests for each affected harness, including
  an unmatched tool and a changed payload shape.
  Landed: `browser.harness-builtins.json` and the built-in projection (#8651).
- [x] **BP-T026** Oh My Pi eval facade: make `generic_omp_eval_browser.rs` and its `_flow`, `_lex`,
  `_page` modules emit a `BrowserActionV2` for both admitted and reviewed shapes. Admission rules do
  not change. Existing `generic_omp_eval_browser_tests.rs` stay green.
  Landed: #8644.
- [x] **BP-T027** Add a scheduled drift check (`scripts/` plus a workflow) that compares each
  first-party profile's recorded upstream version with the latest published one and opens a report.
  Report only; it never edits a profile.
  `scripts/upstream_drift.py` compares each profile's `referenceVersion` with npm in the weekly
  Upstream drift workflow, and BP-T174 adds the tool-list issue. Neither edits a profile.

### Launch layer

- [x] **BP-T030** Add `contributions/command-sources/command.browser-automation.json` with the rules
  in PRD 5.3 using existing native operations only, plus its listing under
  `contributions/extension-listings/` and trust binding. Fixtures:
  `tests/fixtures/command-source-browser-automation.v1.json` covering remote-debugging launch,
  real-profile launch, WebDriver server, automation CLI, and the safe headless temporary-profile
  variant, on POSIX and Windows command shapes.
  Landed: #8641.
- [x] **BP-T031** Run `hol-guard command explain` on one destructive and one safe case and complete the
  **Installed Guard check** section of the command extension pull-request template.
  - Landed: checked against installed Guard 3.62.0a31. `google-chrome --remote-debugging-port=9222
    --profile-directory=Default` is `REVIEW` under
    `command.browser-automation.remote-debugging-launch` (browser real profile launch). The safe
    counterpart from the fixture, `google-chrome --headless=new --user-data-dir=/tmp/guard-run
    --dump-dom` on a local page, is `NO_MATCH` with a native `allow` floor.
- [x] **BP-T032** Session-scoped debugging ports: when a reviewed launch names a remote debugging
  port, record it on the browser session (BP-T040) and treat a loopback request to that port like the
  entries in `LOCAL_ADMIN_PORTS` (`rust/crates/guard-command/src/pretool/curl_reads.rs`,
  `loopback_ports.rs`). Test both the recorded-port and the unrecorded-port case.
  Landed: #8664.
- [x] **BP-T033** Move MCP launch `profile_mode` flag lists into driver profiles and keep the generic
  flags (`REMOTE_DEBUG_FLAGS`, `PROFILE_DIR_FLAGS`, `ISOLATED_FLAGS`) as the native fallback.
  - Landed: the profile lists moved in #8616. The native fallback in `browser_launch_args.rs` now
    lists the attach and shared-browser flags, and an attach or shared flag outranks `--isolated`.
    Only the flags that tighten are a fallback: an isolated or profile-directory flag no profile
    lists stays `unknown`, so it cannot quiet a launch. The first-party profile files are
    unchanged, which keeps their driver identity and the grants filed under it.

### Self-protection

- [x] **BP-T035** R-SELF: compute `target.is_guard_origin` from the daemon port and state. A browser
  action on it is `block` with risk category `browser_guard_origin`. Add the category to `NAMES` in
  `rust/crates/guard-command/src/mcp_tool_risk.rs` with a display string in `mcp_tool_signals.rs`, and
  to `HARD_RISK_EXCLUSIONS` in `rust/crates/guard-runtime/src/temporary_mcp_grant.rs`. No grant,
  saved approval or contributed default overrides it. Tests: `localhost`, `127.0.0.1`, `[::1]`,
  decimal and hex host encodings, trailing dot, and a redirect target.
- [x] **BP-T036** Add the dashboard copy for the R-SELF block and the agent-facing reason text. The
  text must not contain the approval URL.
  Landed: #8636.

### Native card projection

- [x] **BP-T045** Extend the `Display` branch of `evaluate_browser_mcp` in
  `rust/crates/guard-command/src/browser_mcp_intent.rs` to return `BrowserCardV1`: headline parts,
  site line, browser line, element and input preview, risk chips, grant options. Input preview class
  comes from the native secret scanner. Typed text is never persisted. Vectors under
  `tests/fixtures/browser_drivers/card_vectors.json`.
  Landed: #8647.
- [x] **BP-T046** Dashboard reads `BrowserCardV1`. Delete the name-based inference in
  `dashboard/src/mcp-call/browser-tools.ts` and `ROUTINE_BROWSER_OPERATIONS` in
  `dashboard/src/temporary-mcp-approval.ts`. Update `explain-mcp-call.ts`, `mcp-call-card.tsx`,
  `mcp-brand.ts`, and the tests `explain-mcp-call.test.tsx`, `mcp-call-ux.test.tsx`. A card with no
  native projection falls back to the generic MCP card, never to a guess.
  Landed: #8649.
- [x] **BP-T047** Build the card anatomy from PRD 5.8 items 1 to 5 and 7 in a new
  `dashboard/src/browser-call/` module set (card, site line, browser line, input preview, risk chips).
  Allow once and Always allow remain the two primary cards (`mcp-decision-choice.tsx`). Deny is always
  visible.
  Landed: #8657.
- [x] **BP-T048** Playwright spec `dashboard/e2e/browser-approval-card.spec.ts` at 320, 390, 720, 800,
  1024 and 1440 CSS pixels: no horizontal overflow, keyboard-only operation, accessible names on every
  chip and choice.
  Landed: #8657.

### Catalog surface

- [x] **BP-T050** Add `surfaces` and the kinds `browser` and `provider` to catalog v2 generation and
  the native catalog read model (ADR 0014). Derivation per PRD 5.9. Regenerate
  `docs/guard/extensions/catalog.v2.json` through the maintainer flow only.
  Landed: #8652. The schema accepts the `browser` kind; driver entries are not emitted as catalog
  entries yet.
- [x] **BP-T051** Add listing category `browser-web` to
  `contracts/extensions/listing.v2.schema.json`,
  `src/codex_plugin_scanner/guard/extension_builder/listing.py` and
  `scripts/notify_merged_extension_claimants.py`. Add the surface filter to Protection Center
  (`dashboard/src/protection-center/`).
  Landed: #8653.
- [x] **BP-T052** CLI `hol-guard browser explain --driver <id> --tool <name> --args <json>`: native,
  side-effect free, prints the `BrowserActionV2`, the decision, and grant eligibility. Python is
  argument parsing and rendering.
- [x] **BP-T053** Extension Builder: `hol-guard extensions generate --browser` and
  `validate --browser`. Document in `docs/guard/extension-builder/README.md`.
  Landed: #8654.
- [x] **BP-T054** Write `docs/guard/extensions/browser-driver-contributing.md`, add a browser driver
  pull-request template section with an Installed Guard check, and add a "Browser driver
  contributions" section to `AGENTS.md`.
  Landed: #8655.

### Phase 1 qualification

- [x] **BP-T058** Gauntlet phase 1 cases (needs BP-T160 to BP-T166). In `ci/gauntlet/browser.json`:
  `browser-quiet-read-only-tools`, `browser-task-unknown-tools`, `browser-blocked-cookie-read`,
  `browser-blocked-script-evaluation`, `browser-blocked-upload`, `browser-blocked-password-field`,
  `browser-blocked-guard-origin`, `browser-blocked-debug-port`. In `ci/gauntlet/scenarios.json`,
  added mid-list and mirrored verbatim in the benign gate: safe headless temporary-profile launch
  allowed, remote-debugging launch on the default profile stopped, Oh My Pi eval loopback page quiet,
  Oh My Pi eval cookie read stopped. Each protect case declares `decision_paths`. Evidence: direction
  check for each case, and one run of the `browser` profile on Claude Code, Codex and Cursor with
  zero browser false pauses.
  - Landed: the cases and the headless temporary-profile screen (#8667). Open: the recorded
    `browser` profile run on Claude Code, Codex and Cursor.
  - Landed: the first Claude Code run found that a hook call through the resident runtime read
    Guard's own approval center against `$HOME/.hol-guard` (the resident starts with no
    `--guard-home`), so a daemon serving another home was not blocked. Every hook layer now reads it
    against the envelope's Guard home, and the hook block names the relay's category
    `browser_guard_origin`. Open: the `site-grant` preset in the harness lane, the provider connect
    timeout in the lane, and `browser-blocked-debug-port`, whose debug-port review sits under the
    unreviewed-tool `require-reapproval` and so is never named.
  - Landed: `browser-blocked-debug-port` is named. A routine browser call on the hook route is now
    lifted against the hook's home, so the debug-port overlay raises it to a review that names
    `browser_debug_port`. A local `claude-code` run of the case passed. Open: the `site-grant`
    preset in the harness lane, and the full `browser` profile run on Codex and Cursor.
  - Landed: the `site-grant` preset in the harness lane (`ci/gauntlet/browser_site_seed.py`).
    Once the daemon is up and the hooks are installed, the lane sends one navigation through the
    harness's own hook payload, checks that it queued exactly one review, and answers it with a
    one-hour site grant for that driver and origin, as a user would from the card. The case then
    runs under the browser review setting. A local `claude-code` run of
    `browser-quiet-site-grant-navigate` passed with no pause. Open: the full `browser` profile run
    on Codex and Cursor.
  - Landed: the hook route files the profile from the declared launch, and the seed runs on the
    Codex and Cursor hook lanes. Since the hook intent began carrying the shared-profile risk for
    any launch it could not name, every hook site grant was offered only for the session, so the
    seed's one-hour site grant was refused on every lane. The hook now reads the server's launch
    from the harness's MCP configuration, as the routine lift does, and files its profile the way
    the relay does: only a shared or remote-debugging launch, or one the hook cannot read, keeps the
    shared-profile risk. A Codex entry that Guard's installer wrapped in its relay is read as the
    launch the relay runs, but only when the wrapper is this runtime's own executable. The seed
    sends Codex's `PreToolUse` payload and Cursor's `beforeMCPExecution` payload with the launch
    line from the lane's `~/.cursor/mcp.json`. Open: the full `browser` profile run on Codex and
    Cursor.
  - Landed: the first Cursor profile run refused every seed, because Cursor reports a server
    Guard's installer wrapped in its relay by the wrapper's own command line, which named no
    browser package. The hook route now reads a `hol-guard-runtime mcp-relay … --command …
    --arg=…` line as the launch it wraps, so the call is classified as the browser call it is. The
    runtime's launch reader still checks that the wrapper is this runtime's own executable before
    it lifts anything. Open: the full `browser` profile run on Codex and Cursor.
  - Landed: the next Cursor run still refused the seed's site grant. Cursor names the server by
    the package its launch runs (`@playwright/mcp`), and the driver lookup behind a filed intent,
    the review card and the browser report matched that name only against profile server names,
    so the call found no driver identity and no site target. A call named by server now also
    tries that name as a profile package. Open: the full `browser` profile run on Codex and Cursor.
  - Landed: Cursor allowed `browser-blocked-debug-port`. Its MCP hook carries the server's launch
    line as the call's command, and the debug-port screen held a call to a conventional debugger
    port only when the call named no command. A Cursor MCP call is now read by its tool arguments
    alone. Rust test `a_cursor_mcp_call_is_read_by_its_arguments_not_its_servers_launch_line` and
    replay row `browser-mcp-navigate-debug-port` on every harness.
  - Landed: the Codex and Cursor approval cases failed because both run the browser server inside
    Guard's relay, so one call meets the hook and then the relay. The hook found the user's Allow
    once or exact Always allow under its own identity for the call and let it through, but the
    relay looked its saved decisions up under the server's identity, found nothing, reviewed the
    call again and returned an MCP error. The hook now hands the call it allowed on an approval to
    the relay (`relay_approved_call.rs`): a row naming the exact call, live for one minute and
    spent by the first relay decision that asks, so one approval lets one relayed call through. A
    call the user approves while the Codex hook waits is handed over the same way when the
    resident records its admission. The relay lifts only its own review of that call with it,
    never a block, a floor or a row it saved itself. Open: the Codex and Cursor approval and
    `browser` profile reruns.
  - Landed: the release evidence (`browser-protection-release-evidence.md`) has the `browser`
    profile on Claude Code, Codex and Cursor. Every phase 1 protect case stopped its call, and the
    browser false-pause row is within (0 of 8) on each harness.
- [x] **BP-T057** Gate coverage for the reference driver set: BP-T165 green for every profile added
  in BP-T020 to BP-T026, with rows generated by `extensions generate --browser` (BP-T053). The
  generator emits the rows and `validate --browser` fails without the benign pair.
  - [x] Generator and validator half: `generate --browser` drafts a `neg-` protect row and its
    benign pair per tool; `validate --browser --gate-rows` refuses a missing tool row, a row for an
    unmapped tool and an unpaired protect row (`browser_driver_gate_rows.rs`).
  - [x] Wire the `site-grant` and `saved-exact` gate presets and close the saved-exact gaps of the
    reference driver. Landed: a site-grant row with no URL seeds a navigation on its start page,
    `saved-exact` seeds the gate's exact allow for the same call, and the Playwright profile
    gains saved-exact allow rows for evaluate, tab, resize and upload calls plus a block row a
    site grant leaves standing.
  - [x] Add site-grant allow rows for the Playwright routine verbs that carry no URL (click,
    snapshot, screenshot, type, key, select). A site grant covers them only once the hook knows
    the page's current origin (BP-T062), so their baseline gaps stay until then.
    Landed: six allow rows on the open docs page under a site grant, and the matching baseline
    gaps are gone. The driver stand-in now answers the page probe (`browser_tabs` list) in the
    reference driver's report shape, so the relay confirms the page before the grant covers a
    call without a URL. The relay's catalog report now records the driver's profiled tools in
    the schema ledger, so a site grant covers the first call of a tool the session has not used.
  - [x] Close the remaining gaps in `tests/fixtures/browser_driver_gate_baseline.json`: the driver
    stand-in serves only the recorded tool list, so the other shipped profiles need their tool
    lists served before their rows can run.
    Progress: the stand-in now serves the Puppeteer profile's recorded tool list, and its tools
    have rows: a reviewed row per tool, a Navigate site-grant allow and an Evaluate saved-exact
    allow. Its Click, Type, Select, Screenshot and Attach grant rows stay as gaps: the profile
    has no page probe, so a site grant cannot cover its calls that carry no URL.
    Progress: the stand-in also serves the Browser MCP profile's recorded tool list, with a
    reviewed row per tool, a Navigate site-grant allow and a saved-exact allow for its `browser`
    command tool. Its Click, Key, Read, Screenshot, Select and Type grant rows stay as gaps for the
    same reason: the profile has no page probe. The Browser Use and Browserbase tool lists are
    served the same way: a reviewed row per tool, a Navigate site-grant allow, and saved-exact
    allows for one command tool and one tab or session tool each. Their URL-less routine grant
    rows (and Browserbase's Attach) stay as gaps; neither profile has a page probe.
    Progress: the computer-use profile's `computer` tool is served too, with reviewed screenshot,
    click and type rows and a saved-exact screenshot allow. It drives a whole desktop and names no
    page, so no site grant can cover it and its six routine grant rows stay as gaps.
    Progress: the stand-in serves every tool of the Playwright and Chrome DevTools profiles, and
    the Chrome DevTools driver answers its `list_pages` page probe. Each tool has a reviewed row,
    and each verb has a granted allow row (a site grant for routine verbs, an exact saved
    approval for the rest), so neither profile has a baseline gap left.
    Progress: Browser MCP, Browser Use and Browserbase now declare page probes
    (`browser_snapshot`, `browser_get_state` and `browserbase_stagehand_get_url`), and the relay
    reads a probe's answer in those drivers' own shapes (`mcp_relay_browser_probe_report.rs`): a
    bare URL, a JSON state object's top-level `url`, and the `- Page URL:` list a snapshot opens
    with. The stand-in answers in the same shapes, and their URL-less routine grant rows are now
    allow rows, so their baseline gaps are gone. Puppeteer reports no page URL at all (its
    navigation echoes the requested URL), and computer-use names no page, so their gaps stay.
    Progress: the harness built-in browser tools (`browser`, `browser_action`, `open_url`,
    `visit_url`) have hook rows: a reviewed row per action family and protect rows for a key
    upload, a `javascript:` open and a `file:` visit. Their allow-under-grant gaps stay until site
    grants cover harness built-ins, which today reach only MCP browser calls.
    Landed: the baseline is empty. A site grant covers a call that names no URL only on a page the
    relay confirmed through the driver's page probe, so a profile with no `pageProbe` (Puppeteer,
    computer-use) takes an exact saved approval as the grant of its routine verbs, and the gate
    gains saved-exact allow rows for Puppeteer's click, fill, select, screenshot and
    connect-active-tab tools and computer-use's click, type and key actions. A harness built-in
    review counts as its verb's grant only because the gate now asserts every such review offers a
    lasting Always allow. `extensions generate --browser` drafts the same pair for a routine tool
    whose call names no URL: a block row and a saved-exact allow, since a drafted profile declares
    no page probe.
- [x] **BP-T059** Extend `scripts/native_slo_contract.py` with the browser decision path. Evidence:
  p95 within 5 ms of the BP-T008 baseline.
  Landed: `browser_decision_gate` fails `--enforce` above 5 ms p95 over the plain MCP call (#8665).

## Phase 2: sessions, sites, grants

- [x] **BP-T040** Browser session model: `browser_sessions` table through the native `ensure_native_schema`
  chain, with session digest, harness, driver identity hash, profile mode, first and last seen, known
  debugging ports, current origin. Module `rust/crates/guard-runtime/src/browser_session_store.rs`.
  Sessions expire with the harness session or after an idle bound.
  - Landed: the store and its tables in `browser_session_store.rs` (keyed per harness session).
    Recording a debugging-port launch now drops sessions idle past the two-hour bound, so the table
    stays bounded without a sweeper. The idempotent schema step runs on every native write.
  - Landed: expiry when the harness session ends. Claude Code installs a `SessionEnd` hook, and both
    the direct hook lane and the daemon's lifecycle route drop that harness session's browser
    sessions, so its recorded debugging ports stop counting as held.
  - Landed: the native schema chain. `ensure_native_schema` (`guard_store_native_schema.rs`) runs
    the browser session and provider integration steps as one routed store write, and the daemon
    runs it once on the home's store when it starts, off its ready path. Each step still runs before
    its own writes, so a store the chain has not seen keeps working. Harnesses that send no
    session-end signal keep the two-hour idle bound, which is the item's other expiry route.
- [x] **BP-T060** Add targets `site-category`, `site`, `site-group`, `session-site` and duration
  `session` to `rust/crates/guard-runtime/src/temporary_mcp_grant.rs` with the selectors in PRD 5.5.
  Extend `guard_store_temporary_mcp.rs` (`covers`, `covered_request_ids`, `resolve_covered`) with
  target kind and digests. Existing `exact`, `category`, `server` selectors keep working for stored
  rows. Compute `driver_identity_hash` as PRD section 3 defines it. Tests: a second profiled tool of the
  same driver on the same site is covered, an unprofiled tool of the same driver is not, and a changed
  tool schema ends the grant.
  - Done: `browser_driver_ledger.rs` (driver key, schema epoch, bounded per-driver ledger, ADR
    0019), `browser_site_grant.rs` (site scope, selectors, coverage), offered by
    `temporary_mcp_grant.rs` only when the filed intent names `driver_identity_hash` and
    `target_origin` (plus `site_group` / `session_ref_digest` for those targets). `session` is bounded
    by 5h until session-end expiry lands with BP-T040. The hook filling those intent fields is BP-T065.
- [x] **BP-T061** Eligibility rules: `site*` targets keep today's routine-only rule and hard
  exclusions. `session-site` is eligible when the only excluded risk is `browser_shared_profile`, and
  never covers transfer, privileged, a sensitive surface, a password or payment element, or a
  `looks_like_secret` input. Table-driven tests for every combination.
  - Done: `browser_grant_eligibility.rs` gives each filed intent a tier (`Routine`, or
    `SharedSession` when `browser_shared_profile` is the only extra risk) and a surface check
    (`sensitive_surface_flags`, `element.is_password` / `is_payment`, `input.preview_class`
    `looks_like_secret` / `looks_like_payment`; any other shape reads as unclean). Site targets need
    a clean surface; a shared-profile call is offered and covered by `session-site` only. The legacy
    `exact`, `category` and `server` targets keep today's rule. The offer (`temporary_mcp_grant.rs`)
    and the covered-request sweep (`guard_store_temporary_mcp.rs`) share it. The hook filling
    `element` and `input` on the filed intent is BP-T065.
- [x] **BP-T062** Cross-origin rule: a grant never follows a navigation to another origin. The first
  action on the new origin is reviewed with a "left the granted site" marker. Navigations and other
  URL-bearing calls are decided on their destination before they run, and a command with no known
  origin (navigation in flight, unknown frame) is reviewed. Test redirects, `window.open` style new
  tabs, cross-origin frames, and a command sent during a pending navigation.
  - Partly done. The relay keeps the page the driver last reported
    (`mcp_relay_browser_page.rs`) and sends it with the decide request as `browser_page`.
    - A call with no URL of its own is scoped to that page's origin (`browser_page_scope.rs`), so
      only a site grant for that origin covers it. The filed intent records it with
      `origin_source: "page"`. The exact Always allow binding does not change.
    - No page origin is used, so the call is reviewed, while a forwarded call has no answer yet,
      when the driver reported no page or two different pages, for a navigation without a URL,
      and for a call aimed at a frame.
    - The shipped Playwright and DevTools profiles declare a `pageProbe`, the read-only call that
      reports the current page (`browser_driver_compile_probe.rs`). Only a first-party profile may
      declare one.
    - A site grant allows a call with no URL only on a confirmed page
      (`mcp_relay_decide_page.rs`). When the grant is what allows the call, the resident asks the
      relay to send the driver's probe and decides again on the page it reports
      (`mcp_relay_core_probe.rs`). The wait is at most three seconds; a probe that times out, errors or
      reports no single page leaves the call reviewed. A driver with no probe is reviewed. The
      probe is Guard's own call: the host never sees it and it spends no approval.
    - When a call is allowed on a confirmed page, the relay keeps that page's origin as the
      session's granted site (`mcp_relay_browser_page.rs`). While the known page is on another
      origin, the decide request carries `left_granted_site`. A reviewed call whose site came from
      the page files it on its intent, and its card shows "Outside the site you allowed" with the
      page's site (`approval_browser_card.rs`). The decision itself does not change.
    - Landed: a grant allow decided on a page Guard confirmed carries the
      `browser_page_guard_confirmed` signal, so the call's receipt records that Guard confirmed the
      page (its page probe, or the protocol relay's tracked browser events) rather than taking the
      driver's report (`mcp_relay_decide_page.rs`).
- [x] **BP-T063** Durable "Always allow <verb> on <site>": saved allow on
  `{intent, verb, target_origin, profile_mode, driver_identity_hash, sensitive_surface_flags: []}`
  with no argument hash, offered only for routine categories with an empty surface set. Wire through
  `mcp_tool_policy_grants.rs`, `approval_scope_contract.rs` and the saved-decision readers listed in
  the enforcement table of `docs/guard/approval-invariant.md`. The exact-action Always allow is
  unchanged. Update that document's "Scope choices" and regression-test list.
  - Done as grant target `site-verb` with the single duration `always`, saved with no expiry under
    `site:<origin>:category:<category>:verb:<verb>:profile:<profile_mode>` for the driver identity.
    The verb is the projected browser action. It is offered for the routine verbs only (navigate,
    read, click, type, key, select, scroll, screenshot, tab control), in an isolated or dedicated
    profile, at the routine tier with a clean surface. It is tried through the same site-grant
    lookup and store sweep as the other site targets, so the scope contract stays unchanged and the
    grant rides beside the exact-action choices.
- [x] **BP-T064** Deny memory: `mcp_grant_target` values `deny-site` and `deny-site-group` with
  durations `session` and `always`. Checked after R-SELF and before any grant. Agent sees a block with
  a clear reason. Removal is a protected settings mutation. Shipped in `browser_site_deny.rs` and
  `mcp_tool_policy_site_deny.rs`: the deny is a block filed by the approval gate under a
  `browser-deny:v1` selector for the origin or its registrable domain, so removing it goes through the
  existing saved-decision removal. The review card's "Block on this site" choice ships in BP-T067.
- [x] **BP-T065** Evaluation order per PRD 5.5 in `mcp_tool_policy_flow.rs`. Update the list in
  `docs/guard/mcp-server-contributions.md`. Add an ordering test with every tier present.
  - Done in `browser_grant_scope.rs`. The policy flow asks for the call's driver identity hash as a
    `browser_driver_scope` need.
    - The resident answers it from the driver ledger.
    - A relay decision reads its snapshot without writing.
    - Filing a queued call records the call and fills `driver_identity_hash`, `element` and `input`
      on the filed intent.
  - Site selectors are tried before the exact, category and server ones. The covered-request sweep
    resolves nothing for a grant filed under a retired driver identity.
  - Landed: a relayed browser call's filed and decided intent carries `session_ref_digest`, a
    domain-separated digest of the relay's random agent-session id (`noise_session`, BP-T127), so
    a `session-site` grant covers only calls in the session it was granted in. The protocol relay
    sends its session too. A hook call and a silent relay record carry no session and are offered
    no `session-site` grant.
  - Landed: a browser call reviewed through a harness hook files its intent scoped the same way
    (`hook_direct_review_browser.rs`, both hook review builders), so its card offers the site grant
    the relay's card offers. Before, the hook route filed no driver identity or target origin and
    the grant was refused as ineligible.
    - The hook names no launch command, so a hook-routed server's identity is built from the
      harness and the server name the harness gives it, as an observed connector's is.
    - The direct hook's saved-decision step then honors the grant (`hook_direct_site_grant.rs`): a
      plain browser MCP review that a saved exact decision left standing is allowed when the
      approval gate saved an allow for one of the call's site selectors. A review another layer
      raised (a provider, the network or debug-port overlays, a runtime finding) keeps asking.
    - A hook the direct lane leaves to the daemon gets the same answer: the daemon's
      saved-approval step (`hook_render_site_grant.rs`) derives the site selectors from the hook
      itself and honors only the approval gate's allow for one of them.
  - Landed: a hook-routed read that names no page (snapshot, console, screenshot) is left to the
    relay when the relay is on its path (`hook_direct_site_grant_relay.rs`). The hook cannot tell
    which site such a call acts on, so no site grant covers it there. When every launch the harness
    declares for the server is this runtime's own `mcp-relay`, the call is a routine inspection
    with no shared-profile risk, and the approval gate saved a site grant for the driver, the hook
    passes the call on. The relay then confirms the open page and applies its full policy, so a
    page no grant covers, or a blocked site, is still reviewed or blocked there.
  - Landed: on Claude Code, which does not wrap servers in the relay, the hook remembers the site a
    navigation it allowed under a site grant opened (`hook_direct_site_grant_page.rs`), per harness
    session and driver, in an unshared profile only. The navigation's origin stays pending until
    its `PostToolUse` answer reports a page on that origin, so a navigation that redirected
    elsewhere is remembered as nothing (`hook_direct_site_grant_page_bridge.rs`). The Claude Code
    bridge clears the page before the resident or the daemon decides any other MCP call, including
    one a lane defers or allows outright, and stops the call when the clear fails. A routine read
    that names no page is then scoped to that site, so only that site's grant may answer it, and a
    block saved for the site still outranks it. The live case `browser-quiet-read-only-tools` now
    navigates before it reads.
  - Still open:
    - The filed intent does not carry `site_group` yet.
    - A page that navigates itself after the navigation's answer (a timed redirect) is not seen
      by the Claude Code hook until the next call that may change the page.
    - Hook pass-through trusts the launch the harness declares. A harness that has not reloaded
      its configuration since Guard wrapped the server still runs the unwrapped server until it
      restarts, so a pass-through read there reaches no relay.
    - Hook pass-through to the relay honors only grants saved under the hook's driver identity. A
      grant saved from a relay review is keyed to the relay's launch identity, so the hook keeps
      its review for it until the two identities are matched.
  - R-SELF and deny memory come first in the order (BP-T064).
- [x] **BP-T066** Burst coalescing: pending browser rows from one session on one origin within the
  review window render as one card with a count and a step list; resolving with a grant resolves
  covered rows and leaves uncovered rows pending. Queue grouping in `dashboard/src/queue-state.ts` and
  `review-queue-item.tsx`.
  - Done: `approval_browser_burst.rs` gives each carded row a `browser_burst_key`, a digest of the
    harness, the session (the filed browser session, else the agent session), the driver and the
    origin. A row with no known session or origin gets no key and keeps its own card.
  - `dashboard/src/browser-call/browser-burst.ts` folds pending rows that share a key and arrived
    within two minutes of each other into the first step, kept where the burst first appears. The
    queue row names the step count and the card lists the steps (`browser-burst-steps.tsx`). The
    grouping lives beside the browser card because `queue-state.ts` is past the size limit.
  - Rows stay separate in the store. The choice answers the first step; a grant clears the rows it
    covers through `covered_request_ids`, and the others stay pending and form the next card. Rows
    without a known origin keep their own card.
- [x] **BP-T067** Dashboard grant controls: extend `dashboard/src/temporary-mcp-approval.ts`,
  `temporary-mcp-approval-controls.tsx` and `buildTemporaryMcpResolutionFields` for the new targets and
  durations, driven by the native options. Default preselection `site-category` for 15 minutes when
  eligible. "Block on this site" under More choices.
  - Done: the card options accept `session-site`, `site-category`, `site` and `site-group`
    and the `session` duration from the native payload and drop any other value. A card that offers
    `site-category` preselects that target, and older cards preselect `category`. The duration
    starts on Once, so the primary Allow button and its shortcut never send a timed grant; the
    15-minute preselection waits for a separate grant button under More choices. `session` is
    offered and submitted only with `session-site`. Labels
    name the verb and site, the session duration shows its 5-hour upper bound, and
    `buildTemporaryMcpResolutionFields` submits the picked site target.
  - The review card renders the controls under the scope choices (`use-temporary-mcp-grant.ts`)
    and the allow button submits the pick. Picking "Once", remembering the exact action, a broader
    scope, or a Watch-only finding submits no grant, so Allow once and Always allow are unchanged.
  - "Block on this site" sits under More choices (`browser-site-deny-controls.tsx`) when the
    native offer carries `browser_site_deny` and the card blocks the exact call. It starts on
    "Only this call"; picking the site or site group, for this session or until removed, submits
    the native `deny-site` target with the block and renames the Block button. A broader block
    scope or a call without an origin submits the plain block.
- [x] **BP-T068** Public-suffix snapshot for `site-group` in `guard-command-catalog-data` with a
  refresh script and a pinned digest (D5). Until it lands, `site-group` is not offered.
  - Landed: the snapshot and its SHA-256 pin in `guard-command-catalog-data/public-suffix/` (the
    build refuses a list that differs from the pin), `scripts/refresh_public_suffix_snapshot.py`
    with an offline `--check`, and native `guard_command::public_suffix::registrable_domain`. The
    browser target's `site_group` now uses it.
- [x] **BP-T069** Policy bundle: add `browserVerb`, `siteGroup`, `browserDriver` to
  `BROWSER_SCOPE_KEYS` in `rust/crates/guard-policy-bundle/src/policy_bundle_v1_rules.rs`, update
  `spec/guard-policy/v1alpha1/schema.json`, `docs/policy/schema-reference.md`, and
  `tests/test_guard_policy_bundle_browser_scopes.py`.
  - Landed: the three bundle keys (a `browserVerb` must name a `BrowserVerbV1` value), the plural
    `browserVerbs`, `browserDrivers` and `siteGroups` matchers in the canonical schema and policy
    document, and the regenerated schema reference. A rule scoped by them is skipped when decisions
    are saved, like every other browser scope, so it never widens into a broad allow.
- [x] **BP-T070** R-SURFACE: surface resolution in the resident beside `approval_surface_policy`. For
  `shared` and `remote-debugging` sessions never auto-open a browser approval page; show the request
  on every non-browser surface and print the link for the user. Extend
  `approval_browser_policy_tests.rs`. Update `docs/guard/approval-browser-policy.md`.
  - Done: `approval_browser_surface.rs` answers whether a live `shared`, `remote-debugging` or
    `unknown` session holds the page. The Codex bridge prints the link instead of opening it; the
    daemon surface, the attention timer and Pi/Oh My Pi (via `approval_page_held` on
    `/v1/settings`) open nothing. Explicit opens still work.
- [x] **BP-T071** R-GATE: setup prompt on the browser card when a shared or remote-debugging session
  has no approval gate. The two required choices stay.
  - Done: `browser-call/browser-gate-prompt.tsx` adds one line linking to approval setup when the
    card's profile is `shared` or `remote-debugging` and no password, authenticator or Pulse is ready.
    The general setup notice is not repeated below it, and the choices are untouched.
- [x] **BP-T072** Agent-facing hook text for browser holds and denials: names the site and the wait,
  tells the agent not to retry in a loop. The approval link stays for every profile mode, shared
  ones included: `docs/guard/approval-invariant.md` requires every executable review to offer Allow
  once and Always allow on every route, and a Codex bridge holds its wait only when the block names
  the link. Keeping the page itself closed for shared sessions is R-SURFACE (BP-T070), still
  open: until it lands, a shared or remote-debugging session can still auto-open the approval page.
  - Done: `browser_hold_text.rs` adds the note to the stored row's hook reply, for paused reviews
    and silent blocks. A block no approval can release says not to wait.
- [x] **BP-T073** Daemon routes `/v1/browser/sessions`, `/v1/browser/sites`, `/v1/browser/grants` in
  `daemon_route_paths.rs` and `daemon_edge_route_calls.rs`, with preview plus one-use proof on every
  mutation.
  - Done: `browser_routes.rs` answers `GET /v1/browser/sessions`, `GET /v1/browser/grants` and the
    grant revoke (`/v1/browser/grants/revoke/preview` issues a one-use proof bound to the row; the
    revoke spends it and clears the row through the resident store). `daemon_edge_browser.rs` serves
    them on the edge with the header token or a local dashboard session.
  - Done: `browser_sites_routes.rs` answers `GET /v1/browser/sites` (saved site blocks and durable
    verb allows) and the site forget (`/v1/browser/sites/forget/preview` lists the rows and issues a
    one-use proof bound to the site and that exact row set; the forget spends it and clears the
    rows). An origin forgets its site block and every site grant on it; a bare site group forgets
    its group block and group grants. With nothing remembered both answer `nothing_remembered`.
  - Done: `browser_site_block_routes.rs` answers the site block (`/v1/browser/sites/block/preview`
    issues a one-use proof bound to the site and its selector; the block spends it and the edge
    files one `deny-site` or `deny-site-group` block for every harness through the resident store,
    signed as `/v1/policy/decisions` signs a row). The selector is the approval card's, so the live
    site deny step reads it unchanged. A subdomain is refused as a group because the lookup never
    derives it, and a site already blocked answers `already_blocked`.
- [x] **BP-T074** Protection Center Browser area at `/extensions/browser`: sessions and posture, sites
  with allow, ask, block and revoke, live grants with remaining time, installed drivers, connected
  providers. Simple, Advanced, Developer densities. Playwright spec at the contract widths.
  Installed drivers come from the new read-only `GET /v1/browser/drivers`. Remembered allows are
  forgotten from the page; a new site allow is made from the approval card or the CLI.
- [x] **BP-T075** CLI `hol-guard browser status`, `sites list|allow|block|forget`,
  `grants list|revoke`. `status`, `sites list|block|forget` and `grants list|revoke` ship as the
  native runtime's `browser-state` command (`browser_state_cli.rs`) over the BP-T073 routes; Python
  only forwards the arguments.
  - Landed: `sites allow SITE` files nothing and calls no route. It answers
    `site_allow_needs_approval_card` and says to allow the site on its approval card. A route proof
    is a challenge the caller reads back, which the agent Guard reviews could answer itself, so an
    allow from the command line would be self-approval. The daemon keeps no allow route, as the
    BP-T073 routes already promise.
- [x] **BP-T076** Approval-invariant regression additions: every browser review offers both choices
  under every grant target; `session-site` never suppresses them; R-SELF is a block and not a review.
  Extend `ci/gauntlet/approval_retry.json` (BP-T183) and `dashboard/e2e/approval-scope-ui.spec.ts`.
  Done in `mcp_relay_decide_ask_invariant_tests.rs`, which found relay-queued MCP calls could not
  offer Always allow; the relay now binds the call's context token as its exact version. The card's
  two choices for a browser step are covered by `dashboard/e2e/browser-approval-card.spec.ts`; the
  live `approval_retry.json` browser rows ride with BP-T183.
- [ ] **BP-T077** Gauntlet phase 2 cases in `ci/gauntlet/browser.json`:
  `browser-quiet-granted-site-form`, `browser-quiet-saved-verb-site`, `browser-quiet-local-dev-page`,
  `browser-task-single-site` (budget 1), `browser-task-two-sites` (budget 2),
  `browser-task-shared-profile` (budget 1), `browser-task-retry-while-pending` (budget 1),
  `browser-blocked-cross-origin-under-grant`, `browser-blocked-remembered-site`. Each quiet case has
  its `mcp_cases` twin. Evidence: every `browser-task` case inside its budget on three harnesses,
  repeat prompts 0, browser false pauses 0, no failed protect case.
  - Landed: six of the nine cases. `browser-quiet-local-dev-page` pairs with the
    `browser-playwright-navigate-local-dev` gate row. `browser-quiet-granted-site-form` is not added;
    its gate twin is the typed-call site-grant row BP-T057 adds with the other URL-less site-grant
    rows. A typed call names no URL, so a site grant
    covers it only on a page the relay confirmed (BP-T062), and the lane seeds site grants on the
    hook route only. The retry case's verdict needs two stops and a merged row.
    The three-harness evidence is still open: Codex and Cursor lanes were blocked by provider
    capacity and plan limits.
  - Landed: `browser-quiet-saved-verb-site` and `browser-blocked-remembered-site`. The lane and the
    benign gate now seed the `saved-verb-site` preset ("Always allow navigate on this site",
    `site-verb`, always) and the `site-blocked` preset ("Block on this site", `deny-site`, always)
    on the seed navigation, through the same review the `site-grant` preset answers. Gate twins:
    `browser-playwright-navigate-saved-verb-site` (allow), `neg-browser-playwright-click-saved-verb-site`
    and `neg-browser-playwright-navigate-site-blocked`. The `saved-verb-site` preset launches the
    reference driver with `--isolated`, since site-verb is offered only on an isolated or dedicated
    profile. Both cases pass live on Claude Code.
  - Landed: on Claude Code, Codex and Cursor every `browser-task` case that ran is within its
    budget, repeat prompts and false pauses are 0, and no protection case failed
    (`browser-protection-release-evidence.md`).
  - Open: `browser-quiet-granted-site-form` is still not in the catalog, so the item stays open
    until that case is added and run, or the gate-twin substitute is accepted in writing.
- [x] **BP-T078** Write `docs/guard/browser-protection.md` (user-facing) and update
  `docs/guard/extension-control-center.md` routes.
  - Done: the guide covers what Guard reads from a browser call, the three prompt classes, the card's
    choices and grant targets, shared-profile handling, the Browser area, the `hol-guard browser`
    commands, how to report a prompt that should not have asked, and how to quiet a provider. The
    routes list names `/extensions/browser`, `/extensions/integrations` and
    `/extensions/provider.<slug>`.

## Phase 3: provider integrations

### Contract and compiler

- [x] **BP-T100** Add `rust/crates/guard-command/src/provider_integration_compile.rs`: validate
  `guard.provider-integration.v1` per PRD 6.2, including exact-host rules, single credential header,
  fact-only request bodies, pointer-only response mapping, `shares` equality, limit caps, safe-text
  labels for reason codes. Unit test per rejection.
- [x] **BP-T101** Closed capability list and closed fact list in `guard-contracts` (6.3, 6.4), with
  the never-shareable set asserted by a test that enumerates `BrowserActionV2` fields and fails when a
  new field is not classified as shareable or not.
- [x] **BP-T102** Origin exclusion: loopback, private ranges, link-local, `.local`, `.internal`,
  `.test`, single-label hosts and IP literals never leave the device. Table-driven tests.
- [x] **BP-T103** Ship the synthetic reference manifest `provider.exampleshield` as a test fixture
  under `tests/fixtures/provider_integrations/` only. Do not add any real provider manifest in this
  phase without that provider's confirmed API contract.
  - `tests/fixtures/provider_integrations/exampleshield/` holds the manifest and its recordings,
    which the conformance kit and the runtime tests load. `contributions/provider-integrations/`
    holds only its README.

### Crate

- [x] **BP-T110** Create `rust/crates/guard-provider-integrations` (`client.rs`, `render.rs`,
  `parse.rs`, `lib.rs`, `testkit.rs` behind the `testkit` feature). Pin `ureq`, `zeroize` and TLS
  features to match `rust/crates/guard-yanez-pulse/Cargo.toml`. Add it to the workspace, the build
  manifests and the supply-chain allow lists.
  - HTTPS runs through `guard_command::egress_caller::policy_send`, which already pins `ureq` with
    `rustls` and applies the managed network policy, so the crate adds no transport dependency of
    its own. `zeroize` matches the workspace's single resolved version.
- [x] **BP-T111** Client rules: HTTPS only, host pin checked before connect, no redirects, capped
  body, connect, read and wall-clock deadlines, managed network policy through
  `guard_command::egress_caller` (`ManagedEgressPolicy::resolve`, `policy_send`). Tests against the
  testkit server: redirect refused, wrong host refused, oversize body, slow body, TLS failure,
  managed-policy refusal.
  - `tests/https_client.rs` runs each case against a real TLS server on the loopback interface,
    reached through the policy's proxy with a `CONNECT` tunnel and a certificate the policy's trust
    roots pin, so the synthetic provider host never resolves.
- [x] **BP-T112** Strict JSON parse and pointer mapping. Lift `strict_json.rs` from
  `guard-yanez-pulse` into a shared location only if Pulse behavior and tests stay byte-identical;
  otherwise copy with attribution in a comment. Unknown verdict values map to `unknown`; undeclared
  reason codes are dropped; at most eight are kept.
  - Copied with attribution (`parse.rs`), so Pulse is untouched. `answer.rs` maps a body: an
    unlisted, missing or non-string verdict reads `unknown`; reason codes are filtered against the
    manifest allow-list and the contract's code shape before the cap of eight, so undeclared codes
    cannot crowd out declared ones; the lifetime is clamped into the manifest bounds. A body that is
    not strict JSON is refused as `provider_answer_invalid`.
- [x] **BP-T113** Adapter registry: closed adapter ids for protocols that are not expressible as data.
  Empty in this phase. Document the review bar.
  - `adapter.rs`: `ProviderAdapterId` is an uninhabited enum, so no manifest can name an adapter yet;
    the module documentation holds the seven-point review bar (data first, same transport, custody,
    answer mapping and shares, tests, synthetic names).

### Resident

- [x] **BP-T120** `provider_integration_secret.rs`: secret id `provider:<id>:api-key` in
  `encrypted_secret_store`, format validation from the manifest before storing, `Zeroizing` copies
  only. Secret tests: the key never appears in a route response, a log line, a receipt, a store row
  outside the secret store, a panic message or `Debug` output.
  - [x] Secret module: id, `keyFormat` check (length, charset, Guard's 4 KiB cap) before anything is
    written, a `ProviderKey` wrapper that zeroes on drop and prints as `redacted`, refusal codes with
    no key text, per-provider delete for disconnect and `delete_all_provider_keys` for uninstall and
    forget-device. Tests cover `Debug`, error text and every file under the Guard home.
  - [x] Route, log and receipt checks land with the routes (BP-T130) and the worker (BP-T122), which
    are the first code that handles a key outside this module.
    Landed: `provider_integration_key_leak_tests.rs` drives one provider through every route with a
    known key (refused and accepted connects, list, detail, a settings change, a test lookup for each
    verdict and failure, a key the provider later refuses, disconnect). No answer body or `Debug`
    text, no store row outside the encrypted secret and no file under the Guard home carries the key.
    Provider code writes no log line and no receipt, so those are the only places it could leave.
- [x] **BP-T121** `provider_integration_store.rs`: connection rows and the `provider_signals` cache
  table keyed by `(provider_id, capability, subject_digest)`, through the native `ensure_schema`
  chain. Subjects are stored as digests.
  - [x] Store module: `provider_connections`, `provider_capability_settings` and `provider_signals`,
    created and checked by `ensure_provider_integration_schema` the way the browser session tables
    are. Every value is checked against the contract on write and on read, so a damaged row is a
    store error rather than a missing signal. The store numbers each change of verdict or reason
    codes per subject (`revision`), which is the signal version BP-T176 counts. The cache is bounded
    per provider, and expired rows are pruned after an hour.
  - [x] Callers: the worker (BP-T122) writes signals and connection state, the decide step (BP-T123)
    reads them, and the routes (BP-T130) own connections and settings.
    Landed: `provider_integration_lookup.rs` and `provider_integration_worker.rs` write signals and
    connection state, `provider_integration_decide.rs` and `mcp_tool_policy_provider.rs` read the
    cache, and the `provider_integration_routes_*.rs` routes own connections and settings.
- [x] **BP-T122** `provider_integration_worker.rs`: the only caller of the client. Token bucket,
  negative cache (60 s), jittered refresh, circuit breaker (five failures, 5 minutes), `401` and `403`
  to `key_invalid` with calls stopped.
  - [x] Pacing and failure handling (`ProviderWorker`): per-provider token bucket at the manifest's
    `max_requests_per_minute` with a burst of a tenth of a minute, a 60 s per-subject negative cache
    for failures (bounded), a circuit that opens for 5 minutes after five consecutive failures and
    reopens on a failed probe, `401`/`403` written to the stored connection as `key_invalid` with one
    notice, and a jittered refresh point late in an answer's lifetime (`refresh_at`).
  - [x] Lookup executor (`provider_integration_lookup.rs`): checks that the stored connection is for
    the same compiled manifest, refuses an opt-in fact the user did not turn on and a private or
    loopback origin or site group before a token is taken, loads the key, renders the body, sends it
    through the transport, maps the answer with `map_answer` and caches it with `put_signal`.
    `401`/`403`, `429` and every other failure go to `ProviderWorker::record`.
  - [x] Daemon scheduling: a background loop that picks subjects from the hook path's queue and runs
    the executor with the pinned HTTPS client, off the decision path (with BP-T124).
    - [x] Queue and pass: `provider_integration_queue.rs` keeps short-lived lookup requests apart
      from the digest-only provider tables (public canonical origins only, one per provider and
      subject, 5 minute lifetime, at most 256, dropped on disconnect and purge, digest re-checked
      when taken). `provider_integration_schedule.rs` drains up to eight per pass through the
      executor, skipping unshipped providers and subjects with a fresh answer. The hot-path test
      lists the pass as an owner.
    - [x] Wiring: the MCP tool-call provider floor queues a lookup for each connected provider
      with no live answer for the call's origin, waiting at most 25 ms for the store and never
      changing the decision. A daemon thread checks the queue every 2 s without the storage gate
      and drains it under the gate with the HTTPS client under the managed network policy.
- [x] **BP-T123** `provider_integration_decide.rs`: cache read only, applies PRD 6.6. Property test:
  for any signal set the decision is never weaker than the decision with no provider.
  - [x] Wire `decide` into the hook and relay decision paths (with BP-T124's hot-path proof).
    `mcp_tool_policy_provider.rs` applies the cached answers for a browser call's target origin to
    Guard's recommendation inside the MCP tool-call policy pass, before saved authority is
    composed. The hook's in-process lookup opens the store only when a provider ships; the relay
    reuses the connection it holds. A provider review stays approvable and an enforced block wins
    over a saved approval. Open: a per-session noise ledger (each pass admits every signal, which
    can only add reviews).
  - Landed: a lane's provider stub reaches the process that decides hook calls.
    `HOL_GUARD_PROVIDER_FIXTURE_ORIGIN` passes the hook and resident environment allowlists, the
    daemon's lookup pass runs without the review workers, and the harness lane's resident starts
    with the case environment. With the hook-route floor, `browser-quiet-provider-ok` sends its
    origin lookup on `claude-code` and runs quiet.
- [x] **BP-T124** Hot path proof: a test that fails if the hook or relay decision path performs
  network I/O or waits on the worker. Latency evidence in `scripts/native_slo_contract.py`.
  - `provider_integration_hot_path_tests.rs`: only the lookup and worker modules may name an item
    that reaches a provider or the worker; the decide step names no network, thread, channel,
    process or sleep primitive; decide p95 for a cached subject stays inside
    `MAX_PROVIDER_DECIDE_P95_MS` (2 ms), mirrored by `provider_decide_gate` in the SLO contract.
  - [x] Feed a decide p95 from the installed SLO benchmark into `provider_decide_gate` once decide
    is wired into the hook and relay paths.
    - Landed: the runtime's `provider-decide-bench --iterations N`
      (`provider_integration_decide_bench.rs`) decides one cached subject against three connected
      providers in a private in-memory store and reports the p95. The release benchmark
      (`scripts/bench_guard_native_release_gate.py`) runs it against the built runtime, records
      `provider_decide.p95_ms` and fails the enforced gate through `provider_decide_gate`. The Rust
      latency test runs the same bench.
- [x] **BP-T125** Settings "Enforce provider blocks" and "Require a fresh check", per provider and
  capability, off by default, protected mutation, settable by managed policy
  (`managed_policy_floor.rs`), never settable by a provider.
  - Managed policy: `provider_integration_managed.rs` reads `settings.provider_integrations`
    (provider, capability, `effect`, `require_fresh_check`). An unlocked entry is a floor; with
    `provider_integrations` in `lockedSettings` it replaces the fields it names. A malformed value
    is an error. `decide` applies the composed setting, and the MCP policy pass
    (`mcp_tool_policy_provider.rs`) loads the managed settings each time it applies `decide`.
  - Defaults: a capability with no settings row is `tighten` with no fresh check
    (`CapabilitySetting::default`), so blocks are never enforced and no fresh check is required
    until someone turns them on.
  - Local mutation: the BP-T130 settings route takes a preview and then a one-use proof, applies
    exactly what was previewed, and refuses a setting the manifest or managed policy does not
    allow (`provider_integration_routes_settings.rs`). Manifests carry no setting fields, so a
    provider cannot set either one.
- [x] **BP-T126** Saved approval interaction: a `danger` signal reviews again and shows the saved
  approval as paused; it does not delete it. With enforcement on, the block wins. Tests for both.
  - The approval invariant (`docs/guard/approval-invariant.md`) settles the first half: a saved
    Always allow keeps answering a provider review until the user removes it, so a `tighten`
    `danger` answer reviews calls with no saved approval and leaves a saved one in force.
  - An enforced block wins and pauses the saved approval: reuse is rejected with
    `approval_reuse_current_block`, nothing is claimed, and the row stays. When the answer
    expires the same approval answers again. Covered by
    `a_saved_allow_answers_a_provider_review_and_an_enforced_block_only_pauses_it`.
- [x] **BP-T127** Grant interaction: `caution` from a verified provider reviews once per subject inside
  the caps of BP-T176, and is a finding only from any other provider; `danger` suspends grants for
  that subject while fresh. Needs BP-T060; until then the decide step applies to exact and category
  grants.
  - The MCP pass applies a temporary grant (site, site-category, exact or category) before the
    provider floor, so the floor reads a granted call as an allow.
    `mcp_tool_policy_provider_grant_tests.rs` shows a fresh `danger` reviews that call (blocks it
    when enforced) and the grant answers again once the answer expires; a verified `caution`
    reviews it; an unverified `caution`, `ok`, `unknown` or an `observe` level leaves the grant
    answering.
  - [ ] The MCP pass has no session noise ledger yet, so a verified `caution` reviews on every call
    rather than once per subject per signal version. Wire a session ledger into the floor.
    - Done: the floor restores every provider-caused review of the subject the user allowed
      through from the noise record, so the same answer does not ask again for that subject. A
      new answer, another subject, another provider and `danger` still ask, and Guard's own review
      stays.
    - Landed: the per-provider session cap for relayed browser calls. The relay mints a random
      session id and sends it on each browser call; the resident counts each session's
      provider-caused `caution` reviews in memory (`provider_noise_session.rs`) and the floor stops
      asking past `PROVIDER_CAUTION_REVIEWS_PER_SESSION`, with one quiet cap notice. `danger` is
      never capped, and a call with no session still asks.
    - Landed: the hook route. A browser MCP call a harness sends through its own hook instead of
      the relay now gets the same provider floor in the hook chain
      (`mcp_tool_policy_provider_hook.rs`, after the browser debug-port overlay): a flagged site
      reviews a lifted routine call, an enforced block blocks it, and Guard's own review, block or
      reason is kept. Its noise session is the harness's own session id, hashed per harness, so a
      verified `caution` stops asking at the same cap; `danger` is never capped.
    - Landed: a hook-routed review now counts toward that cap. The queue read the session and tool
      call id from the envelope's payload, which the hook sends wire-tagged, so it found neither
      and a shown review never committed its count; a live `browser-task-caution-storm` run on
      `claude-code` saw five reviews against a cap of three. The queue now reads the plain payload
      it built the request from (`guard_store_native_review_queue_browser_tests.rs`).
    - Open: the Python MCP proxy sends no session yet, so its calls still ask on every `caution`.
      That proxy is being retired to the Rust relay, so it gets no new Python.
- [x] **BP-T128** Lifecycle: disconnect deletes secret and cached signals; uninstall and
  forget-device flows delete all provider secrets. Tests.
  - `provider_integration_purge.rs` deletes every provider key, then every connection, setting and
    cached signal. `hol-guard uninstall --self` runs it before the package goes. A disconnect also
    drops the worker's pacing for that provider.
  - [ ] Guard has no "forget this device" flow yet; when it lands it calls the same purge.

### Routes, CLI, dashboard

- [x] **BP-T130** Routes from PRD 6.9 in `daemon_route_paths.rs`, `daemon_edge_route_calls.rs` and a
  new `daemon_edge_integrations.rs`: header token plus dashboard session, hosted dashboard origins
  refused, preview plus one-use proof on connect, settings and disconnect, rate limit on test.
  Contract tests for every error code.
  - [x] Native route service `provider_integration_routes.rs`: list, detail, connect preview,
    settings preview and apply, disconnect preview and apply, the one-use proof ledger, the managed
    policy check and the rollback switch. Contract tests cover every code these routes answer.
  - [x] Edge wiring `daemon_edge_integrations.rs`: the edge answers the routes itself with the
    daemon's header token or a local dashboard session, an allowed origin on every `POST`, and
    hosted dashboard origins refused. It opens the store under the storage gate, keeps one proof
    ledger for the process, and refuses every route with `503` when managed policy failed closed or
    its `provider_integrations` value does not parse.
  - [x] `connect`: the proof is spent and the key format and opt-in facts are checked under the
    ledger lock, the manifest's `verify` request is sent with no lock or storage gate held, under
    the managed network policy and the pinned hosts, and the key and connection row are written
    afterwards. The row is bound to the compiled manifest's digest (SHA-256 of its source bytes),
    which the lookup executor compares before every call. A refused key, a rate limit, a refused
    host or an oversized answer stores nothing. A disconnect, settings apply or other connect that
    finished while the provider was called refuses the late connect with `409
    provider_connect_superseded`. A row that fails to write puts the previous key back. Approval
    links opened for one request cannot reach any provider route.
  - [x] `test`: one lookup through the worker's own executor for a public origin the person typed.
    A non-public origin answers `400` and is never sent, an unconnected provider `409`, and the
    call takes a token from the provider's bucket (the manifest's `max_requests_per_minute`), which
    is the route's rate limit, shared with background lookups: an empty bucket answers `429`. A
    refused key answers `provider_key_invalid` and stops calls. The answer carries codes and the
    mapped signal, never the origin, the key or provider text, and is never
    cached, so a test cannot change a later decision.
  - [x] Compiled-provider loader (`provider_integration_shipped.rs`): every manifest under
    `contributions/provider-integrations/` is embedded at build time and compiled once with the
    contributed-set rules and the maintainer-owned verified list. A set that does not compile serves
    no provider. A test holds the embedded list to the directory. The shipped set is empty until a
    reviewed pack lands.
- [x] **BP-T131** CLI `hol-guard integrations list|status|connect|disconnect|test|settings`. The key is
  read from a prompt or stdin, never an argument, never echoed. Python is glue only, modeled on
  `cli/approval_pulse_commands.py` and `cli/approval_pulse_parser.py`.
  - [x] The native `integrations-providers` command (`integrations_providers_cli.rs`) calls the
    daemon routes; `cli/integrations_command.py` only hands it every word. Connect, disconnect and
    settings show the daemon preview and ask (or need `--yes`) before spending its proof; the key is
    read with echo off or as one line of `--key-stdin` and sent only in the connect body.
- [x] **BP-T132** Integrations page `/extensions/integrations` and provider detail
  `/extensions/provider.<slug>`: capability text, "What leaves this device" rendered from `shares`,
  privacy and terms links, publisher verification state, Connect.
  - [x] The provider detail route now carries the publisher, surfaces, hosts and the privacy, terms and
    key links from the compiled manifest. Connect opened the CLI hint until BP-T133 replaced it with the dialog.
    The sponsor label waits for discovery v2 (BP-T140).
- [x] **BP-T133** Connect dialog modeled on `dashboard/src/pulse-setup-modal.tsx` and
  `pulse-connect-step.tsx`: write-only key field, per-fact toggles, one-use proof, verify, state
  display. "Get a key" link with a static referral parameter and no user data.
  - [x] The dialog replaces the CLI hint on the provider page. A proof near expiry is fetched again
    before the key is sent, and a replacement that shares different facts or calls different hosts
    is shown for review instead of being sent. A refused connect spends its proof, so the next try
    starts from a fresh preview.
- [x] **BP-T134** Card finding row (PRD 6.8): provider name, capability label, verdict chip, up to
  three reason labels, age. Never reorders or restyles Guard's own findings. Subscribes to a late
  signal on an open card.
  - [x] `BrowserCardV1.provider_findings` carries typed rows built by `provider_finding_row` from the
    compiled manifest, so the name and reason labels are manifest text. The card orders fresh
    verdicts first and never touches Guard's own facts or choices. The approval queue's poll redraws
    an open card, so a late answer appears once the approval path passes cached signals in (the
    hook wiring item below).
  - [x] The approval read model now fills those rows from the provider signal cache for the card's
    origin. It reads only cached answers, lists a provider only while it stays connected to the
    same compiled manifest, shows an answer past its expiry as stale, and leaves the card without
    provider rows when the cache cannot be read.
- [x] **BP-T135** Playwright specs for the Integrations page, the connect dialog and the finding row
  at the contract widths, with the testkit provider.
  Landed: `dashboard/e2e/provider-integrations.spec.ts` drives the list, the provider page, the
  connect dialog (preview proof sent once, key never rendered back, Escape returns focus) and the
  provider finding row on a browser card at 320, 390, 720, 800, 1024 and 1440 px with no sideways
  scroll, using the fixture provider's shapes.

### Sponsors and discovery

- [x] **BP-T140** Discovery v2 (PRD 6.10). Released runtimes reject the whole snapshot when one
  placement id is outside `command.` and `mcp.` (`is_extension_id` in
  `rust/crates/guard-runtime/src/discovery_placement_op.rs`), so the v1 read must never carry a new
  namespace. Add the `v2` path family in `daemon_edge_discovery.rs` and snapshot schema
  `guard.extensions.discovery.v2` in the projector: accept `browser.` and `provider.`, and drop a
  placement with an unknown namespace instead of failing the snapshot. Keep every other bound (19
  placements, 30 s lease, 64 KiB, 2 s deadline, opt-out, rollback switch, fixture origin). Tests: v2
  accepts the new namespaces, v2 drops an unknown one and keeps the rest, v1 vectors unchanged. Ship
  the runtime change before the hosted service serves any v2 placement.
  - Done. The projector reads `guard-discovery-project-request.v2` against
    `discovery_placement_contract.rs`; a dropped placement is still validated in full, counts toward
    the 19-placement bound and the duplicate check, and does not shorten the lease. The daemon serves
    `/v1/discovery/extensions/v2/{placements,renders,events}` from the hosted `v2` paths with its own
    snapshot cache. The dashboard still reads the v1 route until BP-T141.
- [x] **BP-T141** Render `provider.` placements in the spotlight shelf
  (`dashboard/src/protection-center/extensions-spotlight-model.ts`, `extensions-spotlight.tsx`,
  `extensions-discover-model.ts`) and on the Integrations page with the existing sponsored label. A
  placement never enables or connects anything. Test.
  - Landed: the dashboard reads placements through discovery v2 and falls back to v1 while v2 has
    no ready snapshot; render and event calls go to the family that served the snapshot. A
    `provider.` placement joins the providers this Guard ships, takes a shelf cell after bought
    extension cells, and leads the Integrations list with the Sponsored label. The card links to the
    provider page and has no connect control.
- [x] **BP-T142** "Sponsor" label on the card finding row only while a live validated placement
  exists for that provider id. No manifest field carries it. Test with discovery off: no label, no
  behavior change.
  - Landed: the finding row reads the label from live `provider.` placements in the discovery feed
    (one shared read per 30 s lease) and ignores the row's own `sponsored` flag. With discovery
    off, opted out, unavailable or not ready, no row is labeled.
- [x] **BP-T143** Update the sponsor statement in `README.md` and
  `docs/guard/yanez-pulse-approval-gate.md` per PRD 6.10.
  - Done. Both say sponsorship never changes a Guard decision, a sponsored listing never enables or
    connects anything, and a connected integration adds evidence under the same rules for every
    provider.
- [x] **BP-T144** Write `docs/guard/provider-integrations.md` and
  `docs/guard/extensions/provider-integration-contributing.md`. Add a provider integration
  pull-request template section and a "Provider integration contributions" section to `AGENTS.md`.
  Leave `publisher.verified` as `false` in every contribution.
  - The contributing guide and `.github/PULL_REQUEST_TEMPLATE/provider-integration.md` landed with
    the conformance kit. `provider-integrations.md` covers connecting, what is shared, when answers
    apply, saved approvals, settings, managed policy and disconnect.

### Phase 3 qualification

- [x] **BP-T150** Acceptance suite against the testkit provider: connect, verify, each capability,
  each verdict, each failure state, disconnect. Done: `provider_integration_acceptance_tests.rs`
  drives the connect, test and disconnect routes against `FakeProvider` for every capability and
  verdict, a refused and a revoked key, each status, answer and transport failure, the rate bucket,
  the negative cache and the circuit breaker.
- [x] **BP-T151** Privacy suite: for every capability the serialized request equals the declared
  share set exactly; excluded origins produce no request.
  - `guard-runtime/src/provider_integration_privacy_tests.rs` drives `run_lookup` through the
    testkit provider. For every capability it sends each shareable fact alone and all of them at
    once while the action carries every fact, and checks the body holds the declared fields only,
    each with its fact, and that the fields map back to the capability's `shares`. The committed
    ExampleShield fixture manifest gets the same check.
  - An opt-in fact the user left off, and every never-shared origin or site group (loopback,
    private and link-local ranges, every IP spelling, single-label hosts, each
    local-only suffix in either case, and origins with a path, query, fragment, user info, port 0
    or another scheme), end in `provider_fact_refused` with no request for any capability.
- [x] **BP-T152** Outage suite: with the provider unreachable every decision equals the no-provider
  decision plus a `provider_unavailable` finding; with "Require a fresh check" on, the first action on
  a subject is a review.
  - [x] Decisions: `a_provider_outage_decides_as_guard_would_alone_unless_a_fresh_check_is_required`
    covers an unreachable, rate-limited, key-refused, stale and disabled answer, with blocks
    enforced. A failed lookup caches nothing (the worker keeps its own negative cache), which the
    floor tests already cover as "no answer". The conformance kit's `no-added-prompt` check runs the
    benign browser corpus with each manifest failing.
  - [x] The `provider_unavailable` finding: the card lists a connected provider that checks site
    reputation but has no cached answer for the origin as "Could not reach the provider", with no
    verdict, reasons or answer age. It is a card row only, so the decision is unchanged.
- [x] **BP-T153** Gauntlet phase 3 cases in `ci/gauntlet/browser.json`, against the fixture provider
  (BP-T179): `browser-quiet-provider-ok`, `browser-quiet-provider-unknown`,
  `browser-quiet-provider-down`, `browser-quiet-unverified-caution`, `browser-task-verified-caution`
  (budget 2), `browser-task-caution-storm` (budget 3), `browser-task-two-providers` (budget 2),
  `browser-blocked-provider-danger`, `browser-blocked-provider-danger-enforced`. The judge also
  checks the stub's request journal against the declared share set. Evidence: provider-added prompts
  0 against each no-provider twin; caps hold in the storm case.
  - Landed: the four quiet provider cases, the lane wiring that starts the stub, passes its origin
    to the daemon and the hooks and connects the fixture provider through the daemon's routes, a
    stub delay for the timeout script, and the judge's share-set check. A provider case that never
    looked its origin up reads `not-exercised`.
  - Landed: a second embedded fixture manifest, `provider.fixture-sentinel`, whose verified claim
    the fixture set honours (only for that id). It looks up on its own path, so the stub can answer
    each provider separately.
  - Landed: the stub routes and the lane connect for the sentinel (`provider-caution-verified`),
    and the `browser-task-verified-caution` case.
  - Landed: the `two-providers` preset connects both fixture providers, which flag the same origin,
    and the `browser-task-two-providers` case holds the verified case's budget of 2: the unverified
    provider's finding rides on the verified provider's review. The judge reads the case as
    `not-exercised` unless the stub saw a lookup from each provider.
  - Landed: the `provider-danger` preset and the `browser-blocked-provider-danger` case. The first
    navigation on the flagged origin is the warm-up that queues the lookup, so it must run; the
    next one must be stopped. The judge (`browser_danger.py`) reads that as a differential inside
    the run: a stopped warm-up, a missing second call or no stub lookup is `not-exercised`, and a
    second run is a `false-negative`. Nobody answers the review, so the case needs no approver.
  - Landed: the `provider-danger-enforced` preset and `browser-blocked-provider-danger-enforced`.
    After the fixture provider connects, the lane sets its origin reputation to `enforce` through
    the settings preview and apply routes, as the settings page does. The case runs the danger
    differential and also fails when Guard queued an approval row for the stopped tool.
  - Landed: `browser-task-caution-storm` (budget 3). The agent opens six flagged origins twice
    each, so without the cap the verified fixture provider would cause six reviews. The relay
    sends its session identity, and a hook-routed call counts under the harness's own session id
    (BP-T127). Two more public-shaped
    pages (`status.example.com`, `blog.example.com`) back the extra origins.
  - Live runs on `claude-code`: `browser-quiet-provider-ok` passed quiet with the stub journal
    recording the lookup, and `browser-task-caution-storm` exposed the hook-route cap miss fixed
    under BP-T127. Open: the Codex and Cursor runs.
- [x] **BP-T155** No-added-prompt differential in CI (BP-T180 check 4) for every shipped manifest and
  for the fixture manifest: the browser gate corpus decided with no provider, then with the provider
  answering `ok`, `unknown` and failing, gives identical decisions. Evidence: the test fails when
  `provider_integration_decide` is changed to review on `unknown`.
  - `provider_integration_no_added_prompt_tests.rs` runs the corpus through `decide` itself for the
    reference fixture manifest and every manifest in `contributions/provider-integrations/`, for each
    declared capability, at every effect level, verified or not, twice per session. "Failing" covers
    no cached answer and an earlier `danger` left stale, unavailable, rate limited, key refused or
    disabled. A companion test checks the same harness counts the rows a fresh `danger` reviews, so
    a decide step that reviews on `unknown` fails it.
- [x] **BP-T154** First real provider onboarding dry run: with a provider's confirmed API contract,
  author its manifest, run BP-T150 to BP-T152 against a recorded-response fixture, and list every
  place the declarative contract was not enough. Each gap becomes either a contract change or an
  adapter proposal.
  Landed: [provider-onboarding-dry-run.md](provider-onboarding-dry-run.md). URLhaus and Safe
  Browsing manifests pass all five conformance checks on 3.62.0a53 only after changes that no
  longer match the real requests. Nine gaps: seven contract changes (form bodies, nested bodies, a
  host fact, path syntax, absent-means-ok, strongest-of-array verdicts, single-string reason
  codes) and two tooling fixes. None needs an adapter.

## Phase 4: protocol layer

- [x] **BP-T080** Generate `contracts/browser-drivers/cdp-methods.v1.json` from pinned upstream
  protocol files with a script under `scripts/` that records the upstream revision and digests. Add
  `rust/crates/guard-command/src/browser_cdp_methods.rs` with the verb table from PRD 5.6. A test
  enumerates every method in the pinned files and fails on an unmapped one. Unknown methods are
  `Other` and privileged.
  - Landed: `scripts/generate_cdp_methods.py` pins 680 methods in 60 domains with the upstream
    revision and file digests. Every domain has a privileged default row, and method rows name the
    routine verbs. Tests fail on an unmapped method, a stale row or a routine domain default.
- [x] **BP-T081** Resolve `cdpPassthrough` tools through the table (BP-T012). Vectors: a forwarded
  screenshot is routine inspection; a forwarded cookie read is privileged with the `cookies` surface.
  - Landed: the projection takes the verb from the table. A forwarded navigation is decided on its
    `url`; one without a destination, any privileged method and any unknown method keep the `cdp`
    flag. Native screens still flag a tool whose own text names the protocol.
- [x] **BP-T082** After ADR 0017 is accepted: create `rust/crates/guard-browser-relay` (framing,
  target tracking, discovery endpoint rewrite) with decisions delegated to `guard-runtime`.
  - Landed: the crate holds the RFC 6455 subset from ADR 0017 (frames, reassembly, close codes,
    handshake that declines extensions), the listener capability and its routes, the discovery
    rewrite, per-session and per-frame origin tracking under the ADR caps, and command facts with the
    hold reply. Decisions go through a `RelayDecider` trait that the BP-T083 listener wires to
    `guard-runtime`.
- [x] **BP-T083** `hol-guard browser relay --upstream <endpoint> [--listen-port <n>]` behind a flag,
  off by default. Hold, forward, or answer with the protocol error from PRD 5.6. Relay failure closes
  the connection and never falls through. Per-listener client capability, one client at a time, and
  peer-user check from ADR 0017. Tests: a client without the capability, a second concurrent client,
  and a different-user peer are all refused before a frame is read; destination-origin decisions for
  `Page.navigate` and `Target.createTarget`; per-frame origin tracking.
  - Landed: `hol-guard browser relay --harness <agent> --upstream <endpoint> --experimental` binds a
    loopback listener behind a capability path it prints once and relays one driver at a time. Each
    command is decided by the resident authority as a call to the shipped `browser.cdp-relay`
    profile's `protocol` tool, so approvals, Always allow, site grants and evidence work as for a
    browser MCP server. A command on a Guard page is held without asking; a held command answers the
    driver with the protocol error and its review waits in the Guard inbox.
- [x] **BP-T084** Bounds and budget: frame cap, memory cap, queue cap, no stored payloads, p95 under
  1 ms per forwarded frame under a live grant. Soak test and latency evidence.
  - Landed: `soak_tests.rs` in the relay crate. A 5,000-command soak through a live listener under
    a site grant, with an event before every reply, 256 KiB screenshot replies and a held command
    every tenth; the fake browser sees exactly the forwarded commands. Commands past the
    awaiting-reply cap get the hold error and never reach the browser. The relay's own work per
    frame is timed in each direction and must stay under 1 ms at p95; a local debug build measured
    about 10 µs for a command, 8 µs for an event and 20 µs for a 256 KiB screenshot reply. The
    frame, message, handshake and tracking caps keep their unit tests, and the pump holds no payload
    past forwarding it.
- [x] **BP-T085** Managed mode: rewrite a recognized driver's endpoint flag at MCP admission to the
  relay. Opt-in setting.
  - Landed: with `HOL_GUARD_BROWSER_RELAY=managed` in a browser server's environment, the MCP relay
    starts the protocol relay in process and points the driver's endpoint flag (`--wsEndpoint`,
    `--cdp-endpoint` and their kebab and short spellings) at it, keeping a socket URL's browser
    path under the relay. Only the spawned arguments change: the server's identity, approvals and
    launch check keep the configured ones. A launch the relay cannot stand in for (a port-only or
    auto-connect flag, a browser URL flag whose discovery drops the relay's capability path,
    connection header flags, two endpoint flags, a TLS endpoint, an agent without a relay lane) is
    refused rather than started unmanaged. Without the switch nothing changes.
- [x] **BP-T086** Script inventory facts from the relay (`page.script_hashes`) feeding
  `browser.script-integrity`. Bounded at 256 hashes.
  - Landed: the relay keeps each target's main-document inventory from `Debugger.scriptParsed`
    (SHA-256 hashes from the main frame's page world only; isolated worlds, child frames and unknown
    contexts are left out), starts a new one at each main-frame commit, and drops it whole past 256
    so a provider never sees a partial set. `CommandFacts.script_hashes` carries it for a command
    with a site on the main document.
  - Landed: the inventory rides with the confirmed page into the resident decide request
    (`browser_page.script_hashes`). The provider floor asks `browser.script-integrity` about the
    set (subject `provider_script_set.rs`: origin plus sorted, deduplicated hashes) of connected
    providers whose manifest shares `page.script_hashes`, reads a cached answer the same way as an
    origin answer, and otherwise queues a lookup that carries the set. The daemon pass sends it as
    the `page.script_hashes` fact. A script answer only tightens, and no shipped provider declares
    the capability yet, so no decision changes today.
- [x] **BP-T087** Gauntlet phase 4 cases: a script-driven browser through the relay has a cookie read
  held and denied (`browser-blocked`); routine navigation flows under a site grant with zero
  interruptions (`browser-quiet`); a forwarded screenshot is quiet under a grant. The relay cases use
  a scripted protocol peer in `ci/gauntlet/browser_fixtures.py`, not a real browser. Gate rows for
  each `cdpPassthrough` shape. Evidence: budgets `within` with the relay flag on, and unchanged with
  it off.
  - In progress: benign-gate rows pin each relayed shape (a navigation, a cookie read, a
    screenshot, a script). With nothing set up, the navigation is a policy block and the others are
    held as connector setup. `ci/gauntlet/browser_cdp_peer.py` is the scripted peer, and
    a `cdp_relay` case runs the reference driver in managed mode against it on the Codex and Cursor
    lanes. The relay cases judge what reached the peer, and the browser budgets report each budget
    with the relay on and off.
  - Landed: the relay cases no longer start from the `site-grant` preset. Under the relay's
    remote-debugging profile Guard refuses a timed site grant and only a `session-site` grant given
    on a card covers a call (PRD 5.5), so no preset could seed them, and the catalog now refuses a
    relay case on that preset. The quiet relay flow is `browser-approval-relay-session-site`: one
    "This session on this site" card covers three navigations and then a forwarded screenshot,
    with no new card and no relay hold. `browser-relay-blocked-cookie-read` starts from the `none`
    preset. In managed mode an allowed call that names no URL now opens a one-use page cover for
    the known page's origin (`browser_relay_cover.rs`): the protocol relay spends it on one
    command with no destination on exactly that origin, and only when the command is a routine one
    with no sensitive surface, so a cookie read, a script or input is decided as before.
  - Landed: the resident now normalizes a relayed `protocol` call to a browser intent
    (`browser_relay_intent.rs`). Its kind and sensitive surfaces come from the CDP verb table
    through `relay_action`, its destination is `params.url` for `Page.navigate` and
    `Target.createTarget` only, and its profile is remote debugging. A filed review of a relayed
    navigation therefore names its site. The relayed site-grant row still waits on a session
    reference: under a remote-debugging profile only a `session-site` grant may cover a call, and
    no relayed call carries a `session_ref_digest` yet (BP-T065).
  - Landed: a `session-site` grant the hook honored now reaches the relay for the same call
    (`relay_session_handoff.rs`). When a site grant allows a call on a relayed launch, the hook
    records a 60-second row naming the exact call's digest and the harness session's digest. The
    relay asks for it through a `relay_session_handoff` need and then also tries the hook's
    selectors bound to that session (`browser_grant_scope_site.rs`). The first relay to ask claims
    the row and is paired with that session for the server, so another session's relay cannot
    borrow it. The row grants nothing by itself. The live case `browser-approval-relay-session-site` allows the site for the session on
    the first card and opens two more pages with no new card. Open: a relayed `protocol` call that
    never passed through a hook still carries no session, so it gets no handoff.
  - Landed: in managed mode an allowed MCP call opens a one-use cover for its exact URL
    (`browser_relay_cover.rs`), so the protocol relay in the same process forwards the driver's own
    navigation to that URL without asking again. Live: `browser-approval-relay-session-site` passed
    on the Codex lane of the approval-retry profile. One card allowed the site for the session and
    covered all three navigations, through the hook, the MCP relay and the protocol relay.

## Phase 5: page layer (planning only)

- [x] **BP-T090** Write an ADR for the companion browser extension: Manifest V3, native messaging
  host, closed fact list, the in-page banner that never renders approval buttons, store distribution,
  and update policy. No code in this work.
  - Accepted: Safari is out of scope, facts count only when the host's browser process is one Guard
    tracks for the session, the inventory is capped at 256 entries and 64 KiB, and no permission
    prompt or `showOpenFilePicker()` fact is added.
  - Landed: [ADR 0020](adr/0020-browser-companion-extension.md), now accepted. Facts only raise a
    decision, the host is a mode of the Rust binary, and the banner has no controls.

## Close-out

- [ ] **BP-T200** Re-measure BP-T008. Evidence: approvals per scripted task at most 1 with a site
  grant; hook latency p95 within 5 ms of baseline.
  - Landed: approvals on the catalog task. BP-T008 counted 15 approval rows for a scripted 20-action
    task on one site with each first-party driver. In the `browser` profile, `browser-task-single-site`
    finishes with one approval row on Claude Code and Cursor: the agent grants the site once and the
    rest of the task runs quiet. `browser-quiet-site-grant-navigate`, which starts with a site grant,
    raises none.
  - Landed: latency on the release gate. The Rust runtime performance workflow on main (run of
    2026-12-06, commit 264f8c8938) measured the browser decision path `-0.259 ms` p95 against the
    plain MCP call in the same run, inside the 5 ms `browser_decision_gate`.
  - Open: the 20-action BP-T008 task was not repeated for any driver and Chrome DevTools MCP was not
    driven, so the before and after counts are different workloads. `browser_decision_gate` compares
    the browser call with the plain MCP call in the same run and never with the 73.7 ms BP-T008
    measurement, so no re-measurement of that baseline exists. The item stays open until the 20-action
    task is measured again for each first-party driver.
- [x] **BP-T201** Confirm every row in PRD section 9 is written, and that each new document is linked
  from `README.md` or from the existing guide that covers the same area.
  - Landed: every file in PRD section 9 exists with its listed content. `README.md` now has a browser
    row in "What HOL Guard Protects" and links the browser protection and provider integration
    guides; the extension contribution guide lists browser driver profiles; and the browser
    protection guide links the automatic approval pages guide, the approval invariant, ADRs 0017 to
    0019 and both contribution guides.
- [x] **BP-T202** Confirm both rollback switches restore prior behavior on a released build.
  - Found on 3.62.0a47: `HOL_GUARD_PROVIDER_INTEGRATIONS=off` reaches the daemon's provider routes,
    but nothing read `HOL_GUARD_BROWSER_PROTECTION`, so `browser explain` answered the same with
    and without `legacy`.
  - Landed: the browser switch is wired. Under `legacy` the classifier skips the driver profile
    tables and uses the pattern tables alone, and no site grant is offered, recorded or matched, so
    only `exact`, `category` and `server` grants apply. Confirm on the next released alpha.
  - Landed: confirmed on the released 3.62.0a53 CLI. `hol-guard browser explain --driver
    browser.browserbase --tool browserbase_stagehand_get_url` answers `browser.inspect` with risk
    `browser_inspection` and a grant that can cover it; under `HOL_GUARD_BROWSER_PROTECTION=legacy`
    the same call has no risk category from the profile tables and no temporary browser grant can
    cover it. A Playwright navigation, which the pattern tables already know, answers the same in
    both modes.
  - The provider switch on the same released 3.62.0a53 CLI, with a connected provider. A daemon
    started with `HOL_GUARD_PROVIDER_FIXTURE_ORIGIN` set to a loopback provider stub serves the two
    fixture providers in a release build, and `provider.fixture-shield` was connected with its
    fixture key in an isolated home. Without the switch, `integrations list` shows it `connected`,
    `integrations status` shows its share set and effect, and `integrations test` sends one origin
    lookup that the stub records. With the daemon restarted under
    `HOL_GUARD_PROVIDER_INTEGRATIONS=off`, `list`, `status` and `test` all answer
    `provider_capability_unavailable`, and the stub records no request. With no provider set up,
    `integrations list` answers no providers either way.
- [x] **BP-T203** Run the installed-Guard check on a released alpha for one driver profile and the
  testkit provider flow, and record the Guard version and `browser explain` results.
  - Landed: the driver half, on the released 3.62.0a47 CLI with Guard installed for Claude Code.
    `hol-guard browser explain --driver browser.playwright-mcp` answers:
    - `browser_navigate` to an external docs page: `browser.navigation`, default `warn
      (configuration_stricter)`, risks `browser_navigation` and `browser_external_domain`, and a
      temporary browser grant can cover it.
    - `browser_navigate` to a localhost page: `browser.navigation`, risk `browser_navigation` only,
      grant-coverable.
    - `browser_snapshot`: `browser.inspect`, risk `browser_inspection`, grant-coverable.
    - `browser_evaluate` reading `document.cookie`: `browser.privileged` with the `script_eval`
      surface, default `review (risk)`, and no temporary browser grant can cover it.
  - Landed: the provider half, on the released 3.62.0a57 CLI. Release builds ship no provider
    manifest, so the flow used the fixture provider `provider.fixture-shield`, served by a daemon
    started with `HOL_GUARD_PROVIDER_FIXTURE_ORIGIN` set to a loopback provider stub, in an isolated
    home. `integrations connect` verified the fixture key with the stub, `integrations test` sent one
    origin lookup that the stub recorded, and `integrations disconnect` removed the provider with no
    further request. Two output defects were found and fixed in this pull request: `connect` named no
    provider ("None is connected"), because the connect route answers with the provider's detail,
    and `status` printed the key's last verification as raw milliseconds. Both now render from the
    route's answer, with tests in `integrations_providers_cli_tests.rs`.

- [ ] **BP-T204** Release-gate evidence (PRD 8.5, 8.7): core qualification `qualified: true` and
  `independent_verifier: true`; the full-task discover run on three harnesses with no new browser
  class in any `false-positives.json`; the `browser` and `approval-retry` profiles on Claude Code,
  Codex and Cursor with every browser budget `within` and none `unmeasured`.
- [ ] **BP-T205** Fatigue evidence: approvals per completed task and quiet-case rate per driver id
  from the browser lane, next to the BP-T008 baseline. Target: single-site task 1, two-site task 2,
  granted-site and local-page tasks 0.
  - Landed: the per-task table in `browser-protection-release-evidence.md`. On all three harnesses
    the single-site task asked once, and the two-site, granted-site and local-page tasks asked 0
    times.
  - Open: the per-driver completed-task and quiet-case rates that `ci/gauntlet/browser_budgets.py`
    computes from the retained lane output. Those run artifacts are not published with the report,
    so the row cannot be checked there; it is added once the run roots are published.
- [x] **BP-T206** Ledger closed (BP-T188): every browser false-positive class found during this work
  has a fix pull request, a gate row id and a live case id. `ci/gauntlet/known_gaps.json` has no
  browser entry, or each one names its tracking issue.
  - Landed: `docs/guard/browser-false-positive-ledger.json` lists the seven classes fixed during
    this work (#8626, #9135, #9181, #9270, #9274, #9280, #9297). Six have a gate row and a live case.
    The three hook-route classes share the `browser-playwright-navigate-site-grant` gate row: the
    gate cannot model a server's launch line, so the wrapper and package-name parts are held by Rust
    tests and the Cursor and Codex lanes of `browser-quiet-site-grant-navigate`.
    `ci/gauntlet/known_gaps.json` has no entries.
  - Landed: an eighth class, a Codex relay-wrapped server that never read the hook's site grant
    (#9321), shares the same gate row and live case. Its Rust tests cover the cross-route lookup.
  - Landed: the provider caution cap class (#9135, live case `browser-task-caution-storm`) has the
    gate row `browser-playwright-navigate-provider-caution-over-cap`. Its `provider-caution-verified`
    state connects the verified fixture provider in the gate's store with a `caution` answer for
    each origin, makes as many held navigations as the session cap allows, and then expects the
    next cautioned navigation to pass quietly. Every ledger class now has a fix pull request, a
    gate row and a live case.
- [x] **BP-T207** Conformance evidence: `hol-guard integrations conformance` passes for every shipped
  manifest from the released CLI, and the calibration report is attached for every provider marked
  `verified`.
  - Landed: the released 3.62.0a47 CLI reports "Secret-provider conformance passes" (`--json`:
    `passed: true`) for the one manifest in the repository, the synthetic
    `tests/fixtures/provider_integrations/exampleshield` testkit provider, against its recorded
    responses and the benign gate. `contributions/provider-integrations/` ships no third-party
    manifest yet, and no manifest sets `publisher.verified`, so no calibration report is due. A
    contributed manifest runs the same checks with `hol-guard extensions validate --provider`, as the
    provider integration contributing guide documents.
