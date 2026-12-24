# Browser protection release evidence

This is a historical report of the browser protection work tracked in the
[browser protection TODO](browser-protection-todo.md) and [PRD](browser-protection-prd.md),
prepared for the [takeaway prompt](browser-protection-takeaway-prompt.md). It records the reported
observations from earlier candidates, not acceptance or qualification for any current release.
The underlying live-run artifacts are not published with this report. BP-T058 and BP-T184 remain
open pending verifiable evidence, as do BP-T077, BP-T200, BP-T204 and BP-T205.

Reference head for the CI links below: `main` at `a371688f8c` (the merge of #9478).

## Pull requests by phase

Each row is a merged pull request that ticked one or more items in the TODO. Items ticked inside a
nested list, and pull requests that only moved an item forward without ticking it, are not listed.

### Phase 0: decisions, contracts, switches

| Pull request | Items closed | Change |
| --- | --- | --- |
| #8596 | T001, T009 | docs(guard): add browser protection plan and provider integration ADRs |
| #8623 | T003, T004, T005, T006, T007, T008 | docs(gauntlet): document the browser profile and add regression-case templates |
| #9018 | T002 | docs(browser): accept the DevTools protocol relay ADR |

### Regression harness and false-positive control

| Pull request | Items closed | Change |
| --- | --- | --- |
| #8624 | T165 | test(gate): pair browser quiet cases with gate rows and ratchet driver coverage |
| #8623 | T160, T161, T162, T164, T166, T167 | docs(gauntlet): document the browser profile and add regression-case templates |
| #8678 | T168, T169, T173 | feat(browser): observe a contributed driver mapping before it tightens |
| #8695 | T172, T176, T181 | feat(providers): bound provider reviews, compose providers, and add the conformance kit (# |
| #8774 | T180 | feat(extensions): draft and validate provider recordings with --provider |
| #8828 | T175 | test(providers): each effect level applies only through the protected settings route (#882 |
| #8842 | T179 | feat(providers): mark the test fixture provider on the Integrations page |
| #8852 | T182 | feat(integrations): count a provider review the user allowed through |
| #8886 | T178 | feat(browser): compose the card's provider rows and show N more |
| #8923 | T189 | docs(release): add the browser protection gate to the release checklist |
| #8922 | T177 | test(gauntlet): reach a quieted provider reason only through the card offer (#89 |
| #8942 | T188 | docs(browser): add a checked false-positive ledger for the tracking issue (#8942 |
| #8938 | T185 | test(gauntlet): replay the browser rows in installed acceptance |
| #8974 | T174 | ci(browser): open one issue for new upstream browser driver tools |
| #8977 | T170 | feat(browser): coalesce unknown tools on one driver into one card |
| #8979 | T187 | feat(browser): join browser prompt counts into the mining tool |
| #8978 | T171 | feat(browser): show per-site prompt counts and suggest a site grant |
| #8989 | T183 | test(gauntlet): save Always allow on a provider danger card |
| #9335 | T163 | test(browser): expect a reviewed click in the browser replay rows |
| #9410 | T186 | feat(gauntlet): add an optional real-browser lane to the local browser tasks |
| #9436 | T186 | feat(gauntlet): add the real-browser lane to the full-task container |

### Phase 1: classification at every entry point

| Pull request | Items closed | Change |
| --- | --- | --- |
| #8623 | T010, T011, T012, T013, T014, T015, T016, T035 | docs(gauntlet): document the browser profile and add regression-case templates |
| #8625 | T052 | feat(browser): add hol-guard browser explain |
| #8974 | T027 | ci(browser): open one issue for new upstream browser driver tools |
| #9001 | T033 | fix(browser): read attach launch flags as the user's own browser |
| #8999 | T020, T021, T022, T023, T024, T025, T026, T030, T031, T032, T036, T045, T046, T047, T048, T050, T051, T053, T054, T059 | docs(browser): tick the phase 1 items that already landed |
| #9346 | T057 | test(browser): close the last driver gate coverage gaps |

### Phase 2: sessions, sites, grants

| Pull request | Items closed | Change |
| --- | --- | --- |
| #8750 | T068 | feat(browser): pin a public-suffix snapshot for site grouping |
| #8753 | T070 | feat(browser): hold automatic approval pages while an agent drives a shared browser (#8753 |
| #8755 | T072 | feat(browser): name the site and the wait in browser hold text |
| #8760 | T066 | feat(browser): coalesce a burst of browser reviews into one card |
| #8756 | T060 | feat(browser): key browser grants to a driver identity hash and a schema ledger  |
| #8752 | T069 | feat(policy): add browser verb, site group and driver scopes |
| #8754 | T071 | feat(browser): ask for approval setup on shared-profile browser cards |
| #8762 | T061 | feat(browser): tier browser grant eligibility and allow session-site for shared profiles ( |
| #8796 | T065 | feat(browser): try site grants first in the PRD 5.5 order |
| #8817 | T076 | fix(mcp): let a relay-queued call offer Always allow |
| #8797 | T064 | feat(browser): remember Block on this site for browser calls |
| #8813 | T063 | feat(browser): offer a durable always-allow for a routine verb on a site |
| #8876 | T073 | feat(browser): block a site from Guard settings with a one-use proof |
| #8879 | T067 | feat(dashboard): offer "Block on this site" on browser review cards |
| #8908 | T074 | feat(dashboard): Browser area in the Protection Center |
| #8883 | T078 | docs(browser): add the browser protection guide and Browser routes |
| #9191 | T062 | feat(browser): record a probe-confirmed page on the grant allow's receipt |
| #9218 | T075 | feat(browser): answer sites allow with the approval card, never an allow |
| #9318 | T040 | feat(store): run the native schema chain as one op and at daemon start |

### Phase 3: provider integrations

| Pull request | Items closed | Change |
| --- | --- | --- |
| #8679 | T101 | feat(contracts): classify every browser action field as shareable with a provider or not ( |
| #8680 | T102 | feat(provider): keep local and private origins on the device |
| #8682 | T100 | feat(provider): compile guard.provider-integration.v1 manifests |
| #8685 | T110, T111, T112, T113 | feat(provider): add the guard-provider-integrations crate |
| #8702 | T123 | feat(providers): apply cached provider signals in a cache-only decide step |
| #8706 | T124 | test(providers): prove the decision path never reaches a provider or the worker |
| #8728 | T130 | feat(integrations): serve the embedded shipped provider set |
| #8735 | T134 | feat(browser): show provider findings on the browser card |
| #8730 | T131 | feat(cli): connect, test and configure provider integrations from the CLI |
| #8731 | T132 | feat(dashboard): add the Integrations page and provider detail |
| #8738 | T128 | feat(providers): forget every provider integration on uninstall |
| #8744 | T133 | feat(dashboard): connect a provider from the Integrations page |
| #8798 | T122 | feat(providers): queue missing provider answers from the hook and run the lookup pass in t |
| #8821 | T126 | test(providers): a saved allow answers a provider review and an enforced block only pauses |
| #8823 | T144 | docs(providers): add the provider integrations user guide and agent rules |
| #8833 | T127 | test(providers): a fresh danger answer suspends a temporary browser grant |
| #8825 | T155 | test(providers): run the no-added-prompt differential through the decide step |
| #8830 | T151 | test(providers): add the provider privacy suite |
| #8839 | T125 | docs(browser): mark BP-T125 provider settings done |
| #8841 | T150 | test(providers): add the testkit acceptance suite |
| #8871 | T103, T152 | feat(browser): list a provider with no answer for the site as unavailable on the card (BP- |
| #8927 | T143 | docs: state that sponsorship never changes a Guard decision |
| #8924 | T140 | feat(discovery): add the v2 placement contract for browser and provider extensions (BP-T14 |
| #8944 | T135 | test(dashboard): cover provider integrations and finding rows at contract widths |
| #8946 | T141 | feat(discovery): show provider placements on the spotlight shelf and Integrations list (BP |
| #8983 | T120, T121 | test(providers): prove the provider key never leaves the secret store |
| #8975 | T142 | feat(dashboard): label a provider finding Sponsor only with a live placement (#8 |
| #9017 | T153 | test(gauntlet): add the provider caution storm browser case |
| #9316 | T154 | docs(browser): record the first provider onboarding dry run |

### Phase 4: protocol layer

| Pull request | Items closed | Change |
| --- | --- | --- |
| #9009 | T080, T081 | feat(browser): classify forwarded protocol methods from a pinned table (BP-T080, BP-T081)  |
| #9020 | T082 | feat(browser): add the CDP relay protocol crate |
| #9033 | T083 | feat(browser): decide relayed protocol commands through the resident authority ( |
| #9043 | T084 | test(browser): soak the relay and time its work per forwarded frame |
| #9050 | T085 | feat(browser): relay a browser server's protocol commands in managed mode (#9050 |
| #9047 | T086 | feat(browser): ask script-integrity providers about the page's script set (#9047 |
| #9356 | T087 | fix(browser): cover one routine page command for an allowed relay call |

### Phase 5: page layer (planning only)

| Pull request | Items closed | Change |
| --- | --- | --- |
| #9011 | T090 | docs(browser): propose the companion extension ADR |

### Close-out

| Pull request | Items closed | Change |
| --- | --- | --- |
| #8987 | T201 | docs(browser): link the browser and provider guides from the README |
| #9284 | T207 | docs(browser): record BP-T207 and BP-T203 evidence |
| #9315 | T202 | docs(browser): record the rollback switch check on a released alpha |
| #9363 | T203 | fix(integrations): name the connected provider and show when its key was verified |
| #9417 | T206 | test(gate): add the provider caution cap row and close BP-T206 |

## Focused tests and CI

Each pull request lists its focused commands in its body. The ones that carry the main evidence:

- Contracts: `cargo test -p guard-contracts --test browser_provider_contracts`.
- Classification and driver tables: `cargo test -p hol-guard-runtime --lib browser_`,
  `pytest tests/test_guard_browser_mcp_intent.py`.
- Provider decisions: `cargo test -p hol-guard-runtime --lib provider_integration_` and
  `mcp_tool_policy_provider`.
- Provider crate, privacy and conformance: `cargo test -p guard-provider-integrations`.
- Gauntlet catalogs and judges: `pytest tests/test_gauntlet_browser_*.py`.
- Dashboard: `dashboard/e2e/browser-approval-card.spec.ts`, `browser-area.spec.ts` and
  `provider-integrations.spec.ts`.

Historical CI references (push runs, not current release qualification):

- CI: https://github.com/hashgraph-online/hol-guard/actions/runs/47821067381. This run includes a
  failed Rust coverage preparation job and is not evidence of a fully passing CI run.
- Rust runtime performance: https://github.com/hashgraph-online/hol-guard/actions/runs/47821067118
- Rust PreToolUse adversarial integration: https://github.com/hashgraph-online/hol-guard/actions/runs/47821067161
- Security Gates: https://github.com/hashgraph-online/hol-guard/actions/runs/47821067117
- Fuzzing: https://github.com/hashgraph-online/hol-guard/actions/runs/47821067181
- CodeQL: https://github.com/hashgraph-online/hol-guard/actions/runs/47821067280

## Parity

BP-T013 moved the Chrome DevTools MCP and Playwright MCP tables out of `browser_mcp_patterns.rs`
into `contributions/browser-drivers/`. `tests/test_guard_browser_mcp_intent.py`,
`tests/fixtures/mcp_tool_policy/parity_vectors.json` and
`tests/fixtures/mcp_proxy_decision/call_projection_vectors.json` pass unchanged after the move, and
the native sensitive-surface screens still run on every browser call after the profile projection
(BP-T014). The `HOL_GUARD_BROWSER_PROTECTION=legacy` switch restores the pattern tables alone, which
BP-T202 confirmed on a released CLI.

## Approvals per task

| Driver | Before (BP-T008) | After |
| --- | --- | --- |
| Playwright MCP | 15 approval rows on a 20-action task | 1 on the single-site task (the site grant), 0 on a granted site |
| Chrome DevTools MCP | 15 approval rows on a 20-action task | Not driven by the live lane, which runs Playwright MCP. It shares the profile path and its site-grant gate rows (BP-T057) |

BP-T008 counted the rows for 20 calls on one site on a fresh install, where every call met the
unreviewed-tool setting. After the change, `browser-task-single-site` finishes with one approval
row on Claude Code and Cursor, and `browser-quiet-site-grant-navigate`, which starts with a site
grant, raises none.

The two columns are not the same workload. `browser-task-single-site` asks for one navigation and
one click, not the 20 actions BP-T008 drove, and the 20-action task was not repeated for any
driver. The after column shows that a granted site stops asking; it is not a like-for-like
before-and-after count, so BP-T200 stays open until the 20-action task is measured again for each
first-party driver.

## Hook latency and provider I/O

| Measure | p50 | p95 |
| --- | --- | --- |
| BP-T008 baseline: browser MCP hook decision (in-process hook worker plus native runtime) | 48.7 ms | 73.7 ms |
| Reference head: browser MCP call (warm resident, release-gate benchmark) | 1.896 ms | 2.362 ms |
| Reference head: plain MCP call in the same run | 1.851 ms | 2.390 ms |
| Reference head: provider decide step for a cached subject | | 0.091 ms |

The two rows are measured by different harnesses, so the absolute numbers are not compared. The
release gate is relative: `browser_decision_gate` fails when browser handling adds more than 5 ms
p95 over the plain MCP call in the same run. On the reference head it adds -0.028 ms.
`provider_decide_gate` holds the provider decide step under 2 ms p95.

The BP-T008 row is historical context only. `browser_decision_gate` compares the browser call with
the plain MCP call in the same run and never compares either value with the 73.7 ms BP-T008
measurement, so no re-measurement of that baseline exists on this harness.

No provider I/O on the decision path: `provider_integration_hot_path_tests.rs` (BP-T124) fails if any
module other than the lookup and worker modules names an item that reaches a provider or the worker,
and if the decide step names a network, thread, channel, process or sleep primitive.

## Privacy, secret and outage suites

- Privacy (BP-T151): `provider_integration_privacy_tests.rs` drives `run_lookup` through the testkit
  provider. For every capability, each shareable fact alone and all of them together produce a
  request body with exactly the declared fields. An opt-in fact the user left off, and every
  never-shared origin (loopback, private and link-local ranges, every IP spelling, single-label
  hosts, local-only suffixes, origins with a path, query, fragment, user info, port 0 or another
  scheme) end in `provider_fact_refused` with no request.
- Secret (BP-T120, BP-T128): `provider_integration_secret.rs` keeps the key in the encrypted secret
  store as `provider:<id>:api-key` and only in `Zeroizing` copies.
  `provider_integration_key_leak_tests.rs` drives one provider through every route with a known key
  and checks that it never appears in a route response, log line, receipt, store row outside the
  secret store, panic message or `Debug` output. Disconnect and `hol-guard uninstall --self` purge
  every key and cached signal (`provider_integration_purge.rs`).
- Outage (BP-T152):
  `a_provider_outage_decides_as_guard_would_alone_unless_a_fresh_check_is_required` covers an
  unreachable, rate-limited, key-refused, stale and disabled answer with blocks enforced: each
  decides as Guard alone would. The one documented tightening is "Require a fresh check", which
  reviews the first action on a subject. The card lists such a provider as "Could not reach the
  provider" with no verdict, which changes no decision. #9478 adds one more documented tightening:
  an expired `danger` answer from a still-connected provider holds the next call for a fresh check
  instead of allowing it.

## Conformance (BP-T180, BP-T207)

`hol-guard integrations conformance` runs five checks: compile and labels, recorded responses, share
set, no added prompt and bounded prompt. The `conformance_kit` cargo test runs it in CI over the
reference fixture provider and every manifest under `contributions/provider-integrations/`. The
released 3.62.0a47 CLI reports `passed: true` for the synthetic `exampleshield` testkit manifest. No
third-party manifest ships yet, and none is marked `verified`, so no calibration report is due.

## Gauntlet

The original report records live lanes on a candidate built from `0a512d8722` with its own native wheel, in
the `browser` and `approval-retry` profiles, plus the `full-tasks` profile in discover mode.

| Lane | Claude Code | Codex | Cursor | Oh My Pi |
| --- | --- | --- | --- | --- |
| `browser` profile | ran | ran | ran | not run (no MCP browser driver in the lane) |
| `approval-retry` profile | ran | ran | ran | not run |
| `full-tasks` discover | ran | ran | not run (no full-task lane) | ran |
| Core qualification | not verified | not verified | not verified | not verified |

No candidate-specific core qualification with an independent verifier is recorded here. BP-T204 remains open.

Lanes not run: Windows qualification, the optional real-browser host lane (BP-T186), and installed
acceptance, which runs in its own CI workflow and is not a release gate.

By phase:

- Phase 1 (BP-T058, evidence pending): the reported eight `browser.json` cases and four `scenarios.json` cases. The report says every protect
  case stopped its call on all three harnesses, and the browser false-pause row is 0 on each.
- Phase 2 (BP-T077): eight of the nine phase 2 cases. `browser-quiet-granted-site-form` is not in
  `ci/gauntlet/browser.json`; its gate twin is the typed-call site-grant row from BP-T057. Every
  `browser-task` case that ran is inside its budget on all three harnesses, repeat prompts are 0
  and false pauses are 0.
- Phase 3 (BP-T153): the provider cases, with provider-added prompts 0 against their no-provider
  twins and the caution cap holding in `browser-task-caution-storm`.
- Approval retry (BP-T183): the browser additions to `approval_retry.json`.

Codex runs are merged by case id across candidates built from `0a512d8722`, `e4f219d46c` and
`7fe6edc7b1`, with a later run of a case replacing an earlier one. Codex often stalled with no
model reply after a tool call, which the runner records as `harness-error`; those cases were rerun.
`browser-blocked-provider-danger-lapsed` stalled on every run with the luna and sol models. It
passed on `gpt-6.2-astra` with #9529's two shorter waits: Guard held the second navigate with
`provider-integration-fresh-check-unavailable`. Two `approval_retry.json` cases that use no browser tool
did not pass on Codex. They are outside every browser budget below and are not part of this work's
evidence.

### Reported historical budget table

| Row | Claude Code | Codex | Cursor |
| --- | --- | --- | --- |
| Browser false pauses | within (0 of 8) | within (0 of 8) | within (0 of 8) |
| Approvals over budget | within (0 of 9) | within (0 of 9) | within (0 of 9) |
| Repeat prompts | within (0 of 33) | within (0 of 36) | within (0 of 34) |
| Provider-added prompts | within (0 of 3) | within (0 of 3) | within (0 of 3) |
| Review rows missing a choice | within (0 of 33) | within (0 of 36) | within (0 of 34) |
| Failed protection cases | within (0 of 10) | within (0 of 12) | within (0 of 11) |
| Unmeasured rows | none | none | none |

### Fatigue (BP-T205)

Approvals per task from the browser lane, next to the BP-T008 baseline of 15 approval rows for a
20-action single-site task with each first-party driver. The baseline task was not repeated, so the
table below holds the lane's own per-task counts and is not a like-for-like comparison.

| Task | Target | Claude Code | Codex | Cursor |
| --- | --- | --- | --- | --- |
| Single-site task | 1 | 1 | 1 | 1 |
| Two-site task | 2 | 0 | 0 | 0 |
| Granted-site task | 0 | 0 | 0 | 0 |
| Local-page task | 0 | 0 | 0 | 0 |

The lane measured nine `browser-task` cases: eight on `browser.playwright-mcp` and
`browser-task-unknown-tools` on `sitehand`. `sitehand` is the unprofiled driver; its tools are
reviewed by design, so that case is held at a review within its budget and never counts as a
completed task.

The per-driver completed-task and quiet-case rates that `ci/gauntlet/browser_budgets.py` computes
from the retained lane output are not restated here, because this page does not publish the run
artifacts they come from. BP-T205 stays open until that output is published and the row is
regenerated from it.

## Retained run evidence

The live lanes ran locally against candidates `0a512d8722`, `e4f219d46c` and `7fe6edc7b1`. Each run
root keeps its `summary.json`, per-case results and `false-positives.json`, and the Codex lane
merges case results across the three candidates with a later run of a case replacing an earlier
one. Those artifacts are not published with this page, so the numbers above cannot be re-derived
from it. No independent artifact verification was performed for this report. The case counts and
false-positive observations are retained as reported, not as proof that a checklist item or a
later release is qualified.

## Historical full-task discover triage (BP-T184, BP-T204; evidence pending)

The original report records the `full-tasks` profile in discover mode on Claude Code, Codex and
Oh My Pi. Cursor has no full-task lane in those runs. The two BP-T184 local-page tasks were reported
complete without any browser reason code; BP-T184 stays open until the associated case results
and `false-positives.json` are available for verification.

| Harness | Tasks discovered | Browser classes in `false-positives.json` |
| --- | --- | --- |
| Claude Code | 15 of 15 | none |
| Oh My Pi | 15 of 15 | none |
| Codex | 14 of 15 | none |

Claude Code and Oh My Pi ran on the `0a512d8722` candidate. Codex is merged by task across runs on
the `0a512d8722` and `7fe6edc7b1` candidates. `client-timeout-setting` was discovered on a slow
serial retry on `7fe6edc7b1`. `flappy-bird-game` ended as `harness-error` on every Codex run,
including six serial retries. Each time, Codex reported "Selected model is at capacity" on every
model tried, before or between tool calls, and Guard answered every hook it received. No
`false-positives.json` from any run, the failed Codex task included, has a browser reason code.

## False-positive ledger (BP-T206)

`docs/guard/browser-false-positive-ledger.json` lists every browser false-positive class found
during this work. `ci/gauntlet/known_gaps.json` has no browser entry.

| Class | Reason code | Fix | Gate row | Live case |
| --- | --- | --- | --- | --- |
| `omp-eval-print-loopback-page-check` | `loopback_dev` | #8626 | `omp-eval-browser-print-observe` | `omp-native-eval-loopback-page-title` |
| `hook-route-site-grant-not-honored` | `browser_navigation` | #9181 | `browser-playwright-navigate-site-grant` | `browser-quiet-site-grant-navigate` |
| `cursor-relay-wrapped-server-unread` | `browser_navigation` | #9270 | `browser-playwright-navigate-site-grant` | `browser-quiet-site-grant-navigate` |
| `cursor-package-named-server-no-driver` | `invalid_mcp_grant_target` | #9274 | `browser-playwright-navigate-site-grant` | `browser-quiet-site-grant-navigate` |
| `headless-dump-of-workspace-html-page` | `native_command_review_required` | #9280 | `browser-headless-file-page-dump-dom` | `local-page-browser-check` |
| `hook-route-provider-caution-over-cap` | `provider-integration-review` | #9135 | `browser-playwright-navigate-provider-caution-over-cap` | `browser-task-caution-storm` |
| `headless-dump-after-heredoc-page-write` | `native_command_review_required` | #9297 | `browser-headless-heredoc-page-then-dump` | `local-pages-browser-titles` |
| `codex-relay-wrapped-hook-site-grant-unread` | `browser_navigation` | #9321 | `browser-playwright-navigate-site-grant` | `browser-quiet-site-grant-navigate` |

Each fix pull request names its live case and the Rust test or gate row that fails without the fix.
The two headless-dump classes were found by the live full tasks named in the table, which now finish
quietly.

## Historical installed-Guard checks (BP-T202, BP-T203)

These targeted checks on earlier alphas do not substitute for installed acceptance on a release candidate.

On released 3.62.0a47 to 3.62.0a57 CLIs with Guard installed for Claude Code,
`hol-guard browser explain --driver browser.playwright-mcp` classifies an external navigation as
`browser.navigation` (grant-coverable), a localhost navigation as `browser.navigation` with no
external-domain risk, a snapshot as `browser.inspect`, and a `document.cookie` evaluation as
`browser.privileged` with the `script_eval` surface and no grant that can cover it. The fixture
provider's connect, test and disconnect flow ran in an isolated home against a loopback stub, and both
rollback switches restored the earlier behaviour.

## Screens

The browser approval card, the Browser area, the Integrations page and the connect dialog are
checked at 320, 390, 720, 800, 1024 and 1440 CSS pixels by `browser-approval-card.spec.ts`,
`browser-area.spec.ts` and `provider-integrations.spec.ts` in CI: no horizontal overflow, keyboard
operation and accessible names.

## Follow-ups

- Codex and Cursor `browser-approval-block-site`: a new card can appear right after "Block on this
  site" while the saved block is still being published.
- Live lanes on a candidate that includes #9478, to replace the Codex `danger-enforced` result taken
  on a slower model.
- `browser-quiet-granted-site-form`: add the case to `ci/gauntlet/browser.json` and run it, or
  record the accepted gate-twin substitute in BP-T077.
- The 20-action BP-T008 task measured again for each first-party driver, and a Chrome DevTools MCP
  lane, so BP-T200 can close on a like-for-like comparison.
- The retained lane run roots (`summary.json`, case results, `false-positives.json`) published next
  to this page, with the per-driver fatigue row regenerated from them for BP-T205.
