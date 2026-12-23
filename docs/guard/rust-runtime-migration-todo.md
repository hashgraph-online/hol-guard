# HOL Guard Rust runtime migration TODO

Status: foundation complete. The canonical hardening and rollout backlog is `docs/guard/rust-runtime-hardening-todo.md`.

## Hook migration completion

Use one PR for the remaining worker, CLI, control-plane and evidence changes, including their tests and Python deletions. Run focused checks locally between commits. Push the combined changes together, then record the source inventory, packaged upgrade results and hosted checks against the same commit.

- [x] Consolidate delivery in [PR #10731](https://github.com/hashgraph-online/hol-guard/pull/10731). At `fb456cc010`, 528 installed checks passed with each of the current and earlier runtimes. All 1,293 packaged modules matched source. All 27 probes reached the resident and eight daemon fault scenarios passed. Ordered evidence survived restart and library replacement.
- [ ] Rebuild after the contract split and Python query removal. Verify both packaged plans against Rust, exercise dashboard queueing with a bound command receipt and confirm the isolated dashboard resident retires before cleanup.

- [x] Confirm shutdown behavior at `3f1a765f01`. Ignored SIGTERM preserved intake and ordinary retirement refused new connections. The installed macOS probe verified a requested stop and six native requests. Two activities survived the first shutdown and three survived the second, in order. All eight daemon fault scenarios passed.

- [x] Verify cold replacement under the earlier daemon at `3f1a765f01`. The earlier daemon started the current evidence relay. Both verdicts remained `output_scan_allow` across library replacement and two distinct activities persisted within the original deadline. Each resident passed 323 installed checks.

- [x] Compare the installed package at `3f1a765f01` to its source. All 1,294 modules matched and 27 of 27 probes used the resident. The broad inventory includes 104 Python files with 852 functions, including test helpers and transport. Review those files before claiming removal of all Python hook logic.

- [x] Recheck the installed shutdown probe after the Rust daemon drains pending submissions. At `99e02fc4bd`, the final tool after restart remained unconfirmed on macOS despite 271 passing checks with each resident. At `f85466bf45`, four consecutive installed runs each used six native requests, confirmed two activities at shutdown and three after restart, and preserved linked evidence. The probe waits for worker initialization before sampling routes. It never polls for evidence before shutdown.

[PR #10707](https://github.com/hashgraph-online/hol-guard/pull/10707) merged at `44a8e2163f` after 241 successful checks and 40 skips. Its installed evidence covers delivery and restart. Repeat those tests after removing the remaining Python paths.

- [ ] Recheck the combined package after review fixes. Cover long workspace receipts, cold Windows directories, older Watch responses after review expiry, prompt and tool failure messages, evidence ordering after reply, descriptor cancellation and bounded ACK retirement with and without a consumer. Saturate the delivery queue and verify that the affected hook reply is refused without releasing its settled verdict, already admitted frames retain order, and unrelated replies proceed without waiting. The queue remains process-local; an admitted frame is not a durable receipt. Post-tool evidence can still be lost on refusal or process death. Durable admission and restart recovery remain open. Keep earlier results as historical evidence until this passes.

- Validate all remaining changes on one branch and run the required hosted checks on the combined candidate. Keep remediation on that same branch through review and merge. Rebuild generated coverage from the combined catalog and run `tests/test_gauntlet_threat_tags.py` before each push that changes the catalog or its coverage table.
- [x] At `82fc5eee60`, 404 installed checks and 146 checks with the earlier resident passed, including package blocks without another lookup or settlement. Rust tests compare the packaged denials to the native response.
- [x] At `273dc388d2`, both workspace drivers checked receipts before confirming readiness. The installed wheel matched all 1,294 source modules. All 27 routes used the resident and activities survived a library restart. The installed suite passed 166 cases initially and all six remaining cases on focused reruns. The earlier runtime passed 111 checks with two skipped.
- [x] At `e75d229ebe`, the installed wheel passed 184 tests and the previous resident passed 183. These covered passive replies, permission events, structured outages and lost settlement replies. All 1,294 Guard modules matched source. The retired key, publication and event classification helpers were absent. All 27 sampled routes used the resident and two activities survived a library restart.
- [ ] Recheck publisher lifetime after the environment projection fix. Hosted checks at `e75d229ebe` passed after rerunning performance and replay. The first replay reported a publisher thread exception in a separate case when a diagnostic flag disappeared during environment enumeration. Recheck both cases on the next combined candidate.
- [ ] Finish the source and installed-package inventory, including paths selected by an older runtime. Keep the list below current as code is retired.
- [x] Compare the installed package at `8201fb160a` with the source archive. All 1,294 Python modules matched. The installed checks passed 113 cases and the earlier runtime passed 30. These checks predate the combined containment and offline event changes.
- [x] Check that Rust returns the same containment denial from the initial lookup and after a racing grant spend. Earlier clients received an empty response field and the transport rejected a receipt marked allow.
- [x] Compare worker aliases with the Rust projection. With both renderers unavailable, the shell and tool aliases returned a pre-tool denial without another event lookup.
- [x] Move POSIX generation and readiness leases, ACK issuance, renewal, and retirement to Rust. Verify descriptor lifetime after the issuer exits, stale retirement against a replacement, and use of the manifest-verified helper while the previous runtime remains selected.
- [x] Verify the packaged Windows direct-lane leases and ACK retirement. Rust holds the readiness lease, checks whether an ACK was superseded, prepares the exact bytes for the resident to commit, and settles evidence ACK withdrawal using the recorded receipts. The bundled driver sequences withdrawal through an earlier resident. An unanswered mutation ends the sequence.
- [x] Verify that Rust binds the observed policy inputs before publishing a direct lane. Cover invalid or repeated paths, the snapshot-only fallback, and evidence-consumer ownership when the publisher omits an invalid or oversized binding.
- [x] Prevent registration from establishing timeout coverage before the watcher observes the workspace. Check overlay creation before the first sample and before a missed admission probe.
- [x] Verify installed ACK matching with an earlier runtime selected. The current and bundled planners matched a settled Unicode ancestor and rejected a pending one. The publisher rechecks the exact key under the lock after the helper returns.
- [x] Choose publication, deferral or retention in the Rust overlay plan. Reject attempts to retain a registration hint. Require the bundled planner to preserve an earlier resident's binding within the original deadline.
- [x] Remove the Python readers for persisted hook ACKs, retained snapshot authority, and signed posture overrides. Use the selected Rust reader or the manifest-verified bundled reader within the original deadline. Retain independent fixture decoders under `tests/python_oracles`.
- [x] Retire the Python posture sidecar reader and writer. Rust plans retirement and commits postures for earlier selected runtimes. The installed bundled writer reproduced the sidecar for an ACK from the previous stable runtime, including its Watch deadline.
- [x] Require Rust resident confirmation inside the posture commit and use a scoped Rust generation probe for lost consumer replies. Python still watches for changes that schedule another publication.
- [x] Use Rust workspace composition for older publishers and store schemas. Pass observed choices to the verified composer without loading workspace files in Python. Keep the original Pi vectors as fixed parity evidence after retiring the obsolete recorder.
- [x] Select signed Watch deadlines in the Rust workspace composer. Require the selected or bundled composer to supply the final deadlines before publication. Keep the earlier Python encoder only in compatibility fixtures.
- [x] Verify mixed-version posture retirement and publication on the installed wheel at `dc80c1cd87`. After an interrupted publication, the old Watch generation no longer applied. A mismatched resident confirmation failed and the matching confirmation published the replacement. Repeat on the final package.
- [x] Project the Watch event, rejected binding and recording posture together in Rust. Preserve the earlier runtime's refresh fields and require a native response before continuing.
- [x] Use the packaged Rust action after a confirmed lost grant on earlier stores. Refuse a lost or malformed spend acknowledgement without a second plan or a new queue write.
- [x] Compare the installed offline worker contract, failure reason fields and approval statuses against the bundled Rust projections. At `6f63328667` all three matched, including the stateless permission wire labels. The installed suites passed 984 tests. All 1,294 modules matched source and all 27 contract routes used the resident.
- [x] Bind the pause action and the lost-grant fallback to the Rust planner before spending. Reject reuse ahead of a saved decision and queueing in place of containment.
- [x] Move publication retry and resident revival planning into Rust. The installed Rust helper handles recovery and renewal when an earlier runtime is selected. The publisher releases the failed attempt's readiness lease before requesting a plan and discards results invalidated by a newer attempt. Without a plan it schedules a short poll and leaves the resident alone.
- [x] Require a Rust plan to provide the mode for a replacement policy binding. If an earlier resident omits the mode, the verified Rust planner can answer within the original deadline. A missing or unknown mode cannot authorize a refresh.
- [x] Verify complete missing-worker responses on the combined wheel with both current and earlier runtime selection. Both matched the current standalone responses for a restricted structured destination and an unaffected harness.
- [x] Render CLI worker exceptions in one Rust response on the current resident. Check prompt denial and post-tool destination withholding. Keep the separate overlay path for older residents until the upgrade checks cover its replacement.
- [ ] Move deferred responses, approval handoff, and outage assembly from `hook_review/hook_worker_native.py`, `hook_review/hook_worker_unavailable.py`, and the hook CLI. The bundled Rust runtime can hold the review lease when the selected resident lacks that operation. The standalone renderer returns the final outage response for structured destinations. The CLI can use the verified bundled renderer for an older resident's settled answer, including passive events that produce no output.
- [x] Exercise the native approval delivery plan on the combined wheel with current and earlier clients. Both returned the same three channels and write reserve. Focused queue tests checked the reserve across the key read and one-write delivery.
- [x] Retire the duplicate claimed-approval path in the Python retry adapter. The Rust selector requires the exact claim. The earlier settlement operation can consume an inbox approval instead, so keep separate deadline and single-use tests for both operations.
- [x] Derive permitted approval replies and fallback actions from the Rust pause plan. Check expired replies, contradictory containment receipts and lost terminal replies before returning an answer.
- [x] Use the Rust writer order for split post-tool handoffs. A writer without a discovery continuation can still submit an outstanding receipt, but must never repeat discovery.
- [x] Move deferred claim evidence selection and the completed pre-tool no-op into the Rust writer plan. Preserve the recorded receipt as the link for any outstanding activity.
- [x] Check the review policy binding against the queue input in Rust before connector lookup. Remove the Python verification switch and separate binding request. The edge still validates review evidence for earlier stores, and the Bash owner verifies its prepared reply.
- [x] Render failed queue writes from the fixed Rust denial contract. Give older resident renderers an empty verdict object and use the bundled renderer without submitting another write.
- [x] Complete exact-command checks in Rust. Deny missing required commands, contradictory replies and unfinished lookups.
- [x] Select admission evidence routes in Rust for worker, pause, and live reviews. Hold borrowed claims until final settlement and stop after any uncertain store write.
- [x] Settle stateless permission prompts in the Rust worker route. Keep question settlement on the store path and validate the returned prompt against the requested event and harness.
- [x] Render unencodable and oversized CLI answers as delivery failures in Rust. Exercise circular input, escaped JSON over the wire limit, and rejection of a failure marker paired with an allow.
- [x] Remove the unused Python wrapper for rendering settled pre-tool verdicts. The rendering contract tests call the Rust protocol directly.
- [x] Remove the Python verdict-floor and approval-link fallback for paused reviews. The resident and standalone Rust renderer own the reason and link redaction. If neither answers, deliver a fixed deny without any verdict text.
- [x] Use the Rust renderer for containment review receipts. A verified bundled runtime supplies the same review marker when the selected resident cannot render it. If neither runtime answers, refuse the attempt without queueing approval.
- [x] Replace the unframed delivery queue in `resident_evidence_dispatch.py` with the Rust relay. Move pending journal recovery and replacement staging into one Rust call, with the caller retaining scratch cleanup if the helper exits early.
- [x] Make pre-tool and post-tool outage rendering read-only for older and current runtimes. Hand off activity through the native writer once, even when the renderer's reply is lost.
- [x] Compare the installed structured delivery table with the Rust projection. Both selections matched the packaged table. The route tests exercised missing, empty and nonempty legacy replies, including a late reply and an unresolved workspace configuration.
- [x] Use the packaged Rust activity list when an earlier resident omits the activity flag. Check it against the live renderer for every worker alias. Preserve explicit instructions and skip recorded activity.
- [x] Verify evidence ordering and persistence across restart and shutdown using the default runtime selection on the installed upgrade path. Reopen the stores read-only after shutdown and check invocation order, distinct activity IDs and increasing timestamps.
- [x] Verify the installed removal controller reconstructs the complete receipt chain from the initial request and a compact acknowledgement. A lost reply preserves recovery data. The installed macOS upgrade preserved the user hook and original backup and retired the completed receipts.
- [ ] Audit generated hook launchers, installation, repair, and removal against the Rust paths. Exercise installed hooks from each supported harness.
- [x] Require a fresh Rust post-removal scan. An empty roster, active installation, malformed settings or remaining hook cannot certify removal. Keep the older plan operation limited to previews.
- [x] Deliver a complete failure envelope from the CLI without merging an earlier worker's destination fields. A checked optional destination stays optional only within the original deadline.
- [x] Remove the CLI's second admission of captured stdin. Choose a Rust reader before consuming bytes, use the verified bundled helper for a capture-only runtime and keep the original deadline when projecting a large environment.
- [x] Require Rust-rendered removal reports at dispatch. Use the verified bundled controller if the selected executable lacks the rendered-report contract. A malformed reply may trigger read-only receipt recovery and cannot trigger another removal.
- [x] Exercise bundled removal against the previous installed macOS resident, which predates removal receipts. The Rust controller obtained its own locks, preserved the user hook and original backup, and left the resident selected. The installed CLI preview preserved input and an unattended removal was refused. A separate terminal test exercised the verified Rust prompt.
- [x] Keep tentative and verified backup paths separate through removal reporting. Rust may display a tentative location only for an unconfirmed outcome without a verified directory.
- [x] Package the Rust removal reports and CLI failure delivery rules for runtime outages. Distinguish failure before dispatch from unknown results after dispatch.
- [x] Verify native removal startup on the installed upgrade. At `8123d3d266`, 76 installed tests covered confirmation, invalid starts and lost replies. With the previous resident selected, preview and unattended refusal preserved the input. The bundled controller retired its receipt and preserved the user hook and original backup.
- [x] Exercise a distinct-version native install upgrade in an isolated home. The installed 3.62.0 package upgraded to a local 3.63.0.dev10628 build of `8201fb160a` with the hook active. Only the previous generation retained the retired transition probe and decision receipt paths.
- [ ] Verify the full interactive removal CLI through the configured approval gate on the final packaged upgrade.
- [x] Remove Python fallbacks for creating and opening private Codex repair requests, binding verifier dependencies, and reconstructing reviewed inverse plans. An earlier selected runtime uses the manifest-verified Rust helper if it lacks an operation.
- [x] Issue repair and inverse operation IDs during read-only preparation in Rust. Reject supplied IDs and nested operation selectors before reading the installation.
- [ ] Retire Python hook implementations only after the native path preserves supported upgrades. Prove both new installations and mixed-version upgrades through the normal entry points.
- [ ] Verify the final candidate with focused parity tests, installed-runtime and platform checks, mixed-version Watch retirement before sidecar publication and a source and package audit for remaining Python hook implementations. At `dc80c1cd87`, 434 installed tests passed, 1,294 modules matched source, all 27 routes used the resident and evidence remained ordered across upgrade and restart.
- [x] Recheck grouped connector approval wording. The hosted native gate passed at `c7507473e3` after Rust supplied the setup reason directly on queue readback.
- [x] Reconcile changed totals from older consumers in Rust. Eight Rust tests and 96 Python evidence tests passed, including regression, epoch change, lost replies and refusal of mismatched cursors.
- [x] Require Rust to check cumulative totals and writer health before accepting a legacy seal. Reject a mismatched repair instruction and preserve an unfinished batch at the shutdown deadline. Passed 88 Rust and 103 Python tests.
- [x] Verify the installed evidence helper with an earlier runtime selected. At `6107a06b0b`, the helper applied only the new counts, rejected a regression, and reset the baseline on epoch rollover. An unchanged cursor needed no time on the helper deadline. All 1,294 modules matched source, 27 routes used the resident, and six handoffs preserved the previous selection. Activities stayed ordered after shutdown and across restart.
- [ ] Complete the review loop on the combined candidate and verify the merged result.

At `c7507473e3`, 992 installed checks passed. The 1,294 packaged modules
matched source. All 27 contract routes used Rust. Six upgrade handoffs
preserved the earlier resident. Watch retired before replacement and
stored evidence remained ordered after restart and shutdown.

At `9f00b47f9f`, 1,017 installed tests passed with 13 skips and 66 additional
publisher and authority tests passed. All 27 contract routes used the
resident. The previous daemon persisted both activities across a library
restart. The hosted run passed 242 checks and skipped 40. Repeat the
package checks after the remaining Python paths are removed.

At `12d960c3be`, 242 hosted checks passed and 40 were skipped.
On Apple Silicon, 383 installed tests passed with two
platform skips. All 1,294 Guard modules matched source. The earlier
executable passed 70 tests covering workspace publication, evidence
transport and repair. Repeat on the final combined candidate, including
the negotiated question continuation and the original lifecycle route.

At `a40050b7e5`, the installed Apple Silicon wheel passed 367 tests with
two platform skips. All 1,294 modules matched source. An earlier executable
passed 17 cases covering workspace publication, evidence and repair.
The original publisher instructions matched across both executables.

The Apple Silicon wheel at `f1a132d0a6` matched all 1,294 source modules.
It passed 88 focused checks and six mixed-version handoffs. Selecting an
earlier runtime after setup exercised one repair publication and application.
Fresh setup with the older runtime forced from the start remains open.
It still expects two retired Python files. Keep the integrity checks intact.
The stable package created its own installation successfully. A second
build with different bytes and the same package version correctly refused
reauthentication. The distinct-version upgrade above passed through the
native install adapter. Interactive removal still needs final verification.

The remaining production paths to verify and retire in this pull request are:

- `routes/request_host.py` reaches `hook_review/hook_worker_native_review.py`
  for policy binding refresh and approval claim settlement. The Rust fence
  planner supplies the packaged refresh rules for both the rejected binding
  and its replacement. Check that the installed rules match the planner and
  that only a superseded Watch snapshot can keep recording after expiry.
  Rust selects custom blocks, Watch responses, approval, exact-command
  review and containment outages in `resident_hook_handoff.rs`. For older
  launchers the bundled helper reads only the decision stamps. Verify the
  packaged Rust steps and expiry rules with the earlier launcher in the
  same PR, including a helper timeout during a custom block. The worker
  still invokes the selected operation and delivers evidence through
  the routes Rust selects in `hook_review_admission_plan.rs`, and
  `hook_review/hook_native_review_approval.py` executes the packaged Rust
  delivery steps. Retire the remaining store and queue coordination there.
  With an earlier runtime selected, the bundled Rust helper supplied connector
  wording and a transition observation without another review. The worker
  still transports the approved fields to the store. The packaged Rust
  plan now chooses when a grant can be spent and which late replies can
  be returned. Recheck those paths on the combined installed candidate.
- `workers/host.py` owns publisher and evidence-drain lifetime.
  `resident_evidence_drain.py` matches a single runtime snapshot to the
  packaged Rust delivery plan. It still runs the transport timer and applies
  Rust acknowledgement rules to legacy replies. All 7,500 sampled combinations
  matched the previous cursor updates. Exercise the installed plan
  across replacement before retiring those paths.
  Rust now selects the worker receipt route and orders the writer calls for
  outstanding receipts and activity. Check the installed split and combined
  writers on a containment outage. Verify that deferred prompts and completed
  tools never create command activity at settlement.
  Recheck `resident_evidence_edge.py` transport against the installed
  program, including a bound refusal and an oversized split submission.
  `native_policy_snapshot_workspace_readiness.py` still matches exact ancestor
  keys against the live pending set. Rust chooses when to probe, defer,
  publish or promote after a concurrent registration. Verify the packaged
  program with an earlier publisher and a late arrival during publication.
- `cli/commands_hook_native_authority.py` handles deferred CLI reviews.
  Rust selects the continuation after question settlement and packages
  the route for an uncertain reply. Test the installed worker with a lost
  answer, an earlier resident and missing event metadata. It must neither
  repeat the transaction nor claim a saved grant. A confirmed pre-send
  refusal must still allow one settlement attempt. Verify that stateless
  permissions use the packaged reply without another resident call.
  Rust supplies complete structured replies for a missing CLI worker and
  expired worker fallback. Verify the original event name, reason code and
  withheld destination on the installed package. Earlier replies can still
  require a separate overlay in `hook_review/hook_worker_unavailable.py`.
  `runtime/bound_bash_sink.py` waits for the
  publisher and passes the observed host context and ACK to Rust. Verify
  that review and execution use the same Rust-normalized payload on upgrade.
- Rust now calculates the repair deadline and claims the grant together.
  Exercise both protocols on the combined wheel, including lost answers.
  `codex_hook_repair.py` still sequences publication, verification and
  rollback. `hook_removal_workflow.py` acknowledges a valid
  report. Rust verifies each receipt before retiring the result data. Verify
  both through the installed CLI with the previous resident still selected.
  For repair, cover the older resident that spends a grant without preparing
  the inverse. Verify the installed Rust planner reconstructs the inverse
  once and refuses changed files without a second publication attempt.

The semantic call-graph gate follows explicit imports into repository hook
helpers, including compatibility modules. Verify worker mixins, callback
dispatch, and package entry points separately through source and installed tests.

At `6107a06b0b`, 756 installed checks passed across two runs. All 1,294
modules matched source and all 27 routes used the resident. Six handoffs
kept the earlier runtime selected. Watch retired before the sidecar changed,
and evidence remained ordered across upgrade, restart and shutdown.

At `453bb81778`, 247 installed Apple Silicon checks passed. All 1,294
Guard modules matched source. The installed removal and CLI failure tables
matched Rust. All 27 routes used the resident and the six upgrade routes
preserved the earlier runtime. After shutdown, the stored activities were
distinct and ordered across replacement and restart. Watch retirement,
replacement and removal recovery passed with the earlier runtime selected.

The Apple Silicon wheel at `0ac832f8a3` passed 119 focused tests. All 1,294
Guard modules matched source. All 27 contract routes used the resident.
Evidence stayed ordered across restart and shutdown. The earlier resident
remained selected through six handoffs, both refresh modes and removal
recovery. The new generation ignored the old Watch sidecar before its
replacement was written. Coverage shard 82 passed on that commit.

Both packaged Windows daemon checks at `0760d208c4` passed bootstrap,
restart and repair. A separate process could not acquire the readiness
lease while the evidence ACK was live. After shutdown the ACK was gone
and any remaining lease file was unlocked. Repeat both checks on the
combined candidate.

The Apple Silicon wheel at `909733b8e1` passed 801 installed tests with
one skip. All 66 additional authority tests passed.
With the earlier runtime selected, the bundled Rust helper projected all
six deferred handoffs without changing runtime selection.
The bundled helper also denied a missing required command and rendered
the same five queue failure responses as the current Rust executable.
The Pi response included its warning and model output block.
All 1,293 Guard Python modules matched the source tree. All 27 contract
routes used the resident with zero Python decisions or fail-safe answers.
With the resident renderer unavailable, the installed Rust command denied
six undeliverable CLI answers with the expected harness exit codes.
After shutdown, the upgrade store contained exactly three successful
post-tool activities in order, one each for the previous pair, the previous
daemon with the updated library, and the updated pair. A separate store
preserved both invocations in order across a library restart. With the
earlier runtime selected, the bundled planner rendered
the expected pending denial for five harnesses. Posture retirement,
both policy refresh modes, the contained Bash envelope and removal
receipt cleanup also passed. Repeat these checks after the final changes.

The Apple Silicon wheel at `fa57d33ab8` matched all 1,292 Python files in
the source Guard package byte for byte. This includes the control paths
listed above. This comparison checks package contents only. All 27 contract
routes ran through the Rust resident, with no fail-safe responses or Python
decisions. The installed package passed 147 checks covering contained Bash,
stable launchers, removal, deferred approvals, and deadline handling. It also
verified the legacy `off` and `shadow` settings resolve to `auto`. Other
platforms still require packaged verification.

With the previous runtime selected, the bundled helper built the Bash hook
envelope from the observed environment, removed the already applied tool
working directory and kept the selected runtime unchanged. The same upgrade
passed posture retirement, both refresh modes and removal receipt cleanup.

The previous stable daemon used the draft Rust relay and persisted two
distinct activities across a library restart after re-establishing readiness.
The four business-policy probes accepted matching source-bound ACKs.
Repeat these checks on the final candidate.
The installed macOS wheel with the Rust ACK reader also passed 14 removal,
lost-reply, and repair checks.
The installed draft with the Rust sidecar writer verified the interrupted
posture update on an earlier runtime. Its bundled planner required a new
generation, the earlier publisher acknowledged it without replacing the
sidecar, and the Rust reader ignored stale Watch. The bundled writer then
committed the new sidecar against that ACK while the earlier runtime stayed
selected.
The combined branch removes the Python dispatch worker. A stopped consumer
cannot hold the relay's reply-state lock during shutdown. After a lost Rust
readiness reply, the caller only reuses an independently verified ACK. The
version-one readiness route now uses the standalone Rust driver when the
verified runtime advertises it and respects the library call's deadline. A
manifest-verified bundled runtime can also run the workspace driver and issue,
renew, or withdraw POSIX leases while the previous runtime stays selected.
Direct convergence now uses the Rust driver for registration retries and ACK
waits. The driver requests a current workspace binding before reporting
readiness and continues waiting within the original deadline if publication
withdrew the observed ACK. The verified bundled driver handles the
earlier-runtime path. When neither runtime offers the driver, the worker can
reuse an independently verified ACK within the original deadline.
The bundled runtime also supplies the renewal schedule when an earlier
publisher omits it. A failed scheduling request leaves the acknowledged
snapshot available within its lifetime and queues a short retry.

On one retained Guard home with default runtime selection, the previous stable
pair, previous daemon with the current library, and current pair each reached
readiness, returned the expected PostToolUse verdict, and persisted exactly one
activity. Each stage waited for the previous library and resident to retire.
Earlier trials that advanced while the previous library was still exiting
encountered a policy-source mutation refusal or timed out waiting for readiness.
Crash recovery, evidence ordering at shutdown, and approval compatibility
remain acceptance gates for the final build.

The focused repair tests passed against an optimized Apple Silicon runtime.
They exercised a configured hook repair through commit and a reviewed inverse
publication through receipt retirement. Eight lifecycle checks on an earlier
installed draft wheel also exercised removal backups, receipt recovery, and
installation while a Codex session remained open. Repeat repair and removal
with the final installed candidate and the previous resident selected.

The Rust store can return a fixed deny with an expired retry or a rolled-back
spend. Check the exact harness envelope before forwarding it. Earlier clients
still receive a null response. Verify this negotiation on the installed upgrade.

An earlier store's confirmed pending approval goes to the read-only Rust
planner without another store call. When reuse wins, the planner returns the
harness-specific denial in that same reply. The client rejects an altered
denial or one intended for another harness. If the planner cannot answer, the
attempt stays denied and its once approval remains unused. Reachable Python
code still includes final approval and receipt delivery ordering. Verify
those paths against the previous supported package before removing them.

## Foundation

- [x] Add migration PRD and architecture ADR.
- [x] Select a standalone Rust runtime as the native boundary.
- [x] Add packaging ADR and keep `plugin-scanner` pure Python.
- [x] Add a pinned, unsafe-forbidden Rust workspace with separated contracts, rules, scanner, secure-fs, hook-core, policy-snapshot, rule-contract, command, and runtime crates.
- [x] Add versioned native hook DTOs, bounded protocol caps, capabilities, and exact rule digest.
- [x] Port bounded model-visible output traversal.
- [x] Port initial secret families, sample suppression, rolling context, match limits, deadlines, and early exit.
- [x] Add bounded source reads with no-follow final open, symlink-component rejection, identity validation, SHA-256, and strict UTF-8.
- [x] Add native PostToolUse inline and source-ref decision paths.
- [x] Add native one-shot hook, capabilities, self-test, Unix framed serve, and authenticated Windows resident serve.
- [x] Add a Python native facade with `off`, `shadow`, `auto`, and `force` modes and no PATH discovery.
- [x] Commit Cargo.lock from the pinned dependency graph.
- [x] Add bundled-runtime discovery, manifest identity, rule-contract v2, and package/source/runtime binding.
- [x] Produce native Linux x64, macOS Intel, macOS Apple Silicon, and Windows x64 wheels while retaining the pure-Python compatibility wheel.
- [x] Integrate native wheel assembly into trusted 3.0 alpha publication.
- [x] Add shadow command-model parsing and resident command evidence.
- [x] Add mutation differential, recovery, performance, Windows resident, and installed-wheel workflows.

## Canonical remaining work

Reconciled 2026-10-30 against `main` at `755022afa0`, shipping as 3.58.0.

- [x] Prove protocol v2, authentication-first admission, fixed worker and queue bounds, overload behavior, fallback circuit breaking, and crash supervision. Shipped: strict envelopes and caps (`resident_protocol.rs`, `strict_json.rs`), kernel peer identity (`resident_peer_identity.rs`), separated auth and evaluation lanes with bounded queues (`lib.rs`, `resident_worker_pool.rs`), a fixed `native_overloaded` answer instead of blocking (`resident_transport.rs`), bounded accept backoff (`hardening.rs`), the restart budget and crash circuit (`resident_restart_budget.rs`, `native_runtime_resilience.rs`), and recorded Python fallbacks (`hook_bridge_fallback.rs`). Cross-language golden vectors now bind each answer to the request that asked for it (NRH-T025, `edge-request-binding-v1`). Slowloris, authentication-flood and malformed-frame tests closed NRH-T035.
- [x] Move the hot path to native authority. PreToolUse is native-authoritative: `runtime_transition_admission.py` admits a runtime only after the native edge answers a known-allow and a known-deny probe and its receipts reconcile against runtime identity, policy generation, and policy digest. Python checks receipts; it never recomputes a verdict.
- [ ] Prove equivalent installed-wheel parity, performance, DoS, and recovery on all Tier 1 platforms and supported Python/install surfaces. Partial today through `nightly-native.yml`, `release-native-wheel.yml`, `release-native-determinism.yml`, and `rust-runtime-performance.yml`; the equivalent-suite matrix of NRH-T060 to NRH-T068 does not exist yet.
- [ ] Expand catastrophic-risk, prompt-injection, exfiltration, destructive filesystem, production database, infrastructure, supply-chain, and Guard-tampering evidence. Detection lives in `guard-command`; the versioned effect DTO, corpus, and measured parity gate (NRH-T080 to NRH-T092) are open.
- [x] Delete replaced or unreachable Python runtime implementations. The ownership and package proof landed (NHD-091 to NHD-095, NRH-T108, NRH-T110 to NRH-T112, NRH-T116, NRH-T119) and `native_runtime_resident.py` has been deleted. The deletion wave itself is finished: NRH-T109 and NRH-T113 to NRH-T117 are closed, `python-capability-ownership.v1.json` records 125 retired modules, 34 retired test paths and 38 retired bodies with `deletion_candidates` empty, and the command parsing NRH-T114 named reads through `guard-command` rather than Python. NRH-T118 is closed too: the sweep found no unreachable Python evaluator left. Every `except PolicyBundleNativeUnavailableError` and `except NativeRuntimeUnavailableError` in `src/` either re-raises or answers with the closed verdict — `review_verification_keyring.py` is the only one that returns, and it returns "not ready" — and `HOL_GUARD_PYTHON_ORACLE` is retired, with `python_capability_cleanup_gate.py` and `hook_data_plane_ownership_contract.py` failing any pull request that reintroduces it. The remaining matches for `fallback` name reachable backends, not a second evaluator.
- [x] Close the supply-chain and fuzz gaps. `rust/deny.toml` pins the allowed licences, sources and duplicate exceptions and the `Cargo supply chain` job in `security-gates.yml` runs `cargo deny check`, advisories included, on every pull request (NRH-T120); `fuzz.yml` carries a `rust` job that builds the nightly `cargo-fuzz` matrix over the eight targets in `rust/fuzz/fuzz_targets` and uploads their artifacts (NRH-T122).
- [ ] Keep every retained compatibility backend named and exercised in CI.
- [x] Ship from `main`. The earlier rule that `release/3.0` must stay unmerged is retired: the work landed on `main` through ordinary PRs, and `release/3.0` is now 3,629 commits behind with 8 commits that were never merged. Treat it as history, not a base.
