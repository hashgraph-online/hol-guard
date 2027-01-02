# HOL Guard Rust runtime migration TODO

Status: hook migration in progress. The foundation shipped separately. Track hardening and rollout in `docs/guard/rust-runtime-hardening-todo.md`.

## Hook migration completion

[PR #11095](https://github.com/hashgraph-online/hol-guard/pull/11095) merged at `df9daf7b38`. Keep all remaining implementation, removals, end-to-end upgrade checks and review fixes in one follow-up PR. Batch local checkpoints into one push for hosted verification. Use the final commit for the source inventory, wheel checks, review and merge.

[PR #11235](https://github.com/hashgraph-online/hol-guard/pull/11235) merged at `97b6c7ffb4`. Its head at `5956540958` contained 11,055 lines in 42 hook-related Python paths.

[PR #11264](https://github.com/hashgraph-online/hol-guard/pull/11264) merged at `47395ffdb5` with 9,868 lines across 40 Python hook paths. Rust reconciles launcher acknowledgements, attaches transition observations to direct replies and checks structured outage deliveries against the settled response. It also selects the worker route, negotiates scalar review reuse, renders fallback decisions and coordinates approvals, retries, live decisions, witness delivery and repair publication. Python still holds process handles and the live owner, validates the grant, calls the store and handles rollback. The remaining Python removal and installed verification are still open.

The combined branch started at `3a8a3413d3` with 9,917 lines across 40 matching Python paths. This inventory excludes indirectly named modules.

- [x] At `cd6475427b` on macOS arm64, the release worker accepted a fence retry and reviewed one `pwd` request. The retry channel stopped after one replacement on repeated rejection. The publisher returned an enforcing binding and refused an expired refresh. These checks injected the rejection at the retry channel and used the actual resident.
- [x] The source worker queued one package target without installing it. The default mode blocked while pending and ask mode returned the matching request ID. Direct and HTTP live decisions rejected changes to the command or session and recovered after a witness retry. The outage driver warned in Watch, blocked protected PreToolUse and continued PostToolUse. Installed upgrade behavior remains open.
- [x] The v12 worker schedules preparation, fresh authority, package rechecks and execution selection. A source CLI run on macOS arm64 executed a protected Git diff, rejected a mismatched digest without consuming the file, and recovered. It refused an unsupported Git command and a warning without the required execution receipt, then ran another protected diff. This used a development build with runtime optimization disabled.
- [x] The v13 worker selects admission or queue delivery and renders the returned approval. A package review created one pending request with a matching response ID. All seven direct and HTTP live decision scenarios passed from source.
- [x] The v14 worker chooses witness transports during pause delivery. The source build passed the seven live scenarios and queued one pending package request. After retiring duplicate Python completion, a malformed probe operation ID initially blocked a harmless command. The worker and resident now share a parser. In a fresh run the policy result stayed the same across valid, malformed and valid probes. Only valid probes received matching observations.
- [x] The v15 worker chooses whether a claimed retry can spend and which staged evidence to deliver. The host samples the local binding and performs the selected store operations in one callback. All twelve live decision, approval transport and revalidation scenarios passed on macOS arm64. The live probe regression also passed.
- [x] Retired the Python review rendering and standalone outage retry paths. In an isolated source run, a refused queue insert returned a denial with no pending request. After restoring writes, one retry created one pending review. The Rust worker stripped an expired approval link and resumed normal review on a fresh request.
- [x] The v16 worker handles lifecycle calls and shell probes. Interrupting delivery after a lifecycle answer caused one direct attempt and no claim during subsequent review. The next shell probe succeeded. One witness retry used Python settlement on the initial run. The isolated retry and all twelve scenarios then passed. The cause of the intermittent fallback remains open.
- [x] The v17 worker selects the claimed approval protocol before the store call. An isolated store rejected a mismatched request, allowed two bound inspections without spending and honored a subsequent block. One direct approval returned a revalidation conflict with a resident timeout in the log. The isolated case and all twelve scenarios passed on rerun with unchanged budgets. Mixed-version wheel verification remains open.
- [x] The v18 worker and live continuation return ordered witness routes with their replies. The worker holds delivery until the final policy check. All twelve approval scenarios passed on the first run. The transition probe preserved its decision, and interrupting a lifecycle reply did not cause a second claim. A subsequent shell probe succeeded. These source checks used a development build on macOS arm64 with runtime optimization disabled.
- [x] The frozen Cursor bridge checks the status and deadline before delivery. The v19 worker selects the CLI failure reply and checks the current workspace before clearing a structured destination. An interrupted worker initially left delivery open after a malformed workspace edit. After the fix, delivery was open, withheld and open again across the same edit and recovery. The source checks used a macOS arm64 development build with runtime optimization disabled.
- [x] Rust supplies the interpreter search layouts for manifest verification. Four of nine repair scenarios timed out binding the development runtime. All nine passed on the optimized v19 build, including recovery from an interrupted commit and rejection of stale proof.
- [x] The v20 worker orders command blocks and saved decisions before reuse or queueing. An isolated failed queue write denied the action and created no request. After writes resumed, one review queued one target. A subsequent exact command block denied it without a new request. All 17 combined scenarios and the live transition probe passed on the macOS arm64 development build with runtime optimization disabled. The pre-tool ownership gate passed.
- [x] Rust projects the evidence batch fields for polling, recovery and shutdown without starting another process. The first source run timed out waiting for the resident. Both recovery paths passed on rerun with unchanged deadlines. The isolated macOS arm64 wheel from `898ce7b2fc` passed 45 installed scenarios with its own runtime and 41 with the previous 3.62.0 runtime, including both previous-only checks. Runtime optimization was disabled. Windows process lifetime remains unverified. The pre-tool ownership gate passed.
- [x] The v21 worker builds the read-only resident request in Rust from the same event fields as the standalone fallback. The source build at `42a054c890` excluded a 4 MiB tool input, rejected a foreign event, handled restart failure and recovered. Two deliveries shared one post-tool handoff. An expired pre-tool request blocked and a fresh review succeeded.
- [x] At `f2d99b5b00`, the v22 worker checked review evidence and bound the command, retry identity and token before the first lookup. Five missing, malformed or rejected records produced no lookup or duplicate request. A refused queue insert blocked the action. Recovery queued one package target. The source run passed all 17 live scenarios and the pre-tool ownership gate. After removing the unused Python inspection wrappers at `203144c7c0`, the live transition probe preserved the command decision.
- [x] The installed macOS arm64 wheel at `333d7576b0` passed 45 scenarios with its own runtime. With 3.62.0, 39 passed initially and two passed on an unchanged rerun after failures in writer startup and temporary directory cleanup. Windows process lifetime remains unverified. The installed worker recovered from a refused queue insert, rejected five invalid replays before lookup and submitted one handoff across two outage attempts.
- [x] At `57f0733c34`, the v23 worker fixes the spend cutoff before lookup and passes the updated saved decision to the claimed retry. An isolated saved block preserved the single-use grant without queueing. An expired retry stayed pending. The pre-tool ownership check passed. Both this source build and the preceding wheel used disabled runtime optimization.
- [x] The macOS arm64 wheel at `03f95692e5` loaded the Rust workspace binding program, refused an expired workspace registration and reused an acknowledged generation in a read-only worker. The saved block retained its grant. The current runtime passed 45 scenarios and the previous runtime passed 41. Neither run covered Windows process lifetime.
- [x] The v24 worker owns both frame boundaries and checks the encoded size before transmission. The source build accepted 6 MiB, refused one extra byte and recovered. Key order, number spelling and execution context survived. The transition probe, 17 live scenarios and the pre-tool ownership gate passed. Both builds used disabled runtime optimization.
- [x] The v25 worker selects the contained retry input, run directory, wrapper and issued receipt. Ten source CLI requests matched the v24 exit codes and request consumption, including a bad digest, assignment refusal, redirected output and recovery. This macOS run used disabled runtime optimization.
- [x] The v26 worker binds approval identity and cutoff directly to each store operation. The source build passed 17 live scenarios. Interrupting a reply after a local claim left one claimed approval, no reusable grant and no new request. Saved blocks preserved the grant, expired retries stayed pending and queue recovery created one request. Runtime optimization was disabled.
- [x] The v27 worker selects the claimed review operation and fixes the spend deadline before checking the final binding. With an isolated store, the source build refused a mismatched request and a missing binding, preserved an expired approval for retry, delivered once and refused the duplicate. Lost replies and saved blocks produced no duplicate request. Queue recovery created one request. All nine repair scenarios passed.
- [x] Rust routes direct live approvals from the ordered store payload using the worker’s event precedence. A direct approval reached the worker with the PreToolUse route and no workspace readiness assertion. It completed in 114 ms. The combined source run passed all 17 scenarios without a deadline change.
- [x] The v28 worker selects lost process groups and sessions from raw process observations. Seven launcher scenarios passed on macOS, including a reused identifier, loss before the launcher named its child, a closed announcement pipe and recovery on the next launch. All 17 hook scenarios passed on the same build. Windows Job lifetime remains unverified.
- [ ] Investigate the intermittent HTTP 409 on fresh policy revalidation. Both combined v19 runs passed 16 of 17 scenarios. The approved direct request failed during revalidation both times and passed in isolation between runs. All four Cursor scenarios also passed separately. The combined v21 and v22 source runs each passed all 17 scenarios. The v23 direct request returned 409 once, then passed alone and in the full 17-scenario rerun. On v27 the same direct request failed once in the combined run, passed alone in 251 ms of its 1.05-second worker budget and passed in the 17-scenario rerun. The cause remains unconfirmed.
- [x] Rust verifies workspace registration before a publisher wait or retry. The source build passed both live daemon checks and 18 hook scenarios. Changed and invalid receipts caused no publisher mutation or wait. A second confirmation recovered after the first was withheld.
- [x] Rust selected the compact or full receipt before repair publication. Eleven source repair scenarios passed, including process exit on both sides of the manifest write. The v36 worker also recovered a missing Watch stamp only for the matching pre-tool event. All 18 source hook scenarios passed. These macOS checks used a development build with runtime optimization disabled.
- [x] The v37 Rust worker now selects the library route and runs any early transaction in one session. Source checks covered both permission envelopes, question continuations with and without an uncertain reply, harness overrides and Cursor. All 18 hook scenarios passed on the macOS development build.
- [x] Rust holds the original review target through both authenticated reads and comparison of the decoded repair or inverse. Eleven macOS source scenarios passed. An altered 4 MiB snapshot reached plan validation and failed there. The transport rejected a larger frame and a fresh read of the original review succeeded.
- [x] Rust selects the repair mode, owner scope and preparation sequence, checks pending state again and compares the replay workspace before approval. All 18 macOS source scenarios passed on the development build, including direct repair, refused authentication and inverse recovery. The host still handles the prompt, publication and verification callbacks.
- [x] Rust controls witness write order for approval pauses, settled worker replies and live decisions. A real store on macOS kept one row on repeat, skipped blocked and malformed statuses, recovered after a failed insert and requested no further write after a lost acknowledgement. The source build passed 18 hook scenarios. After the final binding check the worker used the packaged Rust rules without starting a second worker process. The store committed the witness once when the reply was lost and accepted the next call.
- [ ] Remove the remaining Python process, store and CLI callbacks. The source inventory still counts 9,111 lines in 39 hook-named Python files. Repeat the inventory including indirectly named modules, verify the installed wheel and complete the combined PR.
- [x] Route contained CLI runs through the selected Rust sink on supported Unix builds. On macOS the source CLI passed ten live-worker cases, cold startup, lost-reply refusal and recovery. Relative paths and wrong digests left the request untouched. A Node run timed out after one second and the next npm run succeeded, including redirection and a CI assignment.
- [x] Share Rust pipeline exit handling and report selection across the Unix sink and the compatibility handler. Both paths produced the same output and exit codes in six macOS Node scenarios. The CLI also forwarded termination and interruption during execution, and the next package command succeeded each time.
- [x] Move unboxed Windows list sequencing into the Rust worker. With real directories on macOS the worker skipped a conditional step after failure, preserved a saved status across a later success, refused an unset exit, stopped at a missing directory and recovered when it returned. Windows process containment remains unverified.
- [x] The Rust worker now handles directory changes and listings for unboxed Windows lists. On macOS it rejected paths outside the root, stopped after a missing directory, and delivered a sorted 501-entry listing across multiple frames after recovery. This exercised the post-authorization worker with real directories.
- [x] Classify the projected contained receipt inside the Rust worker. On macOS the compatibility entry point ran Node and npm with a live worker, including a failing command, a CI assignment and recovery after a wrong digest. Across seven requests the trace showed no standalone route lookup. The worker received seven projections and the verifier still performed fourteen profile checks. The wrong digest left the request untouched.
- [ ] Replace the remaining contained-run callbacks for earlier runtimes and Windows. Verify the publisher startup and signal handoff on the installed candidate.
- [ ] Verify installed behavior and recount direct and indirect Python hook paths before publishing the combined branch.

### Source verification

- [x] Worker delivery v35 keeps deferrals out of receipt handling and selects outage activity in Rust. On macOS arm64 the rebuilt worker passed the 18 bridge, launcher, outage and approval scenarios and the ten contained Git cases. Two fresh expired calls wrote two unpaired rows in the real store. Repeats, uncertain calls and previously submitted calls added none.

- [x] Rust selects adapter fields and checks ordered reply keys. With the rebuilt source runtime, a 5 MiB tool response preserved the action envelope. An unsupported harness and oversized command failed closed, then a normal request succeeded. Command text, workspace labels, queue recovery, Pi CLI and direct and HTTP live decisions passed.

- [x] With the rebuilt v10 driver, a live child blocked another launch until exit. Two traces referencing the same process session retired on separate probes. The original launcher confirmed its announcement protocol. Queue recovery, silent wait, two-receipt grants, oversized outage, Watch binding, live lookup and the Pi CLI request budget passed. Earlier runs during the driver rebuild failed recovery and queue delivery. These checks used source clients, not an installed wheel.

- [x] The rebuilt runtime rejected a changed live action before review, then reviewed and settled the exact action using a temporary store. Direct and HTTP review, oversized outage input, Watch event binding, live lookup and a contained retry passed from source. The worker now runs the standalone outage renderer inside its Rust driver. A concurrent run returned 409 on direct approval. All seven live scenarios passed in isolation with the same deadline. Lost queue reply, silent wait and two-receipt scenarios also passed. Installed verification remains open.

- [x] With the rebuilt runtime and a temporary store, inspection and a late spend preserved a one-use grant. A timely spend consumed it exactly once. Saved, custom and queue selection passed. The same build passed oversized outage, Watch, live lookup, direct and HTTP decision, queue recovery, two-receipt and contained retry checks.

- [x] With a temporary store, the worker used the last runtime harness value to pass through a permission prompt. It withheld that response after the deadline and restored it on a fresh call. Seven live decision scenarios passed with the same rebuilt runtime.

- [x] The source CLI resolver with a temporary daemon queued one request per operation, kept pending and blocked launches closed, and resumed the approved launch. The check used the CLI support registry and a real store.

- [x] On macOS arm64 the rebuilt runtime passed seven live decision scenarios through the direct and HTTP routes. An earlier direct approval returned 409. The isolated direct rerun and the subsequent combined run passed without changing the deadline.
- [x] Configured launcher repair committed with a matching runtime and refused a different runtime. Installed upgrade and inverse verification remain open.
- [x] Raw client review passed lost queue reply and two-receipt checks. The CLI exceeded the request budget by one with two resident timeouts and passed on an isolated rerun with the same limit.

### Installed verification

- [x] The macOS arm64 wheel from `097a32af55` matched all 1,283 tracked Guard Python files. The three retired modules were absent. The packaged runtime passed 45 installed checks and seven launcher scenarios. With 3.62.0 selected, temporary Git helper cleanup failed twice, passed in isolation, then passed in the full 41-check rerun. Windows process lifetime remains unverified.
- [x] Both runtime selections preserved unrelated handlers and exact backups during removal in a temporary store. The CLI refused unconfirmed removal. A lost reply left the operation unconfirmed with recovery receipts. Interactive approval and receipt recovery remain open.
- [ ] Verify contained execution across command catalog changes. Forced 3.62.0 reported `native_command_control_authority_not_current` during publication and blocked even valid Git runs. Switching to the bundled runtime in the same home restored all ten expected results. Keep the authority check intact.

- [x] The source checkout and rebuilt macOS arm64 runtime refused a wrapped package run when the package script disappeared. Restoring the script and obtaining a fresh parent decision ran the Node command inside the expected sandbox directory.

- [x] On macOS arm64, the rebuilt Rust runtime and source checkout passed CLI review with alternating Git commands, HTTP approvals, changed command and session checks, witness retry, lost queue reply and two-receipt grants. Rendering the settled CLI answer locally brought resident requests back within budget. These checks used source, not an installed wheel.
- [ ] Verify the Rust worker delivery and approval selection on the installed candidate. Check a lost queue response, late retry, receipt flush, containment denial and a successful retry without a second spend. The Python callbacks still reach the store and evidence writers.

- [x] With the local macOS source checkout and rebuilt Rust driver, preview identified the managed handler. Noninteractive removal refused and the next preview preserved the file. Interrupting before install facts left it unchanged. The real store workflow verified removal, backups, retirement and repeat removal in a temporary home.
- [ ] Exercise removal preview, refusal, authorized removal, interrupted delivery, receipt recovery and repeat removal through the installed application. Verify unrelated handlers and backup contents with both runtime selections.

- [x] On macOS arm64, the 3.63.0 wheel built from `626f2f21b0` matched all 1,280 Guard source files. Repair preparation, publisher observations, outage handling, library refusals and retained entry points passed with the packaged runtime and the prior 3.62.0 selection.
- [x] On that wheel with the current runtime, the HTTP live decision path released the approved action, rejected command and session changes and recovered on the witness retry. The Rust verifier reads the private daemon file locally and checks the signed continuation before the library handles store notifications.
- [ ] Check approved repair publication and rollback with both runtime selections. Preparation alone does not exercise the write.

- [x] The installed 3.63.0 wheel at `578f0a784b` on macOS arm64 matched all 1,284 tracked Guard Python files. Hook observations, queue replies, grants and manifest launches passed with both runtime selections. Seven launcher scenarios passed with the bundled runtime. An interrupted claim consumed one approval and a retry could not spend it again. A saved block preserved the grant. A queue write failure blocked the action and a retry queued one request. Windows Job Object lifetime remains unverified.

- [x] The rebuilt Rust driver now evaluates the raw legacy destination probe for the CLI and the worker. With the current resident, all five Pi and OMP names withheld content on invalid configuration and recovered after restoration. The 3.62.0 resident could not verify the destination and the driver withheld content throughout. These checks used the source build after the wheel check above.

- [x] The Rust dispatcher decides claim eligibility even when the daemon supplies the route. The Rust worker selects separate post-tool writes only after the host reports a missing combined writer. On macOS arm64, both writer paths preserved the original decision for a matching command and stored one unpaired observation without a decision when there was no matching start. Short invalid call identifiers produced no rows. The live daemon bridge also returned the expected post-tool response.

- [x] The v31 worker identifies an unanswered event from the bounded payload and decides whether to submit post-tool activity. Replaying four calls twice against the source build stored three unpaired rows without a policy decision. The uncertain call produced no row. The expired call and the subsequent live call each produced one. The offline contract still handles an unreachable worker.

- [x] Removed the separate Python pause selector. The v32 worker negotiates inspection and claimed review operations from the resident features and requests deadline checks before completion. Source checks preserved a saved grant across a block, refused a duplicate claim after an interrupted reply and recovered from a failed queue insert. One live revalidation returned 409. The isolated case and all 18 scenarios passed on retry with the same deadline. The cause remains open.
- [x] The v33 worker keeps the review binding and supplies only the fields needed for each callback. The adapter chooses one supported queue method before writing. After an insert failure, both store interfaces recovered with one pending package request. Five malformed inputs failed before lookup. A lost claim reply produced no second submission. All 18 source scenarios passed on macOS arm64.
- [x] The v34 worker schedules retries after explicit outages, selects when a wrapper restriction carries forward and confirms the exact prepared runner after revalidation. Python still holds the launch callback. Ten source CLI scenarios passed on macOS arm64. Expired authority calls recovered on the second attempt or stopped after three. A slow outage and a settled decision each stopped after one call. All 18 live scenarios passed.

### Python removal

- [ ] Finish the worker, launcher, evidence and control-plane migration together. The local inventory counts all tracked Guard Python paths containing `hook`, including adapters. Check indirect callers, stored launchers and wheel contents before merging the follow-up.

  | Guard paths containing `hook` | Python files | Lines |
  | --- | ---: | ---: |
  | Worker, routes and server registry | 11 | 2,919 |
  | Native adapters and projections | 8 | 2,136 |
  | Launch, repair and recovery under `codex_hook_*` | 9 | 1,685 |
  | CLI | 4 | 909 |
  | Other entry points, containment and removal | 7 | 1,566 |

  With worker delivery v34, the 39 paths total 9,215 lines. Static imports reached them from 85 other Guard modules directly and 852 more indirectly. Those counts describe dependencies, not the amount of hook logic. Stored launchers still import `bounded_cli_hook_bridge` and `codex_hook_windows_job` even though neither has a static importer in Guard.

- [ ] Verify the combined native repair and inverse review on the final wheel. At `6d9bfbb380` on macOS arm64, the optimized wheel verified the installation owner under both selections. Direct repair, captured replay and inverse retirement passed with 3.63.0. With 3.62.0 forced throughout, direct repair and replay refused admission. Preserve the original deadlines and receipt checks.
- [ ] Move deferred responses, approval handoff, and outage assembly from `hook_review/hook_worker_native.py`, `hook_review/hook_worker_unavailable.py`, and the hook CLI. The bundled Rust runtime can hold the review lease when the selected resident lacks that operation. The standalone renderer returns the final outage response for structured destinations. The CLI can use the verified bundled renderer for an older resident's settled answer, including passive events that produce no output.
- [x] Compare the packaged worker exception replies with a live 3.63.0 resident for Pi, OMP and the three aliases on macOS arm64. Each returned an unrestricted destination with readable, empty configuration, withheld on invalid configuration and recovered after removal. The 3.62.0 probe returned `absent` in all three states. Its fallback withheld for all five names.
- [x] Derive repair and inverse subjects during native capture. On macOS arm64, the installed wheel at `24100c2df4` requested a plan and then creation for each kind. At `5e9b7b5c17` both traces showed only creation. Both files reopened with the same plans and subjects. The installed repair checks with current and previous runtimes refused a changed operation or config and recovered after restoration. The inverse check refused a changed journal before creating a file.
- [x] Verify inverse capture on the installed macOS arm64 wheel at `39a02a5187`. Rust refused changed decoded configuration and accepted the restored request. Reopening preserved the approval subject. The trace showed load and final verification with no separate plan call. All 49 installed verification commands completed successfully. Platform skips still need their own evidence.
- [x] At `e09c23bc8b` on macOS arm64, the installed 3.63.0 wheel returned a comparison identity instead of three snapshots during repair publication. A substituted identity and a substituted legacy config both failed before the write. Configured-hook verification committed the valid repair. Recovery after process exit restored the authenticated pair. Capture and reopen checks with both runtime selections rejected changed plans and accepted the restored inputs.
- [x] On macOS arm64 at `3827db1129`, the resident checked the journal, approval subject and live claim from one repair plan. The installed wheel refused a changed subject, receipt or timestamp and committed a valid configured-hook proof. Initial checks hit deadlines. All 11 publication and proof cases passed together after removing a duplicate comparison in the test. The same client source committed and rolled back with the earlier resident at `971f9cc53f`.
- [x] Derive repair and inverse manifest expectations in Rust. At `9a14c9c808` on macOS arm64, the installed 3.63.0 wheel prepared the exact missing manifest with 3.63.0 and 3.62.0 selected before installation. Both selections refused substituted receipts before writing. Previously, repair expected the older resident’s path even when the packaged helper had installed the bridge. The current selection also passed inverse review, captured repair and rollback after publication failure.
- [x] At `9a14c9c808`, review and reopen an interrupted publication with 3.62.0 selected after the interruption. With 3.62.0 selected throughout, rollback after publication failure passed. A separate command catalog mismatch refused review and recovered in automatic mode.
- [ ] Verify the full older-runtime sequence in the same installed-wheel jobs. With 3.62.0 forced throughout, the stepwise installer failed authentication before the simulated interruption. A captured repair reached replay but failed with `admission_protection_failed`. Verify the exact cause and successful recovery without weakening admission.
- [ ] Retire the remaining Python repair orchestration and verify capture, replay and recovery against the installed candidate.
- [x] At `3e8fbcd3b3`, verify the Rust callback role and receipt source on the installed macOS arm64 wheel. The inline runner could carry a receipt. A capability could not reuse it. The 3.63.0 selection passed 14 installed checks. The 3.62.0 selection passed 13 and skipped the package retry that needs the current catalog. The current CLI and in-process launcher ran nested TypeScript and refused replay. Both sinks rejected a sibling working directory without consuming the request. The Python callback still transports each live request.
- [x] Bind wrapper and directory planning to the original receipt in Rust. On macOS arm64 at `a3c423d2f3`, both runtime selections refused invalid receipts and retargeted aliases, then recovered. The nested TypeScript and Vitest runs passed. A separate TypeScript call with a tool-level working directory required review on both the previous build and this one. Neither executed it.
- [x] Check request claims on macOS arm64 at `b939354cf7` with the current and prior runtimes. Both refused a bad digest and a hard link, preserved the file on inspection, admitted one of two concurrent claims, refused replay and consumed a fresh request. The installed CLI ran two fresh TypeScript requests and refused both replays. All 51 verification commands passed after retrying a slot check and a timing-sensitive evidence drain.
- [x] Verify that dropping the tool directory on a repeated Bash request keeps the queue ID but invalidates the old scope. All eight installed review cases passed after the test checked stale refusal and used the refreshed scope for the block.
- [x] Check single-use claims against the installed package on Linux and Windows at `f9f7c9aab4`. Both runtime selections passed the concurrent claim, inspection, incorrect digest, hard link, replay and fresh request checks. Repeat these with the launch directory check on the combined candidate.
- [x] Reproduce a launch from a sibling directory on macOS arm64. The CLI at `b939354cf7` ran the TypeScript check. At `5d7ba175af` both the installed CLI and native sink returned 126 and preserved the request. The CLI ran the check from the correct workspace, consumed the request and refused replay.
- [x] Compare the installed macOS arm64 wheel at `5d7ba175af` with its source. All 1,276 Guard Python files matched byte for byte, including the same 43 hook paths and 92 direct importers. Repeat the comparison after removal.
- [ ] Authenticate the issuing hook and bind its workspace, harness, home and command to the request. Reject substitutions even when the caller supplies a matching file digest and working directory.
- [x] Check grant verification on macOS arm64 with native build `a45412df7d` and the Python adapter at `a363bb3948`. Both 3.63.0 and 3.62.0 refused mismatched replies and preserved independent review. A fresh grant worked. The loopback suggestion left access off. All 1,282 installed Guard Python files matched the source and 31 retired paths were absent.
- [x] At `99e8c5c030` on macOS arm64, the installed callback used the Rust retry plan with the current authority and a separately installed 3.62.0 authority. Each recovered after one expired request, returned a policy block without retrying and allowed the next ordinary request. Forcing the older runtime into the current authority timed out. Both matching pairs passed the grant check. Both sinks refused a sibling launch. All 1,281 installed Guard modules matched and 32 retired paths were absent.
- [ ] Exercise native receipt retry with a temporary outage, an explicit block and recovery on the combined installed candidate. Verify host steps keep a single retry schedule.
- [x] On macOS arm64 at `9730a23e17`, compare the packaged review and availability contracts with the installed Rust CLI. Both matched. With 3.63.0 and 3.62.0, inspection preserved a one-time approval and honored a block. A new grant invalidated the original sandbox plan. Both runtime selections refused launch after the grant was blocked or its state directory changed. The installed wheel matched all 1,281 Guard Python files and excluded 32 retired paths.
- [x] At `780a172cd0` on macOS arm64, the installed Rust command builder reached the pinned CLI from a temporary directory with both 3.63.0 and 3.62.0 selected. Quoted paths, Windows separator conversion and frozen command arguments passed. This checks the command format only for Windows and frozen executables. All 1,280 installed Guard Python files matched the source and 33 retired paths were absent.
- [x] At `f2421d7655` on macOS arm64, an expired lookup failed and the next call reached the installed CLI. With both runtime selections the resident used its own executable for local Vitest requests and the supplied command for another host. The local check originally expected the compatibility command. It now checks the selected binary and the native sink. Both wheel variants passed cleanup, and the installed publisher and manifest checks passed.
- [ ] Verify the grant observation driver with the current and previous residents in the same installed wheel. Check that the wheel excludes `local_cli_hook.py`. Check resident query binding and package entitlement with both selections and confirm `native_hook_artifact_compose.py` is absent. See the Python removal inventory above for the current source count.
- [ ] Retire the Python grant transport with the contained launcher. Keep the grant recheck immediately before launch.
- [x] At `d31039898e`, verify the shared Rust workspace command check with both runtime selections on macOS arm64. Both accepted the original plans and refused altered digests, wrong shells, added scratch roots, changed publish chains and grants with extra capabilities. No publish command ran.
- [ ] Confirm every saved launcher has a replacement before deleting the compatibility imports and repeat the owner-loss check after retirement.
- [ ] Trace the remaining receipt and event queues separately before claiming durable admission for all evidence.
- [x] Verify the installed macOS arm64 wheel at `9e6fdedbb9`. All 1,281 Guard Python modules matched the source and 32 retired paths were absent. The native outage contract matched the installed copy before and after a malformed request. All 22 event probes left activity recording to the caller. Both 3.63.0 and 3.62.0 passed the installed publisher checks. Windows job lifetime remains unverified.
- [x] At `971f9cc53f`, the installed macOS arm64 publisher sent the expected observations with both 3.63.0 and 3.62.0. Replacing a binding cleared stale capabilities. Each optional flag could be enabled independently.
- [ ] Remove the remaining Python framing in `native_policy_snapshot_direct_lane.py` and `native_policy_publisher_transitions.py` in the follow-up. The separate hook state module is gone. Check that both resident versions still receive the same bounded observations.
- [ ] Finish the source and wheel inventory. At `626f2f21b0`, the cleanup gate tracks 8,055 lines across 30 Python files for hook control and transport. This scope overlaps the filename inventory above. Both wheel variants passed the gate. Include the earlier 98 Guard files and 139 broader candidates, especially workspace callbacks, the shared process transport, ordered JSON codec, evidence drain and publisher. File counts include adapters. Trace each call through both runtime selections. The 27 resident probes cover only the exercised routes.

### Installed behavior

- [x] At `6337159fe5` on macOS arm64, the installed 3.63.0 observer used the daemon’s artifact parser in Rust. With both 3.63.0 and 3.62.0 selected, a retained executable could not stand in for a source install. The config and manifest stayed unchanged. The checks used the real relay features because masking them changed the caller identity. Manifest targets, launcher cleanup and publisher checks passed on both selections. With the earlier resident running, shim installation, settings refresh and catalog recovery passed.
- [ ] Verify the positive retained executable case with the frozen candidate. Keep `codex_hook_runtime_trust.py` as an inert manifest marker until earlier installations no longer need its path. The earlier resident still needs its original wire format.

- [x] At `5fa71d63f4` on macOS arm64, the installed 3.63.0 wheel matched all 1,281 Guard Python modules and excluded 32 retired paths. Its removal contract matched the executable. With both 3.63.0 and 3.62.0 selected, a rejected timestamp left all targets unknown and the ledger unchanged. A fresh preview identified only the managed harness. Both selections passed the backup, symlink, ledger refresh and CLI preview checks.

- [x] At `b0e2b2297d` on macOS arm64, both installed sinks refused a relative workspace or payload directory and preserved the request. Before the change the native sink consumed a request naming `.` as its workspace. Two fresh TypeScript calls completed and both replays failed. These checks establish directory handling and single use. They do not identify the writer.

- [x] Check partial launch approval order on macOS arm64. At `b48f85c2f2`, reversing either group kept the launch blocked but attached reordered evidence. At `fd055474e7`, Rust refused both changes, accepted the original order again and honored the final block. Five installed launch checks passed with the current resident. Two passed with 3.62.0 and three required a newer runtime. The older resident preserved store order but lacked launch settlement.

- [x] Verify approval rechecks with the macOS arm64 wheel at `b48f85c2f2`. The packaged field list matched the Rust runtime. With both 3.63.0 and 3.62.0 residents and their matching policy publishers, the worker refused changed input and accepted the original action. A resolved approval used the call ID, a resumed approval used the stored ID and a malformed status supplied no claim. An unrelated 5.4 MB field stayed out of the request.

- [x] On macOS arm64, the installed launch wait at `24100c2df4` read 129 resolved requests in two resident calls, down from 129 calls at `7c1c8306ff`. The rows matched individual reads in reverse insertion order, including policy scope. One pending request stayed pending. The current selection refused a wrong continuation, duplicate IDs and a pending row in a resolved page. Both 3.63.0 and 3.62.0 preserved the mixed queue order.

- [x] On the macOS arm64 3.63.0 wheel at `89f3624541`, all 40 verification commands completed successfully, with version-specific skips. Compare 1,276 installed Guard Python files with the source and confirm that 31 retired modules are absent. Two abrupt resident exits each recovered one row and cleared the journals.
- [x] After a managed removal on each selection at `89f3624541`, repeat the preview and removal against the same store. Both reported an empty scan and preserved the revision, settings, backup and recovery map. The installed removal contract matched the executable.
- [x] At `89f3624541`, run the grouped TypeScript command under a nested workspace on the current runtime. The parent recheck refused the changed project and the clean retry completed. The wrapped retry after an interactive review remains separate.

- [x] At `5fc17003af` on macOS arm64, reproduce premature retirement by marking a real acknowledgement page as failed. The worker exited after the single conflicting reply. The installed regression failed on that wheel and passed at `89f3624541`.

- [x] On macOS arm64 at `5fc17003af`, verify that a null fresh review ends the attempt, with and without a signed step, for both runtime selections. The installed 3.63.0 runtime passed the seven live decision scenarios at that commit and at `89f3624541`, including changed inputs and a failed admission followed by a retry.
- [x] Confirm a forced runtime with a different command catalog blocks before opening a review. At `ac2511fc98`, forcing 3.62.0 blocked all seven scenarios at the initial policy check. At `5fc17003af` and `89f3624541`, the same refusal left the queue empty. With the pin removed, the bundled runtime created one review in that home. This does not establish that the older catalog can approve the new policy.
- [x] At `5fc17003af`, reopen the store after combined and split writer submissions with both runtime selections. Each store retained two activity rows. Already recorded activity and discovery did not add rows through the split writer.

- [x] At `89f3624541` on macOS arm64, remove the nested npm test script after wrapper admission. The child and parent each returned review. No further request or runner followed. Restoring the script before the parent check let Vitest run in the child directory. This exercised live review responses without granting interactive approval.
- [x] Repeat the nested TypeScript and npm checks with the 3.63.0 client and both runtime selections. For 3.62.0, use a separate installed 3.62.0 authority with its matching catalog and isolated store. A local TypeScript match still required the parent check. Invalid parent configuration blocked execution and restoring it allowed the next run.
- [x] Repeat the nested TypeScript and Vitest workflows after moving receipt dispatch into the native verifier at `d31039898e`. Both selections passed with matching live authorities. The installed Node regression also passed on the current runtime. All 44 verification commands completed on the macOS arm64 3.63.0 wheel with version-specific skips. The wheel matched 1,276 source files and excluded 31 retired modules.
- [ ] Retire the launcher callback when native execution can consume every live answer.
- [x] Use the Rust dispatch plan to bound worker retries. The macOS arm64 wheel paired runtime `165fa0b099` with the empty-plan fix in `0e5b70047a`. All 1,282 Guard Python files matched the latter commit. The installed 3.63.0 worker refreshed a superseded generation once and accepted the current generation directly. The standalone planner answered when a pre-tool resident call returned no decision. Forcing 3.62.0 into this wheel refused policy publication with `native_command_control_authority_not_current`.
- [ ] Verify approval dispatch, outage renderer limits and the Windows contained lane wait in the final installed build.
- [ ] Verify mismatched events in the final wheel. Test long workspace receipts, cold Windows directories, older Watch responses after review expiry, prompt and tool failures and Watch retirement before sidecar publication.
- [x] At `3481513ca6` on macOS arm64, pause the first deferred writer after a post-tool timeout and fill both delivery slots. With 3.63.0 and 3.62.0 selected in turn, the next hook returned only a worker failure. An independent dispatch replied before release. The two admitted callbacks ran in reply order and a fresh hook succeeded after release.
- [ ] Verify writer health, descriptor cancellation and bounded ACK retirement with and without a consumer.
- [x] At `3481513ca6`, drop the first shutdown reply without a registered consumer on each runtime selection. Neither drain claimed completion. Both confirmed a final page on retry.
- [x] On macOS arm64 at `89f3624541`, issue a direct request while closing the installed 3.63.0 worker. Three empty pages kept the published consumer pending. Mark the next page failed even though the consumer acknowledged it. The worker requested a clean fifth page before exiting and counted the record once. The installed regression also repeated the acknowledgement in the same epoch. Forced 3.62.0 did not establish a publication for this scenario.
- [x] Hosted checks on `ac2511fc98` finished with 310 passes, 42 skips and no unresolved review threads. Both Windows runtime selections passed the installed relay checks. This revision predates the shutdown and removal checks.
- [x] At `5aa8076353`, hosted checks finished with 310 passes, 42 skips and no unresolved threads. Both Windows selections ran the owner-loss and read-only review checks. This revision predates the CLI exception and worker continuation changes.
- [x] At `4c717e529a`, trace the installed worker on macOS arm64 with both runtime selections. A fresh question made one lifecycle call. Lost question replies and stored continuations reached review without another question or an approval claim. A read kept its normal claim behavior. The 3.62.0 runtime did not publish the current policy, so this verifies routing only on that selection.
- [x] The CLI wheel at `ebe31a25e5` completed 46 verification commands. The combined worker wheel at `4c717e529a` completed 20 focused follow-up commands with version-specific skips. Both matched 1,276 source files, excluded 31 retired modules and recovered one row after each of two abrupt resident exits.
- [x] At `a1f780f914`, hosted CI finished with 310 passes, 42 skips and no unresolved review threads. The installed Windows checks for each runtime selection included the read-only grant and owner-loss cases. This run predates the frozen Cursor change.
- [x] The macOS arm64 wheel at `7c1c8306ff` completed 48 verification commands with version-specific skips. All 1,276 Guard Python files matched the source and 31 retired modules were absent. Both abrupt resident exits recovered one row and cleared the journals. The current consumer waited through four empty pages and one failed page before settling one record.
- [x] The combined macOS arm64 wheel at `24100c2df4` completed 49 verification commands with version-specific skips. It matched 1,276 Guard Python files and excluded all 31 retired modules. Each abrupt resident exit recovered one row and cleared the journals. The current shutdown check rejected a failed page before a clean acknowledgement settled one record.
- [ ] Confirm the final hosted run. Check shutdown with a counted consumer, an unbound page without a consumer and regressing counters.

### Upgrades and platform checks

- [x] On the macOS arm64 wheel at `7c1c8306ff`, both frozen Cursor commands refused a copied script and a linked script with exit 3 and no output. Restoring the script restored the malformed-input denial. Stalled input produced a bounded denial. The descriptor installed with ordinary and linked hooks directories. The baseline at `4c717e529a` had read both invalid paths through the older command.

- [ ] Verify fresh installs and normal upgrades from 3.62.0 before retiring stored entry points. Audit generated launchers, repair and removal for each supported harness. Include frozen forwarding, legacy grants, relative-home refusal before stdin and reviews for independent risks.
- [x] Verify foreground shutdown on macOS arm64 with both runtime selections at `5e9b7b5c17`. The running paths and digests matched the selected binaries. After a healthy response, SIGINT closed both ports and the residents exited without forced cleanup. The current runtime exited with status 0. The previous runtime exited on signal 2 with both the current client and its original 3.62.0 client. Only the current runtime demonstrated graceful shutdown.
- [x] Verify foreground SIGINT in a disposable macOS arm64 frozen bundle at `39a02a5187`. Freezing changed the runtime digest through ad hoc signing. After restoring the exact wheel binary in the test bundle, the running digest matched the manifest, health succeeded and shutdown returned 0. This leaves the unmodified distribution and signed candidate unverified.
- [x] Repeat the frozen check from a clean build at `39a02a5187` using the release workflow’s manifest sealing and verification scripts. With the packaged binary unchanged, both manifests were resealed and the runtime verifier passed. The foreground daemon became healthy and exited with status 0 after SIGINT. This was a local ad hoc build.
- [ ] Verify the removal command's separate daemon stop path. A dry run left the daemon running as expected. The account gate refused the write before shutdown.
- [ ] Verify interactive CLI confirmation and lifecycle lock handling separately. The installed removal checks exercised the API and CLI dry run. They do not establish successful interactive shutdown.
- [ ] Repeat the foreground shutdown check against the signed release bundle. Require the bundled runtime path and digest, healthy daemon, and zero exit after SIGINT without forced cleanup. The signed 3.64.0a51 baseline lacks the interrupt handler in this branch. It reached health but exited on signal 2.
- [ ] Verify private handle identity and revocation with the combined package on Windows. The cross-platform pipe tests cover framing and lifetime only.

### Combined review and merge

- [x] Hosted checks at `17d8c553dc` finished with 310 passes, 42 skips and no unresolved threads. Review remained required. This run predates the grant and inspection changes.

- [x] At `09be0fea3f`, run a nested TypeScript check with the installed macOS arm64 native sink. The same request failed at `a914dc90e5` with `cd_receipt_mismatch`. The new sink ran it and refused replay. With an exact block saved, the worker returned `saved_exact_command_block` and the sink exited 126 at `first_authorize`. A different command ran. The sink did not identify the reason for the missing receipt, so its exit alone cannot establish that the block caused the refusal.
- [x] At `09be0fea3f`, repeat the installed CLI and in-process launches, grant checks and wheel comparison. The current and previous runtime selections passed the grant checks. All 1,282 installed Guard Python files matched source, 31 retired paths were absent and both wheels passed the cleanup gate. The native build used optimization level zero for the runtime and command crates.

- [x] Check the local macOS arm64 wheel at `9f09a92208`. All 1,282 installed Guard Python files matched source and 31 retired paths were absent. Both wheel variants passed the cleanup gate. It counted 8,070 lines of hook control and transport. Ownership, pre-tool and receipt checks passed. The build used optimization level zero for the runtime and command crates, so it provides no release performance evidence.
- [x] Compare both packaged plans with installed Rust. On 3.63.0 a saved exact command block took precedence, then a different command returned to the ordinary route. A stale process identity lost both wait records and a fresh identity restored them. The 3.63.0 and 3.62.0 selections exercised all five structured destinations and the same snapshot sequence. A 1 MiB file succeeded, a 4 MiB file exceeded the response budget, one extra byte triggered file refusal and a smaller file succeeded again.
- [x] At `9f09a92208`, pause the installed 3.63.0 worker after the resident returned a read-only selection. Resuming after the six-second deadline produced `native_review_deadline_exceeded` and left the approval queue empty.

- [x] Repeat the installed nested TypeScript launch on a fresh request. At `3ad850a4f2`, both sinks preserved requests on directory mismatch. The first CLI launch returned 126 with `native_pre_tool_unavailable`. With the original time limits, fresh in-process and CLI launches both completed and rejected replay.

- [x] Check the combined branch at `3ad850a4f2`. All 1,282 Guard Python files in the installed macOS arm64 wheel matched the source byte for byte. The launch settlement and contained request checks passed 18 cases on 3.63.0 and 14 on 3.62.0, with four skips on the older runtime. The build used optimization level zero for the runtime crate.
- [x] Check hosted results at `3ad850a4f2`. After retrying a native gate that failed during lane setup, 310 checks passed and 42 skipped. Both Windows retirement selections passed. No review threads remained open. Approval was still required.

- [ ] Compare the whole branch with current main. Rebuild after the final removals and verify the installed package, parity, platform results and source inventory together. Earlier results apply only to the named builds.
- [ ] Verify the combined candidate in hosted CI. Repeat the Windows checks with the historical header regression. Keep all review fixes in the follow-up.
- [ ] Push the combined candidate to the single follow-up PR. Batch review fixes, rerun affected checks, verify hosted checks and review threads on the final commit, then verify the merged result.

### Deferred discovery work

- [ ] Verify delayed discovery, clock rollback, cross-writer and direct writes, reservation abandonment, Forget/prune and current/prior durable recovery before enabling new pre-durable discovery retention. Do not mark these new ticket/ordering protections complete on the combined migration. Keep prototype source and historical evidence; the final smaller migration preserves main's counted pre-durable refusal and existing durable store retry/recovery.

## Verification history

The hosted run at `4c89b4263f` finished with 310 passes, 42 skips and no unresolved review threads. Both Windows selections passed the process and grant checks. Repeat on the combined revision with the Rust state directory and publisher changes.

At `3481513ca6`, the Rust grant recheck and the native workspace launcher share the state directory decision. The installed macOS arm64 wheel passed the two grant checks with both runtime selections. A narrowed plan left the link absent. Replacing the directory with a symlink prevented launch and restoring it allowed the original grant again. The previous request format still returned only the unchanged flag. All 31 installed commands completed with version-specific skips after a local scheduler error required restarting five commands.

### Combined verification

At `4c89b4263f`, all 31 installed verification commands exited successfully on macOS arm64 with version-specific skips. The upgrade check started a 3.62.0 resident before installing the current shim. In a separate check, losing the final policy revision reply blocked the action and a retry used the saved approval once. The current daemon exited with status 0 on interrupt. The previous daemon stopped on the signal. Interactive shutdown and signed release verification remain open.

At `6b2ccb1c71`, a live 3.62.0 resident rejected the current launcher environment after the Cline installer had changed six hooks. The installed two-process launcher check failed with `native_transition_invalid` on that build and passed at `6d82c3a354`. On the latter macOS arm64 wheel, a busy Cline owner left all six hooks, ten managed files and the user file unchanged. An immediate retry still found the owner busy. After release, installation and removal succeeded. The three ownership gates and 31 installed checks completed with version-specific skips.

The hosted run at `8aaea4a06f` passed both Windows runtime selections, including the process lifetime and read-only grant checks. A store timeout escaped the final policy binding read in the replay job. With the source fix and the `6d82c3a354` runtime, all six trust-reset replays passed. Dropping the second revision reply during an unleased review blocked delivery. Retrying used the saved approval once. Repeat on the final installed build.

The installed macOS arm64 wheel at `6b2ccb1c71` matched 1,276 Guard modules and excluded 31 retired modules. Its packaged outage contract matched the runtime export. For seven harness names and four events, all 28 expired responses matched the standalone renderer. The same-store upgrade passed again. All 31 installed verification commands exited successfully, with version-specific skips. The current daemon exited with status 0 after the interrupt. The previous daemon stopped on the signal with status -2.

The hosted run at `5ddfc37411` caught stale platform inventory entries and a missing integer type for reaped process identifiers. At `6b2ccb1c71`, the local audit accepted all 516 platform entries and the changed adapters passed type checking. Verify both jobs on the next combined push.

On macOS arm64, a 3.62.0 worker created a review in a fresh store. The installed 3.63.0 worker at `df693be600` reopened that store with the older binary configured and automatically selected the bundled runtime. The next three reviews produced a wait and resume record for a live process, neither record for a stale process and both records for another live process. This check covers the worker queue. Stored launchers and interactive shutdown remain open.

The hosted run at `ec4dc7a15e` completed with 310 successful checks, 42 skipped and no unresolved review threads. That run predates the launcher and approval changes. Both Windows discovery jobs exercised process retirement and read-only grant inspection.

On macOS arm64, the installed 3.63.0 wheel at `d38c5db6b8` created a waiting operation for an unlinked silent review with both 3.63.0 and 3.62.0 selected. At `f9c9740761`, the new store dropped the wait but 3.62.0 still created it.

At `df693be600` both stores linked a valid wait and stored no operation or resume record for an unlinked review, a zero timeout or a boolean timeout. The installed 3.63.0 wheel matched all 1,276 Guard modules in the source inventory and omitted 31 retired modules. Both versions passed the launcher inspection and recovery checks.

The full worker with automatic selection used the bundled runtime even with 3.62.0 configured. A live process received a waiting operation and resume record, a stale identity received neither and a live process succeeded again. Forcing 3.62.0 on a fresh store failed closed during policy publication with `native_command_control_authority_not_current`. Keep that case separate from the successful queue checks. Preserve authority validation when checking upgrade behavior.

The legacy relay returned six matching responses across three evidence formats. Two residents were still exiting when the relay returned. Waiting for both to exit before removing the disposable home fixed a cleanup race. This does not establish that relay exit alone confirms a durable flush.

### Launcher interruption at `d38c5db6b8`

The earlier macOS arm64 wheel at `4c45046258` lost track of a child when the caller was interrupted and its launcher died. On the rebuilt 3.63.0 wheel, both 3.63.0 and 3.62.0 retained one unresolved launch after launcher loss and allowed a new command after cleanup. An interruption with a clean launcher reply left no unresolved launch.

With real launcher selection, the bundled Rust inspector withheld confirmation while a child still occupied the session. The child finished on its own and the inspector then confirmed the empty session. This check covers POSIX sessions. Windows job handles require separate verification.

### Read-only outage requests at `4c45046258`

The earlier macOS arm64 wheel at `f165c6b912` returned no resident answer for a post-tool event carrying 4 MiB of output. The rebuilt 3.63.0 wheel returned the same response through the resident and standalone renderers with both 3.63.0 and 3.62.0 selected. Neither recorded activity. The current resident marked activity pending. The earlier resident omitted that field.

After removing the response from the captured reply, the worker stopped on a different event and accepted the standalone reply for the original event. The installed Rust projection matched the packaged outage contract. These checks cover the read-only request and reply path. They do not establish final writer admission or retire the worker.

- [x] At `425292922b` on macOS arm64, verify host syntax forwarding and refresh settings twice with the packaged runtime and with 3.62.0 selected. Each refresh preserved the user hook and exactly four managed routes. A fresh transaction used the packaged renderer. A transaction holding an older owner token stayed with its original resident.

### Implementation

- [x] At `dace07700c` on macOS arm64, all 27 installed workflow commands succeeded with version and platform skips. The wheel matched 1,276 Guard modules and excluded 31 retired modules. The current runtime passed six additional repair cases, including refusal of a changed subject and preservation of the inverse after an unbound observation.
- [x] On the same build, select 3.62.0 after installation. The packaged helper compared the original plan, refused a changed subject and accepted the original plan again without creating the manifest. Switching back allowed provisional publication and recovery. Forcing 3.62.0 during setup instead failed at `native_install_owner_unavailable` before comparison. This check covers read-only helper selection, not installation with a mismatched runtime.

- [x] At `bf3d022879`, all 27 installed workflow commands completed successfully. With the library delivery limit set to one and its writer paused, the second reply carried an error without a verdict. An unrelated request completed and delivery recovered after release. This covers library backpressure. Rust queue saturation remains open.

- [x] At `ae23184718` on macOS arm64, invalidate the parent policy after the nested TypeScript command passes its local check. Both `CI=1` and `REPORT_DIR=reports` stopped before execution. The clean retry succeeded. Automatic selection with 3.62.0 configured also passed. Forcing 3.62.0 blocked the original request before the local check.
- [x] At the same revision, the installed 3.63.0 wheel matched 1,275 Guard Python modules and omitted 31 retired modules. Each abrupt resident exit recovered one activity and cleared the journals.
- [x] On macOS arm64, the wheel built from `3816c3430f` passed ten prefix cases and package routing on both runtime selections. The corrected check expects `npm test` to select the package route first and the Node tool after resolution. A resolved Node test selected its own runner. The installed suite passed 19 cases and skipped one on each selection.
- [x] At `43bb42dffe`, hosted CI passed the compiler manifest and runner checks. Both Windows runtime selections passed all 20 installed checks, including one read-only grant inspection per job. A native review outage affected one shard. The same commit passed on retry with 310 successful checks and 42 skips.
- [x] At the same commit, the macOS arm64 wheel matched 1,275 modules and omitted 31 retired modules. Upgrade and removal preserved user settings. Both abrupt exits recovered one activity and cleared the journals.
- [x] On macOS arm64 at `1c9daa4cea`, both runtime selections projected the group before the output filter. The current wheel passed 155 installed wrapper checks. A separate oversized input exposed a difference between the resident and the packaged helper.
- [x] On macOS arm64 at `ff9e40918e`, the installed wheel accepted a normal wrapper, refused a 256 KiB argument and accepted the next normal wrapper with either runtime selected. The current selection passed 155 wrapper checks. Each selection passed 20 installed checks with one skip.
- [x] The same wheel projected the group before applying its output filter. With both the current runtime and automatic selection with 3.62.0 configured, a nested TypeScript command stopped on invalid parent policy and ran after recovery. The inventory matched 1,275 modules and excluded 31 retired modules.

- [x] On macOS arm64 at `30db6a3a78`, hold an exclusive SQLite lock for 900 milliseconds during an installed launch wait. After release, Rust returned the existing block. A separate storage gate check also returned the block.
- [x] At `786682b61c` on macOS arm64, both workspace filenames capped 601 seconds at 600 and retained zero. The previous build accepted 601. A direct request for 900 seconds returned the existing block after lock contention. Recovery preserved the committed pair after a crash before cleanup.
- [x] The same wheel matched all 1,275 Guard Python modules and omitted 31 retired modules. The upgrade and uninstall preserved user settings. Both abrupt exits recovered one activity each and cleared the journals. Outage and repair compatibility passed with 3.63.0 and 3.62.0.

- [x] On macOS arm64, the installed wheel at `310d799984` refused command activity when both journals were blocked. A retry with only the pending journal available succeeded. After resident replacement, replaying both copies of an already committed post produced one stored activity and empty journals. A separate interrupted drain recovered the paired command on writer restart.

- [x] At `9ff465dce2` on macOS arm64, the installed launch client and the preceding 3.63.0 build agreed on partial timeout, delayed allow and block. The Rust snapshot rejected duplicate request IDs and accepted the next valid poll. The installed queue check preserved a blocked row and left missing requests pending.
- [x] At the same commit, both selected runtimes rejected a short tool ID and accepted opaque IDs. After a refused receipt and restart, the current writer retained five activities and 3.62.0 retained three, matching the earlier build. The upgrade preserved user hooks. All 1,271 Guard modules matched and 31 retired modules were absent.
- [x] At `b632ff3915` on macOS arm64, the preceding and current 3.63.0 builds preserved both partitions of a 131-ID launch. The new resident accepted 4,096 IDs, rejected 4,097 and a duplicate, then completed a valid launch decision. Its installed worker used the acknowledged workspace generation and did not repeat a committed review after a lost reply.
- [x] Check the Rust channel requirements in the ownership gate. The installed wheel matched all 1,271 Guard modules and excluded 31 retired modules. Both runtime selections preserved user hooks on upgrade and removal. The Windows owner-loss check still needs hosted verification.
- [x] At `a39c89b96d`, the Rust waiter replaced per-request launch polling. On macOS arm64 both 3.63.0 builds handled a delayed allow, a block, a partial queue and a one-second timeout. With 3.62.0 selected, the verified packaged helper returned a pending ID and a blocked row. The helper rejected missing, foreign and symlinked stores, then accepted a valid read.
- [x] At `a8c81585fa`, remove the Python repair fallback that assembled a journal and requested a separate manifest write. Rust owns the claim, inverse, write and retirement. The client checks the replies and cannot repeat the claim on a missing acknowledgement.
- [x] On macOS arm64, the Rust binary at `a8c81585fa` and installed Python sources at `f9b5617b97` passed the eight configured repair cases. Selecting 3.62.0 after setup preserved the exact journal entry, rollback and replay refusal. Both runtime selections resolved an approval during a five-second wait. Upgrade and removal preserved user hooks. All 1,271 Guard modules matched and 31 retired modules were absent.
- [x] At `76d8943a91`, integrate the Windows environment changes from `ede304b0ca` in the native CLI contract and its packaged copy. Keep the retired Python environment module out of the build.
- [x] On macOS arm64, verify the 3.63.0 wheel built at `76d8943a91`. All 1,274 Guard Python modules matched the source and 31 retired modules were absent. Upgrade and removal preserved user settings. Both the current and 3.62.0 selections passed the outage checks. Interrupting the current resident after acknowledgement recovered one activity and cleared the journals in both the primary and pending cases.
- [x] On that build, the 73 CLI input and sender checks passed on macOS. Windows execution still needs hosted verification.
- [x] At `bf3d022879` on macOS arm64, compare the complete installed evidence contract with the Rust executable. Send pre-tool and post-tool requests through the relay with the original boolean marker, no marker and the current field version. All six replies preserved their IDs and policy actions. The previous relay closed the pipe on the boolean marker.
- [x] At the same revision, match 1,276 installed Guard modules against source and verify 31 retired modules stayed absent. Check home expansion with and without spaces. Verify the exact projected command before checking the final directory, command and filter.
- [x] At `1a0c6f7c7c`, both Windows jobs passed 21 installed checks each and ran the read-only grant inspection once per job. Coverage shard 101 still expected home expansion and filtering in one step.

- [x] At `76de23fa18` on macOS arm64, the installed client preserved the block and left a one-time allow available on both 3.62.0 and 3.63.0. The new store rendered the inspection response. The earlier store returned its preview. Live revalidation and exact claim settlement passed on 3.63.0. The earlier store lacks exact claim settlement.
- [x] On the same build, a normal upgrade and removal preserved the user hook and replaced four stale routes without duplicates. The wheel matched 1,271 Guard modules and excluded 31 retired modules. The 43 hook-named Python files still contain 11,611 lines.
- [x] On macOS arm64, the installed Rust store at `c3544514d2` rejected five conflicting inspection requests. The grant remained usable exactly once. The store refused replay.
- [x] With the same binary and the Python modules at `a8fa32a598`, the new worker revalidated a live decision against a matching 3.62.0 publisher and resident. The grant remained available. Both runtime selections handled repeated and blank harness overrides. The installed wheel matched all 1,271 Guard modules and omitted 31 retired modules. The Windows job lifetime check did not run on macOS.

- [x] Remove the standalone Python receipt reader. The source client and native runtime passed 33 receipt and inverse checks on macOS, including deadline expiry, key replacement and invalid signed recovery records.
- [x] At `aca26ab6d7` on macOS arm64, the installed 3.63.0 writer refused the receipt, accepted the activity and retained one failed execution after restart. The 3.62.0 split protocol stopped at receipt refusal and stored no activity. Neither path retried the rejected receipt.
- [x] On that build, upgrade and removal preserved user hooks. The wheel matched all 1,271 tracked Guard Python modules and omitted 31 retired modules. The 43 paths containing `hook` total 11,589 lines. Include workspace helper shutdown in the runtime count because it now runs during hook processing.

- [x] At `ebc81e4f22`, the installed 3.63.0 client ran a workspace shell script with both the 3.62.0 and 3.63.0 policy residents on macOS arm64. Each pairing stopped before execution after a policy change, then ran after restoration. Both preserved existing Git links, quarantined a new link and cleared journal and temporary state. This covers the paired launch. The separate snapshot publication mismatch remains open.

- [x] At `ba230cc376`, Rust checked the live receipt before signing a captured repair and rebuilt the authenticated repair or inverse on load. Both installed runtime selections created and reopened the private request, refused changed configuration and recovered after restoration. An expired review, a replaced file and a manifest outside its receipt were refused.
- [x] On the same macOS arm64 build, the installed CLI verified the repair before retiring its inverse. Journal recovery preserved one event after reopening. The normal upgrade from 3.62.0 and uninstall preserved user configuration. The wheel matched 1,271 Guard modules with 31 retired. The branch still has 43 Python paths containing `hook` under Guard.

- [x] At `32a253ba84` the installed planner and verifier shared one deadline across capabilities. Late replies stopped the next launch on both runtime selections. The current resident verified the request directly and the previous runtime used the packaged verifier.
- [x] At `c8f87a5bbb` the installed client rechecked the parent policy after the child accepted a wrapped TypeScript command. On macOS both runtime selections ran the clean command, refused changed policy in either directory, then ran again after recovery. The previous runtime used its matching publisher. A separate check changed the parent policy after the child accepted the planned compiler command.

- [x] At `1e433f0044` both runtime selections passed the installed planner checks for quoting, path anchoring, distinct directories, missing plans and recovery. With the matching runtime the nested Vitest project ran, refused invalid workspace and project policies separately, then ran again. The wheel matched 1,271 modules and excluded 31 retired modules.
- [x] On macOS arm64 at `aaa7701e02`, both runtime selections verified the live wrapper scope for a nested project, a sibling and the same project. Retargeting a directory link or changing the command stopped the run. Restoring the original target passed. The installed TypeScript run rechecked the anchored command from the parent.
- [x] At `6d35cdedf5` on macOS arm64, the installed writer checked dependencies before and after exclusive creation. A stale journal prevented request creation. The reader rejected a replaced file, an altered inverse and an expired review. Both runtime selections passed the repair check. The 3.62.0 client passed read-only capture, failed-generation replay refusal and provisional publication checks against the new runtime.
- [x] On the same build, the installed wheel matched all 1,275 Guard Python modules and excluded 31 retired modules. Fresh install, upgrade from 3.62.0 and uninstall preserved user settings. SessionStart refreshed four managed routes without duplicating the user hook. Both runtime selections refused a changed directory alias and accepted the restored target.
- [x] Compare the combined changes with `9eea8c1c9b` on main. The trial merge was clean. Hosted checks on the preceding revision `830500c912` reported 310 successes, 42 skips and no unresolved review threads. Repeat on the combined revision before merge.
- [x] At `0ebbe3ed3f`, the installed client selected the packaged Rust verifier before sending a projection to an older resident. Both runtime selections accepted the expected role, rejected a mismatched role and resolved a nested directory. With its matching publisher, the older resident ran the nested Vitest project and stopped at the next project check after either policy changed. A fresh run succeeded after republication. The previous client at `1e433f0044` rejected the older resident's reply before launch.
- [x] At `0ebbe3ed3f`, the matching installation passed the nested run, separate workspace and project failures and clean recovery. The installed wheel matched 1,271 Guard modules and excluded 31 retired modules. All 20 repair and 12 journal recovery cases passed. Reopening after upgrade still showed one recovered event.

- [x] Compare the combined branch at `7d08a6a656` with `main` at `3f0cf7fdf5`. A local trial merge was clean. Guard has 43 Python paths containing `hook` on the branch and 67 on main. The branch deletes 31 Guard Python modules in total, including modules outside that filename filter.
- [x] At `9b8ab7b4f8` on macOS arm64, seven installed approval and replay cases passed with each of 3.63.0 and 3.62.0. The current runtime passed 20 capture and inverse cases and 12 journal recovery cases. A contained report saved under 3.62.0 produced one event after upgrade to 3.63.0 and still one after reopening.
- [x] At `a3141550df`, the installed client verified signed continuations on both runtime selections. It refused missing and rotated credentials, changed messages, invalid generations and expired calls. A new signature restored access. All 13 live decision cases passed on the matching installation. Four passed with the older binary forced into the new package. Two expect newer daemon behavior and seven stopped before review. These failures also occurred before the verifier change.

- [x] Move the 11 artifact query definitions, reply types, feature selection and size limits into the packaged Rust contract. The Python client still sends requests and checks the reply binding.
- [x] At `31cd264e29` on macOS arm64, the installed client sent two 160,000-byte envelopes to both 3.63.0 and 3.62.0. Each resident returned the correct approval ID, rejected a different event and refused completion after a fresh denial. A new request returned its own ID and completed after a fresh allow.
- [x] At `d9a90e10ad` on macOS arm64, the installed removal checks passed with both runtime selections. They covered dry runs, missing confirmation, symlinked configuration, backup failure and store updates.

- [x] At `0797129ce3` on macOS arm64, the installed wheel denied reviews missing evidence with no renderer starts after expiry on both 3.63.0 and 3.62.0. With five seconds remaining both started four processes and still denied the request.
- [x] At `fedfc8af4e` on macOS arm64, the installed encoder sent both request formats. The 3.63.0 client carried the ordered handoff flags and left receipt activity, source routing and the Cursor sink to Rust. It rejected a reply from another harness with a matching request ID and recovered on a fresh call. The matched 3.62.0 resident accepted the earlier wire format from the new encoder and returned matching receipt IDs. Forcing 3.62.0 into the new installation still failed at workspace publication, before request framing.

- [x] Move the direct lane retry policy and delay into the Rust availability contract. The CLI supplies elapsed time and reply certainty and performs the wait.
- [x] On macOS arm64 with the 3.63.0 wheel, withdraw the workspace acknowledgement. The CLI tried once without a wait budget, retried at 250 ms intervals with time available and received a native answer after the publisher reopened the lane. A timed-out send produced one attempt and no replay.
- [x] The matched 3.62.0 package and binary published and republished the workspace on macOS arm64.
- [x] Verify reopening across an upgrade. A missing acknowledgement ended the first attempt. After the matching 3.62.0 publisher republished its policy, a fresh 3.63.0 client received a bound response from the previous runtime. Forcing the older binary to publish from the newer package still fails. Keep the catalog and trust digest checks intact.

- [x] Move grant widening checks and workspace plan validation into Rust in the combined PR. Keep the command-only protocol for earlier clients. A new client requires a scoped verdict.
- [x] Generate Windows job setup in Rust for new Pi, Oh My Pi and OpenCode launchers. Record the shared lease transport alongside the compatibility import in new source manifests.
- [x] At `20d6e76c7a`, the installed macOS wheel passed the 13 live decision cases and both signed continuation cases with the previous runtime selected. Both selections honored a real 250 ms worker deadline, returned a null verdict after expiry, accepted omitted steps and rejected conflicting steps. Warm settlement took under 1 ms. Separate cold library probes took 302 ms and 247 ms. This does not establish a 250 ms cold start.
- [x] Check saved positional and OpenCode calls through `bounded_cli_hook_bridge.py` on macOS with both runtimes. At `20d6e76c7a` all 1,271 installed Guard modules matched and the 31 retired modules stayed absent. Upgrade, refresh and uninstall preserved the user hook and replaced four stale routes.
- [x] At `43bb42dffe`, both Windows jobs passed the owner-loss check with the stored import and the current lease.
- [x] At `310d799984` on macOS arm64, terminate the isolated resident immediately after it acknowledges a post-tool activity. With SQLite locked, restart recovered one row from the primary journal. With the primary path blocked, restart recovered one row from the pending journal. Both runs cleared both journals.
- [x] At `9b736d6fe2` on macOS arm64, the installed wheel matched the Rust offline contract. With both 3.63.0 and 3.62.0, check the queue input, returned row and separate store read. Only the valid reusable package key survived. A missing token, a blank token, a conflicting one-time restriction, a foreign harness and a one-time review each produced a row without the key.

### Installation and recovery

- [x] At `f165c6b912` the macOS arm64 wheel used the same Rust report validator for the controller and launcher. Both runtime selections removed the managed handler, kept the user handler and backup, and retired the receipt. The verifier rejected reordered or incomplete scope and refused a completed report during recovery. An uncertain prefix could display results without acknowledging them. All 30 installed workflow commands succeeded with platform and version skips. The wheel matched 1,276 source modules and excluded 31 retired modules.

- [x] At `2d61e5adcd` on macOS arm64, Rust checked the removal ledger before adapter preparation. With each runtime selection, nine invalid ledgers failed, the original passed again, settings stayed unchanged and no receipt directory appeared. Actual removal preserved the user handler and backup. The installed removal contract matched the executable. All 29 workflow commands succeeded with platform and version skips.

- [x] At `31cd264e29`, the installed native sweep rejected empty preflight scope and returned a negative post-state check. A valid single-harness scope without hooks returned `nothing_to_remove` and a clean post-state. Dashboard confirmation checks passed on both runtime selections.
- [x] At `31cd264e29`, isolated removal checks with both runtimes rejected missing and wrong-scope grants, accepted a fresh scoped grant and preserved user settings. A lost controller reply retained receipts and backups. Retrying after removal found no remaining work.
- [x] On macOS arm64 at `5743b9589e`, verify the installed 3.62.0 to 3.63.0 upgrade, session refresh and removal. All 1,271 installed Guard Python modules matched source and 31 deleted modules were absent. The 20 captured repair and inverse cases passed with the current runtime.
- [x] Report a contained failure with 3.62.0 selected. The installed writer saved it with zero recorded events. The 3.63.0 writer recovered one event with the original cause. Reopening the writer still showed one.
- [x] Move the read-only approval lookup for 3.62.0 into the packaged Rust routing contract. The installed checks at `9b8ab7b4f8` used the unmodified wheel and exercised the store and revalidation with a fixed edge result.

- [x] At `bad9c7e8dc`, verify that both 3.63.0 and 3.62.0 preserve both discovery records through a clean restart without experimental tables. Both rejected mismatched pre-tool, prompt and post-tool replies and recovered. The installed repair journal passed all 12 cases, including process exit before and after publication. These results precede the retry change.

- [x] Historical evidence from the deferred discovery prototype (not final combined-migration verification): The installed macOS arm64 wheel at `af1c04b3e4` replayed a pending discovery after a restart and 65,537 clock ticks. Forget revoked a ticket before the first action and again after reobservation. Pruning retained the pending delivery. A changed payload, duplicate, obsolete delivery and unconfirmed policy change left inventory unchanged. After shutdown the native writer had stored both actions from a post-tool request.

- [x] At `425292922b` on macOS arm64, force the 3.62.0 selection for a fresh install and removal from the 3.63.0 wheel. All five commands and their environment bindings used the packaged runtime. Removal preserved user settings. An upgrade from a matching 3.62.0 installation also passed. These checks do not cover all ten repair cases.
- [x] At `e6b2fc321a` on macOS arm64, check auto and force modes with the previous binary in the environment. All five installed commands and bindings used the packaged runtime. The parent environment stayed unchanged. The installed wheel matched all 1,271 Guard modules and omitted 31 retired modules.
- [x] Remove the unused Python registration preview from the installed client. At `406ece6de5`, the macOS arm64 wheel passed registered command, outage, stale Watch, repair and saved binding checks under both runtime selections. Only test fixtures request the legacy groups preview directly. A 3.62.0 resident can still echo an ignored override in that preview.
- [x] Verify nested Vitest and recovery on macOS at `b80f213646`. Both matching 3.62.0 and 3.63.0 pairs ran the clean test, refused invalid workspace and nested policies, then ran cleanly again. Automatic selection with the stale path chose 3.63.0 and passed the same sequence. Forced 3.62.0 with the new package refused the initial request. Program, catalog and trust digests all differed. Preserve the refusal.
- [x] Bind callback outcomes to the Rust handoff plan. In the installed worker at `b80f213646`, a saved block changed the response for `pwd` from a warning to a denial and left a different command unchanged. The worker used the exact lookup callback. Automatic selection with a stale runtime path produced the same result.
- [x] At `7d57ee286f`, both runtime selections passed all five installed removal cases. Both preserved user commands and exact backups for two harnesses, rejected reordered recovery and kept receipts until the original acknowledgement. The current wheel passed 20 repair checks and 12 journal and recovery checks.

### Platform and delivery checks

- [x] Exercise the standalone Watch handoff with the source adapter and both the 3.62.0 and candidate binaries. Each warned on eligible pre-tool use, blocked ordinary pre-tool use and prompts, and allowed post-tool observation. Repeat in the final wheel.
- [x] Drop the first shutdown reply with the 3.63.0 wheel built from `3f24238093` on macOS arm64. With a registered consumer the resident reported two pages, one record and one delivery failure before closing. Without a consumer both 3.62.0 and 3.63.0 retried the lost reply and closed on the second page.
- [x] Recheck publisher lifetime after the environment projection fix. At `f61aff68f3`, performance and all 72 native replay shards passed. At `8916db89ac` on macOS, removing a variable during collection left the publisher able to recover and stop. The forced older runtime rejected the current authority both with and without the interruption.

### Review and merge

- [x] At `de35223105`, GitHub reported 310 successful checks, 42 skips and zero unresolved threads. The Windows discovery job passed on rerun without changes. This result predates the resident handoff and saved environment fixes.

- [x] Check `4d73e6a59e` on PR #11095. GitHub reported 310 successful checks, 42 skipped and zero unresolved review threads. The required check, installation and removal, and the three previously failing coverage jobs passed. This result predates the writer and mixed-version changes.

- [x] Keep the migration and review fixes on one branch. The shutdown veto and both packaged contract checks passed at `12cd595290`. On macOS, interrupting a waiting lease propagated cancellation and reaped its child.
- [x] At `786682b61c` on macOS arm64, the installed launcher refused invalid workspace and nested project policies and recovered after restoration. The packaged, automatic fallback and paired previous selections passed. With both runtime selections, native removal deleted exact extensions and preserved modified copies and user settings.
- [x] At `830500c912`, both Windows jobs passed removal of both saved launcher variants and ran one read-only inspection each. On macOS the 3.62.0 client used the 3.63.0 runtime at `62c636e76e` for review. Changing the generation consumed the claim and restoring the generation did not permit replay.
- [x] At `62c636e76e` on macOS arm64, the installed client loaded the signed plan with both runtime selections, refused a changed operation after decoding and refused a changed config. Restoring the config allowed the original review. A separate check rejected a replaced request file. The wheel matched 1,275 Guard modules and omitted 31 retired modules.
- [x] At `038ec67c29`, each hosted Windows relay job passed 16 installed checks and ran the read-only grant inspection once. This run predates the removal assertions.

### Saved launcher compatibility

- [x] At `262a01bb9e` on macOS arm64, both runtime selections retained an already bound observation after expiry and launched no readback helper. With time remaining, both restored the transition and connector setup without changing the denial or approval ID.
- [x] Historical evidence from the deferred discovery prototype (not final combined-migration verification): The local `6f3c4c6d9a` wheel on macOS arm64 upgraded a table without a foreign key and replaced a stale trigger. It refused an altered record, a foreign epoch, a future tick, a divergent database copy and replay after deletion. Fresh discovery succeeded after deletion. The same database preserved ordering through a 3.62.0 write and a restart. The wheel matched 1,269 modules and excluded 30 retired modules.

- [x] At `9676b08fe3`, both runtime selections refused mismatched resident and standalone answers for pre-tool, prompt and post-tool events, then accepted the matching answer. Both preserved a symlinked configuration and skipped removal after a backup failure. The new runtime also passed the lifecycle stop and provisional manifest checks.
- [x] At `35e2283a3f`, the installed launcher accepted the managed suffix, rejected three altered tails and refused frozen positional launches. It deducted elapsed time and returned the expected missing-runtime message on deciding and passive events.
- [x] Historical evidence from the deferred discovery prototype (not final combined-migration verification): At `8a0c946a95` on macOS arm64, the installed candidate preserved newer catalog state across restarts and an update by 3.62.0 in the same database. A later retry after clock rollback required the policy barrier, applied once and kept the original observation time. The installed wheel matched 1,269 modules and excluded 30 retired modules. Six requests stayed ordered through two shutdowns.

### Combined build at `6964316fee`

- [x] Verify the installed macOS arm64 build against both runtime selections. All 1,269 Guard modules matched and 30 retired modules were absent. Upgrade, session refresh, uninstall, repair and ordered evidence across two shutdowns passed.
- [x] At `997dbb3bf1`, verify the installed resident preserves schema, revision, provider authority and actual observation time after restart when replaying an earlier admission from the same writer.
- [x] At `9676b08fe3`, the installed macOS arm64 resident kept the replacement writer's schema, revision, provider authority and observation time across a restart and a retry. Repeating the retry without stored order also preserved the row. A later admission from the same writer still applied.
- [x] On the same build, all 1,269 installed Guard modules matched and 30 retired modules were absent. Both wheels matched the 1,151 modules in the import audit. Upgrade from 3.62.0, session refresh, uninstall, journal recovery, repair and ordered delivery over two shutdowns passed. Both selections passed queue and removal checks. Windows observation checks remain separate. Forcing the older runtime during installation still failed the legacy probe.

### Combined build at `120be076ae`

- [x] Match all 1,269 installed Guard modules and exclude 30 retired modules on macOS arm64. Both wheel archives matched the 1,151 modules in the import audit.
- [x] Install 3.62.0, upgrade to 3.63.0 and uninstall. Session refresh kept a user hook and replaced four stale routes. Forcing the previous binary into the newer installation still refused the missing probe marker.
- [x] Exercise both runtime selections. Each passed the six queue cases, seven removal checks and six installed observation checks. The Windows owner-loss check skipped on macOS.
- [x] Verify ordered evidence across six resident requests and two shutdowns. The recovery and repair checks passed, including interrupted publication. Two cases warned about forking a multithreaded process.

### Earlier checkpoints

- [x] At `9b736d6fe2`, all 1,268 installed Guard modules matched and 30 retired modules stayed absent. The 3.62.0 to 3.63.0 upgrade and uninstall worked. Session refresh kept the user hook and replaced four stale routes. The forced older installer still refused the missing probe. Each runtime selection passed four installed observation checks and skipped the Windows check on macOS.

- [x] At `f743e8b77e`, 309 hosted checks passed and 41 skipped. Windows installed discovery passed for both runtime selections. The draft still needs review on the final combined revision.

- [x] At `64859689b4` on macOS arm64 the local ad hoc frozen bundle passed foreground shutdown after replacing the launcher with the bundled daemon. The installed wheel passed torn-line recovery, journal refusal and retry, legacy repair field validation and interrupted publication. These checks cover previously written bytes. They do not establish durability before the first journal sync.

- [x] On the macOS arm64 wheel at `66c4b94493`, verify the OpenCode bootstrap and nine source manifest roles. A one-byte edit to the lease transport changed doctor from active to broken. Restoring the bytes returned it to active. The normal 3.62.0 upgrade, session refresh and uninstall passed. Forcing the previous executable to install the new package refused the missing legacy probe before changing the config. All 1,267 Guard Python modules matched and the 31 deletions stayed absent.

- [x] Compare the hosted wheel from `f61aff68f3` with source. All 1,267 Guard modules matched and all 31 retired modules were absent. The Windows discovery jobs ran the installed hook observations with both runtime selections.
- [x] On the `8916db89ac` macOS wheel, verify acknowledgement withdrawal on owner exit with both runtime selections. On the current runtime, verify retirement with and without a writer, six requests across two orderly shutdowns and three ordered evidence records after restart.
- [x] At `8916db89ac`, verify normal upgrade from 3.62.0 and uninstall. Check standalone refusals, mismatched event rejection and fresh versus stale Watch responses with both runtime selections.
- [x] Reproduce a lost post-tool result on `8916db89ac`. At `6961d59888` the writer retained one record through three failed appends, but it still reported a successful drain after permanent refusal. At `4f1a5ef20c` the installed macOS runtime returned an incomplete drain on permanent refusal. Temporary refusal followed by recovery produced one confirmed success. Six resident requests preserved evidence order across two orderly shutdowns. Abrupt process loss before sync remains open.

- [x] Capture one real repair request with the current installation at `8916db89ac`. Replay on the current runtime, then with 3.62.0 selected and the verified bundled helper, then on the current runtime again. All three preserved the subject and file bytes and left the missing manifest absent.

- [x] At `8916db89ac`, include the workspace launch module in the compiler input manifest. All 14 manifest checks passed locally, including both failures from coverage shard 71 on `2bf8756dac`.
- [x] Verify 17 repair and inverse cases on the installed macOS wheel at `8916db89ac`. These cover replay, changed subjects, changed dependencies and expired inverse requests. Forcing 3.62.0 to install this package failed authentication during setup for all 17 cases.
- [x] On the same build, match 1,267 modules and exclude 31 retired modules. Both wheel archives matched the 1,149 modules in the import graph. Verify workspace binding, contained Vitest execution and both policy refusals, nine installed integration checks, seven removal checks per runtime and installed exports.

- [x] At `f097f91388`, compare the import graph with both macOS wheels. All 1,149 modules in the graph and its direct callers matched. The 42 hook-named modules had 133 direct importers. The shared process launcher had 30, including the scanner integration. This measures dependencies, not execution coverage.
- [x] On that installed build, admit a real resident workspace plan, check the publish suffix, reject seven altered requests and admit the original again on both runtime selections. Verify both Linux shell spellings, cross-platform refusal, bootstrap prefixes and scratch rejection in the verifier. The Linux sandbox itself still needs a Linux host.
- [x] Run the contained Vitest project on the current wheel. It completed cleanly and stopped for invalid policy in either directory. Separate standalone project samples on the previous wheel required review before launch, so they do not demonstrate a successful workspace run.
- [x] Verify all 1,267 installed Guard modules and the absence of the 31 retired modules. The first daemon call timed out before the replay attempt. All nine checks passed on retry with the original timeout. Seven removal checks per runtime and the export checks passed.

- [x] At `90027fa042`, verify retirement on the installed macOS wheel. The publisher without a consumer and both daemon workers withdrew their acknowledgements in under 0.1 seconds each. Both workers had a consumer, including the worker without an activity writer. Both confirmed quiescence with zero drain failures.
- [x] Remove a disposable environment variable while the installed publisher collects observations. The current publisher became ready on the next capture and stopped cleanly. The forced older binary stayed alive but reported `native_command_control_authority_not_current` both with and without the interruption. Both runtime selections left a live writer's acknowledgement intact and withdrew it after owner exit.
- [x] On the same wheel, verify the normal upgrade from 3.62.0 and uninstall, eight repair checks, 14 recovery cases and session refresh. Both archives excluded retired modules. The Windows jobs at `0219a147f4` passed all three installed checks on each runtime, including descendant retirement after owner loss.

- [x] On the installed macOS arm64 wheel at `90027fa042`, restore a refused journal and submit the receipt twice. The earlier wheel suppressed both retries and stored nothing. The new writer persisted one decision and suppressed one duplicate. Process death before the append remains open.
- [x] Check the 12 structured delivery cases against the packaged table. Both runtime selections withheld output for Pi and OMP on the tested workspaces, including expired requests. With a variable removed during legacy Cursor environment capture, a read returned denial and the observer returned an empty response. The managed descriptor launch also passed.
- [x] Match all 1,267 installed Guard modules and exclude all 31 retired modules. Nine installed integrations, seven removal checks per runtime, export, approval, ownership and type checks passed.

- [x] Hosted checks at `6bf99a5d15` finished with 310 passes and 42 skips. The installed Windows jobs passed all three hook checks on both runtime selections.
- [x] At `2a224f48bf`, share the Rust activity field layout, receipt link and writer input names across both evidence paths. The release build, ownership checks and Python type checks passed. The combined wheel at `90027fa042` passed all 12 writer checks on each runtime.

- [x] At `aa63d4253b`, verify the Rust reply contract on the installed macOS wheel. Reject discovery on a pre-tool reply, a rewrite without a sink, mismatched local rule flags and numeric flags. All 1,267 Guard modules matched the source archive. All 31 retired modules were absent. Nine installed checks, seven removal checks per runtime and the export checks passed.
- [x] Check 64 harness spellings, queue bounds and expired handoffs with both runtime selections. Feed the installed client two real replies from a matching 3.62.0 installation. With the same request and receipt IDs, the client accepted the requested harness, refused the other harness and accepted the next live reply. Forcing the older binary into the new package still failed to publish a snapshot.
- [x] Verify the previous hosted commit `5bc210e1e8`. All 310 passing checks and 42 skips apply to that commit alone.

- [x] Run the same 11 recovery cases on the original 3.62.0 installation and the 3.63.0 wheel at `bddeb4318b`, each with its matching runtime. Both recovered after publisher exit, retained committed changes, rejected journal replacement and resumed interrupted restoration. Both logged two warnings about forking a multithreaded process.
- [x] At `5bc210e1e8`, both Windows installed jobs passed all three hook observation checks, including termination of the job holder and descendant after owner loss.

At `dc80c1cd87`, 434 installed tests passed, 1,294 modules matched source, all 27 routes used the resident and evidence remained ordered across upgrade and restart. At `629158e24e`, all 1,290 modules matched, 27 probes reached the resident and eight daemon fault scenarios passed.

- [x] At `ec809dfbe1`, both Windows installed jobs confirmed that owner loss ends the job holder and its descendant. Keep private grant handle checks separate.
- [x] At `eef75e46cc`, send a pre-tool request through the installed worker for each registered adapter. All 18 direct routes reached the resident. A direct Paseo request was refused. Paseo delegates to provider hooks, so this does not verify a Paseo installation.
- [x] At `bddeb4318b`, compare the installed approval plan with ten decisions from the current resident. Both 3.62.0 and 3.63.0 issued stable and changed tokens. The plan rejected missing and changed tokens for unleased reviews. The earlier resident lacks `review_bind`, so the installed check uses the token interface shared by both versions.
- [x] Verify the rebuilt macOS wheel at `bddeb4318b`. All 1,266 Guard modules matched and 31 retired modules were absent. Nine installed checks passed. Both runtime selections passed seven removal checks and the installed publication and refusal checks. The Windows job lifetime check remains a hosted check.

- [x] At `8d2d9dc2fd`, verify queue continuity from 3.62.0 to 3.63.0. Four submissions across the upgrade reused one request ID and left one stored row. The installed upgrade, uninstall and 14 recovery checks passed.
- [x] Check failure negotiation and workspace refusals on the installed macOS wheel at `eef75e46cc` with both runtime selections. Nested, numeric and string markers returned the full refusal. Only the daemon's boolean marker selected the compact response. Mutating the first refusal left the next response intact.

- [x] Define the failed approval wait, operation status and terminal launch refusal in Rust. Supply worker diagnostics for invalid handoffs, exact command failures and unavailable rewrites from the packaged plan.
- [x] Verify the installed refusal plan against the native runtime at `d0c5bf50fa`. The macOS wheel matched all 1,266 Guard modules and excluded 31 retired modules. Nine installed checks passed. The runtime scope check passed after separating lifecycle gate lookup from the removal sweep. The subsequent worker change restores the named containment failure constant using the same projected value.

- [x] Verify the shared Rust grant planner on the installed macOS arm64 wheel at `cdddce8274`. With both current and 3.62.0 runtimes, a valid grant survived recheck, a shared credential directory received no state path, and redirecting home, replacing the state directory with a link, stopping the helper or revoking the grant prevented use. Restoring the original directory restored the valid grant. Run these checks in the existing Linux and macOS installed jobs.
- [x] Compare the same wheel to the source archive. All 1,266 Guard Python modules matched and all 31 retired modules were absent. Both runtime selections preserved launch targets. The current resident returned a committed queue answer and refused a lost reply without a second write.
- [x] Verify termination on the local frozen build at `8b317eb61d`. The native daemon passed the public health check, journaled its own process ID with reason `signal_term` and terminated by that signal without fallback. This leaves the separate interrupt and signing checks open.

- [x] Verify launch manifest selection on the installed macOS arm64 wheel at `144c4627fa`. All 1,266 Guard Python modules matched the archive and the wheel omitted all 31 retired modules. The native adapter and 3.62.0 explicit path protocol preserved launch arguments in both home modes with ordinary and symlinked configuration paths. The installed integrity check passed.
- [x] On that build, verify the normal 3.62.0 upgrade and uninstall, 14 repair and 14 recovery cases, backup preservation on removal and snapshot observations on both runtimes. SessionStart replaced four stale routes and preserved the user's hook. The stopped observer and four invalid configurations failed closed. The current resident passed the queue retry, lost reply and one-time Bash consent checks.

- [x] Verify the installed queue at `d27acdb07c`. The current resident returned the request ID and rendered answer without a dashboard row. A retry reused the same request. Losing the committed reply blocked the command without repeating the write. The preceding candidate resident returned its original row to the new package. The installed Bash sink also passed the one-time consent and replay check.
- [x] Verify queue continuity across the supported upgrade at `144c4627fa`. Two reviews with the 3.62.0 package and its resident and two more after restarting on 3.63.0 reused one request ID and left one stored row.
- [x] Verify queue recovery after forcing the 3.62.0 resident with the new library at `eef75e46cc`. The command authority differed. The mixed pair refused the request with `native_command_control_authority_not_current` and left the original row intact. Restoring the matching runtime reused that request twice without adding a row.
- [x] Confirm grant revocation after resident restart and run nine installed evidence cases on the same wheel. The grant recheck and subsequent lookup both refused the revoked grant.

- [x] Remove the duplicate local CLI reply wrapper and use native grant rules for earlier residents. Confirmed an allowed script's grant against a real store. After closing the resident and changing the grant to blocked, the launch recheck rejected the change and a new lookup reported the block.
- [x] Verify the grant transition on the macOS arm64 wheel at `1b1ea13718`. The store confirmed an allowed grant, rejected the changed grant before launch and blocked a subsequent lookup.
- [x] Exercise snapshot publication with the same wheel and both the matching runtime and 3.62.0. Both accepted valid observations and dropped invalid optional fields. Verify removal preserves user hooks and the original backup. Check that interrupted publication can recover, committed changes survive restart and recovery preserves foreign edits.

- [x] Project authority repair modes, harness and surface restrictions, and timeout limits from Rust. Preserve refusal precedence and the lock around inverse capture.
- [x] Define accepted publication and commit replies in Rust. Only explicit null permits legacy inverse preparation or retirement. A receipt without a marker still supports the intermediate writer. Invalid markers leave the inverse intact. All 13 source integration cases passed with the release runtime from `1817d62ae9`.
- [x] Check the installed macOS arm64 wheel at `4dd49e29fd`. The packaged contract matched the runtime output and 14 repair cases passed. A separate 3.62.0 installation upgraded to the candidate and uninstalled successfully.
- [x] Move the earlier resident's manifest write plan into Rust. The installed wheel at `f5f65898fc` rejected all three independent changes to the pending configuration, manifest and receipt. Planning left the missing manifest absent and the journal untouched. Publication, recovery, refusal and real daemon delivery passed. Repeat the installed checks after narrowing the transport arguments.

- [x] Move manifest and key diagnostics into the Rust observer and repair request operations. Remove the Python message table and unused publication callbacks. All 50 selected Rust tests and 31 source tests passed, including a missing review key and compatibility with earlier replies.
- [x] Repeat the installed observer stop check at `1b1ea13718`. The transaction acquired the lifecycle lock. A pre-set stop signal refused observation and left the installed configuration unchanged.
- [x] Share Rust's evidence recovery decision across the daemon and compatibility client. All 33 Rust and 152 source tests passed, including ownership changes during recovery and delayed replies that never carried the current acknowledgement.
- [x] Compare all 1,258 installed Guard Python modules with the source archive at `7e06e40c2a`. Both package checks and all 27 resident probes passed. The matching runtime passed 1,715 tests with four skips. The earlier runtime passed 1,714 with five skips. A lost response after commit and a pre-send retry preserved two receipts and two activities. A separate restart between receipt and activity linked the activity to the original receipt without resubmission.

- [x] Retire the Python daemon start command builder and cache. Exercise the Rust operation directly with an explicit home, each legacy home variable and four competing recovery requests. All 44 selected source tests passed.
- [x] Repeat the six fallback isolation cases on the installed macOS arm64 wheel at `5394009658`. Workspace import isolation, both altered bridge commands, manifest replacement, directory aliases and interpreter replacement passed. Four more cases passed for input and output bounds, timeouts, inherited pipes and supervisor exit.
- [x] Verify the same wheel after the session acknowledgement fix. All 1,267 Guard modules matched source and all 30 retired modules were absent. Eleven launcher checks passed. The earlier runtime kept both launches in quarantine. The current runtime cleared each one only after it exited.
- [x] On that wheel, verify grant revocation after restart, nine evidence cases, 14 repair cases and 14 recovery cases. The normal 3.62.0 upgrade and uninstall succeeded. SessionStart refreshed four routes and preserved the user's hook. The forced pairing of the earlier binary with the newer package still refused installation.

- [x] Remove the second attribution request for older or unavailable input readers. Share the Rust override rule with native admission. All 30 Rust and 320 source tests passed, including competing markers, stdin capture, CLI call budgets and structured outage delivery. Type, ownership, capability and I/O checks passed.

- [x] Remove blocking writes from the older launcher path. Rust defines launcher arguments, output limits and timing defaults. All 24 Rust and 57 selected source tests passed, including cancellation before the closing byte in both modes. Six source cases were deselected. The Python process supervisor remains in scope.

- [x] Remove the separate SessionStart transport and derive launch eligibility and response handling from the Rust contract. All 54 Rust and 35 selected source tests passed, including reentrant sessions. Fifteen source cases were deselected. Type, capability, I/O and ownership checks passed.
- [x] Verify the local macOS arm64 frozen directory build at `8b317eb61d`. The stale Codex bridge returned 2 with stdin still open and printed the repair hint. The stale Claude daemon route returned 2. Cursor refused an unknown script with 3, blocked a pre-read with 2 and completed the post-shell notification with 0. The bundled runtime passed manifest verification. The installed wheel matched all 1,266 Guard modules and omitted the 31 retired modules.

- [x] Share Rust's allowed evidence methods, response fields and standalone activity routing with the compatibility transport. All 95 Rust and 264 source tests passed, including rejection of unrelated writer methods, failed tool events on both protocols and oversized submissions.

- [x] Enforce journal retirement in Rust. A separate cleanup request must find a committed publication or a verified inverse with matching proof and restored files. Reject incomplete commit replies before legacy cleanup. All 233 native transition checks and 12 source checks passed.
- [x] At `bddeb4318b`, the current installed runtime passed six recovery cases covering interrupted repair, resumed restoration, a tampered journal and same-byte replacement. Both process exit cases warned about forking a multithreaded process. Both runtime selections passed six removal checks, including a symlinked configuration and an unavailable backup directory.
- [x] Use Rust's capability directory rules, receipt-only field and authority timeout in the contained callback. The 22 Rust and 386 source tests passed, including a Node build denied only in the planned project directory.
- [x] Exercise the source callback against the current runtime. A real Vitest run passed in a subdirectory. Invalidating either directory's policy after the wrapper decision blocked the resolved command.
- [x] Verify the installed macOS arm64 wheel at `d03742f615`. Both runtime selections returned the worker route without replacing the resident. The current runtime ran Vitest in the selected directory and blocked it when either directory's policy became unreadable. All 1,267 Guard modules matched source, all 30 retired modules were absent and the packaged contract matched Rust.
- [x] Verify the same wheel after upgrading from 3.62.0. Installation and uninstall succeeded. Separate checks passed for grant revocation, evidence delivery, 14 repair and 14 recovery cases, session refresh, observer shutdown and removal with backup preservation.
- [x] Remove five separate Python writer methods. Rust selects the activity and receipt fields for combined and split writes. Test every projected frame against the native decoder. All 75 Rust and 200 source checks passed.
- [x] At `0a905400c9`, the installed writer committed a receipt and stopped. The replacement linked exactly one activity to the original receipt. It accepted and deduplicated zero new receipts. Separate lost-reply and refused-send probes produced two verdicts, two receipts and two activities.
- [x] At the same commit, all 1,259 installed Guard Python modules matched source. Both wheel checks passed and all 27 probes used the resident. The current runtime passed 1,558 tests with four skips. The earlier runtime passed 1,557 with five skips. These suites included posture queries, counter bounds, frozen forwarding and contained grants.
- [x] Use one Rust retry schedule and set of outage codes for contained execution. Rust supplies the receipt fields, permitted replies and refusal messages. All 11 Rust and 355 source tests passed, including approval privacy and slow readiness. The callback transport still runs in Python.
- [x] Derive the unreachable writer health report and transport deadlines from Rust. All 73 Rust and 201 source tests passed, including the resident replacement case. Type, capability, I/O and ownership checks passed.
- [x] Bind the Windows holder acknowledgement and evidence writer routes to the Rust contracts. Shared pipe tests reject oversized, duplicate and nonboolean replies. All 96 native and 174 source checks passed.
- [x] Retire the bounded launcher and use Rust launch modes, workspace routes and grant eligibility. All 161 native and 189 source checks passed. The type, capability, ownership and I/O checks passed.
- [x] Remove the separate Python repair inspector. Rust refuses relative installation paths and executable paths that cannot be represented exactly. Bound the resident request by the original deadline. All 21 Rust and 13 focused source checks passed. Lifecycle verification remains open.
- [x] Use the native daemon's version routes, live review event, worker route and time limit. Reject malformed signed projections even when they carry raw input. All 19 native and 70 source checks passed.
- [x] Share one bounded transport for workspace publication and legacy Windows receipt retirement. Rust supplies both frame contracts. All 35 native and 155 source checks passed. Include both callbacks in the installed upgrade checks.
- [x] Derive the Windows readiness command and response fields from the native lease implementation. Share the bounded pipe with the review fence. Use the same Rust limits for workspace observations and refusals.
- [x] Retire the separate Python launcher bridge and bind frozen Cursor launches to the Rust plan. All 46 native and 84 source checks passed. Three installation cases remain pending host account recovery.

- [x] Verify the installed candidate at `f1471b0730`. All 1,269 Guard modules matched source. Both wheel checks passed. The matching runtime passed 1,338 tests with four skips and the earlier runtime passed 1,337 with five skips. All 27 resident probes passed. Losing a reply after commit and retrying a pre-send refusal preserved two distinct receipts and activities. This does not prove recovery before commit.
- [x] Remove Python publication of frozen runtime copies. Rust checks the directory chain even when reusing verified bytes. Only the running executable can publish itself. Native tests cover changed bytes, cache reuse, permissions and redirected directories. The earlier binary passed 82 source checks and skipped self-publication. Three installation cases still require account lookup.
- [x] Retire the dedicated Python removal parser. Rust defines the command and its options. Bind the shutdown reply to the removal report and requested flags. All 15 native and 53 source checks passed, including conflicting replies on partial and preview reports.
- [x] Share the Rust relay eligibility plan between worker and pause delivery. Derive witness fields from the store and validate scalar settlement replies against the terminal reuse contract.
- [x] Bind unleased reviews to every field of the Rust projection, including the business identity and CLI revision. Reject a reply with a changed marker even if its request ID matches. All 25 native and 218 source checks passed.
- [x] Verify the installed candidate at `515d7ec77d`. All 1,271 Guard modules matched source and both wheel checks passed. The matching and earlier runtimes each passed 1,297 tests with four skips. All 27 probes reached the resident. A lost reply after commit and a pre-send retry preserved both verdicts and produced two distinct receipts and activities.
- [x] Derive the adapter envelope fields from the Rust serializer and share its wire limits and tags with the host. Both sides reject duplicate fields. Digest references resolve only against values. After correcting the packaged decision error prefix, 24 Rust checks passed. The adapter and decision suites passed 213 and 315 checks respectively.
- [x] Move claimed retry deferral and settlement timing into the Rust handoff plan. A changed binding discards staged activity without spending the approval. Inspection delivers the staged activity once without spending. All 11 native checks and 209 source checks passed.
- [x] Retire the Python hook decision client. Rust defines the review request, reply shape and fallback order. The shared transport verifies the response binding. All 148 native and 315 source checks passed, including 32 fallback checks repeated after tightening link handling.
- [x] Share the Rust outage delivery plan across both worker entry points and use the Rust attempt order for CLI exceptions. A completed structured response must match the settled answer and the fixed destination overlay. Reject contradictory fields without replaying evidence. All 77 native checks and 473 source checks passed.

- [x] Verify the installed build at `f042511e0d`. All 1,273 packaged Guard modules matched source. Both runtime selections passed 1,201 checks with four skips each. All 27 routing probes reached the resident. A lost reply after commit and a separate pre-send retry produced two activities and two receipts. Both archives passed the retirement gate.
- [x] Retire the standalone Python launch refusal module. Rust supplies the supervised child names, grace period, replacement decision, exit status and diagnostic. The daemon retains its process clock and applies the packaged plan if the launcher cannot run.
- [x] Verify the macOS arm64 release wheel at `1817d62ae9`. All 1,266 installed Guard Python modules matched source and all 29 deleted modules were absent. The source still contains 44 Guard Python paths with `hook` in their name, totaling 11,954 lines.
- [x] Exercise that wheel against the matching runtime. Repair, interrupted publication, evidence receipts, grant revocation, removal and OpenCode recovery passed. Two SessionStart refreshes preserved the user hook and restored four managed routes. A supervised child logged the refusal and exited with status 75 after 90 seconds. Snapshot publication passed with both the matching runtime and 3.62.0.
- [x] Verify the installed macOS arm64 wheel at `b303dbbe92`. All 1,266 Guard Python modules matched source and all 29 retired modules were absent. The packaged evidence rules matched the Rust output. Nine cases passed with the matching runtime and five with 3.62.0. A replacement resident linked the pending activity to the stored receipt without resubmitting it.
- [x] Run 14 additional installed cases at `b303dbbe92`, including interrupted publication, tampered inverse data, foreign edits and replacement of a file with identical bytes. Recovery preserved the replacement and resumed after a partial restore.
- [x] Check the packaged launch trace contract at `c6e052692f`. All 1,265 Guard modules matched, 30 retired modules were absent and nine checks passed with the matching runtime.
- [x] Verify recovery when launch records share a numeric ID. At `93c3c38816`, 3.62.0 left both launches in quarantine. The current binary confirmed one and kept the live launcher blocked until it exited. All 11 current integration cases passed. Standalone recovery on 3.62.0 remains unsupported. Three of five launch checks failed because it lacks launch announcements and survivor checks.
- [x] Verify the installed macOS arm64 wheel at `93c3c38816`. The upgrade from 3.62.0 and uninstall succeeded. Nine evidence, 14 repair and 14 recovery cases passed. Grant revocation blocked launch after restart. Session refresh preserved user hooks, and the observer stopped after cancellation.

- [x] Retire the Python review lease module. Rust defines lease eligibility, helper limits and fence request routing. A zero-duration acknowledgement or an eligible review without a confirmed lease requires comparison of committed bindings. All 36 native and 204 source checks passed, including mixed-version contention and refusal paths.
- [x] Share Rust receipt flags and completion fields with the edge transport. All 60 native and 291 source checks passed, including rejection of a numeric substitution in a boolean observation. The 109 envelope and environment checks passed again after preserving legacy field order.
- [x] Retire the Python workspace convergence module. The Rust driver supplies the cold-start, receipt recovery and observation rules for both readiness paths. Seven native checks and 136 source checks passed with two source skips.
- [x] Retire the Python exact-command module. Rust defines lookup and completion rules, including the requirement to retain an identified command even without an initial edge hint. All 83 native and 429 source checks passed. The expanded lookup and deadline suite passed 38 checks.
- [x] Check the installed package at `16ab93e1c5`. All 1,276 Guard modules matched source. Both runtime selections passed 1,079 checks with two skips each. All 27 probes reached the resident. Losing the reply after commit and retrying a separate pre-send refusal produced two receipts and two activities. The retirement gate passed for both archives. The broader source search still found 132 candidate files, including shared code.
- [x] Derive renderer request sizes, probe timeouts, failure routes and site review selection from Rust. Preserve static transport ceilings for the adapter and renderer. All 114 native checks passed. Source checks passed 533 cases with two skips.
- [x] Share evidence consumer capability checks and drain budgets through the Rust delivery contract. A publisher with only Windows support cannot issue a receipt for a Unix lease. All 98 Rust checks passed. The source suite passed 176 checks with 10 skips, then all six receipt cases passed including the added downgrade case.
- [x] Retire the separate Python removal preflight and workflow modules. Rust supplies the start schema, controller routes, limits and receipt recovery order. Test the final encoded size and reject incomplete or reordered acknowledgement scopes. All 72 Rust tests and 143 source tests passed. The five previously failing removal cases still need a working lifecycle host.
- [x] Remove the Python direct route module and use Rust dispatch plans for worker reviews. The pre-tool gate now fails if the dispatch entry point disappears. All 101 native and 327 source checks passed.
- [x] Retire the Python execution environment module. Rust defines lookup fields, presence markers, exclusions and the unverified stamp. The caller keeps the full environment digest local. All 36 native and 291 focused source checks passed.
- [x] Recheck Watch on the installed macOS wheel at `6731cf3640`. All eight launch cases passed with inherited Git settings excluded from the synthetic launch. Watch retained the workspace containment reason, named the affected executable and advisory, reported that strict mode would block and let the executable finish. The forced 3.62.0 resident with the newer library refused that launch as unavailable.
- [x] On that wheel both runtime selections passed removal with backup, lost reply recovery and receipt retirement.
- [x] Exercise the source CLI with a disposable approval gate. Missing proof and a grant for stopping the daemon left the settings unchanged. A fresh removal grant removed Guard entries and preserved the user's hook. Preview and noninteractive refusal passed.

- [x] Retire the Python review facts module. Rust supplies the input aliases, budget scales and two mutually exclusive evidence variants. Thirty Rust and 444 source checks passed.
- [x] Use Rust reader capabilities and size limits for CLI capture. The older attribution path now receives only marker presence. Forty-three Rust and 171 source checks passed.
- [x] Retire the Python evidence batch decoder. The shared transport checks the Rust diagnostic contract before using an observation or shutdown proof. All 104 native and 269 source checks passed.
- [x] Retire the separate Python posture queries. Rust selects the request fields and the explicit boolean that permits each action. All 84 native and 361 source checks passed.
- [x] Exercise both posture queries and evidence counter bounds on the installed macOS arm64 wheel at `4b1f5e728a`. With both 3.63.0 and 3.62.0 selected, block and sandbox actions stayed terminal. Per-harness recording overrides worked in both directions. The evidence cursor accepted the unsigned 64-bit maximum, rejected overflow, negative, boolean, fractional and regressing counters, and accepted a fresh epoch.
- [x] On the same wheel, verify six removal cases with each selection, including absent proof, a grant for a different action, successful removal, preview, backup and receipt recovery. Both selections passed grant, manifest and restricted Git checks. All eight current launch cases passed. All 1,266 Guard modules matched the archive and all 31 retired modules were absent.

- [x] At `8624b037d9`, both wheels passed the retirement gate and all 1,283 installed Guard Python modules matched source. The macOS wheel passed 939 tests with two skips each with the current and earlier runtimes. All 27 probes used the resident. The lost-reply and refused-send sequence preserved two receipts and two activities across replacement.
- [x] Check the installed removal prompt in isolation. Inline and oversized plans both refused noninteractive input and a wrong phrase. The CLI preview preserved both hooks. The live CLI stopped before confirmation because the host could not resolve its user account.
- [x] Check the installed removal CLI at `5394009658`. Preview and refusal without a terminal both left settings unchanged. Four more removal cases passed for backup, lost replies, symbolic links and backup failure. Interactive approval is still open.
- [x] Bind direct review replies to the requested harness and canonical event. Rust supplies the exceptions for receipt-free replies and shares event aliases between worker and direct requests. The focused runs passed 22 native and 565 source tests.
- [x] Retire the Python removal prompt module. Rust supplies the terminal transport limits, required capabilities and refusal messages. Only a successful foreground prompt confirms removal. Six native and 67 source cases passed.
- [x] Replace the Python edge field lists with a Rust reply contract for current and earlier residents. The shared decoder rejects unexpected fields, malformed optional stamps and missing classifications. Fourteen Rust and 532 source checks passed.
- [x] Use the Rust event aliases and edge capability contract during resident negotiation. Reject a mismatched event reply and preserve possible post-tool writes. Fourteen native and 356 source tests passed, including extension rules for `pre_tool_call`.
- [x] Remove the Python failure bridge. Route generic failures through the Rust availability renderer and send the Rust-defined request to earlier bridge residents. The focused runs passed 40 Rust and 206 source tests. The source retirement gate covers the failure bridge, direct result validator and admission planner.
- [x] All eleven Hermes installation, removal, probe and receipt cases passed on the installed macOS wheel at `1b1ea13718`.
- [x] Check the retirement ledger against the pure and native wheels at `eef75e46cc`. All 1,266 installed Guard Python modules matched source and all 31 retired modules were absent. Repeat the archive check if the package changes.
- [x] Share the Rust outage activity decision across missing edges and missing event metadata. Preserve a matching recorded stamp across reentry and ignore a foreign stamp. The six source suites passed 155 cases after correcting two mismatched event fixtures and rerunning both affected suites.
- [x] Keep the frozen fallback synchronous and execute the verified runtime without publishing a copy under the supplied home. Rust checks the home, marker and elapsed budget before dispatch. The older bridge still needs the parent to reject invalid homes. The focused runs passed 33 Rust and 171 source checks.
- [x] At `84861b0315`, the installed package passed 912 checks with two skips apiece using the matching binary and the earlier `97fdd1db07` runtime. Only the matching binary advertised frozen forwarding. Both ran the frozen launch cases without publishing a runtime copy. After a lost reply and a separate pre-send refusal, the upgrade test counted two activities and two receipts.
- [x] Remove the unused Python Cursor health query and the standalone installation wrapper. The test fixtures invoke the native transaction directly. Rust supplies the frozen reply rules. The 69 distinct native checks and 83 source checks passed, including duplicate and contradictory permission cases.
- [x] All 17 Cursor launch, installation, state and headless cases passed on the installed macOS wheel at `1b1ea13718`. Recheck synchronous runtime selection on the final build.
- [x] Retire the separate Python review input builder. Rust supplies the adapter and queue framing, byte reserves, connector fallback order and exact root substitutions from the envelope redactor. Nested inputs stay intact or fail closed. The focused checks passed 24 Rust and 154 source cases with two harness-specific skips.
- [x] Bind worker outage replies to the Rust event identity even when the daemon omits event metadata. Keep the original evidence attempt across server exceptions. Rust skips submitted and uncertain activity and permits a first write after a pre-send refusal. The focused suites passed 21 Rust and 188 Python checks.
- [x] Retire the separate Python CLI emission adapter. The Rust renderer supplies delivery modes, loss-marker eligibility and standalone upgrade settings to the shared transport. Seventeen native and 133 source checks passed, including escaped and cyclic documents, earlier resident replies and expired deadlines.

- [x] Carry evidence uncertainty across CLI fallback and policy refresh. Rust projects send refusals, acknowledgement eligibility, direct retries and outage activity. Remove the separate Python post-tool evidence policy module.
- [x] Share the Rust worker failure reason and exception code with the offline CLI. Project the output budget and destination expiry decision with the offline contract.
- [x] Check both packaged projections against Rust and exercise the worker with the earlier resident. Four native tests, 263 mixed-version tests and 87 ownership checks passed. The source and I/O ownership gates passed.
- [x] Retire the Python direct reply validator. Rust supplies the exact answer and deferral shapes, route names, operation schemas, restart eligibility and status rules for the shared transport. The direct lane, legacy clients, admission request IDs and worker continuation checks passed 96 Rust and 237 source tests.
- [x] Move legacy approval continuation selection into the Rust handoff. The transport rechecks the deadline after an oversized completion request, before any scalar spend. Sixteen Rust tests and 129 source tests passed, including a deadline expiring during encoding.
- [x] At `36b52d08f9`, stop the resident after confirming the write and discard its answer. Read-only fallback left one receipt and one activity. After library replacement a pre-send refusal retried once and produced exactly one more of each. Stopping before commit in a separate earlier-runtime probe lost the queued record. The committed-write proof does not establish durability for in-memory records.
- [x] At the same revision, 510 installed checks passed with each runtime selection. All 27 corpus routes used the resident. The warm upgrade retired the previous library and resident. The older daemon replaced its evidence relay and retained both activities.
- [x] Share direct capability dependencies and the contained grant contract with Rust. Reject a continuation without route support and a grant with a conflicting sandbox verdict. The focused suites passed 34 Rust and 194 Python checks.

- [x] At `97fdd1db07`, 45 native tests passed. The installed wheel passed 432 cases including all six previously failing inline isolation cases. Another 190 checks passed with an older runtime. The preceding resident explicitly rejected the scoped inline operation. Library replacement preserved verdicts and two distinct activities.
- [x] Repeat installed Git inspection after group lookup recovered. On the macOS arm64 wheel at `cdddce8274`, the current runtime inspected ordinary and linked repositories without running configured helpers. Six removal cases passed with each runtime.
- [x] At `6731cf3640`, both installed runtime selections passed ordinary and linked Git inspection, grant rechecks and launch manifest selection on macOS arm64. The 3.62.0 resident lacks `restricted-backend-v1`. Removing the bundled supervisor manifest stopped execution. Restoring it let the same plan run with the same resident. Both Git cases now run in the existing macOS job.
- [x] Compare the same wheel to its source archive. All 1,266 Guard Python modules matched, the 31 retired modules were absent and the offline contract matched Rust. The current runtime also passed installed queue delivery and daemon replay rejection.

- [x] Move workspace coverage reads into the Rust publisher program. Recheck membership after each unlocked probe. Six Rust transition tests and 79 publisher tests passed locally, with two skips.
- [x] Check input normalization in Rust and verify that missing proof leaves the direct lane closed. The wheel at `4bb0f411eb` matched 1,290 source modules. Its publisher, evidence and CLI checks passed 288 tests with 11 skips. All eight daemon fault scenarios recovered.
- [x] Verify the expanded binding on the combined wheel at `690fbc3f42`. Both runtime selections passed 56 focused checks with 10 platform skips each. These covered home paths, harness postures, sink arguments, an unavailable helper and a variable removed during environment collection. The Rust publisher passed eight tests. The installed removal check failed separately on both selections.
- [x] At `690fbc3f42`, 289 installed publisher, evidence and CLI checks passed with 11 skips. All 1,290 packaged Python modules matched source. The resident handled all 27 routing probes. Ordered evidence survived shutdown and library replacement, and eight daemon fault scenarios recovered.
- [x] Bind saved decisions in Rust for current and earlier publishers. At `3029464734` both runtime selections passed 94 checks with 10 skips each. Installed publisher, evidence and CLI checks passed 292 cases with 11 skips. All 1,290 packaged Python modules matched source.
- [x] Remove duplicate approval fact validation from the Python publisher. Three Rust review tests passed, including malformed and oversized working directories and unknown source and mode values.
- [x] At `5ec080ce92` both runtime selections passed 659 installed checks each. Publisher, CLI and evidence tests passed 297 checks with 11 skips. Evidence survived library replacement and restart. All eight daemon fault cases recovered.
- [x] Share the Rust planner order and outage reply rules with packaged clients. Twelve native command tests passed with the caller's home supplied as in production. An earlier runtime passed 199 source checks, excluding nine live sandbox cases.
- [x] At `34729e4468`, 292 installed checks passed with 11 skips, including passive silence, event aliases and denial documents with a successful exit. Both runtime selections passed 94 focused checks with 10 skips each. All 1,290 modules matched source, 27 probes reached the resident, ordered evidence survived restart and library replacement, and all eight fault scenarios recovered.
- [x] Move revision, approval, managed view and saved state reconciliation rules to the Rust publisher. Three Rust checks passed, including a comparison against the packaged program. The source suite passed 107 checks with 10 skips, including a relay view changing from a boolean to an integer.
- [x] At `2c75b0001f` both installed runtime selections passed 107 checks with 10 skips each. The installed publisher, CLI and evidence suite passed 292 checks with 11 skips. All 1,290 modules matched source and all 27 routing probes reached the resident. Six native requests produced two ordered activities at first shutdown and three after restart. Library replacement preserved both verdicts and eight fault scenarios recovered.
- [x] Check the combined changes through `515902015b` against the relay projection at `afd5e0f89d`. The merged source tree passed 107 checks with 10 skips using the previous combined wheel's command resources.
- [x] Precompute worker replies in Rust when both renderers are unreachable. Eight Rust tests checked the packaged projection and related delivery contracts. All 116 focused source checks passed, including exact permission routing, alias denials, activity deduplication and expired structured destinations.
- [x] Bind queue delivery to the Rust channel for the answering harness. Earlier clients use the packaged channel map without a helper process. Seven Rust checks and 125 focused source checks passed, including mismatched channels, live waits and notice key deadlines.
- [x] At `5009a1fc93` both installed runtime selections passed 241 worker and delivery checks each. The publisher, CLI and evidence suite passed 292 checks with 11 skips. All 1,290 installed modules matched source. All 27 probes reached the resident, and library replacement preserved both verdicts and records.
- [x] Project workspace registration, coverage, retry and wait order from Rust for both publisher protocols. Sixteen Rust checks covered the daemon, driver and packaged projection. The source suite passed 75 checks, including closure between a nudge and a condition wait.
- [x] Remove helper launches for old client handoffs and terminal exact-command results. Rust projects both plans from the resident functions. Seven Rust and 194 source checks passed, including mismatched completion stamps, expired Watch responses and denial ordering. The workspace readiness tests now type-check.
- [x] At `8ad3bfe436`, both installed runtime selections passed 251 handoff and workspace checks each. The publisher, CLI and evidence suite passed 292 checks with 11 skips. All 1,290 modules matched source. Library replacement preserved both verdicts and two distinct activities.
- [x] Share the Rust workspace protocol between readiness and preparation. Use Rust retirement rules when a legacy evidence consumer stops. A failed page, an outstanding store error or missing nonzero totals for the same epoch cannot prove shutdown. The source suites passed 152 cases and Rust passed 24 checks, including both packaged contracts.
- [x] At `1d03299ba2`, both installed runtime selections passed 152 checks each. Publisher, CLI and evidence checks passed 296 cases with 11 skips. All 1,290 Python modules matched source. Evidence remained ordered through restart and library replacement. Mixed-runtime startup first exceeded its deadline and failed closed. All eight fault scenarios passed on a repeat with unchanged deadlines.
- [x] Share Rust outage negotiation, retry limits and repair guidance across both worker entry points. Reject a mismatched event before reusing a verdict, activity or overlay. Eight Rust checks and 230 source cases passed across focused runs, including the corrected mismatch tests.
- [x] Remove the Python admission planner transport. Package Rust witness routes and check claimed previews against the original continuation, including its fallback. Thirty Rust tests and 288 source cases passed across focused runs after staging the retired transport and its ownership entry together.
- [x] At `626706b042`, both installed runtime selections passed 431 checks each. Publisher, CLI and evidence checks passed 296 cases with 11 skips. All 1,289 packaged modules matched source. Library replacement preserved both records, restart preserved evidence order and eight fault scenarios recovered.
- [x] Retire the separate scalar approval planner request. Use the packaged Rust preview for earlier stores, including the pending denial and lost-grant fallback. The focused source suite passed 317 checks.
- [x] Remove the Python scalar planner callback and its extra 200 ms allowance. Check terminal decisions against the Rust settlement fields. The approval suite passed 261 checks, including malformed replies, expired pending grants and a competing spend.
- [x] Share Rust rejection rules across the worker and resident. The source suite passed 203 checks covering control changes, superseded post-tool snapshots, fence waits and evidence recording.
- [x] Replace worker activity indexing and Watch fallback selection with Rust delivery trees. Reject the previous combined response after a replacement Watch answer. Fourteen Rust checks and 331 source checks passed, including packaged contract parity and typed acknowledgements.
- [x] Share Rust repair selection between resident observations and the packaged drain. Keep batch decoding free of writer calls. Six Rust checks and 203 source checks passed, including rejection of stale recovery markers and preservation of the outstanding check across a mismatched epoch.
- [x] At `01988b74f7`, both installed runtime selections passed 620 checks each. Publisher, evidence and CLI checks passed 297 cases with 11 skips. All 1,289 modules matched source. Ordered evidence survived restart, both verdicts survived library replacement and eight daemon fault scenarios recovered.

- [x] Consolidate delivery in [PR #10731](https://github.com/hashgraph-online/hol-guard/pull/10731). At `fb456cc010`, 528 installed checks passed with each of the current and earlier runtimes. All 1,293 packaged modules matched source. All 27 probes reached the resident and eight daemon fault scenarios passed. Ordered evidence survived restart and library replacement.
- [x] Rebuilt after the contract split and Python query removal. Both contracts matched Rust. On the wheel at `0e3f9f2659`, 679 checks passed and two skipped with each of the current and earlier residents. Dashboard tests exercised bound command receipts and isolated cleanup. [PR #10731](https://github.com/hashgraph-online/hol-guard/pull/10731) merged at `3456c4ede4`.

- [x] Confirm shutdown behavior at `3f1a765f01`. Ignored SIGTERM preserved intake and ordinary retirement refused new connections. The installed macOS probe verified a requested stop and six native requests. Two activities survived the first shutdown and three survived the second, in order. All eight daemon fault scenarios passed.

- [x] Verify cold replacement under the earlier daemon at `3f1a765f01`. The earlier daemon started the current evidence relay. Both verdicts remained `output_scan_allow` across library replacement and two distinct activities persisted within the original deadline. Each resident passed 323 installed checks.

- [x] Compare the installed package at `3f1a765f01` to its source. All 1,294 modules matched and 27 of 27 probes used the resident. The broad inventory includes 104 Python files with 852 functions, including test helpers and transport. Review those files before claiming removal of all Python hook logic.

- [x] Recheck the installed shutdown probe after the Rust daemon drains pending submissions. At `99e02fc4bd`, the final tool after restart remained unconfirmed on macOS despite 271 passing checks with each resident. At `f85466bf45`, four consecutive installed runs each used six native requests, confirmed two activities at shutdown and three after restart, and preserved linked evidence. The probe waits for worker initialization before sampling routes. It never polls for evidence before shutdown.

[PR #10707](https://github.com/hashgraph-online/hol-guard/pull/10707) merged at `44a8e2163f` after 241 successful checks and 40 skips. Its installed evidence covers delivery and restart. Repeat those tests after removing the remaining Python paths.


- Validate all remaining changes on one branch and run the required hosted checks on the combined candidate. Keep remediation on that same branch through review and merge. Rebuild generated coverage from the combined catalog and run `tests/test_gauntlet_threat_tags.py` before each push that changes the catalog or its coverage table.
- [x] At `82fc5eee60`, 404 installed checks and 146 checks with the earlier resident passed, including package blocks without another lookup or settlement. Rust tests compare the packaged denials to the native response.
- [x] At `273dc388d2`, both workspace drivers checked receipts before confirming readiness. The installed wheel matched all 1,294 source modules. All 27 routes used the resident and activities survived a library restart. The installed suite passed 166 cases initially and all six remaining cases on focused reruns. The earlier runtime passed 111 checks with two skipped.
- [x] At `e75d229ebe`, the installed wheel passed 184 tests and the previous resident passed 183. These covered passive replies, permission events, structured outages and lost settlement replies. All 1,294 Guard modules matched source. The retired key, publication and event classification helpers were absent. All 27 sampled routes used the resident and two activities survived a library restart.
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
- [x] Exercise the native approval delivery plan on the combined wheel with current and earlier clients. Both returned the same three channels and write reserve. Focused queue tests checked the reserve across the key read and one-write delivery.
- [x] Retire the duplicate claimed-approval path in the Python retry adapter. The Rust selector requires the exact claim. The earlier settlement operation can consume an inbox approval instead, so keep separate deadline and single-use tests for both operations.
- [x] Derive permitted approval replies and fallback actions from the Rust pause plan. Check expired replies, contradictory containment receipts and lost terminal replies before returning an answer.
- [x] Project the worker's evidence requests and immediate handoff from Rust alongside the existing claim settlement. Keep uncertain submissions out of both phases. A deferred post-tool response still delivers discovery while holding its receipt.
- [x] Restrict legacy Watch continuation to a matching pre-tool response. Derive approval completion and inspection steps from the Rust handoff. Keep unconfirmed removal receipts available for recovery even if a reply includes an acknowledgement. All four packaged contracts matched their Rust projections in the focused suite.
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
- [x] Share quarantine disposition and survivor probe order with the Rust launcher. Verify earlier launcher answers, inconsistent stamps and partially valid process lists. Twenty-four Rust and 211 focused source checks passed.
- [x] Require a fresh Rust post-removal scan. An empty roster, active installation, malformed settings or remaining hook cannot certify removal. Keep the older plan operation limited to previews.
- [x] Deliver a complete failure envelope from the CLI without merging an earlier worker's destination fields. A checked optional destination stays optional only within the original deadline.
- [x] Remove the CLI's second admission of captured stdin. Choose a Rust reader before consuming bytes, use the verified bundled helper for a capture-only runtime and keep the original deadline when projecting a large environment.
- [x] Require Rust-rendered removal reports at dispatch. Use the verified bundled controller if the selected executable lacks the rendered-report contract. A malformed reply may trigger read-only receipt recovery and cannot trigger another removal.
- [x] Exercise bundled removal against the previous installed macOS resident, which predates removal receipts. The Rust controller obtained its own locks, preserved the user hook and original backup, and left the resident selected. The installed CLI preview preserved input and an unattended removal was refused. A separate terminal test exercised the verified Rust prompt.
- [x] Keep tentative and verified backup paths separate through removal reporting. Rust may display a tentative location only for an unconfirmed outcome without a verified directory.
- [x] Package the Rust removal reports and CLI failure delivery rules for runtime outages. Distinguish failure before dispatch from unknown results after dispatch.
- [x] Verify native removal startup on the installed upgrade. At `8123d3d266`, 76 installed tests covered confirmation, invalid starts and lost replies. With the previous resident selected, preview and unattended refusal preserved the input. The bundled controller retired its receipt and preserved the user hook and original backup.
- [x] Exercise a distinct-version native install upgrade in an isolated home. The installed 3.62.0 package upgraded to a local 3.63.0.dev10628 build of `8201fb160a` with the hook active. Only the previous generation retained the retired transition probe and decision receipt paths.
- [x] Verify the interactive removal CLI on the installed macOS arm64 wheel at `4b1f5e728a`. Both the matching runtime and 3.62.0 rejected incorrect input before accepting fresh confirmation with the gate enabled and disabled. Removal kept the user hook. The supported upgrade also passed uninstall, nine evidence checks and fourteen recovery cases. Session start refreshed four stale routes.
- [x] Verify dashboard removal at `d0c5bf50fa`. Both runtime selections rejected a replayed authenticator code before changing settings and accepted a fresh one. Each passed all seven installed removal checks.
- [x] On the installed wheel at `d0c5bf50fa`, disable the gate between preflight and issuance. Both runtime selections refused with status 423, kept settings unchanged, and removed only the managed hook after the gate was enabled again.
- [x] Remove Python fallbacks for creating and opening private Codex repair requests, binding verifier dependencies, and reconstructing reviewed inverse plans. An earlier selected runtime uses the manifest-verified Rust helper if it lacks an operation.
- [x] Issue repair and inverse operation IDs during read-only preparation in Rust. Reject supplied IDs and nested operation selectors before reading the installation.
- [x] Recheck grouped connector approval wording. The hosted native gate passed at `c7507473e3` after Rust supplied the setup reason directly on queue readback.
- [x] Reconcile changed totals from older consumers in Rust. Eight Rust tests and 96 Python evidence tests passed, including regression, epoch change, lost replies and refusal of mismatched cursors.
- [x] Require Rust to check cumulative totals and writer health before accepting a legacy seal. Reject a mismatched repair instruction and preserve an unfinished batch at the shutdown deadline. Passed 88 Rust and 103 Python tests.
- [x] Verify the installed evidence helper with an earlier runtime selected. At `6107a06b0b`, the helper applied only the new counts, rejected a regression, and reset the baseline on epoch rollover. An unchanged cursor needed no time on the helper deadline. All 1,294 modules matched source, 27 routes used the resident, and six handoffs preserved the previous selection. Activities stayed ordered after shutdown and across restart.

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
  launchers the worker reads the packaged Rust decision tree. Verify the
  steps and expiry rules with the earlier launcher in the same PR, including
  a custom block when the helper is unavailable. The worker delivers evidence
  through the packaged routes from `hook_review_admission_plan.rs`, and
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
  Exercise the combined claim on the installed wheel, including lost answers.
  `codex_hook_repair.py` still sequences publication, verification and
  rollback. `hook_removal.py` acknowledges only a confirmed report with the
  full ordered scope. Rust verifies each receipt before retiring the result data. Verify
  both through the installed CLI with the previous resident still selected.
  For repair, select the packaged runtime before claiming if the earlier
  resident cannot publish. Refuse a null publication reply even when the
  grant was spent. Preserve changed files and never retry the write.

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
