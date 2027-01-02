# HOL Guard Rust runtime migration

Status: foundation implemented and shipped on `main` (3.58.0 as of 2026-10-28). The canonical follow-up is `docs/guard/rust-runtime-hardening-prd.md`. The 3.0 prerelease train named in earlier revisions is historical; the work merged to `main` through ordinary PRs.

## Objective

[PR #11095](https://github.com/hashgraph-online/hol-guard/pull/11095) merged at `df9daf7b38`. Finish the remaining Python removal in one follow-up PR. Use one branch and one installed candidate for the worker, CLI, launchers, control plane, evidence, repair and upgrades. Batch local changes before starting hosted CI. If review or CI requires fixes, group them on the same branch and repeat the affected checks. Record the revision, wheel, runtime selection and platform in the [combined checklist](rust-runtime-migration-todo.md#hook-migration-completion).

The native runtime must validate signed live continuations before the library can dispatch a worker or deliver store notifications. Preserve the signed byte sequence, reject mismatched steps and keep the original review budget. A recorded null verdict ends the review attempt. Keep the daemon key out of process arguments and request bodies.

[PR #11235](https://github.com/hashgraph-online/hol-guard/pull/11235) merged before the migration was complete. For hook removal, Rust must scan the authorized roster, select the targets and execute each uninstall at most once. Retire the receipts only after the caller receives the report. A lost reply permits read-only recovery.

After [PR #11264](https://github.com/hashgraph-online/hol-guard/pull/11264), keep all remaining work in one PR. Rust owns retry timing, generation and mode checks, package review routing and structured outage delivery. A lost reply after settlement must never trigger a second spend or queue attempt. Keep intermediate commits local for verification and rollback. Update the checklist locally alongside the implementation so a progress report does not start another CI run. Before pushing a batch, check the platform inventory and type check the changed adapters alongside the installed build. Group review fixes into that push. If setup fails before a test runs, confirm the revision and retry only the failed jobs. Evidence from an earlier build applies only to that build.

Rust must build the contained command for source and frozen installations. Resolve the package root before quoting it and convert Windows separators before escaping the path for Git Bash. A cache miss must respect the caller’s deadline. A timeout must leave the next request free to retry. Verify that the installed command reaches the pinned CLI from outside the package directory with both runtime selections.

Rust must create the observation identifier and bind the grant to the original request before the launcher receives it. Forward the observation once to the selected resident under the storage gate. A lost driver reply must stop the launch without a second observation.

For contained runs, check the first decision and the final receipt against the same live authority. Retry an explicit temporary outage within the original time budget. Keep a policy denial final. Exercise a deadline miss and recovery through the installed callback with each matching authority and catalog. Verify the native sink separately, including the single host-step schedule. Check that a missing or mismatched grant reply prevents launch and that a fresh matching reply restores the permitted action. A suggestion about loopback access must leave the grant unchanged.

Run install, repair, inverse review and replay as one sequence in the existing installed-wheel jobs. Select each supported resident before installation and keep it selected through recovery. Rust must derive the expected manifest from the same verified executable and launch facts used for installation. When the packaged helper owns installation, recovery must retain that identity without changing the selected resident or accepting a caller-supplied replacement manifest.

Require one native review operation to inspect the installation owner, capture the repair or inverse, and bind its verifier within the original deadline. Check that the bridge path and digest match before collecting factors. On replay, require matching receipts from the configured hook before retiring the journal. Include refusal and rollback for conflicting runtime identities in the same PR and CI run.

Use the same candidate for approval and recovery checks. Verify that an inspection cannot deliver a late approval and that a saved command block takes precedence. Compare packaged outage and approval plans with Rust. Exercise recovery across both the file and transport limits. A file within the snapshot limit can still exceed the encoded response budget.

For the combined release check, compare the frozen runtime with its manifest before launch and verify the running executable again after startup. Record any changes made to the test bundle. A repaired local bundle cannot establish that the release artifact works as distributed.

Test both frozen Cursor command names with the same installed runtime. A previously accepted path still needs a managed script check in Rust before the bridge reads stdin. A copied script outside the managed layout must exit with status 3 and no output. Read the legacy constants as data and keep the event deadline in force. A synchronous launch must require the same script checks as a persistent launch.

Run the worker shutdown and removal checks on the same installed package. Hold a producer open while retiring its consumer. An empty page must leave shutdown pending until the producer finishes. Reject a failed page even if it carries a positive acknowledgement. Require a clean final page before releasing the writer.

Use Rust’s removal targets for both preview and execution. If the ledger rejects the start time, report the scan as incomplete for every harness. Preserve managed status, skip uninstall and leave the ledger revision unchanged. A fresh preview must inspect the store again.

After a managed uninstall, repeat the preview and removal. Both must return the exact empty scan produced by Rust without changing the install revision, settings or backup. Only a complete scan of a nonempty roster can authorize daemon shutdown on the grounds that nothing remains.

Exercise both writer generations on that candidate. A recorded receipt can still link a pending pre-tool activity. After the tool runs, send only outstanding evidence. Split the submission only if the combined writer is absent. A lost reply must never trigger a second write or repeat discovery.

Include the live upgrade in the same installed verification job. Start the previous resident before a new client installs a launcher. Select a renderer that understands the launcher environment before writing any hook. If a live owner prevents handoff, preserve the existing launchers and managed files byte for byte. Retry after the owner exits and verify removal. Never transfer an open transaction or a held directory lease.

An unleased review needs matching policy bindings before and after review. A lost store reply while reading the local CLI revision leaves the binding unproven. Refuse delivery before spending a claimed approval, and verify that a later review can still use it.

The native renderer and the packaged fallback must accept the same structured outage documents. Compare the installed contract with the runtime output and check expired requests across the supported destinations and aliases. In an upgrade check, start with the previous client and reuse its store, then confirm that a stale process identity cannot resume a review and a later live process still can.

Both outage renderers must use the same Rust list of event fields for read-only requests. Tool contents must stay out of those requests, even if the full payload fits the transport. Preserve the original payload for activity writes. If a reply identifies another event, stop even when its response is missing. If the expected event lacks a response, try the next read-only renderer.

When a caller is interrupted after the request could have started a child, apply the Rust containment result before propagating the interruption. Closing the output pipe alone cannot prove that the child exited. If an older launcher cannot confirm cleanup, the installed Rust helper may inspect the reaped launcher's session without sending signals. Require the matching package and build, an empty session and the original launch identity. Keep the next launch blocked while any of those facts remain uncertain.

For repair, Rust must derive the approval subject and proof generation from the same checked plan. Compare the files before and after publication. Only the published generation with a pinned executable and workspace can enter configured-hook observation. Recheck the live grant around each comparison. When a resident returns a bound receipt, it must check the authenticated journal and the live claim against the same plan and explicitly acknowledge both. Earlier residents must check all three snapshots before the claim. A missing acknowledgement cannot trigger a second publication. Keep the inverse available until the configured hook produces valid proof.

For provisional publication, return a comparison identity for the ordered config, manifest and receipt snapshots. Rust must compare it with the authenticated journal before the manifest write. A matching identity alone cannot authorize a write. Exercise the earlier full receipt format in the same PR and refuse substitutions in either format.

Close the migration only after checking both the source tree and the installed wheel for remaining Python hook behavior. Follow indirect imports and commands saved by earlier versions. Verify denial, recovery and removal on the same candidate. A green build alone cannot establish that Rust owns every hook path.

Apply the same 256 KiB canonical wrapper request limit when the selected runtime needs the packaged verifier. Read the next step from a verified executable even if a resident started before the upgrade. Leave live authorization with the resident.

Rust checks grouped commands, environment activation and inline shells before directory changes or output filters. Return one step at a time. Require a live receipt for the original command and authorize the projected command separately. If Rust refuses a wrapper, only an existing workspace authorization can run the complete command.

Rust reads the original command, separates environment settings, preserves the timeout and selects the runner. Recheck the original receipt even when the runner drops every setting. Resolve a package script at most once. Keep the parent directory check when a nested tool uses a carried or dropped setting.

The Rust verifier must reconstruct the complete ordered directory list and command from the original arguments before choosing the callback role and receipt source. An inline runner can carry an issued receipt through a plain answer. Each capability check needs its own live answer, even for the same argument list. Keep planning and verification within the same deadline on both runtime selections.

Rust checks each receipt and chooses the next action in the same call. A nested tool must satisfy the parent directory policy even if its local receipt matched. A retry requires a fresh matching receipt and cannot trigger another retry. When the selected runtime lacks this operation, use the verified bundled binary for the receipt check only. The live authority still supplies each decision. Verify both selections on the combined candidate.

For both repair and rollback, the Rust writer must verify the captured plan against live files before signing and after exclusive creation. Reopen the exact file and return its digest only after the second check. Pin rollback to the captured journal identity and predecessor dependencies. Keep the install transaction open throughout the operation. A lost reply cannot trigger another write.

Capture repair and inverse requests in one native call. Pass the original file snapshots to the verified runtime. It must derive the subject, compare the plan with live state, create the private file exclusively and repeat the comparison after writing. A missing reply must never trigger a second write. Verify both runtime selections and compare the reopened plan and subject with the originals.

For repair review, Rust must derive the operation and subject from the decoded plan after checking live dependencies and the retained receipt. Reopen the private request with the current key and match the full plan before returning it. Reject an expired reply at delivery. Keep the earlier review protocol available to installed clients.

Use the same Rust grant and script checks for both Unix launchers. The installed launcher must receive an explicit verdict covering the workspace, command, backend, grant, read roots and linked Git paths. A command-only reply cannot authorize a launch. Use the same capability subset check for the read roots and the private home link. A backend that removes state access must leave the link absent. Verify widening against the original action without forwarding the caller environment a second time.

Before launching each widened command, confirm the grant again after backend preparation. Rust defines which receipt fields each operation can see. Only the approved helper roles may receive a nested permission decision. When an older resident lacks the projection contract, select the verified packaged reader before dispatch. The reader cannot issue a decision or consume an approval. Never reinterpret a refusal with a second verifier.

### Combined delivery and recovery

Use the Rust daemon's list of evidence-producing calls, frame version, queue capacity and refusal code in the installed library. Earlier daemons must still be able to send complete submissions. A refused frame must withhold its paired decision without delaying unrelated replies.

Before Rust acknowledges a command activity, sync the record to a private journal. If neither journal is writable, return a retryable refusal. Replay must preserve the original activity identity and timestamp even when the process stops after the store commit but before journal cleanup. Keep command previews separate from both journals.

Rust must choose the final response after a worker callback. An exact denial takes precedence over an unavailable containment rewrite. A failed lookup must withhold the command even if a response accompanies the failure. Only the original edge response or its custom rule can reuse the recorded activity.

Exercise nested launches with each package and its matching runtime, then repeat with a stale runtime path in automatic mode. A forced runtime whose command catalog or trust digest differs from the installed package must refuse the request before launch. Never copy the older digests into a new policy to obtain a successful run.

On Windows, pass the profile, home drive, home path and roaming application data directory through the Rust CLI input contract. Verify the packaged contract agrees with the native reader and that only the default Cargo directory receives the default marker.

Select the Rust owner before starting a settings refresh, install or removal. When an older selection requires the retired probe, a fresh transaction must use the verified packaged runtime. Keep existing locks and leases with their original resident. Never retry a mutation on another runtime after dispatch.

Wait for launch approvals in a separate Rust process. This keeps the resident available to resolve requests. When an older runtime lacks the command, select the verified packaged helper before dispatch. Never repeat a refused wait.

Limit workspace approval waits to 600 seconds. Apply the same ceiling inside the Rust launch waiter for older clients. An oversized setting must still allow the first queue read. Retry temporary storage contention within the original deadline. A zero budget permits one poll.

Read launch approval statuses in one read-only snapshot per poll. Query 128 keys at a time and preserve request order up to the resident limit of 4,096 IDs. Release the connection and storage gate before sleeping. Reject oversized requests. Keep missing requests pending. Fetch selected rows at settlement and check their identities, statuses and actions before resuming.

Rust specifies which fields from each approval record may cross the settlement boundary. After a timeout, both the pending IDs and the resolved rows must follow the original request order. Reject a reordered group before attaching evidence to an operation. A later read in the correct order must still work.

Fetch resolved launch rows in request order from the resident that owns the policy. Each page must match the scope and content of individual queue reads. Limit each page to 128 rows and the existing approval queue byte budget, allowing a single larger row within the resident reply limit. Refuse a missing or reopened row and a continuation that names the wrong preceding request. Only use individual reads when the selected resident lacks paging.

Use the packaged Rust contract to select structured output, local review, containment and queue delivery. A worker can request queue delivery only when a tool call has a containment sink and the resident supports the envelope, handoff and queue features. Check these conditions in the same PR as the installed worker and approval flows.

For a live approval wait, send the bridge process identity, timeout and review workspace. Keep tool contents in the review request alone. Rust must check the process and timeout before linking the operation. If the silent reply has no approval link, store the review without a waiting operation or resume record. Verify this with both the current and previous resident.

Select evidence routes in Rust for each combination of writer capabilities. A local size limit can justify a split submission. A refusal from the writer ends that submission. Never repeat discovery to recover an activity.

Use the same Rust check for removal reports from the controller and from older launchers. Before returning an acknowledgement, require every original harness in order and reject unrendered adapter failures. Recovery may show an ordered prefix. Even a complete recovered list cannot retire receipts. Send only status, uncertainty, harness names and failure markers to the verifier. Keep backup paths and retirement tokens out of that request. If verification fails after dispatch, read the receipts without repeating removal.

Keep inspection and spending separate throughout a live review. The Rust store must honor an existing block, render a containment denial when required and leave an approval available for the caller that owns the claim. Reject conflicting inspection and spend instructions before choosing a write transaction. Never substitute another inbox approval when the exact claim is unavailable.

Verify receipt admission separately from activity admission in the combined candidate. A completed tool can have a valid activity and a refused receipt. Preserve the activity once and report the refusal without logging the payload. An older writer may report only the activity outcome. Queue acceptance alone cannot establish crash recovery.

Use the Rust receipt reader for both repair preparation and generation checks. An expired review must stop before runtime selection and before dispatch if selection consumes the remaining budget.

Keep the Git data journal, sandbox profile and settlement on one verified runtime. If an older policy resident lacks the watch feature, use the package helper with separate temporary state. Keep the durable journal under the original Guard home. Preserve existing links and quarantine newly introduced links. Never repeat a journal operation after an uncertain reply.

Use one Rust operation to check a projected live receipt and plan the requested directory or wrapper. An ordinary allow cannot authorize either rewrite. Recheck the command in the resulting directory. Keep inspection read-only. Before a contained test or bound shell command runs, Rust must claim the validated private request exactly once. Refuse a second claimant, a changed digest or a second hard link. A lost reply must never trigger another claim.

Check the launch directory before either sink consumes the request. A launch from another workspace must leave the request intact. Separately, verify that an authorized hook issued the request for this workspace, harness, home and command. A digest supplied alongside the file can detect changes but cannot identify the writer. Verify both conditions on the same candidate before closing the review.

The contained launcher must ask the live authority about the same command and directories that the runner uses. Rust selects the routed arguments, quotes them, orders the workspace, caller and plan directories and removes duplicates. Only retry a wrapped command after the authority requests it. A missing plan or rejected recheck stops execution.

Rust prepares and signs the next worker step. Check the signature and the message fields locally before dispatch without launching another process. Accept an omitted step from earlier producers. Reject conflicting steps and claims for another request. A malformed projection must never fall through to raw input. An expired authenticated review returns a null verdict. Verify the 250 ms deadline and settlement without a second review against both runtime selections.

On upgrades, the verified packaged client may project the stored continuation and original hook input before contacting an older resident. The resident still owns the live decision and settlement. A refusal ends the attempt. When a resident needs a policy refresh, its matching publisher must supply the policy. Verify that a fresh client can reconnect without replaying the earlier call or relaxing catalog and trust checks. Test a changed request, a fresh denial and a replay as well as a successful approval.

Use one Rust definition for the approval and resume columns needed to recheck an action. A current store reads those columns directly. For an older store, the installed client must forward only the selected fields. Confirm that unrelated data larger than the request limit stays local, a changed action stops before review and a resumed approval retains its original request ID.

If a selected writer cannot accept a contained failure, persist the report with the verified packaged runtime. Confirm that the next compatible writer recovers it exactly once and preserves the cause when the writer reopens.

Include artifact composition and hook removal in the same installed candidate. Rust defines the 11 query shapes, feature requirements and reply types for the composition client. Keep the 256 KiB request limit except for the live precheck, which carries two envelopes and permits 4 MiB. Split a live input only when its representation or size prevents a combined request. A refusal on policy grounds ends the attempt.

Ship request framing with the worker in the same PR. Rust defines the fields that earlier clients need on the wire and the fields that current residents derive. A current client must strip the ordered handoff flags before forwarding the request. Both paths must bind the same workspace, policy generation and request identity. Only the trusted source route may widen source access.

Verify approval delivery, outage rendering and contained launches together in the combined wheel. Rust pairs each review disposition with its permitted settlement. Reject missing or contradictory pairs. Expired reviews must deny locally without starting a renderer. Only a Windows sink with a daemon marker waits for the direct lane to reopen.

Keep retry policy and its installed checks in the same PR as the worker migration. Rust selects the five temporary lane refusals that allow a retry and sets the delay. An uncertain reply, an exhausted wait budget or a different refusal ends the retry loop. The CLI must never replay a request that may already have reached the store.

Deferred separate discovery reliability feature (not activated by the combined migration): keep pending discovery tickets valid across restarts and retention pruning. Evict only settled history. An explicit Forget must revoke pending tickets even before the first action arrives. Verify the ticket and its observation before changing inventory. A refused, superseded or unconfirmed write must leave the observation unchanged. The owner prototype and its checks are preserved for this follow-up; they are not final verification of the smaller migration.

The separate durable discovery follow-up must preserve each newer tool revision and proposal timestamp when replaying an older discovery, and an unseen tool in the same batch must still pass the normal policy barrier. The combined hook migration keeps current-main catalog and journal behavior instead. A project change during a contained retry requires a fresh receipt. A cancelled launcher must release its helper before returning control. Removal must recognize the exact saved Windows launcher and preserve locally edited copies.

Recover complete records after a torn journal or preview line. A foreground interrupt must drain pending work and exit cleanly when the process accepts SIGINT. Preserve inherited signal exclusions.

Keep accepted command activity in the Rust writer when the journal temporarily refuses an append. Reserve the queue space while the append runs, retry with the same record identity and keep the store behind journal sync. A refused pre-durable discovery retains current-main counted drop and degraded health; it does not reach the store. Already-durable discovery store retries and journal recovery are unchanged. Retaining an unsynced discovery across append refusal is deferred until durable ordering is proven. An interrupted process can still lose an unsynced record. A drain that exhausts its deadline with an unjournaled activity must report the loss and cannot certify settlement.

Keep receipt retries possible when the journal refuses an append. After recovery, submitting the same receipt twice must persist one decision. Keep the legacy structured response table compatible with the worker route. Only a timely empty object from a checked destination may lift the offline restriction.

For the deferred discovery feature, a fresh discovery after clock rollback must still pass the policy barrier and keep its actual observation time. Durable admission order must be proven across restart, recovery, direct writes and older runtimes without losing accepted evidence or abandoning a live reservation. Delayed records may add unseen tools but cannot undo later admissions. This migration does not activate a discovery ticket, clock, trigger or ordering table and does not claim to fix inherited recovery ordering ambiguity. A quiet shutdown reply without a consumer or publication binding cannot confirm retirement.

Rust must decide when an unleased review can spend a saved approval. Missing or changed policy bindings must block delivery even when both readings are absent.

Keep the original receipt link when a worker hands outstanding activity to the resident after a restart. Use the same Rust field layout for both paths. If a legacy Cursor launch loses an environment variable during capture, return the event-specific native fallback before starting the bridge.

Keep worker failure negotiation and workspace refusal responses in Rust. For a CLI worker exception, prefer the resident's complete reply. When an older resident only exposes the structured destination probe, use the complete replies packaged by Rust. A missing policy without a workspace check cannot clear withholding. Deliver the restricted reply if the check expires. Do not start another render after the probe. A daemon can request a compact failure marker. A hook payload cannot opt into it. Older daemons must receive the full refusal even when the resident is unreachable.

Keep restricted Git inspection in the combined upgrade check. For ordinary and linked repositories, verify that the selected supervisor can run the sandbox before sending a command. An older compatible resident can use the verified bundled supervisor when it lacks that capability. Keep the resident responsible for authorization. Never retry a dispatched command.

For a queued hook, Rust must return the rendered answer or the bound script consent link from the committed request. Keep dashboard data out of that reply. Preserve older residents and read-only recovery after a failed row read. Never repeat a queue write to recover its answer.

The native adapter must derive the launch manifest from the same configuration target used for installation. A symlink and its target must select the same manifest. Preserve the explicit path protocol for earlier residents and compare the full launch arguments in both home modes.

The Rust reply contract must reject discovery recorded outside a post-tool event and a containment rewrite without a sink. A local CLI rule and its blocked flag must agree. An older resident may omit both. Reject a response from another harness even when the request and receipt IDs match.

Completion requires an inventory of both source and installed artifacts. Follow entry points through delegated calls, including upgrades with older residents. No Python implementation may select a hook verdict, manage a hook lifecycle or own hook evidence. Record each platform result against the candidate that produced it.

On launcher loss, bind each confirmation to the submitted launch. Reuse of a process ID cannot clear an unconfirmed launch. If a runtime cannot check survivors, preserve quarantine until a capable launcher confirms cleanup.

Verify receipt linking across a resident restart. When a pre-tool receipt has already been stored, the pending activity must retain its decision ID without submitting the receipt again. A post-tool submission must omit completed work, including discovery. Keep the field order required by readers that inspect the prefix before decoding the payload.

Rust must select the authority repair mode before any approval factor is read. A preview may capture a request, but only a digest-bound replay may apply that request. Keep inverse capture under the publication lock and recheck pending state before preparing either plan.

Only the Rust resident holding the repair claim may prepare the inverse and publish the manifest. Recheck the approved subject, configuration, manifest and receipt before the write. An unanswered request must never trigger a second claim.

Rust determines who recovers an evidence store. Only a resident reporting a keyed failure can take ownership. A delayed response can clear only the acknowledgement its request carried. Never acknowledge a superseded recovery, even when ownership changes while storage I/O is running.

The native observer must explain a rejected manifest before launching a hook. Review file creation and loading must return the same key diagnostic as managed installation. Preserve the reason code for earlier clients and use the packaged Rust mapping when an older resident returns only a reason.

Use the Rust launcher to construct daemon recovery commands. Older requests may omit the home directory. Explicit managed homes must take precedence over environment defaults, including during recovery contention.

When a CLI input reader omits the harness, use Rust's packaged attribution rules without a second runtime call. Preserve the original harness spelling unless the same marker precedence used by native admission selects an override. Never send marker values.

Every isolated launch must honor cancellation and the input deadline before committing its request. This includes earlier clients that leave reply timing to the native launcher. Use Rust's launcher arguments, output limit and response budgets across both paths.

Keep SessionStart in the same release candidate. Rust defines the argument shape and managed launch eligibility. Sessions holding an install lock or serving a daemon must skip managed startup. Only an explicit compatibility response may transfer a prepared launch to the older path. A lost or ambiguous response must never start a second daemon.

Use one Rust definition of the evidence methods accepted by the daemon and its compatibility transport. A standalone failed tool call must retain its original event. Once the resident advertises acknowledgements, an oversized activity must fail locally without a second attempt on the older protocol.

Rust must specify the directories that require authorization for each contained capability. Preserve workspace and working directory restrictions. For Vitest and Node builds, also check the resolved project directory. A denial in any required directory stops execution.

Ship runner reauthorization and worker routing together. Rust selects the executable spelling, working directories and receipt handling for each runner. If a resident recognizes events but cannot select a worker route, ask the verified bundled runtime for the route without replacing the resident. A missing route must still stop execution.

When a resident cannot answer, report a degraded writer and omit private recovery signals. If a receipt was committed before the resident stopped, the replacement must link the activity to that receipt without accepting or deduplicating a second copy.

Generate the Windows bootstrap for Pi, Oh My Pi and OpenCode in Rust. Only daemon recovery may request breakaway. Bind the shared process transport in the source installation manifest. Check that a changed transport invalidates the installation and that restoring the recorded bytes restores trust. Preserve imports used by saved launchers until the upgrade path has replaced them.

Use the same candidate to test the Windows bootstrap and resident evidence writer. A verified bootstrap must be able to start its job holder before probing runtime capabilities. Require the native acknowledgement within the startup budget and keep the private pipe open for the owning process. Rust defines each writer route, size check and missing-feature failure for the upgrade path.

Ship the frozen command forwarder and workspace grants together with the remaining migration. Rust selects compatible launch modes and the workspace route. Preserve the pre-input refusal for older launchers with a relative Guard home. A legacy grant may widen a review only for an executable outside the workspace roots. It must never clear an independent review reason.

Keep workspace publication and Windows receipt retirement in the same PR. Rust defines each command, frame limit and response type. Both callers must stop on a lost response without replaying a write. Compute the remaining publication budget after process startup.

Both workspace launchers must use the same Rust command check for shell arguments, digest, bootstrap prefix and publish suffix. Keep the native executable trust check on the host. Reject scratch roots on launchers that cannot pin them. A missing verifier must stop the launch before any host steps run.

Include frozen Cursor launches in the single migration PR. Use the native launch order, environment names and time budget even when an older runtime omits the plan. Reject a conflicting plan before starting a child. A synchronous call can borrow the verified executable. A launcher that outlives extraction needs a persistent copy verified by the running runtime.

Bind each frozen Cursor reply to the exit status defined by Rust. Reject duplicate fields and contradictory permissions before forwarding stdout. Preserve empty observer replies and return the prepared fallback on transport failure.

Include paused review and queue failure delivery in the consolidated candidate. Rust owns the order of renderer attempts and the approval fields that can cross the wire. A stale or malformed resident reply must never introduce a link into the fixed denial.

Preserve legacy receipt flags and field order in the combined upgrade. A queued review can supply only its setup reason. A transition can supply only the matching observation, with JSON booleans distinct from numbers. Never forward unrelated row fields to a compatibility helper.

Verify direct and deferred dispatch in the same build as legacy handoff. An answer with a matching request ID must still match the requested event and harness. Accept aliases recognized by the Rust edge. After a legacy deadline, deliver only an already completed recording response and never start an approval.

Include evidence accounting and posture checks in the same candidate. A mixed-version drain must reject counters outside the Rust unsigned 64-bit range before advancing the cursor or accepting shutdown. Approval requires an explicit nonterminal answer. Recording without enforcement requires an explicit recording-only answer from the acknowledged binding.

Keep local checkpoints on one branch. Run hosted verification on the combined candidate and repeat affected checks for review fixes. Close the migration only after source inventory, installed upgrades, failure recovery and hosted verification agree on the same revision.

Both the worker and the pause path must use the Rust admission plan for relay eligibility. A borrowed review cannot authorize a launch. A claimed retry may carry its launch to final settlement. Limit the witness to tool identity and the call identifiers the store recognizes.

The resident assigns each queued review its ID and connector group. Use the same Rust rule before sending a review to an older store and when building the current approval row. A reusable package key requires a nonblank exact token, no one-time restriction and a package identity for that harness. Verify both inclusion and omission in the stored envelope in the combined PR.

Include the retirement ledger in the same PR. Verify that deleted implementations cannot return through imports, launchers, the wheel or the source distribution. Compare the previous resident's refusal protocol with current Rust delivery across every bridge harness, including prompt guidance, passive events, output channels and exit status.

Verify oversized approval requests alongside action normalization in that PR. The sender must follow the native transport plan, dropping optional connector environment data before replacing only root output blobs that Rust redacts wholesale. Reject any request that still exceeds its wire budget. Preserve nested tool inputs even when their names match output fields.

Rust must define the direct request fields for each resident capability set. A continuation requires route support. Bind a contained grant to the Rust sandbox verdict and canonical capabilities while accepting earlier explanatory wording. For a lost reply, distinguish a confirmed store commit from an in-memory record that never reached the writer.

Keep `hol-guard` primarily a Python-facing package while moving latency-sensitive deterministic enforcement into the version-matched Rust safety kernel. Native work must reduce hook latency and process overhead without weakening action, approval, reason-code, path, containment, privacy, or artifact-integrity contracts.

## Current architecture

Python remains the control plane for CLI and API presentation, configuration and policy authoring, approvals, SQLite migrations and durable receipts, dashboard, cloud sync, MDM, MCP, Cisco/LiteLLM integration, and containment orchestration.

The hook cutover includes hook-specific control flow and evidence in those shared components. Check the normal CLI, daemon, generated launchers and installed upgrade paths for Python decisions, including failure and recovery paths. A native fast path alone does not complete the migration.

Treat each post-tool invocation as one delivery attempt across the CLI, worker and any policy refresh. If a resident capable of writing evidence loses its reply after send, allow read-only review but suppress repeated activity, discovery and receipt writes. A known refusal before send or a legacy deferral must leave the first write available. Treat uncertainty about approval settlement separately. Test both paths in the combined candidate, including loss of event metadata and expiration of a previously checked destination.

Use one review and CI cycle for the combined hook changes, excluding the separately deferred discovery reliability feature. Include containment in the release criteria. Rust must select the same read-only planner for a direct command and a resolved package script, without resolving a second package alias. An inline interpreter may share pytest interpreter discovery but must never inherit pytest's system tools. A client paired with an older planner that cannot guarantee this separation must decline the inline plan. Missing account groups must halt Git preparation.

The one-shot launcher and the packaged compatibility plan must agree on quarantine. Preserve a failed launch result when its cleanup succeeds. Retain unresolved processes across calls, and require native confirmation before clearing named survivors. Contradictory answers and partially valid process lists cannot establish containment. A shutdown probe may use a cached launcher without starting capability discovery.

[PR #10731](https://github.com/hashgraph-online/hol-guard/pull/10731) merged the first combined batch. Keep all remaining hook changes, Python deletions, review fixes and installed checks in one follow-up PR, except for the separately deferred discovery reliability feature. Validate locally before pushing the combined candidate. Test dashboard presentation and receipt redaction through the same raw facts that production sends to the Rust queue. Compare both packaged delivery and offline availability contracts with their Rust producers.

Include workspace convergence in the same PR. Rust specifies the order of publisher calls for both legacy clients and receipt-aware clients. A changed receipt must stop the old wait before it can observe a replacement publisher's acknowledgement. Closing the publisher during a retry must prevent the next condition wait.

Verify both publisher generations with the same installed wheel in the follow-up. Compare the packaged field requirements with the running Rust binary, then check publication with the current and previous residents. Remove retired modules from both wheel variants and check indirect imports separately.

Use the same Rust validator for current and earlier direct lane publishers. Current publishers normalize observations during publication. For earlier versions, the packaged helper must validate the observations before the publisher adds any integrity key or evidence ownership. Missing proof must defer to the daemon. An invalid optional field must disable the capability that requires it.

For saved decisions, keep environment values and integrity keys out of the compatibility helper. Bind the digest to the observed state and recheck the observations before publication. The resident validates approval origin, working directory, source and mode independently so that a malformed fact cannot authorize a review.

The publisher must apply the Rust reconciliation rules without starting a process under the publisher lock. Earlier residents use the same packaged rules. Recheck typed values as serialized so that changing a boolean to an integer invalidates a binding even when the host language treats them as equal.

The bundled standalone Rust runtime now provides:

- Bounded PostToolUse payload traversal and secret scanning.
- Bounded generic PreToolUse action extraction and classification, including
  the command parser's conservative floors.
- Bounded secure source reads, hashing, sensitive-path handling, and decision composition.
- Versioned request/response contracts and exact rule-contract provenance.
- Resident Unix-domain-socket transport on POSIX.
- Mutually authenticated IPv4-loopback resident transport on Windows.
- Bounded native one-shot fallback.
- A shadow-only command model for a conservative POSIX subset.
- Version-matched Linux x64, macOS Intel, macOS Apple Silicon, and Windows x64 wheel artifacts plus a pure-Python compatibility wheel.
- Manifest binding for package version, source SHA, rule digest, platform tag, runtime digest, and runtime size.

Native execution defaults to `auto`. Legacy `off` and `shadow` settings resolve
to `auto`. Rust owns supported PreToolUse action classification, command floors,
and PostToolUse enforcement. The hook cutover also covers the Python
compatibility and approval code described below.

## Current performance premise

The dominant opportunity is avoiding interpreter startup, nested Python worker processes, repeated imports, and Python-heavy output and file scanning. Performance is measured from installed adapter and hook boundaries. The current minimum gates remain warm resident p95 <=20 ms, cold one-shot p95 <=100 ms with at least 5x cold speedup, and readiness <=250 ms. The hardening PRD adds overload, recovery, concurrency, memory, and cross-platform installed-wheel gates.

## Completed migration waves

1. Evidence and benchmark correction.
2. Pinned Rust workspace, protocol contracts, rule provenance, CI, and artifact identity.
3. Bounded output traversal and secret scanner parity.
4. Secure source-read parity for the supported source-ref contract.
5. Native PostToolUse engine and differential fixtures.
6. Resident runtime plus one-shot fallback.
7. Python facade, shadow mode, and native-first opt-in modes.
8. Version-matched platform wheel assembly and trusted publication integration.
9. Shadow command model and privacy-safe live observation.
10. Authenticated Windows residency.

## Remaining release gates

The canonical remaining work is tracked in `docs/guard/rust-runtime-hardening-todo.md` and includes protocol v2, authentication-first bounded admission, fixed workers, overload and fallback circuit breaking, crash supervision, daemon fail-safe behavior, cross-platform installed-wheel parity and performance, catastrophic-risk effect expansion, DX, privacy-safe diagnostics, and capability-by-capability deletion of dead Python duplicates.

## Hook migration completion

Close the migration after verifying the merged source and installed wheel contain no Python hook implementation, including control, transport and evidence paths. Keep the separately deferred discovery reliability work outside this change.

Honor the original hook deadline on every transition readback. Rust caps the time for connector setup at one second and transition observations at four seconds. Once the deadline expires, preserve an already bound observation and skip any new helper call. Readback cannot change the decision or approval link.

After checking live dependencies, Rust must reopen the captured repair or inverse request with the current installation key. Require the original digest, operation ID, rebuilt subject, installation context and review window. Reject a digest-only acknowledgement. The caller must still enforce the authenticated expiry when the reply arrives. A successful replay conveys no approval.

Include shared workspace launch rules in the host compiler fingerprint. Check the compiler's dependency list before publishing the combined candidate.

Keep launch settlement and worker failures in the combined migration PR. If the authority cannot plan or settle a launch, the packaged Rust response keeps it blocked through policy refresh. Retain the queued request IDs for follow-up. A failed worker handoff must flush a deferred receipt once, without attempting another review.

Dashboard removal requires a grant for the same action, scope and subject as the CLI. Rust rejects a disabled gate during issuance and requires a new code when an authenticator is configured. A missing grant from an earlier resident leaves settings untouched. The terminal confirmation path is available only through the CLI.

Use the same Rust removal rules for the live controller and packaged response checks. A scan needs a nonempty roster before it can report that no hooks remain. Bind dashboard replies to confirmation and preview mode. A partial report, missing reply or mismatched shutdown instruction must leave the daemon running.

Use one Rust rule for CLI state directories in the sandbox and installed launcher. After the second receipt, verify both the complete grant and the state path against the original plan. Reject a redirected home or a newly linked state directory before launching. A run with no grant at either receipt needs no extra helper process.

Require every tool event alias, including `pre_tool_call`, to negotiate the same execution context, local rule and review evidence capabilities as its canonical event. Reject replies naming another event. If the resident could have written post-tool evidence, preserve uncertainty across fallback.

Closing the launcher or terminating the daemon immediately after a reply must give the Rust dispatcher a bounded opportunity to hand settled evidence to the resident. Verify this across restart without delaying the hook response or adding a test-only flush.

For a foreground interrupt, verify the running image against the bundled runtime before signaling it. Require a clean exit without forced cleanup. Preserve ignored interrupts and the existing SIGTERM behavior.

After an interrupted append, keep the next record readable even if the journal or preview ends mid-line. Replay both files into an empty store and check for one matching activity and preview. Test loss before the first durable write separately.

Select a runtime that supports the full repair transaction before sending a claim. If the selected resident lacks that capability, use the verified packaged runtime or refuse the request. Never send a client-assembled inverse or a separate file write.

Keep a single merge candidate until all hook work is complete. Include fixes for hosted failures in the next verified batch. Record which installed build each result covers and repeat the package checks after the last source change.

Include legacy launcher compatibility in that candidate. Rust must order exact-command checks before containment outages. If the projection deadline expires, only an already completed recording-only Watch response without a custom block may survive.

The daemon must refuse a failed worker even if the same reply includes an answer. A current library reports the failure to a daemon that negotiated the marker. Keep the fixed refusal for earlier daemons. The queue must supply the setup wording with a stored connector review so readback can finish without launching a second helper. A presentation field must never replace the decision or the approval link.

The cutover is complete when Rust owns every production hook path, including installation and repair, event dispatch, admission and recovery, hook policy publication and readiness, and evidence capture, delivery, and shutdown. The Python package can still expose CLI and API surfaces through the existing runtime boundary. It carries no hook implementation after cutover. The Rust runtime preserves supported upgrade paths and handles runtime loss with the established fail-safe outcome.

Require the same installed restart proof on the combined candidate. Wait for worker readiness before recording routes, then shut down immediately after the final reply in each generation. Verify confirmed activities and their linked evidence across restart without giving the writer an extra grace period in the test.

On normal retirement, stop accepting requests before draining admitted connections and evidence. Reserve 250 ms of the default one-second retirement wait for teardown. A shorter caller deadline can end the process sooner. Evidence still in the process-local queue at exit can be lost. The drain does not guarantee durable delivery after a forced kill. An inherited ignored termination signal must leave the daemon serving.

[PR #10628](https://github.com/hashgraph-online/hol-guard/pull/10628) merged at `9e37581716`. [PR #10707](https://github.com/hashgraph-online/hol-guard/pull/10707) merged hook delivery and installed lifecycle verification at `44a8e2163f`. Combine the remaining Rust implementation, compatibility cutover, Python deletions, parity tests and completion evidence in one PR. Batch locally verified changes before triggering hosted checks. Complete local tests, required hosted checks, installed-runtime verification and review on the final candidate before merging.

The package evaluator's block must take precedence over a saved allow, an inconsistent settlement or a missing explanation. Deliver the packaged Rust denial immediately without another resident call or an approval request.

Both workspace drivers must validate the registration receipt before confirming a ready acknowledgment. Keep the supported publisher calls and wait limit in the Rust contract. Ship only the native key and publication paths used by installation and recovery. Keep individual fault injection steps in the test suite.

When the direct lane has already attempted to settle a question, Rust must tell a compatible worker to resume ordinary review without replaying settlement or claiming a saved approval. A deferral before the attempt must preserve the lifecycle route. Keep the original route vocabulary for clients that have not negotiated the continuation.

Use the same Rust continuation when an earlier caller delegates settlement to the worker. A missing or malformed answer can follow a committed transaction. Resume review without claiming a grant in either case. Only a direct continuation can skip settlement. An initial event projection cannot supply a continuation.

The bundled CLI delivery plan must preserve silent empty observations, print nonempty observations with success status and retain the harness-specific failure status for deciding events. A failed renderer or an earlier resident's empty document must not require another availability lookup.

Publish the offline worker contract from the same Rust routes that answer live permission prompts. Preserve each wire label. A permission answer that needs a resident transaction must never appear in the stateless table. Both the frozen launcher and the previous renderer must use the Rust choice of prompt or tool guidance.

Keep outage rendering and evidence delivery in the same cutover PR. Both worker entry points must follow the Rust renderer order and share one deadline across standalone protocol versions. A renderer answering for another event cannot supply a verdict, Watch continuation, activity stamp or structured overlay for the requested event.

Use the same Rust-selected Watch fields for both renderers. Only an eligible pre-tool request may carry the continuation flag. Earlier standalone renderers echo that flag even for prompts and post-tool events. Stop on a conflicting event identity even when the renderer omits its response.

When both renderers fail, use the packaged worker event aliases and denial envelopes without retrying event discovery. Preserve the distinct pre-tool reason code for shell, file and tool aliases. Only a structured destination may need a separate configuration lookup.

Use Rust delivery rules for legacy Watch continuations and outstanding activity. A replacement Watch answer invalidates the original combined response even if the two base answers compare equal. A recorded activity takes precedence over a pending stamp. Numeric values cannot stand in for boolean acknowledgements.

Keep approval and evidence handoffs local to the final observation. Rust supplies the packaged rules for inspecting a grant, spending it under a lease or after a binding check, and retaining a pending retry. When an older resident returns only acknowledgement identifiers, apply the Rust rules to the current writer cursors. A reply for an earlier failure must leave a replacement failure pending.

Share the Rust writer repair decision between live observations and older evidence consumers. When the resident owns the health check, require a repair marker for the exact failure and epoch requested. Replacing the store cannot acknowledge its health. Wait for the next native check before retirement.

Recheck workspace membership under the publisher lock after a probe. A concurrent registration must not be published twice. Promote a deferred workspace when its own overlay requires a new acknowledgement. Ship these instructions separately so earlier publishers can keep validating the original transition program.

For earlier evidence writers, Rust selects the ordered calls from the outstanding receipt, activity and discovery state. Split only before transport. A verified writer refusal ends the submission even when its code matches a local capability or size error. Keep the activity on its acknowledged protocol after splitting off the receipt.

For a scalar approval lookup, use the packaged Rust continuation for both the selected action and the lost-grant fallback. A confirmed pending retry must retain its harness-specific denial even if the resident exits after the lookup. No second planner process or store call is needed to render that denial.

After a scalar approval spend, only an explicit empty result permits the planned lost-grant action. If the reply is missing or malformed, refuse the action without spending again or queueing a second review.

For earlier evidence consumers, reconcile changed cumulative counters with the same Rust calculation used by the resident. An epoch change resets the baseline. A regression or an unconfirmed cursor cannot advance the counters or establish shutdown. Idle polls must not launch a helper.

Rust must check the retiring writer's totals, pending repair and acknowledgement before confirming a sealed queue. A missing total after nonzero activity in the same epoch cannot prove retirement. A final batch that reports more work remains incomplete at expiry.

For a flush without a registered consumer, Rust must also check producers and reservations outside the last page. A missing reply, failed page or live producer keeps the flush pending within the shutdown budget. A clean page confirms only that flush and cannot certify retirement of a published consumer.

Use one resident capability snapshot per evidence batch. Rust supplies separate recovery plans for polling and shutdown. Never combine capabilities from different generations to authorize a repair, drop a pending acknowledgement or claim quiescence. The packaged polling limits must match the native scheduler.

Apply the Rust evidence plan both when a worker receives an edge and after a deferred claim passes its final policy check. An unsuccessful containment rewrite must deliver its receipt once, including on the framed transport. A prompt or completed tool must never create a pre-tool activity at settlement.

The Rust failure renderer selects prompt guidance separately from tool refusal text. A previous resident may reject the extended request. Only a bound invalid-request response permits a legacy retry within the original deadline. An unavailable renderer must still leave a fixed refusal.

Use the same Rust removal contract for CLI routing and authorization. Before a write, recheck the current authority. An enabled gate requires native validation of the strict lifecycle grant for removing all hooks. Missing proof or a grant for another action must leave every file untouched. With the gate disabled, require native terminal confirmation. Preview needs neither proof nor confirmation.

Only the Rust preflight may start removal after confirmation. Bind the ordered targets, scan counts, backup timestamp and fresh receipt ID to the same scan. A preview, incomplete scan or empty scope must never start the controller. If the selected executable lacks this operation, use the verified bundled helper. Never turn an earlier plan-only reply into a write.

Package Rust's CLI delivery rules and removal failure reports with the wheel. If the controller may have started, an unanswered request leaves removal counts unknown until receipt recovery succeeds. Only a superseded recording-only binding can request a Watch continuation for a pre-tool event. It still requires a native reply.

Rust selects notice delivery, live waiting or ordinary queueing for the answering harness. The client strips the negotiated option before forwarding the request. For older clients, the verified helper receives only the harness. Preserve the native write reserve before and after reading notice key material.

The installed package must carry the Rust pause planner's decisions for both an available grant and a lost grant. Check the action and any supplied fallback against the original review facts before spending. Reject a mismatched reply without reissuing the request, even when the older resident returns a valid action name.

Use the same Rust rejection rules in the resident and the worker when the deadline leaves no time for another request. Preserve the distinction between an absent binding, Watch and enforcement. A superseded post-tool snapshot permits one refresh within the original deadline. An expired pending approval must use the packaged denial without extending that deadline. A terminal approval status alone cannot authorize a tool call. The decision and any supplied policy action, continuation flag and nested permission must agree with the settlement.

When an approval is already queued, completing its reply must never enqueue it again. Rust selects the connector wording on readback and attaches transition observations to settled replies. The compatibility helper receives only the relevant stamp. Its reply cannot change the decision or approval link. A missing helper leaves the original verdict in force.

Treat the combined branch as the release candidate. Keep review fixes with the migration they cover. A newer candidate supersedes earlier installation results. Verify cold Windows readiness, long UTF-8 workspace receipts, cancellation during descriptor transfer, and ordered evidence delivery to older daemons. Publisher shutdown must share one deadline across readiness release, ACK retirement and thread exit. Retain ownership for a retry when retirement is unconfirmed.

Require one evidence handoff per decision across upgrade. After the policy fence, the Rust plan must distinguish split and combined writers. A combined writer links an outstanding activity to its receipt even when the receipt was already recorded. A failed settlement must flush an outstanding receipt without inventing an activity. An uncertain post-tool submission must never replay, and a completed pair must make no further writer call.

Rust may settle a stateless permission prompt while classifying its event. A prompt that can settle an outstanding question still goes through the store. Verify both paths on the combined candidate.

When the CLI cannot encode a completed answer or fit it within the transport limit, send the renderer a delivery failure marker without the answer. Rust must preserve each harness's failure status and never treat the missing answer as an empty success.

When a review cannot be queued, Rust renders a fixed denial without receiving tool input, the original verdict or an approval URL. The bundled renderer must produce the same denial if the resident is unavailable. Never retry the queue write to recover a response.

Rust completes exact-command checks before releasing an allowed action. A positive block hint requires a command even when payload facts are available. Deny incomplete or repeated lookups. For an earlier resident, send only the availability and lookup flags to the bundled helper.

Rust must defer admission evidence for a borrowed claim until settlement completes and allows the call. Compile the resident and bundled command's admission routes into the worker package so settlement and witness delivery need no intervening planner call. Match both the preview and the fallback after a lost grant to the original review inputs. Retry a write through an older interface only when the store explicitly rejects the method as unknown. A lost reply must never trigger a second write.

For deferred approvals, a retry that misses its deadline must leave the approval unused. Rust returns the fixed deny when a pending approval is found and when a late spend rolls back. A rollback must also discard any staged admission evidence. Preserve the earlier client's null response until the client requests the rendered deny.

Exercise mixed-version installations through the supported entry points. Cover the previous supported daemon calling the new library, the current matched pair, and runtime loss after dispatch. The upgrade must preserve readiness, decision floors, approval links, and ordered evidence without replaying a write whose outcome is uncertain. Bind every publication wait to its current publisher and workspace, and let native evidence recovery resume a verified store journal within the caller's original budget.

For a missing worker, the Rust renderer delivers one complete harness response, including any required structured content restriction. Keep the legacy overlay response for older callers. When an older resident supplies only an overlay, use the bundled renderer within the original deadline. A failed projection must preserve the fixed outage restriction.

If a running CLI worker fails during review, Rust must render the verdict and destination restriction together without retrying the action or receiving exception text. Accept the response only within the review deadline. An unbound destination stays withheld unless the resident can verify the workspace configuration.

For a separate legacy overlay, package the Rust delivery plan with the fixed replies. Only a timely empty projection with no unresolved configuration check can remove the offline restriction. A nonempty projection selects the fixed restriction and cannot change the underlying decision.

Keep outage rendering read-only across runtime versions. If the selected resident omits the activity flag, use the packaged Rust activity list for the event it returned. Never render the payload again to recover that flag. Preserve the resident's policy-bound response and explicit activity instructions. Deliver activity through the native writer once.

For contained Bash execution, Rust binds the acknowledged generation to the environment observed at the sink. Use the already applied working directory exactly once. Review and execution must share this normalized payload. If the selected runtime predates this operation, the verified bundled helper may build the request. A missing request stops before preparation or launch.

Only Rust may select a paused review's denial reason or redact its approval link. If the resident misses the deadline, use the standalone renderer within the remaining budget. If neither answers, return a fixed denial without copying verdict text, reason codes, or links.

Earlier readiness protocols must share the Rust workspace driver when the installed runtime provides it. The library sends current publisher observations and returns readiness facts in the caller's protocol. The driver confirms current workspace coverage before returning a binding and continues within the original deadline if the publisher withdraws an ACK while preparing its reply. If the driver reply is lost, the library can only reuse independently verified coverage within that same deadline.

Bind overlay reuse to the exact workspace and probe. Rust supplies eligible ancestor prefixes and files that must stay absent. When reuse depends on an ancestor, Rust matches the eligible prefixes against settled workspace paths outside the publication lock. Under the lock, recheck that the returned key remains settled. A missing probe answer can retain previously proven coverage while the watched inputs remain unchanged. A mismatched reply must revoke deferred coverage and queue publication.

Rust decides whether registration triggers publication, defers until the publisher probes the workspace, or retains a publisher observation for timeouts. Neither a registration hint nor a resident probe at registration can seed the timeout cache. Require a fresh admission probe bracketed by the same watcher sample showing all overlay paths absent. Translating an older binding must preserve the exact snapshot eligibility, ancestor keys and watched paths. Keep native calls outside the publication lock.

Rust selects the earliest eligible wake timer and compiles the publisher transitions for renewal, retry, registration and deferred coverage. Only the verified, immutable transitions may be shared across publishers. Sample the live ACK, pending workspaces and watcher under the barrier on each use. Never cache a path, generation, deadline or observation in the shared plan. If the selected runtime lacks this operation, load it from the verified package. A missing or altered plan grants no coverage and must be retried outside the lock.

The Rust review planner selects the replacement mode when admission rejects a stale binding. A verified bundled planner can supply the mode for an earlier resident within the original review deadline. Package the planner's admission events, binding eligibility and Watch continuation rules with the worker so a rejected review needs no extra process call to check a replacement. Require an explicit, recognized mode. A control-authority rejection cannot resume under a Watch binding.

For older residents that report only overlay readiness, Rust translates the request-bound observation into the current ACK reuse conditions. An explicit malformed plan or a translation that misses the original probe deadline cannot establish reuse.

Bind signed Watch deadlines to the final composed postures. Discard deadlines for harnesses outside Watch and preserve the prohibition on workspace posture overrides. Unknown inputs expire Watch immediately, while a verified override with auto-revert disabled remains unbounded.

Read persisted hook bindings and posture overrides through Rust. When the selected runtime lacks the ACK reader, use the manifest-verified bundled reader with the same deadline and leave resident selection intact. A missing reader or unverifiable ACK cannot establish a binding.

Use the same Rust retirement rule and sidecar writer for current and earlier publishers. If a posture or its Watch deadline changes, renew beyond the old sidecar generation before committing the new sidecar. Resolve the writer and confirm any required retirement plan before requesting an ACK. Require the selected or verified bundled writer to authenticate the retained ACK and confirm the resident identity under the commit lock. A read-only probe can reconcile a lost consumer reply but cannot authorize publication. Rust must read workspace files and compose Watch deadlines and managed output settings even when an older store supplies observations. A failed writer leaves the publisher unacknowledged.

The same Rust publication planner handles retries and renewals from the resident and from a verified standalone runtime. Retry receipts apply only to the current publication attempt. During a resident outage, the standalone renderer returns the final harness response and withholds structured destinations that lack a trusted policy binding.

Return the containment receipt in the Rust approval selection when requested, including when a concurrent retry took the last grant. Earlier peers can still render through the resident or manifest-verified bundled helper. Preserve the review marker on a refused action so the contained sink can re-ask with the issued call. If both renderers fail, the current call remains denied and no approval is queued.

The selected runtime or the manifest-verified bundled helper prepares read-only repair and inverse plans. Rust issues a fresh operation ID and checks that the plan binds that ID. Preparation cannot select a publication operation or accept an ID from the client. The runtime creates, opens, and verifies private repair requests, binds verifier dependencies, and reconstructs reviewed inverse plans. An unanswered operation ends the request without replay. The review artifact carries no grant and cannot authorize repair.

Before signing a missing-manifest request, Rust must compare the captured plan and subject with the current files and authenticated receipt. Create the private file exclusively. On load, reconstruct the plan from the signed request and current dependencies. Check the decoded subject and operation against the reopened file and enforce the original expiry. Exercise creation, refusal after a configuration edit and recovery after restoration on both runtime selections in the same installed CI job.

The resident must calculate the repair deadline and reserve the grant in one operation. Bind the deadline to the owner, subject and grant expiry before comparing files. A missing or invalid answer cannot trigger a second claim.

Require an authenticated receipt and explicit native apply marker after inverse preparation. Reject null, missing and unexpected publication fields. Apply must acknowledge the write with an explicit null. Only the resident may retire the journal after checking the configured hook proof. Require its retirement acknowledgement and preserve the recovery path if the reply is lost.

When an earlier resident remains selected, the installed Rust helper owns local convergence, POSIX leases, Windows readiness leases and ACK preparation, and read-only hook removal recovery. Verify the helper against the installed package manifest and keep the selected resident unchanged. During a driver outage the worker can reuse an independently verified ACK within the original review budget. On Windows, send the exact prepared ACK bytes through the selected resident and retain the comparison receipts across an unanswered write. The helper compares and deletes an older ACK that has no owner receipt or evidence binding. For an active evidence binding, the helper sequences withdrawal requests and the selected resident settles them. An unanswered mutation ends the sequence.

If the selected resident predates removal receipts, the verified Rust helper runs removal against the same adapter and receipt store using its own installation locks. It rejects requests that carry a resident-owned transaction or configuration lease. A lost reply permits read-only receipt recovery. For interactive removal, a manifest-verified Rust executable must read the confirmation on the inherited terminal. The packaged helper can do so when the selected executable lacks a verified prompt. Verify this path through the installed entry point with the earlier resident still selected.

## Non-goals

Do not rewrite the dashboard, cloud plane, MDM, approvals, durable receipts, containment providers, or third-party scanners merely to increase Rust percentage. Do delete Python runtime implementations once they are replaced, unreachable, and no longer part of a named supported compatibility path.

## Release blockers

Any native mismatch that lowers severity, exposes more model-visible output, broadens approval, weakens path handling, creates unbounded resource use, or converts runtime failure into an unsafe allow blocks native authority. After a capability cuts over, the valid recovery chain is verified resident Rust, bounded verified one-shot Rust, then fail-safe pause.
