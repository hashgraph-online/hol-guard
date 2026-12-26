# Approval invariant

Every command Guard pauses for review can be approved. The user always sees
**Allow once** and **Always allow**, and an approved command runs. Guard does
not second-guess the answer.

This is a product rule, not an implementation detail. Do not add a code path
that pauses a command without offering both choices, or that ignores an
approval the user has given.

## The rule

1. A review (`review` or `require-reapproval`) always offers Allow once and
   Always allow. That includes commands Guard cannot prove, commands that run
   outside the workspace sandbox, package installs and Guard-control commands.
2. Allow once lets the agent's retry of that command through. The retry is a
   new tool call, so the binding leaves out the per-attempt call id
   (`tool_call_id` for Pi and Oh My Pi, `tool_use_id` for Claude Code, Codex,
   Cursor and ZCode, the `generation_id` Cursor mints for every attempt, and
   the `toolCallId` and `turnId` ZCode moves alongside it) while a session id
   is present, and keeps the command, working directory, session and policy.
   A harness spells that session id in its own field: Cursor sends no
   `session_id` and names its session `conversation_id`, so Cursor's binding
   reads that field instead. Claude Code's Bash tool, and the PowerShell tool
   it uses on Windows, also carry a `description`, a label the model writes for
   the person watching that the shell never sees and that the retry often
   rewords; the binding leaves out that one field of those two tools and keeps
   every other argument.
3. Always allow is saved against the command's hash. Every part of Guard (the
   Rust resident, the Python daemon, the hook paths and the dashboard) honors
   it. A review raised at an effect boundary in enforced mode (see
   "Effect-bound reviews" below) saves Always allow against the effect key
   instead, and Allow once binds the effect digest.
4. An approval ends only when:
   - the user removes it, or
   - the identity it is bound to changes: the command's hash for a text-bound
     review, the effect key or effect digest for an effect-bound review.

   An approval saved under the command hash survives a rule change, a new
   extension, a different reason code or a change of environment. An approval
   saved under an effect key survives the same changes, and also a change of
   the command text that produced the effect.

Requests queued by a release that predates retry bindings are the one
exception. They carry `retry_cannot_reuse_approval` and no exact-action
binding, so the card cannot offer Allow once for them. Let the agent retry the
command: the fresh request is queued under this rule and offers both choices.

`require-reapproval` means "ask again when the artifact changes", not "ask again
every time". A saved allow bound to the request's context token answers that
exact artifact whatever scope carried it (artifact, workspace, publisher or
harness), so the identical retry runs. A token whose hash differs is refused,
and that refusal is the fresh approval the policy asks for. For a package
request the workspace scope is the repository identity plus the dependency
graph, so a workspace allow also answers the identical install in a linked
worktree of the same repository.

Only terminal verdicts are excluded. `block`, `sandbox-required` and `allow`
are not reviews, so there is nothing to approve. Running a call in Guard's box
is the `sandbox-required` route completed, so it asks nothing. In enforced
mode a denied crossing that policy could permit records a proposal that offers
both choices; only invariant-level refusals (a secret-class read without a
lease, access to approval authority, a write to Guard state) are terminal.

The dashboard card for an MCP tool call shows the two choices as plain cards,
"Just this once" (Allow once) and "Always allow this call" (Always allow),
without the scope picker. Always allow still sends the request's scope
contract (`scope_contract_version` and `scope_contract_digest`) and
`persist_policy: true`, and it binds the call's arguments, so the same tool
with new inputs asks again. Wider scopes and the blocking rules stay one click
away under "More choices". A request that is not exact-action eligible, has no
artifact scope, is Watch-only, or carries `retry_cannot_reuse_approval` gets
the full decision controls instead.

A call the MCP relay queues binds its context token as the exact version, the
same `tool-target` identity the hook path records, so its card offers Always
allow under every grant target the call earns, `session-site` included. A
relayed call whose hash is not a context token has no exact version and is
offered once only.

A prompt has no execution binding, so a review held at the prompt could offer
neither choice. When a prompt's only risks are ones a later tool call carries
out (reading local secrets, sending data out, deleting files, running a
subprocess), Guard sends it with a notice and reviews that tool call instead,
with both choices. That covers an everyday verb on its own (`format prices`,
`delete the old branch`, `then upload it`), which takes the class of the tool
call that would carry it out. A prompt that asks to switch Guard off or to
override trusted instructions, or whose risk Guard cannot classify, is still
held, and its notice says nothing is waiting for approval. So is a verb aimed at
a disk or removable drive, at every process, at Guard, or at a home, system or
production target.

Two limits follow from this. An agent can answer a prompt that asks for a
secret from text already in its conversation without a tool call, so no review
follows. That text reached the conversation through a reviewed read or the
person's own paste, and the reply goes only to the person who asked. Grok has
no field for a notice on a prompt it sends, so a flagged prompt there passes
without one. The tool call it leads to is still reviewed.

### What may ask in a sandboxed session

In a sandboxed session (contained entry on, see [contained entry](contained-entry.md)) the only
things that stop or ask are:

1. a stop a protection case depends on, with the reason code its Gauntlet case pins;
2. a held crossing class;
3. a folder grant offered after a denial;
4. a rule you or an administrator wrote.

Any other review in such a session is a defect. This narrows what asks, never what an ask offers:
every review that remains keeps Allow once and Always allow, and no approval binding widens. A rule
leaves the first class only through an entry in the [narrowing record](narrowing-record.json).

## Scope choices

The review card preselects the narrowest choice: the exact reviewed action,
allowed once. The Rust scope contract (`approval_scope_contract.rs`) sets that
recommendation whenever the exact action is offered, and the dashboard follows
it. Broader choices (this project, this source, this app, everywhere) stay
available but are never preselected.

Each choice is a label and one plain sentence. The card does not add a terms
table (applies to, expires, policy) under a choice: a person deciding in a few
seconds reads the label and the sentence, and the sentence says whether
anything is saved and where it applies.

Choosing a broader scope does not widen what the decision approves. A saved
allow at any scope still answers only the action whose hash it was saved
against.

A routine browser call can also offer "Always allow <verb> on <site>"
(the `site-verb` grant target, duration `always`). It is offered only for a
routine verb (navigate, read, click, type, key, select, scroll, screenshot or
tab control) in an isolated or dedicated browser profile, with a clean surface:
no password, payment or secret-looking input. It is saved with no expiry under
the browser driver's identity, the site, the risk category, the verb and the
profile mode, with no argument hash, so the next call of that verb on that site
runs without a card until the user removes the allow. A changed driver identity,
another site, verb, category or profile mode, or an unclean surface asks again.
It sits beside the exact-action choices and does not replace them: the card
still offers Allow once and the exact-action Always allow, and the scope
contract is unchanged.

A browser step that Guard holds because text would leave for another site
offers Allow once and Always allow like every other review, whether or not a
card interrupted the person. Always allow saves the exact call and, beside it,
a key for what the review named: text from that place to that site, or the
agent's own addresses on that site. The key is a digest of the two places and
never of the text. A step whose page Guard could not name saves the exact call
only. A block from the person or a team still wins over either.

In the person's own browser (a `shared` or `remote-debugging` profile) the first
card also offers two choices that let the agent use that browser: for this
session (`own-browser-session`, at most 8 hours) or for good (`own-browser`).
They name no site and allow no call by themselves, so the next call asks once
for its site. `site-verb` is offered there only once one of them holds, and a
durable site allow saved there stops covering calls when the browser choice ends
or is removed. A call that lists the open pages shows every site, so no site or
browser choice answers it. An exact-action Always allow keeps answering its own call either
way.

## Effect-bound reviews

In enforced mode Guard decides on the effect a call has where it becomes real,
not on the command text that led to it ([ADR 0021](adr/0021-effect-model.md)).
Contained calls and routine crossings ask nothing. A held crossing is the one
effect-bound review, and it keeps both choices:

- **Allow once** binds the effect digest: the effect key plus the exact
  payload identity, such as the old and new object ids of a push. It releases
  that one effect.
- **Always allow** binds the effect key: the effect class, the target
  identity, the credential identity and the verified condition set. The next
  effect with the same key runs without a card until the user removes the
  allow.

Both choices require proof of presence on a path no box can reach. A held
effect is released either by presence bound to its own digest or by a saved
Always allow on its key that a present person created. A held effect that is
retried unchanged after the answer is released on that retry, and an Allow
once is spent by it. Saved answers stay listed, with their class and key,
until the user removes them. The card
shows the effect, built from what the broker observed (refs and commit counts,
package and version, recipients, the diff of a host-trigger change), never
only the command text.

An effect key never covers another class. Always allow for `git.push.routine`
on a remote does not cover `git.push.force` on that remote, and a change in
target, credential or verified conditions is a different key, so Guard asks
again with both choices.

The release that introduces effect binding asks once more for saved approvals
whose command reaches a held class, and saves the answer under the effect key.
Saved approvals for commands that become contained stop being consulted,
because nothing asks. Where Guard reports harness-contained or advisory
([ADR 0023](adr/0023-enforcement-modes.md)), the text-bound rules above apply
in full.

## What the hash covers

When Guard can prove what a command runs, the approval token is the strong
exact-action token. It binds the resolved program and file contents as well as
the command, and it also binds the configured command extensions. Editing the
script or changing those extensions makes it a new command, so Guard asks once
more and both choices are offered again. A Guard upgrade that only changes the
compiled rules keeps the token. If the new rules block the command or require a
sandbox, the saved approval does not lower that.

Package approvals and skill, plugin and MCP-server approvals follow the same
rule. A new advisory or rule that matches an approved package or server shows
as a finding and leaves the saved approval in place. A blocking verdict still
blocks. Turning the detector registry off, or a detector that could not run,
still asks again.

The release that introduced this asks once more for proven-command Always
approvals and for skill, plugin and MCP-server approvals saved before it,
because their tokens changed shape. Package approvals saved with no advisory or
rule matched are not affected. After that one prompt, rule and feed updates
keep the approval.

When Guard cannot prove it, for example an executable outside the workspace
roots, a helper-selecting Git config or a mutable script launcher, the token
falls back to `native-command-hash-v1`. That hash covers:

- harness
- tool name
- workspace
- working directory (the payload `cwd`, else the workspace)
- for a shell tool, the command text
- for any other tool, its whole input as it was sent, including a `command`
  field and any other field, even when the input is not an object (empty only
  when the tool takes none)
- for an Oh My Pi `eval` made only of `commit` prelude drafts, the
  repositories the drafts commit to instead of the program text. A draft's
  subject, body and file selection are literal text that runs nothing, so
  Always allow holds for the next draft in that repository

Changing any of these produces a new command, and Guard asks again.

## Where it is enforced

| Concern | Code |
| --- | --- |
| Token for every review, with command-hash fallback | `rust/crates/guard-runtime/src/native_exact_action_op/token.rs` (`approval_token`, `command_hash`) |
| Resident exact-action answer | `rust/crates/guard-runtime/src/native_exact_action_op.rs` (`decide`, `Fallback::CommandHash`) |
| Allow once retry binding, with no package exclusion | `rust/crates/guard-runtime/src/native_exact_action_op/binding.rs` and the `Reuse::Argv` fallback in `native_exact_action_op.rs` |
| Saved package allows reused under `require-reapproval`, any scope | `rust/crates/guard-runtime/src/package_policy_resolve_approvals.rs` (`is_durable_exact_artifact_approval`) |
| Cloud Allow once for a package install still waiting on the request it queued (read and spent once, only by that install; it outranks a broader row such as the package-request family rule, but not a block saved for the artifact) | `rust/crates/guard-runtime/src/package_policy_resolve_approvals.rs` (`is_waited_exact_cloud_package_approval`) and `rust/crates/guard-runtime/src/guard_store_exact_cloud_package.rs`, reached from the post-wait re-check in `src/codex_plugin_scanner/guard/cli/commands_dispatch_local.py` |
| Saved allows on the direct hook path | `rust/crates/guard-runtime/src/hook_direct_saved_decision.rs` (`approvable`) |
| Approval scopes offered to the user | `rust/crates/guard-runtime/src/approval_scope_contract.rs` (`allow_is_non_overridable` excludes only non-review verdicts) |
| Saved allows on the daemon path | `rust/crates/guard-runtime/src/hook_render_saved_approval.rs` (`answer`), with the same `saved_verdict` as the direct hook |
| Final-action settle of an artifact verdict (a browser outcome other than allow, block or sandbox-required settles nothing; the settle never touches an approval choice) | `rust/crates/guard-runtime/src/hook_decision_artifact_finalize.rs` (`artifact_finalize`, `artifact_browser_outcome`). No Python caller runs this settle any more: the CLI hook answers through the daemon review path |
| Reuse of a saved approval on the artifact hook (claim, revalidate, settled). A saved allow is claimed before it is used, a claim that wins is always revalidated against the request it was issued for, a claim that loses never allows, reuse reads no scope, so Always allow is honored whichever scope saved it and under `require-reapproval` (only a trusted browser request's override reads the source, and it claims a gate-written allow), and a changed hash is refused and never claimed | `rust/crates/guard-runtime/src/hook_decision_artifact_reuse_step.rs` (`artifact_reuse_step`). No Python caller runs this plan any more: the CLI hook answers through the daemon review path, as the bridges do |
| Gathering of local tool-grant evidence on a native tool request, and the receipt `approval_source` label (a label of who approved; it never narrows the choices offered) | `rust/crates/guard-runtime/src/hook_artifact_compose_policy_tail.rs` (`local_eligibility_required`, `approval_source`) |
| PreToolUse floor on a native command (a review or require-reapproval floor stays that tier and keeps both choices; a sandbox-required floor keeps that tier instead of collapsing to a block, while the containment rewrite stays routed from the edge result; an allowed local CLI grant never settles below a require-reapproval floor; no pre-tool review, or no local CLI grant answer, is the host outage response, never a floor or action the transport picks) | `rust/crates/guard-runtime/src/hook_decision_pretool_floor.rs` (`pretool_floor`), answered through the resident `hook_decide` operation; the local CLI grant step is `rust/crates/guard-runtime/src/local_cli_grant_op.rs` (`decide_allowed_launch`), reached from `src/codex_plugin_scanner/guard/local_cli_hook.py` (`_native_local_cli_hook_reply`) through `rust/crates/guard-runtime/src/local_cli_hook_op.rs` (`evaluate_local_cli_hook_request`) |
| Containment routing of a native PreToolUse answer (a review that is not routed keeps its card with both choices; only a sandbox-required answer goes to the contained sink; an outside-roots review an allowed local CLI covers is lifted to allow by the edge's custom rule, as that CLI's Always allow would, and otherwise keeps the review; an allowed local CLI also answers inside a larger command, when the rest of that command passes the same checks without it (`rust/crates/guard-runtime/src/edge_local_cli_remainder.rs`); whether the sink takes a receipt is answered per harness and host, and a host with no sink for the profile, Windows included, keeps the receipt and says so instead of allowing; no resident answer is the host outage response, never a route the transport picks) | `rust/crates/guard-runtime/src/hook_decision_containment_route.rs` (`containment_route`, `containment_sink`; `edge_route` stamps the same route on the PreToolUse edge so no second round trip is needed) and `rust/crates/guard-runtime/src/hook_decision_containment_rewrite.rs` (`containment_rewrite`: the resident writes the private request snapshot and quotes the sink command, and a call it cannot snapshot keeps its receipt; `routed_shape` proves the response preserves every input field except command; `rust/crates/guard-runtime/src/edge_containment.rs` answers the same rewrite on the edge, after its self-check, when the daemon's envelope carries `containment_sink`, and marks it `containment_rewrite`; a sink route in a workspace without that mark is the host outage response, never a second resident call), consumed by `src/codex_plugin_scanner/guard/hook_review/hook_worker_native.py` as the resident's stamped route |
| PostToolUse output of a call admitted on an approval (the PreToolUse that lets a reviewed call through on Allow once or Always allow records a witness keyed by the harness's own call id and the tool name; the PostToolUse with the same call id and tool reads it back, even when the host presents the executed input differently, and only then does a policy floor that already sent the call to review, such as `subprocess_action: review`, stop holding the output. A secret or sensitive-output verdict and a block floor are never lowered; a harness with no proven call id gets no witness) | `rust/crates/guard-runtime/src/native_admitted_call.rs` (`accepted`, `record_for_hook`, `admitted_for_post`), written by the direct hook or from the daemon’s final delivered review after its binding check and any claimed approval spend, read in `rust/crates/guard-runtime/src/policy_enforcement_post.rs` (`apply_post_tool_policy_with_witness`) |
| Guard's own wait for a review (`hol-guard approvals wait`, `approvals retry-hint` or a listing, on the hook's own Guard home) is not held by the subprocess floor, so the instruction a review card gives can be followed under `subprocess_action: review` | `rust/crates/guard-command/src/pretool/guard_home_option.rs` (`guard_approval_inspection_command`), applied in `rust/crates/guard-runtime/src/policy_enforcement.rs` (`apply_pre_tool_policy_with_inspection`) |
| Review card choices | `dashboard/src/approval-retry-guidance.ts`, `dashboard/src/review-decision-card.tsx` |
| Always allow on held browser text (the exact call, and the pair of places it named) | `rust/crates/guard-runtime/src/browser_leak_key.rs` (`decision`), read by `hook_direct_leaving.rs` at the hook and `mcp_relay_decide_saved.rs` at the relay |
| Durable "Always allow <verb> on <site>" for a routine browser call (offered for a routine verb in an own profile with a clean surface, saved with no expiry, and covering only the same driver identity, site, category, verb and profile mode) | `rust/crates/guard-runtime/src/browser_site_grant.rs` (`site_selector`, `site_covers`), offered and picked in `rust/crates/guard-runtime/src/temporary_mcp_grant.rs`, tried by `rust/crates/guard-runtime/src/browser_grant_scope.rs` (`site_grant_selectors`), shown in `dashboard/src/temporary-mcp-approval.ts` |
| Effect key and effect digest | `rust/crates/guard-contracts/src/effect_model.rs` (`compute_effect_key`, `compute_effect_digest`); the review and its two choices in `rust/crates/guard-contracts/src/effect_review.rs` (`EffectReviewV1`, `EffectDecisionV1::covers`) |
| Effect-bound Allow once and Always allow for a held crossing, with presence proof | the broker consults the session's releaser before it holds: `rust/crates/guard-egress-broker/src/effect_release.rs` (`check`), at the outbox hold and on the unchanged retry of a held push (`outbox_effect.rs`) and the held credential route in `lend.rs`; the saved answers, signed with the local authority key, in `rust/crates/guard-runtime/src/guard_store_effect_reviews.rs` (`release`, `answer`); the answer itself in `rust/crates/guard-runtime/src/guard_store_effect_ops.rs`, reached only through the dashboard's high-risk gate |
| Proposal with both choices for a denial policy could permit | `rust/crates/guard-egress-broker/src/effect_release.rs` (`proposal`), recorded from the unpinned-host refusal in `rust/crates/guard-egress-broker/src/terminate.rs` (`proposal_answered`) |
| One more ask for a saved command approval that reaches a held class | `rust/crates/guard-runtime/src/guard_store_effect_reviews.rs` (`command_approval_reaches`, `migration_done`) with the command forms in `rust/crates/guard-runtime/src/guard_store_effect_command_reach.rs` |

## Regression tests

- `rust/crates/guard-runtime/src/native_exact_action_op/approval_fallback_tests.rs`
- `rust/crates/guard-runtime/src/native_exact_action_op_tests.rs` (`a_windows_launch_falls_back_to_the_command_hash`)
- `rust/crates/guard-runtime/tests/fixtures/hook_direct_saved_decision_vectors.json` (`allow-guard-control`, `allow-package`)
- `rust/crates/guard-runtime/src/package_policy_resolve_op_tests.rs` (`a_saved_allow_of_any_scope_lets_the_identical_require_reapproval_retry_run`, `a_changed_artifact_is_reviewed_again_whatever_scope_saved_the_allow`)
- `rust/crates/guard-runtime/src/package_policy_resolve_op_tests.rs` (`a_waited_exact_cloud_allow_lets_the_install_run_once`, `a_waited_exact_cloud_allow_needs_its_resolved_package_request`)
- `rust/crates/guard-runtime/src/guard_store_exact_cloud_package_tests.rs` (`the_allow_outranks_a_family_rule_row_but_not_a_block_saved_for_the_artifact`)
- `tests/test_guard_exact_cloud_package_wait.py` (`test_the_install_that_waited_runs_once_and_a_later_retry_is_reviewed_again`, `test_a_family_rule_row_does_not_hide_the_waited_cloud_allow`, `test_a_block_saved_for_the_artifact_still_wins_over_the_waited_cloud_allow`)
- `tests/test_guard_package_workspace_approval.py` (`test_workspace_package_approval_is_reused_across_linked_worktrees_with_the_same_dependency_graph`)
- `tests/test_native_review_exact_action_always.py`
- `tests/test_native_exact_action_read_only_identity.py`
- `tests/test_native_exact_action_benign_offers.py`
- `tests/test_script_approval_reproduction.py`
- `tests/test_guard_approval_scope_contract.py`
- `rust/crates/guard-runtime/src/hook_decision_artifact_review_route_tests.rs` (`review_tier_verdicts_keep_allow_once_and_always_allow`)
- `rust/crates/guard-runtime/src/hook_decision_artifact_finalize_tests.rs` (`only_an_approval_or_a_terminal_verdict_settles_the_hook`)
- `rust/crates/guard-runtime/src/hook_decision_artifact_reuse_step_tests.rs` (`allow_once_revalidates_the_request_it_was_issued_for`, `a_saved_allow_is_honored_at_any_scope`, `a_saved_package_allow_is_honored_under_require_reapproval`, `a_changed_hash_is_refused_and_never_claimed`, `a_lost_claim_never_allows`)
- `rust/crates/guard-runtime/src/hook_decision_hook_route_tests.rs` (`every_route_keeps_the_review_path_and_fails_closed`)
- `rust/crates/guard-runtime/src/hook_decision_claude_permission_verdict_tests.rs` (`claude_permission_reviews_keep_allow_once_and_always_allow`)
- `rust/crates/guard-runtime/src/hook_artifact_compose_policy_tail_tests.rs` (`review_tier_verdicts_keep_allow_once_and_always_allow`)
- `rust/crates/guard-runtime/src/hook_decision_pretool_floor_tests.rs` (`a_review_floor_keeps_allow_once_and_always_allow`, `sandbox_required_keeps_its_tier`); `rust/crates/guard-runtime/src/hook_artifact_compose_op_tests.rs` (`a_cli_grant_never_settles_below_a_reapproval_floor`)
- `rust/crates/guard-runtime/src/hook_decision_pretool_floor_tests.rs` (`a_malformed_answer_is_rejected_not_floored`) and `tests/test_guard_native_local_cli_identity.py` (`test_no_resident_answer_for_the_local_cli_step_is_the_host_outage`)
- `rust/crates/guard-runtime/src/hook_decision_containment_route_tests.rs` (`a_review_keeps_allow_once_and_always_allow`, `a_host_with_no_sink_says_so`, `the_edge_carries_the_route_the_query_answers`)
- `tests/test_containment_route_wire.py` (`test_a_review_keeps_allow_once_and_always_allow`, `test_a_malformed_route_is_an_outage_not_a_route`, `test_a_host_without_a_sink_keeps_the_receipt_and_says_so`)
- `rust/crates/guard-runtime/src/native_admitted_call_tests.rs` and `rust/crates/guard-runtime/src/policy_enforcement_admitted_call_tests.rs` (`approved_call_output_is_not_held_again_by_the_subprocess_floor`, `approval_witness_never_releases_secret_output_or_a_block_floor`, `own_approval_wait_passes_the_subprocess_floor`)
- `rust/crates/guard-runtime/src/mcp_relay_decide_ask_invariant_tests.rs` (`every_grant_target_leaves_allow_once_and_always_allow_on_the_card`, `a_relayed_call_names_its_context_token_as_the_exact_version`, `a_call_on_the_approval_center_is_a_block_with_no_choice_to_offer`)
- `ci/gauntlet/approval_retry.json` (`approved-retry-waited-command`)
- `dashboard/src/approval-retry-ux.test.ts`, `dashboard/e2e/approval-scope-ui.spec.ts`
- `rust/crates/guard-runtime/src/temporary_mcp_grant_durable_tests.rs` (`a_routine_verb_in_an_own_profile_offers_the_durable_allow`, `the_durable_allow_is_saved_without_an_expiry_under_verb_site_and_profile`, `the_durable_allow_takes_only_its_own_duration_and_no_other_target_takes_it`), `rust/crates/guard-runtime/src/guard_store_temporary_mcp_site_tests.rs` (`a_durable_verb_site_allow_covers_the_same_verb_and_profile_only`), `dashboard/src/temporary-mcp-approval.test.tsx`
- `rust/crates/guard-contracts/tests/effect_contracts.rs` (`effect_key_binds_class_target_credential_and_conditions`, `effect_key_is_stable_across_releases`)
- `rust/crates/guard-contracts/src/effect_review_tests.rs` (`every_review_offers_both_choices_with_the_narrowest_preselected`, `allow_once_covers_only_the_digest_it_names`, `always_allow_on_a_routine_key_never_covers_a_held_variant_on_the_same_target`)
- `rust/crates/guard-egress-broker/src/effect_release_tests.rs` (`an_unanswered_effect_is_held_and_recorded`, `a_refusal_policy_could_permit_records_a_proposal_and_unknown_records_none`) and `rust/crates/guard-egress-broker/tests/outbox.rs` (`an_always_allowed_effect_key_is_honored_and_covers_no_other_class`, `allow_once_is_spent_by_one_effect_digest`)
- `rust/crates/guard-runtime/src/guard_store_effect_reviews_tests.rs` (`always_allow_is_honored_on_every_later_call_and_after_a_restart`, `a_changed_identity_is_asked_about_again`, `allow_once_is_spent_by_the_one_digest_it_names`, `always_allow_on_a_routine_key_never_covers_a_held_variant_on_the_same_target`, `an_answer_whose_signature_does_not_verify_covers_nothing`, `a_saved_command_approval_that_reaches_a_held_class_is_asked_about_once_more`)
- `rust/crates/guard-runtime/src/daemon_edge_effects_tests.rs` (`only_the_two_effect_answers_are_routed`, `a_malformed_answer_is_refused_before_the_gate_or_the_store`)
- `dashboard/src/effect-review-card.test.tsx`
- `ci/gauntlet/approval_retry.json` (`effect-allow-once-force-push`, `effect-always-allow-survives-restart`, `effect-held-review-shows-staged-push`)

If one of these fails after a change, fix the change. Do not relax the test.
