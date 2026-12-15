# ADR 0023: Enforcement modes and honest labeling

Status: accepted. Part of the [silent sandbox program](../silent-sandbox-prd.md). It names the modes
Guard reports per harness and platform pair. No pair changes mode with this record: every pair stays
advisory until the gate below is met for it.

## Context

[ADR 0021](0021-effect-model.md) removes text review for work that stays in Guard's box. That is
only safe where the box, the broker and authority isolation actually hold for the harness and
platform in use. They do not hold everywhere: Windows has no workspace-write box yet, macOS Seatbelt
profiles do not nest, some harnesses run their own sandbox, and some run built-in file and fetch
tools in their own process, outside any per-call box.

If Guard turned off text review wherever it could start a box, a pair with a gap would lose both the
review and the guarantee. If it kept text review everywhere, the ask rate would not move.

## Decision

Guard reports exactly one mode per harness and platform pair, and decides that mode from verified
state, never from configuration alone.

| Mode | Meaning | Text review |
| --- | --- | --- |
| `enforced` | Security invariants S1 to S7 of the PRD hold for this pair and are self-checked per call | Off. Contained calls ask nothing, routine crossings are brokered, held crossings use effect-bound reviews ([ADR 0022](0022-approval-invariant-effect-binding.md)) |
| `harness-contained` | Guard's box cannot run here, and the harness's own sandbox is in force and verified | On. Shown as weaker than enforced. No broker guarantees |
| `advisory` | Neither | On. The current review model and approval token rules apply in full |

Rules:

1. **S9, honest labeling.** `enforced` is shown only where S1 to S7 all hold. Any doubt is
   `advisory`. A pair never claims a mode its self-check has not passed in the current session.
2. **Self-check per call, fail closed.** In enforced mode each call verifies its box before it runs.
   A failed check is an ordinary error to the agent and an outage to the user. It never becomes
   host execution, and it never silently downgrades the session to advisory.
3. **Delivery, in order of preference.** `session-envelope` (the harness and its children run in
   one box), `shell-interposition` (Guard supplies the shell), `hook-rewrite` (the hook replaces
   the call's input), and `receipt-reissue` (today's fallback, which tells the agent to retry). Only
   the first three count as direct delivery (`HarnessProfileV1::has_direct_delivery`).
   `receipt-reissue` alone cannot reach enforced, because it breaks developer-experience invariant
   D4.
4. **Built-in harness tools.** Where the harness process is outside the box, its built-in file and
   fetch tools are decided from their typed arguments against the same roots, path classes and
   pins. That is a structural check over typed fields, not a proof over shell text.
5. **The harness sandbox.** When Guard's box is in force, the harness profile turns the harness's
   own sandbox off by the mechanism it names (`ownSandbox.disableWhenGuardBoxed`). Guard's per-call
   self-check replaces it. The harness sandbox is the fallback for `harness-contained` only.
6. **Enforcement gate.** A pair moves to enforced only after its escape suite passes, its
   compatibility corpus meets the box-induced failure target, and its Gauntlet lane runs under
   effect enforcement. Until then the text prover stays the decision path for it and is not removed.
7. **Contract.** The mode values and their text-review behavior are fixed in `guard-contracts`
   (`EnforcementMode`, `keeps_text_review`).

## Consequences

- Windows stays advisory until a workspace-write AppContainer box ships.
- macOS uses per-call boxes by default. A session envelope there is a strict option with roots fixed
  at launch, or the future VM provider.
- Every user-facing surface that shows protection state (CLI status, Desktop, the session summary)
  takes the mode from one resolver, so two surfaces never disagree about a pair.
- Advisory pairs keep today's behavior exactly, including every approval invariant test.

## Alternatives considered

- **Enforce wherever a box can start.** Rejected: a pair with a delivery or built-in-tool gap would
  lose review without gaining a guarantee.
- **A single global mode.** Rejected: protection differs per harness and platform, and a global
  label would overstate it for the weakest pair.
