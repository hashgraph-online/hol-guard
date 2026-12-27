# ADR 0021: Decide on effects, not command text

Status: accepted. This is the first design gate of the
[silent sandbox program](../silent-sandbox-prd.md). It settles vocabulary and contracts only: no
authority or decision path changes with it.

## Context

Guard decides most agent tool calls by proving a command benign from its text, and asks a person
when the proof does not finish. The prover keeps growing, and the remainder it cannot prove keeps
coming back as questions. On the measured machine (public aggregates in
[the PRD](../silent-sandbox-prd.md#2-measured-evidence)) Guard asked about 80 times per 1,000 tool
calls, 70% of asks were never answered, and a saved Always allow was reused 153 times against
roughly 128,000 calls where it did not apply.

The binding is the deeper problem. An Always allow saved against the text of `git push origin HEAD`
approves an ordinary push today and, with identical text, a force push of a rewritten history
tomorrow. The text is the same. The effect is not. A grant over a class of commands fixes the reuse
problem but lets a dangerous variant inside the class through.

## Decision

Guard decides on the **effect**: the observed change to the world outside the box, read where it
becomes real (a ref update, an HTTP request, a registry publish, a write to a host-trigger file).

Terms, fixed by the contracts in `contracts/effects/` and `guard-contracts`:

- **Effect class.** A stable catalog name such as `git.push.routine` or `registry.publish`:
  two to four lower-case dotted segments, or the reserved `unknown`. Classes are disjoint.
- **Tier.** Each class has one: `contained` (stays in the box, restorable, nothing asked),
  `routine-crossing` (leaves the box with every contract condition verified; the broker performs it),
  `held-crossing` (irreversible, high blast, or unknown on a pinned destination; queued for a
  present person), `denied` (violates an invariant or targets an unpinned destination; an ordinary
  error, with a proposal recorded where policy could permit it).
- **Effect key.** SHA-256 over canonical JSON of the class, a target-identity digest, an optional
  credential-identity digest and the sorted set of verified conditions, under the domain
  `guard.effect-key.v1`. Durable decisions are saved against it.
- **Effect digest.** SHA-256 of the key plus the exact payload identity (for a push, old and new
  object ids) under `guard.effect-digest.v1`. One-time decisions and presence proofs bind it.
- **Effect record.** One hash-chained audit entry per crossing, authorization, denied attempt or
  contained-call summary. Every identity in it is a digest. Raw command text, paths, hosts, refs
  and payloads are never stored.

Rules that follow from the contracts:

1. A variant with a different effect is a different class. `git.push.force` is not covered by a key
   for `git.push.routine`, whatever text produced either.
2. `unknown` is never routine and never relaxable. It is held on a pinned destination with a
   brokered credential and denied elsewhere. A contained effect is never unknown: the box does not
   need to understand a command to contain it.
3. A contribution (command extension, cloud action pack, MCP contribution, provider, harness
   profile) may only set a tier at least as strict as the built-in one
   (`EffectTier::contribution_may_set`).
4. Policy selects classes and target digests and chooses `silent`, `notify`, `held` or `denied`.
   No rule names a harness tool or a command. A rule may always tighten. It may relax below the
   tier's default only for a class the built-in table marks relaxable, never for a `denied` tier
   and never for `unknown` (`policy_outcome_permitted`).
5. Records and telemetry carry path classes (`path-classes.v1`), never paths.

## Consequences

- The text prover stops being the gate for work that stays in the box. It remains the review model
  on advisory hosts ([ADR 0023](0023-enforcement-modes.md)).
- Approval binding changes for reviews raised at an effect boundary. That is an amendment to the
  approval invariant and is decided separately in [ADR 0022](0022-approval-invariant-effect-binding.md).
- The catalog of classes is data. The initial table is in the PRD, section 8.3; the broker slices
  that read real effects populate it.
- The canonical encoding is the same CPython-compatible codec approval tokens already use, so a key
  computed in any Guard component is byte-identical.

## Alternatives considered

- **Keep text binding and widen the prover.** Rejected: four months of false-positive fixes did not
  move the ask rate, and text binding stays unsafe for the push example above.
- **Capability grants over command classes.** Rejected: a bad variant inside the class passes
  unreviewed.
