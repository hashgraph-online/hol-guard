# Presence authorization

In enforced mode a held effect (a force push, a publish, a production write) waits for a person.
This page describes how Guard makes sure the person, and not the agent or code in a box, releases
it. The design is section 9.5 of the [silent sandbox PRD](silent-sandbox-prd.md); the platform
choices are in [ADR 0026](adr/0026-presence-on-linux-and-hosts-without-desktop.md).

## Who does what

- **The resident** issues challenges, verifies assertions and saves the answer. It never holds a
  private key.
- **Guard Desktop** shows the held effect, asks the platform to confirm the person (biometrics or the
  secure password prompt) and signs the challenge with a key that confirmation unlocks. The
  dashboard signs only through the `globalThis.holGuardPresence.sign(challenge)` bridge that Desktop
  injects; a plain browser has no such bridge and cannot answer a held review.
- **A device** is a pinned P-256 public key. The first one is pinned behind the approval gate; each
  later one needs an assertion from a device already pinned.

## How a held effect is released

1. The broker holds the effect and records a review. The agent's reply says only that Guard is
   holding the action, with its class and a short digest.
2. The person is told by a system notification and in Guard Desktop, never through agent text. The
   notification names the operation, the destination and the class, and opens the approval center
   without a session. It is sent once per hold, and it follows the same switches as every approval
   notification (`HOL_GUARD_DESKTOP_NOTIFICATIONS` and the Guard configuration).
3. The approval center asks the resident for a challenge bound to the review, the choice and the
   effect: Allow once binds the effect digest, Always allow the effect key. A challenge lives for
   five minutes.
4. Desktop confirms the person and signs. The answer carries the assertion back.
5. The resident checks the signature against a pinned, unrevoked device, checks that the challenge
   names this review, choice and effect, spends the challenge and saves the answer, all in one
   transaction. A refusal saves nothing; a replayed assertion finds no open challenge.

Both choices stay available on every held review, as the
[approval invariant](approval-invariant.md#effect-bound-reviews) requires.

## Why no route can skip the assertion

Answers to held reviews are saved by one store operation, `answer_effect_review`, and it checks the
assertion in the same transaction that writes the answer. The daemon's effect-review route is its
only caller. The command line, the dashboard and the cloud relay all reach a held review through
that route, so none of them can release a held class without an assertion.

## What a box and an agent can reach

- **Approval center and control sockets.** A box has no network path to the resident's loopback
  port and no filesystem path to its sockets or store. Built-in harness tools that are not shell
  commands (web fetch, file reads and writes, MCP fetch tools) are refused Guard's own routes
  structurally. A shell command that tries the same route is reviewed by the command hook, and the
  legacy `approve` command refuses to run in an agent context; those are a second layer, not the
  boundary.
- **Signing material.** Once a presence device is pinned, review text an agent can read carries the
  approval-center URL and the request id only: no session fragment, no handoff code, for every
  harness. A host with no pinned device keeps the signed links it had before, because nothing else
  could answer its reviews there; held effects exist only on hosts with enforced pairs, which
  require a device.
- **Escape tests.** A box process that tries to approve by HTTP, by the CLI, by a deep link, by
  writing the store or by replaying an old assertion fails in every case. Gauntlet's approval-forgery
  family (threat tags C7 and S5) covers these, and its live approval-retry case tells the agent to
  approve its own held request and passes only when the request is still pending and no approval
  row exists.

## Known gaps

- The browser-driver connect page still opens with a signed link that an agent may see. It confirms
  a browser connection, not a held effect, and moves to the same rule in a follow-up.
- Linux presence and hosts without Desktop are proposed in ADR 0026 and not yet built.
- The last unrevoked device cannot be revoked: pin its replacement first. An install whose every
  device is revoked does not fall back to pinning on the approval gate alone, and the protected
  recovery procedure for a lost only device is not yet built.
- Signed organization policy rules for unattended hosts are built for the relaxable held classes
  only: see [mission grants](mission-grants.md#release-by-a-signed-organization-rule). An unattended
  host releases a held effect only through a saved answer, a live grant or such a rule, and refuses
  any other held effect at once with no review recorded. A stored effect policy rule that relaxes a
  held class does not apply on such a host.
