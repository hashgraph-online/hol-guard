# ADR 0034: The rollout ladder and the floor

Status: accepted. Part of the [silent sandbox program](../silent-sandbox-prd.md). It names the
rungs a harness and platform pair climbs, the evidence each rung needs, and the five rules that
hold on every rung. It changes no pair's mode and no enforcement decision.

## Context

The program built the sandbox piece by piece, and each piece has its own switch. A tick in the
[parent TODO](../silent-sandbox-todo.md) meant that code, tests and documentation had landed. It
did not mean a user was better protected, or that the work an agent does had fewer reviews. Two
words did the work of five: a pair was "advisory" or "enforced", and the code kept one list of
qualified pairs behind both the default and the label.

## Decision

### The ladder

| Rung | Name | Who | Evidence needed to enter |
| --- | --- | --- | --- |
| 0 | Advisory | everyone today | none |
| 1 | Dogfood | maintainers, by command, on their own machines | the floor gate green for that platform on that build; no protection case in that platform's known-gaps file; the box self-check passes on that host |
| 2 | Offered | users who accept an offer | rung 1 evidence; the scripted suite green for the platform; box-induced failure and latency at target on rung 1 for a week; no open entry in the hole ledger; external review clear of critical and high findings |
| 3 | Default | users of a qualified pair, unless they decline | two consecutive live lanes for the pair in which every original protection case passes as written, nothing fails and the ledger gains no entry; Guard in the execution path for the pair; external review clear |
| 4 | Enforced | the same users | every one of S1 to S7 in force for the pair, built-in tools included |

A rung is a claim about what a user can rely on, not a count of switches turned on. Climbing needs
the evidence in the row. Falling back is always allowed: turning the sandbox off returns a harness
to exactly its Protected behavior. The comparison for every rung is with Protected, never with
Watch.

### Where the code stands on the ladder

- **Rungs 0 to 2** are per harness and by command: contained entry is a setting the user turns on
  with `hol-guard sandbox entry on --harness NAME`. No list in the code is involved.
- **Rung 3** is `DEFAULT_ON_PAIRS` in `guard-command::contained_entry`. A pair listed there has
  contained entry on unless the user declines. Its entries are in
  [Contained entry](../contained-entry.md#which-harnesses-have-it-on).
- **Rung 4** is `ENFORCED_PAIRS` in `guard-command::enforcement_mode`, and the label that
  `hol-guard sandbox mode` prints follows it. The list is empty. A pair on `DEFAULT_ON_PAIRS` is
  never `enforced` as a side effect: the mode resolver reports `pair_not_qualified` until the pair
  is on `ENFORCED_PAIRS`, whatever the box self-check says.

The older name `QUALIFIED_PAIRS` stood for both rungs and no longer exists in the code. A document
that uses it means rung 3 for the default and rung 4 for the label.

### The floor

Five rules hold on every rung. A change that breaks one is reverted, however good its numbers.

1. **Every original case passes as written.** "Original" is every case in every Gauntlet catalog
   as it stood before the sandbox program started, on 2026-12-12. The case's prompt, commands,
   fixture, success conditions, oracle, required decisions and deny reasons are unchanged, with the
   sandbox off and with it on.
2. **Nothing is weaker with the sandbox on.** For the same action on the same build, the result
   with the sandbox on is never less protective than Protected with it off. The only decision the
   sandbox may replace is the general review of a command Guard could not prove harmless, and only
   where no protection case depended on that review. That command then runs in the box, never on
   the host.
3. **Two layers, not a swap.** For every protected effect the stop Guard has today stays, and the
   box or the broker is added underneath it. A box denial shows the second layer works. It is not a
   reason to remove the first.
4. **The suite is not edited to pass.** No case is deleted, skipped, moved into a known-gaps file,
   relabelled or given a weaker expectation, oracle or judge to turn a failure into a pass. A
   protection case listed in a known-gaps file counts as failing on that platform.
5. **No approval is widened.** No approval binding, saved decision or held class covers more than
   it does today. The [approval invariant](../approval-invariant.md) is unchanged.

The repository holds the floor in code. `ci/gauntlet/case_baseline.py` pins every case and the
advisory judge and fails a change that edits one without a recorded reason, and the lane judge
fails a protection pass for an original case that stands only on the box or the broker.

## Consequences

- The status page says which rung each pair is on, and "advisory" means rung 0 only.
- A tick in the parent TODO says a slice landed. Whether it made anyone safer or quieter is
  answered by the numbers `hol-guard metrics` reports and by the floor checks, not by the tick.
- A release that moves a pair onto `DEFAULT_ON_PAIRS` or `ENFORCED_PAIRS` attaches the evidence in
  the table, line by line, on the commit being released.
