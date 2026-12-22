# Rung 1 measurement, 2026-12-21

This is the measured result for GSR-T091: how rung 1 behaves in real use against each row of the
metrics table in the parent PRD (section 14). It is a dated record, not a target. Every miss is named.

## What this measures, and its limits

- The numbers come from a read-only copy of one developer machine's Guard store, taken on
  2026-12-21. Nothing here is a fleet figure.
- The decision receipts in that store start on 2026-12-20 at 12:25 UTC, so the receipt window is
  about one day, not the seven days the row asks for. The approval rows reach back to 2026-11-28
  and the repeat-ask figure uses the 2026-12-14 to 2026-12-21 slice. The one-day figures are
  indicative only. Run the same counts again once seven days of receipts exist.
- Only aggregate counts are published. No command text, path or approval row is quoted.
- Counts are per harness. A harness with no receipts or no approval rows in the window is marked
  not measurable, not zero.

## Results

| Metric (PRD section 14) | Target | Measured | Met |
| --- | --- | --- | --- |
| Asks per 1,000 tool calls, Claude Code | under 1 | 82.4 (1,049 approval rows over 12,734 tool calls) | No |
| Asks per 1,000 tool calls, Qoder | under 1 | 57.1 (179 over 3,136) | No |
| Asks per 1,000 tool calls, Devin | under 1 | not measurable: 11,550 tool calls, no approval rows (it runs in watch mode, which records receipts and no requests) | Unknown |
| Asks per 1,000 tool calls, Codex and others | under 1 | not measurable: no receipts in the window | Unknown |
| Asks never answered, Claude Code | under 5% | 17.3% (182 of 1,049 still pending) | No |
| Asks never answered, Qoder | under 5% | 0% (0 of 179) | Yes |
| Repeat asks for an answered effect key, Claude Code | 0 | 11.2% of approval rows since 2026-12-14 repeat an earlier row for the same artifact (278 of 2,480) | No |
| Repeat asks, Qoder | 0 | 0 of 768 | Yes |
| Box-induced failures | under 0.5% of contained calls, all recorded | 63.3% of contained runs in the window failed (169 failed, 98 finished); every failure carries a reason code | No |
| Re-issue round trips caused by Guard | 0 in enforced mode | not recorded by the store | Unknown |
| Held crossings released without presence proof | 0 | covered by the escape suite, not by this store | Not measured here |
| Escape-suite failures | 0 | see `ci/gauntlet/hole_ledger.json` and the escape-suite job | Not measured here |
| Added latency, p95 | 30 ms box entry, 5 ms per brokered request | not recorded by the store | Not measured here |
| Gauntlet rows (quiet rate, protection cases, coverage cells, `PreToolUse` p95) | per PRD | reported by Gauntlet qualification, not by this store | Not measured here |

## Each miss, named

1. **Asks per 1,000 calls, Claude Code and Qoder.** About 80 and 57 asks per 1,000 calls against a target
   under 1. Rung 1 still asks for most of the families the effect model is meant to settle on
   its own. Receipts show review actions on 2,639 Claude Code calls and 337 Qoder calls in the
   window, and 391 and 577 calls already sent to the box instead of asking.
2. **Unanswered asks, Claude Code.** 182 requests are still pending. The store does not say
   why, so the cause is open: the answer path may not be reaching the person in time, or the ask
   may have been raised again and answered under another row.
3. **Repeat asks, Claude Code.** 278 rows repeat an artifact already asked about. Approvals do
   not carry across every route that reaches the same effect, which the effect-key reuse in rung 2
   is meant to fix.
4. **Box-induced failures.** Of 169 failed contained runs in the window, 86 (51%) were the
   restricted test runner reporting the box unavailable, 64 (38%) were a held undo journal, 17
   were an invalid workspace or command for the restricted runner, and 2 were other. These are
   contained-run failures, not all box denials. The store does not separate a box denial from
   other causes, so the box-induced share is somewhere between the 2 failures that are neither
   runner nor journal and the full 63.3%. Separating the causes is a recording gap.
5. **Devin and Codex.** Not measurable from this store. Devin's approval rows are not recorded in
   watch mode, and Codex has no receipts in the window.
6. **Re-issue round trips and latency.** The store has no field for either.

## Reading this for the rung 2 decision

Nothing here meets rung 1's own targets, and the `ENFORCED_PAIRS`, `DEFAULT_ON_PAIRS` and
`SHIM_CHECKS_PASSED` lists stay empty (GSR-D9). The measurement does not support offering rung 2 on
its own: the repeat, never-answered and box-failure rows must come down first. The count of calls
already sent to the box instead of asking (the sandbox-required receipts) is the quantity rung 2
would grow.
