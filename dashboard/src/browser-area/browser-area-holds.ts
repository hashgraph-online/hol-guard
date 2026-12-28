import { isRecord, text, type Json } from "./browser-area-fields";

/** What became of a held step. */
export type BrowserHoldOutcome = "held" | "allowed" | "blocked" | "expired";

/** A step Guard held without asking anyone. The agent was told why and how else to do it. */
export type BrowserHold = {
  requestId: string;
  harness: string;
  /** The kind of browser step, or null for an agent's own web search or fetch. */
  intent: string | null;
  /** Guard's own sentence. It names where the text came from and where it was going. */
  why: string;
  heldAt: string | null;
  outcome: BrowserHoldOutcome;
  /** The report the person saved, with every value masked, or null. */
  report: Json | null;
};

const OUTCOMES: readonly BrowserHoldOutcome[] = ["held", "allowed", "blocked", "expired"];

export function normalizeHolds(payload: unknown): BrowserHold[] {
  if (!isRecord(payload) || !Array.isArray(payload.holds)) return [];
  return payload.holds.flatMap((row) => {
    if (!isRecord(row)) return [];
    const requestId = text(row.request_id);
    if (requestId === null) return [];
    return [
      {
        requestId,
        harness: text(row.harness) ?? "an agent",
        intent: text(row.intent),
        why: text(row.why) ?? "Guard kept no reason for this step.",
        heldAt: text(row.held_at),
        outcome: OUTCOMES.find((outcome) => outcome === row.outcome) ?? "held",
        report: isRecord(row.report) ? row.report : null,
      },
    ];
  });
}
