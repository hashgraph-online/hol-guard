/** A tool of a shipped browser driver that its profile does not list yet, and how often it asked. */
export type UnlistedToolRow = { driver: string; tool: string; asks: number };

const DRIVER = /^browser\.[a-z0-9-]{1,64}$/;
const TOOL = /^[A-Za-z0-9_.-]{1,64}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Rows that can only be driver ids, tool names and numbers. Anything else is dropped, so it can never be copied. */
export function normalizeUnlistedTools(payload: unknown): UnlistedToolRow[] {
  if (!isRecord(payload) || !Array.isArray(payload.tools)) return [];
  return payload.tools.flatMap((row: unknown) => {
    if (!isRecord(row)) return [];
    const { driver, tool, asks } = row;
    if (typeof driver !== "string" || !DRIVER.test(driver)) return [];
    if (typeof tool !== "string" || !TOOL.test(tool)) return [];
    if (typeof asks !== "number" || !Number.isSafeInteger(asks) || asks < 1) return [];
    return [{ driver, tool, asks }];
  });
}

/** The report to paste into a public issue: driver ids, tool names and counts, and nothing else. */
export function unlistedToolsReport(rows: UnlistedToolRow[]): string {
  const lines = rows.map((row) => `- ${row.driver}: ${row.tool} (asked ${row.asks} ${row.asks === 1 ? "time" : "times"})`);
  return ["Browser tools HOL Guard does not know yet", "", ...lines].join("\n");
}
