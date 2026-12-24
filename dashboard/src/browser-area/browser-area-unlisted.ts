/** A stored approval identity that matched a built-in profile alias, not verified driver provenance. */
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
    if (typeof driver !== "string" || driver.trim() !== driver || !DRIVER.test(driver)) return [];
    if (typeof tool !== "string" || tool.trim() !== tool || !TOOL.test(tool)) return [];
    if (typeof asks !== "number" || !Number.isSafeInteger(asks) || asks < 1 || asks > 1000) return [];
    return [{ driver, tool, asks }];
  });
}

/** Do not mistake a malformed response for a successfully read empty sample. */
export function normalizeUnlistedSample(payload: unknown): { tools: UnlistedToolRow[]; partial: boolean } | null {
  if (!isRecord(payload) || typeof payload.partial !== "boolean" || !Array.isArray(payload.tools) || payload.tools.length > 64) return null;
  const sampled = payload.sampled;
  if (typeof sampled !== "number" || !Number.isSafeInteger(sampled) || sampled < 0 || sampled > 1000) return null;
  const tools = normalizeUnlistedTools(payload);
  if (tools.length !== payload.tools.length || tools.reduce((sum, row) => sum + row.asks, 0) > sampled) return null;
  if (new Set(tools.map((row) => `${row.driver}:${row.tool}`)).size !== tools.length) return null;
  return { tools, partial: payload.partial };
}

/** Counts are shareable by default; tool names need an explicit choice. */
export function unlistedToolsReport(rows: UnlistedToolRow[], includeNames = false, partial = false): string {
  const byProfile = new Map<string, number>();
  for (const row of rows) byProfile.set(row.driver, (byProfile.get(row.driver) ?? 0) + row.asks);
  const lines = includeNames
    ? rows.map((row) => `- ${row.driver}: ${row.tool} (${row.asks} approval ${row.asks === 1 ? "request" : "requests"})`)
    : [...byProfile].map(([driver, count]) => `- ${driver}: ${count} approval ${count === 1 ? "request" : "requests"}`);
  return ["Unlisted tool identities in recent HOL Guard approvals", "Profile alias matches, not verified driver provenance.", ...(partial ? ["Partial sample."] : []), "", ...lines].join("\n");
}
