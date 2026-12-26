import { fetchBrowserProtectionApi } from "../guard-api";
import { BrowserProtectionApiError } from "./browser-area-api";
import { isRecord, text, whole } from "./browser-area-fields";

/** What one week held. Guard counts it on this device, and it names no page and no typed text. */
export type WeeklyNote = { fromUnix: number; toUnix: number; held: number; asked: number; madeSafe: number };
export type WeeklyNoteRead = { on: boolean; note: WeeklyNote | null };

export function normalizeWeeklyNote(payload: unknown): WeeklyNoteRead {
  if (!isRecord(payload) || typeof payload.on !== "boolean") throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  const row = payload.note;
  if (!isRecord(row)) return { on: payload.on, note: null };
  const [fromUnix, toUnix, held, asked, madeSafe] = [row.from_unix, row.to_unix, row.held, row.asked, row.made_safe].map(whole);
  if (fromUnix === null || toUnix === null || held === null || asked === null || madeSafe === null) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  return { on: payload.on, note: { fromUnix, toUnix, held, asked, madeSafe } };
}

const times = (count: number) => (count === 1 ? "once" : `${count} times`);
const steps = (count: number) => (count === 1 ? "1 step" : `${count} steps`);

/** One sentence per number, and none for a number that is zero. */
export function weeklyNoteLines(note: WeeklyNote): string[] {
  return [
    note.held === 0 ? null : `Stopped ${steps(note.held)}.`,
    note.asked === 0 ? null : `Asked you ${times(note.asked)}.`,
    note.madeSafe === 0 ? null : `Made ${steps(note.madeSafe)} safe without asking.`,
  ].filter((line) => line !== null);
}

async function readAnswer(response: Response): Promise<WeeklyNoteRead> {
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    throw new BrowserProtectionApiError((isRecord(payload) && text(payload.error)) || "browser_request_failed", response.status);
  }
  return normalizeWeeklyNote(payload);
}

/** The note, or null for a Core without the route. */
export async function fetchWeeklyNote(): Promise<WeeklyNoteRead | null> {
  const response = await fetchBrowserProtectionApi("/v1/browser/weekly-note");
  return response.status === 404 ? null : readAnswer(response);
}

export async function changeWeeklyNote(change: { on: boolean } | { seen: true }): Promise<WeeklyNoteRead> {
  return readAnswer(
    await fetchBrowserProtectionApi("/v1/browser/weekly-note", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(change),
    }),
  );
}
