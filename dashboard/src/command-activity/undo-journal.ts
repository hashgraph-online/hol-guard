import { requestJson, type CommandActivityTransport } from "./command-activity-api";

/** One call the undo journal kept: counts only, never a path. */
export interface UndoCall {
  call: string;
  createdAtUnix: number;
  origin: "run" | "restore";
  paths: number;
  /** Paths a restore of this call puts back: its whole group's, when it has one. */
  restorePaths: number;
  bytes: number;
}

export interface UndoSession {
  session: string;
  /** The newest calls, at most MAX_CALLS of them. */
  calls: UndoCall[];
  /** Totals over every call the session holds, not only the calls listed. */
  startedAtUnix: number;
  callCount: number;
  runPaths: number;
  runBytes: number;
}

export interface UndoRestoreResult {
  restored: number;
  skipped: number;
  undo: string | null;
}

export type UndoTarget = { kind: "call"; id: string } | { kind: "session"; id: string };

const SCHEMA = "guard-undo-cli.v1";
const JOURNAL_ID = /^[A-Za-z0-9_-]{1,128}$/;
const MAX_SESSIONS = 200;
const MAX_CALLS = 500;

function record(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`Invalid undo journal ${label}`);
  }
  return value as Record<string, unknown>;
}

function count(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Invalid undo journal ${label}`);
  }
  return value;
}

function journalId(value: unknown): string | null {
  return typeof value === "string" && JOURNAL_ID.test(value) ? value : null;
}

function answer(value: unknown): Record<string, unknown> {
  const body = record(value, "payload");
  if (body.schema !== SCHEMA || body.status !== "ok") throw new Error("Invalid undo journal payload");
  return body;
}

function undoCall(value: unknown): UndoCall | null {
  const row = record(value, "call");
  const call = journalId(row.call);
  if (call === null || (row.origin !== "run" && row.origin !== "restore")) return null;
  return {
    call,
    createdAtUnix: count(row.created_at, "time"),
    origin: row.origin,
    paths: count(row.paths, "path count"),
    restorePaths: total(row, "restore_paths", count(row.paths, "path count")),
    bytes: count(row.bytes, "byte count"),
  };
}

/** Newest first; call ids lead with a finer time, so they break ties within a second. */
function newestFirst(a: UndoCall, b: UndoCall): number {
  return b.createdAtUnix - a.createdAtUnix || (a.call < b.call ? 1 : a.call > b.call ? -1 : 0);
}

/** A session total the daemon sent, or the one the listed calls give. */
function total(row: Record<string, unknown>, name: string, fallback: number): number {
  return row[name] === undefined ? fallback : count(row[name], name);
}

/**
 * Keeps the session and call counts the panel renders, newest first. The
 * limits apply only after sorting, so they drop the oldest records, never the
 * newest; each session's totals cover every call it holds, so a shortened
 * list never hides its restore.
 */
export function normalizeUndoSessions(value: unknown): UndoSession[] {
  const rows = answer(value).sessions;
  if (!Array.isArray(rows)) throw new Error("Invalid undo journal sessions");
  const sessions: UndoSession[] = [];
  for (const item of rows) {
    const row = record(item, "session");
    const session = journalId(row.session);
    if (session === null) continue;
    const all = (Array.isArray(row.calls) ? row.calls : [])
      .map(undoCall)
      .filter((call): call is UndoCall => call !== null)
      .sort(newestFirst);
    if (all.length === 0) continue;
    const runs = all.filter((call) => call.origin === "run");
    sessions.push({
      session,
      calls: all.slice(0, MAX_CALLS),
      startedAtUnix: total(row, "started_at", all[all.length - 1].createdAtUnix),
      callCount: total(row, "call_count", all.length),
      runPaths: total(row, "run_paths", runs.reduce((sum, call) => sum + call.paths, 0)),
      runBytes: total(row, "run_bytes", runs.reduce((sum, call) => sum + call.bytes, 0)),
    });
  }
  return sessions.sort((a, b) => newestFirst(a.calls[0], b.calls[0])).slice(0, MAX_SESSIONS);
}

export function normalizeUndoRestore(value: unknown): UndoRestoreResult {
  const body = answer(value);
  return {
    restored: count(body.restored, "restored count"),
    skipped: count(body.skipped, "skipped count"),
    undo: journalId(body.undo),
  };
}

export async function fetchUndoSessions(
  signal: AbortSignal | undefined,
  transport: CommandActivityTransport,
): Promise<UndoSession[]> {
  return normalizeUndoSessions(await requestJson("/v1/undo", { signal }, transport));
}

export async function restoreUndo(target: UndoTarget, transport: CommandActivityTransport): Promise<UndoRestoreResult> {
  if (!JOURNAL_ID.test(target.id)) throw new Error("Invalid undo journal target");
  const body = JSON.stringify(target.kind === "call" ? { call: target.id } : { session: target.id });
  const init: RequestInit = { method: "POST", headers: { "Content-Type": "application/json" }, body };
  return normalizeUndoRestore(await requestJson("/v1/undo/restore", init, transport));
}

/**
 * What the panel reloads on: the newest activity and its proof. A finished
 * sandboxed command keeps its id but gains its post-run proof, and that is
 * when the journal holds what it changed.
 */
export function undoActivityKey(item: { activity_id: string; proof_level?: string | null } | undefined): string | null {
  return item ? `${item.activity_id}:${item.proof_level ?? ""}` : null;
}

/** "3 files" / "1 file". */
export function pathCountText(paths: number): string {
  return `${paths.toLocaleString()} ${paths === 1 ? "file" : "files"}`;
}

/** "512 B", "4.2 KB", "1.1 MB". */
export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
