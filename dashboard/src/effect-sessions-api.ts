import { fetchGuardApi } from "./guard-api";

/** Paths of one class: how many were created, and how many replaced or removed. */
export type EffectPathSplit = { created: number; replaced: number };

/** What a session's contained calls changed on disk, from the undo journal. */
export type EffectSessionChanges = {
  calls: number;
  paths: Record<string, EffectPathSplit>;
  created: number;
  replaced: number;
  unsettled: number;
  /** When the latest contained call began, in milliseconds, or null when unknown. */
  lastMs: number | null;
};

/** One session in `GET /v1/effects/sessions`, the same summary `hol-guard effects summary` prints. */
export type EffectSession = {
  /** The broker session, or "" for a journal session that made no connection. */
  session: string;
  /** The journal session's digest, when the session was journaled. */
  journal: string | null;
  firstMs: number | null;
  lastMs: number | null;
  crossings: Record<string, number>;
  refusals: Record<string, number>;
  effects: Record<string, number>;
  hosts: Record<string, number>;
  sent: number;
  received: number;
  changes: EffectSessionChanges | null;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value);
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function counts(value: unknown): Record<string, number> {
  if (!isRecord(value)) return {};
  const out: Record<string, number> = {};
  for (const [name, item] of Object.entries(value)) out[name] = count(item);
  return out;
}

function time(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : null;
}

function seconds(value: unknown): number | null {
  const at = time(value);
  return at == null ? null : at * 1000;
}

function readChanges(value: unknown): EffectSessionChanges | null {
  if (!isRecord(value)) return null;
  const paths: Record<string, EffectPathSplit> = {};
  if (isRecord(value.paths)) {
    for (const [name, split] of Object.entries(value.paths)) {
      if (isRecord(split)) paths[name] = { created: count(split.created), replaced: count(split.replaced) };
    }
  }
  return {
    calls: count(value.calls), paths, created: count(value.created), replaced: count(value.replaced),
    unsettled: count(value.unsettled), lastMs: seconds(value.last_at),
  };
}

export function readEffectSession(value: unknown): EffectSession | null {
  if (!isRecord(value) || typeof value.session !== "string") return null;
  return {
    session: value.session,
    journal: typeof value.journal === "string" ? value.journal : null,
    firstMs: time(value.first_ms),
    lastMs: time(value.last_ms),
    crossings: counts(value.crossings),
    refusals: counts(value.refusals),
    effects: counts(value.effects),
    hosts: counts(value.hosts),
    sent: count(value.sent),
    received: count(value.received),
    changes: readChanges(value.changes),
  };
}

/** When a session last did something: its latest connection or its latest contained call. */
export function lastActive(session: EffectSession): number {
  return Math.max(session.lastMs ?? 0, session.changes?.lastMs ?? 0);
}

/** Each session's effects. An older daemon without the route has none. */
export async function fetchEffectSessions(): Promise<EffectSession[]> {
  const response = await fetchGuardApi("/v1/effects/sessions");
  if (response.status === 404) return [];
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok || !isRecord(payload) || !Array.isArray(payload.sessions)) {
    throw new Error("Session effects could not be loaded. Try again.");
  }
  return payload.sessions.map(readEffectSession).filter((item): item is EffectSession => item != null);
}
