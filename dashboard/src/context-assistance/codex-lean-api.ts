import { ContextAssistanceApiError } from "./api";
import { callCodexConfig, codexConfigChange, isObject } from "./codex-config-api";
import type { ContextProof } from "./workspaces-api";

/**
 * Whether a summary size Guard wrote is in the Codex config, a size the user set, or none, and
 * the size Guard would pick for this user's own chats. Guard names that one when asked for the
 * state and after removing its own; the answer to turning it on leaves it out.
 */
export type CodexLeanState = { state: "on" | "off" | "yours"; limit: number | null; suggested: number | null };

/** The size Guard's long chats were run at, and the smallest one Guard picks. */
export const CODEX_LEAN_TESTED = 60_000;

const PATH = "/v1/context-assistance/codex-lean";

function parsed(body: unknown): CodexLeanState {
  const state = isObject(body) ? body.state : null;
  const limit = isObject(body) ? body.limit : null;
  if ((state !== "on" && state !== "off" && state !== "yours") || (limit !== null && typeof limit !== "number")) {
    throw new ContextAssistanceApiError("codex_lean_payload_invalid", "Guard returned a Codex setting this page does not understand.");
  }
  const suggested = isObject(body) && typeof body.suggested_limit === "number" ? body.suggested_limit : null;
  return { state, limit, suggested };
}

export function readCodexLean(signal?: AbortSignal): Promise<CodexLeanState> {
  return callCodexConfig(PATH, "codex_lean_unavailable", parsed, { method: "GET" }, signal);
}

/**
 * Set a summary size, or remove the one Guard wrote when `limit` is null. A size the user set
 * stays either way.
 */
export function setCodexLean(limit: number | null, proof?: ContextProof, signal?: AbortSignal): Promise<CodexLeanState> {
  return callCodexConfig(PATH, "codex_lean_unavailable", parsed,
    codexConfigChange(limit === null ? { enabled: false } : { enabled: true, limit }, proof), signal);
}
