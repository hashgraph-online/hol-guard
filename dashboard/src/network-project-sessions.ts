import { ContextAssistanceApiError, waitForStatusRetry } from "./context-assistance/api";
import type { ContextAssistanceStatus } from "./context-assistance/types";
import type { GuardSettings } from "./guard-types";
import {
  listContextWorkspaces,
  parseContextScope,
  requestContextWorkspace,
  type ContextProof,
  type ContextAgentSession,
  type ContextWorkspaceScope,
} from "./context-assistance/workspaces-api";

export async function readProjectStatus<T>(read: (signal: AbortSignal) => Promise<T>, signal: AbortSignal) {
  try {
    return await read(signal);
  } catch (error) {
    if (!(error instanceof ContextAssistanceApiError) ||
        !["native_context_assistance_busy", "native_context_assistance_unavailable",
          "native_context_assistance_context_busy", "native_context_assistance_runtime_not_verified"].includes(error.code)) throw error;
    // Let the local service finish starting. Only retry reads, never a grant.
    await waitForStatusRetry(signal);
    signal.throwIfAborted();
    return read(signal);
  }
}

export function canEnableNotes(status: ContextAssistanceStatus, settings: GuardSettings) {
  return !status.job && !status.restriction && !status.diagnostic && status.verification_permitted
    && status.capabilities?.shared_agents && status.capabilities.private_persistence
    && (!status.preferences.runtime_id || status.preferences.runtime_id === "builtin")
    && !settings.managed_locked_settings?.some(k => k === "context_assistance" || k.startsWith("context_assistance."));
}

export async function setupClusterTeam(
  team: { network: string; device: string; apps: string[]; previousThread?: string },
  path: string,
  refresh: boolean,
  proof: ContextProof | undefined,
  signal: AbortSignal,
) {
  if (!refresh) {
    const result = await requestContextWorkspace(
      "workspace-grant",
      {
        action: "grant_cluster_projects",
        network_id: team.network,
        device_ref: team.device,
        workspace: path,
        apps: team.apps,
        previous_thread: team.previousThread,
      },
      proof,
      signal,
    );
    if (team.previousThread) {
      if (!Array.isArray(result.scopes)) return "unknown";
      // Preserve the grant receipt across a failed refresh. The composer
      // still requires current, admitted projects before enabling Send.
      const granted: ContextWorkspaceScope[] = result.scopes.map(parseContextScope);
      if (granted.length !== team.apps.length || !granted.every((s, index) =>
        s.app === team.apps[index] && s.workspace === path && !s.revoked &&
        !s.sources.length && s.sharing?.notes.propose)) return "unknown";
      return granted;
    }
  }
  const scopes = (await listContextWorkspaces(signal)).filter(
    (s) => s.workspace === path && team.apps.includes(s.app),
  );
  if (refresh && !scopes.length) return "review";
  const confirmed = team.apps.map((id) =>
    scopes.find(
      (s) =>
        s.app === id &&
        !s.revoked &&
        s.network_context_admission &&
        !s.sources.length &&
        s.sharing?.notes.propose,
    ),
  );
  return confirmed[0] && confirmed.every((scope) => scope !== undefined) ? confirmed : "unknown";
}

export function projectSessions(sessions: ContextAgentSession[], started: number) {
  const ids = new Map<string, string>();
  let next = 30_000;
  for (const s of sessions) {
    const remaining = s.expires_in_seconds * 1000 - (Date.now() - started);
    if (s.phase !== "authorized" || !s.scope_id || remaining <= 0) continue;
    ids.set(s.scope_id, ids.has(s.scope_id) ? "" : s.session_id);
    next = Math.min(next, remaining);
  }
  return { ids, next };
}
