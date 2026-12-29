import { localName } from "./network-app-checks";
import { harnessDisplayName } from "./approval-center-utils";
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

export function canExpand(status: ContextAssistanceStatus) {
  return status.preferences.resource_profile === "balanced"
    && status.preferences.limits.max_active_workspaces === 2;
}

export function projectNames(scopes: ContextWorkspaceScope[]) {
  return new Intl.ListFormat("en").format(scopes.map(s => localName(s.app, harnessDisplayName(s.app))));
}

function usableProject(scope: ContextWorkspaceScope) {
  return !scope.revoked && scope.network_context_admission && !scope.sources.length &&
    scope.sharing?.notes.read && scope.sharing.notes.propose;
}

export function reusableProjects(scopes: ContextWorkspaceScope[], apps: string[], path: string) {
  const matches = scopes.filter(s => s.workspace === path && apps.includes(s.app));
  if (!matches.every(usableProject) || new Set(matches.map(s => s.app)).size !== matches.length) return null;
  return matches;
}

export async function setupClusterTeam(
  team: { network: string; device: string; apps: string[]; previousThread?: string },
  path: string,
  refresh: boolean,
  proof: ContextProof | undefined,
  signal: AbortSignal,
  reuse: ContextWorkspaceScope[] = [],
) {
  const missing = team.apps.filter(app => !reuse.some(s => s.app === app));
  const unchanged = (scopes: ContextWorkspaceScope[]) => reuse.every(old =>
    scopes.some(s => s.app === old.app && s.scope_id === old.scope_id && s.policy_revision === old.policy_revision));
  if (!refresh && reuse.length) {
    const current = reusableProjects(await listContextWorkspaces(signal), team.apps, path);
    if (!current || !unchanged(current) || current.length !== reuse.length) return "unknown";
  }
  let receipt: ContextWorkspaceScope | undefined;
  if (!refresh && missing.length === 1) {
    receipt = parseContextScope(await requestContextWorkspace("workspace-grant", {
      action: "grant", workspace: path, app: missing[0], sources: [], shared_notes: { read: true, propose: true },
    }, proof, signal));
  } else if (!refresh && missing.length > 1) {
    const result = await requestContextWorkspace(
      "workspace-grant",
      {
        action: "grant_cluster_projects",
        network_id: team.network,
        device_ref: team.device,
        workspace: path,
        apps: missing,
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
  if (receipt && !scopes.some(s => s.app === missing[0] && s.scope_id === receipt.scope_id &&
    s.policy_revision === receipt.policy_revision)) return "unknown";
  if (!unchanged(scopes) || !reusableProjects(scopes, team.apps, path)) return "unknown";
  if (refresh && scopes.length === reuse.length && missing.length) return "review";
  const confirmed = team.apps.map(id => scopes.find(s => s.app === id));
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
