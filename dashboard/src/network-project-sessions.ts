import { localName } from "./network-app-checks";
import { harnessDisplayName } from "./approval-center-utils";
import { ContextAssistanceApiError, fetchContextAssistance, waitForStatusRetry } from "./context-assistance/api";
import { fetchContextData } from "./context-assistance/history-api";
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

export function canEnableNotes(status: ContextAssistanceStatus, settings: GuardSettings, sending: boolean) {
  const memorySend = sending && status.preferences.storage.mode === "memory";
  return !status.job && !status.restriction && !status.diagnostic && status.verification_permitted
    && status.capabilities?.shared_agents && (memorySend || status.capabilities.private_persistence)
    && (!status.preferences.runtime_id || status.preferences.runtime_id === "builtin")
    && !settings.managed_locked_settings?.some(k => k === "context_assistance" || k.startsWith("context_assistance."));
}

export function confirmedProject(
  scopes: ContextWorkspaceScope[], grant: ContextWorkspaceScope | null, path: string, app: string,
  sending: boolean, notes: { read: boolean; propose: boolean }, files: string[],
) {
  const matches = (s: ContextWorkspaceScope) => (s.sharing?.notes.read ?? false) === notes.read
    && (s.sharing?.notes.propose ?? false) === notes.propose
    && s.sources.length === files.length && files.every(file => s.sources.some(source => source.path === file));
  return scopes.find(s => s.workspace === path && s.app === app && !s.revoked
    && (sending || s.network_context_admission === true)
    && matches(s) && (!grant || matches(grant))
    && (!grant || (s.scope_id === grant.scope_id && s.policy_revision === grant.policy_revision
      && grant.app === app && grant.workspace === path && !grant.revoked)));
}

export const activeProjects = "Your apps are still connected. To add more, increase the project limit in CIGAR and reconnect your apps.";

export function projectReviewText(name: string, team: boolean, sending: boolean, files: string[], notes: { read: boolean; propose: boolean }) {
  let detail = name + " can use Guard’s safety facts for this folder.";
  if (team) detail = name + " will each have their own memory for this folder. Once connected, each can read its own approved notes and suggest new ones. No files are shared. You choose which notes go to other agents.";
  else if (sending) detail = "Guard will save this folder as a project. No files are selected. You’ll review the recipient and message before sending.";
  const fileAccess = files.length ? " Files available to " + name + " on this device: " + files.join(", ") + "." : " No project files are shared.";
  let access = "";
  if (notes.read) access = notes.propose
    ? " It can read approved shared notes and suggest new notes for review."
    : " It can read approved shared notes.";
  return { detail, fileAccess, access };
}

export function teamFolderLabel(count: number) {
  if (count === 1) return "Choose a project for Codex";
  if (count === 2) return "Choose one folder for both apps";
  if (count === 4) return "Choose one folder for all four";
  return "Choose one folder for all three";
}

// The same refusal covers active workspaces and retained data from earlier sessions.
// Check only after refusal. An existing saved project can still open at the limit.
export async function projectLimitHelp(signal: AbortSignal, needed: number) {
  const [data, status, scopes] = await Promise.all([
    fetchContextData(signal).catch(() => null),
    fetchContextAssistance(signal).catch(() => null),
    listContextWorkspaces(signal).catch(() => null),
  ]);
  const preferences = status?.effective_preferences;
  const limit = preferences?.limits.max_active_workspaces;
  // Revoked entries also occupy a slot until removed.
  const count = scopes?.length ?? data?.active_scopes;
  if (limit && count !== undefined && count + needed > limit) {
    const action = limit < 8 ? " You can also raise Active workspaces in CIGAR under More settings." : "";
    return `CIGAR has ${count} of ${limit} project slots in use. Each app needs its own slot. Remove an unused project in CIGAR, then try again.${action}`;
  }
  const saved = data?.saved_evidence;
  if (preferences?.storage.mode === "sqlite" && saved?.status === "saved" && saved.slots === saved.max_slots) {
    if (saved.expired_slots) return "Storage for project notes is full. Some expired notes may still be in use. Try a connected project or close an unused one in CIGAR.";
    return "Storage for project notes is full. You can still use a connected project. To add a new one, try again after older notes expire. Changing the active project limit won’t free storage.";
  }
  return "Guard couldn’t make room for this project. Check this folder’s project limit in CIGAR or try a connected project.";
}

export async function needsRoom(signal: AbortSignal, apps?: string[], folder?: string) {
  if (apps && !folder) return false;
  const scopes = await listContextWorkspaces(signal);
  if (!apps || !folder) return scopes.length >= 2;
  const matching = reusableProjects(scopes, apps, folder);
  if (!matching || scopes.length + apps.length - matching.length <= 2) return false;
  return scopes.some(s => s.app !== "dashboard") ? activeProjects : true;
}

export function notesChange(previous: ContextAssistanceStatus, sending: boolean, extraSlot: boolean) {
  const old = previous.preferences;
  return { ...old, enabled: true, runtime_id: "builtin" as const,
    ...(extraSlot && canExpand(previous) ? {
      resource_profile: "custom" as const,
      limits: { ...old.limits, max_active_workspaces: 4 },
    } : {}),
    ...(sending ? {} : {
      features: { ...old.features, agent_context: true, shared_agents: true },
      storage: { ...old.storage, mode: "sqlite" as const },
    }) };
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
  proof: ContextProof | undefined,
  signal: AbortSignal,
  reuse: ContextWorkspaceScope[] = [],
) {
  const missing = team.apps.filter(app => !reuse.some(s => s.app === app));
  const unchanged = (scopes: ContextWorkspaceScope[]) => reuse.every(old =>
    scopes.some(s => s.app === old.app && s.scope_id === old.scope_id && s.policy_revision === old.policy_revision));
  if (reuse.length) {
    const current = reusableProjects(await listContextWorkspaces(signal), team.apps, path);
    if (!current || !unchanged(current) || current.length !== reuse.length) return "unknown";
  }
  if (missing.length) {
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
  if (!unchanged(scopes) || !reusableProjects(scopes, team.apps, path)) return "unknown";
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
