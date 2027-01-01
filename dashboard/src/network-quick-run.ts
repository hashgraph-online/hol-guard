import { ContextAssistanceApiError, controlContextAssistance, fetchContextAssistance } from "./context-assistance/api";
import { listFolders } from "./context-assistance/folders-api";
import { activateAndVerifyCigar, cigarBusyHold } from "./context-assistance/one-click";
import { saveCigarPreference } from "./context-assistance/one-click-api";
import { sameCigarPreferences } from "./context-assistance/selection-settings";
import { loadCigarVersionsData } from "./context-assistance/versions-data";
import { listContextWorkspaces, requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { createAgentNetwork, fetchAgentNetworkStatus, fetchSettings, registerAgentNetworkAgent } from "./guard-api";
import { isDeviceRef } from "./network-choice-labels";
import { canEnableNotes, canExpand, notesChange, readProjectStatus, reusableProjects, setupClusterTeam } from "./network-project-sessions";

export const quickSteps = ["cluster", "apps", "notes", "send"] as const;
export type QuickStep = typeof quickSteps[number];

/** What this run has confirmed so far. Trying again continues from here. */
export type QuickRun = {
  message: string;
  apps: string[];
  network?: string;
  device?: string;
  saved?: boolean;
  joined: string[];
  folder?: string;
  scopes?: ContextWorkspaceScope[];
};

/** A stop with words for the person. `open` means trying again here can’t help. */
export class QuickStop extends Error {
  constructor(message: string, readonly open = false) { super(message); }
}

const firstCluster = "My Cluster";

async function ownCluster(run: QuickRun) {
  const ids = async () => (await fetchAgentNetworkStatus()).local_networks ?? [];
  if (!run.network) {
    const before = new Set((await ids()).map(n => n.network_id));
    try {
      run.network = (await createAgentNetwork(firstCluster)).network_id;
    } catch {
      // The reply can be lost after the save. Never make a second Cluster for it.
      run.network = (await ids()).find(n => !before.has(n.network_id))?.network_id;
    }
    if (!run.network) throw new QuickStop("Guard couldn’t create your Cluster. Your question is still here.");
  }
  const device = (await ids()).find(n => n.network_id === run.network)?.device_enrollment_ref;
  if (!device || !isDeviceRef(device)) throw new QuickStop("Your Cluster is saved, but this computer isn’t ready to use it yet. Try again in a moment.");
  run.device = device;
}

function draft(run: QuickRun, signal: AbortSignal, update?: { revision: string; message: string }) {
  return requestContextWorkspace("workspace-access", {
    action: "cluster_draft", network_id: run.network, device_ref: run.device, ...(update ? { update } : {}),
  }, undefined, signal);
}

/** Saves the question in the Cluster, so closing the window can’t lose it. */
async function saveQuestion(run: QuickRun, signal: AbortSignal) {
  const current = await draft(run, signal);
  if (current.unconfirmed === true) throw new QuickStop("Your question may already be on its way. Open your Cluster to check.", true);
  if (typeof current.revision !== "string") throw new QuickStop("Guard couldn’t save your question. It’s still here.");
  const saved = current.message === run.message ? current
    : await draft(run, signal, { revision: current.revision, message: run.message });
  if (typeof saved.revision !== "string") throw new QuickStop("Guard couldn’t save your question. It’s still here.");
  run.saved = true;
  return saved.revision;
}

async function addApps(run: QuickRun) {
  for (const app of run.apps) {
    if (run.joined.includes(app)) continue;
    try {
      const agent = await registerAgentNetworkAgent({ network_id: run.network!, device_ref: run.device!, local_app: app });
      if (agent.state === "local" && agent.network_id === run.network) run.joined.push(app);
    } catch { /* One app can still answer without the other. */ }
  }
  if (!run.joined.length) throw new QuickStop("Guard couldn’t add your apps to the Cluster.");
}

/** The apps that fit beside projects already in use, and whether that takes more room. */
export function teamThatFits(apps: string[], scopes: ContextWorkspaceScope[], folder: string, limit: number, expandable: boolean) {
  const reuse = reusableProjects(scopes, apps, folder);
  if (!reuse) return null;
  const missing = apps.filter(app => !reuse.some(s => s.app === app));
  const room = limit - scopes.length;
  if (missing.length <= room) return { apps, expand: false };
  // Changing the limit closes connected agent projects, so only do it when there are none.
  if (expandable && !scopes.some(s => s.app !== "dashboard") && missing.length <= 4 - scopes.length) return { apps, expand: true };
  const fit = apps.filter(app => !missing.includes(app) || missing.indexOf(app) < room);
  return fit.length ? { apps: fit, expand: false } : null;
}

async function turnOnNotes(run: QuickRun, proof: ContextProof | undefined, signal: AbortSignal) {
  const [{ state: status, installations, jobs }, { settings }, { starter }] = await Promise.all([
    readProjectStatus(loadCigarVersionsData, signal), fetchSettings({ signal }), listFolders(null, false, signal)]);
  if (!starter) throw new QuickStop("Guard couldn’t prepare a folder for your agents’ notes. Open your Cluster to choose one.", true);
  run.folder = starter;
  const { features, storage, limits } = status.effective_preferences;
  const ready = status.effective_enabled && features.agent_context && features.shared_agents && storage.mode === "sqlite";
  // Nothing is connected while notes are off, so there is no list to read yet.
  const scopes = status.effective_enabled ? await readProjectStatus(listContextWorkspaces, signal) : [];
  const team = teamThatFits(run.joined, scopes, starter, limits.max_active_workspaces, canExpand(status));
  if (!team) throw new QuickStop("Your agents are already busy with other projects. Open your Cluster to choose one of them, or free a project under Context.", true);
  run.joined = team.apps;
  if (ready && !team.expand) return;
  if (status.effective_enabled && scopes.some(s => s.app !== "dashboard")) {
    throw new QuickStop("Your apps are connected to other projects. Open your Cluster to choose one of them.", true);
  }
  if (cigarBusyHold(status, jobs) || !installations.some(i => i.builtin && i.runtime_id === "builtin")) {
    throw new QuickStop("Guard is still finishing another setup. Try again in a minute.");
  }
  if (!canEnableNotes(status, settings, false)) throw new QuickStop("Shared notes can’t be turned on here. Your settings or organization may manage them. Open your Cluster to see what’s needed.", true);
  const next = notesChange(status, false, team.expand);
  if (!sameCigarPreferences(status.preferences, next)) {
    const saved = await saveCigarPreference(next, proof, signal);
    if (!sameCigarPreferences(saved, next)) throw new QuickStop("Your settings changed while Guard was working. Try again.");
  }
  await activateAndVerifyCigar({
    activate: () => controlContextAssistance("activate", signal), status: () => fetchContextAssistance(signal),
    stopped: () => signal.aborted, now: Date.now, onState: () => {},
    sleep: ms => new Promise(resolve => window.setTimeout(resolve, ms)),
  });
}

async function connectProjects(run: QuickRun, proof: ContextProof | undefined, signal: AbortSignal) {
  const team = { network: run.network!, device: run.device!, apps: run.joined };
  const reuse = reusableProjects(await readProjectStatus(listContextWorkspaces, signal), run.joined, run.folder!);
  const scopes = reuse && await setupClusterTeam(team, run.folder!, proof, signal, reuse);
  if (!scopes || scopes === "unknown") throw new QuickStop("Guard couldn’t confirm your agents’ shared notes. Try again.");
  run.scopes = scopes;
}

async function ask(run: QuickRun, proof: ContextProof | undefined, signal: AbortSignal) {
  const revision = await saveQuestion(run, signal);
  try {
    await requestContextWorkspace("workspace-grant", {
      action: "start_cluster_thread", inboxes: null, draft_revision: revision, network_id: run.network, device_ref: run.device,
      message: run.message, attachment: null, participants: run.scopes!.map(s => ["start:" + s.app, s.scope_id]),
    }, proof, signal);
  } catch (cause) {
    if (cause instanceof ContextAssistanceApiError && cause.code.startsWith("approval")) throw cause;
    if (cause instanceof ContextAssistanceApiError && cause.code.endsWith("context_resource_limit")) {
      throw new QuickStop("Your agents are busy right now. Wait for one to finish, then try again.");
    }
    // A lost reply is not a lost question. Look before offering to send it twice.
    const { thread } = await requestContextWorkspace("workspace", { action: "cluster_thread", network_id: run.network }, undefined, signal);
    if (!thread) throw new QuickStop("Guard couldn’t confirm your question was sent. Open your Cluster to check.", true);
  }
}

/** Takes one question from an empty screen to agents working on it. */
export async function quickStart(run: QuickRun, proof: ContextProof | undefined, signal: AbortSignal, onStep: (step: QuickStep) => void) {
  onStep("cluster");
  if (!run.device) await ownCluster(run);
  if (!run.saved) await saveQuestion(run, signal);
  signal.throwIfAborted();
  onStep("apps");
  if (!run.scopes) await addApps(run);
  signal.throwIfAborted();
  onStep("notes");
  if (!run.scopes) {
    await turnOnNotes(run, proof, signal);
    await connectProjects(run, proof, signal);
  }
  signal.throwIfAborted();
  onStep("send");
  await ask(run, proof, signal);
  return run.network!;
}
