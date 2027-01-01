import { ContextAssistanceApiError, controlContextAssistance, fetchContextAssistance } from "./context-assistance/api";
import { listFolders } from "./context-assistance/folders-api";
import { activateAndVerifyCigar, cigarBusyHold } from "./context-assistance/one-click";
import { saveCigarPreference } from "./context-assistance/one-click-api";
import { sameCigarPreferences } from "./context-assistance/selection-settings";
import { loadCigarVersionsData } from "./context-assistance/versions-data";
import { listContextWorkspaces, requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { createAgentNetwork, fetchAgentNetworkAgents, fetchAgentNetworkStatus, fetchSettings, registerAgentNetworkAgent } from "./guard-api";
import { isDeviceRef } from "./network-choice-labels";
import { canEnableNotes, canExpand, notesChange, readProjectStatus, reusableProjects, setupClusterTeam } from "./network-project-sessions";

export const quickSteps = ["cluster", "apps", "notes", "send"] as const;
export type QuickStep = typeof quickSteps[number];

/** What this run has confirmed so far. Trying again continues from here. */
export type QuickRun = {
  message: string;
  apps: string[];
  /** The Clusters that were here before this run asked for its own. */
  before?: string[];
  network?: string;
  device?: string;
  /** The saved question this run last saw. Saving over anything newer is refused. */
  draft?: { revision: string; message: string };
  joined: string[];
  /** A question that may have gone out, and the conversation that was there before it. */
  sent?: { message: string; after?: string };
};

/** A stop with words for the person. `open` means trying again here can’t help. */
export class QuickStop extends Error {
  constructor(message: string, readonly open = false) { super(message); }
}

const firstCluster = "My Cluster";

async function ownCluster(run: QuickRun, signal: AbortSignal) {
  const clusters = async () => (await fetchAgentNetworkStatus(signal)).local_networks ?? [];
  // A reply can be lost after the save. Look for that Cluster, and never make a second one.
  const arrived = async (before: string[]) => {
    const made = (await clusters()).filter(n => !before.includes(n.network_id) && n.display_name === firstCluster);
    if (made.length > 1) throw new QuickStop("More than one new Cluster is here. Choose one to ask your question in.", true);
    return made[0]?.network_id;
  };
  if (!run.network) {
    if (run.before) run.network = await arrived(run.before);
    else run.before = (await clusters()).map(n => n.network_id);
  }
  if (!run.network) {
    try {
      run.network = (await createAgentNetwork(firstCluster, signal)).network_id;
    } catch {
      signal.throwIfAborted();
      run.network = await arrived(run.before!);
    }
    if (!run.network) throw new QuickStop("Guard couldn’t create your Cluster. Your question is still here.");
  }
  const device = (await clusters()).find(n => n.network_id === run.network)?.device_enrollment_ref;
  if (!device || !isDeviceRef(device)) throw new QuickStop("Your Cluster is saved, but this computer isn’t ready to use it yet. Try again in a moment.");
  run.device = device;
}

const unsaved = () => new QuickStop("Guard couldn’t save your question. It’s still here.");

function draft(run: QuickRun, signal: AbortSignal, update?: { revision: string; message: string }) {
  return requestContextWorkspace("workspace-access", {
    action: "cluster_draft", network_id: run.network, device_ref: run.device, ...(update ? { update } : {}),
  }, undefined, signal);
}

/** Reads the saved question again, and stops if it isn’t the one this run knows. */
async function readQuestion(run: QuickRun, signal: AbortSignal) {
  const current = await draft(run, signal);
  if (current.unconfirmed === true) throw new QuickStop("Your question may already be on its way. Open your Cluster to check.", true);
  if (typeof current.revision !== "string") throw unsaved();
  const message = typeof current.message === "string" ? current.message : "";
  const known = !message || message === run.message || message === run.draft?.message;
  run.draft = { revision: current.revision, message };
  if (!known) throw new QuickStop("A different question was saved here in another window. Try again to replace it with this one.");
}

/** Saves the question in the Cluster, so closing the window can’t lose it. */
async function saveQuestion(run: QuickRun, signal: AbortSignal) {
  if (!run.draft) await readQuestion(run, signal);
  if (run.draft!.message === run.message) return;
  try {
    const { revision } = await draft(run, signal, { revision: run.draft!.revision, message: run.message });
    if (typeof revision !== "string") throw unsaved();
    run.draft = { revision, message: run.message };
  } catch {
    signal.throwIfAborted();
    // The save may have worked and only its reply been lost.
    await readQuestion(run, signal);
    if (run.draft!.message !== run.message) throw unsaved();
  }
}

async function addApps(run: QuickRun, signal: AbortSignal) {
  let missed = false;
  for (const app of run.apps) {
    if (run.joined.includes(app)) continue;
    try {
      const agent = await registerAgentNetworkAgent({ network_id: run.network!, device_ref: run.device!, local_app: app }, signal);
      if (agent.state === "local" && agent.network_id === run.network) run.joined.push(app);
    } catch {
      // One app can still answer without the other.
      signal.throwIfAborted();
      missed = true;
    }
  }
  if (missed) {
    // An app can be added even when Guard’s reply was lost.
    const here = (await fetchAgentNetworkAgents(signal)).items.filter(a => a.network_id === run.network && a.state === "local").map(a => a.provider);
    run.joined = run.apps.filter(app => run.joined.includes(app) || here.includes(app));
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

/** Turns shared notes on if needed. Returns where they live and who can use them. */
async function turnOnNotes(run: QuickRun, proof: ContextProof | undefined, signal: AbortSignal) {
  const [{ state: status, installations, jobs }, { settings }, { starter }] = await Promise.all([
    readProjectStatus(loadCigarVersionsData, signal), fetchSettings({ signal }), listFolders(null, false, signal)]);
  if (!starter) throw new QuickStop("Guard couldn’t prepare a folder for your agents’ notes. Open your Cluster to choose one.", true);
  const { features, storage, limits } = status.effective_preferences;
  const ready = status.effective_enabled && features.agent_context && features.shared_agents && storage.mode === "sqlite";
  // Nothing is connected while notes are off, so there is no list to read yet.
  const scopes = status.effective_enabled ? await readProjectStatus(listContextWorkspaces, signal) : [];
  const team = teamThatFits(run.joined, scopes, starter, limits.max_active_workspaces, canExpand(status));
  if (!team) throw new QuickStop("Your agents are already busy with other projects. Open your Cluster to choose one of them, or free a project under Context.", true);
  const found = { folder: starter, apps: team.apps };
  if (ready && !team.expand) return found;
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
  return found;
}

async function connectProjects(run: QuickRun, { folder, apps }: { folder: string; apps: string[] }, proof: ContextProof | undefined, signal: AbortSignal) {
  const team = { network: run.network!, device: run.device!, apps };
  const reuse = reusableProjects(await readProjectStatus(listContextWorkspaces, signal), apps, folder);
  const scopes = reuse && await setupClusterTeam(team, folder, proof, signal, reuse);
  if (!scopes || scopes === "unknown") throw new QuickStop("Guard couldn’t confirm your agents’ shared notes. Try again.");
  return scopes;
}

/** True when this run’s question started a conversation, even if Guard’s reply was lost. */
async function wentOut(run: QuickRun, signal: AbortSignal) {
  const thread = await conversation(run, signal);
  if (!run.sent || !thread || thread.thread_id === run.sent.after || thread.message !== run.sent.message) return false;
  if (run.sent.message !== run.message) throw new QuickStop("Your first question was already sent. Open your Cluster to see the answer, then ask this one.", true);
  return true;
}

async function conversation(run: QuickRun, signal: AbortSignal) {
  const { thread } = await requestContextWorkspace("workspace", { action: "cluster_thread", network_id: run.network }, undefined, signal);
  return thread as { thread_id: string; message: string } | null | undefined;
}

async function ask(run: QuickRun, scopes: ContextWorkspaceScope[], proof: ContextProof | undefined, signal: AbortSignal) {
  run.sent = { message: run.message, after: (await conversation(run, signal))?.thread_id };
  try {
    await requestContextWorkspace("workspace-grant", {
      action: "start_cluster_thread", inboxes: null, draft_revision: run.draft!.revision, network_id: run.network, device_ref: run.device,
      message: run.message, attachment: null, participants: scopes.map(s => ["start:" + s.app, s.scope_id]),
    }, proof, signal);
  } catch (cause) {
    signal.throwIfAborted();
    if (cause instanceof ContextAssistanceApiError && cause.code.startsWith("approval")) {
      run.sent = undefined;
      throw cause;
    }
    if (cause instanceof ContextAssistanceApiError && cause.code.endsWith("context_resource_limit")) {
      throw new QuickStop("Your agents are busy right now. Wait for one to finish, then try again.");
    }
    // A lost reply is not a lost question. Look before offering to send it twice.
    if (!await wentOut(run, signal).catch(() => false)) {
      signal.throwIfAborted();
      throw new QuickStop("Guard couldn’t confirm your question was sent. Open your Cluster to check.", true);
    }
  }
}

/** Takes one question from an empty screen to agents working on it. */
export async function quickStart(run: QuickRun, proof: ContextProof | undefined, signal: AbortSignal, onStep: (step: QuickStep) => void) {
  onStep("cluster");
  if (!run.device) await ownCluster(run, signal);
  if (run.sent) {
    if (await wentOut(run, signal)) return run.network!;
    await readQuestion(run, signal);
    run.sent = undefined;
  }
  await saveQuestion(run, signal);
  onStep("apps");
  await addApps(run, signal);
  onStep("notes");
  const team = await turnOnNotes(run, proof, signal);
  signal.throwIfAborted();
  const scopes = await connectProjects(run, team, proof, signal);
  onStep("send");
  await ask(run, scopes, proof, signal);
  return run.network!;
}
