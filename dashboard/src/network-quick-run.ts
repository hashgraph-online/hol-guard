import { ContextAssistanceApiError, controlContextAssistance, fetchContextAssistance } from "./context-assistance/api";
import { listFolders } from "./context-assistance/folders-api";
import { activateAndVerifyCigar, cigarBusyHold } from "./context-assistance/one-click";
import { saveCigarPreference } from "./context-assistance/one-click-api";
import { sameCigarPreferences } from "./context-assistance/selection-settings";
import { loadCigarVersionsData } from "./context-assistance/versions-data";
import { listContextWorkspaces, requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { createAgentNetwork, fetchAgentNetworkAgents, fetchAgentNetworkStatus, fetchSettings, fetchWithGuardAuth, registerAgentNetworkAgent, withLocalProtectionDeadline } from "./guard-api";
import { isDeviceRef } from "./network-choice-labels";
import { canEnableNotes, canExpand, notesChange, readProjectStatus, reusableProjects, setupClusterTeam } from "./network-project-sessions";

export const quickSteps = ["cluster", "apps", "notes", "settings", "ask"] as const;
/** Apps whose own settings Guard knows how to change, in the order people see them. */
export const settable = ["claude-code", "codex", "cursor", "omp", "gemini", "muse", "grok"];

export type QuickStep = typeof quickSteps[number];

/** What this run has confirmed so far. Trying again continues from here. */
export type QuickRun = {
  /** Every app the person chose. Each one can ask. */
  apps: string[];
  /** The chosen apps Guard can start, so these answer. */
  helpers: string[];
  /** The Clusters that were here before this run asked for its own. */
  before?: string[];
  network?: string;
  device?: string;
  joined: string[];
  /** Apps whose settings already start Guard. */
  ready: string[];
  /** Guard accepted the typed approval, so a mistyped one can’t leave half a setup behind. */
  approved?: boolean;
};

/** What a finished run leaves for the person to know. */
export type QuickResult = {
  network: string;
  /** Apps whose settings Guard couldn’t confirm. */
  missed: string[];
  /** Apps chosen to answer that had no room beside other projects. */
  quiet: string[];
};

/** A stop with words for the person. `open` means trying again here can’t help. */
export class QuickStop extends Error {
  constructor(message: string, readonly open = false) { super(message); }
}

const firstCluster = "My Cluster";

/** Saves what is already on, which Guard only accepts with the right approval. Nothing else changes. */
async function checkApproval(run: QuickRun, proof: ContextProof | undefined, signal: AbortSignal) {
  if (run.approved || !(proof?.currentPassword || proof?.totpCode)) return;
  const response = await fetchWithGuardAuth("/v1/settings", {
    method: "POST", headers: { "Content-Type": "application/json" }, signal: AbortSignal.any([signal, AbortSignal.timeout(12_000)]),
    body: JSON.stringify({ settings: { experimental_agent_networks_enabled: true }, approval_password: proof.currentPassword, approval_totp_code: proof.totpCode }),
  });
  run.approved = response.ok;
  const code: unknown = response.ok ? "" : (await response.json().catch(() => null))?.error;
  if (code === "approval_gate_locked") throw new ContextAssistanceApiError(code, "Too many tries. Wait a few minutes, then try again.");
  if (typeof code === "string" && code.startsWith("approval_")) throw new ContextAssistanceApiError("approval_gate_denied", "That didn’t match. Try again.");
  if (!response.ok) throw new QuickStop("Guard couldn’t check your approval. Try again.");
}

async function ownCluster(run: QuickRun, signal: AbortSignal) {
  const clusters = async () => (await fetchAgentNetworkStatus(signal)).local_networks ?? [];
  // A reply can be lost after the save. Look for that Cluster, and never make a second one.
  const arrived = async (before: string[]) => {
    const made = (await clusters()).filter(n => !before.includes(n.network_id) && n.display_name === firstCluster);
    if (made.length > 1) throw new QuickStop("More than one new Cluster is here. Choose one to connect your apps to.", true);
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
    if (!run.network) throw new QuickStop("Guard couldn’t create your Cluster.");
  }
  const device = (await clusters()).find(n => n.network_id === run.network)?.device_enrollment_ref;
  if (!device || !isDeviceRef(device)) throw new QuickStop("Your Cluster is saved, but this computer isn’t ready to use it yet. Try again in a moment.");
  run.device = device;
}

async function addApps(run: QuickRun, signal: AbortSignal) {
  let missed = false;
  for (const app of run.apps) {
    if (run.joined.includes(app)) continue;
    try {
      const agent = await registerAgentNetworkAgent({ network_id: run.network!, device_ref: run.device!, local_app: app }, signal);
      if (agent.state === "local" && agent.network_id === run.network) run.joined.push(app);
    } catch {
      // The others can still work together without this one.
      signal.throwIfAborted();
      missed = true;
    }
  }
  if (missed) {
    // An app can be added even when Guard’s reply was lost.
    const here = (await fetchAgentNetworkAgents(signal)).items.filter(a => a.network_id === run.network && a.state === "local").map(a => a.provider);
    run.joined = run.apps.filter(app => run.joined.includes(app) || here.includes(app));
  }
  if (!run.joined.some(app => run.helpers.includes(app))) throw new QuickStop("Guard couldn’t add your apps to the Cluster.");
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
  const team = teamThatFits(run.helpers.filter(app => run.joined.includes(app)), scopes, starter, limits.max_active_workspaces, canExpand(status));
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

type Place = { network?: string; device?: string };

async function appSetup({ network, device }: Place, app: string, signal: AbortSignal, body: Record<string, unknown>) {
  // Waiting for a person to approve on their phone doesn’t count against Guard’s own time.
  return withLocalProtectionDeadline(async (timeout, deadline) => {
    const response = await fetchWithGuardAuth("/v1/agent-network/app-setup", {
      method: "POST", headers: { "Content-Type": "application/json" }, signal: AbortSignal.any([signal, timeout]),
      body: JSON.stringify({ network_id: network, device_ref: device, app, ...body }),
    }, { onPending: deadline.pause, onApproved: deadline.restart });
    const data = await response.json();
    // Only the approval is asked for again. Nothing was changed.
    if (data?.state === "approval_failed") throw new ContextAssistanceApiError("approval_gate_denied", "That didn’t match. Try again.");
    // 409 is Guard’s answer that it can’t set this app up. Anything else is no answer.
    return response.ok || response.status === 409 ? data : null;
  }, 20_000, "Guard did not finish changing this app’s settings in time.");
}

/** Whether this app’s settings already start Guard, or undefined when Guard couldn’t look. Reading them changes nothing. */
export async function startsGuard(place: Place, app: string, signal: AbortSignal): Promise<boolean | undefined> {
  return appSetup(place, app, signal, { action: "check" }).then(found => typeof found?.state === "string" ? found.state === "configured" : undefined, () => undefined);
}

/** Adds Guard to each app’s own settings. An app that can’t be changed safely is left alone. */
async function addToSettings(run: QuickRun, proof: ContextProof | undefined, signal: AbortSignal) {
  for (const app of run.joined) {
    if (run.ready.includes(app)) continue;
    try {
      // Guard takes one review at a time and refuses it if the file changed since.
      const review = await appSetup(run, app, signal, { action: "preview" });
      const done = review?.state === "review" ? await appSetup(run, app, signal, { action: "apply", review_id: review.review_id,
        approval_password: proof?.currentPassword, approval_totp_code: proof?.totpCode }) : review;
      if (done?.state === "saved" || done?.state === "configured") run.ready.push(app);
    } catch (cause) {
      signal.throwIfAborted();
      if (cause instanceof ContextAssistanceApiError) throw cause;
      // The change can be saved even when Guard’s reply was lost.
      if (await startsGuard(run, app, signal)) run.ready.push(app);
    }
  }
}

/** Takes someone’s own apps from strangers to a working Cluster. Returns the apps left to set up by hand. */
export async function connectApps(run: QuickRun, proof: ContextProof | undefined, signal: AbortSignal, onStep: (step: QuickStep) => void): Promise<QuickResult> {
  onStep("cluster");
  await checkApproval(run, proof, signal);
  if (!run.device) await ownCluster(run, signal);
  onStep("apps");
  await addApps(run, signal);
  onStep("notes");
  const team = await turnOnNotes(run, proof, signal);
  signal.throwIfAborted();
  await connectProjects(run, team, proof, signal);
  onStep("settings");
  await addToSettings(run, proof, signal);
  if (!run.ready.length) throw new QuickStop("Guard couldn’t add itself to any of these apps, so none of them can ask yet. Open your Cluster and add Guard to one under Agents.", true);
  onStep("ask");
  const allowed = await requestContextWorkspace("workspace-grant", {
    action: "allow_cluster_ask", network_id: run.network, device_ref: run.device, workspace: team.folder, apps: team.apps,
  }, proof, signal);
  if (allowed.state !== "on") throw new QuickStop("Guard couldn’t let your apps ask this Cluster. Try again.");
  return {
    network: run.network!, missed: run.apps.filter(app => !run.ready.includes(app)),
    quiet: run.helpers.filter(app => !team.apps.includes(app)),
  };
}
