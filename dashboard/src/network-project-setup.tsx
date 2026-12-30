import { useEffect, useId, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { ContextAssistanceApiError, controlContextAssistance, fetchContextAssistance } from "./context-assistance/api";
import { activateAndVerifyCigar, cigarBusyHold, isCigarProofError } from "./context-assistance/one-click";
import { loadCigarVersionsData } from "./context-assistance/versions-data";
import { saveCigarPreference } from "./context-assistance/one-click-api";
import { sameCigarPreferences } from "./context-assistance/selection-settings";
import type { ContextAssistanceStatus } from "./context-assistance/types";
import { ContextAgentsPanel } from "./context-assistance/agents-panel";
import { ContextNotesPanel, type ApprovedSuggestion } from "./context-assistance/notes-panel";
import { FolderPickerDialog } from "./context-assistance/folder-picker";
import { ProjectFilesPicker } from "./context-assistance/project-files-picker";
import { forgetProject, readRecentProjects, rememberProject } from "./context-assistance/recent-projects";
import { grantContextWorkspace, listContextWorkspaces, manageContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { activeProjects, canEnableNotes, canExpand, confirmedProject, needsRoom, notesChange, projectNames, reusableProjects, setupClusterTeam } from "./network-project-sessions";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";
import { ClusterAppSetup } from "./network-app-setup";
import { CloudConnector } from "./network-cloud-connector";
const NO_PROJECT_FILES: string[] = [];
export function ProjectConnection({ scope, name, settings, checking, reload, draft, removed, network, device, approved, onApproved, nativeSetup, onConnecting }: {
  nativeSetup?: boolean; onConnecting?: (active: boolean) => void;
  approved?: ApprovedSuggestion; onApproved: (note: ApprovedSuggestion) => void;
  network: string; device: string;
  removed: () => void;
  draft: (scope: ContextWorkspaceScope, note: ApprovedSuggestion) => void;
  scope: ContextWorkspaceScope; name: string; settings: () => void; checking: boolean; reload: () => void;
}) {
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>();
  const [error, setError] = useState("");
  const [resume, setResume] = useState(false);
  const [review, setReview] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [ending, setEnding] = useState<"review" | "busy" | "unknown">();
  useEffect(() => {
    setError("");
    setGate(undefined);
    setResume(false);
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12_000)]);
    void Promise.all([fetchContextAssistance(signal), fetchSettings({ signal })]).then(([status, config]) => {
      if (controller.signal.aborted) return;
      const features = status.effective_preferences.features;
      if (!status.effective_enabled || !features.agent_context || !features.shared_agents || status.effective_preferences.storage.mode !== "sqlite") {
        setResume(true);
      } else setGate(config.settings.approval_gate ?? null);
    }).catch(() => {
      if (!controller.signal.aborted) setError("Guard couldn’t check app permissions.");
    });
    return () => controller.abort();
  }, [attempt]);
  if (error) return <p role="alert">{error} <ActionButton onClick={() => setAttempt(n => n + 1)}>Try again</ActionButton></p>;
  if (resume) return <ProjectSetup existing={scope} name={name} app={scope.app} settings={settings}
    refreshing={checking} ready={() => { reload(); setAttempt(n => n + 1); }} />;
  if (gate === undefined) return <p role="status">Checking app permissions…</p>;
  async function endAccess() {
    if (checking || ending !== "review") return;
    setEnding("busy");
    const signal = AbortSignal.timeout(12_000);
    try {
      const result = await manageContextWorkspace("revoke", scope.scope_id, undefined, signal);
      const scopes = await listContextWorkspaces(signal);
      if (result.revoked === true && result.scope_id === scope.scope_id &&
          !scopes.some(s => s.app === scope.app && s.workspace === scope.workspace)) {
        removed();
        return;
      }
    } catch { /* A lost response may still mean access ended. */ }
    setEnding("unknown");
  }
  if (ending === "unknown") return <div>
    <p role="alert">Guard couldn’t confirm whether access ended. Check the project list before reconnecting.</p>
    <ActionButton disabled={checking} onClick={() => { setEnding(undefined); reload(); }}>Refresh projects</ActionButton>
  </div>;
  if (ending) return <div className="space-y-2">
    <p>End access for {name} to this folder across Guard? This removes its saved project and stops its connections here. Your files stay on disk. Anything already read can’t be recalled.</p>
    <p>To change permissions, set up the folder again and pair with a new code.</p>
    <ActionButton autoFocus variant="outline" disabled={ending === "busy"} onClick={() => setEnding(undefined)}>Keep access</ActionButton>
    <ActionButton disabled={checking || ending === "busy"} onClick={() => void endAccess()}>
      {ending === "busy" ? "Ending access…" : "End access for " + name}
    </ActionButton>
  </div>;
  const notes = scope.sharing?.notes;
  let noteAccess = "Shared notes are off.";
  if (notes?.propose && notes.read) noteAccess = "Can read approved notes and suggest new ones.";
  else if (notes?.read) noteAccess = "Can read approved notes only.";
  return <>
    <p>{noteAccess} {scope.sources.length ? "Selected files are included." : "No project files selected."}</p>
    {nativeSetup && ["grok-bot", "muse-cloud"].includes(scope.app)
      ? <CloudConnector onConnecting={onConnecting} key={scope.scope_id} scope={scope} name={name} network={network} device={device} gate={gate} disabled={checking} />
      : <ContextAgentsPanel key={scope.scope_id} target={name} ready enabled dirty={checking} generation={scope.policy_revision}
      setup={nativeSetup && ["claude-code", "cursor", "codex", "gemini", "grok", "muse", "omp"].includes(scope.app)
        ? help => <ClusterAppSetup key={scope.scope_id} app={scope.app} name={name} network={network} device={device} gate={gate} disabled={checking}>{help}</ClusterAppSetup>
        : undefined}
      scopes={[scope]} gate={gate} managing={false} />}
    {!scope.revoked && scope.sharing?.mode === "shared_broker" && scope.sharing.notes.read && <>
      <ActionButton type="button" variant="outline" aria-expanded={review} onClick={() => setReview(!review)}>
        {review ? "Hide suggestions" : "Review suggestions from " + name}
      </ActionButton>
      {review && <ContextNotesPanel scope={scope} disabled={checking} gate={gate} onChanged={reload} onApproved={onApproved} />}
      {approved && approved.revision.epoch === scope.sharing.notes.revision?.epoch && approved.revision.version === scope.sharing.notes.revision.version &&
        <div className="space-y-2">
          <p role="status">Note approved for this project. Review the text and choose who to share it with in Clusters.</p>
          <ActionButton type="button" disabled={checking} onClick={() => draft(scope, approved)}>Draft a Cluster message</ActionButton>
        </div>}
    </>}
    <ActionButton type="button" variant="quiet" disabled={checking} onClick={() => setEnding("review")}>Change or end project access</ActionButton>
  </>;
}
export default function ProjectSetup({ app, name, settings, ready, refreshing, existing, suggestedFolder: suggestion, previousFolder, additional, onExpand, team }: {
  team?: {network:string;device:string;apps:string[]; onSaving?: (saving: boolean) => void};
  additional?: boolean; onExpand?: () => void;
  previousFolder?: string;
  existing?: ContextWorkspaceScope;
  suggestedFolder?: string;
  refreshing: boolean;
  app: string; name: string; settings: () => void; ready: (scope: ContextWorkspaceScope, team?: ContextWorkspaceScope[]) => void;
}) {
  const sending = app === "dashboard";
  const [recent, setRecent] = useState(() => sending ? [] : readRecentProjects());
  const [expanded, setExpanded] = useState<string>();
  const suggestedFolder = expanded ?? suggestion;
  // A team choice shouldn't also appear as a shortcut for its first app.
  const recentApp = team ? "cluster-team" : app;
  const shortcut = !additional && !existing && !previousFolder && !suggestedFolder
    ? recent.find(item => item.app === recentApp && !item.files.length)?.workspace : undefined;
  const [remember, setRemember] = useState(false);
  const request = useRef<AbortController | null>(null);
  const requestedFolder = useRef<string | undefined>(undefined);
  const restoreFocus = useRef(false);
  const reviewButton = useRef<HTMLButtonElement | HTMLAnchorElement>(null);
  const reviewedFolder = useRef<string | undefined>(undefined);
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [step, setStep] = useState<"idle" | "checking" | "pick" | "review" | "proof" | "approving" | "saving" | "unknown" | "revoked">("idle");
  const [revokedId, setRevokedId] = useState("");
  const [path, setPath] = useState("");
  const [reuse, setReuse] = useState<ContextWorkspaceScope[]>([]);
  const [filesAllowed, setFilesAllowed] = useState(false);
  const [showFiles, setShowFiles] = useState(false);
  const [files, setFiles] = useState<string[]>([]);
  const group = useId();
  const [accessMode, setAccessMode] = useState<"reply" | "read" | "off">();
  const notes = { read: accessMode === "reply" || accessMode === "read", propose: accessMode === "reply" };
  const [help, setHelp] = useState("");
  const [proofError, setProofError] = useState<string | null>(null);
  const [prior, setPrior] = useState<ContextAssistanceStatus>();
  const [extraSlot, setExtraSlot] = useState(false);
  const [confirm, setConfirm] = useState(false);
  useEffect(() => () => request.current?.abort(), []);
  function cancel() {
    requestedFolder.current = undefined;
    setPrior(undefined);
    setExtraSlot(false);
    setConfirm(false);
    setProofError(null);
    restoreFocus.current = true;
    setReuse([]);
    setPath("");
    setStep("idle");
  }
  async function start(folder?: string) {
    requestedFolder.current = folder;
    reviewedFolder.current = folder;
    setExtraSlot(false);
    setStep("checking");
    setHelp("");
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      const [status, config] = await Promise.all([fetchContextAssistance(signal), fetchSettings({ signal })]);
      if (signal.aborted) return;
      const { features, storage } = status.effective_preferences;
      const capacity = !existing && canExpand(status) && status.effective_enabled && canEnableNotes(status, config.settings, sending)
        && await needsRoom(signal, team?.apps, folder);
      if (signal.aborted) return;
      if (capacity === activeProjects) setHelp(activeProjects);
      else if (canEnableNotes(status, config.settings, sending) &&
          (capacity || !status.effective_enabled || (!sending && (!features.agent_context || !features.shared_agents || storage.mode !== "sqlite")))) {
        setExtraSlot(canExpand(status) && (!sending || !!capacity));
        setGate(config.settings.approval_gate ?? null);
        setPrior(status);
      } else if (!status.effective_enabled) setHelp("Turn on CIGAR to use project notes.");
      else if (!sending && !features.agent_context) setHelp("Turn on “Context for AI apps” in CIGAR.");
      else if (!sending && !features.shared_agents) setHelp("Turn on “Share context between paired AI connections” in CIGAR.");
      else if (!sending && storage.mode !== "sqlite") setHelp("In CIGAR, open More settings → Evidence storage and choose “Save evidence locally”.");
      else {
        setFilesAllowed(!sending && status.effective_preferences.sources.workspace_documents);
        setGate(config.settings.approval_gate ?? null);
        if (existing) ready(existing);
        else if (folder) await chooseFolder(folder);
        else setStep("pick");
        return;
      }
    } catch {
      if (signal.aborted) return;
      if (team && folder) {
        setPath(folder);
        setStep("unknown");
        return;
      }
      setHelp("Couldn’t check project access. Check that CIGAR is running and try again.");
    }
    setStep("idle");
  }
  async function enableNotes(previous: ContextAssistanceStatus, proof?: ContextProof) {
    if (refreshing || step !== "idle") return;
    setStep("checking");
    setProofError(null);
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      const [{ state: status, installations, jobs }, config] = await Promise.all([loadCigarVersionsData(signal), fetchSettings({ signal })]);
      if (signal.aborted) return;
      if (cigarBusyHold(status, jobs) || !installations.some(i => i.builtin && i.runtime_id === "builtin")) {
        setStep("idle");
        setConfirm(false);
        setPrior(undefined);
        setHelp("Open CIGAR to finish the current setup before adding a project.");
        return;
      }
      const old = previous.preferences;
      if (!canEnableNotes(status, config.settings, sending) || status.generation !== previous.generation ||
          !sameCigarPreferences(status.preferences, old) || (config.settings.approval_gate?.enabled && !proof)) {
        throw new Error("Settings changed");
      }
      const next = notesChange(previous, sending, extraSlot);
      if (!sameCigarPreferences(old, next)) {
        // Reactivation closes agent projects. Only dashboard picks survive.
        if (team && status.effective_enabled && (await listContextWorkspaces(signal)).some(s => s.app !== "dashboard")) {
          if (signal.aborted) return;
          cancel();
          setHelp(activeProjects);
          return;
        }
        if (signal.aborted) return;
        const saved = await saveCigarPreference(next, proof, signal);
        if (!sameCigarPreferences(saved, next)) throw new Error("Settings changed");
      }
      const live = await activateAndVerifyCigar({
        activate: () => controlContextAssistance("activate", signal), status: () => fetchContextAssistance(signal),
        stopped: () => signal.aborted, now: Date.now, onState: () => {},
        sleep: ms => new Promise(resolve => window.setTimeout(resolve, ms)),
      });
      if (signal.aborted) return;
      if (!sameCigarPreferences(live.effective_preferences, next)) throw new Error("Settings changed");
      setFilesAllowed(!sending && live.effective_preferences.sources.workspace_documents);
      const folder = requestedFolder.current;
      requestedFolder.current = undefined;
      setPrior(undefined);
      setConfirm(false);
      if (existing) ready(existing);
      else if (folder) await chooseFolder(folder);
      else setStep("pick");
    } catch (error) {
      if (signal.aborted) return;
      setStep("idle");
      if (proof && isCigarProofError(error)) {
        setProofError("Guard needs your approval. Check your details and try again.");
        return;
      }
      setConfirm(false);
      setPrior(undefined);
      setHelp("Guard couldn’t confirm project notes are ready. Check your settings before trying again.");
    }
  }

  const receipt = useRef<ContextWorkspaceScope | null>(null);
  async function chooseFolder(folder: string) {
    receipt.current = null;
    setRemember(false);
    setShowFiles(false);
    setFiles([]);
    setPath(folder);
    setReuse([]);
    setAccessMode(team ? "reply" : undefined);
    setStep("checking");
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      const scopes = await listContextWorkspaces(signal);
      if (signal.aborted) return;
      if (team) {
        const matches = reusableProjects(scopes, team.apps, folder);
        if (matches) setReuse(matches);
        else setHelp("Check each agent’s access to this folder before using it together. Existing permissions haven’t changed.");
        setStep(matches ? "review" : "idle");
        return;
      }
      const active = scopes.find(s => s.workspace === folder && s.app === app && !s.revoked);
      if (active && !sending) {
        setHelp("This app already has access to that folder. Check its permissions in CIGAR before connecting.");
        setStep("idle");
        return;
      }
      const old = scopes.find(s => s.workspace === folder && s.app === app && s.revoked);
      if (old) setRevokedId(old.scope_id);
      setStep(old ? "revoked" : "review");
    } catch {
      if (!signal.aborted) setStep("unknown");
    }
  }
  function rememberFolder() {
    if (!sending && remember && !readRecentProjects().some(item => item.workspace === path)) {
      rememberProject({ workspace: path, app: recentApp, files: [] });
    }
  }
  async function save(proof?: ContextProof) {
    if (!sending && !accessMode && (step === "review" || step === "proof")) return;
    if (refreshing || !path || (step !== "review" && step !== "proof" && step !== "unknown" && step !== "revoked")) return;
    setProofError(null);
    setStep(step === "proof" ? "approving" : "saving");
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      if (team && step !== "revoked") {
        team.onSaving?.(true);
        const result = await setupClusterTeam(team, path, proof, signal, reuse);
        if (signal.aborted) return;
        if (typeof result === "string") setStep(result);
        else {
          rememberFolder();
          ready(result[0], result);
        }
        return;
      }
      if (step === "revoked") {
        const current = await listContextWorkspaces(signal);
        if (!signal.aborted && current.some(s => s.scope_id === revokedId && s.revoked && s.workspace === path && s.app === app)) {
          await manageContextWorkspace("revoke", revokedId, undefined, signal);
        }
      } else if (step !== "unknown") {
        receipt.current = null;
        receipt.current = await grantContextWorkspace(path, files, proof, signal, app, notes.read ? notes : undefined);
      }
      const grant = receipt.current;
      const scopes = await listContextWorkspaces(signal);
      if (signal.aborted) return;
      const confirmed = confirmedProject(scopes, grant, path, app, sending, notes, files);
      if (confirmed) {
        if (grant) rememberFolder();
        ready(confirmed);
        return;
      }
      if (step === "unknown" || step === "revoked") {
        const existing = scopes.find(s => s.app === app && s.workspace === path);
        if (!existing) setStep("review");
        else if (existing.revoked) {
          setRevokedId(existing.scope_id);
          setStep("revoked");
        } else setStep("unknown");
        return;
      }
    } catch (error) {
      if (signal.aborted) return;
      if ((step === "review" || step === "proof") && !receipt.current &&
          error instanceof ContextAssistanceApiError && error.code.endsWith("context_resource_limit")) {
        cancel();
        setHelp("No project slots available. Each app and Guard’s sender use separate slots, even for the same folder. In CIGAR, choose Custom limits and raise Active workspaces under More settings, or remove an unused project.");
        return;
      }
      if (step === "proof" && !receipt.current && error instanceof ContextAssistanceApiError && error.code.includes("approval_gate")) {
        setProofError(error.message);
        setStep("proof");
        return;
      }
    } finally { team?.onSaving?.(false); }
    setStep("unknown");
  }
  const folderLabel = team?.apps.length === 2 ? "Choose one folder for both apps" : team?.apps.length === 4 ? "Choose one folder for all four" : "Choose one folder for all three";
  let label = sending ? "Use folder for sending" : "Use project for " + name;
  if (team) label = reuse.length ? "Use this team" : "Set up separate memories";
  if (prior) {
    const extra = "Make room for more apps. This raises the limit from two to four active projects and can use more memory.";
    const addingRoom = prior.effective_enabled && (sending || (prior.effective_preferences.features.agent_context
      && prior.effective_preferences.features.shared_agents && prior.effective_preferences.storage.mode === "sqlite"));
    const heading = sending ? "Turn on project notes to send your message" : "Use project notes with " + name + "?";
    const action = addingRoom ? "Make room for " + name : "Turn on project notes";
    const detail = sending ? "Guard uses CIGAR on this device to send encrypted notes. Only the message you approve will be sent. No project files are included." :
      "This turns on CIGAR for supported apps on this device. Paired sessions of the same app can share project context. Guard saves evidence locally for " +
      prior.preferences.storage.retention_hours + " hours. Existing connections may need to reconnect.";
    return <div className="space-y-2 py-2">
      <h5 className="font-semibold">{addingRoom ? "Make room for your agents" : heading}</h5>
      <p>{addingRoom ? extra + " Existing connections may need to reconnect." : detail}</p>
      {!sending && !addingRoom && canExpand(prior) && <label className="flex min-h-11 items-center gap-2">
        <input type="checkbox" checked={extraSlot} disabled={!!team || step !== "idle" || confirm}
          onChange={event => setExtraSlot(event.target.checked)} />
        {extra}
      </label>}
      <p>{prior.preferences.sources.workspace_documents ? "Your existing file settings still apply." : "Project files stay off."} {existing ? "You’ll review access to this folder before connecting." : "You’ll choose a folder and review access separately."}</p>
      <ActionButton autoFocus disabled={refreshing || step !== "idle"} onClick={() => gate?.enabled ? setConfirm(true) : void enableNotes(prior)}>
        {step === "checking" ? "Starting project notes…" : action}
      </ActionButton>
      <ActionButton disabled={step !== "idle"} variant="quiet" onClick={cancel}>Cancel project setup</ActionButton>
      <SettingsSaveProofModal open={confirm} mode="verify-save" gate={gate} title={action}
        detail={addingRoom ? extra : detail + (extraSlot ? " " + extra : "")} confirmLabel={action} error={proofError} pending={refreshing || step !== "idle"}
        onCancel={() => { setProofError(null); setConfirm(false); }} onConfirm={credentials => void enableNotes(prior, credentials)} />
    </div>;
  }
  if (step === "revoked") return <div className="space-y-2 py-2">
    <p className="break-all font-semibold" dir="auto">{path}</p>
    <p role="status">Access for {name} ended. Remove its inactive entry to set up this folder again. This keeps your files and doesn’t grant new access.</p>
    <ActionButton disabled={refreshing} onClick={() => void save()}>Remove inactive entry</ActionButton>
    <ActionButton variant="quiet" onClick={cancel}>Cancel project setup</ActionButton>
  </div>;
  const detail = team ? name+" will each have their own memory for this folder. Once connected, each can read its own approved notes and suggest new ones. No files are shared. You choose which notes go to other agents." : sending ? "Guard will save this folder as a project. No files are selected. You’ll review the recipient and message before sending."
    : name + " can use Guard’s safety facts for this folder.";
  const fileAccess = files.length ? " Files available to " + name + " on this device: " + files.join(", ") + "."
    : " No project files are shared.";
  let access = "";
  if (notes.read) access = notes.propose
    ? " It can read approved shared notes and suggest new notes for review."
    : " It can read approved shared notes.";
  let setupLabel = "Set up a project for " + name;
  if (step === "checking") setupLabel = "Checking project access…";
  else if (existing) setupLabel = "Resume setup for " + name;
  else if (sending) setupLabel = "Choose a folder for sending";
  else if ((previousFolder || suggestedFolder || shortcut) && !help) setupLabel = "Choose a different folder for " + name;
  if (step === "unknown") return <div>
    <p role="alert">Couldn’t confirm project access. Check the project list before trying again.</p>
    <ActionButton disabled={refreshing} onClick={() => void (team ? start(path) : save())}>Refresh projects</ActionButton>
    <ActionButton variant="quiet" onClick={cancel}>Cancel project setup</ActionButton>
    <ActionButton variant="quiet" onClick={settings}>Open CIGAR settings in a new tab</ActionButton>
  </div>;
  if (step === "review" || step === "proof" || step === "approving" || step === "saving") return <div className="space-y-2 py-2">
    <p className="break-all font-semibold" dir="auto">{path}</p>
    <p>{detail}</p>
    {team && reuse.length > 0 && <p>Keep existing memory and permissions for {projectNames(reuse)}.</p>}
    {!sending && (showFiles || files.length > 0) && <p>The app may send excerpts to its provider.</p>}
    {!team && !sending && (filesAllowed ? <details className="space-y-2" onToggle={event => setShowFiles(event.currentTarget.open)}>
      <summary className="cursor-pointer py-2 font-semibold">
        Choose files for {name} {files.length ? `(${files.length} selected)` : "(optional)"}
      </summary>
      {showFiles && <ProjectFilesPicker workspace={path} selected={files} onChange={setFiles} preset={NO_PROJECT_FILES}
        disabled={refreshing || step !== "review"} />}
    </details> : <p>No project files are shared. You can turn on file reading in CIGAR settings.</p>)}
    {!sending && files.length > 0 && <div className="rounded-xl border border-slate-200 p-3">
      <p id={group + "-files"} className="font-semibold">Files selected for {name}</p>
      <ul aria-labelledby={group + "-files"} className="list-disc space-y-1 ps-5">
        {files.map(file => <li key={file} className="break-all" dir="auto">{file}</li>)}
      </ul>
    </div>}
    {!team && !sending && <fieldset disabled={refreshing || step !== "review"} className="space-y-2">
      <legend className="font-semibold">How should {name} work with notes?</legend>
      <p>If you allow {name} to read notes, it could follow instructions in them, like editing files it already has permission to change.</p>
      {([
        ["reply", "Read and reply", "Read approved notes and suggest replies. You review each one before sharing."],
        ["read", "Read without replying", "This app can read notes you approve for this project."],
        ["off", "Keep notes off", "This app won’t be able to exchange notes."],
      ] as const).map(([mode, title, description]) => <label key={mode}
        className="flex min-h-11 cursor-pointer items-start gap-3 rounded-xl border border-slate-200 p-3 has-[:checked]:border-brand-blue has-[:checked]:bg-blue-50">
        <input type="radio" name={group} autoFocus={mode === "reply"} className="mt-1 size-4 shrink-0 accent-brand-blue"
          checked={accessMode === mode} onChange={() => setAccessMode(mode)} />
        <span><strong className="block">{title}</strong>{description}</span>
      </label>)}
    </fieldset>}
    {!sending && !recent.some(item => item.workspace === path) && <label className="flex min-h-11 items-center gap-2">
      <input type="checkbox" checked={remember} disabled={step !== "review"} onChange={event => setRemember(event.target.checked)} />
      Save this folder path in CIGAR’s recent projects in this browser. You’ll still approve access after a restart.
    </label>}
    <div className="flex flex-wrap gap-2">
      <ActionButton autoFocus={sending} disabled={refreshing || step !== "review" || (!sending && !accessMode)} onClick={() => gate?.enabled ? setStep("proof") : void save()}>{label}</ActionButton>
      <ActionButton disabled={step !== "review"} variant="quiet" onClick={cancel}>Cancel project setup</ActionButton>
    </div>
    {step === "saving" && <p role="status">Checking project access…</p>}
    <SettingsSaveProofModal open={step === "proof" || step === "approving"} mode="verify-save" gate={gate} title={label}
      detail={path + " · " + detail + (sending ? "" : fileAccess) + access} confirmLabel={label} error={proofError} pending={refreshing || step === "approving"}
      onCancel={() => { setProofError(null); setStep("review"); }} onConfirm={credentials => void save(credentials)} />
  </div>;
  if (additional && expanded === undefined) return <ActionButton variant="quiet" disabled={refreshing}
    onClick={() => { setExpanded(suggestedFolder ?? ""); onExpand?.(); if (!suggestedFolder) void start(); }}>
    Add another folder for {name}
  </ActionButton>;
  return <>
    {shortcut && !help && <div className="my-2 space-y-2">
      <p>Reopen a recent project for {name}? Choose permissions again before connecting.</p>
      <p className="break-all font-medium"><bdi>{shortcut}</bdi></p>
      <ActionButton ref={reviewButton} disabled={refreshing || step !== "idle"} onClick={() => void start(shortcut)}>Review access for {name}</ActionButton>
      <ActionButton variant="quiet" disabled={step !== "idle"} onClick={() => setRecent(forgetProject(shortcut))}>Remove from recent projects</ActionButton>
    </div>}
    {existing && !help && <p>Project notes are off. You may need to approve this folder again after restarting them.</p>}
    {help && <><p role="status">{help}</p><ActionButton onClick={settings}>Open CIGAR settings in a new tab</ActionButton></>}
    {previousFolder && !help ? <div className="my-2 space-y-2">
      <p role="status">Access ended. Choose new permissions to reconnect {name}.</p>
      <p className="break-all font-medium"><bdi>{previousFolder}</bdi></p>
      <ActionButton ref={reviewButton} autoFocus disabled={refreshing || step !== "idle"} onClick={() => void start(previousFolder)}>Review new permissions</ActionButton>
    </div> : suggestedFolder && !help && <div className="my-2 space-y-2">
      <p>Use the same folder as your other app? You choose permissions separately for {name}.</p>
      <p className="break-all font-medium"><bdi>{suggestedFolder}</bdi></p>
      <ActionButton ref={reviewButton} autoFocus={additional} disabled={refreshing || step !== "idle"} onClick={() => void start(suggestedFolder)}>
        Review this folder for {name}
      </ActionButton>
    </div>}
    <ActionButton variant="outline" disabled={refreshing || step !== "idle"} onClick={() => void start()}
      ref={node => {
        if (!node || !restoreFocus.current || refreshing || step !== "idle") return;
        restoreFocus.current = false;
        // A refresh can finish after the user has moved to another control.
        if (document.activeElement !== document.body) return;
        const sameFolder = reviewedFolder.current === (previousFolder || suggestedFolder || shortcut);
        (sameFolder && reviewButton.current ? reviewButton.current : node).focus();
      }}>
      {team && (!shortcut || help) ? folderLabel : setupLabel}
    </ActionButton>
    {additional && <ActionButton variant="quiet" disabled={step !== "idle"} onClick={() => setExpanded(undefined)}>Cancel</ActionButton>}
    <FolderPickerDialog forCluster open={step === "pick"} initialPath={null} onCancel={cancel}
      onChoose={folder => void (team ? start(folder) : chooseFolder(folder))} />
  </>;
}
