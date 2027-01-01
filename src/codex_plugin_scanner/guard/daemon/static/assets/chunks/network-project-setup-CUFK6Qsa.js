import { r as reactExports, j as jsxRuntimeExports, A as ActionButton, S as SettingsSaveProofModal, n as fetchWithGuardAuth, f as fetchContextAssistance, G as fetchSettings, l as listContextWorkspaces, a8 as controlContextAssistance, ck as manageContextWorkspace, cj as grantContextWorkspace, C as ContextAssistanceApiError } from "../guard-dashboard.js";
import { f as readRecentProjects, R as RECENT_PROJECTS_KEY, h as rememberProject, P as ProjectFilesPicker, g as forgetProject, F as FolderPickerDialog, j as ContextAgentsPanel, C as ContextNotesPanel, o as loadCigarVersionsData, I as cigarBusyHold, E as sameCigarPreferences, s as saveCigarPreference, J as activateAndVerifyCigar, K as isCigarProofError } from "./selection-settings-CSGg0sfd.js";
import { c as canExpand, a as projectNames, t as teamFolderLabel, b as canEnableNotes, n as needsRoom, d as activeProjects, e as notesChange, f as reusableProjects, s as setupClusterTeam, g as confirmedProject, h as projectLimitHelp } from "./network-workspace-CTQ35LZk.js";
import { C as CloudConnector } from "./network-cloud-connector-Ckct1QMe.js";
import "./index-BXh5k1Oo.js";
import "./workspace-model-BB4u2Iu2.js";
import "./connect-guard-cloud-button-BIh0DvOL.js";
import "./app-catalog-QSejsdJy.js";
import "./api-DevWGADP.js";
function useRecentFolder(app, team, path) {
  const sending = app === "dashboard";
  const [recent, setRecent] = reactExports.useState(() => sending ? [] : readRecentProjects());
  const [remember, setRemember] = reactExports.useState(false);
  reactExports.useEffect(() => {
    if (sending) return;
    const refresh = () => setRecent(readRecentProjects());
    const changed = (e) => {
      if (!e.key || e.key === RECENT_PROJECTS_KEY) refresh();
    };
    window.addEventListener("storage", changed);
    window.addEventListener(RECENT_PROJECTS_KEY, refresh);
    return () => {
      window.removeEventListener("storage", changed);
      window.removeEventListener(RECENT_PROJECTS_KEY, refresh);
    };
  }, [sending]);
  const matches = (item) => team ? item.team : item.app === app && !item.files.length;
  const canSave = !sending && !recent.some((item) => item.workspace === path && (!team || item.team));
  function rememberFolder() {
    if (!canSave || !remember) return;
    if (!team && readRecentProjects().some((item) => item.workspace === path)) return;
    rememberProject({ workspace: path, app: team ? "cluster-team" : app, files: [], ...team && { team: true } });
  }
  return { shortcut: recent.find(matches)?.workspace, canSave, remember, setRemember, rememberFolder };
}
function ClusterAppSetup({ app, name, network, device, gate, disabled, children }) {
  const [review, setReview] = reactExports.useState();
  const [proof, setProof] = reactExports.useState(false);
  const [busy, setBusy] = reactExports.useState(false);
  const [message, setMessage] = reactExports.useState("");
  const [removable, setRemovable] = reactExports.useState(false);
  const confirm = review?.removing ? "Remove Guard" : review?.refreshOnly ? "Update settings" : "Add Guard";
  const title = review?.refreshOnly ? "Update Codex settings" : confirm + (review?.removing ? " from " : " to ") + name;
  async function check(plan, credentials, removing = plan?.removing ?? false) {
    if (busy || disabled) return;
    setBusy(true);
    setRemovable(false);
    setMessage("");
    try {
      const response = await fetchWithGuardAuth("/v1/agent-network/app-setup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(2e4),
        body: JSON.stringify({
          network_id: network,
          device_ref: device,
          app,
          ...plan ? { action: removing ? "remove" : "apply", review_id: plan.id } : { action: removing ? "preview_remove" : "preview" },
          approval_password: credentials?.currentPassword,
          approval_totp_code: credentials?.totpCode
        })
      });
      const data = await response.json();
      if (!response.ok) {
        if (plan && data?.state === "approval_failed") {
          setMessage("Approval failed. Nothing changed. Check your approval details, then check setup again.");
          return;
        }
        if (plan && data?.error === "app_setup_unavailable") {
          setMessage("This review is no longer valid. Check setup again to review the current settings.");
          return;
        }
        throw new Error();
      }
      if (!plan && data.state === "review" && typeof data.command === "string" && typeof data.file === "string" && typeof data.review_id === "string" && typeof data.create === "boolean" && data.removing === removing) {
        const enableRefresh = data.enabling_refresh === true;
        setReview({
          id: data.review_id,
          file: data.file,
          command: data.command,
          create: data.create,
          removing,
          refreshOnly: enableRefresh && data.adding_server === false,
          enableRefresh
        });
      } else if (plan && removing && data.state === "removed") {
        setMessage("Removed Guard from " + name + " settings. Restart the app. Disconnect any open conversations separately.");
      } else if (!removing && (data.state === "configured" || plan && data.state === "saved")) {
        setRemovable(data.removable === true || data.state === "saved");
        setMessage("Guard is in your settings. " + (children ? "Restart " + name + " and ask for the code below to connect a conversation." : "Choose Connect another conversation to pair again.") + (["claude-code", "gemini", "muse"].includes(app) ? " " + name + " may skip tools in an untrusted folder. Only use a folder you trust." : ""));
      } else if (data.state === "check_settings") {
        setMessage("Check the existing settings in " + name + ". Leave the current entry in place until you’ve reviewed it.");
      } else throw new Error();
    } catch {
      setMessage(plan ? "Guard couldn’t confirm this change. Check setup again before retrying." : "Guard couldn’t check this Mac’s settings. Check the app’s settings directly or use the manual steps below.");
    } finally {
      if (plan) setReview(void 0);
      setProof(false);
      setBusy(false);
    }
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 text-sm", children: [
    review ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      review.removing ? /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Remove the hol-guard server from ",
        name,
        " for all projects on this Mac? Open conversations keep their access until you disconnect them or access expires."
      ] }) : !review.refreshOnly && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Add Guard to ",
        name,
        " for all projects on this Mac? ",
        name,
        " can start Guard, check its status and request policy changes. Project notes and files need separate permission."
      ] }),
      review.enableRefresh && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Let Codex refresh its connected tools as they change. Guard’s project tools can then appear after you connect a conversation. This applies to all Codex projects on this Mac. Restart Codex after saving." }),
      (app === "grok" || app === "muse") && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "This changes the command-line app only. The desktop app stays separate." }),
      app === "omp" && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "This changes the default Oh My Pi profile. For another profile, cancel and use the manual steps inside that profile." }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "break-all", children: [
        review.create ? "Create" : "Back up and update",
        " ",
        /* @__PURE__ */ jsxRuntimeExports.jsxs("code", { children: [
          "~/",
          review.file
        ] })
      ] }),
      !review.refreshOnly && /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer py-2", children: review.removing ? "Which command will be removed?" : "What will run?" }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("code", { className: "break-all", children: [
          '"',
          review.command,
          '" mcp serve --stdio'
        ] })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: disabled || busy, onClick: () => gate?.enabled ? setProof(true) : void check(review), children: title }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", disabled: busy, onClick: () => {
        setRemovable(review.removing);
        setReview(void 0);
      }, children: review.removing ? "Cancel removal" : "Cancel setup" }),
      proof && /* @__PURE__ */ jsxRuntimeExports.jsx(
        SettingsSaveProofModal,
        {
          open: true,
          mode: "verify-save",
          gate,
          title,
          detail: "Update ~/" + review.file + " for all projects on this Mac.",
          confirmLabel: confirm,
          pending: busy,
          error: null,
          onCancel: () => setProof(false),
          onConfirm: (credentials) => void check(review, credentials)
        }
      )
    ] }) : /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: disabled || busy, onClick: () => void check(), children: busy ? "Checking…" : "Check " + name + " setup on this Mac" }),
    message && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: message }),
    removable && /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { variant: "quiet", disabled: disabled || busy, onClick: () => void check(void 0, void 0, true), children: [
      "Review removal from ",
      name
    ] }),
    !review && !busy && children
  ] });
}
const NO_PROJECT_FILES = [];
function ProjectConnection({ scope, name, settings, checking, reload, draft, removed, network, device, approved, onApproved, nativeSetup, onConnecting }) {
  const [gate, setGate] = reactExports.useState();
  const [error, setError] = reactExports.useState("");
  const [resume, setResume] = reactExports.useState(false);
  const [review, setReview] = reactExports.useState(false);
  const [attempt, setAttempt] = reactExports.useState(0);
  const [ending, setEnding] = reactExports.useState();
  reactExports.useEffect(() => {
    setError("");
    setGate(void 0);
    setResume(false);
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12e3)]);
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
  if (error) return /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "alert", children: [
    error,
    " ",
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: () => setAttempt((n) => n + 1), children: "Try again" })
  ] });
  if (resume) return /* @__PURE__ */ jsxRuntimeExports.jsx(
    ProjectSetup,
    {
      existing: scope,
      name,
      app: scope.app,
      settings,
      refreshing: checking,
      ready: () => {
        reload();
        setAttempt((n) => n + 1);
      }
    }
  );
  if (gate === void 0) return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Checking app permissions…" });
  async function endAccess() {
    if (checking || ending !== "review") return;
    setEnding("busy");
    const signal = AbortSignal.timeout(12e3);
    try {
      const result = await manageContextWorkspace("revoke", scope.scope_id, void 0, signal);
      const scopes = await listContextWorkspaces(signal);
      if (result.revoked === true && result.scope_id === scope.scope_id && !scopes.some((s) => s.app === scope.app && s.workspace === scope.workspace)) {
        removed();
        return;
      }
    } catch {
    }
    setEnding("unknown");
  }
  if (ending === "unknown") return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Guard couldn’t confirm whether access ended. Check the project list before reconnecting." }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: checking, onClick: () => {
      setEnding(void 0);
      reload();
    }, children: "Refresh projects" })
  ] });
  if (ending) return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
      "End access for ",
      name,
      " to this folder across Guard? This removes its saved project and stops its connections here. Your files stay on disk. Anything already read can’t be recalled."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "To change permissions, set up the folder again and pair with a new code." }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { autoFocus: true, variant: "outline", disabled: ending === "busy", onClick: () => setEnding(void 0), children: "Keep access" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: checking || ending === "busy", onClick: () => void endAccess(), children: ending === "busy" ? "Ending access…" : "End access for " + name })
  ] });
  const notes = scope.sharing?.notes;
  let noteAccess = "Shared notes are off.";
  if (notes?.propose && notes.read) noteAccess = "Can read approved notes and suggest new ones.";
  else if (notes?.read) noteAccess = "Can read approved notes only.";
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
      noteAccess,
      " ",
      scope.sources.length ? "Selected files are included." : "No project files selected."
    ] }),
    nativeSetup && ["grok-bot", "muse-cloud"].includes(scope.app) ? /* @__PURE__ */ jsxRuntimeExports.jsx(CloudConnector, { onConnecting, scope, name, network, device, gate, disabled: checking }, scope.scope_id) : /* @__PURE__ */ jsxRuntimeExports.jsx(
      ContextAgentsPanel,
      {
        target: name,
        ready: true,
        enabled: true,
        dirty: checking,
        generation: scope.policy_revision,
        setup: nativeSetup && ["claude-code", "cursor", "codex", "gemini", "grok", "muse", "omp"].includes(scope.app) ? (help) => /* @__PURE__ */ jsxRuntimeExports.jsx(ClusterAppSetup, { app: scope.app, name, network, device, gate, disabled: checking, children: help }, scope.scope_id) : void 0,
        scopes: [scope],
        gate,
        managing: false
      },
      scope.scope_id
    ),
    !scope.revoked && scope.sharing?.mode === "shared_broker" && scope.sharing.notes.read && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { type: "button", variant: "outline", "aria-expanded": review, onClick: () => setReview(!review), children: review ? "Hide suggestions" : "Review suggestions from " + name }),
      review && /* @__PURE__ */ jsxRuntimeExports.jsx(ContextNotesPanel, { scope, disabled: checking, gate, onChanged: reload, onApproved }),
      approved && approved.revision.epoch === scope.sharing.notes.revision?.epoch && approved.revision.version === scope.sharing.notes.revision.version && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Note approved for this project. Review the text and choose who to share it with in Clusters." }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { type: "button", disabled: checking, onClick: () => draft(scope, approved), children: "Draft a Cluster message" })
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { type: "button", variant: "quiet", disabled: checking, onClick: () => setEnding("review"), children: "Change or end project access" })
  ] });
}
function ProjectSetup({ app, name, settings, ready, refreshing, existing, suggestedFolder: suggestion, previousFolder, additional, onExpand, team }) {
  const sending = app === "dashboard";
  const [path, setPath] = reactExports.useState("");
  const [expanded, setExpanded] = reactExports.useState();
  const suggestedFolder = expanded ?? suggestion;
  const { shortcut: saved, canSave, remember, setRemember, rememberFolder } = useRecentFolder(app, !!team, path);
  const shortcut = !additional && !existing && !previousFolder && !suggestedFolder ? saved : void 0;
  const request = reactExports.useRef(null);
  const requestedFolder = reactExports.useRef(void 0);
  const restoreFocus = reactExports.useRef(false);
  const reviewButton = reactExports.useRef(null);
  const reviewedFolder = reactExports.useRef(void 0);
  const [gate, setGate] = reactExports.useState(null);
  const [step, setStep] = reactExports.useState("idle");
  const [revokedId, setRevokedId] = reactExports.useState("");
  const [reuse, setReuse] = reactExports.useState([]);
  const [filesAllowed, setFilesAllowed] = reactExports.useState(false);
  const [showFiles, setShowFiles] = reactExports.useState(false);
  const [files, setFiles] = reactExports.useState([]);
  const group = reactExports.useId();
  const [accessMode, setAccessMode] = reactExports.useState();
  const notes = { read: accessMode === "reply" || accessMode === "read", propose: accessMode === "reply" };
  const [help, setHelp] = reactExports.useState("");
  const [proofError, setProofError] = reactExports.useState(null);
  const [prior, setPrior] = reactExports.useState();
  const [extraSlot, setExtraSlot] = reactExports.useState(false);
  const [confirm, setConfirm] = reactExports.useState(false);
  reactExports.useEffect(() => () => request.current?.abort(), []);
  reactExports.useEffect(() => {
    if (step === "idle" || step === "limit") team?.onSaving?.(false);
  }, [step, team]);
  function cancel() {
    requestedFolder.current = void 0;
    setPrior(void 0);
    setExtraSlot(false);
    setConfirm(false);
    setProofError(null);
    restoreFocus.current = true;
    setReuse([]);
    setHelp("");
    setRemember(false);
    setPath("");
    setStep("idle");
  }
  async function start(folder) {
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
      const capacity = !existing && canExpand(status) && status.effective_enabled && canEnableNotes(status, config.settings, sending) && await needsRoom(signal, team?.apps, folder);
      if (signal.aborted) return;
      if (capacity === activeProjects) setHelp(activeProjects);
      else if (canEnableNotes(status, config.settings, sending) && (capacity || !status.effective_enabled || !sending && (!features.agent_context || !features.shared_agents || storage.mode !== "sqlite"))) {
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
        if (folder !== path) setRemember(false);
        setPath(folder);
        return setStep("unknown");
      }
      setHelp("Couldn’t check project access. Check that CIGAR is running and try again.");
    }
    setStep("idle");
  }
  async function enableNotes(previous, proof) {
    if (refreshing || step !== "idle") return;
    setStep("checking");
    setProofError(null);
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      const [{ state: status, installations, jobs }, config] = await Promise.all([loadCigarVersionsData(signal), fetchSettings({ signal })]);
      if (signal.aborted) return;
      if (cigarBusyHold(status, jobs) || !installations.some((i) => i.builtin && i.runtime_id === "builtin")) {
        setStep("idle");
        setConfirm(false);
        setPrior(void 0);
        setHelp("Open CIGAR to finish the current setup before adding a project.");
        return;
      }
      const old = previous.preferences;
      if (!canEnableNotes(status, config.settings, sending) || status.generation !== previous.generation || !sameCigarPreferences(status.preferences, old) || config.settings.approval_gate?.enabled && !proof) {
        throw new Error("Settings changed");
      }
      const next = notesChange(previous, sending, extraSlot);
      if (!sameCigarPreferences(old, next)) {
        if (team && status.effective_enabled && (await listContextWorkspaces(signal)).some((s) => s.app !== "dashboard")) {
          if (signal.aborted) return;
          cancel();
          setHelp(activeProjects);
          return;
        }
        if (signal.aborted) return;
        const saved2 = await saveCigarPreference(next, proof, signal);
        if (!sameCigarPreferences(saved2, next)) throw new Error("Settings changed");
      }
      const live = await activateAndVerifyCigar({
        activate: () => controlContextAssistance("activate", signal),
        status: () => fetchContextAssistance(signal),
        stopped: () => signal.aborted,
        now: Date.now,
        onState: () => {
        },
        sleep: (ms) => new Promise((resolve) => window.setTimeout(resolve, ms))
      });
      if (signal.aborted) return;
      if (!sameCigarPreferences(live.effective_preferences, next)) throw new Error("Settings changed");
      setFilesAllowed(!sending && live.effective_preferences.sources.workspace_documents);
      const folder = requestedFolder.current;
      requestedFolder.current = void 0;
      setPrior(void 0);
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
      setPrior(void 0);
      setHelp("Guard couldn’t confirm project notes are ready. Check your settings before trying again.");
    }
  }
  const receipt = reactExports.useRef(null);
  async function chooseFolder(folder) {
    receipt.current = null;
    if (!team || folder !== path) setRemember(false);
    setShowFiles(false);
    setFiles([]);
    setPath(folder);
    setReuse([]);
    setAccessMode(team ? "reply" : void 0);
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
      const active = scopes.find((s) => s.workspace === folder && s.app === app && !s.revoked);
      if (active && !sending) {
        setHelp("This app already has access to that folder. Check its permissions in CIGAR before connecting.");
        setStep("idle");
        return;
      }
      const old = scopes.find((s) => s.workspace === folder && s.app === app && s.revoked);
      if (old) setRevokedId(old.scope_id);
      setStep(old ? "revoked" : "review");
    } catch {
      if (!signal.aborted) setStep("unknown");
    }
  }
  async function save(proof) {
    if (!sending && !accessMode && (step === "review" || step === "proof")) return;
    if (refreshing || !path || step !== "review" && step !== "proof" && step !== "unknown" && step !== "revoked") return;
    setProofError(null);
    setStep(step === "proof" ? "approving" : "saving");
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      if (team && step !== "revoked") {
        team.onSaving?.(true);
        const result = await setupClusterTeam(team, path, proof, signal, reuse);
        if (signal.aborted) return;
        if (typeof result === "string") return setStep(result);
        rememberFolder();
        team.onSaving?.(false);
        return ready(result[0], result);
      }
      if (step === "revoked") {
        const current = await listContextWorkspaces(signal);
        if (!signal.aborted && current.some((s) => s.scope_id === revokedId && s.revoked && s.workspace === path && s.app === app)) {
          await manageContextWorkspace("revoke", revokedId, void 0, signal);
        }
      } else if (step !== "unknown") {
        receipt.current = null;
        receipt.current = await grantContextWorkspace(path, files, proof, signal, app, notes.read ? notes : void 0);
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
        const existing2 = scopes.find((s) => s.app === app && s.workspace === path);
        if (!existing2) setStep("review");
        else if (existing2.revoked) {
          setRevokedId(existing2.scope_id);
          setStep("revoked");
        } else setStep("unknown");
        return;
      }
    } catch (error) {
      if (signal.aborted) return;
      if ((step === "review" || step === "proof") && !receipt.current && error instanceof ContextAssistanceApiError && error.code.endsWith("context_resource_limit")) {
        setStep("saving");
        const message = await projectLimitHelp(signal, team ? team.apps.length - reuse.length : 1);
        if (!signal.aborted) {
          setHelp(message);
          setStep("limit");
        }
        return;
      }
      if (step === "proof" && !receipt.current && error instanceof ContextAssistanceApiError && error.code.includes("approval_gate")) {
        setProofError(error.message);
        setStep("proof");
        return;
      }
    }
    setStep("unknown");
  }
  let label = sending ? "Use folder for sending" : "Use project for " + name;
  if (team) label = reuse.length ? "Use this team" : "Set up separate memories";
  if (prior) {
    const extra = "Make room for more apps. This raises the limit from two to four active projects and can use more memory.";
    const addingRoom = prior.effective_enabled && (sending || prior.effective_preferences.features.agent_context && prior.effective_preferences.features.shared_agents && prior.effective_preferences.storage.mode === "sqlite");
    const heading = sending ? "Turn on project notes to send your message" : "Use project notes with " + name + "?";
    const action = addingRoom ? "Make room for " + name : "Turn on project notes";
    const detail2 = sending ? "Guard uses CIGAR on this device to send encrypted notes. Only the message you approve will be sent. No project files are included." : "This turns on CIGAR for supported apps on this device. Paired sessions of the same app can share project context. Guard saves evidence locally for " + prior.preferences.storage.retention_hours + " hours. Existing connections may need to reconnect.";
    return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 py-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("h5", { className: "font-semibold", children: addingRoom ? "Make room for your agents" : heading }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: addingRoom ? extra + " Existing connections may need to reconnect." : detail2 }),
      !sending && !addingRoom && canExpand(prior) && /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex min-h-11 items-center gap-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "input",
          {
            type: "checkbox",
            checked: extraSlot,
            disabled: !!team || step !== "idle" || confirm,
            onChange: (event) => setExtraSlot(event.target.checked)
          }
        ),
        extra
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        prior.preferences.sources.workspace_documents ? "Your existing file settings still apply." : "Project files stay off.",
        " ",
        existing ? "You’ll review access to this folder before connecting." : "You’ll choose a folder and review access separately."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { autoFocus: true, disabled: refreshing || step !== "idle", onClick: () => gate?.enabled ? setConfirm(true) : void enableNotes(prior), children: step === "checking" ? "Starting project notes…" : action }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: step !== "idle", variant: "quiet", onClick: cancel, children: "Cancel project setup" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(
        SettingsSaveProofModal,
        {
          open: confirm,
          mode: "verify-save",
          gate,
          title: action,
          detail: addingRoom ? extra : detail2 + (extraSlot ? " " + extra : ""),
          confirmLabel: action,
          error: proofError,
          pending: refreshing || step !== "idle",
          onCancel: () => {
            setProofError(null);
            setConfirm(false);
          },
          onConfirm: (credentials) => void enableNotes(prior, credentials)
        }
      )
    ] });
  }
  if (step === "revoked") return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 py-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "break-all font-semibold", dir: "auto", children: path }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
      "Access for ",
      name,
      " ended. Remove its inactive entry to set up this folder again. This keeps your files and doesn’t grant new access."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: refreshing, onClick: () => void save(), children: "Remove inactive entry" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: cancel, children: "Cancel project setup" })
  ] });
  const detail = team ? name + " will each have their own memory for this folder. Once connected, each can read its own approved notes and suggest new ones. No files are shared. You choose which notes go to other agents." : sending ? "Guard will save this folder as a project. No files are selected. You’ll review the recipient and message before sending." : name + " can use Guard’s safety facts for this folder.";
  const fileAccess = files.length ? " Files available to " + name + " on this device: " + files.join(", ") + "." : " No project files are shared.";
  const access = !notes.read ? "" : notes.propose ? " It can read approved shared notes and suggest new notes for review." : " It can read approved shared notes.";
  let setupLabel = "Set up a project for " + name;
  if (step === "checking") setupLabel = "Checking project access…";
  else if (existing) setupLabel = "Resume setup for " + name;
  else if (sending) setupLabel = "Choose a folder for sending";
  else if ((previousFolder || suggestedFolder || shortcut) && !help) setupLabel = "Choose a different folder for " + name;
  if (step === "unknown" || step === "limit") return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: step === "limit" ? help : "Couldn’t confirm project access. Check the project list before trying again." }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: refreshing, onClick: () => void (team || step === "limit" ? start(path) : save()), children: step === "limit" ? "Review this folder again" : "Refresh projects" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: cancel, children: "Cancel project setup" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: settings, children: "Open CIGAR settings in a new tab" })
  ] });
  if (step === "review" || step === "proof" || step === "approving" || step === "saving") return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 py-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "break-all font-semibold", dir: "auto", children: path }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: detail }),
    team && reuse.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
      "Keep existing memory and permissions for ",
      projectNames(reuse),
      "."
    ] }),
    !sending && (showFiles || files.length > 0) && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "The app may send excerpts to its provider." }),
    !team && !sending && (filesAllowed ? /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { className: "space-y-2", onToggle: (event) => setShowFiles(event.currentTarget.open), children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("summary", { className: "cursor-pointer py-2 font-semibold", children: [
        "Choose files for ",
        name,
        " ",
        files.length ? `(${files.length} selected)` : "(optional)"
      ] }),
      showFiles && /* @__PURE__ */ jsxRuntimeExports.jsx(
        ProjectFilesPicker,
        {
          workspace: path,
          selected: files,
          onChange: setFiles,
          preset: NO_PROJECT_FILES,
          disabled: refreshing || step !== "review"
        }
      )
    ] }) : /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "No project files are shared. You can turn on file reading in CIGAR settings." })),
    !sending && files.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-slate-200 p-3", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { id: group + "-files", className: "font-semibold", children: [
        "Files selected for ",
        name
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { "aria-labelledby": group + "-files", className: "list-disc space-y-1 ps-5", children: files.map((file) => /* @__PURE__ */ jsxRuntimeExports.jsx("li", { className: "break-all", dir: "auto", children: file }, file)) })
    ] }),
    !team && !sending && /* @__PURE__ */ jsxRuntimeExports.jsxs("fieldset", { disabled: refreshing || step !== "review", className: "space-y-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("legend", { className: "font-semibold", children: [
        "How should ",
        name,
        " work with notes?"
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "If you allow ",
        name,
        " to read notes, it could follow instructions in them, like editing files it already has permission to change."
      ] }),
      [
        ["reply", "Read and reply", "Read approved notes and suggest replies. You review each one before sharing."],
        ["read", "Read without replying", "This app can read notes you approve for this project."],
        ["off", "Keep notes off", "This app won’t be able to exchange notes."]
      ].map(([mode, title, description]) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "label",
        {
          className: "flex min-h-11 cursor-pointer items-start gap-3 rounded-xl border border-slate-200 p-3 has-[:checked]:border-brand-blue has-[:checked]:bg-blue-50",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              "input",
              {
                type: "radio",
                name: group,
                autoFocus: mode === "reply",
                className: "mt-1 size-4 shrink-0 accent-brand-blue",
                checked: accessMode === mode,
                onChange: () => setAccessMode(mode)
              }
            ),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "block", children: title }),
              description
            ] })
          ]
        },
        mode
      ))
    ] }),
    canSave && /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex min-h-11 items-center gap-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("input", { type: "checkbox", checked: remember, disabled: step !== "review", onChange: (event) => setRemember(event.target.checked) }),
      "Save this folder path in CIGAR’s recent projects in this browser. You’ll still approve access after a restart."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap gap-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { autoFocus: sending, disabled: refreshing || step !== "review" || !sending && !accessMode, onClick: () => gate?.enabled ? setStep("proof") : void save(), children: label }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: step !== "review", variant: "quiet", onClick: cancel, children: "Cancel project setup" })
    ] }),
    step === "saving" && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Checking project access…" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: step === "proof" || step === "approving",
        mode: "verify-save",
        gate,
        title: label,
        detail: path + " · " + detail + (sending ? "" : fileAccess) + access,
        confirmLabel: label,
        error: proofError,
        pending: refreshing || step === "approving",
        onCancel: () => {
          setProofError(null);
          setStep("review");
        },
        onConfirm: (credentials) => void save(credentials)
      }
    )
  ] });
  if (additional && expanded === void 0) return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    ActionButton,
    {
      variant: "quiet",
      disabled: refreshing,
      onClick: () => {
        setExpanded(suggestedFolder ?? "");
        onExpand?.();
        if (!suggestedFolder) void start();
      },
      children: [
        "Add another folder for ",
        name
      ]
    }
  );
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    shortcut && !help && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "my-2 space-y-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Reopen a recent project for ",
        name,
        "? Choose permissions again before connecting."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "break-all font-medium", children: /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: shortcut }) }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { ref: reviewButton, disabled: refreshing || step !== "idle", onClick: () => void start(shortcut), children: [
        "Review access for ",
        name
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", disabled: step !== "idle", onClick: () => forgetProject(shortcut), children: "Remove from recent projects" })
    ] }),
    existing && !help && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Project notes are off. You may need to approve this folder again after restarting them." }),
    help && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: help }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: settings, children: "Open CIGAR settings in a new tab" })
    ] }),
    previousFolder && !help ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "my-2 space-y-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
        "Access ended. Choose new permissions to reconnect ",
        name,
        "."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "break-all font-medium", children: /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: previousFolder }) }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { ref: reviewButton, autoFocus: true, disabled: refreshing || step !== "idle", onClick: () => void start(previousFolder), children: "Review new permissions" })
    ] }) : suggestedFolder && !help && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "my-2 space-y-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Use the same folder as your other app? You choose permissions separately for ",
        name,
        "."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "break-all font-medium", children: /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: suggestedFolder }) }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { ref: reviewButton, autoFocus: additional, disabled: refreshing || step !== "idle", onClick: () => void start(suggestedFolder), children: [
        "Review this folder for ",
        name
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      ActionButton,
      {
        variant: "outline",
        disabled: refreshing || step !== "idle",
        onClick: () => void start(),
        ref: (node) => {
          if (!node || !restoreFocus.current || refreshing || step !== "idle") return;
          restoreFocus.current = false;
          if (document.activeElement !== document.body) return;
          const sameFolder = reviewedFolder.current === (previousFolder || suggestedFolder || shortcut);
          (sameFolder && reviewButton.current ? reviewButton.current : node).focus();
        },
        children: team && (!shortcut || help) ? teamFolderLabel(team.apps.length) : setupLabel
      }
    ),
    additional && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", disabled: step !== "idle", onClick: () => setExpanded(void 0), children: "Cancel" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      FolderPickerDialog,
      {
        forCluster: true,
        open: step === "pick",
        initialPath: null,
        onCancel: cancel,
        onChoose: (folder) => void (team ? start(folder) : chooseFolder(folder))
      }
    )
  ] });
}
export {
  ProjectConnection,
  ProjectSetup as default
};
