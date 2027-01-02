import { lazy, Suspense, useCallback, useEffect, useId, useRef, useState } from "react";
import { harnessDisplayName, normalizeHarnessSlug } from "./approval-center-utils";
import { localName } from "./network-app-checks";
import { ActionButton, Badge } from "./approval-center-primitives";
import { ConfirmDialog } from "./confirm-dialog";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { listContextWorkspaces, requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings, previewAgentNetworkContext, updateAgentNetworkContextProposal, type AgentNetworkContextProposal, type AgentNetworkContextRecipient, type AgentNetworkPendingContextSend } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";
import { sameProject } from "./network-note-draft";
import { recipientLabels } from "./network-choice-labels";
import { PeerReview } from "./network-peer-review";
import { NetworkContextComposer, type BeginReply } from "./network-context-composer";
import type { ApprovedSuggestion } from "./context-assistance/notes-panel";
import type { NetworkWorkPreview } from "./guard-api";

function currentWork(proposal: AgentNetworkContextProposal, work?: NetworkWorkPreview): work is NetworkWorkPreview {
  return !!work && work.network_id === proposal.verified_source?.network_id
    && work.sender_key_id === proposal.verified_source.sender_key_id
    && work.source_digest === proposal.package.source_digest
    && (work.mode === "plan" || work.mode === "run")
    && Number.isSafeInteger(work.budget_units) && work.budget_units > 0
    && /^[a-f0-9]{64}$/.test(work.capability_pack_digest)
    && Date.parse(work.deadline_at) > Date.now()
    && Date.parse(work.deadline_at) <= Date.parse(proposal.package.expires_at);
}

type Action = "admitted" | "rejected" | "reported";
const reviewLabels = { quarantined: "Needs review", admitted: "Added", rejected: "Rejected", reported: "Reported" };
type Review = { packageId: string; digest: string; sender: string; epoch?: number | null };

function projectLabel(scope: ContextWorkspaceScope) {
  const app = scope.app === "dashboard" ? "Project prompts" : localName(normalizeHarnessSlug(scope.app) ?? scope.app, harnessDisplayName(scope.app));
  return (app === "Unknown app" ? scope.app : app) + " · " + scope.workspace;
}

function matchesSource(review: Review, proposal?: AgentNetworkContextProposal) {
  const source = proposal?.verified_source;
  return !!source && review.digest === source.ciphertext_digest && review.sender === source.sender_key_id;
}

function isReviewable(proposal?: AgentNetworkContextProposal): boolean {
  return proposal?.state === "quarantined"
    && !!proposal.verified_source
    && Date.parse(proposal.package.expires_at) > Date.now();
}

export type { ContextWorkspaceScope };

const ProjectSetup = lazy(() => import("./network-project-setup"));
export function NetworkContextPanel({ ask, unavailableStatus, answer, request, initialProject, suggestion, setup, chooseAgent, proposals, networkId, epoch, rekeyRequired, recipients, pendingSends, onOutboxChange, onUpdate, onRefresh }: {
  answer?: string;
  unavailableStatus?: boolean;
  ask?: AgentNetworkContextRecipient;
  request?: string;
  suggestion?: ApprovedSuggestion;
  setup: () => void;
  chooseAgent?: () => void;
  initialProject?: ContextWorkspaceScope;
  epoch?: number | null;
  rekeyRequired?: boolean;
  proposals: AgentNetworkContextProposal[];
  networkId: string;
  recipients: AgentNetworkContextRecipient[];
  pendingSends?: AgentNetworkPendingContextSend[];
  onOutboxChange: () => void;
  onUpdate: (id: string, state: Action, digest?: string) => void;
  onRefresh: () => void;
}) {
  const [workspaces, setWorkspaces] = useState<ContextWorkspaceScope[]>([]);
  const [selected, setSelected] = useState(initialProject);
  const [busy, setBusy] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<Review & { project: ContextWorkspaceScope } | null>(null);
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [projectStatus, setProjectStatus] = useState<"loading" | "ready" | "unavailable">("loading");
  const [loadedPreview, setPreview] = useState<Review & { networkId: string; documents: { id: string; text: string }[]; work?: NetworkWorkPreview; profile?: { name: string; profile_tag: string } | null } | null>(null);
  const preview = epoch != null && loadedPreview?.epoch === epoch ? loadedPreview : null;
  useEffect(() => {
    if (loadedPreview && !preview) {
      setPreview(null);
      setError(loadedPreview.work ? "Cluster keys changed. Review the request again before adding it to Work."
        : "Cluster keys changed. Preview the note again to check access.");
    }
  }, [loadedPreview, preview]);
  const previewRequest = useRef<AbortController | null>(null);
  const projectsRequest = useRef<AbortController | null>(null);
  const selectId = useId();
  const projectPicker = useRef<HTMLSelectElement>(null);
  const draft = useRef<"busy" | "draft" | "empty">(null);
  const [discard, setDiscard] = useState(false);
  const reply = useRef<BeginReply | null>(null);
  const restorePicker = useRef(false);
  const hasRecipients = recipients.length > 0;
  const recipientName = recipientLabels(recipients);
  const scopes = workspaces.filter((scope) => scope.network_context_admission === true);
  const visible = proposals.filter((proposal) => !proposal.verified_source || proposal.verified_source.network_id === networkId);
  const hasQuarantine = visible.some(isReviewable);
  const onlyWork = hasQuarantine && visible.every(item =>
    !isReviewable(item) || item.package.disclosure_class === "work-request-v1");
  const workProjects = scopes.filter(scope => scope.app === "dashboard");
  const destinations = onlyWork ? workProjects : scopes;
  const chosen = destinations.find(scope => sameProject(scope, selected));
  const previewProposal = visible.find((proposal) => proposal.package.package_id === preview?.packageId);
  const confirmProposal = visible.find((proposal) => proposal.package.package_id === confirm?.packageId);
  const confirmProject = scopes.find((scope) => sameProject(scope, confirm?.project));
  const confirmingWork = confirmProposal?.package.disclosure_class === "work-request-v1";

  const reviewed = useCallback((proposal: AgentNetworkContextProposal) => {
    if (!preview || preview.networkId !== networkId || preview.packageId !== proposal.package.package_id ||
        !proposal.contains_local_evidence || !isReviewable(proposal) || !matchesSource(preview, proposal)) return false;
    return proposal.package.disclosure_class === "work-request-v1"
      ? currentWork(proposal, preview.work)
      : !preview.work;
  }, [preview, networkId]);

  const confirmationCurrent = useCallback(() => {
    return !!confirmProposal && reviewed(confirmProposal) && !!confirmProject
      && (confirmProposal.package.disclosure_class !== "work-request-v1" || confirmProject.app === "dashboard")
      && !!confirm && confirm.epoch === epoch && matchesSource(confirm, confirmProposal)
      && (!confirmProposal.cigar_scope_id || confirmProposal.cigar_scope_id === confirmProject.network_context_workspace_id);
  }, [confirmProposal, confirmProject, reviewed, confirm, epoch]);

  useEffect(() => () => previewRequest.current?.abort(), [networkId]);

  useEffect(() => {
    if (confirm || !restorePicker.current) return;
    restorePicker.current = false;
    projectPicker.current?.focus();
  }, [confirm]);

  useEffect(() => {
    if (!preview && !confirm) return;
    function checkReview() {
      if (preview && (!previewProposal || !reviewed(previewProposal))) {
        previewRequest.current?.abort();
        setPreview(null);
      }
      if (confirm && !confirmationCurrent()) {
        restorePicker.current = !confirmProject;
        setConfirm(null);
        setError(confirm.epoch !== epoch ? "Cluster keys changed. Review the package again before admitting."
          : "This package or project changed. Review it again before admitting.");
      }
    }
    checkReview();
    const deadlines = [previewProposal, confirmProposal].flatMap((proposal) => {
      const expires = Date.parse(proposal?.package.expires_at ?? "");
      return expires > Date.now() ? [expires] : [];
    });
    if (preview?.work && Date.parse(preview.work.deadline_at) > Date.now()) deadlines.push(Date.parse(preview.work.deadline_at));
    const timer = deadlines.length > 0
      ? window.setTimeout(checkReview, Math.min(2_147_483_647, Math.min(...deadlines) - Date.now()))
      : null;
    document.addEventListener("visibilitychange", checkReview);
    return () => {
      if (timer !== null) window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", checkReview);
    };
  }, [preview, confirm, previewProposal, confirmProposal, confirmProject, confirmationCurrent, reviewed, epoch]);

  const refreshProjects = useCallback(() => {
    projectsRequest.current?.abort();
    const controller = new AbortController();
    projectsRequest.current = controller;
    setProjectStatus("loading");
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12_000)]);
    const projects = listContextWorkspaces(signal).catch(error => {
      if (error instanceof ContextAssistanceApiError && error.code === "native_context_assistance_disabled") return [];
      throw error;
    });
    void Promise.all([projects, fetchSettings({ signal })]).then(([workspaces, settings]) => {
      if (controller.signal.aborted) return;
      const activeWorkspaces = workspaces.filter((scope) => !scope.revoked);
      const activeScopes = activeWorkspaces.filter((scope) => scope.network_context_admission === true);
      setWorkspaces(activeWorkspaces);
      setSelected((prior) => activeScopes.find((scope) => sameProject(scope, prior)));
      setGate(settings.settings.approval_gate ?? null);
      setProjectStatus("ready");
    }).catch(() => {
      if (controller.signal.aborted) return;
      setWorkspaces([]);
      setSelected(undefined);
      setConfirm(null);
      setProjectStatus("unavailable");
    });
  }, []);

  useEffect(() => {
    if (!hasQuarantine && !hasRecipients && !initialProject) return;
    refreshProjects();
    function onFocus() {
      if (document.visibilityState === "visible") refreshProjects();
    }
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onFocus);
    return () => {
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onFocus);
      projectsRequest.current?.abort();
    };
  }, [hasQuarantine, hasRecipients, initialProject, refreshProjects]);

  async function admit(packageId: string, destination: string, digest: string, proof?: ContextProof) {
    setBusy(packageId);
    setError(null);
    try {
      const result = await requestContextWorkspace("workspace-grant", {
        action: "admit_network_context",
        scope_id: destination,
        package_id: packageId,
        ciphertext_digest: digest,
      }, proof);
      if (result.package_id !== packageId || result.state !== "admitted") {
        throw new Error("CIGAR did not confirm admission. Try again in the same project.");
      }
      onUpdate(packageId, "admitted", digest);
      setPreview(null);
      setConfirm(null);
    } catch (failure) {
      onRefresh();
      refreshProjects();
      setConfirm(null);
      setError(failure instanceof Error ? failure.message : "CIGAR could not admit the package.");
    } finally {
      setBusy(null);
    }
  }

  async function dismiss(packageId: string, digest: string | undefined, action: "reject" | "report") {
    setBusy(packageId);
    setError(null);
    try {
      const result = await updateAgentNetworkContextProposal(packageId, action, digest);
      const expected = action === "reject" ? "rejected" : "reported";
      if (result.package_id !== packageId || result.state !== expected) throw new Error();
      onUpdate(packageId, expected, digest);
      setPreview(null);
    } catch {
      setError("Guard could not save the review. Refresh the Cluster and try again.");
    } finally {
      setBusy(null);
    }
  }

  async function showPreview(packageId: string) {
    previewRequest.current?.abort();
    const controller = new AbortController();
    previewRequest.current = controller;
    setPreview(null);
    setBusy(packageId);
    setError(null);
    try {
      const result = await previewAgentNetworkContext(packageId, controller.signal);
      if (!controller.signal.aborted && result.package_id === packageId) {
        const proposal = visible.find(item => item.package.package_id === packageId);
        if (!result.ciphertext_digest || result.ciphertext_digest !== proposal?.verified_source?.ciphertext_digest) {
          setError("This package changed. Refresh the Cluster and review it again.");
          return;
        }
        if (proposal?.package.disclosure_class === "work-request-v1" && !currentWork(proposal, result.work)) {
          setError("This work request changed or expired. Refresh the Cluster to check it again.");
          return;
        }
        if (proposal.package.disclosure_class !== "work-request-v1" &&
            (result.work || !Array.isArray(result.documents) || !result.documents.length)) {
          setError("Guard couldn’t show this note. Refresh the Cluster and preview it again.");
          return;
        }
        setPreview({ networkId, epoch, packageId, sender: proposal.verified_source.sender_key_id,
          digest: result.ciphertext_digest, documents: result.documents, work: result.work, profile: result.sender });
      }
    } catch {
      if (!controller.signal.aborted) setError("This package is no longer available to preview.");
    } finally {
      if (previewRequest.current === controller) setBusy(null);
    }
  }

  const itemName = confirmingWork ? "request" : "note";
  const needsUpdate = workspaces.some(scope => scope.network_context_workspace_id);
  const needsProject = visible.some(item =>
    isReviewable(item) && item.contains_local_evidence && !item.cigar_scope_id && item.package.disclosure_class !== "work-request-v1");
  const canChoose = chooseAgent && projectStatus === "ready" && !needsUpdate;
  let projectHint = canChoose
    ? "Choose an agent and a folder, then return to Context to save your note."
    : "Set up a project in Agents to save shared notes here.";
  if (needsUpdate) {
    projectHint = "Update CIGAR and reopen the project to save shared notes.";
  }
  if (projectStatus === "loading") projectHint = "Checking for saved CIGAR projects…";
  if (projectStatus === "unavailable") projectHint = "Saved CIGAR projects are unavailable.";
  return <div className="mt-5 space-y-3">
    {initialProject && (!hasQuarantine || suggestion) && <p role="status" className="break-all text-sm">
      {projectStatus === "loading" ? "Checking project access…" : selected
        ? (suggestion ? "Opened from " : "Reviewing notes for ") + projectLabel(initialProject) : "Project access changed. Choose an available project in Agents."}
    </p>}
    <NetworkContextComposer ask={ask} unavailableStatus={unavailableStatus} projectsLoading={projectStatus !== "ready"} request={request} answer={answer} draftRef={draft} replyRef={reply} epoch={epoch} rekeyRequired={rekeyRequired} networkId={networkId} recipients={recipients} pendingSends={pendingSends} onOutboxChange={onOutboxChange} proposals={visible}
      workspaces={workspaces.filter((scope) => scope.app === "dashboard")} gate={gate}
      fromApp={initialProject && suggestion ? { scope: initialProject, suggestion } : undefined}
      setupProject={choose => projectStatus === "unavailable"
        ? <ActionButton variant="quiet" onClick={refreshProjects}>Retry project list</ActionButton>
        : <Suspense fallback={<p role="status">Loading project setup…</p>}>
          <ProjectSetup app="dashboard" name="Guard" settings={setup} refreshing={projectStatus !== "ready"}
            ready={scope => {
              projectsRequest.current?.abort();
              setProjectStatus("ready");
              setWorkspaces(previous => [...previous, scope]);
              choose(scope);
            }} />
        </Suspense>} />
    {visible.length === 0 && !suggestion && <p className="text-sm text-slate-500">Nothing has been shared with you here yet.</p>}
    {hasQuarantine && destinations.length > 0 && <div>
      <label htmlFor={selectId} className="block text-sm font-medium text-brand-dark">Save to project</label>
      <select ref={projectPicker} id={selectId} value={chosen?.scope_id ?? ""}
        onChange={(event) => setSelected(destinations.find(scope => scope.scope_id === event.target.value))}
        disabled={busy !== null || confirm !== null || projectStatus !== "ready"}
        className="mt-1 min-h-11 w-full max-w-lg rounded-lg border border-slate-300 bg-white px-3 text-sm text-brand-dark">
        <option value="">Choose a saved project</option>
        {destinations.map((scope) => <option key={scope.scope_id} value={scope.scope_id}>{projectLabel(scope)}</option>)}
      </select>
    </div>}
    {hasQuarantine && scopes.length === 0 && (needsProject || projectStatus !== "ready") && <div className="flex flex-wrap items-center gap-2">
      <p role="status" className="text-sm text-slate-600">{projectHint}</p>
      {canChoose && <ActionButton type="button" disabled={busy !== null || confirm !== null} onClick={() => {
        if (draft.current === "draft") setDiscard(true);
        else if (draft.current === "empty") chooseAgent();
      }}>Choose an agent</ActionButton>}
      {canChoose && discard && <ConfirmDialog title="Discard your unsent draft?"
        description="Choosing an agent closes your draft. The incoming note will still be here when you return."
        tone="destructive" confirmLabel="Discard draft" cancelLabel="Keep editing" onCancel={() => setDiscard(false)}
        onConfirm={() => {
          setDiscard(false);
          if (draft.current && draft.current !== "busy" && busy === null && !confirm) chooseAgent();
        }} />}
      <ActionButton variant="quiet" onClick={refreshProjects} disabled={projectStatus === "loading"}>Refresh projects</ActionButton>
    </div>}
    {error ? <p role="alert" className="text-sm text-amber-800">{error}</p> : null}
    {visible.map((proposal) => {
      const id = proposal.package.package_id;
      const restoredScope = proposal.cigar_scope_id
        ? scopes.find((scope) => scope.network_context_workspace_id === proposal.cigar_scope_id)
        : null;
      const destination = proposal.cigar_scope_id ? restoredScope : chosen;
      const isWork = proposal.package.disclosure_class === "work-request-v1";
      const isReview = proposal.package.disclosure_class === "peer-review-v1";
      const promptsOnly = proposal.package.disclosure_class === "answer-v1" && destination?.app === "dashboard";
      const canAdmit = projectStatus === "ready" && !!destination && (!isWork || destination.app === "dashboard");
      const expired = Date.parse(proposal.package.expires_at) <= Date.now();
      const digest = proposal.verified_source?.ciphertext_digest;
      const sender = proposal.verified_source?.sender_key_id;
      const shown = !!preview && reviewed(proposal);
      const destinationDevice = shown && !isWork && recipients.find(r => r.key_id === sender);
      const work = isWork && shown ? preview.work : null;
      let previewLabel = "Preview note";
      let kind = "Context note";
      if (proposal.package.disclosure_class === "question-v1" || proposal.package.disclosure_class === "owner-question-v1") {
        kind = "Question";
        previewLabel = "Read question";
      } else if (proposal.package.disclosure_class === "answer-v1") {
        kind = "Reply";
        previewLabel = "Read reply";
      }
      let admissionLabel = promptsOnly ? "Save for prompts only" : "Add to project";
      if (isWork) {
        previewLabel = "Review request";
        admissionLabel = "Add to Work for review";
      }
      if (isReview) {
        kind = "Agent needs your help";
        previewLabel = "Review message";
      }
      if (shown) previewLabel = "Hide preview";
      if (proposal.cigar_scope_id) admissionLabel = "Try adding again";
      let tone: "success" | "warning" | "info" = "info";
      if (proposal.state === "admitted") tone = "success";
      if (proposal.state === "quarantined") tone = "warning";
      const replyId = digest && kind === "Reply" ? "cluster-reply-" + digest : undefined;
      let status: string = reviewLabels[proposal.state];
      if (proposal.state === "quarantined") {
        if (expired) status = "Expired";
        else if (replyId && proposal.contains_local_evidence) status = "Replied";
      }
      return <div key={digest ?? id} id={replyId} tabIndex={replyId ? -1 : undefined}
        className="rounded-lg border border-brand-dark/10 p-4 focus-visible:outline focus-visible:outline-2">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="font-medium text-brand-dark">{isWork ? "Work request" : kind}</p>
            {sender && <p className="mt-1 break-all text-sm font-medium text-brand-dark">From <bdi>{recipientName(sender)}</bdi></p>}
            {shown && preview.profile && <div className="mt-1 break-words text-sm">
              Sent as <bdi className="font-medium">{preview.profile.name}</bdi> · Name supplied by the sending device
              <details><summary>Profile at send time</summary><code className="break-all">{preview.profile.profile_tag}</code></details>
            </div>}
            {!isWork && <details className="mt-1 break-all text-sm text-slate-600"><summary>Message details</summary>
              {sender && <p>Sending device <bdi>{sender}</bdi></p>}
              <bdi>{proposal.package.disclosure_class}</bdi> · revision {proposal.package.revision} · Package <bdi>{id}</bdi>
            </details>}
            {isWork && proposal.state === "admitted" && <p className="mt-1 text-sm">Open Work to check the request. Execution needs separate approval.</p>}
            {!sender && <p className="mt-1 text-sm text-slate-600">Locally staged · Sender unverified</p>}
            {restoredScope && proposal.state === "quarantined" && <p className="mt-1 text-sm text-slate-600">Bound project · {projectLabel(restoredScope)}</p>}
          </div>
          <Badge tone={tone}>{status}</Badge>
        </div>
        {digest && sender && !expired && proposal.state === "quarantined" && !proposal.contains_local_evidence &&
          <p className="mt-2 text-sm">No preview is available on this device. Ask the sender for a new copy.</p>}
        {proposal.state === "quarantined" ? <div className="mt-3 flex flex-wrap gap-2">
          {proposal.contains_local_evidence && <ActionButton variant="quiet" disabled={busy !== null || expired}
            onClick={() => { if (shown) setPreview(null); else void showPreview(id); }}>
            {previewLabel}
          </ActionButton>}
          {!isReview && digest && sender && <ActionButton disabled={busy !== null || !canAdmit || !shown}
            onClick={() => {
              if (!destination || !reviewed(proposal)) return;
              if (gate?.enabled) setConfirm({ packageId: id, project: destination, digest, sender, epoch });
              else void admit(id, destination.scope_id, digest);
            }}>{admissionLabel}</ActionButton>}
          {!isReview && <ActionButton variant="quiet" disabled={busy !== null} onClick={() => void dismiss(id, digest, "reject")}>
            {proposal.cigar_scope_id ? "Discard local review" : "Reject"}
          </ActionButton>}
          <ActionButton variant="quiet" disabled={busy !== null} onClick={() => void dismiss(id, digest, "report")}>Report locally</ActionButton>
        </div> : null}
        {proposal.state === "quarantined" && proposal.cigar_scope_id && !restoredScope &&
          <p className="mt-2 text-sm text-slate-600">Reopen the original project to try again.</p>}
        {work && <div className="mt-3 space-y-2 rounded-lg bg-slate-50 p-3 text-sm">
          {!canAdmit && projectStatus === "ready" && !proposal.cigar_scope_id && (workProjects.length
            ? <p role="status">Choose a “Project prompts” folder above. Work can’t run from an app’s notes.</p>
            : <div>
              <p>Open the folder in CIGAR and select the matching capability file. Work needs a project separate from your app’s notes.</p>
              <ActionButton variant="outline" onClick={setup}>Open CIGAR settings</ActionButton>
            </div>)}
          <p className="font-medium">{work.mode === "plan" ? "Plan only" : "Run requested"} · Up to {work.budget_units.toLocaleString()} s</p>
          <p>Due <time dateTime={work.deadline_at}>{new Date(work.deadline_at).toLocaleString()}</time></p>
          <details><summary>Capability pack digest</summary><code className="break-all">{work.capability_pack_digest}</code></details>
          <p>Adding this request shares its details with the selected CIGAR project. No agent starts until you approve execution separately.</p>
        </div>}
        {shown && isReview && destinationDevice && <PeerReview
          key={[id, digest, epoch, chosen?.scope_id, rekeyRequired, projectStatus, destinationDevice.uaid].join("/")}
          raw={preview.documents.length === 1 ? preview.documents[0].text : ""}
          agent={recipientName(destinationDevice.key_id, destinationDevice.uaid)}
          ticket={id} expires={proposal.package.expires_at} recipient={destinationDevice}
          network={networkId} epoch={epoch} gate={gate} refresh={onOutboxChange}
          scope={projectStatus === "ready" && !rekeyRequired ? chosen?.scope_id : undefined} />}
        {shown && isReview && !destinationDevice && <p>Reconnect the requesting agent to review this message.</p>}
        {shown && !isWork && !isReview && <div className="mt-3 rounded-lg bg-slate-50 p-3">
          <p className="mb-2 text-sm font-medium">Shared note</p>
          {promptsOnly && !proposal.cigar_scope_id && <p role="status" className="mb-2 text-sm">To share this reply in a follow-up, choose an agent’s project above before saving. You can’t move it later.</p>}
          <p className="mb-2 text-sm">Read this before adding it to a project. Agents with access to the project could follow instructions in the note.</p>
          {preview.documents.map((document) => <pre key={document.id} className="max-h-64 overflow-auto whitespace-pre-wrap break-words text-sm">{document.text}</pre>)}
          {destinationDevice && kind === "Reply" && !rekeyRequired && !suggestion &&
            recipients.filter(peer => peer.owner_questions && peer.key_id !== sender).map(peer =>
              <ActionButton key={peer.key_id} disabled={busy !== null || !!confirm} onClick={() => {
                if (!reviewed(proposal)) return setPreview(null);
                const started = reply.current?.(peer, {
                  digest: preview.digest, sender: preview.sender, epoch, expires: proposal.package.expires_at, selected: [],
                  text: preview.documents.map(doc => doc.text).join("\n\n"),
                });
                setError(started ? null : "Finish your draft or close delivery details before asking another agent.");
                if (started) setPreview(null);
              }}>Ask <bdi>{recipientName(peer.key_id, peer.uaid)}</bdi> about this reply</ActionButton>)}
          {destinationDevice && !rekeyRequired && <div className="mt-3 space-y-1">
            <ActionButton variant="quiet" disabled={busy !== null || confirm !== null} onClick={() => {
              if (!isReviewable(proposal)) return setPreview(null);
              setError(reply.current?.(destinationDevice) ? null : "Finish your current draft or delivery before replying.");
            }}>Reply to this device</ActionButton>
            <p className="text-sm text-slate-600">Start a blank note. Nothing is imported or sent.</p>
          </div>}
        </div>}
      </div>;
    })}
    <SettingsSaveProofModal open={confirm !== null} mode="verify-save" gate={gate} title="Confirm project access"
      detail={confirmProject && confirm ? `Add this ${itemName} from ${recipientName(confirm.sender)} to ${projectLabel(confirmProject)}. Agents with project access can use it while the sender remains in the Cluster and it hasn’t expired.` : "Check the project before you add this item."}
      confirmLabel={confirmingWork ? "Add to Work for review" : "Add to project"} pending={busy !== null || projectStatus !== "ready"} error={error}
      onCancel={() => { if (!busy) setConfirm(null); }}
      onConfirm={(proof) => {
        if (confirm && confirmationCurrent()) void admit(confirm.packageId, confirm.project.scope_id, confirm.digest, proof);
      }} />
  </div>;
}
