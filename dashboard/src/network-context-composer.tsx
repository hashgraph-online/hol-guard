import { useId, useImperativeHandle, useLayoutEffect, useRef, useState, type ReactNode, type Ref } from "react";
import { DeliveryDeadline, deliveryLabels, pendingLabel } from "./network-delivery-status";
import { ActionButton, Badge } from "./approval-center-primitives";
import { requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { AgentNetworkContextApprovalStaleError, fetchWithGuardAuth, prepareAgentNetworkContext, submitAgentNetworkHookEffect, type AgentNetworkContextApproval, type AgentNetworkContextRecipient, type AgentNetworkPendingContextSend } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";
import { initialWork, validWork, workDocument, WorkFields } from "./network-work-draft";
import { matchesNetwork, sameProject, noteByteLimit, noteSize } from "./network-note-draft";
import { LocalClusterNoteDraft, useNoteSender } from "./network-local-note-draft";
import { useNetworkDraft } from "./use-network-draft";
import type { ApprovedSuggestion } from "./context-assistance/notes-panel";
import { approvedNoteText } from "./context-assistance/proposals-api";

type DeliveryState = import("./guard-api").AgentNetworkDeliveryState;
type Delivery = Pick<AgentNetworkPendingContextSend, "binding" | "recipient_uaid" | "message_id">;
class DraftError extends Error {}

export function NetworkContextComposer({ answer, draftRef, replyRef, fromApp, networkId, epoch, rekeyRequired, recipients, pendingSends = [], workspaces, setupProject, gate, onOutboxChange }: {
  answer?: string;
  fromApp?: { scope: ContextWorkspaceScope; suggestion: ApprovedSuggestion };
  setupProject?: (choose: (scope: ContextWorkspaceScope) => void) => ReactNode;
  draftRef?: Ref<"busy" | "draft" | "empty">;
  replyRef?: Ref<(target: AgentNetworkContextRecipient) => boolean>;
  epoch?: number | null;
  rekeyRequired?: boolean;
  networkId: string;
  recipients: AgentNetworkContextRecipient[];
  pendingSends?: AgentNetworkPendingContextSend[];
  workspaces: ContextWorkspaceScope[];
  gate: GuardApprovalGatePublicConfig | null;
  onOutboxChange?: () => void;
}) {
  const id = useId();
  // The panel is remounted on Cluster, account or workspace changes. A late
  // reply from the old draft must never start another request.
  const composer = useRef<HTMLDivElement>(null);
  const [recipient, setRecipient] = useState<AgentNetworkContextRecipient>();
  const [project, setProject] = useState<ContextWorkspaceScope>();
  const [text, setText] = useState(answer ?? "");
  const [question, setQuestion] = useState<boolean | "owner">(false);
  const [work, setWork] = useState<typeof initialWork | null>(null);
  const [envelope, setEnvelope] = useState<Record<string, unknown> | null>(null);
  const [expiresAt, setExpiresAt] = useState("");
  const [receipt, setReceipt] = useState<Delivery>();
  const binding = receipt?.binding;
  const [finished, setFinished] = useState<ReadonlySet<string>>(() => new Set());
  const [canceled, setCanceled] = useState(false);
  const [state, setState] = useState<DeliveryState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { sender, setSender, profiles, label, loadingNames, loadNames } = useNoteSender(setError);
  const [review, setReview] = useState<{ epoch: typeof epoch } | null>(null);
  const confirm = review !== null;
  const [busy, setBusy] = useState(false);
  const [importing, setImporting] = useState(fromApp);
  const [importFailed, setImportFailed] = useState(false);
  useLayoutEffect(() => {
    if (!importing) return;
    const { scope, suggestion } = importing;
    const controller = new AbortController();
    void approvedNoteText(scope, suggestion, controller.signal).then(text => {
      if (controller.signal.aborted) return;
      setText(text);
      setImporting(undefined);
    }).catch(() => {
      if (!controller.signal.aborted) { setImportFailed(true); setImporting(undefined); }
    });
    return () => controller.abort();
  }, [importing]);
  const hasDraft = !!text || (!!work && !(envelope && state));
  useNetworkDraft(busy || hasDraft);
  useImperativeHandle(draftRef, (): "busy" | "draft" | "empty" => busy || confirm ? "busy" : hasDraft ? "draft" : "empty");
  const title = useRef<HTMLHeadingElement>(null);
  const fromAnswer = useRef(!!answer);
  const focusPending = useRef(!!answer);
  useLayoutEffect(() => {
    if (!text) {
      fromAnswer.current = false;
      focusPending.current = false;
    } else if (focusPending.current && recipients.length && title.current) {
      title.current.focus();
      focusPending.current = false;
    }
  }, [text, recipients.length]);
  const previousReceipt = useRef(receipt);
  useLayoutEffect(() => {
    // A pending send replaces its trigger. Keep the keyboard near the result
    // unless the user has moved to another control while waiting.
    if ((receipt || previousReceipt.current) && document.activeElement === document.body) {
      title.current?.focus();
    }
    previousReceipt.current = receipt;
  }, [receipt, busy]);
  const chosen = recipients.find(r => r.key_id === recipient?.key_id && r.uaid === recipient.uaid);
  const recipientKeyId = chosen?.key_id ?? "";
  const currentRecipient = useRef(chosen);
  useLayoutEffect(() => {
    currentRecipient.current = chosen;
    if (!recipient || chosen || binding || busy) return;
    setRecipient(undefined);
    setSender(undefined);
    resetSend();
    setReview(null);
    setError(recipients.length ? "Recipient changed. Choose who should receive your draft again." :
      "Guard couldn’t verify the recipient. Check pending sends and choose the recipient again.");
  }, [recipient, recipients.length, chosen, binding, busy]);
  const workspace = workspaces.find((scope) => sameProject(scope, project));
  const currentProject = useRef(workspace);
  useLayoutEffect(() => {
    currentProject.current = workspace;
    if (!project || workspace) return;
    setProject(undefined);
    if (binding) return;
    resetSend();
    setReview(null);
    setError("Project access changed. Choose a project again to review your draft.");
  }, [project, workspace, binding]);
  useImperativeHandle(replyRef, () => target => {
    if (busy || importing || confirm || binding || envelope || text || work || loadingNames) return false;
    setRecipient(target);
    setQuestion(false);
    setSender(undefined);
    setError(null);
    setCanceled(false);
    document.getElementById(id + (workspace ? "-note" : "-project"))?.focus();
    return true;
  });
  const { size, fits } = noteSize(text, sender);
  const canPrepare = chosen && workspace && (!rekeyRequired || envelope) && (work ? validWork(work, epoch) : text.trim().length > 0 && fits);
  const currentEpoch = useRef(epoch);
  useLayoutEffect(() => {
    currentEpoch.current = epoch;
    if (binding || busy || !chosen || !workspace) return;
    const stale = envelope ? envelope.epoch !== epoch : review && (review.epoch !== epoch || rekeyRequired);
    if (!stale) return;
    setEnvelope(null);
    setExpiresAt("");
    setReview(null);
    setError("Cluster keys changed. Your draft is saved here. Review it again before sending.");
  }, [epoch, binding, busy, chosen, workspace, envelope, review, rekeyRequired]);

  function finish(approved: AgentNetworkContextApproval) {
    setFinished((previous) => new Set([...previous, approved.effect_digest]));
  }

  function resetSend() {
    setEnvelope(null);
    setExpiresAt("");
    setReceipt(undefined);
    setState(null);
  }

  async function deliver({ binding: approved, message_id }: Delivery, clearDraft: boolean) {
    const result = await submitAgentNetworkHookEffect({ effect: "Submit", binding: approved });
    if (result === "rate_limited") {
      throw new DraftError("Too many requests. Wait a minute, then try again. Guard checks for a receipt before retrying the same message.");
    }
    if (!result?.dispatch || result.review?.decision !== "allow" ||
        typeof result.dispatch.state !== "string" || !Object.hasOwn(deliveryLabels, result.dispatch.state)) {
      throw new DraftError("Guard hasn’t confirmed this send yet. Resume delivery to check again.");
    }
    if (result.dispatch.message_id !== message_id) {
      throw new DraftError("Guard couldn’t match the receipt to this message. Check delivery again.");
    }
    if (result.dispatch.state === "expired" && clearDraft && (work || text)) {
      finish(approved);
      resetSend();
      setError("This send expired. Review and approve the draft again to retry.");
      onOutboxChange?.();
      return;
    }
    setState(result.dispatch.state);
    if (clearDraft && !work && result.dispatch.state !== "expired") {
      setText("");
      setQuestion(false);
    }
    if (result.dispatch.state !== "accepted") finish(approved);
    onOutboxChange?.();
  }

  function showSendError(failure: unknown, approved: AgentNetworkContextApproval | null) {
    // An attempted send can stop being cancelable even if its response was lost.
    if (approved) onOutboxChange?.();
    if (approved && failure instanceof AgentNetworkContextApprovalStaleError) {
      finish(approved);
      resetSend();
    }
    // Never display arbitrary relay bodies, parser errors or transport details.
    if (failure instanceof DraftError || failure instanceof AgentNetworkContextApprovalStaleError) {
      setError(failure.message);
    } else {
      setError(approved ? "Guard couldn’t confirm the send. Resume delivery to check for a receipt and retry the same message if needed."
        : "Guard couldn’t prepare this message. Check your project and Cluster keys before trying again.");
    }
  }

  async function send(proof?: ContextProof) {
    if (!canPrepare || !chosen || !workspace) return;
    const stillReviewed = () => composer.current && sameProject(workspace, currentProject.current)
      && currentRecipient.current?.uaid === chosen.uaid && currentRecipient.current.key_id === recipientKeyId;
    setCanceled(false);
    setBusy(true);
    setError(null);
    let exact: AgentNetworkContextApproval | null = null;
    try {
      let packet = envelope;
      if (packet && Date.parse(expiresAt) <= Date.now()) {
        resetSend();
        throw new DraftError("This draft expired. Review it again to prepare a new send.");
      }
      if (!packet) {
        const content = work ? await workDocument(work, Number(epoch), networkId, recipientKeyId) : {
          disclosure: question === "owner" ? "owner-question-v1" as const : question ? "question-v1" as const : undefined,
          packageId: crypto.randomUUID(),
          expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(), text,
        };
        if (!stillReviewed()) return;
        const draft = await prepareAgentNetworkContext({ networkId, recipientKeyId, sender, ...content }).catch(error => {
          if (sender) throw new DraftError("Guard couldn’t prepare this message. Check your work name, project and Cluster keys. Refresh names if your profile changed.");
          throw error;
        });
        if (!stillReviewed()) {
          // Encryption can consume the last send before a key update.
          onOutboxChange?.();
          return;
        }
        packet = draft.envelope;
        if (currentEpoch.current !== epoch || (epoch != null && packet.epoch !== epoch) || packet.network_id !== networkId || packet.recipient_key_id !== recipientKeyId) {
          throw new DraftError("Cluster keys changed. Refresh the Cluster before sending.");
        }
        const relayExpiry = typeof packet.expires_at === "string" ? packet.expires_at : "";
        if (work && !(Date.parse(relayExpiry) > Date.now() && Date.parse(relayExpiry) <= Date.parse(content.expiresAt))) {
          throw new DraftError("The encrypted request needs a valid deadline. Refresh Guard and try again.");
        }
        setEnvelope(packet);
        setExpiresAt(relayExpiry || content.expiresAt);
      }
      if (typeof packet.message_id !== "string" || !packet.message_id.trim()) {
        resetSend();
        throw new DraftError("Guard couldn’t identify this message. Prepare it again.");
      }
      const approved = await requestContextWorkspace("workspace-grant", {
        action: "approve_network_context_send", scope_id: workspace.scope_id, recipient_uaid: chosen.uaid, envelope: packet,
      }, proof).catch((failure: unknown) => {
        const code = failure instanceof Error && "code" in failure ? failure.code : null;
        if (code === "approval_gate_required") {
          throw new DraftError("Enter your current approval credentials and try again.");
        }
        if (code === "native_context_assistance_context_busy" || code === "native_context_assistance_busy") {
          throw new DraftError("Guard is busy. Your draft is still here. Review the recipient and retry approval in a moment.");
        }
        if ((failure instanceof Error && failure.name === "GuardOperationTimeoutError") || code === "native_approval_gate_unavailable") {
          onOutboxChange?.();
          throw new DraftError("Guard couldn’t confirm approval in time. Check pending sends before you retry.");
        }
        throw new DraftError("Guard couldn’t confirm approval. Check the approval gate and try again.");
      });
      if (!stillReviewed() || currentEpoch.current !== epoch) {
        // The approval can outlive this form. Refresh without starting delivery.
        onOutboxChange?.();
        if (composer.current) setError("Access changed during approval. Check pending sends before retrying.");
        return;
      }
      const status = approved.status as { message_id?: unknown } | undefined;
      if (!matchesNetwork(approved.binding, networkId) || approved.binding.recipient_key_id !== recipientKeyId ||
          status?.message_id !== packet.message_id) {
        onOutboxChange?.();
        throw new DraftError("Guard couldn’t match the approval to this draft. Check pending sends before retrying.");
      }
      exact = approved.binding;
      if (work && Date.parse(String(packet.expires_at)) <= Date.now()) {
        finish(exact);
        resetSend();
        setReview(null);
        onOutboxChange?.();
        throw new DraftError("This request expired during approval. Review the deadline before sending again.");
      }
      const delivery = { binding: exact, recipient_uaid: chosen.uaid, message_id: packet.message_id };
      setReceipt(delivery);
      setReview(null);
      await deliver(delivery, true);
    } catch (failure) {
      showSendError(failure, exact);
    } finally {
      setBusy(false);
    }
  }

  async function checkDelivery(delivery: Delivery, clearDraft: boolean) {
    setCanceled(false);
    setBusy(true);
    setError(null);
    try {
      await deliver(delivery, clearDraft);
    } catch (failure) {
      showSendError(failure, delivery.binding);
    } finally {
      setBusy(false);
    }
  }

  async function cancelSend(approved: AgentNetworkContextApproval) {
    const digest = approved.effect_digest;
    setBusy(true);
    setCanceled(false);
    setError(null);
    try {
      if (!/^[a-f0-9]{64}$/.test(digest)) throw new Error();
      const response = await fetchWithGuardAuth(`/v1/agent-network/hooks/effect/${digest}/cancel`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
      });
      const result = response.ok && await response.json();
      if (result?.state !== "canceled" || result.effect_digest !== digest) throw new Error();
      finish(approved);
      if (binding) resetSend();
      setCanceled(true);
    } catch {
      setError("Guard couldn’t confirm cancellation. Delivery may have started. A delivered copy can’t be recalled.");
    } finally {
      setBusy(false);
      onOutboxChange?.();
    }
  }

  const validSends = pendingSends.filter(send => matchesNetwork(send?.binding, networkId) &&
    typeof send.message_id === "string" && send.message_id.trim() &&
    typeof send.recipient_uaid === "string" && send.recipient_uaid.trim());
  const incomplete = validSends.length !== pendingSends.length;
  const recoverable = validSends.filter(send => !finished.has(send.binding.effect_digest));
  const pending = recoverable.find(send => send.binding.effect_digest === binding?.effect_digest &&
    send.message_id === receipt?.message_id && send.recipient_uaid === receipt.recipient_uaid);
  const unavailable = binding && !envelope && !pending && (state === null || state === "accepted");
  if (importing) return <p role="status">Checking the approved note…</p>;
  if (recipients.length === 0 && !text && !importFailed && !binding && recoverable.length === 0 && !incomplete && !error && !canceled) return null;
  function cancelButton(send?: AgentNetworkPendingContextSend) {
    return send?.can_cancel === true && send.state === "approved" &&
      <ActionButton variant="quiet" disabled={busy || confirm || (!binding && !!envelope)}
        onClick={() => void cancelSend(send.binding)}>Cancel send</ActionButton>;
  }
  let message = binding ? "Waiting for send confirmation" : null;
  let returnLabel = work ? "Start another request" : "Write another note";
  if (!envelope && recipients.length && (text || work)) returnLabel = "Back to draft";
  else if (!envelope && recoverable.length > 0) returnLabel = "Back to pending sends";
  else if (!recipients.length) returnLabel = "Dismiss delivery details";
  if (state) message = deliveryLabels[state];
  if (unavailable) message = "This send is no longer pending. Delivery couldn’t be confirmed.";
  let sendLabel = "Approve and send";
  if (busy) sendLabel = "Sending…";
  else if (envelope) sendLabel = "Retry approval";
  let heading = "Share a context note";
  if (receipt) heading = "Delivery details";
  else if (work) heading = "Request work";
  else if (question) heading = "Ask your agent";
  const checking = question && /^Connection check [0-9]{8}$/.test(text);
  const sendDescription = question === "owner" ? "this question for an automatic reply" : checking ? "this connection check" : question ? "this question and request one reply" : "this note";
  if (question === "owner" && !busy && !envelope) sendLabel = "Send to my agent for a reply";
  return <div ref={composer} className="mt-5 space-y-3 rounded-xl border border-slate-200 p-4">
    <h3 ref={title} tabIndex={-1} className="font-medium text-brand-dark">{heading}</h3>
    {importFailed && <div className="space-y-2">
      <p role="alert">Guard couldn’t verify the approved note. Check the project and its permissions in Agents.</p>
      {fromApp && !binding && !busy && !confirm && !text && !work && !envelope &&
        <ActionButton variant="quiet" onClick={() => { setImportFailed(false); setImporting(fromApp); }}>Check note again</ActionButton>}
    </div>}
    {!binding && !recipients.length && text &&
      <LocalClusterNoteDraft brokerOnly={fromAnswer.current} key={fromApp?.suggestion.proposalId} text={text} discard={() => setText("")} />}
    {incomplete && <p role="alert">Guard couldn’t match some pending sends to this Cluster. Refresh to check again.</p>}
    {!binding && recoverable.length > 0 && <ul aria-label="Pending context sends" className="space-y-2">
      {recoverable.map((send) => <li key={send.message_id} className="flex flex-wrap items-center gap-2 text-sm">
        <span className="break-all">{send.recipient_uaid}</span>
        <Badge tone="info">{pendingLabel(send)}</Badge>
        <DeliveryDeadline value={send.expires_at} />
        <ActionButton variant="quiet" disabled={busy || confirm || envelope !== null} onClick={() => {
          setReceipt(send);
          setExpiresAt(send.expires_at ?? "");
          setState(send.state === "accepted" ? "accepted" : null);
          void checkDelivery(send, false);
        }}>{send.state === "accepted" ? "Check delivery" : "Resume delivery"}</ActionButton>
        {cancelButton(send)}
      </li>)}
    </ul>}
    {!binding && recipients.length > 0 && <fieldset disabled={busy || confirm || envelope !== null} className="grid min-w-0 grid-cols-1 gap-3 sm:grid-cols-2 [&_select]:min-w-0 [&_select]:w-full [&_textarea]:min-w-0">
      <label className="grid min-w-0 gap-1 text-sm font-medium text-brand-dark" htmlFor={`${id}-recipient`}>
        Recipient
        <select id={`${id}-recipient`} aria-describedby={`${id}-privacy`} value={recipientKeyId} onChange={(event) => {
          setRecipient(recipients.find(r => r.key_id === event.target.value));
          setQuestion(false);
          setSender(undefined);
          setError(null);
        }}
          className="min-h-11 rounded-lg border border-slate-300 bg-white px-3 text-sm">
          <option value="">Choose a verified recipient</option>
          {recipients.map((recipient) => <option key={recipient.key_id} value={recipient.key_id}>{recipient.uaid}</option>)}
        </select>
      </label>
      {workspaces.length === 0 ? <div id={`${id}-project`} tabIndex={-1} className="min-w-0 text-sm">
        <p>Choose a project for sending. No files will be shared.</p>
        {setupProject?.(setProject)}
      </div> : <label className="grid min-w-0 gap-1 text-sm font-medium text-brand-dark" htmlFor={`${id}-project`}>
        CIGAR project
        <select id={`${id}-project`} value={workspace?.scope_id ?? ""} onChange={(event) => {
          setProject(workspaces.find(scope => scope.scope_id === event.target.value));
          setError(null);
        }}
          className="min-h-11 rounded-lg border border-slate-300 bg-white px-3 text-sm">
          <option value="">Choose a project</option>
          {workspaces.map((scope) => <option key={scope.scope_id} value={scope.scope_id}>{scope.workspace}</option>)}
        </select>
      </label>}
      <div className="flex min-w-0 flex-wrap items-end gap-2 text-sm sm:col-span-2">
        {profiles && profiles.profiles.length > 0 && <label className="grid min-w-0 flex-auto basis-48 gap-1 font-medium">
          Work name
          <select className="min-h-11 min-w-0 rounded-lg border border-slate-300 bg-white px-3"
            value={sender?.profile_id ?? ""} disabled={loadingNames} onChange={event => {
              const choice = profiles.profiles.find(p => p.id === event.target.value);
              setSender(choice && { scope: profiles.scope, profile_id: choice.id, name: choice.name });
              setError(null);
            }}>
            <option value="">Device only</option>
            {profiles.profiles.map(p => <option key={p.id} value={p.id}>{label(p)}</option>)}
          </select>
        </label>}
        <ActionButton variant="quiet" disabled={loadingNames} onClick={() => void loadNames()}>
          {loadingNames ? "Checking names…" : profiles ? "Refresh names" : "Include a work name"}
        </ActionButton>
        {sender && <p role="status" className="w-full min-w-0 [overflow-wrap:anywhere]">
          {label({ id: sender.profile_id, name: sender.name }) !== sender.name &&
            <span className="block">Selected profile · <bdi>{sender.profile_id}</bdi></span>}
          This message will show <bdi className="font-medium">{sender.name}</bdi> even if you rename the profile later.
          Only share your name with members using an updated alpha.
        </p>}
      </div>
      <p id={`${id}-privacy`} className="text-sm text-slate-600 sm:col-span-2">
        {chosen ? <>Sending to <bdi className="break-all font-medium">{chosen.uaid}</bdi>. </> : "Guard sends to the selected recipient. "}
        Other members have the group keys and could read a copy. For privacy, use a Cluster with just the two of you.
      </p>
      {(epoch != null || work) && <label className="grid gap-1 text-sm font-medium text-brand-dark sm:col-span-2">Send
        <select className="min-h-11 rounded-lg border border-slate-300 bg-white px-3" value={work?.mode ?? "note"}
          onChange={e => {
            setError(null);
            const mode = e.target.value;
            setQuestion(false);
            setWork(mode === "plan" || mode === "run" ? { ...(work ?? initialWork), mode } : null);
          }}>
          <option value="note">Context note</option><option value="plan">Request a plan</option><option value="run">Request a run</option>
        </select>
      </label>}
      {work ? <WorkFields draft={work} onChange={change => setWork(previous => previous && { ...previous, ...change })} />
      : <label className="grid gap-1 text-sm font-medium text-brand-dark sm:col-span-2" htmlFor={`${id}-note`}>
        {question ? "Question" : "Context"}
        <textarea id={`${id}-note`} value={text} rows={5} maxLength={noteByteLimit} aria-invalid={!fits}
          aria-describedby={`${id}-privacy ${id}-limit`} onChange={(event) => {
            if (question === "owner") setQuestion(true);
            setText(event.target.value);
          }}
          className="resize-y rounded-lg border border-slate-300 bg-white p-3 text-sm" />
        <span id={`${id}-limit`} className="text-xs font-normal text-slate-600">
          {fits ? `Expires in 24 hours · ${size.toLocaleString()} of 32,768 bytes` : "This note is too large after encoding. Shorten it or split it into notes."}
        </span>
      </label>}
      {!work && <label className="text-sm sm:col-span-2">
        <input type="checkbox" checked={!!question} onChange={event => setQuestion(event.target.checked)} /> Ask for a reply
        {checking && <span className="block">The scheduled agent can return this number on its next check.</span>}
      </label>}
      {question && !work && !checking && <div className="text-sm sm:col-span-2">
        {chosen && text.trim() && !fromApp && !fromAnswer.current && <label className="block">
          <input type="checkbox" checked={question === "owner"}
            onChange={event => setQuestion(event.target.checked ? "owner" : true)} /> Let my linked agent answer automatically
        </label>}
        <p>{question === "owner"
          ? "Only send a question you wrote and trust. Your provider can read it and the agent may use its connected tools. Requires automatic replies enabled when joining and a scheduled inbox check."
          : "A person will need to review this question before replying."}</p>
      </div>}
      {!work && !text && <div className="sm:col-span-2">
        <ActionButton variant="quiet" onClick={() => {
          setError(null);
          document.getElementById(id + "-note")?.focus();
          // Draw 27 bits and reject values outside the eight-digit range.
          let number: number;
          do {
            number = crypto.getRandomValues(new Uint32Array(1))[0] >>> 5;
          } while (number >= 100_000_000);
          setText("Connection check " + String(number).padStart(8, "0"));
          setQuestion(true);
        }}>Draft a connection check</ActionButton>
        <p className="mt-1 text-sm text-slate-600">Send a random number and check that the same number comes back.</p>
      </div>}
    </fieldset>}
    {canceled && <p role="status">Send canceled before delivery started.</p>}
    {error && !unavailable && <p role="alert" className="text-sm text-amber-800">{error}</p>}
    {message && <div role="status" aria-atomic="true">
      <p className="mb-2 break-all text-sm">To <bdi>{receipt?.recipient_uaid}</bdi></p>
      <Badge tone={state === "peer_verified" ? "success" : "info"}>{message}</Badge>
      {!unavailable && state && state !== "expired" && <>
        <ol aria-label="Delivery progress" className="my-3 flex items-start gap-2 text-xs font-medium text-slate-700">
          {["Encrypted", "Relayed", "Received on device"].map((label, index) => {
            const confirmed = index < 2 || state === "peer_verified";
            return <li key={label} className="min-w-0 flex-1 [overflow-wrap:anywhere]">
              <span aria-hidden className={`mb-1 block h-1 rounded-full motion-safe:transition-colors ${confirmed ? "bg-emerald-600" : "border border-dashed border-slate-500"}`} />
              {label}<span className="sr-only">{confirmed ? " confirmed" : " unverified"}</span>
            </li>;
          })}
        </ol>
        <p className="text-sm text-slate-700">
          {state === "peer_verified" && "The receiving device signed a receipt for this message. It may still be unread."}
          {state === "accepted" && "Waiting for the receiving device to confirm delivery. You can leave this screen and check again later."}
          {state === "acknowledged" && "Guard could not verify a receipt from the receiving device."}
          {state !== "accepted" && " Guard cannot tell whether the app opened this message."}
          {" "}Saving context and running work require separate approval.
        </p>
      </>}
      {!unavailable && (state === null || state === "accepted") && <DeliveryDeadline value={expiresAt} />}
    </div>}
    <div className="flex flex-wrap items-center gap-3">
      {!binding && rekeyRequired && !envelope && <p role="status">Update Cluster keys before preparing another send.</p>}
      {!binding && recipients.length > 0 && <ActionButton disabled={busy || loadingNames || !canPrepare} onClick={() => {
        if (gate?.enabled) setReview({ epoch });
        else void send();
      }}>{sendLabel}</ActionButton>}
      {!binding && envelope &&
        <ActionButton variant="quiet" disabled={busy || confirm} onClick={() => {
          resetSend(); setError(null);
        }}>Start over</ActionButton>}
      {receipt && !unavailable && (state === null || state === "accepted") &&
        <ActionButton variant="quiet" disabled={busy} onClick={() => void checkDelivery(receipt, envelope !== null)}>
          {state === "accepted" ? "Check delivery" : "Resume delivery"}
        </ActionButton>}
      {binding && state === null && cancelButton(pending)}
      {binding && (state !== null || !envelope) &&
        <ActionButton variant="quiet" disabled={busy} onClick={() => {
          if (envelope) { setText(""); setWork(null); setSender(undefined); setQuestion(false); }
          resetSend(); setError(null);
        }}>{returnLabel}</ActionButton>}
    </div>
    <SettingsSaveProofModal open={confirm} mode="verify-save" gate={gate} title="Approve encrypted context"
      detail={`Send ${work ? "a " + work.mode + " request for up to " + work.budget + " seconds within " + work.minutes + " minutes" : sendDescription}${sender ? " as " + sender.name : ""} to ${chosen?.uaid ?? "the selected recipient"} from ${workspace?.workspace ?? "the selected project"}.`}
      confirmLabel="Approve and send" error={error} pending={busy} onCancel={() => { if (!busy) setReview(null); }}
      onConfirm={(proof) => { void send(proof); }} />
  </div>;
}
