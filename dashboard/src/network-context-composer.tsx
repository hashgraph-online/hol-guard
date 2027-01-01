import { useId, useImperativeHandle, useLayoutEffect, useRef, useState, type ReactNode, type Ref } from "react";
import { recipientLabels } from "./network-choice-labels";
import { DeliveryCard, deliveryLabels, matchingReply, PendingSends } from "./network-delivery-status";
import { ActionButton } from "./approval-center-primitives";
import { requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { AgentNetworkContextApprovalStaleError, cancelAgentNetworkContextSend, prepareAgentNetworkContext, submitAgentNetworkHookEffect, type AgentNetworkContextApproval, type AgentNetworkContextProposal, type AgentNetworkContextRecipient, type AgentNetworkPendingContextSend } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";
import { initialWork, validWork, workDocument, WorkFields } from "./network-work-draft";
import { matchesNetwork, sameProject, noteSize } from "./network-note-draft";
import { QuestionFields, disclosureFor, describeSend, followUp, type QuotedReply } from "./network-owner-questions";
import { useExpired } from "./network-transfer";
import { LocalClusterNoteDraft, SenderFields, useNoteSender, useSendingProject } from "./network-local-note-draft";
import { useNetworkDraft } from "./use-network-draft";
import type { ApprovedSuggestion } from "./context-assistance/notes-panel";
import { approvedNoteText } from "./context-assistance/proposals-api";

type DeliveryState = import("./guard-api").AgentNetworkDeliveryState;
type Delivery = Pick<AgentNetworkPendingContextSend, "binding" | "recipient_uaid" | "message_id">;
class DraftError extends Error {}
export type BeginReply = (target: AgentNetworkContextRecipient, quote?: QuotedReply) => boolean;

export function NetworkContextComposer({ ask, projectsLoading = false, unavailableStatus, answer, request, draftRef, replyRef, fromApp, networkId, epoch, rekeyRequired, recipients, proposals = [], pendingSends = [], workspaces, setupProject, gate, onOutboxChange }: {
  answer?: string;
  ask?: AgentNetworkContextRecipient;
  projectsLoading?: boolean;
  unavailableStatus?: boolean;
  request?: string;
  fromApp?: { scope: ContextWorkspaceScope; suggestion: ApprovedSuggestion };
  setupProject?: (choose: (scope: ContextWorkspaceScope) => void) => ReactNode;
  draftRef?: Ref<"busy" | "draft" | "empty">;
  replyRef?: Ref<BeginReply>;
  epoch?: number | null;
  rekeyRequired?: boolean;
  networkId: string;
  recipients: AgentNetworkContextRecipient[];
  proposals?: AgentNetworkContextProposal[];
  pendingSends?: AgentNetworkPendingContextSend[];
  workspaces: ContextWorkspaceScope[];
  gate: GuardApprovalGatePublicConfig | null;
  onOutboxChange?: () => void;
}) {
  const id = useId();
  // The panel is remounted on Cluster, account or workspace changes. A late
  // reply from the old draft must never start another request.
  const composer = useRef<HTMLDivElement>(null);
  const [recipient, setRecipient] = useState<AgentNetworkContextRecipient | undefined>(ask);
  const [text, setText] = useState(answer ?? request ?? "");
  const [quote, setQuote] = useState<QuotedReply>();
  const expired = useExpired(Date.parse(quote?.expires ?? ""));
  const [project, setProject] = useSendingProject(!!ask, text, projectsLoading, workspaces);
  const [question, setQuestion] = useState<boolean | "owner">(!!ask || (!!request && !answer));
  const outgoing = followUp(text, quote, question === "owner") ?? "";
  const [work, setWork] = useState<typeof initialWork | null>(null);
  const [envelope, setEnvelope] = useState<Record<string, unknown> | null>(null);
  const [expiresAt, setExpiresAt] = useState("");
  const [receipt, setReceipt] = useState<Delivery>();
  const binding = receipt?.binding;
  const [finished, setFinished] = useState<ReadonlySet<string>>(() => new Set());
  const [canceled, setCanceled] = useState(false);
  const [state, setState] = useState<DeliveryState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const names = useNoteSender(setError);
  const { sender, setSender, loadingNames } = names;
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
  const hasDraft = !!quote || !!text || (!!work && !(envelope && state));
  useNetworkDraft(busy || hasDraft);
  useImperativeHandle(draftRef, (): "busy" | "draft" | "empty" => busy || confirm ? "busy" : hasDraft ? "draft" : "empty");
  const title = useRef<HTMLHeadingElement>(null);
  const draftSource = request ? "request" : null;
  const transfer = useRef(answer ? "answer" : draftSource);
  const focusPending = useRef(!!transfer.current);
  useLayoutEffect(() => {
    if (!text) {
      transfer.current = null;
      focusPending.current = false;
    } else if (focusPending.current && recipients.length && title.current) {
      title.current.focus();
      focusPending.current = false;
    }
  }, [text, recipients.length]);
  useLayoutEffect(() => {
    if (ask) document.getElementById(id + "-note")?.focus();
  }, [ask, id]);
  const previousReceipt = useRef(receipt);
  useLayoutEffect(() => {
    // A pending send replaces its trigger. Keep the keyboard near the result
    // unless the user has moved to another control while waiting.
    if ((receipt || previousReceipt.current) && document.activeElement === document.body) {
      title.current?.focus();
    }
    previousReceipt.current = receipt;
  }, [receipt, busy]);
  const recipientName = recipientLabels(recipients);
  const chosen = recipients.find(r => r.key_id === recipient?.key_id && r.uaid === recipient.uaid && r.local_label === recipient.local_label);
  const recipientKeyId = chosen?.key_id ?? "";
  const currentRecipient = useRef(chosen);
  useLayoutEffect(() => {
    currentRecipient.current = chosen;
    if (!chosen?.owner_questions && question === "owner" && !binding && !busy) {
      setQuestion(true);
      resetSend();
      setReview(null);
      setError("Automatic replies are no longer available. Review this draft before sending it for a person to answer.");
    }
    // Keep an unsubmitted draft addressed during a refresh outage. Once
    // approval was attempted, check pending sends before allowing a retry.
    if (!recipient || chosen || binding || busy || (unavailableStatus && !envelope)) return;
    setRecipient(undefined);
    setSender(undefined);
    resetSend();
    setReview(null);
    setError(recipients.length ? "Recipient changed. Choose who should receive your draft again." :
      "Guard couldn’t verify the recipient. Check pending sends and choose the recipient again.");
  }, [recipient, recipients.length, chosen, binding, busy, question, unavailableStatus, envelope]);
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
  useImperativeHandle(replyRef, () => (target, source) => {
    if (busy || importing || confirm || binding || envelope || text || work || quote || loadingNames) return false;
    if (source && (fromApp || !target.owner_questions || !source.text.trim())) return false;
    setQuote(source);
    const only = source && !project && !projectsLoading && workspaces.length === 1;
    if (only) setProject(workspaces[0]);
    setRecipient(target);
    setQuestion(!!source);
    setSender(undefined);
    setError(null);
    setCanceled(false);
    document.getElementById(id + (workspace || only ? "-note" : "-project"))?.focus();
    return true;
  });
  const { size, fits } = noteSize(outgoing, sender);
  const quoteValid = !quote || (!expired && epoch === quote.epoch && chosen?.owner_questions === true &&
    recipients.some(r => r.key_id === quote.sender) &&
    proposals.some(p => p.verified_source?.ciphertext_digest === quote.digest && p.verified_source.network_id === networkId &&
      p.verified_source.sender_key_id === quote.sender && p.package.disclosure_class === "answer-v1" &&
      p.package.expires_at === quote.expires && (p.state === "admitted" || (p.contains_local_evidence && p.state === "quarantined"))));
  const validQuote = useRef(quoteValid);
  useLayoutEffect(() => {
    validQuote.current = quoteValid;
    if (!quoteValid && !binding && !busy) { setReview(null); resetSend(); setQuestion(true); }
  }, [quoteValid, binding, busy]);
  const canAsk = chosen?.owner_questions === true && !fromApp && transfer.current !== "answer" &&
    (!quote || (!!quote.selected && !!outgoing));
  const canPrepare = quoteValid && (question !== "owner" || canAsk) && chosen && workspace && (!rekeyRequired || envelope) && (work ? validWork(work, epoch) : text.trim().length > 0 && fits);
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
    if (result === "rate_limited") throw new DraftError("Too many requests. Wait a minute, then try again. Guard checks for a receipt before retrying the same message.");
    if (result && "unavailableVersion" in result) throw new DraftError(`Online Clusters aren’t available for Guard ${result.unavailableVersion} right now. Check delivery before the deadline shown. If the message expires, review it again before sending.`);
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
      setQuote(undefined);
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
    if (!canPrepare || !chosen || !workspace || (quote && Date.parse(quote.expires) <= Date.now())) return;
    const stillReviewed = () => composer.current && sameProject(workspace, currentProject.current)
      && validQuote.current && (!quote || Date.parse(quote.expires) > Date.now())
      && currentRecipient.current?.uaid === chosen.uaid && currentRecipient.current.key_id === recipientKeyId
      && currentRecipient.current.local_label === chosen.local_label
      && (question !== "owner" || currentRecipient.current.owner_questions === true);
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
          disclosure: disclosureFor(question),
          packageId: crypto.randomUUID(),
          expiresAt: quote?.expires ?? new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(), text: outgoing,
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
      if (matchingReply(delivery, proposals)) {
        onOutboxChange?.();
        if (failure instanceof AgentNetworkContextApprovalStaleError) {
          finish(delivery.binding);
          resetSend();
          setError("Guard can no longer check this delivery. Your reply is still available.");
          return;
        }
        setError("Guard couldn’t verify the device receipt. Wait a minute and check again. Your reply is still available.");
      } else {
        showSendError(failure, delivery.binding);
      }
    } finally {
      setBusy(false);
    }
  }

  async function cancelSend(approved: AgentNetworkContextApproval) {
    setBusy(true);
    setCanceled(false);
    setError(null);
    try {
      await cancelAgentNetworkContextSend(approved.effect_digest);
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
  const answered: { send: AgentNetworkPendingContextSend; reply: AgentNetworkContextProposal }[] = [];
  const recoverable: AgentNetworkPendingContextSend[] = [];
  for (const send of validSends) {
    if (finished.has(send.binding.effect_digest)) continue;
    const reply = matchingReply(send, proposals);
    if (!reply) recoverable.push(send);
    // Accepted sends only look up receipts. Never retry a submission for an answered question.
    else if (send.state === "accepted") answered.push({ send, reply });
  }
  const response = receipt && matchingReply(receipt, proposals);
  const pending = recoverable.find(send => send.binding.effect_digest === binding?.effect_digest &&
    send.message_id === receipt?.message_id && send.recipient_uaid === receipt.recipient_uaid);
  const unavailable = binding && !response && !envelope && !pending && (state === null || state === "accepted");
  if (importing) return <p role="status">Checking the approved note…</p>;
  if (recipients.length === 0 && !hasDraft && !importFailed && !binding && !recoverable.length && !answered.length && !incomplete && !error && !canceled) return null;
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
  if (question === "owner" && !busy && !envelope) sendLabel = "Send to my agent for a reply";
  return <div ref={composer} className="mt-5 space-y-3 rounded-xl border border-slate-200 p-4">
    <h3 ref={title} tabIndex={-1} className="font-medium text-brand-dark">{heading}</h3>
    {importFailed && <div className="space-y-2">
      <p role="alert">Guard couldn’t verify the approved note. Check the project and its permissions in Agents.</p>
      {fromApp && !binding && !busy && !confirm && !text && !work && !envelope &&
        <ActionButton variant="quiet" onClick={() => { setImportFailed(false); setImporting(fromApp); }}>Check note again</ActionButton>}
    </div>}
    {!binding && !recipients.length && quote && <ActionButton disabled={busy} onClick={() => setQuote(undefined)}>Remove unavailable reply</ActionButton>}
    {!binding && !recipients.length && text && !quote &&
      <LocalClusterNoteDraft brokerOnly={!!transfer.current} key={fromApp?.suggestion.proposalId} text={text} discard={() => setText("")} />}
    {incomplete && <p role="alert">Guard couldn’t match some pending sends to this Cluster. Refresh to check again.</p>}
    {!binding && <PendingSends sends={recoverable} answered={answered} recipientName={recipientName} cancelButton={cancelButton}
      disabled={busy || confirm || envelope !== null} check={send => {
        setReceipt(send);
        setExpiresAt(send.expires_at ?? "");
        setState(send.state === "accepted" ? "accepted" : null);
        void checkDelivery(send, false);
      }} />}
    {!binding && recipients.length > 0 && <fieldset disabled={busy || confirm || envelope !== null} className="grid min-w-0 grid-cols-1 gap-3 sm:grid-cols-2 [&_select]:min-w-0 [&_select]:w-full [&_textarea]:min-w-0">
      <label className="grid min-w-0 gap-1 text-sm font-medium text-brand-dark" htmlFor={`${id}-recipient`}>
        Recipient
        <select id={`${id}-recipient`} aria-describedby={`${id}-privacy`} value={recipientKeyId} onChange={(event) => {
          setQuote(undefined);
          setRecipient(recipients.find(r => r.key_id === event.target.value));
          setQuestion(!!question);
          setSender(undefined);
          setError(null);
        }}
          className="min-h-11 rounded-lg border border-slate-300 bg-white px-3 text-sm">
          <option value="">Choose a verified recipient</option>
          {recipients.map((recipient) => <option key={recipient.key_id} value={recipient.key_id}>{recipientName(recipient.key_id, recipient.uaid)}</option>)}
        </select>
      </label>
      {workspaces.length === 0 ? <div id={`${id}-project`} tabIndex={-1} className="min-w-0 text-sm">
        <p>Choose a project for sending. No files will be shared.</p>
        {setupProject?.(setProject)}
      </div> : <label className="grid min-w-0 gap-1 text-sm font-medium text-brand-dark" htmlFor={`${id}-project`}>
        Send from
        <select id={`${id}-project`} value={workspace?.scope_id ?? ""} onChange={(event) => {
          setProject(workspaces.find(scope => scope.scope_id === event.target.value));
          setError(null);
        }}
          className="min-h-11 rounded-lg border border-slate-300 bg-white px-3 text-sm">
          <option value="">Choose a project</option>
          {workspaces.map((scope) => <option key={scope.scope_id} value={scope.scope_id}>{scope.workspace}</option>)}
        </select>
      </label>}
      <SenderFields {...names} clearError={() => setError(null)} />
      <p id={`${id}-privacy`} className="text-sm text-slate-600 sm:col-span-2">
        {chosen?.confirmation && <strong className="block">If this agent hasn’t finished joining, it can’t read your message yet.</strong>}
        {chosen ? <>Sending to <bdi className="break-all font-medium">{recipientName(chosen.key_id, chosen.uaid)}</bdi>. </> : "Guard sends to the selected recipient. "}
        {!work && "No project files are attached. "}Other members have the group keys and could read a copy. For privacy, use a Cluster with just the two of you.
      </p>
      {chosen?.local_label && <details className="break-all text-sm sm:col-span-2">
        <summary>Connection details</summary>Connection address · <bdi>{chosen.uaid}</bdi>
      </details>}
      {!quote && (epoch != null || work) && <label className="grid gap-1 text-sm font-medium text-brand-dark sm:col-span-2">Send
        <select className="min-h-11 rounded-lg border border-slate-300 bg-white px-3" value={work?.mode ?? "note"}
          onChange={e => {
            setError(null);
            const mode = e.target.value;
            setQuestion(!!question);
            setWork(mode === "plan" || mode === "run" ? { ...(work ?? initialWork), mode } : null);
          }}>
          <option value="note">Context note</option><option value="plan">Request a plan</option><option value="run">Request a run</option>
        </select>
      </label>}
      {work ? <WorkFields draft={work} onChange={change => setWork(previous => previous && { ...previous, ...change })} />
      : <QuestionFields {...{ id, text, setText, question, setQuestion, fits, size, canAsk, quote, quoteValid }}
          changeQuote={next => { setQuote(next); setQuestion(true); }} clearError={() => setError(null)} />}
    </fieldset>}
    {canceled && <p role="status">Send canceled before delivery started.</p>}
    {error && !unavailable && (!response || state === "accepted") &&
      <p role="alert" className="text-sm text-amber-800">{error}</p>}
    {message && receipt && <DeliveryCard message={message} receipt={receipt} state={state} expiresAt={expiresAt}
      unavailable={!!unavailable} reply={response} name={recipientName(receipt.binding.recipient_key_id, receipt.recipient_uaid)} />}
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
      {receipt && !unavailable && ((state === null && !response) || state === "accepted") &&
        <ActionButton variant="quiet" disabled={busy} onClick={() => void checkDelivery(receipt, envelope !== null)}>
          {state === "accepted" ? "Check delivery" : "Resume delivery"}
        </ActionButton>}
      {binding && state === null && cancelButton(pending)}
      {binding && (response || state !== null || !envelope) &&
        <ActionButton variant="quiet" disabled={busy} onClick={() => {
          if (envelope) { setQuote(undefined); setText(""); setWork(null); setSender(undefined); setQuestion(false); }
          resetSend(); setError(null);
        }}>{returnLabel}</ActionButton>}
    </div>
    <SettingsSaveProofModal open={confirm} mode="verify-save" gate={gate} title="Approve encrypted context"
      preview={!work && question ? outgoing : undefined}
      detail={`Send ${work ? "a " + work.mode + " request for up to " + work.budget + " seconds within " + work.minutes + " minutes" : describeSend(question, outgoing)}${sender ? " as " + sender.name : ""} to ${chosen?.local_label ? chosen.local_label + " · " : ""}${chosen?.uaid ?? "the selected recipient"} from ${workspace?.workspace ?? "the selected project"}.`}
      confirmLabel="Approve and send" error={error} pending={busy} onCancel={() => { if (!busy) setReview(null); }}
      onConfirm={(proof) => { void send(proof); }} />
  </div>;
}
