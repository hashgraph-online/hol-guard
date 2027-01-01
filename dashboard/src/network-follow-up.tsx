import { useState, type FormEvent } from "react";
import { ActionButton } from "./approval-center-primitives";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { cigarSetupReason, isCigarProofError } from "./context-assistance/one-click";
import { requestContextWorkspace, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import type { useThreadDraft } from "./network-thread-draft";
import { name, type Thread } from "./network-thread-transcript";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

/** The agents that took part, when Guard can start every one in the project it used before. */
export function sameTeam(thread: Thread | null | undefined, projects: ContextWorkspaceScope[], sessions: Map<string, string>) {
  if (!thread || (thread.next && !thread.ended) || thread.inbox_names) return;
  const team = thread.participants.map((app, i) => projects.find(p => p.app === app &&
    (thread.follow_up_scopes ? p.scope_id === thread.follow_up_scopes[i] : p.workspace === thread.folders?.[i])));
  return team.length && team.every(p => p && sessions.get(p.scope_id) === "start:" + p.app) ? team as ContextWorkspaceScope[] : undefined;
}

/** One box under the answer. The same agents reply again and can see what was said. */
export function FollowUp({ thread, team, network, device, draft, full, busy, setBusy, onSent, refresh, choose }: {
  thread: Thread;
  team: ContextWorkspaceScope[];
  network: string;
  device: string;
  draft: ReturnType<typeof useThreadDraft>;
  full: boolean;
  busy: boolean;
  setBusy: (busy: boolean) => void;
  onSent: (thread: Thread) => void;
  refresh: () => void;
  choose: () => void;
}) {
  const [fresh, setFresh] = useState(false);
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig>();
  const [proofError, setProofError] = useState<string | null>(null);
  const [error, setError] = useState("");
  const names = new Intl.ListFormat("en").format(team.map(p => name(p.app)));
  const { message } = draft;
  // Guard carries answered questions forward. One that stopped early is asked again.
  const carriable = !!thread.follow_up_scopes && !thread.received_attachment && (!thread.next || !!thread.earlier?.length);
  const carries = carriable && !fresh;
  const fallback = carries ? "Ask a follow-up" : "Ask something new";
  const legend = thread.next ? "Ask again" : fallback;
  const shown = thread.next && thread.earlier?.length ? "your earlier questions and answers" : "this conversation";
  const tooLong = new TextEncoder().encode(message).length > 4096;
  const ready = !!message.trim() && !tooLong && !full && !busy;

  async function send(proof?: SettingsSaveProofCredentials) {
    if (!ready) return;
    setBusy(true);
    setError("");
    setProofError(null);
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (config?.enabled) return setGate(config);
      }
      const revision = await draft.flush(message).catch(() => null);
      if (revision === null) {
        setGate(undefined);
        return setError("Guard couldn’t save your question, so nothing was sent. Copy it and reopen the Cluster.");
      }
      const result = await draft.track(requestContextWorkspace("workspace-grant", {
        action: "start_cluster_thread", inboxes: null, continues: carries ? thread.thread_id : undefined,
        draft_revision: revision, network_id: network, device_ref: device, message, attachment: null,
        participants: team.map(p => ["start:" + p.app, p.scope_id]),
      }, proof));
      setGate(undefined);
      draft.sent();
      onSent(result.thread as Thread);
    } catch (cause) {
      if (proof && isCigarProofError(cause)) return setProofError(cigarSetupReason(cause, "That didn’t match. Try again."));
      setGate(undefined);
      const code = cause instanceof ContextAssistanceApiError ? cause.code : "";
      if (code.endsWith("context_resource_limit")) setError("Your agents are busy right now. Wait for one to finish, then try again.");
      else {
        refresh();
        setError(code.endsWith("context_stale") ? "This conversation changed somewhere else. Check it, then send again."
          : "Guard couldn’t confirm your question was sent. Check the conversation before sending again.");
      }
    } finally {
      setBusy(false);
    }
  }

  return <>
  <form aria-label={carries ? "Ask a follow-up" : "Ask something new"} className="space-y-3 border-t border-brand-dark/10 pt-5"
    onSubmit={(event: FormEvent) => { event.preventDefault(); void send(); }}
    onKeyDown={event => { if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) event.currentTarget.requestSubmit(); }}>
    <fieldset disabled={busy || !!gate} className="min-w-0 space-y-3">
      <legend className="mb-2 font-semibold">{legend}</legend>
      {draft.field}
      {tooLong && <p role="alert">That’s too long to send at once. Shorten it a little.</p>}
      {error && <p role="alert">{error}</p>}
      {full && <p role="status">Too many agents are working right now. Wait for one to finish.</p>}
      <p className="text-sm text-slate-600">{names} will answer. {team.length > 1 ? "They" : "It"} {carries ? "can" : "won’t"} see {shown}.</p>
      {!draft.recovering && <div className="flex flex-wrap items-center gap-2">
        <ActionButton type="submit" disabled={!ready}>{busy ? "Sending…" : "Send"}</ActionButton>
        {!message && thread.next && <ActionButton variant="outline" onClick={() => draft.change(thread.message)}>Use the same question</ActionButton>}
        {carriable && <ActionButton variant="quiet" onClick={() => setFresh(!fresh)}>{fresh ? "Keep this conversation going" : "Start something new"}</ActionButton>}
        <ActionButton variant="quiet" onClick={choose}>Choose who answers</ActionButton>
      </div>}
    </fieldset>
  </form>
  {/* The dialog has its own form, so it stays outside this one. */}
  {gate && <SettingsSaveProofModal open mode="verify-save" gate={gate} title="Send your question" preview={message}
      detail={names + (carries ? ` will see ${shown} and your new question.` : " will see your new question.")}
      confirmLabel="Send" pending={busy} error={proofError}
      onCancel={() => { setGate(undefined); setProofError(null); }} onConfirm={proof => void send(proof)} />}
  </>;
}
