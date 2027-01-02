import { useLayoutEffect, useRef, useState } from "react";
import { useThreadDraft } from "./network-thread-draft";
import { FollowUp, sameTeam } from "./network-follow-up";
import { useTeamInboxes } from "./network-thread-inboxes";
import { ReopenTeam, TeamFolder } from "./network-reopen-team";
import { DeliveryReview, ThreadRecipients, useConfirmedTeam, localAlternative, type Recipient } from "./network-thread-recipients";
import { ActionButton } from "./approval-center-primitives";
import { CloudConnector } from "./network-cloud-connector";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { requestContextWorkspace, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings, type AgentNetworkContextRecipient } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";
import { cloud, useConnectorTeam, useWaitingBots, useProjects } from "./network-thread-connections";
import { Transcript, type Thread, fitsSharedNote, name, replyNote, usesChat, useTranscript } from "./network-thread-transcript";
import { AppAskPanel } from "./network-app-ask";
import { useAppAsk, useAskingApps } from "./network-app-asking";
import { NotePreview, received, reviewedAttachment, useProjectBrief, type Attachment } from "./network-thread-attachment";

export default function OverviewConversation({
  network, device, apps, nativeSetup, epoch, paused,
  canStart, canStartOmp, rosterReady, rosterLoading, team, settings, shareAnswer, shareRequest, inboxes, connectApps,
}: {
  network: string; device: string; apps: string[];
  nativeSetup: boolean; paused?: boolean; canStart: boolean; canStartOmp?: boolean; rosterReady: boolean; rosterLoading: boolean;
  shareAnswer: (text: string) => void; shareRequest?: (text: string, target?: AgentNetworkContextRecipient) => void;
  inboxes?: AgentNetworkContextRecipient[]; epoch?: number | null; team?: Recipient[]; settings?: () => void; connectApps?: () => void;
}) {
  const ask = useAppAsk(network, device), asksOn = ask.asks?.state === "on" && !ask.asks.paused, asking = useAskingApps(network, device, apps, asksOn);
  const [trying, setTrying] = useState(false), linked = !!inboxes?.some(r => r.owner_questions && r.local_label);
  const hasApps = apps.length > 0 || linked;
  const [rosterKnown, setRosterKnown] = useState(!rosterLoading);
  if (!rosterLoading && !rosterKnown) setRosterKnown(true);
  const { projects: all, sessions: defaults, open, occupied, connection, failed, disabled, loaded, retry } = useProjects(nativeSetup || linked, canStart, hasApps, canStartOmp);
  const projects = all.filter((p) => apps.includes(p.app));
  const [choices, setChoices] = useState<Recipient[]>([]);
  const order = choices.map((p) => p.scope_id);
  const codex = choices.find((p) => p.app === "codex")?.scope_id;
  const [terminal, setTerminal] = useState<string>();
  useLayoutEffect(() => setTerminal(undefined), [codex]);
  const sessions = new Map(defaults);
  const available = codex && open.get(codex);
  const expired = !!terminal && terminal !== available;
  if (codex && terminal) sessions.set(codex, expired ? "" : terminal);
  const fresh = choices.filter((p) => sessions.get(p.scope_id) === `start:${p.app}`);
  const composer = useRef<HTMLTextAreaElement>(null);
  const [busy, setBusy] = useState(false);
  const { thread, setThread, readFailed, refresh } = useTranscript(network, busy || !hasApps, asksOn);
  const again = connection && !linked ? sameTeam(thread, projects, defaults) : undefined;
  const draft = useThreadDraft(network, device, composer, thread === undefined && hasApps || !!thread?.next && !thread.ended,
    again && "What would you like to know next?");
  const [choosing, setChoosing] = useState<string>();
  const { message } = draft;
  const [attachment, setAttachment] = useState<Attachment>();
  const [brief, setBrief] = useState("");
  const [writing, setWriting] = useState(false);
  const [briefGate, setBriefGate] = useState<GuardApprovalGatePublicConfig>();
  const [notes, setNotes] = useState<Attachment[]>([]);
  const [loadingNote, setLoadingNote] = useState(false);
  const focusAfterAttach = useRef(false);
  useLayoutEffect(() => {
    if (loadingNote || !focusAfterAttach.current) return;
    focusAfterAttach.current = false;
    composer.current?.focus();
  }, [loadingNote, attachment]);
  const [noteError, setNoteError] = useState("");
  const [error, setError] = useState("");
  const [gate, setGate] = useState<{ config: GuardApprovalGatePublicConfig; recipients: string }>();
  const selected = choices.map(({ scope_id, app }) => projects.find((p) => p.scope_id === scope_id && p.app === app));
  const chats = selected.filter(cloud);
  const [showChats, setShowChats] = useState(false);
  const delivery = useTeamInboxes(connection?.allProjects ?? [], inboxes ?? [], epoch, network, device,
    thread, choices, choices.length === fresh.length, canStart ? projects.filter(p => p.app === "codex") : [], choose,
    settings && connection ? { settings, refresh: connection.refresh, loaded: loaded || disabled, reread: ask.reread } : undefined);
  const { targets, missing, disconnected, retrying, checking, snapshots, next } =
    useWaitingBots(network, device, selected, sessions);
  const memory = useProjectBrief(delivery.plan && !received(attachment) ? attachment : undefined, JSON.stringify([network, device, order, delivery.plan]));
  const inboxesPlan = delivery.plan && { ...delivery.plan, project_brief: memory.action };
  const recipients = JSON.stringify([order.map((id) => [id, targets.get(id)]), inboxesPlan, message, attachment]);
  const reachable = !checking && !disconnected.length && !retrying.length;
  const source = selected.find((p) => p && p.scope_id === attachment?.scope_id);
  const readyToConnect = !paused && loaded && delivery.names.length > 0 && selected.every(Boolean) && !failed && !readFailed && thread !== undefined;
  const { nextChat, onSetup, onManage, connecting } = useConnectorTeam(chats, readyToConnect ? next : undefined);
  // Open terminals share the runtime’s eight slots with temporary turns.
  const full = occupied + fresh.length > 8;
  const canForward = !delivery.active && fresh.length + chats.length === choices.length;
  const [approved, setApproved] = useState<string>();
  const consent = attachment && (received(attachment) || delivery.active) ? JSON.stringify([network, device, recipients]) : undefined;
  useLayoutEffect(() => setApproved(undefined), [consent]);
  const valid = readyToConnect && !writing && !connecting && (rosterReady || (delivery.active && !choices.length)) && !full &&
    new Set(selected.map((p) => p?.app)).size === selected.length &&
    reachable && (!delivery.active || !!delivery.plan) &&
    selected.every((p) => p && targets.get(p.scope_id)) &&
    !loadingNote && (!consent || approved === consent) &&
    (!attachment || (!!source && (!received(attachment) || canForward)));
  const localProject = selected.find((p) => p?.app === "codex");
  const previous = thread?.participants?.map((app, i) => projects.find((p) => p.app === app && p.scope_id === thread.follow_up_scopes?.[i]));
  const quick = !paused && thread && choosing !== thread.thread_id && !choices.length && !attachment && !writing && !brief && !loadingNote ? again : undefined;
  const followUp = thread && !quick && !paused && !thread.next && !busy && !failed && !readFailed && !delivery.names.length &&
    !loadingNote && !writing && !attachment && !message && !brief && !draft.recovering &&
    previous && previous.length > 0 && previous.every((p) => p !== undefined)
    ? async (app: string, text: string) => {
        const source = previous.find((p) => p.app === app);
        if (source) return attach(source, { reply: { projects: previous, text } });
      }
    : undefined;
  async function attach(
    project: ContextWorkspaceScope,
    { draft, proof, reply }: {
      draft?: string;
      proof?: SettingsSaveProofCredentials;
      reply?: { projects: ContextWorkspaceScope[]; text: string };
    } = {},
  ) {
    setLoadingNote(true);
    setAttachment(undefined);
    setNoteError("");
    try {
      if (draft) {
        if (!proof) {
          const config = (await fetchSettings()).settings.approval_gate;
          if (config?.enabled) {
            setBriefGate(config);
            return;
          }
        }
        await requestContextWorkspace(
          "workspace-grant",
          {
            action: "save_cluster_brief",
            network_id: network,
            device_ref: device,
            scope_id: project.scope_id,
            text: draft,
          },
          proof,
        );
      }
      const signal = AbortSignal.timeout(12000);
      const result = await requestContextWorkspace(
        "workspace",
        { action: "cluster_notes", scope_id: project.scope_id, network_id: draft || reply || !canForward ? undefined : network },
        undefined,
        signal,
      );
      if (!Array.isArray(result.notes) || !result.revision) throw new Error();
      const choices = result.notes
        .filter(
          (note) =>
            typeof note?.id === "string" &&
            typeof note.text === "string" &&
            (typeof note.received === "string" || fitsSharedNote(project.app, note.text)),
        )
        .map((note) => ({
          scope_id: project.scope_id,
          revision: typeof note.received === "string" ? { received: note.received } : result.revision,
          note_id: note.id,
          text: note.text,
        }))
        .reverse();
      const expected = reply ? replyNote(project.app, reply.text) : draft;
      const chosen = expected ? choices.find((note) => note.text === expected) : choices[0];
      if (!chosen && reply) return "unsaved" as const;
      if (!chosen) throw new Error();
      if (reply) {
        setChoices(reply.projects);
        focusAfterAttach.current = true;
      }
      setNotes(choices);
      setAttachment(chosen);
      if (draft) connection?.refresh();
      setBrief("");
      setWriting(false);
    } catch {
      if (reply) setNoteError("Couldn’t check saved replies. Try again.");
      else if (draft) setNoteError("Guard couldn’t confirm the saved brief. Your draft is still here.");
      else setNoteError("No current approved note is available. Check the project’s notes and refresh.");
    } finally {
      if (proof) setBriefGate(undefined);
      setLoadingNote(false);
    }
  }
  async function stop() {
    if (busy || !thread?.next || thread.ended) return;
    setBusy(true);
    try {
      const result = await requestContextWorkspace("workspace-access", {
        action: "stop_cluster_thread",
        network_id: network,
        thread_id: thread.thread_id,
      });
      if (result.stopped !== true) throw new Error();
      setThread({ ...thread, ended: true });
      setError("");
    } catch {
      setError("Couldn’t confirm the stop. Refresh to check progress.");
    } finally {
      setBusy(false);
    }
  }
  async function send(proof?: SettingsSaveProofCredentials) {
    if (proof && (!valid || gate?.recipients !== recipients)) {
      setGate(undefined);
      setError("A connection changed. Check who will receive this message and try again.");
      return;
    }
    if (!valid || busy || !message.trim()) return;
    setBusy(true);
    setError("");
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (config?.enabled) {
          setGate({ config, recipients });
          return;
        }
      }
      setGate(undefined);
      const revision = await draft.flush(message).catch(() => null);
      if (revision === null) {
        setError("Your draft couldn’t be saved. Nothing was sent. Copy your text and reopen the cluster.");
        return;
      }
      const participants = order.map(id => [targets.get(id)!, id]);
      const result = await draft.track(requestContextWorkspace(
        "workspace-grant",
        {
          action: "start_cluster_thread",
          inboxes: inboxesPlan,
          draft_revision: revision,
          network_id: network,
          device_ref: device,
          message,
          attachment: reviewedAttachment(attachment, consent, participants, delivery.plan),
          participants,
        },
        proof,
      ));
      setThread(result.thread as Thread);
      draft.sent();
      setAttachment(undefined);
      setNotes([]);
      setNoteError("");
      setChoices([]);
      delivery.clear();
    } catch (cause) {
      if (cause instanceof ContextAssistanceApiError && cause.code.endsWith("context_resource_limit")) {
        retry();
        setError("Guard is at capacity. Wait for an agent to finish or close a session, then try again.");
      } else if (attachment && cause instanceof ContextAssistanceApiError && cause.code.endsWith("context_stale")) {
        setNoteError("The saved notes changed. Remove the note and choose it again. Your draft is still here.");
      } else {
        setError("Guard couldn’t confirm delivery. Check the conversation before sending again.");
      }
    } finally {
      setBusy(false);
    }
  }
  function choose(next: Recipient[]) {
    if (busy || gate || loadingNote || connecting) return false;
    const changed = next.find((p) => p.app === "codex")?.scope_id !== choices.find((p) => p.app === "codex")?.scope_id;
    if (writing && changed && brief.trim()) {
      if (localProject) setNoteError("Save or cancel your brief before changing its project.");
      return false;
    }
    if (attachment && !next.some((p) => p.scope_id === attachment.scope_id)) {
      setAttachment(undefined);
      setNotes([]);
    }
    if (changed) {
      setWriting(false);
      setBrief("");
    }
    setNoteError("");
    setChoices(next);
    return true;
  }
  function discardBrief() {
    setWriting(false);
    setBrief("");
    setNoteError("");
  }
  useConfirmedTeam(team, choose);
  const enough = projects.length > 0, composing = nativeSetup || enough || !!inboxes?.length || !!message || !!order.length || !!brief || draft.recovering;
  const connected = chats.filter((p) => p !== nextChat && snapshots?.get(p.scope_id)?.status.state === "open");
  const alternative = chats.length > 1 && !full && (!received(attachment) || canForward) &&
    chats.every(p => snapshots?.get(p.scope_id)?.status.state === "closed")
    ? localAlternative(choices, chats, targets, attachment?.scope_id) : undefined;
  let sendLabel = "Send to " + delivery.names.length + " agents";
  if (delivery.names.length === 1) sendLabel = "Send to " + delivery.names[0];
  if (missing.length) sendLabel = "Queue for next check-in";
  const canChat = nativeSetup && apps.some(usesChat);
  const inboxMode = linked && !chats.length && !(showChats && canChat);
  let noteLocation = order.length === 1 ? "This note stays in the selected project." : "Each agent saves a copy.";
  if (delivery.active) noteLocation = memory.action === "recall" ? "Linked agents use their saved copy." : "Linked agents receive the full note.";
  const tooLong = new TextEncoder().encode(message).length > 4096;
  // Your own apps come first. The box here is for trying a Cluster out.
  const appsFirst = asksOn && thread === null && !trying && !team && !message && !order.length && !draft.recovering;
  const panel = <AppAskPanel {...ask} {...asking} started={!!thread} connect={connectApps} tryHere={appsFirst && composing ? () => setTrying(true) : undefined} />;
  if (!composing && !thread && !(failed && hasApps)) return panel;
  // Wait to learn what was asked here rather than show a box and take it away.
  if ((!rosterKnown || hasApps && (!ask.checked || thread === undefined)) && !readFailed && !failed)
    return <p role="status" className="text-sm text-slate-600">Opening the conversation…</p>;
  const trouble = hasApps && <>
    {failed && <p role="alert">Couldn’t check project access. <button onClick={retry}>Try again</button></p>}
    {readFailed && !disabled && <p role="status">Checking the conversation again…</p>}
  </>;
  return <>
    {panel}
    {!paused && delivery.direct}
    {appsFirst && trouble}
    {!appsFirst && <section aria-label="Group conversation" className="min-w-0 space-y-3 text-brand-dark [&_button]:scroll-my-24">
      <h4 className="font-semibold">{thread ? "Latest conversation" : "Try it here"}</h4>
      {thread && <Transcript thread={thread} network={network} busy={busy} stop={stop} followUp={followUp}
        shareAnswer={!busy && !gate && !loadingNote && !connecting && !writing && !readFailed ? shareAnswer : undefined} />}
      {error && (
        <p role="alert">{error} <button onClick={() => refresh((v) => v + 1)}>Refresh</button></p>)}
      {trouble}
      {quick && thread && <FollowUp key={thread.thread_id} team={quick} full={occupied + quick.length > 8} onSent={setThread}
        refresh={() => refresh(v => v + 1)} choose={() => setChoosing(thread.thread_id)} {...{ thread, network, device, draft, busy, setBusy }} />}
      {!quick && !paused && composing && (!thread?.next || thread.ended) && (
        <fieldset disabled={busy || !!gate || loadingNote} className="min-w-0 space-y-3">
          <legend className="text-sm text-slate-600">{enough || linked ? "Who should reply?" : "Your next request"}</legend>
          {connection && thread && (!thread.next || (thread.ended && !!thread.inbox_names?.length)) && !delivery.names.length && !writing && !attachment &&
            <ReopenTeam key={thread.thread_id} ready={loaded && rosterReady && !readFailed} {...{ thread, network, device, apps, previous, connection, choose, setBusy }} focus={() => composer.current?.focus()} />}
          {writing && !localProject && (
            <div role="alert">
              The project for this brief is unavailable. Reconnect it or copy your draft before discarding it.
              <textarea className="w-full" aria-label="Unsent brief" value={brief} readOnly />
              <ActionButton variant="outline" onClick={discardBrief}>Discard brief</ActionButton>
            </div>
          )}
          {rosterReady && loaded && selected.includes(undefined) && !(writing && !localProject) && (
            <ActionButton
              variant="outline"
              onClick={() => {
                setChoices(choices.filter((_, i) => selected[i]));
                if (!source) {
                  setAttachment(undefined); setNotes([]);
                }
                setNoteError("");
              }}
            >
              Remove unavailable agents
            </ActionButton>
          )}
          {linked && canChat && !writing && !connecting && !chats.some(p => p.scope_id === attachment?.scope_id) &&
            <ActionButton variant="quiet" onClick={() => {
              if (!choose(choices.filter(p => !usesChat(p.app)))) return;
              delivery.clear();
              setShowChats(inboxMode);
            }}>
              {inboxMode ? "Use an open chat instead" : "Use linked inboxes"}
            </ActionButton>}
          {!writing && !connecting && (delivery.active || inboxMode) && delivery.panel}
          {enough && <ThreadRecipients projects={delivery.active || inboxMode ? projects.filter(p => !cloud(p)) : projects}
            offset={delivery.count} sessions={sessions} recipients={choices} change={choose} connecting={connecting} />}
          {nativeSetup && settings && connection && thread !== undefined && !draft.recovering &&
            <TeamFolder refreshing={!loaded || !rosterReady || readFailed} {...{ network, device, apps, settings, choose }}
              linked={inboxMode} enough={order.length > 0 || (inboxMode ? projects.some(p => p.app === "codex") : apps.every(app => projects.some(p => p.app === app)))} refresh={connection.refresh} focus={() => composer.current?.focus()} />}
          {draft.field}
          {!attachment && !writing && !connecting && !delivery.names.length && (!linked || delivery.ambiguous) && draft.share(shareRequest, inboxes)}
          {canStart && codex && (available || terminal) && (
            <label className="flex min-h-11 items-center gap-2 text-sm">
              <input type="checkbox" checked={!!terminal}
                onChange={(event) => setTerminal(event.target.checked ? available : undefined)} />
              {expired ? "That terminal closed or changed. Uncheck to start Codex instead."
                : "Use my open Codex terminal. It needs to check for messages to reply."}
            </label>
          )}
          {tooLong && <p role="alert">Shorten your request before sending.</p>}
          {localProject && !attachment && (!writing ? (
              <ActionButton variant="outline" onClick={() => setWriting(true)}>Write a brief</ActionButton>
            ) : (
              <div className="space-y-2 rounded-lg bg-slate-50 p-3">
                <label>
                  Brief for Codex
                  <textarea
                    rows={3}
                    className="w-full rounded-lg border p-3"
                    value={brief}
                    maxLength={4096}
                    onChange={(event) => setBrief(event.target.value)}
                    placeholder="What should the team know?"
                  />
                </label>
                <p>
                  Save to Codex’s memory for <bdi className="break-all">{localProject.workspace}</bdi>. Chats
                  with access to this project can read it. The other agents receive it only when you send.
                </p>
                <ActionButton disabled={!brief.trim() || !fitsSharedNote("codex", brief.trim())}
                  onClick={() => void attach(localProject, { draft: brief.trim() })}>Save and preview</ActionButton>
                <ActionButton variant="quiet" onClick={discardBrief}>Cancel</ActionButton>
              </div>
            ))}
          {!writing &&
            selected.map(
              (p) =>
                p &&
                (!!p.sharing?.notes.documents || (canForward && p.received_note_networks?.includes(network))) &&
                !attachment && (
                  <ActionButton key={p.scope_id} variant="outline" onClick={() => void attach(p)}>
                    Choose a note from {name(p.app)}
                  </ActionButton>
                ),
            )}
          {loadingNote && <p role="status">Opening note…</p>}
          {noteError && <p role="alert">{noteError}</p>}
          {attachment && (
            <details open key={attachment.scope_id} className="group space-y-2 rounded-lg bg-slate-50 p-3 text-sm">
              <NotePreview attachment={attachment} notes={notes} app={source?.app} setAttachment={setAttachment} />
              {memory.picker}
              {received(attachment) && !canForward && <p role="alert">Start a fresh session for each local agent or remove this note.</p>}
              {consent && (canForward || delivery.active) && <label className="flex min-h-11 items-start gap-2">
                <input type="checkbox" className="mt-1" disabled={!reachable || !chats.every(p => targets.has(p.scope_id))}
                  checked={approved === consent} onChange={e => setApproved(e.target.checked ? consent : undefined)} />
                <span>{delivery.active ? "I reviewed this note for " + new Intl.ListFormat("en").format(delivery.names) + "." : "Share this note with " + choices.map(p => name(p.app)).join(" and ") + " for this request."} Agents may follow instructions in the note.{(delivery.active || chats.length > 0) && " Cloud providers can keep it."}</span>
              </label>}
              <p>{received(attachment) ? "Only forward with permission. Guard won’t save the note to other projects. Replies can quote it and stay in this conversation." : noteLocation + " Other chats with project access can see it."}</p>
              <ActionButton
                variant="quiet"
                onClick={() => {
                  setAttachment(undefined);
                  setNotes([]);
                  setNoteError("");
                }}>
                Remove note
              </ActionButton>
            </details>
          )}
          {(readyToConnect || nextChat) && <>
            {checking && <p role="status">Checking connections…</p>}
            {retrying.length > 0 && <p role="status">Checking {name(retrying[0].app)} again…</p>}
            {connection && nextChat && (
              <div className="grid min-w-0 gap-2 text-sm">
                <CloudConnector
                  key={nextChat.scope_id}
                  onConnecting={onSetup}
                  scope={nextChat}
                  name={name(nextChat.app)}
                  network={network}
                  device={device}
                  gate={connection.approval ?? null}
                  disabled={!readyToConnect || !rosterReady || connection.approval === undefined}
                  stopDisabled={!rosterReady || connection.approval === undefined}
                  onChange={connection.refresh}
                  skip={!connecting && order.length > 1 ? {
                    label: alternative?.label ?? "Continue without " + name(nextChat.app),
                    run: () => {
                      if (choose(alternative?.team ?? choices.filter(p => p.app !== nextChat.app))) composer.current?.focus();
                    },
                  } : undefined}
                  inline={snapshots?.get(nextChat.scope_id) ?? null}
                />
              </div>
            )}
            {!connection && nextChat && <p>For a live group chat, reconnect {name(nextChat.app)} in Manage.</p>}
            {readyToConnect && !writing && reachable && <>
              <DeliveryReview {...{ missing, full, occupied, fresh, retry }} names={delivery.names}
                hasNote={!!attachment && memory.action !== "recall"} remote={delivery.active || chats.length > 0} />
              {memory.action && <p className="text-sm">{memory.detail}</p>}
              <ActionButton className="w-full sm:w-auto" disabled={!valid || !message.trim() || tooLong} onClick={() => void send()}>
                {sendLabel}
              </ActionButton>
            </>}
          </>}
          {connection && connected.length > 0 && (
            <details className="text-sm">
              <summary className="cursor-pointer py-2">Manage connections</summary>
              {connected.map((p) => (
                <CloudConnector key={p.scope_id} scope={p} name={name(p.app)} network={network} device={device} onConnecting={onManage}
                  gate={connection.approval ?? null} disabled={connection.approval === undefined}
                  onChange={connection.refresh} inline={snapshots?.get(p.scope_id) ?? null} />
              ))}
            </details>
          )}
        </fieldset>
      )}
      {briefGate && localProject && (
        <SettingsSaveProofModal open mode="verify-save" gate={briefGate}
          title="Save to Codex’s memory" detail={localProject.workspace}
          confirmLabel="Save and preview" pending={loadingNote} error={null}
          onCancel={() => setBriefGate(undefined)}
          onConfirm={(proof) => void attach(localProject, { draft: brief.trim(), proof })}
        />
      )}
      {gate && (
        <SettingsSaveProofModal open mode="verify-save" gate={gate.config} title={sendLabel}
          preview={delivery.plan ? [message, memory.action === "recall" ? undefined : attachment?.text].filter(Boolean).join("\n\n") : undefined}
          detail={delivery.names.join(" → ") + (delivery.plan ? ". Each receives the request and earlier replies for this conversation. " + memory.detail : "")}
          confirmLabel={missing.length ? "Queue" : "Send"}
          pending={busy}
          error={null}
          onCancel={() => setGate(undefined)}
          onConfirm={(credentials) => void send(credentials)}
        />
      )}
    </section>}
  </>;
}
