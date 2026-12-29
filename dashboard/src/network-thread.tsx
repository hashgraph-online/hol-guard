import { useLayoutEffect, useRef, useState } from "react";
import { useThreadDraft } from "./network-thread-draft";
import { ReopenTeam, TeamFolder } from "./network-reopen-team";
import { ThreadRecipients, useConfirmedTeam, type Recipient } from "./network-thread-recipients";
import { ActionButton } from "./approval-center-primitives";
import { CloudConnector } from "./network-cloud-connector";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { requestContextWorkspace, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";
import { cloud, useConnectorTeam, useWaitingBots, useProjects } from "./network-thread-connections";
import { Transcript, type Thread, fitsSharedNote, name, replyNote, useTranscript } from "./network-thread-transcript";
const received = (a?: Attachment) => !!a?.revision && typeof a.revision === "object" && "received" in a.revision;
type Attachment = { scope_id: string; revision: unknown; note_id: string; text: string };
export default function OverviewConversation({
  network, device, apps, nativeSetup,
  canStart, canStartOmp, rosterReady, team, settings, shareAnswer, shareRequest,
}: {
  network: string; device: string; apps: string[];
  nativeSetup: boolean;
  canStart: boolean;
  canStartOmp?: boolean;
  rosterReady: boolean;
  shareAnswer: (text: string) => void; shareRequest?: (text: string) => void;
  team?: Recipient[]; settings?: () => void;
}) {
  const hasApps = apps.length > 0;
  const { projects: all, sessions: defaults, open, occupied, connection, failed, loaded, retry } = useProjects(nativeSetup, canStart, hasApps, canStartOmp);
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
  const { thread, setThread, readFailed, refresh } = useTranscript(network, busy || !hasApps);
  const draft = useThreadDraft(network, device, composer, thread === undefined && hasApps || !!thread?.next && !thread.ended);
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
  const { targets, missing, disconnected, retrying, checking, snapshots, next } = useWaitingBots(network, device, selected, sessions);
  const recipients = JSON.stringify(order.map((id) => [id, targets.get(id)]));
  const reachable = !checking && !disconnected.length && !retrying.length;
  const source = selected.find((p) => p && p.scope_id === attachment?.scope_id);
  const readyToConnect = loaded && order.length > 0 && selected.every(Boolean) && !failed && !readFailed && thread !== undefined;
  const { nextChat, onSetup, onManage, connecting } = useConnectorTeam(chats, readyToConnect ? next : undefined);
  // Open terminals share the runtime’s eight slots with temporary turns.
  const full = occupied + fresh.length > 8;
  const canForward = fresh.length + chats.length === choices.length;
  const [approved, setApproved] = useState<string>();
  const consent = received(attachment) && chats.length ? JSON.stringify([network, device, recipients, attachment?.scope_id, attachment?.note_id, attachment?.revision]) : undefined;
  useLayoutEffect(() => setApproved(undefined), [consent]);
  const valid = readyToConnect && !writing && !connecting && rosterReady && !full &&
    new Set(selected.map((p) => p?.app)).size === selected.length &&
    reachable &&
    selected.every((p) => p && targets.get(p.scope_id)) &&
    !loadingNote &&
    (!attachment || (!!source && (!received(attachment) || (canForward && (!consent || approved === consent)))));
  const localProject = selected.find((p) => p?.app === "codex");
  const previous = thread?.participants?.map((app, i) => projects.find((p) => p.app === app && p.scope_id === thread.follow_up_scopes?.[i]));
  const followUp = thread && !thread.next && !busy && !failed && !readFailed && !order.length &&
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
          draft_revision: revision,
          network_id: network,
          device_ref: device,
          message,
          attachment: received(attachment) ? { ...attachment, text: "", approved_audience: consent ? participants : undefined } : attachment,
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
  useConfirmedTeam(team, choose);
  const enough = projects.length > 0;
  const composing = nativeSetup || enough || !!message || !!order.length || !!brief || draft.recovering;
  const connected = chats.filter((p) => p !== nextChat && snapshots?.get(p.scope_id)?.status.state === "open");
  let sendLabel = "Send to " + choices.length + " agents";
  if (choices.length === 1) sendLabel = "Send to " + name(choices[0].app);
  if (missing.length) sendLabel = "Queue for next check-in";
  const noteLocation = order.length === 1 ? "This note stays in the selected project." : "Each agent saves a copy.";
  const tooLong = new TextEncoder().encode(message).length > 4096;
  if (!composing && !thread && !(failed && hasApps)) return null;
  return (
    <section aria-label="Group conversation" className="min-w-0 space-y-3 rounded-xl bg-white p-4 text-brand-dark [&_button]:scroll-my-24">
      <h4 className="font-semibold">{thread ? "Latest conversation" : "Ask your agents"}</h4>
      {thread && <Transcript thread={thread} network={network} busy={busy} stop={stop} followUp={followUp}
        shareAnswer={!busy && !gate && !loadingNote && !connecting && !writing && !readFailed ? shareAnswer : undefined} />}
      {error && (
        <p role="alert">{error} <button onClick={() => refresh((v) => v + 1)}>Refresh</button></p>
      )}
      {hasApps && failed && (
        <p role="alert">
          Couldn’t check project access. <button onClick={retry}>Try again</button>
        </p>
      )}
      {hasApps && readFailed && <p role="status">Checking the conversation again…</p>}
      {composing && (!thread?.next || thread.ended) && (
        <fieldset disabled={busy || !!gate || loadingNote} className="min-w-0 space-y-3">
          <legend className="text-sm text-slate-600">{enough ? "Who should reply?" : "Your next request"}</legend>
          {connection && thread && !thread.next && !choices.length && !writing && !attachment &&
            <ReopenTeam key={thread.thread_id} ready={loaded && rosterReady && !readFailed} {...{ thread, network, device, apps, previous, connection, choose, setBusy }} focus={() => composer.current?.focus()} />}
          {writing && !localProject && (
            <div role="alert">
              The project for this brief is unavailable. Reconnect it or copy your draft before discarding it.
              <textarea className="w-full" aria-label="Unsent brief" value={brief} readOnly />
              <ActionButton variant="outline" onClick={() => {
                setWriting(false);
                setBrief("");
                setNoteError("");
              }}>Discard brief</ActionButton>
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
          {enough && <ThreadRecipients projects={projects} sessions={sessions} recipients={choices} change={choose} connecting={connecting} />}
          {settings && connection && thread !== undefined && !draft.recovering &&
            <TeamFolder refreshing={!loaded || !rosterReady || readFailed} {...{ network, device, apps, settings, choose }} enough={order.length > 0 || apps.every(app => projects.some(p => p.app === app))} refresh={connection.refresh} focus={() => composer.current?.focus()} />}
          {draft.field}
          {!choices.length && !attachment && !writing && !connecting && draft.share(shareRequest)}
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
                <ActionButton
                  disabled={
                    !brief.trim() ||
                    !fitsSharedNote("codex", brief.trim())
                  }
                  onClick={() => void attach(localProject, { draft: brief.trim() })}
                >
                  Save and preview
                </ActionButton>
                <ActionButton
                  variant="quiet"
                  onClick={() => {
                    setWriting(false);
                    setBrief("");
                    setNoteError("");
                  }}
                >
                  Cancel
                </ActionButton>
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
              <summary className="cursor-pointer break-words font-semibold">
                {!source && "Source disconnected"}{source && (received(attachment) ? "Received note in " : "Note from ") + name(source.app)}
                <span className="block truncate font-normal group-open:hidden">{attachment.text}</span>
              </summary>
              <blockquote className="whitespace-pre-wrap break-words">{attachment.text}</blockquote>
              {notes.length > 1 && (
                <select
                  className="block w-full rounded-lg border p-2"
                  aria-label="Change attached note"
                  value=""
                  onChange={(e) => setAttachment(notes.find((note) => note.note_id === e.target.value))}
                >
                  <option disabled value="">Choose another note</option>
                  {notes.filter((n) => n.note_id !== attachment.note_id).map((note) => (
                    <option key={note.note_id} value={note.note_id}>{received(note) && "Received · "}{note.text.slice(0, 80)}</option>
                  ))}
                </select>
              )}
              {received(attachment) && !canForward && <p role="alert">Start a fresh session for each local agent or remove this note.</p>}
              {consent && canForward && <label className="flex min-h-11 items-start gap-2">
                <input type="checkbox" className="mt-1" disabled={!reachable || !chats.every(p => targets.has(p.scope_id))}
                  checked={approved === consent} onChange={e => setApproved(e.target.checked ? consent : undefined)} />
                <span>Share this note with {chats.map(p => name(p.app)).join(" and ")} for this request. The provider can keep it and the agent may act on it.</span>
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
                  skip={!connecting && order.length > 1 ? () => choose(choices.filter((p) => p.app !== nextChat.app)) : undefined}
                  inline={snapshots?.get(nextChat.scope_id) ?? null}
                />
              </div>
            )}
            {!connection && nextChat && <p>Reconnect {name(nextChat.app)} in Manage.</p>}
            {readyToConnect && !writing && reachable && <>
              {missing.map((p) => (
                <div key={p.scope_id} className="rounded-lg bg-amber-50 p-3">
                  <p role="status">Waiting for {name(p.app)} to check in</p>
                </div>
              ))}
              {full && (
                <p role="status">Close {occupied + fresh.length - 8 === 1 ? "one agent session" : "two agent sessions"} to start another request.{" "}
                  <button type="button" className="underline" onClick={retry}>Check again</button>
                </p>
              )}
              {fresh.length > 0 && (
                <p className="text-sm">Guard starts {fresh.map((p) => name(p.app)).join(" and ")} for this request only. {fresh.some((p) => p.app === "codex") && "Codex uses the default login. "}Your plan’s limits apply.</p>
              )}
              <p className="text-sm">
                {choices.map((p) => name(p.app)).join(" → ")} will receive your request{attachment && (order.length === 1 ? " and the note" : ", the note")}{order.length > 1 && " and shared replies"}.{" "}
                {chats.length > 0 && "Cloud providers can see what you share."}
              </p>
              {missing.length > 0 && (
                <p>Queue only for bots that already check Guard. This won’t wake them. Closing Guard or disconnecting ends the wait.</p>
              )}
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
        <SettingsSaveProofModal
          open
          mode="verify-save"
          gate={briefGate}
          title="Save to Codex’s memory"
          detail={localProject.workspace}
          confirmLabel="Save and preview"
          pending={loadingNote}
          error={null}
          onCancel={() => setBriefGate(undefined)}
          onConfirm={(proof) => void attach(localProject, { draft: brief.trim(), proof })}
        />
      )}
      {gate && (
        <SettingsSaveProofModal
          open
          mode="verify-save"
          gate={gate.config}
          title={sendLabel}
          detail={selected.map((p) => p && name(p.app)).join(" → ")}
          confirmLabel={missing.length ? "Queue" : "Send"}
          pending={busy}
          error={null}
          onCancel={() => setGate(undefined)}
          onConfirm={(credentials) => void send(credentials)}
        />
      )}
    </section>
  );
}
