import { useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { CloudConnector, WakeInstructions } from "./network-cloud-connector";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { requestContextWorkspace, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

import { cloud, useWaitingBots, useProjects } from "./network-thread-connections";
import { Transcript, type Thread, name, useTranscript } from "./network-thread-transcript";
type Attachment = { scope_id: string; revision: unknown; note_id: string; text: string };
export default function OverviewConversation({
  network,
  device,
  apps,
  nativeSetup,
  canStart,
  rosterReady,
}: {
  network: string;
  device: string;
  apps: string[];
  nativeSetup: boolean;
  canStart: boolean;
  rosterReady: boolean;
}) {
  const { projects: all, sessions, connection, failed, retry } = useProjects(nativeSetup, canStart);
  const projects = all.filter((p) => apps.includes(p.app));
  const [order, setOrder] = useState<string[]>([]);
  const [message, setMessage] = useState("");
  const [attachment, setAttachment] = useState<Attachment>();
  const [brief, setBrief] = useState("");
  const [writing, setWriting] = useState(false);
  const [briefGate, setBriefGate] = useState<GuardApprovalGatePublicConfig>();
  const [notes, setNotes] = useState<Attachment[]>([]);
  const [loadingNote, setLoadingNote] = useState(false);
  const [noteError, setNoteError] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { thread, setThread, readFailed, refresh } = useTranscript(network, busy || apps.length < 2);
  const [gate, setGate] = useState<{ config: GuardApprovalGatePublicConfig; recipients: string }>();
  const selected = order.map((id) => projects.find((p) => p.scope_id === id));
  const chats = selected.filter(cloud);
  const replyOrder = (p: ContextWorkspaceScope) => {
    const index = order.indexOf(p.scope_id);
    return index < 0 ? order.length : index;
  };
  const recipients = JSON.stringify(order.map((id) => [id, sessions.get(id)]));
  const { missing, disconnected, retrying, checking, snapshots } = useWaitingBots(network, device, selected, sessions);
  const reachable = !checking && !disconnected.length && !retrying.length;
  const team = ["grok-bot", "muse-cloud", "codex"].flatMap((app) => projects.filter((p) => p.app === app));
  const sharedFolder = projects.every((p) => p.workspace === projects[0].workspace) && projects[0]?.workspace;
  const source = selected.find((p) => p && p.scope_id === attachment?.scope_id);
  const valid =
    rosterReady &&
    !failed &&
    !readFailed &&
    selected.length >= 2 &&
    selected.every(Boolean) &&
    new Set(selected.map((p) => p?.app)).size === selected.length &&
    reachable &&
    selected.every((p) => p && sessions.get(p.scope_id)) &&
    !writing &&
    !loadingNote &&
    (!attachment || !!source);
  const localProject = selected.find((p) => p?.app === "codex");
  async function attach(
    project: ContextWorkspaceScope,
    draft?: string,
    proof?: SettingsSaveProofCredentials,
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
        { action: "cluster_notes", scope_id: project.scope_id },
        undefined,
        signal,
      );
      if (!Array.isArray(result.notes) || !result.revision) throw new Error();
      const choices = result.notes
        .filter(
          (note) =>
            typeof note?.id === "string" &&
            typeof note.text === "string" &&
            new TextEncoder().encode("Shared by " + project.app + "\n" + note.text).length <= 4096,
        )
        .map((note) => ({
          scope_id: project.scope_id,
          revision: result.revision,
          note_id: note.id,
          text: note.text,
        }))
        .reverse();
      const chosen = draft ? choices.find((note) => note.text === draft) : choices[0];
      if (!chosen) throw new Error();
      setNotes(choices);
      setAttachment(chosen);
      if (draft) connection?.refresh();
      setBrief("");
      setWriting(false);
    } catch {
      setNoteError(
        draft
          ? "Guard couldn’t confirm the saved brief. Your draft is still here."
          : "No current approved note is available. Check the project’s notes and refresh.",
      );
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
      const result = await requestContextWorkspace(
        "workspace-grant",
        {
          action: "start_cluster_thread",
          network_id: network,
          device_ref: device,
          message,
          attachment,
          participants: selected.map((p) => {
            const id = sessions.get(p!.scope_id)!;
            return [id, p!.scope_id];
          }),
        },
        proof,
      );
      setThread(result.thread as Thread);
      setMessage("");
      setAttachment(undefined);
      setNotes([]);
      setNoteError("");
      setOrder([]);
    } catch (cause) {
      if (attachment && cause instanceof ContextAssistanceApiError && cause.code.endsWith("context_stale")) {
        setNoteError("The saved notes changed. Remove the note and choose it again. Your draft is still here.");
      } else {
        setError("Guard couldn’t confirm delivery. Check the conversation before sending again.");
      }
    } finally {
      setBusy(false);
    }
  }
  const composing = projects.length >= 2 || !!message || !!order.length || !!brief;
  if (!composing && !thread && !(failed && apps.length >= 2)) return null;
  return (
    <section aria-label="Group conversation" className="space-y-3 rounded-xl bg-white p-4">
      <h4 className="font-semibold">{thread ? "Latest conversation" : "Ask your agents"}</h4>
      {connection && thread?.requested && !thread.ended && projects
        .filter((p) => cloud(p) && p.app === thread.next)
        .map((p) => (
          <CloudConnector
            key={thread.thread_id + p.scope_id}
            reviewThread={thread.thread_id}
            scope={p}
            name={name(p.app)}
            network={network}
            device={device}
            gate={connection.approval ?? null}
            disabled={busy || connection.approval === undefined}
          />
        ))}
      {thread && <Transcript thread={thread} network={network} busy={busy} stop={stop} />}
      {error && (
        <p role="alert">
          {error} <button onClick={() => refresh((v) => v + 1)}>Refresh</button>
        </p>
      )}
      {failed && (
        <p role="alert">
          Couldn’t check project access. <button onClick={retry}>Try again</button>
        </p>
      )}
      {readFailed && <p role="status">Checking the conversation again…</p>}
      {composing && thread !== undefined && (!thread?.next || thread.ended) && (
        <fieldset disabled={busy || !!gate || loadingNote} className="space-y-2">
          <legend>Choose who replies, in order</legend>
          {selected.includes(undefined) && (
            <ActionButton
              variant="outline"
              onClick={() => {
                setOrder(order.filter((_, i) => selected[i]));
                if (!source) {
                  setAttachment(undefined);
                  setNotes([]);
                }
                if (!localProject) setWriting(false);
              }}
            >
              Remove unavailable agents
            </ActionButton>
          )}
          {team.length === 3 && new Set(team.map((p) => p.app)).size === 3 && !order.length && (
            <ActionButton variant="outline" onClick={() => setOrder(team.map((p) => p.scope_id))}>
              Ask Grok Bot, Muse and Codex
            </ActionButton>
          )}
          {sharedFolder && (
            <details className="text-sm text-slate-600">
              <summary className="cursor-pointer break-all py-1">
                Project · <bdi>{sharedFolder.split(sharedFolder.startsWith("/") ? "/" : /[\\/]/).filter(Boolean).pop() || sharedFolder}</bdi>
              </summary>
              <bdi className="break-all">{sharedFolder}</bdi>
            </details>
          )}
          <div className="flex flex-wrap gap-2">
            {[...projects].sort((a, b) => replyOrder(a) - replyOrder(b)).map((p) => {
              const id = p.scope_id;
              const index = order.indexOf(id);
              return (
                <label
                  key={id}
                  className={`flex min-h-11 min-w-0 cursor-pointer items-center gap-2 rounded-xl border px-3 py-2 text-sm ${
                    index >= 0 ? "border-blue-400 bg-blue-50 text-blue-900" : "border-slate-200"
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={index >= 0}
                    onChange={() => {
                      if (attachment?.scope_id === p.scope_id) {
                        setAttachment(undefined);
                        setNotes([]);
                      }
                      if (index >= 0 && p.app === "codex") {
                        setWriting(false);
                        setBrief("");
                      }
                      setOrder(index < 0 ? [...order, id] : order.filter((x) => x !== id));
                    }}
                  />
                  <span className="min-w-0 break-words">
                    {index >= 0 && index + 1 + ". "}
                    {sessions.get(id) === "start:codex" ? "Start Codex" : name(p.app)}
                    <span className={sharedFolder ? "sr-only" : "break-all"}> · <bdi>{p.workspace}</bdi></span>
                  </span>
                </label>
              );
            })}
          </div>
          {localProject &&
            !attachment &&
            (!writing ? (
              <ActionButton variant="outline" onClick={() => setWriting(true)}>
                Write a brief
              </ActionButton>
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
                    new TextEncoder().encode("Shared by codex\n" + brief.trim()).length > 4096
                  }
                  onClick={() => void attach(localProject, brief.trim())}
                >
                  Save and preview
                </ActionButton>
                <ActionButton
                  variant="quiet"
                  onClick={() => {
                    setWriting(false);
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
                !!p.sharing?.notes.documents &&
                !attachment && (
                  <ActionButton key={p.scope_id} variant="outline" onClick={() => void attach(p)}>
                    Choose a note from {name(p.app)}
                  </ActionButton>
                ),
            )}
          {loadingNote && <p role="status">Opening note…</p>}
          {noteError && <p role="alert">{noteError}</p>}
          {attachment && (
            <div className="space-y-2 rounded-lg bg-slate-50 p-3">
              <strong>{source ? "Note from " + name(source.app) : "Source disconnected"}</strong>
              {notes.length > 1 && (
                <select
                  className="block w-full rounded-lg border p-2"
                  aria-label="Saved note"
                  value={attachment.note_id}
                  onChange={(e) => setAttachment(notes.find((note) => note.note_id === e.target.value))}
                >
                  {notes.map((note) => (
                    <option key={note.note_id} value={note.note_id}>
                      {note.text.slice(0, 80)}
                    </option>
                  ))}
                </select>
              )}
              <blockquote className="whitespace-pre-wrap break-words">{attachment.text}</blockquote>
              <p>
                Each agent saves this note when it reads it. Other chats with project access can see it.
              </p>
              <ActionButton
                variant="quiet"
                onClick={() => {
                  setAttachment(undefined);
                  setNotes([]);
                  setNoteError("");
                }}
              >
                Remove note
              </ActionButton>
            </div>
          )}
          <textarea
            aria-label="Message to agents"
            className="w-full rounded-lg border p-3 [field-sizing:content] min-h-24 max-h-64"
            rows={3}
            maxLength={4096}
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            placeholder="What should they work on together?"
          />
          {order.some((id) => sessions.get(id) === "start:codex") && (
            <p>
              Guard starts a read-only Codex chat on your account. Your plan’s limits apply.
            </p>
          )}
          {checking && <p role="status">Checking connections…</p>}
          {retrying.map((p) => (
            <p key={p.scope_id} role="status">
              Checking {name(p.app)} again…
            </p>
          ))}
          {connection && chats.length > 0 && (
            <div className="grid gap-2 sm:grid-cols-2">
              {chats.some((p) => !sessions.has(p.scope_id) || disconnected.includes(p)) && (
                <p className="text-sm sm:col-span-2">
                  Confirm each chat for this task. Guard opens the app and uses Mac Accessibility to send a
                  code and read the reply. Your request stays here until you press Send.
                </p>
              )}
              {chats.map((p) => (
                <CloudConnector
                  key={p.scope_id}
                  scope={p}
                  name={name(p.app)}
                  network={network}
                  device={device}
                  gate={connection.approval ?? null}
                  disabled={connection.approval === undefined}
                  onChange={connection.refresh}
                  inline={snapshots?.get(p.scope_id) ?? null}
                />
              ))}
            </div>
          )}
          {!connection && disconnected.map((p) => (
            <p key={p.scope_id}>Reconnect {name(p.app)} below.</p>
          ))}
          {missing.map((p) => (
            <div key={p.scope_id} className="rounded-lg bg-amber-50 p-3">
              <p role="status">Waiting for {name(p.app)} to check in</p>
              <details>
                <summary className="cursor-pointer py-2">Ask {name(p.app)} to check now</summary>
                <p>Send the pairing message in the same private chat.</p>
                <WakeInstructions app={p.app} />
              </details>
            </div>
          ))}
          <p className="text-sm">
            Everyone selected gets your request, attached note and shared replies.{" "}
            {chats.length > 0 && "Cloud providers can see what you share. "}
            Guard encrypts the latest conversation on this device.
          </p>
          {reachable && missing.length > 0 && (
            <p>
              Queue only if these bots already check Guard for tasks. This won’t wake them. Closing Guard or
              losing a connection ends the wait.
            </p>
          )}
          <ActionButton
            disabled={!valid || !message.trim() || new TextEncoder().encode(message).length > 4096}
            onClick={() => void send()}
          >
            {!reachable && "Waiting for connections"}
            {reachable && (missing.length ? "Queue for next check-in" : "Send")}
          </ActionButton>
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
          onConfirm={(credentials) => void attach(localProject, brief.trim(), credentials)}
        />
      )}
      {gate && (
        <SettingsSaveProofModal
          open
          mode="verify-save"
          gate={gate.config}
          title={missing.length ? "Queue for next check-in" : "Send to agents"}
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
