import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { ensureGuardOverlayRoot } from "./guard-overlay-root";
import { ActionButton } from "./approval-center-primitives";
import { harnessDisplayName } from "./approval-center-utils";
import { localName } from "./network-app-checks";
import { InboxChecks } from "./network-profile-devices";
import { requestContextWorkspace } from "./context-assistance/workspaces-api";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

export function useTranscript(network: string, busy: boolean) {
  const [thread, setThread] = useState<Thread | null>();
  const [readFailed, setReadFailed] = useState(false);
  const [revision, refresh] = useState(0);
  useEffect(() => {
    if (busy) return;
    const controller = new AbortController();
    let timer: number;
    async function read() {
      try {
        const data = await requestContextWorkspace(
          "workspace",
          { action: "cluster_thread", network_id: network },
          undefined,
          controller.signal,
        );
        if (controller.signal.aborted) return;
        const current = data.thread as Thread | null;
        setThread(current);
        setReadFailed(false);
        timer = window.setTimeout(read, current?.next && !current.ended ? 3000 : 15000);
      } catch {
        if (!controller.signal.aborted) {
          setReadFailed(true);
          timer = window.setTimeout(read, 5000);
        }
      }
    }
    void read();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [network, busy, revision]);
  return { thread, setThread, readFailed, refresh };
}

export type Thread = {
  previous_inboxes?: { epoch: number; routes: { key_id: string; uaid: string; local_label: string }[] };
  inbox_names?: string[];
  inbox_until?: string;
  project_brief?: "save" | "recall";
  brief_unavailable?: boolean;
  relayed?: boolean;
  thread_id: string;
  folders?: string[];
  follow_up_scopes?: string[];
  message: string;
  received_attachment?: boolean;
  note?: { from: string; text: string };
  participants: string[];
  replies: { app: string; text: string }[];
  next: string | null;
  ended?: boolean;
  requested?: boolean;
};
export const name = (app: string) => app.startsWith("inbox:") ? app.slice(6) : localName(app, harnessDisplayName(app));
export const replyNote = (app: string, text: string) => `Cluster reply from ${app}\n${text}`;
export const fitsSharedNote = (app: string, text: string) =>
  new TextEncoder().encode(`Shared by ${app}\n${text}`).length <= 4096;
type FollowUp = (app: string, text: string) => Promise<"unsaved" | undefined>;

function conversationStatus(thread: Thread, inbox?: string) {
  if (!thread.next) {
    if (thread.participants.length === 1) return name(thread.participants[0]) + " replied";
    return "Everyone replied";
  }
  const next = name(thread.next);
  if (thread.ended) {
    if (thread.brief_unavailable) return next + " couldn’t open the project note. Share it again or ask without it.";
    return "Conversation ended before " + next + " replied.";
  }
  if (inbox) return <>{thread.relayed ? "Waiting for " : "Sending to "}<bdi>{inbox}</bdi></>;
  if (thread.requested) return next + " received the task.";
  return "Waiting for " + next;
}

export function Transcript({
  thread,
  network,
  busy,
  stop,
  followUp,
  shareAnswer,
}: {
  thread: Thread;
  network: string;
  busy: boolean;
  stop: () => Promise<void>;
  followUp?: FollowUp;
  shareAnswer?: (text: string) => void;
}) {
  const summary = thread.participants.length === 1 ? "See request" : "See how they answered";
  const complete = !thread.next && thread.replies.length > 0;
  const inbox = thread.inbox_names?.[thread.replies.length];
  const replies = thread.replies.map((reply, index) => {
    const folder = thread.folders?.[index];
    const last = complete && index === thread.replies.length - 1;
    return (
      <div key={thread.thread_id + reply.app} className="space-y-2">
        <p className="text-sm font-semibold">{last && "Answer from "}{name(reply.app)}</p>
        <p className="whitespace-pre-wrap leading-relaxed">{reply.text}</p>
        {folder && !reply.app.startsWith("inbox:") && (
          <SaveReply network={network} thread={thread.thread_id} folder={folder} followUp={followUp} last={last} {...reply} />
        )}
        {last && shareAnswer && (
          <ActionButton variant="outline" onClick={() => shareAnswer(reply.text)}>Share answer…</ActionButton>
        )}
      </div>
    );
  });
  return (
    <div className="space-y-3 [overflow-wrap:anywhere]">
      {complete && replies.at(-1)}
      <p role="status" className="text-sm">{conversationStatus(thread, inbox)}</p>
      {thread.next && !thread.ended && (
        <div className="space-y-2 rounded-lg bg-slate-50 p-3">
          {inbox && thread.inbox_until ?
            <>
              <p>Keep Guard open until {new Date(thread.inbox_until).toLocaleTimeString()}.</p>
              {thread.relayed && <>
                <p className="text-sm">Sent. If your agent doesn’t check automatically, use “How to get replies” to ask it to check now.
                  {thread.project_brief && " Enable project notes for this check."}</p>
                <InboxChecks key={thread.thread_id + thread.replies.length} network={network} />
              </>}
            </>
            : !thread.requested && (
            <p>Queued on this device until {name(thread.next)} checks in. Keep Guard open.</p>
          )}
          <ActionButton variant="outline" disabled={busy} onClick={() => void stop()}>
            Stop waiting
          </ActionButton>
          <p className="text-xs">Stops the next turn. Agents may still answer messages already sent.</p>
        </div>
      )}
      <details key={thread.thread_id} open={!complete} className="border-t border-brand-dark/10">
        <summary className="cursor-pointer py-3 font-medium text-blue-700">
          {complete ? summary : "See request and replies"}
        </summary>
        <div className="space-y-4 border-l-2 border-brand-dark/10 pl-3">
          <p className="whitespace-pre-wrap"><strong>You</strong> {thread.message}</p>
          {thread.received_attachment && <p>A received note was shared for this request only. It stays in the original project.</p>}
          {thread.note && (
            <blockquote className="whitespace-pre-wrap">
              <strong>Note from {name(thread.note.from)}</strong> {thread.note.text}
            </blockquote>
          )}
          {complete ? replies.slice(0, -1) : replies}
        </div>
      </details>
    </div>
  );
}

function SaveReply({
  network,
  thread,
  app,
  text,
  folder,
  last,
  followUp,
}: {
  network: string;
  thread: string;
  app: string;
  text: string;
  folder: string;
  last: boolean;
  followUp?: FollowUp;
}) {
  const [gate, setGate] = useState<{ config: GuardApprovalGatePublicConfig; host: HTMLElement }>();
  const [state, setState] = useState<"idle" | "saving" | "saved" | "failed">("idle");
  const [checking, setChecking] = useState(false);
  const [needsSave, setNeedsSave] = useState(false);
  const title = "Save to " + name(app) + "’s memory";
  async function save(proof?: SettingsSaveProofCredentials) {
    if (checking || state === "saving") return;
    setState("saving");
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (config?.enabled) {
          const host = ensureGuardOverlayRoot();
          if (!host) throw new Error();
          setGate({ config, host });
          setState("idle");
          return;
        }
      }
      const result = await requestContextWorkspace(
        "workspace-grant",
        {
          action: "save_cluster_reply",
          network_id: network,
          thread_id: thread,
          app,
          text,
        },
        proof,
      );
      if (result.saved !== true) throw new Error();
      setNeedsSave(false);
      setState("saved");
    } catch {
      setState("failed");
    } finally {
      if (proof) setGate(undefined);
    }
  }
  if (new TextEncoder().encode(replyNote(app, text)).length > 4096)
    return <p>This reply is too long to save as one note.</p>;
  const reuse = followUp && fitsSharedNote(app, replyNote(app, text)) && (
    <ActionButton variant="outline" disabled={checking || state === "saving" || !!gate} onClick={async () => {
      setChecking(true);
      try {
        setNeedsSave((await followUp(app, text)) === "unsaved");
      } finally {
        setChecking(false);
      }
    }}>
      {last ? "Follow up" : `Follow up on ${name(app)}’s reply`}
    </ActionButton>
  );
  if (state === "saved" && !needsSave) return (
    <div className="flex flex-wrap items-center gap-2">
      <p role="status">Saved to {name(app)}’s memory</p>
      {reuse}
    </div>
  );
  return (
    <>
      {reuse}
      {needsSave && <p role="status">Save this answer to use it in your next request.</p>}
      <details open={needsSave} onToggle={(event) => { if (!event.currentTarget.open) setNeedsSave(false); }}>
        <summary className="cursor-pointer py-2 font-medium text-blue-700">{title}</summary>
        <p>
          Open the project notes for <bdi className="break-all">{folder}</bdi> and save this reply. Other
          chats with access to this project can read it. No files will be added.
        </p>
        <ActionButton variant="outline" disabled={checking || state === "saving" || !!gate} onClick={() => void save()}>
          {state === "saving" ? "Saving…" : "Save reply"}
        </ActionButton>
      </details>
      {state === "failed" && (
        <p role="alert">Couldn’t save this reply. Check access to the original project and try again.</p>
      )}
      {gate && createPortal(
        <SettingsSaveProofModal
          open
          mode="verify-save"
          gate={gate.config}
          title={title}
          detail="Other chats with access to this project can read the saved reply."
          confirmLabel="Save reply"
          pending={state === "saving"}
          error={null}
          onCancel={() => setGate(undefined)}
          onConfirm={(credentials) => void save(credentials)}
        />,
        gate.host,
      )}
    </>
  );
}
