import { useEffect, useRef, useState, type Ref } from "react";
import { createPortal } from "react-dom";
import { ensureGuardOverlayRoot } from "./guard-overlay-root";
import { ActionButton } from "./approval-center-primitives";
import { harnessDisplayName } from "./approval-center-utils";
import { localName } from "./network-app-checks";
import { ReleaseNotes } from "./releases/components/release-notes";
import { InboxChecks } from "./network-profile-devices";
import { requestContextWorkspace } from "./context-assistance/workspaces-api";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

export function useTranscript(network: string, busy: boolean, watching = false) {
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
        const soon = (current?.next && !current.ended) || (watching && !document.hidden);
        timer = window.setTimeout(read, soon ? 3000 : 15000);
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
  }, [network, busy, watching, revision]);
  return { thread, setThread, readFailed, refresh };
}

export type Thread = {
  message_review?: { id: string; answer: boolean; text: string };
  previous_inboxes?: { epoch: number; routes: { key_id: string; uaid: string; local_label: string }[] };
  inbox_names?: string[];
  next_inbox_key?: string;
  inbox_until?: string;
  project_brief?: "save" | "recall";
  brief_unavailable?: boolean;
  relayed?: boolean;
  thread_id: string;
  folders?: string[];
  follow_up_scopes?: string[];
  /** Earlier questions these agents were shown, oldest first. */
  earlier?: { message: string; replies: { app: string; text: string }[] }[];
  message: string;
  received_attachment?: boolean;
  note?: { from: string; text: string };
  participants: string[];
  replies: { app: string; text: string }[];
  next: string | null;
  ended?: boolean;
  requested?: boolean;
  /** One of the person’s own apps asked, not this page. */
  from_app?: boolean;
};
export const name = (app: string) => app.startsWith("inbox:") ? app.slice(6) : localName(app, harnessDisplayName(app));
export const usesChat = (app: string) => app === "grok-bot" || app === "muse-cloud";
export function destination(app: string) {
  if (app.startsWith("inbox:")) return name(app) + " (inbox)";
  if (usesChat(app)) return name(app) + " (live chat)";
  return name(app);
}
export const replyNote = (app: string, text: string) => `Cluster reply from ${app}\n${text}`;
export const fitsSharedNote = (app: string, text: string) =>
  new TextEncoder().encode(`Shared by ${app}\n${text}`).length <= 4096;

function Question({ text, focus, fromApp }: { text: string; focus?: Ref<HTMLDivElement>; fromApp?: boolean }) {
  return <div ref={focus} tabIndex={focus ? -1 : undefined} className="ml-auto w-fit max-w-[min(85%,60ch)] scroll-my-24 rounded-2xl bg-surface-2 px-4 py-3 outline-none">
    {fromApp ? <p className="text-sm text-slate-600">Asked from one of your apps</p> : <span className="sr-only">You asked: </span>}
    <p className="whitespace-pre-wrap leading-relaxed">{text}</p>
  </div>;
}

function Words({ text }: { text: string }) {
  return <div className="[&_a]:text-blue-700 [&_li]:text-base [&_p]:text-base"><ReleaseNotes asWritten source={text} /></div>;
}

function Earlier({ message, replies }: NonNullable<Thread["earlier"]>[number]) {
  const answers = replies.map((reply, i) => <article key={reply.app} className="space-y-2">
    <h5 className="text-sm font-semibold">{i === replies.length - 1 && "Answer from "}{destination(reply.app)}</h5>
    <Words text={reply.text} />
  </article>);
  return <>
    <Question text={message} />
    {answers.at(-1)}
    {answers.length > 1 && <details>
      <summary className="min-h-11 cursor-pointer py-3 text-sm font-medium text-blue-700">See how they answered</summary>
      <div className="space-y-6">{answers.slice(0, -1)}</div>
    </details>}
  </>;
}

type FollowUp = (app: string, text: string) => Promise<"unsaved" | undefined>;

function conversationStatus(thread: Thread, inbox?: string) {
  if (thread.message_review && !thread.ended) return "Waiting for your review";
  if (!thread.next) {
    if (thread.participants.length === 1) return name(thread.participants[0]) + " replied";
    return "Everyone replied";
  }
  const next = destination(thread.next);
  if (thread.ended) {
    if (thread.brief_unavailable) return next + " couldn’t open the project note. Share it again or ask without it.";
    return "Conversation ended before " + next + " replied.";
  }
  if (inbox) return <span>{thread.relayed ? "Waiting for " : "Sending to "}<bdi>{inbox}</bdi></span>;
  if (thread.requested) return next + " is working on a reply";
  return "Waiting for " + next;
}

function AppMessageReview({ network, id, review, agent }: {
  network: string; id: string; review: NonNullable<Thread["message_review"]>; agent: string;
}) {
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [released, setReleased] = useState(false);
  const current = useRef(false);
  useEffect(() => {
    current.current = true;
    return () => { current.current = false; };
  }, []);
  const label = review.answer ? "Share reply with requesting app" : "Send question to " + agent;
  async function release(proof?: SettingsSaveProofCredentials) {
    if (pending || released) return;
    setPending(true);
    setError(null);
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (!current.current) return;
        if (config?.enabled) {
          setGate(config);
          return;
        }
      }
      await requestContextWorkspace("workspace-grant", {
        action: "release_app_message", network_id: network, thread_id: id, review_id: review.id,
      }, proof);
      setReleased(true);
      setGate(null);
    } catch {
      setError("Guard couldn’t confirm this message. Check that the conversation is still open.");
    } finally {
      setPending(false);
    }
  }
  if (released) return <p role="status">Approved. Waiting for delivery.</p>;
  return <section className="space-y-3 rounded-lg bg-surface-1 p-4 text-sm">
    {review.answer && <><strong>Reply from {agent}</strong>
      <p dir="auto" className="whitespace-pre-wrap break-words">{review.text}</p></>}
    <p>{review.answer ? "Your app" : agent} may act on instructions in this message using connected tools. Only share it if you trust the contents.</p>
    <ActionButton disabled={pending} onClick={() => void release()}>{label}</ActionButton>
    {!gate && error && <p role="alert">{error}</p>}
    <SettingsSaveProofModal open={!!gate} mode="verify-save" gate={gate} title={label}
      detail="This applies to this message only." confirmLabel="Allow once" pending={pending}
      error={error} onCancel={() => { if (!pending) setGate(null); }} onConfirm={proof => void release(proof)} />
  </section>;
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
  const earlier = thread.earlier ?? [];
  const question = useRef<HTMLDivElement>(null);
  const shown = useRef(thread.thread_id);
  useEffect(() => {
    // Sending removes the box someone was typing in. Move them to what they asked.
    if (shown.current !== thread.thread_id && (!document.activeElement || document.activeElement === document.body)) question.current?.focus();
    shown.current = thread.thread_id;
  }, [thread.thread_id]);
  const complete = !thread.next && thread.replies.length > 0;
  const waiting = thread.next && !thread.ended ? destination(thread.next) : undefined;
  const asked = thread.replies.length;
  const inbox = waiting ? thread.inbox_names?.[asked] : undefined;
  const extras = !!thread.note || !!thread.received_attachment;
  const replies = thread.replies.map((reply, index) => {
    const folder = thread.folders?.[index];
    const last = complete && index === thread.replies.length - 1;
    return (
      <article key={thread.thread_id + reply.app} className="space-y-2">
        <h5 className="text-sm font-semibold">{last && "Answer from "}{destination(reply.app)}</h5>
        <Words text={reply.text} />
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
          {folder && !reply.app.startsWith("inbox:") && (
            <SaveReply network={network} thread={thread.thread_id} folder={folder} followUp={followUp} last={last} {...reply} />
          )}
          {last && shareAnswer && (
            <ActionButton variant="outline" onClick={() => shareAnswer(reply.text)}>Share answer…</ActionButton>
          )}
        </div>
      </article>
    );
  });
  return (
    <div className="space-y-6 [overflow-wrap:anywhere]">
      {earlier.length > 1 && <details>
        <summary className="min-h-11 cursor-pointer py-3 text-sm font-medium text-blue-700">Show earlier questions ({earlier.length - 1})</summary>
        <div className="space-y-6">{earlier.slice(0, -1).map((round, i) => <Earlier key={i} {...round} />)}</div>
      </details>}
      {earlier.slice(-1).map((round, i) => <Earlier key={i} {...round} />)}
      <Question text={thread.message} focus={question} fromApp={thread.from_app} />
      {complete && replies.at(-1)}
      {(replies.length > (complete ? 1 : 0) || extras) && (
        <details key={thread.thread_id} open={!complete} className={complete ? "border-t border-brand-dark/10" : undefined}>
          <summary className={complete ? "min-h-11 cursor-pointer py-3 text-sm font-medium text-blue-700" : "hidden"}>
            {replies.length > 1 ? "See how they answered" : "See the note you shared"}
          </summary>
          <div className="space-y-6">
            {thread.received_attachment && <p className="text-sm">A received note was shared for this request only. It stays in the original project.</p>}
            {thread.note && (
              <blockquote className="whitespace-pre-wrap rounded-lg bg-surface-1 px-4 py-3 text-sm leading-relaxed">
                <strong className="block font-semibold">Note from {name(thread.note.from)}</strong>
                <span>{thread.note.text}</span>
              </blockquote>
            )}
            {complete ? replies.slice(0, -1) : replies}
          </div>
        </details>
      )}
      <p role="status" className={complete ? "sr-only" : "flex items-center gap-2.5 text-sm font-medium"}>
        {waiting && <span aria-hidden="true" className="size-2 shrink-0 rounded-full bg-brand-blue motion-safe:animate-pulse" />}
        {conversationStatus(thread, inbox)}
      </p>
      {waiting && thread.message_review && <>
        <AppMessageReview key={thread.message_review.id}
          network={network} id={thread.thread_id} review={thread.message_review} agent={inbox || waiting} />
        <ActionButton variant="outline" disabled={busy} onClick={() => void stop()}>End conversation</ActionButton>
      </>}
      {waiting && !thread.message_review && (
        <div className="space-y-3 text-sm">
          {inbox && thread.inbox_until ? <>
            <p>Keep Guard open until {new Date(thread.inbox_until).toLocaleTimeString()}.</p>
            {thread.relayed && <>
              <p>Sent. If your agent doesn’t check automatically, use “How to get replies” to ask it to check now.
                {thread.project_brief && " Enable project notes for this check."}</p>
              <InboxChecks key={thread.thread_id + asked} network={network} device={thread.next_inbox_key} />
            </>}
          </> : <p>
            {thread.participants.length > 1 && `${asked} of ${thread.participants.length} have answered. `}
            {thread.requested ? "The reply appears here as soon as it’s ready." : `${waiting} starts when it picks up your question. Keep Guard open.`}
          </p>}
          <ActionButton variant="outline" disabled={busy} onClick={() => void stop()}>
            Stop waiting
          </ActionButton>
          <p className="text-xs">No one else will be asked. An agent that already has your question may still answer.</p>
        </div>
      )}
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
