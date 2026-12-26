import { useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { harnessDisplayName } from "./approval-center-utils";
import { localName } from "./network-app-checks";
import { requestContextWorkspace } from "./context-assistance/workspaces-api";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

export type Thread = {
  thread_id: string;
  folders?: string[];
  message: string;
  note?: { from: string; text: string };
  participants: string[];
  replies: { app: string; text: string }[];
  next: string | null;
  ended?: boolean;
  requested?: boolean;
};
export const name = (app: string) => localName(app, harnessDisplayName(app));

export function Transcript({
  thread,
  network,
  busy,
  stop,
}: {
  thread: Thread;
  network: string;
  busy: boolean;
  stop: () => Promise<void>;
}) {
  return (
    <div className="space-y-2 whitespace-pre-wrap break-words">
      <p>
        <strong>You</strong> {thread.message}
      </p>
      {thread.note && (
        <blockquote>
          <strong>Note from {name(thread.note.from)}</strong> {thread.note.text}
        </blockquote>
      )}
      {thread.replies.map((r, i) => (
        <div key={thread.thread_id + r.app}>
          <p>
            <strong>{name(r.app)}</strong> {r.text}
          </p>
          {thread.folders?.[i] && (
            <SaveReply network={network} thread={thread.thread_id} folder={thread.folders[i]} {...r} />
          )}
        </div>
      ))}
      <p role="status">
        {!thread.next
          ? "Everyone replied"
          : thread.ended
            ? "Conversation ended before " + name(thread.next) + " replied."
            : "Waiting for " + name(thread.next)}
      </p>
      {thread.next && !thread.ended && (
        <div className="space-y-2 rounded-lg bg-slate-50 p-3">
          {thread.requested ? (
            <p>{name(thread.next)} asked for the task. No reply yet.</p>
          ) : (
            <p>Queued on this device until {name(thread.next)} checks in. Keep Guard open.</p>
          )}
          <ActionButton variant="outline" disabled={busy} onClick={() => void stop()}>
            Stop waiting
          </ActionButton>
          <p className="text-xs">Stops future pickups and replies. Work already started may continue.</p>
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
}: {
  network: string;
  thread: string;
  app: string;
  text: string;
  folder: string;
}) {
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig>();
  const [state, setState] = useState<"idle" | "saving" | "saved" | "failed">("idle");
  const title = "Save to " + name(app) + "’s memory";
  async function save(proof?: SettingsSaveProofCredentials) {
    if (state === "saving") return;
    setState("saving");
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (config?.enabled) {
          setGate(config);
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
      setState("saved");
    } catch {
      setState("failed");
    } finally {
      setGate(undefined);
    }
  }
  if (state === "saved") return <p role="status">Saved to {name(app)}’s memory</p>;
  if (new TextEncoder().encode("Cluster reply from " + app + "\n" + text).length > 4096)
    return <p>This reply is too long to save as one note.</p>;
  return (
    <>
      <details>
        <summary className="cursor-pointer py-2 font-medium text-blue-700">{title}</summary>
        <p>
          Open the project notes for <bdi className="break-all">{folder}</bdi> and save this reply. Other
          chats with access to this project can read it. No files will be added.
        </p>
        <ActionButton variant="outline" disabled={state === "saving" || !!gate} onClick={() => void save()}>
          {state === "saving" ? "Saving…" : "Save reply"}
        </ActionButton>
      </details>
      {state === "failed" && (
        <p role="alert">Couldn’t save this reply. Check access to the original project and try again.</p>
      )}
      {gate && (
        <SettingsSaveProofModal
          open
          mode="verify-save"
          gate={gate}
          title={title}
          detail="Other chats with access to this project can read the saved reply."
          confirmLabel="Save reply"
          pending={state === "saving"}
          error={null}
          onCancel={() => setGate(undefined)}
          onConfirm={(credentials) => void save(credentials)}
        />
      )}
    </>
  );
}
