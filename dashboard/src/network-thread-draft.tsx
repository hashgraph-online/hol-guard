import { useEffect, useRef, useState, type RefObject } from "react";
import { ActionButton } from "./approval-center-primitives";
import { requestContextWorkspace } from "./context-assistance/workspaces-api";
import type { AgentNetworkContextRecipient } from "./guard-api";
import { recipientLabels } from "./network-choice-labels";

function revision(data: Record<string, unknown>) {
  if (typeof data.revision !== "string" || !data.revision) throw new Error("Draft unavailable");
  return data.revision;
}

// A remounted composer must wait for its predecessor's final write.
const saving = new Map<string, Promise<void>>();

// The parent keys this component by account, device and cluster.
export function useThreadDraft(network: string, device: string, composer: RefObject<HTMLTextAreaElement | null>, waiting: boolean, prompt = "What should they work on together?") {
  const [uncertain, setUncertain] = useState(false);
  const [message, display] = useState("");
  const [offer, setOffer] = useState("");
  const [state, setState] = useState<"loading" | "idle" | "saving" | "saved" | "failed">("loading");
  const [attempt, retry] = useState(0);
  const scope = JSON.stringify([network, device]);
  const current = useRef<{ revision: string; message: string } | undefined>(undefined);
  const sequence = useRef(0);
  const request = { action: "cluster_draft", network_id: network, device_ref: device };

  useEffect(() => {
    if (waiting || current.current) return;
    const controller = new AbortController();
    void Promise.resolve(saving.get(scope)).then(() => requestContextWorkspace("workspace-access", {
      action: "cluster_draft", network_id: network, device_ref: device,
    }, undefined, controller.signal)).then(data => {
      if (controller.signal.aborted) return;
      if (typeof data.message !== "string") throw new Error("Draft unavailable");
      current.current = { revision: revision(data), message: data.message };
      setOffer(data.message);
      setUncertain(data.unconfirmed === true);
      setState("idle");
    }).catch(() => {
      if (!controller.signal.aborted) setState("failed");
    });
    return () => controller.abort();
  }, [network, device, attempt, scope, waiting]);

  useEffect(() => {
    if (state !== "saving" && !(state === "failed" && current.current)) return;
    function warn(event: BeforeUnloadEvent) {
      event.preventDefault();
      event.returnValue = true;
    }
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [state]);

  function flush(text: string) {
    const id = ++sequence.current;
    const save = Promise.resolve(saving.get(scope)).then(async () => {
      const last = current.current;
      if (!last) throw new Error("Draft unavailable");
      if (last.message === text || id !== sequence.current) return last.revision;
      const data = await requestContextWorkspace("workspace-access", {
        ...request, update: { revision: last.revision, message: text },
      });
      current.current = { revision: revision(data), message: text };
      return current.current.revision;
    });
    void save.then(() => {
      if (id === sequence.current) setState(text ? "saved" : "idle");
    }, () => {
      if (id === sequence.current) setState("failed");
    });
    return track(save);
  }

  function track<T,>(operation: Promise<T>) {
    const complete = operation.then(() => {}, () => {}).finally(() => {
      if (saving.get(scope) === complete) saving.delete(scope);
    });
    saving.set(scope, complete);
    return operation;
  }

  function change(text: string) {
    display(text);
    if (!current.current) return;
    setState("saving");
    void flush(text);
  }

  function sent() {
    display("");
    current.current = undefined;
    reload();
  }

  function reload() {
    setState("loading");
    retry(n => n + 1);
  }

  async function discard() {
    setState("saving");
    try {
      await flush("");
      setOffer("");
      setState("idle");
    } catch {
      setState("failed");
    }
  }

  let notice;
  if (offer) notice = (
    <div className="space-y-2">
      <p>{uncertain ? "No reply was saved. Check with your agents before sending again." : "Unsent request on this device"}</p>
      <p className="line-clamp-2 break-words text-sm text-slate-600">{offer}</p>
      <div className="flex flex-wrap gap-2">
        <ActionButton disabled={state === "saving"} onClick={() => {
          display(offer);
          setOffer("");
          setState("saved");
        }}>{uncertain ? "Use the same question" : "Resume draft"}</ActionButton>
        <ActionButton variant="quiet" disabled={state === "saving"} onClick={() => void discard()}>{uncertain ? "Write a new one" : "Discard draft"}</ActionButton>
      </div>
      {state === "failed" && <p role="alert">Couldn’t discard this draft. Reopen the cluster to check it.</p>}
    </div>
  );
  else if (state === "failed" && !current.current) {
    notice = <div role="alert">Couldn’t load your draft. <ActionButton onClick={reload}>Try again</ActionButton></div>;
  } else if (state === "failed") {
    notice = <p role="alert">Guard couldn’t save this draft. Copy your text before reloading.</p>;
  } else if (state === "saved") {
    notice = <p className="text-sm text-slate-600">Draft saved on this device</p>;
  }

  const field = <>
    {notice}
    {!offer && <textarea
      disabled={!current.current}
      ref={composer}
      aria-label="Message to agents"
      className="w-full rounded-lg border p-3 [field-sizing:content] min-h-24 max-h-64"
      rows={3}
      maxLength={4096}
      value={message}
      onChange={(e) => change(e.target.value)}
      placeholder={prompt}
    />}
  </>;
  function share(review?: (text: string, target?: AgentNetworkContextRecipient) => void, inboxes: AgentNetworkContextRecipient[] = []) {
    if (!review || !message.trim() || offer) return null;
    const linked = inboxes.filter(r => r.owner_questions && r.local_label);
    const label = recipientLabels(inboxes);
    if (linked.length && linked.length <= 4) return <div className="space-y-2" role="group" aria-label="Start with one agent">
      <p className="text-sm">Ask one agent first. Review the question before sending. Your team draft stays here.</p>
      <div className="flex flex-wrap gap-2">
        {linked.map(r => <ActionButton key={r.key_id} variant="outline" disabled={state !== "saved"}
          className="max-w-full whitespace-normal break-all" onClick={() => review(message, r)}>
          Ask <bdi>{label(r.key_id, r.uaid)}</bdi>
        </ActionButton>)}
        {linked.length < inboxes.length && <ActionButton variant="quiet" disabled={state !== "saved"} onClick={() => review(message)}>
          Choose someone else
        </ActionButton>}
      </div>
    </div>;
    return <div className="space-y-1">
      <ActionButton variant="outline" disabled={state !== "saved"} onClick={() => review(message)}>
        Ask one agent by inbox
      </ActionButton>
      <p className="text-sm text-slate-600">Choose one recipient and review before sending. Your team draft stays here.</p>
    </div>;
  }
  return { message, change, flush, track, sent, field, share, recovering: !!offer };
}
