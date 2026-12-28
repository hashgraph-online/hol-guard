import { useEffect, useRef, useState, type RefObject } from "react";
import { ActionButton } from "./approval-center-primitives";
import { requestContextWorkspace } from "./context-assistance/workspaces-api";

function revision(data: Record<string, unknown>) {
  if (typeof data.revision !== "string" || !data.revision) throw new Error("Draft unavailable");
  return data.revision;
}

// The parent keys this component by account, device and cluster.
export function useThreadDraft(network: string, device: string, composer: RefObject<HTMLTextAreaElement | null>) {
  const [message, display] = useState("");
  const [offer, setOffer] = useState("");
  const [state, setState] = useState<"loading" | "idle" | "saving" | "saved" | "failed">("loading");
  const pending = useRef(Promise.resolve());
  const current = useRef<{ revision: string; message: string } | undefined>(undefined);
  const timer = useRef<number | undefined>(undefined);
  const request = { action: "cluster_draft", network_id: network, device_ref: device };

  useEffect(() => {
    if (current.current) return;
    const controller = new AbortController();
    requestContextWorkspace("workspace-access", {
      action: "cluster_draft", network_id: network, device_ref: device,
    }, undefined, controller.signal).then(data => {
      if (controller.signal.aborted) return;
      if (typeof data.message !== "string") throw new Error("Draft unavailable");
      current.current = { revision: revision(data), message: data.message };
      setOffer(data.message);
      setState("idle");
    }).catch(() => {
      if (!controller.signal.aborted) setState("failed");
    });
    return () => controller.abort();
  }, [network, device]);

  function flush(text: string) {
    window.clearTimeout(timer.current);
    const save = pending.current.then(async () => {
      const last = current.current;
      if (!last || last.message === text) return last?.revision;
      const data = await requestContextWorkspace("workspace-access", {
        ...request, update: { revision: last.revision, message: text },
      });
      current.current = { revision: revision(data), message: text };
      return current.current.revision;
    });
    pending.current = save.then(() => {}, () => {});
    return save;
  }

  function change(text: string) {
    display(text);
    if (!current.current) return;
    setState("saving");
    window.clearTimeout(timer.current);
    const id = window.setTimeout(() => {
      void flush(text).then(() => {
        if (timer.current === id) setState(text ? "saved" : "idle");
      }, () => {
        if (timer.current === id) setState("failed");
      });
    }, 350);
    timer.current = id;
  }

  function sent(next: unknown) {
    display("");
    current.current = typeof next === "string" ? { revision: next, message: "" } : undefined;
    setState(current.current ? "idle" : "failed");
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

  const notice = offer ? (
    <div className="space-y-2">
      <p>Unsent request on this device</p>
      <p className="line-clamp-2 break-words text-sm text-slate-600">{offer}</p>
      <div className="flex flex-wrap gap-2">
        <ActionButton disabled={state === "saving"} onClick={() => {
          display(offer);
          setOffer("");
          setState("saved");
        }}>Resume draft</ActionButton>
        <ActionButton variant="quiet" disabled={state === "saving"} onClick={() => void discard()}>Discard draft</ActionButton>
      </div>
      {state === "failed" && <p role="alert">Couldn’t discard this draft. Reopen the cluster to check it.</p>}
    </div>
  ) : state === "failed" ? (
    <p role="alert">Guard couldn’t save this draft. Copy your text before reloading.</p>
  ) : state === "saved" ? (
    <p className="text-sm text-slate-600">Draft saved on this device</p>
  ) : null;

  const field = <>
    {notice}
    {!offer && <textarea
      disabled={state === "loading"}
      ref={composer}
      aria-label="Message to agents"
      className="w-full rounded-lg border p-3 [field-sizing:content] min-h-24 max-h-64"
      rows={3}
      maxLength={4096}
      value={message}
      onChange={(e) => change(e.target.value)}
      placeholder="What should they work on together?"
    />}
  </>;
  return { message, flush, sent, field, recovering: !!offer };
}
