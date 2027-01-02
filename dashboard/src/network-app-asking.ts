import { useEffect, useState } from "react";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { requestContextWorkspace } from "./context-assistance/workspaces-api";
import { settable, startsGuard } from "./network-quick-run";

export type AppAsk = {
  state: "on" | "off" | "another_cluster";
  /** The apps that answer. */
  apps?: string[];
  inbox_until?: string | null;
  /** Asking is allowed, but Guard’s shared notes are off, so nothing can be asked. */
  paused?: boolean;
};

/** Calls back whenever someone returns to this window. */
function useReturn(back: () => void) {
  useEffect(() => {
    const visible = () => { if (document.visibilityState === "visible") back(); };
    window.addEventListener("focus", visible);
    document.addEventListener("visibilitychange", visible);
    return () => {
      window.removeEventListener("focus", visible);
      document.removeEventListener("visibilitychange", visible);
    };
  }, [back]);
}

/** Guard’s own answer that there is nothing to show: an older version, or a device that isn’t in this Cluster. Its codes carry a prefix, such as context_scope_denied. */
function nothingToShow(cause: unknown) {
  return cause instanceof ContextAssistanceApiError
    && ["invalid_context_input", "demo_unavailable", "request_invalid", "scope_denied"].some(code => cause.code.endsWith(code));
}

/** Whether your apps can ask this Cluster, and the way to stop them. */
export function useAppAsk(network: string | undefined, device: string | undefined) {
  const [asks, setAsks] = useState<AppAsk>();
  const [failed, setFailed] = useState(false);
  const [checked, setChecked] = useState(false);
  const [unread, setUnread] = useState(false);
  const [reads, setReads] = useState(0);
  useEffect(() => {
    setAsks(undefined);
    setChecked(false);
    setUnread(false);
  }, [network, device]);
  useEffect(() => {
    if (!network || !device) return;
    const controller = new AbortController();
    void requestContextWorkspace("workspace", { action: "cluster_ask", network_id: network, device_ref: device }, undefined, controller.signal)
      .then(result => {
        if (controller.signal.aborted) return;
        setAsks(result as AppAsk);
        setUnread(false);
      }).catch(cause => {
        if (controller.signal.aborted) return;
        const nothing = nothingToShow(cause);
        setUnread(!nothing);
        if (nothing) setAsks(undefined);
      })
      .finally(() => { if (!controller.signal.aborted) setChecked(true); });
    return () => controller.abort();
  }, [network, device, reads]);
  // Another window or app can change this at any time.
  const [again] = useState(() => () => setReads(count => count + 1));
  useReturn(again);
  useEffect(() => {
    if (!asks?.inbox_until) return;
    const remaining = Date.parse(asks.inbox_until) - Date.now();
    if (!Number.isFinite(remaining) || remaining <= 0) return;
    const timer = window.setTimeout(again, remaining + 1);
    return () => window.clearTimeout(timer);
  }, [asks?.inbox_until, again]);
  async function stop() {
    setFailed(false);
    try {
      await requestContextWorkspace("workspace-access", { action: "stop_cluster_ask", network_id: network });
      setAsks({ state: "off" });
      again();
    } catch { setFailed(true); }
  }
  return { asks, checked, unread, reread: again, failed, stop };
}

/**
 * Which of these apps have Guard in their settings, so they know how to ask.
 * `unclear` means Guard couldn’t look, which is not the same as none.
 */
export function useAskingApps(network: string, device: string, apps: string[], on: boolean) {
  const [found, setFound] = useState<{ apps: string[]; unclear: boolean }>();
  const [reads, setReads] = useState(0);
  const key = settable.filter(app => apps.includes(app)).join();
  useEffect(() => {
    if (!on) return setFound(undefined);
    const controller = new AbortController();
    const all = key ? key.split(",") : [];
    void Promise.all(all.map(app => startsGuard({ network, device }, app, controller.signal)))
      .then(states => {
        if (controller.signal.aborted) return;
        setFound(last => {
          // An app Guard couldn’t check this time keeps its last answer.
          const now = all.filter((app, index) => states[index] ?? last?.apps.includes(app));
          return { apps: now, unclear: !now.length && states.includes(undefined) };
        });
      });
    return () => controller.abort();
  }, [network, device, key, on, reads]);
  const [again] = useState(() => () => setReads(count => count + 1));
  useReturn(again);
  return { ...found, recheck: again };
}
