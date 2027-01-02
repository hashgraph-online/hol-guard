import { useEffect, useState } from "react";
import { requestContextWorkspace } from "./context-assistance/workspaces-api";
import { settable, startsGuard } from "./network-quick-run";

export type AppAsk = {
  state: "on" | "off" | "another_cluster";
  /** The apps that answer. */
  apps?: string[];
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

/** Whether your apps can ask this Cluster, and the way to stop them. */
export function useAppAsk(network: string | undefined, device: string | undefined) {
  const [asks, setAsks] = useState<AppAsk>();
  const [failed, setFailed] = useState(false);
  const [checked, setChecked] = useState(false);
  const [reads, setReads] = useState(0);
  useEffect(() => {
    setAsks(undefined);
    setChecked(false);
  }, [network, device]);
  useEffect(() => {
    if (!network || !device) return;
    const controller = new AbortController();
    // Older runtimes don’t know this question. The page works as before without it.
    void requestContextWorkspace("workspace", { action: "cluster_ask", network_id: network, device_ref: device }, undefined, controller.signal)
      .then(result => { if (!controller.signal.aborted) setAsks(result as AppAsk); }).catch(() => {})
      .finally(() => { if (!controller.signal.aborted) setChecked(true); });
    return () => controller.abort();
  }, [network, device, reads]);
  // Another window or app can change this at any time.
  const [again] = useState(() => () => setReads(count => count + 1));
  useReturn(again);
  async function stop() {
    setFailed(false);
    try {
      await requestContextWorkspace("workspace-access", { action: "stop_cluster_ask", network_id: network });
      setAsks({ state: "off" });
      again();
    } catch { setFailed(true); }
  }
  return { asks, checked, failed, stop };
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
