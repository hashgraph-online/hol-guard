import { useEffect, useRef, useState } from "react";
import type { GuardReceiptAnalytics } from "../guard-types";
import { fetchReceiptAnalytics } from "../guard-api";
import { useGuardReturnCount } from "../guard-away-context";
import { keepLoading } from "../use-panel-load";

const ANALYTICS_CACHE_TTL_MS = 60_000;

type AnalyticsCacheEntry = {
  data: GuardReceiptAnalytics;
  expiresAt: number;
};

let analyticsCache: AnalyticsCacheEntry | null = null;
let analyticsInflight: Promise<GuardReceiptAnalytics> | null = null;

export async function loadReceiptAnalyticsCached(force = false): Promise<GuardReceiptAnalytics> {
  if (!force && analyticsCache && analyticsCache.expiresAt > Date.now()) {
    return analyticsCache.data;
  }
  if (!force && analyticsInflight) {
    return analyticsInflight;
  }

  const request = fetchReceiptAnalytics()
    .then((data) => {
      // A newer read has started since, and this older answer must not outlive it.
      if (analyticsInflight === request) analyticsCache = { data, expiresAt: Date.now() + ANALYTICS_CACHE_TTL_MS };
      return data;
    })
    .finally(() => {
      if (analyticsInflight === request) analyticsInflight = null;
    });
  analyticsInflight = request;
  return request;
}

export function invalidateReceiptAnalyticsCache(): void {
  analyticsCache = null;
  analyticsInflight = null;
}

export type ReceiptAnalyticsState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "ready"; data: GuardReceiptAnalytics }
  | { kind: "error"; message: string };

export function useReceiptAnalytics(enabled: boolean): ReceiptAnalyticsState {
  const [state, setState] = useState<ReceiptAnalyticsState>(() =>
    enabled ? { kind: "loading" } : { kind: "idle" },
  );
  const guardReturns = useGuardReturnCount();
  const readReturns = useRef(guardReturns);

  useEffect(() => {
    if (!enabled) {
      setState({ kind: "idle" });
      return;
    }
    setState((current) => (current.kind === "ready" ? current : { kind: "loading" }));
    // A repeated read must not join one that hung, and one after an outage must not reuse the answer from before.
    let force = readReturns.current !== guardReturns;
    readReturns.current = guardReturns;
    return keepLoading({
      load: () => {
        const request = loadReceiptAnalyticsCached(force);
        force = true;
        return request;
      },
      onLoaded: (data) => setState({ kind: "ready", data }),
      onFailing: (reason) => {
        if (reason !== null) setState((current) => (current.kind === "ready" ? current : { kind: "error", message: reason }));
      },
    });
  }, [enabled, guardReturns]);

  return state;
}
