import { useEffect, useState } from "react";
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
let analyticsReturns = 0;

/** What was read before an outage does not count after it, also when no view was open as Guard came back. */
export function dropAnalyticsFromBefore(guardReturns: number): void {
  if (analyticsReturns === guardReturns) return;
  analyticsReturns = guardReturns;
  invalidateReceiptAnalyticsCache();
}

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

  useEffect(() => {
    if (!enabled) {
      setState({ kind: "idle" });
      return;
    }
    setState((current) => (current.kind === "ready" ? current : { kind: "loading" }));
    dropAnalyticsFromBefore(guardReturns);
    // A repeated read must not join one that hung.
    let force = false;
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
