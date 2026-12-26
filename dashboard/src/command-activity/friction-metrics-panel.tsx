import { useEffect, useState } from "react";

import { SegmentedControl } from "../approval-center-primitives";
import { fetchFrictionMetricsApi } from "../guard-api";
import {
  fetchFrictionMetrics,
  formatRunDuration,
  formatShare,
  FRICTION_WINDOW_DAYS,
  type FrictionByRung,
  type FrictionMetrics,
  type FrictionWindowDays,
} from "./friction-metrics";

type LoadState =
  | { kind: "loading"; previous: FrictionMetrics | null }
  | { kind: "ready"; data: FrictionMetrics }
  | { kind: "error"; previous: FrictionMetrics | null };

const WINDOW_OPTIONS = FRICTION_WINDOW_DAYS.map((days) => ({ value: String(days), label: `${days} days` }));

function Metric(props: { label: string; value: string; detail: string }) {
  return (
    <div className="border-l-2 border-slate-200 pl-3">
      <p className="text-xs font-medium text-slate-500">{props.label}</p>
      <p className="mt-1 text-xl font-semibold tabular-nums text-brand-dark">{props.value}</p>
      <p className="mt-0.5 text-xs text-slate-500">{props.detail}</p>
    </div>
  );
}

function windowText(days: number): string {
  return days === 1 ? "the last day" : `the last ${days} days`;
}

function rateText(rate: number | null): string {
  return rate === null ? "n/a" : rate.toLocaleString(undefined, { maximumFractionDigits: 1 });
}

function SandboxSplit(props: { split: FrictionByRung }) {
  const sides = [
    { label: "Sandbox off", side: props.split.sandboxOff },
    { label: "Sandbox on", side: props.split.sandboxOn },
  ];
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      {sides.map(({ label, side }) => (
        <Metric
          key={label}
          label={`Asks per 1,000 tool calls, ${label.toLowerCase()}`}
          value={rateText(side.asksPerThousandToolCalls)}
          detail={`${side.asks.toLocaleString()} asks over ${side.toolCalls.toLocaleString()} tool calls`}
        />
      ))}
    </div>
  );
}

function HarnessTable(props: { metrics: FrictionMetrics; harness: string | null }) {
  const rows = props.metrics.harnesses.filter((row) => props.harness === null || row.harness === props.harness);
  if (rows.length === 0) return null;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[20rem] text-left text-sm">
        <caption className="sr-only">Interruptions by harness</caption>
        <thead>
          <tr className="border-b border-slate-100 text-xs text-slate-500">
            <th scope="col" className="py-2 pr-3 font-medium">Harness</th>
            <th scope="col" className="py-2 pr-3 text-right font-medium">Tool calls</th>
            <th scope="col" className="py-2 pr-3 text-right font-medium">Asks per 1,000</th>
            <th scope="col" className="py-2 text-right font-medium">Re-issued calls</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.harness} className="border-b border-slate-50 last:border-0">
              <th scope="row" className="py-2 pr-3 font-medium text-brand-dark">{row.harness}</th>
              <td className="py-2 pr-3 text-right tabular-nums text-slate-600">{row.toolCalls.toLocaleString()}</td>
              <td className="py-2 pr-3 text-right tabular-nums text-slate-600">{rateText(row.asksPerThousandToolCalls)}</td>
              <td className="py-2 text-right tabular-nums text-slate-600">{row.reissueRoundTrips.toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * How often Guard interrupted the agent, and how the contained runs went,
 * from the same aggregate report `hol-guard metrics` prints.
 */
export function FrictionMetricsPanel(props: { harness?: string | null }) {
  const [days, setDays] = useState<FrictionWindowDays>(7);
  const [state, setState] = useState<LoadState>({ kind: "loading", previous: null });

  useEffect(() => {
    const controller = new AbortController();
    setState((current) => ({ kind: "loading", previous: current.kind === "ready" ? current.data : current.previous }));
    fetchFrictionMetrics(days, controller.signal, fetchFrictionMetricsApi).then(
      (data) => setState({ kind: "ready", data }),
      () => {
        if (controller.signal.aborted) return;
        setState((current) => ({ kind: "error", previous: current.kind === "ready" ? current.data : current.previous }));
      },
    );
    return () => controller.abort();
  }, [days]);

  const metrics = state.kind === "ready" ? state.data : state.previous;
  const runs = metrics?.containedRuns;

  return (
    <section className="min-w-0 space-y-4 rounded-lg border border-slate-200 bg-white p-4" aria-labelledby="friction-metrics-title">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="friction-metrics-title" className="font-mono text-[11px] font-semibold uppercase tracking-[0.22em] text-brand-blue">
            Interruptions
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            {props.harness ? "Totals cover every harness. The table shows this harness." : "How often Guard stopped the agent, and how sandboxed runs went."}
          </p>
        </div>
        <SegmentedControl
          options={WINDOW_OPTIONS}
          value={String(days)}
          onChange={(value) => setDays(Number(value) as FrictionWindowDays)}
        />
      </div>
      {metrics === null && state.kind === "loading" ? (
        <div className="guard-skeleton h-28 w-full" aria-label="Loading interruption metrics" />
      ) : null}
      {state.kind === "error" ? (
        <div className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900" role="status">
          {metrics
            ? `Refresh failed. Showing the last loaded metrics, for ${windowText(metrics.days)}.`
            : "Interruption metrics are unavailable."}
        </div>
      ) : null}
      {state.kind === "loading" && metrics && metrics.days !== days ? (
        <p className="text-xs text-slate-500" role="status">
          Loading {windowText(days)}. Showing {windowText(metrics.days)} until it arrives.
        </p>
      ) : null}
      {metrics && runs ? (
        <>
          {!metrics.windowFullyRetained ? (
            <p className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-700" role="status">
              Guard has pruned older records, so this window may count fewer events than happened.
            </p>
          ) : null}
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Metric
              label="Asks per 1,000 tool calls"
              value={rateText(metrics.asksPerThousandToolCalls)}
              detail={`${metrics.asks.toLocaleString()} asks over ${metrics.toolCalls.toLocaleString()} tool calls`}
            />
            <Metric
              label="Re-issued calls"
              value={metrics.reissueRoundTrips.toLocaleString()}
              detail="Calls the agent sent again to run them in the sandbox"
            />
            <Metric
              label="Contained runs"
              value={runs.finished.toLocaleString()}
              detail={`Median ${formatRunDuration(runs.p50Ms)}, p95 ${formatRunDuration(runs.p95Ms)}`}
            />
            <Metric
              label="Broken by the sandbox"
              value={formatShare(runs.boxInducedFailureRate)}
              detail={
                runs.capturedRuns === 0
                  ? "No run recorded its sandbox denials"
                  : `${runs.boxInducedFailures.toLocaleString()} of ${runs.capturedRuns.toLocaleString()} runs failed after a denial`
              }
            />
          </div>
          {metrics.byRung ? <SandboxSplit split={metrics.byRung} /> : null}
          <HarnessTable metrics={metrics} harness={props.harness ?? null} />
        </>
      ) : null}
    </section>
  );
}
