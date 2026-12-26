import {
  fetchFrictionMetrics,
  formatRunDuration,
  formatShare,
  normalizeFrictionMetrics,
  type FrictionWindowDays,
} from "./friction-metrics";

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function report(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: "guard-friction-metrics.v1",
    status: "ok",
    window: { since: "2026-01-01T00:00:00+00:00", until: "2026-01-08T00:00:00+00:00", days: 7 },
    retention: { windowFullyRetained: true },
    allTime: { asks: 9 },
    inWindow: {
      summary: { asks: 3, toolCalls: 1200, asksPerThousandToolCalls: 2.5, reissueRoundTrips: 4, excludedHarnesses: [] },
      harnesses: [
        { harness: "harness-a", toolCalls: 1000, asks: 2, asksPerThousandToolCalls: 2, reissueRoundTrips: 4, containmentReceipts: 4 },
        { harness: "harness-b", toolCalls: 200, asks: 1, asksPerThousandToolCalls: 5, reissueRoundTrips: 0 },
        { harness: "harness-rig", toolCalls: 50, asks: 0, asksPerThousandToolCalls: 0, reissueRoundTrips: 0, excludedFromSummary: true },
        { harness: "Not A Name/../x", toolCalls: 1, asks: 0, asksPerThousandToolCalls: 0, reissueRoundTrips: 0 },
      ],
      containedRuns: {
        finished: 10,
        durationMs: { p50: 340, p95: 1250 },
        denials: { capturedRuns: 8, boxInducedFailures: 1, boxInducedFailureRate: 0.125 },
      },
      askFamilies: [{ family: "synthetic-family", asks: 3 }],
      byRung: {
        sandboxOff: { toolCalls: 900, asks: 3, asksPerThousandToolCalls: 3.3 },
        sandboxOn: { toolCalls: 300, asks: 0, asksPerThousandToolCalls: 0 },
        rungs: [{ rung: 0, toolCalls: 900, asks: 3, asksPerThousandToolCalls: 3.3 }],
      },
    },
    ...overrides,
  };
}

const metrics = normalizeFrictionMetrics(report());
assert(metrics.days === 7, "days");
assert(metrics.asksPerThousandToolCalls === 2.5, "summary rate");
assert(metrics.reissueRoundTrips === 4, "summary re-issues");
assert(metrics.harnesses.length === 2, "excluded and malformed harness rows are dropped");
assert(metrics.harnesses[0]?.harness === "harness-a", "first harness kept");
assert(metrics.containedRuns.boxInducedFailureRate === 0.125, "box-induced rate");
assert(metrics.byRung?.sandboxOff.asksPerThousandToolCalls === 3.3, "sandbox-off rate");
assert(metrics.byRung?.sandboxOn.toolCalls === 300, "sandbox-on calls");
assert(!("rungs" in (metrics.byRung ?? {})), "per-rung rows are not carried to the panel");
assert(!("askFamilies" in metrics), "rule families are not carried to the panel");

for (const bad of [
  report({ schema: "other" }),
  report({ status: "unavailable" }),
  report({ window: { days: -1 } }),
  { ...report(), inWindow: { ...(report().inWindow as object), summary: { asks: "3", toolCalls: 1 } } },
]) {
  let threw = false;
  try {
    normalizeFrictionMetrics(bad);
  } catch {
    threw = true;
  }
  assert(threw, "malformed payloads are rejected");
}

const nullRates = normalizeFrictionMetrics(
  report({
    inWindow: {
      summary: { asks: 0, toolCalls: 0, asksPerThousandToolCalls: null },
      harnesses: [],
      containedRuns: {
        finished: 0,
        durationMs: { p50: null, p95: null },
        denials: { capturedRuns: 0, boxInducedFailures: 0, boxInducedFailureRate: null },
      },
    },
  }),
);
assert(nullRates.byRung === null, "an older daemon without the split reads as none");
assert(nullRates.asksPerThousandToolCalls === null, "no tool calls leaves the rate empty");
assert(nullRates.reissueRoundTrips === 0, "an older daemon without re-issues reads as zero");
assert(formatRunDuration(nullRates.containedRuns.p50Ms) === "–", "no runs, no duration");
assert(formatShare(nullRates.containedRuns.boxInducedFailureRate) === "n/a", "no captured runs, no share");
assert(formatRunDuration(340) === "340 ms", "milliseconds");
assert(formatRunDuration(1250) === "1.3 s", "seconds");
assert(formatShare(0.125) === "12.5%", "share");
assert(formatShare(0.5) === "50%", "whole share");

const requested: string[] = [];
const transport = async (input: RequestInfo) => {
  requested.push(String(input));
  return new Response(JSON.stringify(report()), { status: 200, headers: { "content-type": "application/json" } });
};
const fetched = await fetchFrictionMetrics(30, undefined, transport);
assert(fetched.toolCalls === 1200, "fetched report normalized");
assert(requested[0] === "/v1/metrics/friction?days=30", `request path ${requested[0]}`);

let rejected = false;
try {
  await fetchFrictionMetrics(5 as FrictionWindowDays, undefined, transport);
} catch {
  rejected = true;
}
assert(rejected && requested.length === 1, "an unsupported window never reaches the daemon");

const failing = async () => new Response(JSON.stringify({ error: "daemon_route_unavailable" }), { status: 503 });
let failed = false;
try {
  await fetchFrictionMetrics(7, undefined, failing);
} catch {
  failed = true;
}
assert(failed, "an unavailable store surfaces as an error");

console.log("friction metrics tests passed");
