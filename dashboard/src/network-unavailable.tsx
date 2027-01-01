import { ActionButton, EmptyState } from "./approval-center-primitives";
import { NetworkTurnOn, type SaveSettings } from "./network-turn-on";

export function NetworkUnavailable({ alphaEligible, joining, onNavigate, connection = "ready", onRetry, save = write => write() }: {
  connection?: "loading" | "error" | "ready"; onRetry?: () => void; alphaEligible: boolean | null | undefined; joining?: boolean;
  onNavigate: (path: string) => void; save?: SaveSettings;
}) {
  if (alphaEligible === undefined || (alphaEligible === null && connection === "loading")) return <p role="status">Checking Cluster access…</p>;
  if (alphaEligible === null) return <section>
    <h1 className="text-2xl font-semibold tracking-tight text-brand-dark">Clusters</h1>
    <p role="status" className="mt-2 text-sm text-slate-700">{connection !== "ready"
      ? "Your Clusters appear here once this window is connected to Guard."
      : "Guard couldn’t check whether Clusters is on."}</p>
    {connection === "ready" && onRetry && <div className="mt-4"><ActionButton variant="outline" onClick={onRetry}>Try again</ActionButton></div>}
  </section>;
  if (alphaEligible) return <NetworkTurnOn joining={joining} save={save} onNavigate={onNavigate} />;
  return <EmptyState title="Clusters are unavailable in this build" tone="teach"
    body="Clusters are available only in an eligible Guard alpha release. Stable builds cannot discover or enable this feature." />;
}
