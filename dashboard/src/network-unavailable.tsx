import { ActionButton, EmptyState } from "./approval-center-primitives";

export function NetworkUnavailable({ alphaEligible, joining, onNavigate, connection = "ready", onRetry }: { connection?: "loading" | "error" | "ready"; onRetry?: () => void; alphaEligible: boolean | null | undefined; joining?: boolean; onNavigate: (path: string) => void }) {
  if (alphaEligible === undefined || (alphaEligible === null && connection === "loading")) return <p role="status">Checking Cluster access…</p>;
  if (alphaEligible === null) return <section>
    <h1 className="text-2xl font-semibold tracking-tight text-brand-dark">Clusters</h1>
    <p role="status" className="mt-2 text-sm text-slate-700">{connection !== "ready"
      ? "Your Clusters appear here once this window is connected to Guard."
      : "Guard couldn’t check whether Clusters is on."}</p>
    {connection === "ready" && onRetry && <div className="mt-4"><ActionButton variant="outline" onClick={onRetry}>Try again</ActionButton></div>}
  </section>;
  const settings = joining ? "/settings?section=experimental&returnTo=cluster-join" : "/settings?section=experimental";
  return <EmptyState
    title={alphaEligible ? "Enable Agent Clusters in Settings" : "Clusters are unavailable in this build"}
    body={!alphaEligible ? "Clusters are available only in an eligible Guard alpha release. Stable builds cannot discover or enable this feature."
      : joining ? "Turn on Agent Clusters and save your settings to continue. You’ll review the invite before you join."
      : "Open Settings → Experimental features to opt in. Guard keeps the feature idle until you enable it."}
    tone="teach"
    action={alphaEligible ? <ActionButton onClick={() => onNavigate(settings)}>Open Experimental features</ActionButton> : undefined}
  />;
}
