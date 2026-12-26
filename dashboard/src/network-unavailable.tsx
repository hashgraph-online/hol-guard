import { ActionButton, EmptyState } from "./approval-center-primitives";

export function NetworkUnavailable({ alphaEligible, joining, onNavigate }: { alphaEligible: boolean | null | undefined; joining?: boolean; onNavigate: (path: string) => void }) {
  if (alphaEligible === undefined) return <p role="status">Checking Cluster access…</p>;
  if (alphaEligible === null) return <p role="status">Could not check Cluster access. Reload to retry.</p>;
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
