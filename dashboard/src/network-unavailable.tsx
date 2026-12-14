import { ActionButton, EmptyState } from "./approval-center-primitives";

export function NetworkUnavailable({ alphaEligible, onNavigate }: { alphaEligible: boolean | null | undefined; onNavigate: (path: string) => void }) {
  if (alphaEligible === undefined) return <p role="status">Checking Network access…</p>;
  if (alphaEligible === null) return <p role="status">Could not check Network access. Reload to retry.</p>;
  return <EmptyState
    title={alphaEligible ? "Enable Agent Networks in Settings" : "Networks are unavailable in this build"}
    body={alphaEligible ? "Open Settings → Experimental features to opt in. Guard keeps the feature idle until you enable it." : "Networks are available only in an eligible Guard alpha release. Stable builds cannot discover or enable this feature."}
    tone="teach"
    action={alphaEligible ? <ActionButton onClick={() => onNavigate("/settings?section=experimental")}>Open Experimental features</ActionButton> : undefined}
  />;
}
