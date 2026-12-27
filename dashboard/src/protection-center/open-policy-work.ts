import { createContext, useContext, useEffect } from "react";

import type { EffectiveExtensionControls } from "../extension-controls-api";

/** Called by an editor when work opens in it. The function it returns ends that work. */
export type ReportOpenPolicyWork = () => () => void;

export const OpenPolicyWorkContext = createContext<ReportOpenPolicyWork | null>(null);

/** Tells the page that an editor holds changes a background refresh must not replace. */
export function useReportOpenPolicyWork(open: boolean): void {
  const report = useContext(OpenPolicyWorkContext);
  useEffect(() => (open && report ? report() : undefined), [open, report]);
}

type ShownPolicy = {
  readonly catalog: { readonly catalog_digest: string };
  readonly effective: Pick<EffectiveExtensionControls, "revision" | "catalog_digest" | "health" | "global_lockdown" | "layers">;
};

/**
 * Whether a newer read leaves the policy an open edit or review was based on as
 * it is. An editor starts over when most of these change, and a save is built from
 * the layers, where a managed update moves nothing else. An answer that changes
 * one has to wait until that work is saved or discarded.
 */
export function samePolicyBase(shown: ShownPolicy, next: ShownPolicy): boolean {
  return shown.catalog.catalog_digest === next.catalog.catalog_digest
    && shown.effective.revision === next.effective.revision
    && shown.effective.catalog_digest === next.effective.catalog_digest
    && shown.effective.health === next.effective.health
    && shown.effective.global_lockdown === next.effective.global_lockdown
    && JSON.stringify(shown.effective.layers) === JSON.stringify(next.effective.layers);
}
