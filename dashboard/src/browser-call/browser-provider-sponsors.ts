import { useMemo } from "react";

import { fetchDiscoveryPlacements } from "../protection-center/discovery-family";
import type { DiscoveryPlacement } from "../protection-center/extensions-discover-model";
import { useDiscoveryFeed } from "../protection-center/extensions-discovery-feed";
import { livePlacementProviderIds } from "../protection-center/provider-placements";

const NO_PLACEMENTS: readonly DiscoveryPlacement[] = [];

/**
 * The providers a browser card may label "Sponsor" (BP-T142): those with a live placement in the
 * daemon's validated discovery feed, the same feed the Protection Center shelf reads. No manifest
 * field and no provider answer carries the label. With discovery turned off, offline or not ready,
 * the feed holds no placements, so nothing is labeled. The label never changes a finding, a
 * verdict or a choice.
 */
export function useSponsoredProviders(active: boolean): ReadonlySet<string> {
  const feed = useDiscoveryFeed(active, fetchDiscoveryPlacements);
  const placements = feed.status === "ready" ? feed.projection?.snapshot.placements ?? NO_PLACEMENTS : NO_PLACEMENTS;
  return useMemo(() => livePlacementProviderIds(placements, Date.now()), [placements]);
}
