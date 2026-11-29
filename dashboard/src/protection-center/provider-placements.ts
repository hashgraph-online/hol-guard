import { useEffect, useMemo, useState } from "react";

import { fetchProviderList, isProviderId, type ProviderSummary } from "../integrations/provider-integrations-api";
import { fetchDiscoveryPlacements } from "./discovery-family";
import { parseDiscoveryProjection, type DiscoveryPlacement } from "./extensions-discover-model";

/**
 * Provider placements from discovery v2 (BP-T141, PRD 6.10).
 *
 * The dashboard learns that a provider listing is paid only from a live, validated placement; no
 * manifest field says it. A placement is joined to the providers this Guard ships, so an id the
 * device does not know never renders as a paid card. A placement only changes where a provider is
 * listed and how it is labeled: it never enables, connects or configures anything.
 */
export interface ProviderPlacementCard {
  placement: DiscoveryPlacement;
  provider: ProviderSummary;
  /** Bought a featured product rather than a sponsored listing. */
  featured: boolean;
}

export function isProviderPlacement(placement: DiscoveryPlacement): boolean {
  return placement.extensionId.startsWith("provider.") && isProviderId(placement.extensionId);
}

/** Live provider placements joined to the local provider list, featured first, one per provider. */
export function joinProviderPlacements(
  placements: readonly DiscoveryPlacement[],
  providers: readonly ProviderSummary[],
  nowMs: number,
): ProviderPlacementCard[] {
  const byId = new Map(providers.map((provider) => [provider.id, provider]));
  const featured: ProviderPlacementCard[] = [];
  const sponsored: ProviderPlacementCard[] = [];
  const taken = new Set<string>();
  const live = placements.filter((placement) => {
    const ends = Date.parse(placement.endsAt);
    return isProviderPlacement(placement) && Number.isFinite(ends) && ends > nowMs;
  });
  // Featured placements claim their provider first, so a provider holding both keeps the featured one.
  for (const wantFeatured of [true, false]) {
    for (const placement of live) {
      if ((placement.product !== "sponsored") !== wantFeatured || taken.has(placement.extensionId)) continue;
      const provider = byId.get(placement.extensionId);
      if (!provider) continue;
      taken.add(provider.id);
      (wantFeatured ? featured : sponsored).push({ placement, provider, featured: wantFeatured });
    }
  }
  return [...featured, ...sponsored];
}

/** Provider ids with a live placement, for the sponsored label on the Integrations list. */
export function sponsoredProviderIds(cards: readonly ProviderPlacementCard[]): ReadonlySet<string> {
  return new Set(cards.map((card) => card.provider.id));
}

/**
 * Orders the shelf: paid extension cards keep the cells they bought, provider placements follow,
 * and organic cards fill what is left. Never more than `cellCount` cells.
 */
export function shelfCells<T extends { placement: unknown }>(
  cards: readonly T[],
  providerCards: readonly ProviderPlacementCard[],
  cellCount: number,
): Array<{ kind: "extension"; card: T } | { kind: "provider"; card: ProviderPlacementCard }> {
  const paid = cards.filter((card) => card.placement);
  const organic = cards.filter((card) => !card.placement);
  return [
    ...paid.map((card) => ({ kind: "extension" as const, card })),
    ...providerCards.map((card) => ({ kind: "provider" as const, card })),
    ...organic.map((card) => ({ kind: "extension" as const, card })),
  ].slice(0, cellCount);
}

/**
 * Joins live placements to the provider list. The list is read only when a placement names a
 * provider, so a feed with no provider placements costs no extra request.
 */
export function useProviderPlacements(placements: readonly DiscoveryPlacement[]): ProviderPlacementCard[] {
  const wanted = placements.some(isProviderPlacement);
  const [providers, setProviders] = useState<readonly ProviderSummary[]>([]);
  useEffect(() => {
    if (!wanted) return;
    let live = true;
    fetchProviderList().then(
      (list) => live && setProviders(list),
      () => live && setProviders([]),
    );
    return () => {
      live = false;
    };
  }, [wanted]);
  return useMemo(
    () => (wanted ? joinProviderPlacements(placements, providers, Date.now()) : []),
    [placements, providers, wanted],
  );
}

/** Provider ids holding a live placement right now. Expired and malformed placements never count. */
export function liveProviderPlacementIds(placements: readonly DiscoveryPlacement[], nowMs: number): ReadonlySet<string> {
  const ids = new Set<string>();
  for (const placement of placements) {
    const ends = Date.parse(placement.endsAt);
    if (isProviderPlacement(placement) && Number.isFinite(ends) && ends > nowMs) ids.add(placement.extensionId);
  }
  return ids;
}

/** How long one placements read answers for every card on the page: the snapshot lease. */
const SPONSOR_READ_TTL_MS = 30_000;
let sponsorRead: { at: number; placements: Promise<DiscoveryPlacement[]> } | null = null;

/**
 * Live placements, read through the daemon's projector, which validates them. Opt-out, an
 * unavailable feed, a session the daemon refuses and any failure read as none.
 */
async function readLivePlacements(fetchPlacements: () => Promise<Response>): Promise<DiscoveryPlacement[]> {
  try {
    const response = await fetchPlacements();
    if (!response.ok) return [];
    const parsed = parseDiscoveryProjection(await response.json().catch(() => null));
    if (!parsed || !parsed.policyAllowed || parsed.snapshot.state !== "ready" || !parsed.snapshot.enabled) return [];
    return parsed.snapshot.placements;
  } catch {
    return [];
  }
}

export function sharedLivePlacements(
  nowMs: number,
  fetchPlacements: () => Promise<Response> = fetchDiscoveryPlacements,
): Promise<DiscoveryPlacement[]> {
  if (!sponsorRead || nowMs - sponsorRead.at >= SPONSOR_READ_TTL_MS) {
    sponsorRead = { at: nowMs, placements: readLivePlacements(fetchPlacements) };
  }
  return sponsorRead.placements;
}

export function resetSharedLivePlacements(): void {
  sponsorRead = null;
}

/**
 * Provider ids a finding row may label "Sponsor" (BP-T142): only those with a live, validated
 * placement in the discovery feed. No manifest or card field can turn the label on, and with
 * discovery off nothing is labeled.
 */
export function useLiveSponsoredProviders(enabled: boolean): ReadonlySet<string> {
  const [ids, setIds] = useState<ReadonlySet<string>>(NO_IDS);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    const refresh = () => {
      void sharedLivePlacements(Date.now()).then((placements) => {
        if (live) setIds(liveProviderPlacementIds(placements, Date.now()));
      });
    };
    refresh();
    const timer = window.setInterval(refresh, SPONSOR_READ_TTL_MS);
    return () => {
      live = false;
      window.clearInterval(timer);
    };
  }, [enabled]);
  return enabled ? ids : NO_IDS;
}

const NO_IDS: ReadonlySet<string> = new Set();
