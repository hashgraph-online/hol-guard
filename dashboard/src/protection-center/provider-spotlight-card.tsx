import { useRef } from "react";
import { HiMiniArrowRight, HiMiniClock, HiMiniShieldCheck } from "react-icons/hi2";

import { followExtensionsLink, providerHref } from "../integrations/integrations-route";
import { useDiscoveryMeasurement } from "./discovery-measurement";
import { featuredWindowLabel, sponsoredCardLabel, type DiscoveryPlacement } from "./extensions-discover-model";
import type { ProviderPlacementCard } from "./provider-placements";

/** The paid label every placement carries, with the buyer's name and a time window when it has one. */
export function SponsorLine(props: { placement: DiscoveryPlacement; featured: boolean }) {
  const brand = props.placement.creative.brandName?.trim();
  const window = featuredWindowLabel(props.placement);
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <span className="guard-sponsor-label guard-sponsor-label-inverse" data-sponsored-label>
        {sponsoredCardLabel(props.featured)}
      </span>
      {brand ? (
        <span className="text-xs text-white/70">
          Paid for by <span className="font-semibold text-white">{brand}</span>
        </span>
      ) : null}
      {window ? (
        <span className="inline-flex items-center gap-1 text-xs text-white/70">
          <HiMiniClock className="size-3.5" aria-hidden="true" />
          {window}
        </span>
      ) : null}
    </div>
  );
}

/**
 * A paid provider listing on the spotlight shelf (BP-T141). It links to the provider's page and
 * nothing else: connecting still takes the person's own key through the connect dialog there.
 */
export function ProviderSpotlightCard(props: { card: ProviderPlacementCard; snapshotId: string | null }) {
  const ref = useRef<HTMLElement | null>(null);
  const { placement, provider, featured } = props.card;
  const recordOpen = useDiscoveryMeasurement(ref, props.snapshotId, placement, featured ? "extensions_featured" : "extensions_feed");
  const headline = placement.creative.headline?.trim() || provider.name;
  const href = providerHref(provider.id);
  return (
    <article
      ref={ref}
      className="guard-spotlight-card guard-spotlight-card-paid"
      data-testid={featured ? "discovery-featured-provider-card" : "discovery-sponsored-provider-card"}
      data-sponsored-placement-id={placement.publicPlacementId}
      data-provider-id={provider.id}
    >
      <div className="flex items-start gap-3">
        <span className="inline-flex size-10 shrink-0 items-center justify-center rounded-xl bg-white/10 text-white">
          <HiMiniShieldCheck className="size-5" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <SponsorLine placement={placement} featured={featured} />
          <h3 className="mt-2 text-balance text-lg font-semibold leading-snug tracking-tight text-white">{headline}</h3>
          <p className="mt-0.5 text-xs font-medium text-white/60">{provider.name} · Integration</p>
        </div>
      </div>
      <p className="line-clamp-3 text-sm leading-5 text-white/85">{placement.creative.body}</p>
      <div className="mt-auto">
        <a
          href={href}
          className="guard-discover-cta guard-discover-cta-inverse"
          onClick={(event) => {
            recordOpen();
            followExtensionsLink(event, href);
          }}
        >
          View integration
          <HiMiniArrowRight className="size-4" aria-hidden="true" />
        </a>
        <p className="mt-2 text-xs text-white/55">Paid placement. Nothing connects until you add your own key.</p>
      </div>
    </article>
  );
}
