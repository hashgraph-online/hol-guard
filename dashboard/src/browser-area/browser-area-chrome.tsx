import { HiMiniAdjustmentsHorizontal, HiMiniCog6Tooth } from "react-icons/hi2";

import { BrandHero, BrandHeroBadge, BrandHeroFacts } from "../brand-hero";
import { followExtensionsLink } from "../integrations/integrations-route";
import {
  BROWSER_AREA_DENSITIES,
  BROWSER_SETTINGS_HREF,
  densityLabel,
  type BrowserAreaDensity,
  type BrowserHeroSummary,
} from "./browser-area-model";

/** The branded status at the top of the page: are agents reaching the person's own browser profile or not. */
export function BrowserHero(props: { summary: BrowserHeroSummary }) {
  const { summary } = props;
  return (
    <BrandHero
      tone={summary.tone}
      liveLabel={summary.liveLabel}
      ariaLabel="Browser protection status"
      testId="browser-area-hero"
      markOnSmall="inline"
      compact
    >
      <BrandHeroBadge tone={summary.tone}>{summary.badge}</BrandHeroBadge>
      <div className="max-w-2xl">
        <h2 className="guard-hero-title text-2xl font-semibold tracking-tight text-white sm:text-3xl">{summary.title}</h2>
        <p className="mt-3 max-w-xl text-base leading-relaxed text-white/80">{summary.detail}</p>
      </div>
      <BrandHeroFacts facts={summary.facts} />
    </BrandHero>
  );
}

/** One segmented choice for how much detail rows show. It never changes what Guard does. */
export function DensityControl(props: { density: BrowserAreaDensity; onSelect: (density: BrowserAreaDensity) => void }) {
  return (
    <fieldset className="inline-flex min-h-11 items-center gap-1 rounded-lg border border-brand-dark/15 bg-white p-1">
      <legend className="sr-only">How much detail to show</legend>
      <HiMiniAdjustmentsHorizontal className="ml-2 size-4 shrink-0 text-brand-dark/60" aria-hidden="true" />
      {BROWSER_AREA_DENSITIES.map((density) => (
        <label
          key={density}
          className={`inline-flex min-h-9 cursor-pointer items-center rounded-md px-3 text-sm font-medium transition-colors focus-within:ring-2 focus-within:ring-brand-blue/40 ${
            props.density === density ? "bg-brand-blue/10 text-brand-blue" : "text-brand-dark/75 hover:bg-slate-50"
          }`}
        >
          <input
            type="radio"
            name="browser-density"
            value={density}
            checked={props.density === density}
            onChange={() => props.onSelect(density)}
            className="sr-only"
          />
          {densityLabel(density)}
        </label>
      ))}
    </fieldset>
  );
}

/** Setup lives in Settings > Browser; the page keeps one quiet way there, styled like the other header actions. */
export function BrowserSettingsAction() {
  return (
    <a
      href={BROWSER_SETTINGS_HREF}
      data-testid="browser-settings-action"
      onClick={(event) => followExtensionsLink(event, BROWSER_SETTINGS_HREF)}
      className="guard-extensions-chip gap-1.5"
    >
      <HiMiniCog6Tooth className="size-4" aria-hidden="true" />
      Browser settings
    </a>
  );
}
