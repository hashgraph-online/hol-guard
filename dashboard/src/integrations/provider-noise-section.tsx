import { EXTENSION_PANEL_CLASS } from "../protection-center/protection-surface";
import type { ProviderNoise } from "./provider-integrations-api";

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/** The noise view (BP-T182): what this provider did to decisions recently. Guard counts; this only shows. */
export function ProviderNoiseSection(props: { noise: ProviderNoise }) {
  const { noise } = props;
  const rows = [
    { label: "Reviews it caused", value: noise.reviews },
    { label: "Of those, you allowed", value: noise.allowedThrough },
    { label: "Blocks", value: noise.blocks },
    { label: "Reviews held back by Observe", value: noise.wouldHaveReviewed },
  ];
  const quiet = noise.reviews + noise.blocks + noise.wouldHaveReviewed === 0 && noise.quietedReasonCodes.length === 0;
  return (
    <section aria-labelledby="provider-noise" className={EXTENSION_PANEL_CLASS}>
      <h2 id="provider-noise" className="text-base font-semibold text-brand-dark">
        Last {plural(noise.windowDays, "day", "days")}
      </h2>
      {quiet ? (
        <p className="mt-1 text-sm text-brand-dark/70">This provider has not changed any decision.</p>
      ) : (
        <>
          <dl className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
            {rows.map((row) => (
              <div key={row.label}>
                <dt className="text-xs text-brand-dark/60">{row.label}</dt>
                <dd className="text-lg font-semibold tabular-nums text-brand-dark">{row.value}</dd>
              </div>
            ))}
          </dl>
          {noise.quietedReasonCodes.length > 0 ? (
            <div className="mt-4">
              <p className="text-sm font-medium text-brand-dark">Shown only as findings</p>
              <ul className="mt-1 space-y-1 text-sm text-brand-dark/80">
                {noise.quietedReasonCodes.map((entry) => (
                  <li key={entry.code}>
                    <span className="font-mono">{entry.code}</span> · {plural(entry.count, "time", "times")}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}
