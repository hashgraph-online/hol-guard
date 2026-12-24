import { EXTENSION_PANEL_CLASS } from "../protection-center/protection-surface";
import { capabilityLabel } from "./integrations-copy";
import type { ProviderComparison } from "./provider-integrations-api";

function progress(row: ProviderComparison): string {
  return row.compared < row.needed
    ? `${row.compared} of ${row.needed} answers compared. It can start asking after ${row.needed}.`
    : `${row.compared} answers compared. You can let it ask now.`;
}

/** The trial of a new provider (BPN-T100): its answers beside Guard's, before it may add a question. */
export function ProviderTrialSection(props: { comparisons: ProviderComparison[] }) {
  if (props.comparisons.length === 0) return null;
  return (
    <section aria-labelledby="provider-trial" className={EXTENSION_PANEL_CLASS}>
      <h2 id="provider-trial" className="text-base font-semibold text-brand-dark">Trial</h2>
      <p className="mt-1 text-sm text-brand-dark/70">
        Guard records these answers and compares them with its own decisions. They do not change what Guard does.
      </p>
      <ul className="mt-3 space-y-4">
        {props.comparisons.map((row) => (
          <li key={row.capability}>
            <p className="text-sm font-medium text-brand-dark">{capabilityLabel(row.capability)}</p>
            <p className="text-sm text-brand-dark/70">{progress(row)}</p>
            {row.compared > 0 ? (
              <dl className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-3">
                {[
                  { label: "Agreed with Guard", value: row.agreed },
                  { label: "Questions it would add", value: row.providerOnly },
                  { label: "Stops it had no warning for", value: row.guardOnly },
                ].map((entry) => (
                  <div key={entry.label}>
                    <dt className="text-xs text-brand-dark/70">{entry.label}</dt>
                    <dd className="text-lg font-semibold tabular-nums text-brand-dark">{entry.value}</dd>
                  </div>
                ))}
              </dl>
            ) : null}
          </li>
        ))}
      </ul>
    </section>
  );
}
