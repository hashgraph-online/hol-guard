import { HiMiniChevronDown } from "react-icons/hi2";
import { SecurityBoundaryFigure } from "./security-boundary-figure";
import type { VaultBackendId } from "./types";

type VaultEducationProps = {
  backend: VaultBackendId;
  backendAvailable: boolean | null;
};

export function VaultEducation({
  backend,
  backendAvailable,
}: VaultEducationProps) {
  return (
    <section
      aria-labelledby="vault-education-summary"
      className="rounded-2xl border border-brand-dark/10 bg-white"
    >
      <details className="group">
        <summary
          id="vault-education-summary"
          className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-4 rounded-2xl px-5 py-4 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 focus-visible:ring-offset-2 sm:px-7 [&::-webkit-details-marker]:hidden"
        >
          <span className="min-w-0">
            <span className="block text-base font-semibold tracking-tight text-brand-dark">
              How Vault keeps keys out of agent reach
            </span>
            <span className="mt-0.5 block text-xs leading-5 text-brand-dark/65">
              The boundary figure, three claims, and the honest limit — for when
              you want the proof.
            </span>
          </span>
          <HiMiniChevronDown
            className="h-5 w-5 shrink-0 text-brand-dark/50 transition-transform duration-200 group-open:rotate-180"
            aria-hidden="true"
          />
        </summary>
        <div className="border-t border-brand-dark/10 px-5 pb-6 pt-6 sm:px-7">
          <SecurityBoundaryFigure
            backend={backend}
            backendAvailable={backendAvailable}
          />
          <p className="mt-6 border-t border-brand-dark/10 pt-4 text-xs leading-5 text-brand-dark/65">
            <span className="font-semibold text-brand-dark">Coming next:</span>{" "}
            running a command with a saved key filled in after you approve it,
            so the agent gets the result but never the key.
          </p>
        </div>
      </details>
    </section>
  );
}
