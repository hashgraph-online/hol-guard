import { useState } from "react";

import { EXTENSION_PANEL_CLASS } from "../protection-center/protection-surface";
import { providerErrorMessage } from "./integrations-copy";
import { ProviderIntegrationApiError, undoProviderQuiet } from "./provider-integrations-api";

/**
 * The reasons a person stopped being asked about (BP-T177), each with Undo. Guard keeps the list;
 * this only shows it and asks Guard to restore the prompt, then reloads the page's detail.
 */
export function ProviderQuietedSection(props: {
  providerId: string;
  providerName: string;
  reasons: string[];
  onChanged: () => void;
}) {
  const [pending, setPending] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  if (props.reasons.length === 0) return null;
  const restore = async (code: string) => {
    setPending(code);
    setFailure(null);
    try {
      await undoProviderQuiet(props.providerId, code);
      props.onChanged();
    } catch (error: unknown) {
      setFailure(error instanceof ProviderIntegrationApiError ? error.code : "provider_request_failed");
    } finally {
      setPending(null);
    }
  };
  return (
    <section aria-labelledby="provider-quieted" className={EXTENSION_PANEL_CLASS}>
      <h2 id="provider-quieted" className="text-base font-semibold text-brand-dark">
        Reasons you stopped being asked about
      </h2>
      <p className="mt-1 text-sm text-brand-dark/70">
        Guard still records these from {props.providerName} as findings. Its own checks still ask. Undo to be asked again.
      </p>
      <ul className="mt-3 space-y-2">
        {props.reasons.map((code) => (
          <li key={code} className="flex min-h-11 flex-wrap items-center justify-between gap-3">
            <span className="font-mono text-sm text-brand-dark">{code}</span>
            <button
              type="button"
              disabled={pending !== null}
              aria-label={`Ask again about ${code}`}
              onClick={() => void restore(code)}
              className="min-h-11 rounded-xl border border-brand-dark/20 px-4 text-sm font-semibold text-brand-dark disabled:opacity-60"
            >
              {pending === code ? "Undoing…" : "Undo"}
            </button>
          </li>
        ))}
      </ul>
      {failure ? (
        <p role="alert" className="mt-2 text-sm text-red-700">
          {providerErrorMessage(failure)}
        </p>
      ) : null}
    </section>
  );
}
