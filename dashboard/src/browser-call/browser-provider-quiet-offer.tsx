import { useState } from "react";
import type { GuardBrowserQuietOfferV1 } from "../guard-types";
import { ProviderIntegrationApiError, quietProviderReason } from "../integrations/provider-integrations-api";

export type QuietReason = (providerId: string, reasonCode: string) => Promise<boolean>;

type OfferState = "idle" | "busy" | "done" | "gone" | "failed";

const OFFER_BUTTON =
  "rounded-md text-xs font-medium text-brand-blue underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 disabled:opacity-60";

/**
 * "Stop asking for this reason" on a provider row (BP-T177, PRD 6.12). Core offers it after the person
 * allowed three reviews for the same provider and reason in seven days. Choosing it only lowers that
 * reason to observe for later actions: it never answers the card it sits on, and the Integrations
 * page can undo it.
 */
export function ProviderQuietOffer(props: {
  providerId: string;
  providerName: string;
  offer: GuardBrowserQuietOfferV1;
  quiet?: QuietReason;
}) {
  const [state, setState] = useState<OfferState>("idle");
  const quiet = props.quiet ?? quietProviderReason;

  async function choose() {
    setState("busy");
    try {
      setState((await quiet(props.providerId, props.offer.reason_code)) ? "done" : "failed");
    } catch (error) {
      // A 409 means the offer lapsed or the reason is quieted already: nothing to retry.
      setState(error instanceof ProviderIntegrationApiError && error.status === 409 ? "gone" : "failed");
    }
  }

  if (state === "done") {
    return (
      <p role="status" className="mt-1 text-xs text-brand-dark/70">
        Guard will stop asking for “{props.offer.reason_label}” from {props.providerName}. Undo it on the provider&rsquo;s page in Settings &gt; Browser.
      </p>
    );
  }
  if (state === "gone") {
    return (
      <p role="status" className="mt-1 text-xs text-brand-dark/60">
        This offer is no longer available.
      </p>
    );
  }
  return (
    <div className="mt-1 flex flex-wrap items-center gap-x-2">
      <button type="button" className={OFFER_BUTTON} disabled={state === "busy"} onClick={() => void choose()}>
        Stop asking for “{props.offer.reason_label}” from {props.providerName}
      </button>
      {state === "failed" && (
        <span role="alert" className="text-xs text-brand-danger">
          Could not change this. Try again.
        </span>
      )}
    </div>
  );
}
