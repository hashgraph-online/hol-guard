import { HiMiniArrowPath } from "react-icons/hi2";

import { guardIsUnreachable } from "../home-runtime-error";
import { ServiceRecoveryPanel } from "../service-recovery-panel";
import { retryStatus, useAutomaticRetry, type AutomaticRetry } from "../use-automatic-retry";
import { EXTENSION_PANEL_CLASS } from "./protection-surface";

export function ExtensionsLoadingState(props: { label: string }) {
  return (
    <div className="grid min-h-[60vh] place-items-center" aria-busy="true">
      <div className="flex flex-col items-center gap-3">
        <div className="guard-skeleton h-8 w-48" />
        <p className="text-sm text-brand-dark/70">{props.label}</p>
        <HiMiniArrowPath
          className="size-7 animate-spin text-brand-blue motion-reduce:animate-none"
          aria-hidden="true"
        />
      </div>
    </div>
  );
}

type ExtensionsLoadErrorProps = {
  title: string;
  detail: string;
  reference?: string;
  /** Nothing answered at all, for a page whose `detail` no longer says so. */
  unreachable?: boolean;
  /**
   * Reads again and settles once that read is answered. The caller keeps this card
   * on screen until then: it runs the retries, so removing it would restart their schedule.
   */
  onRetry: () => Promise<unknown>;
};

/** What an Extensions page shows when it could not load. It keeps trying by itself. */
export function ExtensionsLoadError(props: ExtensionsLoadErrorProps) {
  const { onRetry } = props;
  // Held here, so a Guard that is starting up and switches between no answer and an error keeps one schedule.
  const retry = useAutomaticRetry(async () => { await onRetry(); });
  if (props.unreachable || guardIsUnreachable(props.detail)) {
    return (
      <div className="w-full" data-testid="extensions-load-error">
        <ServiceRecoveryPanel retry={retry} />
      </div>
    );
  }
  return <ExtensionsLoadErrorCard {...props} retry={retry} />;
}

function ExtensionsLoadErrorCard(props: ExtensionsLoadErrorProps & { retry: AutomaticRetry }) {
  const { retry } = props;
  return (
    <div className="w-full" data-testid="extensions-load-error">
      <div className={`${EXTENSION_PANEL_CLASS} guard-extensions-tone-danger`}>
        <h1 className="text-xl font-semibold text-red-950">{props.title}</h1>
        <p role="alert" className="mt-2 text-sm text-red-800">{props.detail}</p>
        <p className="mt-3 text-xs font-medium text-red-900">Local protection continues on this device. This page keeps trying on its own.</p>
        <p className="mt-1 text-xs tabular-nums text-red-900" data-testid="extensions-load-countdown">
          {retryStatus(retry.trying, retry.secondsLeft)}
        </p>
        {props.reference ? (
          <p className="mt-2 text-xs text-red-900">
            Reference: <span className="font-mono break-all">{props.reference}</span>
          </p>
        ) : null}
        <button
          type="button"
          onClick={retry.tryNow}
          className="mt-4 min-h-11 rounded-xl bg-red-800 px-4 text-sm font-semibold text-white"
        >
          Try again
        </button>
      </div>
    </div>
  );
}

export function ExtensionsNotFound(props: {
  title: string;
  detail: string;
  onBack: () => void;
}) {
  return (
    <div className="w-full" data-testid="extensions-not-found">
      <div className={`${EXTENSION_PANEL_CLASS} guard-extensions-tone-attention`}>
        <h1 className="font-semibold text-amber-950">{props.title}</h1>
        <p className="mt-2 text-sm text-amber-900">{props.detail}</p>
        <button
          type="button"
          onClick={props.onBack}
          className="mt-4 min-h-11 rounded-xl bg-brand-blue px-4 text-sm font-semibold text-white"
        >
          Back to Extensions
        </button>
      </div>
    </div>
  );
}
