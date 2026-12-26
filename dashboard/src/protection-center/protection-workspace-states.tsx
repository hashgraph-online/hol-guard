import { useEffect, useRef, useState } from "react";
import { HiMiniArrowPath } from "react-icons/hi2";

import { useGuardAwayNoticeShown } from "../guard-away-context";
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

/** What Guard answers while it still opens the extension list, which takes it some seconds after every start. */
const LIST_NOT_OPEN_YET = "catalog_read_model_unavailable";

/** How long Guard may keep answering that before the page calls it a fault. */
const STARTING_LIMIT_MS = 25_000;

/** What an Extensions page shows when it could not load. It keeps trying by itself. */
export function ExtensionsLoadError(props: ExtensionsLoadErrorProps) {
  const { onRetry } = props;
  // Held here, so a Guard that is starting up and switches between no answer and an error keeps one schedule.
  const notOpenYet = props.reference === LIST_NOT_OPEN_YET || props.detail === LIST_NOT_OPEN_YET;
  const startingSince = useRef<number | null>(null);
  const [stuck, setStuck] = useState(false);
  // No answer in between means Guard went away again, so its next start gets the full time.
  useEffect(() => {
    startingSince.current = notOpenYet ? Date.now() : null;
    setStuck(false);
  }, [notOpenYet]);
  const starting = notOpenYet && !stuck;
  const alreadyShown = useGuardAwayNoticeShown();
  const retry = useAutomaticRetry(async () => {
    await onRetry();
    // Judged only once Guard has answered: a try still under way may be the one that opens the list.
    // A list that opened, or a Guard that went away, takes this card or its start time away first.
    const since = startingSince.current;
    if (since !== null && Date.now() - since >= STARTING_LIMIT_MS) setStuck(true);
  }, { soon: starting });
  if (alreadyShown) return null;
  if (props.unreachable || guardIsUnreachable(props.detail)) {
    return (
      <div className="w-full" data-testid="extensions-load-error">
        <ServiceRecoveryPanel retry={retry} />
      </div>
    );
  }
  if (starting) return <ExtensionsStartingState />;
  return <ExtensionsLoadErrorCard {...props} retry={retry} />;
}

/** Runs `run` on the usual retry schedule while it is shown, for a page that keeps its last data on screen. */
export function RefreshWhileShown(props: { run: () => Promise<unknown> }) {
  const { run } = props;
  useAutomaticRetry(async () => { await run(); });
  return null;
}

/** Guard answers but has only just started. It needs nothing from the reader, so this offers nothing to press. */
function ExtensionsStartingState() {
  return (
    <section
      className="w-full rounded-2xl border border-brand-blue/15 bg-brand-blue/[0.03] p-5 sm:p-6"
      data-testid="extensions-starting"
    >
      <div className="flex items-start gap-3">
        <span className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-brand-blue/10 text-brand-blue" aria-hidden="true">
          <HiMiniArrowPath className="h-5 w-5 animate-spin motion-reduce:animate-none" />
        </span>
        <div className="min-w-0" role="status">
          <h1 className="text-lg font-semibold tracking-tight text-brand-dark">Guard is starting</h1>
          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-600">
            Your extensions open here on their own in a few seconds. You don't need to do anything.
          </p>
        </div>
      </div>
    </section>
  );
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
