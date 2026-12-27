import { useCallback, useState } from "react";
import { HiMiniArrowPath, HiMiniClock } from "react-icons/hi2";

import { askAgain, BrowserProtectionApiError, type BrowserExpiredAsk } from "./browser-area-api";
import { browserErrorMessage, intentLabel, type BrowserAreaDensity } from "./browser-area-model";
import { ACTION, Details, Identifier, Row, RowList, Section } from "./browser-area-rows";

export type AskAgainState = {
  busy: string | null;
  error: string | null;
  /**
   * Cards already put back in the queue. The marker covers the stale row until the reload lands;
   * once Core reports the card as asked again (it expired again), the row shows that instead.
   */
  asked: ReadonlySet<string>;
  /** What the last successful ask did, for the page's polite status region. Empty until then. */
  announcement: string;
  askAgain: (ask: BrowserExpiredAsk) => Promise<void>;
};

/** The card in words, such as "Open a page on https://shop.example.test". */
function askName(ask: BrowserExpiredAsk): string {
  return ask.site === null ? intentLabel(ask.intent) : `${intentLabel(ask.intent)} on ${ask.site}`;
}

/**
 * The row's action: a card already put back reads as back in the queue, one
 * Core still lets you re-ask gets the button, and one that expired again reads
 * as already asked again.
 */
function AskAction(props: { ask: BrowserExpiredAsk; state: AskAgainState; asked: boolean; busy: string | null }) {
  const { ask, busy } = props;
  if (!ask.canAskAgain) return <span className="text-sm text-brand-dark/70">Already asked again</span>;
  if (props.asked) return <span className="text-sm text-brand-dark/70">Back in your approval queue</span>;
  return (
    <button
      type="button"
      className={ACTION}
      disabled={busy !== null}
      onClick={() => void props.state.askAgain(ask)}
      aria-label={`Ask again: ${askName(ask)}`}
    >
      <HiMiniArrowPath className="size-4" aria-hidden="true" />
      {busy === ask.requestId ? "Asking…" : "Ask again"}
    </button>
  );
}

/** Ask again once, then reload the page so the card leaves this list and shows in the approval queue. */
export function useAskAgain(reload: () => void): AskAgainState {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [asked, setAsked] = useState<ReadonlySet<string>>(() => new Set());
  const [announcement, setAnnouncement] = useState("");
  const run = useCallback(
    async (ask: BrowserExpiredAsk) => {
      const { requestId } = ask;
      setBusy(requestId);
      setError(null);
      setAnnouncement("");
      try {
        await askAgain(requestId);
        setAsked((previous) => new Set(previous).add(requestId));
        setAnnouncement(`${askName(ask)} is back in your approval queue.`);
        reload();
      } catch (failure: unknown) {
        setError(failure instanceof BrowserProtectionApiError ? failure.code : "browser_request_failed");
      } finally {
        setBusy(null);
      }
    },
    [reload],
  );
  return { busy, error, asked, announcement, askAgain: run };
}

/**
 * Says that a card went back in the queue. The page keeps this mounted outside the list, because
 * the reload that follows can remove the row, and the whole section, before a reader gets to it.
 */
export function AskAgainStatus(props: { announcement: string }) {
  return (
    <p role="status" aria-live="polite" className="sr-only">
      {props.announcement}
    </p>
  );
}

/**
 * BPN-T031: browser cards that expired with nobody answering. The agent was told the action was
 * held; asking again puts the same card back in the approval queue once, and never allows anything.
 */
export function ExpiredAsksSection(props: {
  asks: BrowserExpiredAsk[];
  density: BrowserAreaDensity;
  state: AskAgainState;
  loadError?: string | null;
  onRetry?: () => void;
}) {
  const loadError = props.loadError ?? null;
  if (props.asks.length === 0 && loadError === null) return null;
  const { busy, error, asked } = props.state;
  return (
    <Section
      id="browser-expired-asks"
      icon={HiMiniClock}
      title="Expired asks"
      summary="Browser actions Guard held while nobody answered. Ask again to put the card back in your approval queue."
      count={props.asks.length}
    >
      {loadError === null ? null : (
        <div role="alert" className="mb-3 flex flex-wrap items-center gap-3 text-sm font-medium text-brand-attention-text">
          <p>Guard could not load expired asks. {browserErrorMessage(loadError)}</p>
          {props.onRetry === undefined ? null : (
            <button type="button" className={ACTION} onClick={props.onRetry}>
              <HiMiniArrowPath className="size-4" aria-hidden="true" />
              Retry
            </button>
          )}
        </div>
      )}
      {error === null ? null : (
        <p role="alert" className="mb-3 text-sm font-medium text-brand-attention-text">
          {browserErrorMessage(error)}
        </p>
      )}
      <RowList>
        {props.asks.map((ask) => (
          <Row
            key={ask.requestId}
            icon={HiMiniClock}
            tone="attention"
            action={<AskAction ask={ask} state={props.state} asked={asked.has(ask.requestId)} busy={busy} />}
          >
            <p className="font-medium text-brand-dark">{intentLabel(ask.intent)}</p>
            {ask.site === null ? null : <Identifier>{ask.site}</Identifier>}
            <p className="mt-1 text-sm text-brand-dark/75">
              Requested by {ask.harness}
              {ask.expiredAt === null ? "" : ` · expired ${new Date(ask.expiredAt).toLocaleString()}`}
            </p>
            <Details density={props.density} advanced={[["Kind of action", ask.intent]]} developer={[["Request", ask.requestId]]} />
          </Row>
        ))}
      </RowList>
    </Section>
  );
}
