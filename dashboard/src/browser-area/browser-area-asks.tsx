import { useCallback, useState } from "react";
import { HiMiniArrowPath, HiMiniClock } from "react-icons/hi2";

import { askAgain, BrowserProtectionApiError, type BrowserExpiredAsk } from "./browser-area-api";
import { browserErrorMessage, intentLabel, type BrowserAreaDensity } from "./browser-area-model";
import { ACTION, Details, Identifier, Row, RowList, Section } from "./browser-area-rows";

export type AskAgainState = { busy: string | null; error: string | null; askAgain: (requestId: string) => Promise<void> };

/** Ask again once, then reload the page so the card leaves this list and shows in the approval queue. */
export function useAskAgain(reload: () => void): AskAgainState {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(
    async (requestId: string) => {
      setBusy(requestId);
      setError(null);
      try {
        await askAgain(requestId);
        reload();
      } catch (failure: unknown) {
        setError(failure instanceof BrowserProtectionApiError ? failure.code : "browser_request_failed");
      } finally {
        setBusy(null);
      }
    },
    [reload],
  );
  return { busy, error, askAgain: run };
}

/**
 * BPN-T031: browser cards that expired with nobody answering. The agent was told the action was
 * held; asking again puts the same card back in the approval queue once, and never allows anything.
 */
export function ExpiredAsksSection(props: { asks: BrowserExpiredAsk[]; density: BrowserAreaDensity; state: AskAgainState }) {
  if (props.asks.length === 0) return null;
  const { busy, error } = props.state;
  return (
    <Section
      id="browser-expired-asks"
      icon={HiMiniClock}
      title="Expired asks"
      summary="Browser actions Guard held while nobody answered. Ask again to put the card back in your approval queue."
      count={props.asks.length}
    >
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
            action={
              ask.canAskAgain ? (
                <button
                  type="button"
                  className={ACTION}
                  disabled={busy !== null}
                  onClick={() => void props.state.askAgain(ask.requestId)}
                  aria-label={`Ask again: ${intentLabel(ask.intent)}${ask.site === null ? "" : ` on ${ask.site}`}`}
                >
                  <HiMiniArrowPath className="size-4" aria-hidden="true" />
                  {busy === ask.requestId ? "Asking…" : "Ask again"}
                </button>
              ) : (
                <span className="text-sm text-brand-dark/70">Already asked again</span>
              )
            }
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
