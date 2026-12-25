import { useState } from "react";
import { HiMiniArrowPath, HiMiniShieldCheck } from "react-icons/hi2";

import { guardAwareHref } from "../guard-api";
import { BrowserProtectionApiError, reportHold } from "./browser-area-api";
import type { BrowserHold, BrowserHoldOutcome } from "./browser-area-holds";
import { browserErrorMessage, intentLabel, type BrowserAreaDensity } from "./browser-area-model";
import { ACTION, Details, Row, RowList, Section } from "./browser-area-rows";

const OUTCOME: Record<BrowserHoldOutcome, string> = {
  held: "Not run",
  allowed: "You allowed it",
  blocked: "You blocked it",
  expired: "Not run, and too old to allow",
};

function holdName(hold: BrowserHold): string {
  return hold.intent === null ? "Search or open a web page" : intentLabel(hold.intent);
}

/** The review of a held step, where Allow once and Always allow are. */
function holdHref(hold: BrowserHold): string {
  const path = `/requests/${encodeURIComponent(hold.requestId)}`;
  return typeof window === "undefined" ? path : guardAwareHref(path);
}

function HoldRow(props: { hold: BrowserHold; density: BrowserAreaDensity }) {
  const { hold } = props;
  const [state, setState] = useState<"idle" | "saving" | "saved">(hold.report === null ? "idle" : "saved");
  const [error, setError] = useState<string | null>(null);
  const report = async () => {
    setState("saving");
    setError(null);
    try {
      await reportHold(hold.requestId);
      setState("saved");
    } catch (failure: unknown) {
      setState("idle");
      setError(failure instanceof BrowserProtectionApiError ? failure.code : "browser_request_failed");
    }
  };
  const name = holdName(hold);
  return (
    <Row
      icon={HiMiniShieldCheck}
      tone="safe"
      action={
        <div className="flex flex-wrap items-center gap-2">
          {hold.outcome === "held" ? (
            <a className={ACTION} href={holdHref(hold)} aria-label={`Review and allow: ${name}. ${hold.why}`}>
              Review and allow
            </a>
          ) : null}
          {state === "saved" ? null : (
            <button
              type="button"
              className={ACTION}
              disabled={state === "saving"}
              onClick={() => void report()}
              aria-label={`This was wrong: ${name}. ${hold.why}`}
            >
              {state === "saving" ? "Saving…" : "This was wrong"}
            </button>
          )}
        </div>
      }
    >
      <p className="font-medium text-brand-dark">{name}</p>
      <p className="mt-0.5 break-words text-sm text-brand-dark/75">{hold.why}</p>
      <p className="mt-1 text-sm text-brand-dark/70">
        {OUTCOME[hold.outcome]} · {hold.harness}
        {hold.heldAt === null ? "" : ` · ${new Date(hold.heldAt).toLocaleString()}`}
      </p>
      <p role="status" className={state === "saved" ? "mt-1 text-sm text-brand-dark/75" : "sr-only"}>
        {state === "saved" ? "Report saved on this device, without what the agent sent." : ""}
      </p>
      {error === null ? null : (
        <p role="alert" className="mt-1 text-sm font-medium text-brand-attention-text">
          Guard could not save the report. {browserErrorMessage(error)}
        </p>
      )}
      <Details
        density={props.density}
        advanced={hold.intent === null ? [] : [["Kind of action", hold.intent]]}
        developer={[
          ["Request", hold.requestId],
          ...(hold.report === null ? [] : ([["Report", JSON.stringify(hold.report)]] as Array<[string, string]>)),
        ]}
      />
    </Row>
  );
}

/** Steps Guard held on its own. Nobody was asked, so this is where a person finds and reverses one. */
export function HoldsSection(props: { holds: BrowserHold[]; density: BrowserAreaDensity; loadError: string | null; onRetry: () => void }) {
  const { holds, loadError } = props;
  if (holds.length === 0 && loadError === null) return null;
  return (
    <Section
      id="browser-holds"
      icon={HiMiniShieldCheck}
      title="Held by Guard"
      summary="Steps Guard did not run, without interrupting you. The agent was told why and what to do instead."
      count={holds.length}
    >
      {loadError === null ? null : (
        <div role="alert" className="mb-3 flex flex-wrap items-center gap-3 text-sm font-medium text-brand-attention-text">
          <p>Guard could not load the held steps. {browserErrorMessage(loadError)}</p>
          <button type="button" className={ACTION} onClick={props.onRetry}>
            <HiMiniArrowPath className="size-4" aria-hidden="true" />
            Retry
          </button>
        </div>
      )}
      <RowList>
        {holds.map((hold) => (
          <HoldRow key={hold.requestId} hold={hold} density={props.density} />
        ))}
      </RowList>
    </Section>
  );
}
