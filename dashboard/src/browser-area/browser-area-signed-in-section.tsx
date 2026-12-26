import { useCallback, useEffect, useRef, useState } from "react";
import { HiMiniArrowPath, HiMiniUserCircle } from "react-icons/hi2";

import { BrowserProtectionApiError } from "./browser-area-api";
import { browserErrorMessage } from "./browser-area-model";
import { ACTION, Empty, Row, RowList, Section } from "./browser-area-rows";
import { fetchSignedIn, forgetSignedIn, signedInUse, type SignedInSite } from "./browser-area-signed-in";

const codeOf = (failure: unknown) => (failure instanceof BrowserProtectionApiError ? failure.code : "browser_request_failed");

function SignedInRow(props: { held: SignedInSite; onForgotten: (site: string) => void }) {
  const { held } = props;
  const [state, setState] = useState<"idle" | "confirm" | "forgetting">("idle");
  // After "Keep" or an error the first button takes the focus back, so the keyboard keeps its place.
  const [asked, setAsked] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const forget = async () => {
    setState("forgetting");
    setError(null);
    try {
      await forgetSignedIn(held.site);
      props.onForgotten(held.site);
    } catch (failure: unknown) {
      setError(codeOf(failure));
      setState("idle");
    }
  };
  return (
    <Row
      icon={HiMiniUserCircle}
      action={
        state === "idle" ? (
          <button
            type="button"
            autoFocus={asked}
            className={ACTION}
            onClick={() => {
              setAsked(true);
              setState("confirm");
            }}
            aria-label={`Forget the sign-in for ${held.site}`}
          >
            Forget
          </button>
        ) : (
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              autoFocus
              className={ACTION}
              disabled={state === "forgetting"}
              onClick={() => void forget()}
              aria-label={`Forget the sign-in for ${held.site} now`}
            >
              {state === "forgetting" ? "Forgetting…" : "Forget sign-in"}
            </button>
            <button type="button" className={ACTION} disabled={state === "forgetting"} onClick={() => setState("idle")}>
              Keep
            </button>
          </div>
        )
      }
    >
      <p className="break-words font-medium text-brand-dark">{held.site}</p>
      <p className="mt-0.5 text-sm text-brand-dark/75">{signedInUse(held)}</p>
      {error === null ? null : (
        <p role="alert" className="mt-1 text-sm font-medium text-brand-attention-text">
          The sign-in was not forgotten. {browserErrorMessage(error)}
        </p>
      )}
    </Row>
  );
}

/** The sites agents stay signed in on. `null` with no error is a Core without the route, or a list still loading. */
export function SignedInSites(props: {
  sites: SignedInSite[] | null;
  loadError: string | null;
  forgotten: string | null;
  onForgotten: (site: string) => void;
  onRetry: () => void;
}) {
  const { sites, loadError, forgotten } = props;
  if (sites === null && loadError === null) return null;
  return (
    <Section
      id="browser-signed-in"
      icon={HiMiniUserCircle}
      title="Signed-in sites"
      summary="Agents start signed in on these sites. Paying, sending and deleting still ask you."
      count={sites?.length}
    >
      <p role="status" className={forgotten === null ? "sr-only" : "mb-3 text-sm font-medium text-brand-dark"}>
        {forgotten === null ? "" : `Forgot ${forgotten}. Agents already at work stay signed in until their browser closes.`}
      </p>
      {sites === null ? (
        <div role="alert" className="flex flex-wrap items-center gap-3 text-sm font-medium text-brand-attention-text">
          <p>Guard could not load your signed-in sites. {browserErrorMessage(loadError ?? "")}</p>
          <button type="button" className={ACTION} onClick={props.onRetry}>
            <HiMiniArrowPath className="size-4" aria-hidden="true" />
            Retry
          </button>
        </div>
      ) : sites.length === 0 ? (
        <Empty icon={HiMiniUserCircle}>After you sign in for an agent, you can choose to stay signed in there.</Empty>
      ) : (
        <RowList>
          {sites.map((held) => (
            <SignedInRow key={held.site} held={held} onForgotten={props.onForgotten} />
          ))}
        </RowList>
      )}
    </Section>
  );
}

/** Loads the list itself, and again whenever the page's own data is read again. */
export function SignedInSection(props: { revision: unknown }) {
  const [sites, setSites] = useState<SignedInSite[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [forgotten, setForgotten] = useState<string | null>(null);
  const generation = useRef(0);
  const read = useCallback(async () => {
    generation.current += 1;
    const started = generation.current;
    try {
      const next = await fetchSignedIn();
      if (started !== generation.current) return;
      setSites(next);
      setLoadError(null);
    } catch (failure: unknown) {
      if (started !== generation.current) return;
      setSites(null);
      setLoadError(codeOf(failure));
    }
  }, []);
  useEffect(() => {
    void read();
    return () => {
      generation.current += 1;
    };
  }, [read, props.revision]);
  return (
    <SignedInSites
      sites={sites}
      loadError={loadError}
      forgotten={forgotten}
      onForgotten={(site) => {
        setForgotten(site);
        void read();
      }}
      onRetry={() => void read()}
    />
  );
}
