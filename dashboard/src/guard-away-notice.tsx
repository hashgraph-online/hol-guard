import { useEffect, useRef, type ReactNode } from "react";

import type { AppView } from "./approval-center-primitives";
import { GuardAwayContext } from "./guard-away-context";
import { RuntimeErrorState } from "./runtime-error-state";

/** Pages that already put the recovery card in place of their own content. */
const VIEWS_WITH_OWN_CARD: ReadonlySet<AppView> = new Set<AppView>([
  "home",
  "inbox",
  "fleet",
  "app-detail",
  "policy",
  "supply-chain",
  "audit",
  "feed-health",
  "workspaces",
]);

export function guardAwayNoticeNeeded(view: AppView, runtimeKind: "loading" | "error" | "ready"): boolean {
  return runtimeKind === "error" && !VIEWS_WITH_OWN_CARD.has(view);
}

/**
 * Puts one recovery card above a page that keeps its content while Guard is
 * away. The page stays mounted, so nothing typed into it is lost, and its own
 * cards for the same outage stay quiet while they keep retrying.
 */
export function GuardAwayNotice(props: {
  view: AppView;
  runtime: { kind: "loading" } | { kind: "error"; message: string } | { kind: "ready" };
  onReconnectSession?: () => Promise<void> | void;
  onRefreshRuntime?: () => Promise<void> | void;
  children: ReactNode;
}) {
  const { runtime } = props;
  const answeredBefore = useRef(false);
  useEffect(() => {
    if (runtime.kind === "ready") answeredBefore.current = true;
  }, [runtime.kind]);
  const shown = guardAwayNoticeNeeded(props.view, runtime.kind);
  return (
    <>
      {shown && runtime.kind === "error" ? (
        <div className="mb-6" data-testid="guard-away-notice">
          <RuntimeErrorState
            message={runtime.message}
            note={answeredBefore.current ? "Anything shown below is from before the connection was lost." : undefined}
            onReconnectSession={props.onReconnectSession}
            onRefreshRuntime={props.onRefreshRuntime}
          />
        </div>
      ) : null}
      <GuardAwayContext.Provider value={shown}>{props.children}</GuardAwayContext.Provider>
    </>
  );
}
