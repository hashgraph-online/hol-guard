import { useEffect, useRef, type ReactNode } from "react";

import type { AppView } from "./approval-center-primitives";
import { GuardAwayContext, GuardReturnsContext } from "./guard-away-context";
import { RuntimeErrorState } from "./runtime-error-state";

/** Pages that already put the recovery card in place of their own content. */
const VIEWS_WITH_OWN_CARD: ReadonlySet<AppView> = new Set<AppView>([
  "home",
  "fleet",
  "app-detail",
  "policy",
  "supply-chain",
  "audit",
  "feed-health",
  "workspaces",
]);

type InboxState = {
  requests: { kind: "loading" } | { kind: "error" } | { kind: "ready"; items: readonly unknown[] };
  activeRequestId: string | null;
};

/** Whether the Inbox has nothing to show but its own recovery card. */
export function inboxShowsRecoveryCard(inbox: InboxState): boolean {
  if (inbox.requests.kind !== "ready") return inbox.requests.kind === "error";
  // An empty queue says nothing on its own while Guard's status cannot be read.
  return inbox.requests.items.length === 0 && inbox.activeRequestId === null;
}

export function guardAwayNoticeNeeded(
  view: AppView,
  runtimeKind: "loading" | "error" | "ready",
  inbox: InboxState,
): boolean {
  if (runtimeKind !== "error" || VIEWS_WITH_OWN_CARD.has(view)) return false;
  return view !== "inbox" || !inboxShowsRecoveryCard(inbox);
}

/**
 * Puts one recovery card above a page that keeps its content while Guard is
 * away. The page stays mounted, so nothing typed into it is lost, and its own
 * cards for the same outage stay quiet while they keep retrying.
 */
export function GuardAwayNotice(props: {
  view: AppView;
  runtime: { kind: "loading" } | { kind: "error"; message: string } | { kind: "ready" };
  inbox: InboxState;
  guardReturns?: number;
  onReconnectSession?: () => Promise<void> | void;
  onRefreshRuntime?: () => Promise<void> | void;
  children: ReactNode;
}) {
  const { runtime } = props;
  const answeredBefore = useRef(false);
  useEffect(() => {
    if (runtime.kind === "ready") answeredBefore.current = true;
  }, [runtime.kind]);
  const shown = guardAwayNoticeNeeded(props.view, runtime.kind, props.inbox);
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
      <GuardReturnsContext.Provider value={props.guardReturns ?? 0}>
        <GuardAwayContext.Provider value={shown}>{props.children}</GuardAwayContext.Provider>
      </GuardReturnsContext.Provider>
    </>
  );
}
