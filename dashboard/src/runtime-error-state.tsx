import { useEffect, useRef, useState, type ReactNode } from "react";
import { ActionButton, EmptyState } from "./approval-center-primitives";
import { runtimeErrorKind, sessionLostCopy } from "./home-runtime-error";
import type { GuardRuntimeSnapshot } from "./guard-types";
import { ServiceRecoveryPanel } from "./service-recovery-panel";
import { withDeadline } from "./use-automatic-retry";

type RuntimeErrorActions = {
  onReconnectSession?: () => Promise<void> | void;
  onRefreshRuntime?: () => Promise<void> | void;
};

const AUTOMATIC_SIGN_IN_INTERVAL_MS = 60_000;
let lastAutomaticSignIn: number | null = null;

/** One automatic sign-in a minute across every page, so a refused session never loops. */
export function automaticSignInDue(now: number, last: number | null): boolean {
  return last === null || now - last >= AUTOMATIC_SIGN_IN_INTERVAL_MS;
}

function SessionLostState({ onReconnectSession }: Pick<RuntimeErrorActions, "onReconnectSession">) {
  const [reconnecting, setReconnecting] = useState(
    () => onReconnectSession !== undefined && automaticSignInDue(Date.now(), lastAutomaticSignIn),
  );
  const mounted = useRef(true);

  const reconnect = async () => {
    setReconnecting(true);
    try {
      // One slow page must not keep the button away once signing in is done.
      await withDeadline(Promise.resolve(onReconnectSession?.()));
    } catch {
      // The panel falls back to the Reconnect button below.
    } finally {
      if (mounted.current) setReconnecting(false);
    }
  };

  useEffect(() => {
    mounted.current = true;
    if (reconnecting && automaticSignInDue(Date.now(), lastAutomaticSignIn)) {
      lastAutomaticSignIn = Date.now();
      void reconnect();
    }
    return () => {
      mounted.current = false;
    };
    // Runs once per mount: later tries belong to the button.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const copy = sessionLostCopy(reconnecting);
  return (
    <div aria-live="polite">
      <EmptyState
        title={copy.title}
        body={copy.body}
        action={reconnecting || onReconnectSession === undefined
          ? undefined
          : <ActionButton onClick={() => void reconnect()}>Reconnect</ActionButton>}
        tone="teach"
      />
    </div>
  );
}

/**
 * What a page shows in place of its content when the dashboard cannot read
 * Guard's local state: either this window lost its signed session, or the
 * local service stopped answering. Both recover on their own first.
 */
export function RuntimeErrorState(props: RuntimeErrorActions & { message: string; note?: string }) {
  if (runtimeErrorKind(props.message) === "session") {
    return <SessionLostState onReconnectSession={props.onReconnectSession} />;
  }
  return <ServiceRecoveryPanel note={props.note} onRetryConnection={props.onRefreshRuntime} />;
}

/**
 * Renders a page that needs the runtime snapshot, and says why when there is
 * none, so losing the local service never leaves a blank page.
 */
export function RuntimeGate(
  props: RuntimeErrorActions & {
    runtime:
      | { kind: "loading" }
      | { kind: "error"; message: string }
      | { kind: "ready"; snapshot: GuardRuntimeSnapshot };
    loading: ReactNode;
    children: (snapshot: GuardRuntimeSnapshot) => ReactNode;
  },
) {
  if (props.runtime.kind === "ready") return <>{props.children(props.runtime.snapshot)}</>;
  if (props.runtime.kind === "loading") return <>{props.loading}</>;
  return (
    <RuntimeErrorState
      message={props.runtime.message}
      onReconnectSession={props.onReconnectSession}
      onRefreshRuntime={props.onRefreshRuntime}
    />
  );
}
