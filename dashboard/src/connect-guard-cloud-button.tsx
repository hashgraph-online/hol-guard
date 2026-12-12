import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { HiMiniCloudArrowUp } from "react-icons/hi2";

import { ActionButton } from "./approval-center-primitives";
import type { GuardCloudConnectStatusResponse } from "./guard-types";
import {
  safeCloudConnectUrl,
  startOrRecoverCloudConnect,
  startNetworkConsent,
  waitForAuthorizeUrl,
  waitForCloudConnection,
  type GuardCloudOpenStatus,
} from "./guard-cloud-connect-flow";
import {
  openPackageFirewallAuthorizeFallback,
  PACKAGE_FIREWALL_CONNECT_POPUP_BLOCKED_MESSAGE,
} from "./package-firewall-connect-browser";

export type GuardCloudConnectUiState =
  | { status: "idle" }
  | { status: "working" }
  | { status: "pending"; message: string; manualUrl: string | null; polling?: boolean }
  | { status: "connected" }
  | { status: "error"; message: string; manualUrl: string | null };

const SIGN_IN_PENDING_MESSAGE =
  "Sign-in is still pending. Complete it in the opened window, or open sign-in again.";

function cloudConnectErrorMessage(message: string): string {
  if (/CERTIFICATE_VERIFY_FAILED|certificate verify failed/i.test(message)) {
    return "Guard could not verify the secure connection to Guard Cloud. Check your network or proxy certificate settings and make sure Guard is up to date, then retry. Your local protection settings have not changed.";
  }
  return message;
}

function cloudConnectPendingMessage(opened: boolean): string {
  return opened
    ? "Complete sign-in in the opened window. This page will update automatically."
    : PACKAGE_FIREWALL_CONNECT_POPUP_BLOCKED_MESSAGE;
}

function connectOnlyPendingMessage(): string {
  return "Open sign-in to continue. This page will update automatically.";
}

function postWaitState(
  connectedStatus: GuardCloudConnectStatusResponse,
  fallbackUrl: string,
): GuardCloudConnectUiState {
  const flow = connectedStatus.connect_flow;
  if (connectedStatus.connect_required && flow?.state === "failed") {
    return {
      status: "error",
      message: flow.detail || "Guard Cloud sign-in could not finish. Try again.",
      manualUrl: safeCloudConnectUrl(flow.authorize_url) ?? safeCloudConnectUrl(flow.connect_url) ?? fallbackUrl,
    };
  }
  if (!connectedStatus.connect_required) {
    return { status: "connected" };
  }
  return {
    status: "pending",
    message: SIGN_IN_PENDING_MESSAGE,
    manualUrl: safeCloudConnectUrl(flow?.authorize_url) ?? fallbackUrl,
  };
}

export type GuardCloudConnectFlowDeps = {
  start: (signal: AbortSignal) => Promise<GuardCloudOpenStatus>;
  waitAuthorize: (
    status: GuardCloudOpenStatus,
    signal: AbortSignal,
  ) => Promise<GuardCloudOpenStatus>;
  waitConnection: typeof waitForCloudConnection;
  openAuthorize: typeof openPackageFirewallAuthorizeFallback;
};

const defaultGuardCloudConnectFlowDeps: GuardCloudConnectFlowDeps = {
  start: startOrRecoverCloudConnect,
  waitAuthorize: waitForAuthorizeUrl,
  waitConnection: waitForCloudConnection,
  openAuthorize: openPackageFirewallAuthorizeFallback,
};

/**
 * Runs the daemon-mediated Guard Cloud OAuth flow: start (or recover) the
 * connect request, wait for the daemon's authorize URL, open it, then poll
 * until the daemon reports the connection landed. Emits UI states as the flow
 * progresses; never rejects — failures arrive as an "error" state.
 */
export async function runGuardCloudConnectFlow(
  signal: AbortSignal,
  emit: (state: GuardCloudConnectUiState) => void,
  deps: GuardCloudConnectFlowDeps = defaultGuardCloudConnectFlowDeps,
): Promise<void> {
  const emitIfLive = (state: GuardCloudConnectUiState): void => {
    if (signal.aborted) return;
    if (deps.start === startNetworkConsent && state.status === "error") {
      emit({ status: "error", message: "Networks access wasn’t confirmed. Retry to review the request in Guard Cloud.", manualUrl: null });
      return;
    }
    emit(state);
  };

  emitIfLive({ status: "working" });
  try {
    const status = await deps.waitAuthorize(await deps.start(signal), signal);
    if (signal.aborted) return;
    if (!status.connect_required) {
      emitIfLive({ status: "connected" });
      return;
    }
    const flow = status.connect_flow;
    if (flow?.state === "failed" && deps.start === startNetworkConsent) {
      emitIfLive(postWaitState(status, flow.connect_url));
      return;
    }
    const authorizeUrl = safeCloudConnectUrl(flow?.authorize_url);
    if (flow && authorizeUrl) {
      const opened = deps.openAuthorize(authorizeUrl, flow.browser_opened);
      emitIfLive({
        status: "pending",
        polling: true,
        message: cloudConnectPendingMessage(opened),
        manualUrl: authorizeUrl,
      });
      const connectedStatus = await deps.waitConnection(status, { signal });
      if (signal.aborted) return;
      emitIfLive(postWaitState(connectedStatus, authorizeUrl));
      return;
    }
    const connectUrl = safeCloudConnectUrl(flow?.connect_url);
    if (flow && connectUrl) {
      emitIfLive({
        status: "pending",
        polling: true,
        message: connectOnlyPendingMessage(),
        manualUrl: connectUrl,
      });
      const connectedStatus = await deps.waitConnection(status, { signal });
      if (signal.aborted) return;
      emitIfLive(postWaitState(connectedStatus, connectUrl));
      return;
    }
    emitIfLive({
      status: "error",
      message: flow?.detail || "Guard could not start sign-in. Try again.",
      manualUrl: null,
    });
  } catch (error: unknown) {
    if (signal.aborted) return;
    emitIfLive({
      status: "error",
      message:
        error instanceof Error ? error.message : "Guard could not start sign-in. Try again.",
      manualUrl: null,
    });
  }
}

export function useGuardCloudConnect(
  deps: GuardCloudConnectFlowDeps = defaultGuardCloudConnectFlowDeps,
): { state: GuardCloudConnectUiState; startConnect: () => void } {
  const [state, setState] = useState<GuardCloudConnectUiState>({ status: "idle" });
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      controllerRef.current?.abort();
    };
  }, []);

  const startConnect = useCallback(() => {
    if (deps.start === startNetworkConsent && controllerRef.current) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    void runGuardCloudConnectFlow(controller.signal, setState, deps).finally(() => {
      if (controllerRef.current === controller) controllerRef.current = null;
    });
  }, [deps]);

  return { state, startConnect };
}

const networkConsentFlow = { ...defaultGuardCloudConnectFlowDeps, start: startNetworkConsent };

type ConnectGuardCloudButtonProps = {
  networkEnrollment?: boolean;
  label?: string;
  variant?: "primary" | "secondary" | "outline" | "ghost" | "quiet";
  workingLabel?: string;
  connectedLabel?: string;
  className?: string;
  onConnected?: () => void;
};

/**
 * Guard Cloud connect action that starts the daemon-mediated OAuth sign-in
 * flow instead of linking straight to the hol.org connect page.
 */
export function ConnectGuardCloudButton({
  networkEnrollment,
  label = "Connect Guard Cloud",
  variant = "secondary",
  workingLabel = "Starting sign-in…",
  connectedLabel = "Guard Cloud connected",
  className,
  onConnected,
}: ConnectGuardCloudButtonProps) {
  const { state, startConnect } = useGuardCloudConnect(networkEnrollment ? networkConsentFlow : undefined);
  const connected = state.status === "connected";

  const onConnectedRef = useRef(onConnected);
  onConnectedRef.current = onConnected;
  useEffect(() => {
    if (connected) onConnectedRef.current?.();
  }, [connected]);

  let buttonLabel = label;
  if (state.status === "working") {
    buttonLabel = workingLabel;
  } else if (state.status === "connected") {
    buttonLabel = connectedLabel;
  } else if (state.status === "error") {
    buttonLabel = "Retry connection";
  }

  let statusLine: ReactNode = null;
  if (state.status === "pending" || state.status === "error") {
    statusLine = (
      <span
        role="status"
        className={`flex flex-wrap items-center gap-1.5 text-sm leading-relaxed ${
          state.status === "error" ? "text-red-600" : "text-slate-500"
        }`}
      >
        <span className="min-w-0 [overflow-wrap:anywhere]">{cloudConnectErrorMessage(state.message)}</span>
        {state.manualUrl ? (
          <a
            href={state.manualUrl}
            target="_blank"
            rel="noreferrer"
            className="font-semibold text-brand-blue underline"
          >
            Open sign-in
          </a>
        ) : null}
      </span>
    );
  }

  return (
    <span className="inline-flex min-w-0 max-w-full flex-col items-start gap-2 sm:max-w-sm">
      <ActionButton
        variant={variant}
        onClick={startConnect}
        disabled={state.status === "working" || !!(networkEnrollment && state.status === "pending" && state.polling)}
        className={className}
      >
        <HiMiniCloudArrowUp className="mr-1.5 h-4 w-4" aria-hidden="true" />
        {buttonLabel}
      </ActionButton>
      {statusLine}
    </span>
  );
}
