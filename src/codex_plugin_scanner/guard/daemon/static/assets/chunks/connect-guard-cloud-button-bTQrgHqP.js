import { bk as openPackageFirewallAuthorizeFallback, bl as waitForCloudConnection, bh as waitForAuthorizeUrl, bi as startOrRecoverCloudConnect, r as reactExports, j as jsxRuntimeExports, A as ActionButton, gf as HiMiniCloudArrowUp, gs as startNetworkConsent, bj as safeCloudConnectUrl, g5 as PACKAGE_FIREWALL_CONNECT_POPUP_BLOCKED_MESSAGE } from "../guard-dashboard.js";
const SIGN_IN_PENDING_MESSAGE = "Sign-in is still pending. Complete it in the opened window, or open sign-in again.";
function cloudConnectErrorMessage(message) {
  if (/CERTIFICATE_VERIFY_FAILED|certificate verify failed/i.test(message)) {
    return "Guard could not verify the secure connection to Guard Cloud. Check your network or proxy certificate settings and make sure Guard is up to date, then retry. Your local protection settings have not changed.";
  }
  return message;
}
function cloudConnectPendingMessage(opened) {
  return opened ? "Complete sign-in in the opened window. This page will update automatically." : PACKAGE_FIREWALL_CONNECT_POPUP_BLOCKED_MESSAGE;
}
function connectOnlyPendingMessage() {
  return "Open sign-in to continue. This page will update automatically.";
}
function postWaitState(connectedStatus, fallbackUrl) {
  const flow = connectedStatus.connect_flow;
  if (connectedStatus.connect_required && flow?.state === "failed") {
    return {
      status: "error",
      message: flow.detail || "Guard Cloud sign-in could not finish. Try again.",
      manualUrl: safeCloudConnectUrl(flow.authorize_url) ?? safeCloudConnectUrl(flow.connect_url) ?? fallbackUrl
    };
  }
  if (!connectedStatus.connect_required) {
    return { status: "connected" };
  }
  return {
    status: "pending",
    message: SIGN_IN_PENDING_MESSAGE,
    manualUrl: safeCloudConnectUrl(flow?.authorize_url) ?? fallbackUrl
  };
}
const defaultGuardCloudConnectFlowDeps = {
  start: startOrRecoverCloudConnect,
  waitAuthorize: waitForAuthorizeUrl,
  waitConnection: waitForCloudConnection,
  openAuthorize: openPackageFirewallAuthorizeFallback
};
async function runGuardCloudConnectFlow(signal, emit, deps = defaultGuardCloudConnectFlowDeps) {
  const emitIfLive = (state) => {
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
        manualUrl: authorizeUrl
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
        manualUrl: connectUrl
      });
      const connectedStatus = await deps.waitConnection(status, { signal });
      if (signal.aborted) return;
      emitIfLive(postWaitState(connectedStatus, connectUrl));
      return;
    }
    emitIfLive({
      status: "error",
      message: flow?.detail || "Guard could not start sign-in. Try again.",
      manualUrl: null
    });
  } catch (error) {
    if (signal.aborted) return;
    emitIfLive({
      status: "error",
      message: error instanceof Error ? error.message : "Guard could not start sign-in. Try again.",
      manualUrl: null
    });
  }
}
function useGuardCloudConnect(deps = defaultGuardCloudConnectFlowDeps) {
  const [state, setState] = reactExports.useState({ status: "idle" });
  const controllerRef = reactExports.useRef(null);
  reactExports.useEffect(() => {
    return () => {
      controllerRef.current?.abort();
    };
  }, []);
  const startConnect = reactExports.useCallback(() => {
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
function ConnectGuardCloudButton({
  networkEnrollment,
  label = "Connect Guard Cloud",
  variant = "secondary",
  workingLabel = "Starting sign-in…",
  connectedLabel = "Guard Cloud connected",
  className,
  onConnected
}) {
  const { state, startConnect } = useGuardCloudConnect(networkEnrollment ? networkConsentFlow : void 0);
  const connected = state.status === "connected";
  const onConnectedRef = reactExports.useRef(onConnected);
  onConnectedRef.current = onConnected;
  reactExports.useEffect(() => {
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
  let statusLine = null;
  if (state.status === "pending" || state.status === "error") {
    statusLine = /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "span",
      {
        role: "status",
        className: `flex flex-wrap items-center gap-1.5 text-sm leading-relaxed ${state.status === "error" ? "text-red-600" : "text-slate-500"}`,
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "min-w-0 [overflow-wrap:anywhere]", children: cloudConnectErrorMessage(state.message) }),
          state.manualUrl ? /* @__PURE__ */ jsxRuntimeExports.jsx(
            "a",
            {
              href: state.manualUrl,
              target: "_blank",
              rel: "noreferrer",
              className: "font-semibold text-brand-blue underline",
              children: "Open sign-in"
            }
          ) : null
        ]
      }
    );
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex min-w-0 max-w-full flex-col items-start gap-2 sm:max-w-sm", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      ActionButton,
      {
        variant,
        onClick: startConnect,
        disabled: state.status === "working" || !!(networkEnrollment && state.status === "pending" && state.polling),
        className,
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCloudArrowUp, { className: "mr-1.5 h-4 w-4", "aria-hidden": "true" }),
          buttonLabel
        ]
      }
    ),
    statusLine
  ] });
}
export {
  ConnectGuardCloudButton as C
};
