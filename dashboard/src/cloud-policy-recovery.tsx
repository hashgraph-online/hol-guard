import { useCallback, useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import {
  safeCloudConnectUrl,
  startOrRecoverCloudConnect,
  waitForAuthorizeUrl,
  waitForCloudConnection,
} from "./guard-cloud-connect-flow";
import { openPackageFirewallAuthorizeFallback } from "./package-firewall-connect-browser";

export type CloudPolicyRecoveryInput = {
  cloudState: "local_only" | "paired_waiting" | "paired_active";
  cloudSyncState: "healthy" | "pending" | "failed" | "degraded" | "disabled" | "stale";
  cloudPolicySyncError?: string | null;
  connectUrl: string;
  dashboardUrl?: string;
};

type CloudPolicyRecoveryHint = {
  actionLabel: string;
  detail: string;
  href: string;
  startsOAuth: boolean;
  title: string;
};

type CloudConnectState = {
  authorizeUrl: string | null;
  message: string;
  status: "working" | "pending" | "success" | "error";
};

export function cloudPolicyRecoveryHint(input: CloudPolicyRecoveryInput): CloudPolicyRecoveryHint | null {
  const cloudFailed = input.cloudSyncState === "failed" || Boolean(input.cloudPolicySyncError);
  if (input.cloudState !== "local_only" && (!cloudFailed || !input.dashboardUrl)) return null;
  return {
    actionLabel: input.cloudState === "local_only" ? "Connect Guard Cloud" : "Open Guard Cloud",
    detail:
      "Local Guard remains active. Guard Cloud policy proof is separate from local repair and is not changed here.",
    href: input.cloudState === "local_only" ? input.connectUrl : input.dashboardUrl!,
    startsOAuth: input.cloudState === "local_only",
    title: "Guard Cloud policy proof",
  };
}

function cloudConnectPendingMessage(hasAuthorizeUrl: boolean, opened: boolean): string {
  if (!hasAuthorizeUrl) {
    return "Open the secure sign-in link below. This page will update automatically.";
  }
  if (opened) {
    return "Complete sign-in in the opened window. This page will update automatically.";
  }
  return "Your browser blocked the sign-in window. Open the secure sign-in link below.";
}

function cloudConnectButtonLabel(
  state: CloudConnectState | null,
  defaultLabel: string,
): string {
  if (state?.status === "working") return "Starting sign-in…";
  if (state?.status === "success") return "Guard Cloud connected";
  return defaultLabel;
}

/** Guard Cloud's own proof. It is separate from local repair, so it stays with the repair details. */
export function CloudPolicyRecovery({ cloudPolicy }: { cloudPolicy: CloudPolicyRecoveryInput }) {
  const [cloudConnectState, setCloudConnectState] = useState<CloudConnectState | null>(null);
  const cloudConnectControllerRef = useRef<AbortController | null>(null);
  const hint = cloudPolicyRecoveryHint(cloudPolicy);
  const isActiveCloudConnect = useCallback(
    (controller: AbortController) =>
      cloudConnectControllerRef.current === controller && !controller.signal.aborted,
    [],
  );

  const handleCloudConnect = useCallback(async () => {
    cloudConnectControllerRef.current?.abort();
    const controller = new AbortController();
    cloudConnectControllerRef.current = controller;
    setCloudConnectState({
      authorizeUrl: null,
      message: "Starting secure Guard Cloud sign-in…",
      status: "working",
    });
    try {
      const status = await waitForAuthorizeUrl(
        await startOrRecoverCloudConnect(controller.signal),
        controller.signal,
      );
      if (!isActiveCloudConnect(controller)) return;
      if (!status.connect_required) {
        setCloudConnectState({
          authorizeUrl: null,
          message: "Guard Cloud is connected.",
          status: "success",
        });
        return;
      }
      const flow = status.connect_flow;
      const authorizeUrl = safeCloudConnectUrl(flow?.authorize_url);
      if (!flow || !authorizeUrl) {
        throw new Error(
          flow?.detail || "Guard could not generate a secure sign-in link. Try again.",
        );
      }
      const opened = openPackageFirewallAuthorizeFallback(authorizeUrl, flow.browser_opened);
      if (!isActiveCloudConnect(controller)) return;
      setCloudConnectState({
        authorizeUrl,
        message: cloudConnectPendingMessage(true, opened),
        status: "pending",
      });
      const connectedStatus = await waitForCloudConnection(status, {
        signal: controller.signal,
      });
      if (!isActiveCloudConnect(controller)) return;
      if (!connectedStatus.connect_required) {
        setCloudConnectState({
          authorizeUrl: null,
          message: "Guard Cloud is connected.",
          status: "success",
        });
        return;
      }
      const detail = connectedStatus.connect_flow?.detail;
      const nextAuthorizeUrl = safeCloudConnectUrl(connectedStatus.connect_flow?.authorize_url);
      setCloudConnectState({
        authorizeUrl: nextAuthorizeUrl ?? authorizeUrl,
        message:
          connectedStatus.connect_flow?.state === "failed"
            ? detail || "Guard Cloud sign-in could not finish. Try again."
            : "Automatic checking stopped before sign-in finished. Complete sign-in, then try again.",
        status: connectedStatus.connect_flow?.state === "failed" ? "error" : "pending",
      });
    } catch (error: unknown) {
      if (!isActiveCloudConnect(controller)) return;
      setCloudConnectState({
        authorizeUrl: null,
        message: error instanceof Error ? error.message : "Guard could not start sign-in. Try again.",
        status: "error",
      });
    }
  }, [isActiveCloudConnect]);
  const handleCloudConnectClick = useCallback(() => {
    void handleCloudConnect();
  }, [handleCloudConnect]);

  useEffect(() => {
    cloudConnectControllerRef.current?.abort();
    cloudConnectControllerRef.current = null;
    setCloudConnectState(null);
  }, [cloudPolicy.cloudState, cloudPolicy.connectUrl]);

  useEffect(() => () => cloudConnectControllerRef.current?.abort(), []);

  if (hint === null) return null;
  const cloudConnectDisabled = ["working", "success"].includes(cloudConnectState?.status ?? "");
  const cloudConnectMessageClassName =
    cloudConnectState?.status === "error" ? "text-sm text-red-600" : "text-sm text-slate-600";

  return (
    <div className="mt-3 border-t border-slate-200 pt-3 text-sm text-slate-600">
      <p className="font-medium text-brand-dark">{hint.title}</p>
      <p className="mt-1">{hint.detail}</p>
      {hint.startsOAuth ? (
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <ActionButton
            onClick={handleCloudConnectClick}
            disabled={cloudConnectDisabled}
            variant="outline"
          >
            {cloudConnectButtonLabel(cloudConnectState, hint.actionLabel)}
          </ActionButton>
          {cloudConnectState?.authorizeUrl ? (
            <ActionButton href={cloudConnectState.authorizeUrl} variant="quiet">
              Open secure sign-in
            </ActionButton>
          ) : null}
          {cloudConnectState ? (
            <p className={cloudConnectMessageClassName} role="status">
              {cloudConnectState.message}
            </p>
          ) : null}
        </div>
      ) : (
        <ActionButton href={hint.href} variant="outline" className="mt-2">
          {hint.actionLabel}
        </ActionButton>
      )}
    </div>
  );
}
