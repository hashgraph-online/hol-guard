import { Suspense, useCallback, useState } from "react";
import type { ReactNode } from "react";

import type { AppView } from "./approval-center-primitives";
import { ShellFooter } from "./shell-footer";
import { ShellNavigation } from "./shell-navigation";
import { navigateFromAnchor, shellHref } from "./shell-navigation-link";
import { ReceiptsWorkspace } from "./receipts-workspace";
import { ReviewWorkspace } from "./review-workspace";
import { QueueConnectionError } from "./queue-connection-error";
import { GuardAwayNotice, inboxShowsRecoveryCard } from "./guard-away-notice";
import { ErrorBoundary } from "./error-boundary";
import { lazyWorkspace } from "./lazy-workspace";
import type { BulkGateCredentials } from "./approval-gate-utils";
import type { QueueGroup } from "./queue-state";
import type {
  GuardApprovalGatePublicConfig,
  GuardApprovalRequest,
  GuardArtifactDiff,
  GuardCodexResumeResult,
  GuardInventoryItem,
  GuardPolicyDecision,
  GuardReceipt,
  GuardRuntimeSnapshot,
  DecisionScope,
} from "./guard-types";
import { useGuardUpdate } from "./guard-update-panel";
import { dashboardEmbedsInDesktop } from "./desktop-embed";
import { GuardUpdateBanner, readDismissedDesktopUpdateVersion } from "./guard-update-banner";
import { desktopUpdateBannerModel } from "./guard-update-copy";
import { WatchProtectionBanner } from "./watch-protection-banner";
import { watchBannerModel } from "./harness-posture-ui";

const McpPolicyRequestPanel = lazyWorkspace("mcp-policy-request-panel", () =>
  import("./mcp-policy-request-panel").then((m) => ({ default: m.McpPolicyRequestPanel })),
);

type RequestState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; items: GuardApprovalRequest[] };

type DetailState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "stale" }
  | {
      kind: "ready";
      item: GuardApprovalRequest;
      diff: GuardArtifactDiff | null;
      receipt: GuardReceipt | null;
      policy: GuardPolicyDecision[];
    }
  | { kind: "mcp-policy"; requestId: string };

type ReceiptsState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; items: GuardReceipt[] };

type RuntimeState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; snapshot: GuardRuntimeSnapshot };

export type { BulkGateCredentials } from "./approval-gate-utils";

type LayoutProps = {
  onRetryDetail?: () => void;
  view: AppView;
  requests: RequestState;
  detail: DetailState;
  receipts: ReceiptsState;
  runtime: RuntimeState;
  inventory: GuardInventoryItem[];
  activeRequestId: string | null;
  resolutionMessage: string | null;
  codexResume: GuardCodexResumeResult | null;
  approvalGate?: GuardApprovalGatePublicConfig | null;
  homeContent: ReactNode;
  swarmContent?: ReactNode;
  networkContent?: ReactNode;
  networkAvailable?: boolean;
  /** Clusters is open but Guard has not said whether it is on, so the menu keeps the page's own name. */
  networkUnknown?: boolean;
  fleetContent: ReactNode;
  settingsContent: ReactNode;
  vaultContent?: ReactNode;
  extensionsContent: ReactNode;
  appDetailContent: ReactNode;
  supplyChainHubContent?: ReactNode;
  policyContent?: ReactNode;
  aboutContent?: ReactNode;
  releasesContent?: ReactNode;
  protectionRepairContent?: ReactNode;
  onGoHome: () => void;
  onNavigate: (pathname: string) => void;
  onOpenRequest: (requestId: string) => void;
  onRetry?: () => void | Promise<void>;
  onResolve: (payload: {
    requestId: string;
    action: "allow" | "block";
    scope: DecisionScope;
    workspace?: string;
    reason: string;
    approval_password?: string;
    approval_totp_code?: string;
    approval_gate_use_cooldown?: boolean;
    scope_contract_version?: string;
    scope_contract_digest?: string;
  }) => void;
  onBulkApprove?: (ids: string[], gateCredentials?: BulkGateCredentials) => void | Promise<void>;
  onBulkBlock?: (groups: QueueGroup[]) => Promise<void>;
  onRepair?: () => Promise<void>;
  onClearEvidence?: () => void;
  onRetryResume?: () => void;
  onGuardReconnected?: () => void;
  /** Changes each time Guard comes back after an outage. */
  guardReturns?: number;
  onReconnectSession?: () => Promise<void> | void;
  onRefreshRuntime?: () => Promise<void> | void;
};

function InboxWatchBanner(props: {
  snapshot: GuardRuntimeSnapshot;
  onRestored?: () => void;
  onOpenSettings: () => void;
}) {
  const { snapshot, onRestored } = props;
  const handleTurnedOn = useCallback(() => {
    onRestored?.();
  }, [onRestored]);
  return (
    <WatchProtectionBanner
      model={watchBannerModel(snapshot)}
      onTurnedOn={handleTurnedOn}
      onOpenSettings={props.onOpenSettings}
    />
  );
}

function renderInboxContent(props: LayoutProps): ReactNode {
  if (props.requests.kind === "loading") {
    return (
      <div className="space-y-4" aria-busy="true" aria-live="polite">
        <div className="guard-skeleton h-8 w-64" />
        <div className="guard-skeleton h-32 w-full" />
        <div className="guard-skeleton h-48 w-full" />
      </div>
    );
  }
  const connectionError = (message: string) => (
    <QueueConnectionError
      message={message}
      requestId={props.activeRequestId}
      onRetry={props.onRetry}
      onRepair={props.onRepair}
    />
  );
  if (props.requests.kind === "error") return connectionError(props.requests.message);
  if (props.runtime.kind === "error" && inboxShowsRecoveryCard(props)) {
    return connectionError(props.runtime.message);
  }
  if (props.detail.kind === "mcp-policy") {
    return (
      <Suspense
        fallback={
          <div className="space-y-4" aria-busy="true" aria-live="polite">
            <div className="guard-skeleton h-8 w-72" />
            <div className="guard-skeleton h-24 w-full" />
            <div className="guard-skeleton h-40 w-full" />
          </div>
        }
      >
        <McpPolicyRequestPanel
          requestId={props.detail.requestId}
          approvalGate={props.approvalGate ?? null}
        />
      </Suspense>
    );
  }
  return (
    <ReviewWorkspace
      requests={props.requests.items}
      activeRequestId={props.activeRequestId}
      detailError={props.detail.kind === "error" ? props.detail.message : null}
      detailLoading={props.detail.kind === "loading"}
      detailGone={props.detail.kind === "stale"}
      onRetryDetail={props.onRetryDetail}
      detail={
        props.detail.kind === "ready"
          ? {
              item: props.detail.item,
              diff: props.detail.diff,
              receipt: props.detail.receipt,
              policy: props.detail.policy,
            }
          : null
      }
      runtime={props.runtime.kind === "ready" ? props.runtime.snapshot : null}
      resolutionMessage={props.resolutionMessage}
      codexResume={props.codexResume}
      approvalGate={props.approvalGate ?? null}
      onOpenRequest={props.onOpenRequest}
      onResolve={props.onResolve}
      onGoHome={props.onGoHome}
      onRetryResume={props.onRetryResume}
      onBulkApprove={props.onBulkApprove}
      onBulkBlock={props.onBulkBlock}
    />
  );
}

function NetworkScope(props: Pick<LayoutProps, "view" | "onNavigate">) {
  return (
    <nav aria-label="Swarm scope" className="mb-6 inline-flex max-w-full gap-1 rounded-lg bg-surface-2 p-1">
      {([["swarm", "This device"], ["clusters", "Browse Clusters"]] as const).map(([view, label]) => (
        <a
          key={view}
          href={shellHref("/" + view)}
          aria-current={view === props.view ? "location" : undefined}
          className={`inline-flex min-h-11 items-center rounded-md px-4 text-sm font-semibold transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-brand-blue sm:min-h-9 ${
            view === props.view ? "bg-white text-brand-dark ring-1 ring-brand-dark/10" : "text-slate-600 hover:text-brand-dark"
          }`}
          onClick={event => navigateFromAnchor(event, "/" + view, props)}
        >{label}</a>
      ))}
    </nav>
  );
}

function renderViewContent(props: LayoutProps): ReactNode {
  if (props.view === "swarm") return props.swarmContent ?? null;
  if (props.view === "home") {
    return props.homeContent;
  }
  if (props.view === "evidence") {
    return (
      <ReceiptsWorkspace
        receipts={props.receipts}
        runtime={props.runtime}
        onClearEvidence={props.onClearEvidence}
        onNavigate={props.onNavigate}
      />
    );
  }
  if (props.view === "fleet") {
    return props.fleetContent;
  }
  if (props.view === "app-detail") {
    return props.appDetailContent;
  }
  if (props.view === "extensions") {
    return props.extensionsContent;
  }
  if (props.view === "protection-repair") {
    return props.protectionRepairContent ?? null;
  }
  if (props.view === "settings" || props.view === "cigar") {
    return props.settingsContent;
  }
  if (props.view === "clusters") return props.networkContent ?? null;
  if (props.view === "vault") {
    return props.vaultContent ?? null;
  }
  if (props.view === "about") {
    return props.aboutContent ?? null;
  }
  if (props.view === "releases") {
    return props.releasesContent ?? null;
  }
  if (props.view === "policy") {
    return props.policyContent ?? null;
  }
  if (
    props.view === "supply-chain" ||
    props.view === "audit" ||
    props.view === "feed-health" ||
    props.view === "workspaces"
  ) {
    return props.supplyChainHubContent ?? null;
  }
  if (props.view === "inbox") {
    return renderInboxContent(props);
  }
  return null;
}

export function ApprovalCenterLayout(props: LayoutProps) {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    try {
      return localStorage.getItem("guard-sidebar-collapsed") === "true";
    } catch {
      return false;
    }
  });
  const queuedItems = props.requests.kind === "ready" ? props.requests.items : [];
  let queuedCount = 0;
  if (props.runtime.kind === "ready") {
    queuedCount = props.runtime.snapshot.pending_count;
  } else {
    queuedCount = queuedItems.length;
  }

  const handleOpenSettings = useCallback(() => {
    props.onNavigate("/settings");
  }, [props.onNavigate]);

  const handleToggleSidebar = useCallback(() => {
    setSidebarCollapsed((previous) => {
      const next = !previous;
      try {
        localStorage.setItem("guard-sidebar-collapsed", String(next));
      } catch {
        // Local storage is optional in hardened browser contexts.
      }
      return next;
    });
  }, []);

  const {
    guardVersion,
    updateStatus,
    updatePhase,
    updateError,
    onUpdateGuard,
    onReinstallGuard,
    onSetUpdateChannel,
    onSetUpdateMode,
  } = useGuardUpdate({ onReconnected: props.onGuardReconnected });

  const [dismissedUpdateVersion, setDismissedUpdateVersion] = useState<string | null>(
    () => readDismissedDesktopUpdateVersion(),
  );
  const handleDismissUpdateBanner = useCallback((version: string) => {
    setDismissedUpdateVersion(version);
  }, []);
  const updateBannerModel = desktopUpdateBannerModel(
    updateStatus,
    dashboardEmbedsInDesktop(),
    dismissedUpdateVersion,
  );

  return (
    <div className="min-h-dvh bg-white text-brand-dark">
      <ShellNavigation
        queuedCount={queuedCount}
        view={props.view}
        collapsed={sidebarCollapsed}
        onToggleCollapse={handleToggleSidebar}
        onNavigate={props.onNavigate}
        guardVersion={guardVersion}
        updateStatus={updateStatus}
        updatePhase={updatePhase}
        updateError={updateError}
        onUpdateGuard={onUpdateGuard}
        onReinstallGuard={onReinstallGuard}
        onSetUpdateChannel={onSetUpdateChannel}
        onSetUpdateMode={onSetUpdateMode}
        approvalGate={props.approvalGate ?? null}
        cloudUserProfile={
          props.runtime.kind === "ready"
            ? props.runtime.snapshot.cloud_user_profile
            : null
        }
        workspaceId={
          props.runtime.kind === "ready"
            ? props.runtime.snapshot.cloud_pairing_state.workspace_id ?? null
            : null
        }
        planName={
          props.runtime.kind === "ready"
            ? props.runtime.snapshot.cloud_pairing_state.plan_name ?? null
            : null
        }
        planCredits={
          props.runtime.kind === "ready"
            ? props.runtime.snapshot.cloud_pairing_state.plan_credits ?? null
            : null
        }
        networkAvailable={props.networkAvailable || (props.networkUnknown && props.view === "clusters")}
      />
      <div
        className="guard-shell-content flex flex-col"
        data-sidebar-collapsed={sidebarCollapsed ? "true" : "false"}
      >
        <main id="main-content" className="guard-shell-main flex-1 focus:outline-none" tabIndex={-1}>
          <div className="guard-shell-workspace" data-view={props.view}>
            {updateBannerModel ? (
              <div className="mb-4">
                <GuardUpdateBanner
                  model={updateBannerModel}
                  onDismiss={handleDismissUpdateBanner}
                />
              </div>
            ) : null}
            {props.view === "inbox"
              && props.runtime.kind === "ready"
              && watchBannerModel(props.runtime.snapshot) !== null ? (
              <div className="mb-4">
                <InboxWatchBanner
                  snapshot={props.runtime.snapshot}
                  onRestored={props.onGuardReconnected}
                  onOpenSettings={handleOpenSettings}
                />
              </div>
            ) : null}
            {props.networkAvailable && (props.view === "swarm" || props.view === "clusters") && (
              <NetworkScope view={props.view} onNavigate={props.onNavigate} />
            )}
            <ErrorBoundary key={props.view} onReset={props.onGoHome}>
              <GuardAwayNotice
                view={props.view}
                runtime={props.runtime}
                inbox={props}
                guardReturns={props.guardReturns}
                onReconnectSession={props.onReconnectSession}
                onRefreshRuntime={props.onRefreshRuntime}
              >
                {renderViewContent(props)}
              </GuardAwayNotice>
            </ErrorBoundary>
          </div>
        </main>
        <ShellFooter />
      </div>
    </div>
  );
}
