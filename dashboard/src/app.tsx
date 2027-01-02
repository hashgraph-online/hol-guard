import { useEffect, useState, useCallback, useRef, useMemo, Suspense } from "react";

import {
  clearPolicy,
  fetchDiff,
  fetchInventory,
  fetchLatestReceipt,
  fetchPolicies,
  fetchPolicy,
  fetchReceipts,
  fetchRequest,
  fetchMcpPolicyRequest,
  fetchApprovalPage,
  fetchAllPendingRequests,
  fetchInboxState,
  fetchRuntimeSnapshot,
  fetchSettings,
  fetchGuardUpdateStatus,
  guardAwareHref,
  bulkAllowReadOnce,
  repairApprovalCenter,
  resolveRequestWithQueueResult,
  GuardRequestResolutionError,
  retryResume,
  ensureGuardDashboardSession,
} from "./guard-api";
import { ApprovalCenterLayout, type BulkGateCredentials } from "./approval-center-layout";
import { EffectReviewsPanel } from "./effect-review-card";
import { EffectPolicyPanel } from "./effect-policy-panel";
import { bulkApprovalProof, bulkApproveCooldownOpen } from "./queue-bulk-approval-credentials";
import type { AppView } from "./approval-center-primitives";
import { buildClearPayload } from "./clear-policy-payload";
import { harnessDisplayName, normalizeHarnessSlug } from "./approval-center-utils";
import { localAppStatus } from "./network-app-status";
import { ErrorBoundary } from "./error-boundary";
import { lazyWorkspace } from "./lazy-workspace";
import { runAutomaticProtectionRepair } from "./protection-repair-flow";
import { createAnswerOrder } from "./use-automatic-retry";
import { selectNextAfterResolution, type QueueGroup } from "./queue-state";
import { BulkBlockError, blockRequestsOnce, bulkBlockFailureMessage, bulkBlockSummary } from "./bulk-block-requests";
import { useRouteFocus } from "./use-route-focus";
import { commitDashboardLocation, useDashboardPathname } from "./dashboard-location";
import { browserConnectPath, parseBrowserConnectPath } from "./browser-connect/browser-connect-api";
import { openRecoveryView } from "./service-recovery";
import { RuntimeGate } from "./runtime-error-state";
import { useGuardReturns } from "./use-guard-returns";
import { keepLoading } from "./use-panel-load";

const HOME_QUEUE_PREVIEW_LIMIT = 50;
const SwarmWorkspace = lazyWorkspace("swarm-workspace", () => import("./swarm/swarm-workspace").then((m) => ({ default: m.SwarmWorkspace })));
const NetworkWorkspace = lazyWorkspace("network-workspace", () => import("./network-workspace").then((m) => ({ default: m.NetworkWorkspace })));
const HomeWorkspace = lazyWorkspace("home-dashboard", () => import("./home-dashboard").then((m) => ({ default: m.HomeWorkspace })));
const FleetWorkspace = lazyWorkspace("fleet-workspace", () => import("./fleet-workspace").then((m) => ({ default: m.FleetWorkspace })));
const SettingsWorkspace = lazyWorkspace("settings-workspace", () => import("./settings-workspace").then((m) => ({ default: m.SettingsWorkspace })));
const VaultWorkspace = lazyWorkspace("vault-workspace", () => import("./vault-workspace").then((m) => ({ default: m.VaultWorkspace })));
const ExtensionsWorkspace = lazyWorkspace("extensions-workspace", () =>
  import("./extensions-workspace").then((module) => ({ default: module.ExtensionsWorkspace }))
);
const AppDetailWorkspace = lazyWorkspace("app-detail-workspace", () => import("./apps/app-detail-workspace").then((m) => ({ default: m.AppDetailWorkspace })));
const HelpModal = lazyWorkspace("help-modal", () => import("./help-modal").then((m) => ({ default: m.HelpModal })));
const SupplyChainHubWorkspace = lazyWorkspace("supply-chain-hub-workspace", () =>
  import("./supply-chain-hub-workspace").then((m) => ({ default: m.SupplyChainHubWorkspace }))
);
const PolicyWorkspacePage = lazyWorkspace("policy-workspace-page", () =>
  import("./policy-workspace-page").then((m) => ({ default: m.PolicyWorkspacePage }))
);
const AboutWorkspace = lazyWorkspace("about-workspace", () =>
  import("./about/about-workspace").then((m) => ({ default: m.AboutWorkspace }))
);
const ReleasesWorkspace = lazyWorkspace("releases-workspace", () =>
  import("./releases/releases-workspace").then((m) => ({ default: m.ReleasesWorkspace }))
);
const BrowserConnectPage = lazyWorkspace("browser-connect-page", () =>
  import("./browser-connect/browser-connect-page").then((m) => ({ default: m.BrowserConnectPage }))
);
const ProtectionRepairPage = lazyWorkspace("protection-repair-page", () =>
  import("./protection-repair-page").then((m) => ({ default: m.ProtectionRepairPage }))
);

function LazyFallback() {
  return (
    <div className="flex min-h-[200px] items-center justify-center">
      <div className="guard-skeleton h-8 w-48" />
    </div>
  );
}
import type {
  GuardApprovalGatePublicConfig,
  GuardSettings,
  GuardSettingsPayload,
  GuardApprovalRequest,
  GuardArtifactDiff,
  GuardCodexResumeResult,
  GuardPolicyDecision,
  GuardReceipt,
  GuardRuntimeSnapshot,
  GuardInventoryItem,
  DecisionScope,
} from "./guard-types";
import { PulseApprovalOverlay } from "./pulse-approval-overlay";
import { NetworkUnavailable } from "./network-unavailable";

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

function networkProfile(runtime: RuntimeState) {
  if (runtime.kind !== "ready") return undefined;
  const { cloud_user_profile, cloud_state, oauth_storage_health } = runtime.snapshot;
  if (cloud_user_profile) return cloud_user_profile;
  // Local-only mode can also mean the credential store is locked.
  if (oauth_storage_health?.configured && oauth_storage_health.state === "degraded") return undefined;
  return cloud_state === "local_only" ? null : undefined;
}

type PolicyState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; items: GuardPolicyDecision[] };
type InventoryState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; items: GuardInventoryItem[] };

function navigate(pathname: string): void {
  commitDashboardLocation(guardAwareHref(pathname));
}

function focusVisibleDashboardSearch(): boolean {
  const candidates = document.querySelectorAll<HTMLInputElement>(
    'input[type="search"], input[role="searchbox"]',
  );
  for (const input of candidates) {
    if (input.closest("[hidden], [inert]")) continue;
    input.focus();
    return true;
  }
  return false;
}

function parseRequestId(pathname: string): string | null {
  if (pathname.startsWith("/requests/")) {
    return pathname.slice("/requests/".length);
  }
  if (pathname.startsWith("/approvals/")) {
    return pathname.slice("/approvals/".length);
  }
  return null;
}

export const PROTECT_ROUTE = "/protect";
export const TODAY_EVIDENCE_ROUTE = "/evidence?time=today";

export function viewTitle(view: AppView): string {
  if (view === "swarm") return "Swarm";
  if (view === "clusters") return "Clusters";
  if (view === "home") return "Home";
  if (view === "inbox") return "Inbox";
  if (view === "fleet") return "Protect";
  if (view === "evidence") return "Evidence";
  if (view === "settings") return "Settings";
  if (view === "vault") return "Vault";
  if (view === "cigar") return "CIGAR";
  if (view === "supply-chain") return "Supply Chain";
  if (view === "audit") return "Audit";
  if (view === "policy") return "Rules & exceptions";
  if (view === "feed-health") return "Feed Health";
  if (view === "workspaces") return "Workspaces";
  if (view === "about") return "About";
  if (view === "releases") return "Releases";
  if (view === "extensions") return "Extensions";
  if (view === "protection-repair") return "Repair protection";
  return "App detail";
}

export function parseAppDetail(pathname: string): string | null {
  if (!pathname.startsWith("/apps/")) {
    return null;
  }
  const rawSlug = pathname.slice("/apps/".length);
  try {
    return normalizeHarnessSlug(decodeURIComponent(rawSlug));
  } catch {
    return null;
  }
}

// Older bookmarks and Desktop invite links still use the original route.
function clusterPath(pathname: string): string {
  return pathname.replace(/^\/networks(?=\/|$)/, "/clusters");
}

export function resolveView(pathname: string): AppView {
  if (pathname === "/swarm") return "swarm";
  if (/^\/clusters(?:\/|$)/.test(clusterPath(pathname))) return "clusters";
  if (pathname === "/cigar") return "cigar";
  if (parseAppDetail(pathname) !== null) {
    return "app-detail";
  }
  if (pathname.startsWith("/apps/")) {
    return "fleet";
  }
  if (pathname === "/extensions" || pathname.startsWith("/extensions/")) {
    return "extensions";
  }
  if (pathname === "/protection/repair") {
    return "protection-repair";
  }
  if (pathname === "/settings") {
    return "settings";
  }
  if (pathname === "/vault") {
    return "vault";
  }
  if (pathname === PROTECT_ROUTE) {
    return "fleet";
  }
  if (pathname === "/evidence") {
    return "evidence";
  }
  if (pathname === "/supply-chain") {
    return "supply-chain";
  }
  if (pathname === "/audit") {
    return "audit";
  }
  if (pathname === "/policy") {
    return "policy";
  }
  if (pathname === "/feed-health") {
    return "feed-health";
  }
  if (pathname === "/workspaces") {
    return "workspaces";
  }
  if (pathname === "/about") {
    return "about";
  }
  if (pathname === "/releases") {
    return "releases";
  }
  if (
    pathname === "/inbox" ||
    pathname === "/requests" ||
    pathname === "/approvals" ||
    pathname.startsWith("/requests/") ||
    pathname.startsWith("/approvals/")
  ) {
    return "inbox";
  }
  return "home";
}

async function loadDetail(requestId: string): Promise<Exclude<DetailState, { kind: "idle" | "loading" }>> {
  try {
    const item = await fetchRequest(requestId);
    const [diff, receipt, policy] = await Promise.all([
      shouldFetchArtifactDiff(item.artifact_type)
        ? fetchDiff(item.artifact_id, item.harness)
        : Promise.resolve(null),
      fetchLatestReceipt(item.artifact_id, item.harness),
      fetchPolicy(item.harness)
    ]);
    return { kind: "ready", item, diff, receipt, policy };
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (message.includes("404")) {
      // VPC045-047/056: a 404 on /v1/requests/<id> may mean this is a staged
      // MCP policy creation request rather than a regular approval. Probe the
      // MCP endpoint; if it exists, render the MCP panel. Otherwise fall back
      // to the stale state so the inbox shows an honest "gone" message.
      try {
        const mcpRequest = await fetchMcpPolicyRequest(requestId);
        if (mcpRequest !== null) {
          return { kind: "mcp-policy", requestId };
        }
      } catch {
        // Swallow the MCP probe error; the original 404 is the source of truth here.
      }
      return { kind: "stale" };
    }
    return {
      kind: "error",
      message: message.length > 0 ? message : "Unable to load the approval request."
    };
  }
}

export async function refreshStaleScopeContractSelection<T>({
  requestId,
  refreshQueue,
  loadSelectedDetail,
  applySelectedDetail,
}: {
  requestId: string | null;
  refreshQueue: () => Promise<void>;
  loadSelectedDetail: (requestId: string) => Promise<T>;
  applySelectedDetail: (detail: T) => void;
}): Promise<void> {
  await refreshQueue();
  if (requestId === null) return;
  applySelectedDetail(await loadSelectedDetail(requestId));
}

export function shouldFetchArtifactDiff(artifactType: string): boolean {
  return new Set(["mcp_server", "skill", "skill_file"]).has(artifactType);
}

export function App() {
  const pathname = clusterPath(useDashboardPathname());
  const view = resolveView(pathname);
  useRouteFocus(view);
  const requestId = parseRequestId(pathname);
  const appDetailHarness = parseAppDetail(pathname);
  const browserConnect = parseBrowserConnectPath(pathname);
  const [requests, setRequests] = useState<RequestState>({ kind: "loading" });
  const [detail, setDetail] = useState<DetailState>({ kind: "idle" });
  const [detailRefreshKey, setDetailRefreshKey] = useState(0);
  const [receipts, setReceipts] = useState<ReceiptsState>({ kind: "loading" });
  const [runtime, setRuntime] = useState<RuntimeState>({ kind: "loading" });
  const guardReturns = useGuardReturns(runtime.kind);
  // Some requests answer only one of the two, so each keeps its own order.
  const [runtimeOrder] = useState(createAnswerOrder);
  const [queueOrder] = useState(createAnswerOrder);
  const [policyOrder] = useState(createAnswerOrder);
  const [receiptOrder] = useState(createAnswerOrder);
  /** Goes up when a refresh after a change failed, so the lists are read again without a click. */
  const [listRetry, setListRetry] = useState(0);
  const [accessRetry, setAccessRetry] = useState(0);
  const [cigarStopFailed, setCigarStopFailed] = useState(false);
  const [policies, setPolicies] = useState<PolicyState>({ kind: "loading" });
  const [inventory, setInventory] = useState<InventoryState>({ kind: "idle" });
  const [resolutionMessage, setResolutionMessage] = useState<string | null>(null);
  const [codexResume, setCodexResume] = useState<GuardCodexResumeResult | null>(null);
  const [resolvedRequestId, setResolvedRequestId] = useState<string | null>(null);
  const [helpOpen, setHelpOpen] = useState(false);
  const [clearConfirm, setClearConfirm] = useState<{ harness?: string; all?: boolean } | null>(null);
  const [approvalGate, setApprovalGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [networkAccess, setNetworkAccess] = useState<{ alphaEligible: boolean; enabled: boolean } | null>();
  const networkAvailable = !!networkAccess?.alphaEligible && networkAccess.enabled;
  const [enrollmentAgent, setEnrollmentAgent] = useState<string>();
  useEffect(() => {
    if (!networkAvailable || pathname !== "/clusters") setEnrollmentAgent(undefined);
  }, [networkAvailable, pathname]);
  const wasAvailable = useRef(false);
  const [returnedToDevice, setReturnedToDevice] = useState(false);
  useEffect(() => {
    if (wasAvailable.current && !networkAvailable && view === "clusters") {
      setReturnedToDevice(true);
      navigate("/swarm");
    } else if (networkAvailable || view !== "swarm") {
      setReturnedToDevice(false);
    }
    wasAvailable.current = networkAvailable;
  }, [networkAvailable, view]);
  const networkSettings = useRef({ version: 0, pendingWrites: 0, reconcile: false });
  const updateNetworkAccess = useCallback((settings: GuardSettings) => {
    setNetworkAccess({
      alphaEligible: settings.network_alpha_eligible === true,
      enabled: settings.experimental_agent_networks_enabled === true,
    });
  }, []);
  const performSettingsWrite = useCallback(async (write: () => Promise<GuardSettingsPayload>) => {
    const state = networkSettings.current;
    const version = ++state.version;
    state.pendingWrites += 1;
    if (state.pendingWrites > 1) state.reconcile = true;
    try {
      const payload = await write();
      if (version === state.version) updateNetworkAccess(payload.settings);
      return payload;
    } catch (error) {
      state.reconcile = true;
      throw error;
    } finally {
      state.pendingWrites -= 1;
      if (state.pendingWrites === 0 && state.reconcile) {
        state.reconcile = false;
        const readVersion = ++state.version;
        void fetchSettings().then(({ settings }) => {
          if (readVersion === state.version) updateNetworkAccess(settings);
        }).catch(() => {});
      }
    }
  }, [updateNetworkAccess]);
  const [guardVersion, setGuardVersion] = useState<string | null>(null);
  const resolutionInFlight = useRef(false);
  const refreshSequence = useRef(0);
  const latestRefresh = useRef<Promise<{ snapshot: GuardRuntimeSnapshot | null; complete: boolean }> | null>(null);
  const bulkApproveInFlight = useRef(false);
  const queuedItems = requests.kind === "ready" ? requests.items : [];
  // Home only previews the queue, so it never opens a request's detail on its own.
  const activeRequestId = requestId ?? (view === "home" ? null : queuedItems[0]?.request_id) ?? null;

  useEffect(() => {
    if (activeRequestId === null) {
      setDetail({ kind: "idle" });
      return;
    }
    let cancelled = false;
    setDetail({ kind: "loading" });
    loadDetail(activeRequestId).then((nextState) => {
      if (!cancelled) {
        setDetail(nextState);
        if (nextState.kind === "ready") {
          setRequests((current) => {
            if (current.kind !== "ready" || current.items.some((item) => item.request_id === nextState.item.request_id)) {
              return current;
            }
            return { kind: "ready", items: [nextState.item, ...current.items] };
          });
        }
      }
    });
    return () => {
      cancelled = true;
    };
  }, [activeRequestId, detailRefreshKey]);

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      const target = event.target as HTMLElement;
      if (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable) return;
      if (event.key === "?") {
        event.preventDefault();
        setHelpOpen((open) => !open);
      }
      if (event.key === "/") {
        if (focusVisibleDashboardSearch()) {
          event.preventDefault();
        }
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  const hasReadyRuntimeRef = useRef(false);
  const consecutiveRuntimeTimeoutsRef = useRef(0);
  useEffect(() => {
    if (runtime.kind === "ready") {
      hasReadyRuntimeRef.current = true;
      consecutiveRuntimeTimeoutsRef.current = 0;
    }
  }, [runtime.kind]);

  useEffect(() => {
    let cancelled = false;
    let pollId: number | undefined;
    let refreshInFlight = false;
    let clearedQueue = false;
    const needsFullQueue = (view === "inbox" || view === "swarm") && requestId === null;
    const needsQueuePage = view === "inbox" || view === "swarm" || requestId !== null;
    const needsHomePreview = view === "home" && requestId === null;
    const needsRuntimeReceipts =
      view === "home" ||
      view === "fleet" ||
      view === "app-detail" ||
      view === "supply-chain" ||
      view === "audit" ||
      view === "feed-health";
    const loadApprovalQueue = () => {
      if (refreshInFlight || cancelled || resolutionInFlight.current) {
        return;
      }
      if (needsFullQueue && view === "swarm" && document.hidden) {
        return;
      }
      refreshInFlight = true;
      const queueErrorMessage = "Unable to load the local approval queue.";
      const runtimeErrorMessage = "Unable to load the local runtime snapshot.";
      let pendingRequests: Promise<void>;
      const isNewestQueue = queueOrder.begin();
      if (needsFullQueue) {
        pendingRequests = fetchAllPendingRequests()
          .then((items) => {
            if (!cancelled && !resolutionInFlight.current && isNewestQueue()) {
              setRequests({ kind: "ready", items });
            }
          })
          .catch((error: unknown) => {
            if (!cancelled && !resolutionInFlight.current && isNewestQueue()) {
              const message = error instanceof Error ? error.message : queueErrorMessage;
              setRequests({ kind: "error", message });
            }
          });
      } else if (needsQueuePage) {
        pendingRequests = fetchApprovalPage({ status: "pending", limit: 200 })
          .then((page) => {
            if (!cancelled && !resolutionInFlight.current && isNewestQueue()) {
              setRequests({ kind: "ready", items: page.items });
            }
          })
          .catch((error: unknown) => {
            if (!cancelled && !resolutionInFlight.current && isNewestQueue()) {
              const message = error instanceof Error ? error.message : queueErrorMessage;
              setRequests({ kind: "error", message });
            }
          });
      } else if (needsHomePreview) {
        // Home previews the first few paused actions and their age; a failed preview leaves Home usable.
        pendingRequests = fetchApprovalPage({ status: "pending", limit: HOME_QUEUE_PREVIEW_LIMIT })
          .then((page) => {
            if (!cancelled && !resolutionInFlight.current && isNewestQueue()) {
              setRequests({ kind: "ready", items: page.items });
            }
          })
          .catch(() => {
            if (!cancelled && !resolutionInFlight.current && isNewestQueue()) {
              setRequests({ kind: "ready", items: [] });
            }
          });
      } else {
        pendingRequests = Promise.resolve().then(() => {
          if (!cancelled && !resolutionInFlight.current && !clearedQueue && isNewestQueue()) {
            setRequests({ kind: "ready", items: [] });
            clearedQueue = true;
          }
        });
      }
      const isNewestRuntime = runtimeOrder.begin();
      const runtimeSnapshot = fetchRuntimeSnapshot({ includeItems: false, includeReceipts: needsRuntimeReceipts })
        .then((snapshot) => {
          if (!cancelled && !resolutionInFlight.current && isNewestRuntime()) {
            hasReadyRuntimeRef.current = true;
            consecutiveRuntimeTimeoutsRef.current = 0;
            setRuntime({ kind: "ready", snapshot });
          }
        })
        .catch((error: unknown) => {
          if (!cancelled && !resolutionInFlight.current && isNewestRuntime()) {
            const message = error instanceof Error ? error.message : runtimeErrorMessage;
            const isTransientTimeout = /^guard did not answer in time\.?$/i.test(message.trim());
            if (hasReadyRuntimeRef.current && isTransientTimeout) {
              consecutiveRuntimeTimeoutsRef.current += 1;
              if (consecutiveRuntimeTimeoutsRef.current < 2) {
                return;
              }
            } else {
              consecutiveRuntimeTimeoutsRef.current = 0;
            }
            setRuntime({ kind: "error", message });
          }
        });
      void Promise.allSettled([pendingRequests, runtimeSnapshot]).finally(() => {
        refreshInFlight = false;
      });
    };
    loadApprovalQueue();
    pollId = window.setInterval(loadApprovalQueue, needsFullQueue ? 4000 : 12000);
    return () => {
      cancelled = true;
      if (pollId !== undefined) {
        window.clearInterval(pollId);
      }
    };
  }, [view, requestId]);

  useEffect(() => {
    const needsInventory = view === "app-detail";
    if (!needsInventory) {
      return;
    }
    return keepLoading({
      load: fetchInventory,
      onLoaded: (items) => setInventory({ kind: "ready", items }),
      onFailing: (reason) => { if (reason !== null) setInventory({ kind: "ready", items: [] }); },
    });
  }, [view, guardReturns]);

  useEffect(() => {
    let cancelled = false;
    let latest = 0;
    function refreshSettings() {
      const { version, pendingWrites } = networkSettings.current;
      const request = ++latest;
      void fetchSettings().then(({ settings }) => {
        if (cancelled || request !== latest) return;
        if (settings.approval_gate !== undefined) setApprovalGate(settings.approval_gate);
        if (pendingWrites === 0 && version === networkSettings.current.version) updateNetworkAccess(settings);
      }).catch(() => {
        if (!cancelled && request === latest && version === networkSettings.current.version) {
          setNetworkAccess(current => current ?? null);
        }
      });
    }
    refreshSettings();
    const checkScope = view === "clusters" || view === "swarm";
    if (checkScope) window.addEventListener("focus", refreshSettings);
    if (view === "about" || view === "releases") {
      fetchGuardUpdateStatus()
        .then((status) => {
          if (!cancelled && status.current_version) {
            setGuardVersion(status.current_version);
          }
        })
        .catch(() => {});
    }
    return () => {
      cancelled = true;
      if (checkScope) window.removeEventListener("focus", refreshSettings);
    };
  }, [view, guardReturns, accessRetry, updateNetworkAccess]);

  useEffect(() => {
    const needsReceipts =
      view === "home" ||
      view === "evidence" ||
      view === "app-detail" ||
      view === "supply-chain" ||
      view === "audit" ||
      view === "feed-health";
    const needsPolicies =
      view === "home" ||
      view === "fleet" ||
      view === "app-detail" ||
      view === "supply-chain" ||
      view === "audit" ||
      view === "feed-health" ||
      view === "policy";
    // Each list has its own retries, so a slow or failing one never holds back the other.
    const stopReceipts = needsReceipts ? keepLoading({
      load: fetchReceipts,
      order: receiptOrder,
      onLoaded: (items) => setReceipts({ kind: "ready", items }),
      onFailing: (reason) => { if (reason !== null) setReceipts({ kind: "error", message: reason }); },
    }) : undefined;
    const stopPolicies = needsPolicies ? keepLoading({
      load: fetchPolicies,
      order: policyOrder,
      onLoaded: (items) => setPolicies({ kind: "ready", items }),
      onFailing: (reason) => { if (reason !== null) setPolicies({ kind: "error", message: reason }); },
    }) : undefined;
    return () => {
      stopReceipts?.();
      stopPolicies?.();
    };
  }, [view, guardReturns, listRetry]);

  useEffect(() => {
    if (view !== "fleet") {
      return;
    }
    setInventory({ kind: "loading" });
    return keepLoading({
      load: fetchInventory,
      onLoaded: (items) => setInventory({ kind: "ready", items }),
      onFailing: (reason) => { if (reason !== null) setInventory({ kind: "error", message: reason }); },
    });
  }, [view, guardReturns]);

  const handleOpenInbox = useCallback(() => navigate("/inbox"), []);
  const handleOpenFleet = useCallback(() => navigate(PROTECT_ROUTE), []);
  const handleOpenEvidence = useCallback(() => navigate("/evidence"), []);
  const handleOpenTodayEvidence = useCallback(() => navigate(TODAY_EVIDENCE_ROUTE), []);
  const handleOpenInsights = useCallback(() => navigate("/evidence?view=insights"), [navigate]);
  const handleOpenCommands = useCallback(() => navigate("/evidence?view=commands"), [navigate]);
  const handleOpenSettings = useCallback(() => navigate("/settings"), []);
  const handleOpenRecovery = useCallback(() => openRecoveryView(), []);
  const handleOpenSupplyChain = useCallback(() => navigate("/supply-chain"), []);
  const handleOpenPolicy = useCallback(() => navigate("/policy"), []);
  const handleOpenHelp = useCallback(() => setHelpOpen(true), []);
  const handleCloseHelp = useCallback(() => setHelpOpen(false), []);
  const handleGoHome = useCallback(() => navigate("/"), []);
  const handleOpenRequest = useCallback((nextRequestId: string) => {
    navigate(`/requests/${nextRequestId}`);
  }, []);
  const handleOpenAppDetail = useCallback((harness: string) => {
    const slug = normalizeHarnessSlug(harness);
    if (slug !== null) {
      navigate(`/apps/${encodeURIComponent(slug)}`);
    }
  }, []);

  /** Reads the rules after a change. An older read that is still running can no longer put a removed rule back. */
  const showSavedPolicies = useCallback(async () => {
    const isNewest = policyOrder.begin();
    try {
      const items = await fetchPolicies();
      if (isNewest()) setPolicies({ kind: "ready", items });
    } catch (error) {
      if (!isNewest()) return;
      setPolicies({ kind: "error", message: error instanceof Error ? error.message : "Unable to load saved approvals." });
      setListRetry((count) => count + 1);
    }
  }, [policyOrder]);

  const refreshStateAfterAction = useCallback(async (requireComplete = false) => {
    const sequence = ++refreshSequence.current;
    const isNewestRuntime = runtimeOrder.begin();
    const isNewestQueue = queueOrder.begin();
    const isNewestReceipts = receiptOrder.begin();
    const isNewestPolicies = policyOrder.begin();
    const refresh = (async () => {
      const [inboxResult, receiptsResult, policiesResult, inventoryResult] = await Promise.allSettled([
        fetchInboxState(),
        fetchReceipts(),
        fetchPolicies(),
        fetchInventory(),
      ]);
      if (sequence !== refreshSequence.current) {
        return latestRefresh.current!;
      }
      const runtimeIsNewest = isNewestRuntime();
      const queueIsNewest = isNewestQueue();
      if (inboxResult.status === "fulfilled") {
        if (runtimeIsNewest) setRuntime({ kind: "ready", snapshot: inboxResult.value.snapshot });
        if (queueIsNewest) setRequests({ kind: "ready", items: inboxResult.value.items });
      } else if (!requireComplete) {
        const message =
          inboxResult.reason instanceof Error ? inboxResult.reason.message : "Unable to load the local approval queue.";
        if (runtimeIsNewest) setRuntime({ kind: "error", message });
        if (queueIsNewest) setRequests({ kind: "error", message });
      }
      // Only a result that is going to be shown may outdate an older read.
      if (receiptsResult.status === "fulfilled") {
        if (isNewestReceipts()) setReceipts({ kind: "ready", items: receiptsResult.value });
      } else if (!requireComplete && isNewestReceipts()) {
        setListRetry((count) => count + 1);
        setReceipts({
          kind: "error",
          message: receiptsResult.reason instanceof Error ? receiptsResult.reason.message : "Unable to load local approval history.",
        });
      }
      // Only a result that is going to be shown may outdate an older read.
      if (policiesResult.status === "fulfilled") {
        if (isNewestPolicies()) setPolicies({ kind: "ready", items: policiesResult.value });
      } else if (!requireComplete && isNewestPolicies()) {
        setListRetry((count) => count + 1);
        setPolicies({
          kind: "error",
          message: policiesResult.reason instanceof Error ? policiesResult.reason.message : "Unable to load remembered decisions.",
        });
      }
      if (inventoryResult.status === "fulfilled") {
        setInventory({ kind: "ready", items: inventoryResult.value });
      } else if (!requireComplete) {
        setInventory({
          kind: "error",
          message: inventoryResult.reason instanceof Error ? inventoryResult.reason.message : "Unable to load watched app inventory.",
        });
      }
      return {
        snapshot: inboxResult.status === "fulfilled" ? inboxResult.value.snapshot : null,
        complete: [inboxResult, receiptsResult, policiesResult, inventoryResult].every(
          (result) => result.status === "fulfilled",
        ),
      };
    })();
    latestRefresh.current = refresh;
    const outcome = await refresh;
    if (requireComplete && !outcome.complete) {
      throw new Error("Guard could not refresh every dashboard view.");
    }
    return outcome.snapshot;
  }, [setRuntime, setRequests, setReceipts, setPolicies, setInventory]);

  const refreshStateWithoutResult = useCallback(async (requireComplete = false) => {
    await refreshStateAfterAction(requireComplete);
  }, [refreshStateAfterAction]);

  // Reconnecting keeps the error state on screen until there is an answer:
  // that state shows the progress, and a loading flash would hide it.
  const handleReconnectSession = useCallback(async () => {
    const isNewestRuntime = runtimeOrder.begin();
    const isNewestQueue = queueOrder.begin();
    const reminted = await ensureGuardDashboardSession();
    if (!reminted) {
      const message = "unauthorized (401)";
      if (isNewestRuntime()) setRuntime({ kind: "error", message });
      if (isNewestQueue()) setRequests({ kind: "error", message });
      return;
    }
    await refreshStateAfterAction();
  }, [refreshStateAfterAction]);

  const handleClearPolicies = useCallback(async (scope: { harness?: string; all?: boolean }) => {
    setClearConfirm(scope);
  }, []);

  const handleConfirmClear = useCallback(async (credentials?: { approval_password?: string; approval_totp_code?: string }) => {
    if (clearConfirm === null) return;
    await clearPolicy({ ...clearConfirm, ...credentials });
    setClearConfirm(null);
    const [inboxResult] = await Promise.allSettled([fetchInboxState(), showSavedPolicies()]);
    if (inboxResult.status === "fulfilled") {
      setRuntime({ kind: "ready", snapshot: inboxResult.value.snapshot });
      setRequests({ kind: "ready", items: inboxResult.value.items });
    } else {
      const message =
        inboxResult.reason instanceof Error ? inboxResult.reason.message : "Unable to load the local approval queue.";
      setRuntime({ kind: "error", message });
      setRequests({ kind: "error", message });
    }
  }, [clearConfirm, setRuntime, setRequests, showSavedPolicies]);

  const handleCancelClear = useCallback(() => {
    setClearConfirm(null);
  }, []);

  const handleClearAppPolicies = useCallback(async (harness: string) => {
    await clearPolicy({ harness });
    const [inboxResult] = await Promise.allSettled([fetchInboxState(), showSavedPolicies()]);
    if (inboxResult.status === "fulfilled") {
      setRuntime({ kind: "ready", snapshot: inboxResult.value.snapshot });
      setRequests({ kind: "ready", items: inboxResult.value.items });
    }
  }, [setRuntime, setRequests, showSavedPolicies]);

  const handleRefreshPolicies = useCallback(async () => {
    const isNewest = policyOrder.begin();
    try {
      const items = await fetchPolicies();
      if (isNewest()) setPolicies({ kind: "ready", items });
    } catch {
      // Keep the current policy list when refresh fails.
    }
  }, []);

  const handleClearPolicy = useCallback(async (policy: GuardPolicyDecision) => {
    await clearPolicy(buildClearPayload(policy));
    const [inboxResult] = await Promise.allSettled([fetchInboxState(), showSavedPolicies()]);
    if (inboxResult.status === "fulfilled") {
      setRuntime({ kind: "ready", snapshot: inboxResult.value.snapshot });
      setRequests({ kind: "ready", items: inboxResult.value.items });
    }
  }, [setRuntime, setRequests, showSavedPolicies]);

  const handleClearEvidence = useCallback(() => {
    receiptOrder.begin()();
    setReceipts({ kind: "ready", items: [] });
  }, [setReceipts]);

  const handleResolve = useCallback(async (payload: {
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
  }) => {
    resolutionInFlight.current = true;
    const queuedItemsSnapshot = requests.kind === "ready" ? requests.items : [];
    try {
      const result = await resolveRequestWithQueueResult(payload).catch(async (error: unknown) => {
        if (
          error instanceof GuardRequestResolutionError &&
          error.status === 409 &&
          error.payload?.["error"] === "stale_scope_contract"
        ) {
          await refreshStaleScopeContractSelection({
            requestId: activeRequestId,
            refreshQueue: async () => {
              await refreshStateAfterAction();
            },
            loadSelectedDetail: loadDetail,
            applySelectedDetail: setDetail,
          });
          throw new Error(
            "This request changed while you were reviewing it. Guard refreshed the current action and scopes; review them, then retry.",
          );
        }
        throw error;
      });
      const nextId = selectNextAfterResolution(result, queuedItemsSnapshot);
      const resume = result.codexResume ?? null;
      setCodexResume(resume);
      setResolvedRequestId(resume !== null ? payload.requestId : null);
      if (nextId !== null) {
        setResolutionMessage(null);
        navigate(`/requests/${nextId}`);
      } else {
        setResolutionMessage(resume !== null ? null : (result.resolution_summary || "Decision saved. Return to your chat and retry the command."));
        navigate("/inbox");
      }
      await refreshStateAfterAction();
    } finally {
      resolutionInFlight.current = false;
    }
  }, [activeRequestId, requests, refreshStateAfterAction, setResolutionMessage]);

  const handleRetryResume = useCallback(async () => {
    if (resolvedRequestId === null) return;
    const updated = await retryResume(resolvedRequestId);
    setCodexResume(updated);
  }, [resolvedRequestId]);

  const refreshApprovalGate = useCallback(async (): Promise<GuardApprovalGatePublicConfig | null> => {
    try {
      const payload = await fetchSettings();
      const gate = payload.settings.approval_gate;
      if (gate === undefined) {
        return null;
      }
      setApprovalGate(gate);
      return gate;
    } catch {
      return null;
    }
  }, []);

  const handleBulkApprove = useCallback(async (ids: string[], gateCredentials?: BulkGateCredentials) => {
    if (bulkApproveInFlight.current) {
      return;
    }
    const proof = bulkApprovalProof(gateCredentials);
    if (gateCredentials === undefined || proof === null) {
      throw new Error("Bulk approval requires approval proof.");
    }
    bulkApproveInFlight.current = true;
    try {
      if (proof === "cooldown") {
        // The drawer's gate can be stale; recheck the window before relying on it.
        const freshGate = await refreshApprovalGate();
        if (!bulkApproveCooldownOpen(freshGate)) {
          throw new Error("Your approval window has closed. Enter your approval password to continue.");
        }
      }
      const result = await bulkAllowReadOnce({
        requestIds: ids,
        approval_password: gateCredentials.approval_password,
        approval_totp_code: gateCredentials.approval_totp_code,
        approval_gate_use_cooldown: gateCredentials.approval_gate_use_cooldown,
        approval_gate_pulse: gateCredentials.approval_gate_pulse,
      });
      await refreshStateAfterAction();
      if (result.failed.length > 0) {
        const succeeded = result.resolved_count;
        const failed = result.failed.length;
        throw new Error(
          failed === ids.length
            ? "Bulk approval failed. Retry the selected items manually."
            : `${succeeded} approved, ${failed} failed. Retry the failed items manually.`
        );
      }
      const label = `${result.resolved_count} item${result.resolved_count !== 1 ? "s" : ""} approved.`;
      setResolutionMessage(label);
    } catch (error) {
      // A refused proof may mean the window closed; show the password field again.
      await refreshApprovalGate();
      throw error;
    } finally {
      bulkApproveInFlight.current = false;
    }
  }, [refreshApprovalGate, refreshStateAfterAction, setResolutionMessage]);

  const handleBulkBlock = useCallback(async (selected: QueueGroup[]) => {
    // A decision already being saved could resolve one of these requests
    // under the batch and make it look like a failure.
    if (bulkApproveInFlight.current || resolutionInFlight.current) {
      throw new Error("Another decision is still being saved. Try again in a moment.");
    }
    bulkApproveInFlight.current = true;
    resolutionInFlight.current = true;
    const queued = new Map((requests.kind === "ready" ? requests.items : []).map((item) => [item.request_id, item]));
    try {
      const outcome = await blockRequestsOnce(selected, (id) => queued.get(id), resolveRequestWithQueueResult);
      resolutionInFlight.current = false;
      await refreshStateAfterAction();
      if (outcome.failed > 0) {
        throw new BulkBlockError(bulkBlockFailureMessage(outcome), outcome.failedIds);
      }
      setResolutionMessage(bulkBlockSummary(outcome));
    } finally {
      resolutionInFlight.current = false;
      bulkApproveInFlight.current = false;
    }
  }, [refreshStateAfterAction, requests, setResolutionMessage]);

  const handleRetry = useCallback(() => {
    const isNewestRuntime = runtimeOrder.begin();
    const isNewestQueue = queueOrder.begin();
    // What is on screen stays until there is an answer. A loading flash would
    // take the recovery card away, and its count of failed tries with it.
    return fetchInboxState()
      .then(({ snapshot, items }) => {
        if (isNewestRuntime()) setRuntime({ kind: "ready", snapshot });
        if (isNewestQueue()) setRequests({ kind: "ready", items });
      })
      .catch((error: unknown) => {
        const message =
          error instanceof Error ? error.message : "Unable to load the local approval queue.";
        if (isNewestRuntime()) setRuntime({ kind: "error", message });
        if (isNewestQueue()) setRequests({ kind: "error", message });
      });
  }, []);

  // The supply-chain pages read only the runtime snapshot, with receipts for
  // Feed health. Their Retry must not wait on the approval queue, or a queue
  // failure would keep them behind the error state after Guard is back.
  const refreshHubRuntime = useCallback(async () => {
    const isNewestRuntime = runtimeOrder.begin();
    try {
      const snapshot = await fetchRuntimeSnapshot({ includeItems: false, includeReceipts: true });
      if (!isNewestRuntime()) return;
      setRuntime({ kind: "ready", snapshot });
    } catch (error: unknown) {
      if (!isNewestRuntime()) return;
      setRuntime({ kind: "error", message: error instanceof Error ? error.message : "Unable to reach Guard." });
    }
  }, []);

  const handleRepair = useCallback(async () => {
    await repairApprovalCenter();
    await new Promise<void>((resolve) => setTimeout(resolve, 1200));
    const isNewestRuntime = runtimeOrder.begin();
    const isNewestQueue = queueOrder.begin();
    await fetchInboxState()
      .then(({ snapshot, items }) => {
        if (isNewestRuntime()) setRuntime({ kind: "ready", snapshot });
        if (isNewestQueue()) setRequests({ kind: "ready", items });
      })
      .catch((error: unknown) => {
        const message =
          error instanceof Error ? error.message : "Unable to reconnect to Guard daemon.";
        if (isNewestRuntime()) setRuntime({ kind: "error", message });
        if (isNewestQueue()) setRequests({ kind: "error", message });
      });
  }, []);

  const handleConnectHarness = useCallback((harness: string) => {
    const slug = normalizeHarnessSlug(harness);
    if (slug !== null) {
      navigate(`/apps/${encodeURIComponent(slug)}?tab=settings`);
    }
  }, []);

  const handleTestHarness = useCallback((harness: string) => {
    const slug = normalizeHarnessSlug(harness);
    if (slug !== null) {
      navigate(`/apps/${encodeURIComponent(slug)}?tab=settings`);
    }
  }, []);

  const handleRepairHarness = useCallback((harness: string) => {
    const slug = normalizeHarnessSlug(harness);
    if (slug !== null) {
      navigate(`/apps/${encodeURIComponent(slug)}?tab=settings`);
    }
  }, []);

  const handleRepairProtection = useCallback(async (harnesses: string[]) => {
    return runAutomaticProtectionRepair({
      harnesses,
      displayName: harnessDisplayName,
      refreshStateAfterAction,
    });
  }, [refreshStateAfterAction]);

  const appDetailContent = useMemo(() => {
    if (view !== "app-detail" || !appDetailHarness || runtime.kind !== "ready") {
      return null;
    }
    return (
      <AppDetailWorkspace
        harness={appDetailHarness}
        runtime={runtime.snapshot}
        receipts={receipts.kind === "ready" ? receipts.items : []}
        policies={policies.kind === "ready" ? policies.items : []}
        inventory={inventory.kind === "ready" ? inventory.items : []}
        requests={requests.kind === "ready" ? requests.items : []}
        onGoHome={handleGoHome}
        onOpenApps={handleOpenFleet}
        onOpenRequest={handleOpenRequest}
        onClearAppPolicies={handleClearAppPolicies}
        onClearPolicy={handleClearPolicy}
        onManagedInstallChanged={refreshStateWithoutResult}
      />
    );
  }, [view, appDetailHarness, runtime, receipts, policies, inventory, requests, handleGoHome, handleOpenFleet, handleOpenRequest, handleClearAppPolicies, handleClearPolicy, refreshStateWithoutResult]);

  const policyContent = useMemo(() => {
    if (runtime.kind !== "ready") {
      return null;
    }
    if (policies.kind === "ready") {
      return (
        <Suspense fallback={<LazyFallback />}>
          <PolicyWorkspacePage
            snapshot={runtime.snapshot}
            policies={policies.items}
            onClearPolicy={handleClearPolicy}
            onOpenSettings={handleOpenSettings}
            onOpenInbox={handleOpenInbox}
            onRefreshPolicies={handleRefreshPolicies}
            onNavigate={navigate}
          />
        </Suspense>
      );
    }
    if (policies.kind === "error") {
      return (
        <div className="rounded-2xl border border-red-200 bg-red-50/80 px-4 py-3 text-sm text-red-700">
          {policies.message}
        </div>
      );
    }
    return <LazyFallback />;
  }, [
    runtime,
    policies,
    handleClearPolicy,
    handleOpenSettings,
    handleOpenInbox,
    handleRefreshPolicies,
    navigate,
  ]);

  return (
    <>
      <PulseApprovalOverlay />
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:rounded-lg focus:bg-brand-blue focus:px-4 focus:py-2 focus:text-white focus:outline-none"
      >
        Skip to content
      </a>
      <div aria-live="polite" aria-atomic="true" className="sr-only">
        {viewTitle(view)}
      </div>
    <ApprovalCenterLayout
      view={view}
      requests={requests}
      detail={detail}
      receipts={receipts}
      runtime={runtime}
      inventory={inventory.kind === "ready" ? inventory.items : []}
      activeRequestId={activeRequestId}
      resolutionMessage={resolutionMessage}
      codexResume={codexResume}
      approvalGate={approvalGate}
      onRetryResume={handleRetryResume}
      swarmContent={<>
        {returnedToDevice && <p role="status">Clusters are off. Local Swarm agents are still available.</p>}
        <Suspense fallback={<LazyFallback />}><SwarmWorkspace onEnroll={networkAvailable ? ref => {
          setEnrollmentAgent(ref);
          navigate("/clusters");
        } : undefined} onNavigate={navigate} onOpenRequest={handleOpenRequest} reviews={requests.kind === "ready" ? requests.items : null} /></Suspense>
      </>}
      homeContent={
        <Suspense fallback={<LazyFallback />}>
          {/* The reconnect card below speaks for these while Guard is away. They stay
              mounted, so an answer that is still saving can report how it ended. */}
          <div className={runtime.kind === "error" ? "hidden" : "contents"}>
            <EffectReviewsPanel approvalGate={approvalGate} refreshKey={guardReturns} />
            <EffectPolicyPanel refreshKey={guardReturns} />
          </div>
          <HomeWorkspace
            onOpenCigar={() => navigate("/cigar")}
            cigarStopFailed={cigarStopFailed}
            onCigarStopFailed={setCigarStopFailed}
            requests={requests}
            runtime={runtime}
            receipts={receipts.kind === "ready" ? receipts.items : undefined}
            policies={policies}
            onOpenInbox={handleOpenInbox}
            onOpenFleet={handleOpenFleet}
            onOpenEvidence={handleOpenEvidence}
            onOpenTodayEvidence={handleOpenTodayEvidence}
            onOpenInsights={handleOpenInsights}
            onOpenCommands={handleOpenCommands}
            onOpenSettings={handleOpenSettings}
            onRefreshRuntime={async () => { await refreshStateAfterAction(); }}
            onReconnectSession={handleReconnectSession}
            onOpenRecovery={handleOpenRecovery}
            onOpenSupplyChain={handleOpenSupplyChain}
            onClearPolicies={handleClearPolicies}
            onOpenAppDetail={handleOpenAppDetail}
            clearConfirm={clearConfirm}
            approvalGate={approvalGate}
            onConfirmClear={handleConfirmClear}
            onCancelClear={handleCancelClear}
            onOpenHelp={handleOpenHelp}
            onOpenRequest={handleOpenRequest}
            onConnectHarness={handleConnectHarness}
          />
        </Suspense>
      }
      onGoHome={handleGoHome}
      onNavigate={navigate}
      onOpenRequest={handleOpenRequest}
      onResolve={handleResolve}
      onBulkApprove={handleBulkApprove}
      onBulkBlock={handleBulkBlock}
      onRetry={handleRetry}
      onRetryDetail={() => setDetailRefreshKey((key) => key + 1)}
      onRepair={handleRepair}
      onGuardReconnected={handleRetry}
      guardReturns={guardReturns}
      onReconnectSession={handleReconnectSession}
      onRefreshRuntime={refreshHubRuntime}
      onClearEvidence={handleClearEvidence}
      fleetContent={
        <RuntimeGate
          runtime={runtime}
          loading={<LazyFallback />}
          onReconnectSession={handleReconnectSession}
          onRefreshRuntime={refreshHubRuntime}
        >
          {(snapshot) => (
            <Suspense fallback={<LazyFallback />}>
              <FleetWorkspace
                runtime={snapshot}
                policies={policies.kind === "ready" ? policies.items : []}
                inventory={inventory}
                onConnectHarness={handleConnectHarness}
                onTestHarness={handleTestHarness}
                onRepairHarness={handleRepairHarness}
                onRepairProtection={handleRepairProtection}
                onOpenAppDetail={handleOpenAppDetail}
                onRuntimeRefresh={refreshStateWithoutResult}
              />
            </Suspense>
          )}
        </RuntimeGate>
      }
      appDetailContent={
        <ErrorBoundary onReset={handleGoHome}>
          <Suspense fallback={<LazyFallback />}>
            <RuntimeGate
              runtime={runtime}
              loading={<LazyFallback />}
              onReconnectSession={handleReconnectSession}
              onRefreshRuntime={refreshHubRuntime}
            >
              {() => appDetailContent}
            </RuntimeGate>
          </Suspense>
        </ErrorBoundary>
      }
      extensionsContent={
        <ErrorBoundary onReset={handleGoHome}>
          <Suspense fallback={<LazyFallback />}>
            {browserConnect ? (
              <BrowserConnectPage key={browserConnectPath(browserConnect)} target={browserConnect} onNavigate={navigate} />
            ) : (
              <ExtensionsWorkspace runtime={runtime.kind === "ready" ? runtime.snapshot : null} onRefreshRuntime={refreshStateAfterAction} onNavigate={navigate} />
            )}
          </Suspense>
        </ErrorBoundary>
      }
      protectionRepairContent={
        <ErrorBoundary onReset={handleGoHome}>
          <Suspense fallback={<LazyFallback />}>
            <ProtectionRepairPage guardAway={runtime.kind === "error"} refreshKey={guardReturns} onNavigate={navigate} />
          </Suspense>
        </ErrorBoundary>
      }
      settingsContent={
        <Suspense fallback={<LazyFallback />}>
          <SettingsWorkspace key={view === "cigar" ? "cigar" : "settings"}
            contextOnly={view === "cigar"} guardReturns={guardReturns} onNavigate={navigate} onApprovalGateChange={setApprovalGate} performSettingsWrite={performSettingsWrite} />
        </Suspense>
      }
      networkContent={
        networkAvailable ? <Suspense fallback={<LazyFallback />}>
          <NetworkWorkspace enrollmentAgent={enrollmentAgent} route={pathname} alphaEligible enabled onNavigate={navigate}
            localApps={view === "clusters" && runtime.kind === "ready" ? localAppStatus(runtime.snapshot) : undefined}
            onCheckApp={handleTestHarness}
            cloudWorkspace={runtime.kind === "ready" ? runtime.snapshot.cloud_workspace_id : undefined}
            cloudProfile={networkProfile(runtime)} />
        </Suspense> : <NetworkUnavailable joining={pathname === "/clusters/join"} alphaEligible={networkAccess && networkAccess.alphaEligible} onNavigate={navigate}
          connection={runtime.kind} onRetry={() => setAccessRetry(retry => retry + 1)} save={performSettingsWrite} />
      }
      networkAvailable={networkAvailable}
      networkUnknown={networkAccess === null}
      vaultContent={
        <Suspense fallback={<LazyFallback />}>
          <VaultWorkspace onNavigate={navigate} />
        </Suspense>
      }
      supplyChainHubContent={
        <RuntimeGate
          runtime={runtime}
          loading={<LazyFallback />}
          onReconnectSession={handleReconnectSession}
          onRefreshRuntime={refreshHubRuntime}
        >
          {(snapshot) => (
            <Suspense fallback={<LazyFallback />}>
              <SupplyChainHubWorkspace
                activeView={view}
                snapshot={snapshot}
                receipts={receipts.kind === "ready" ? receipts.items : []}
                policies={policies.kind === "ready" ? policies.items : []}
                approvalGate={approvalGate}
                onClearPolicy={handleClearPolicy}
                onOpenSettings={handleOpenSettings}
                onGoHome={handleGoHome}
                onNavigate={navigate}
                onRuntimeRefresh={refreshStateWithoutResult}
              />
            </Suspense>
          )}
        </RuntimeGate>
      }
      policyContent={
        <RuntimeGate
          runtime={runtime}
          loading={<LazyFallback />}
          onReconnectSession={handleReconnectSession}
          onRefreshRuntime={refreshHubRuntime}
        >
          {() => policyContent}
        </RuntimeGate>
      }
      releasesContent={
        view === "releases" ? (
          <Suspense fallback={<LazyFallback />}>
            <ReleasesWorkspace installedVersion={guardVersion} />
          </Suspense>
        ) : null
      }
      aboutContent={
        <Suspense fallback={<LazyFallback />}>
          <AboutWorkspace runtimeSummary={
            runtime.kind === "ready"
              ? {
                  // TODO: GuardRuntimeSnapshot does not yet expose guard_version or protected_app_count.
                  // When those fields are added, populate them here instead of null/0.
                  guardVersion: guardVersion,
                  cloudState: runtime.snapshot.cloud_state ?? "unknown",
                  cloudStateLabel: runtime.snapshot.cloud_state_label ?? "Unknown",
                  syncConfigured: runtime.snapshot.sync_configured ?? false,
                  syncHealth: runtime.snapshot.cloud_sync_health?.state ?? null,
                  pendingCount: runtime.snapshot.pending_count ?? 0,
                  receiptCount: runtime.snapshot.receipt_count ?? 0,
                  protectedAppCount: 0,
                }
              : null
          } />
        </Suspense>
      }
    />
    {helpOpen && (
      <ErrorBoundary onReset={handleCloseHelp}>
        <Suspense fallback={null}>
          <HelpModal open={helpOpen} onClose={handleCloseHelp} />
        </Suspense>
      </ErrorBoundary>
    )}
    </>);
}
