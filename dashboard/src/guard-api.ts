import { recordBusinessQueueReadResult } from "./business-review-queue-status";
import { parseNativeDecisionSelector } from "./context-assistance/native-decision-selector";
import {
  GUARD_ACTION_TYPES,
  GUARD_DECISION_V2_ACTIONS,
  GUARD_DECISION_V2_CONFIDENCES,
  GUARD_RISK_SIGNAL_V2_CATEGORIES,
  GUARD_RISK_SIGNAL_V2_REDACTION_LEVELS,
  GUARD_RISK_SIGNAL_V2_SEVERITIES,
  CODEX_RESUME_STATUSES
} from "./guard-types";
import { computeTrendBuckets } from "./evidence/evidence-metrics";
import { normalizeOperatorHealth } from "./operator-health";
import { canonicalizeGuardDaemonOrigin, standardGuardDaemonOrigin } from "./guard-daemon-origin";
import { normalizeProtectionHealth, protectionHeadlineFor } from "./protection-health";
import { checkReasonMapValue } from "./protection-repair-reasons";
import { normalizeSupplyChainRepairResult } from "./supply-chain-repair-result";
export { normalizeOperatorHealth } from "./operator-health";
import {
  AUTHORITATIVE_DECISION_INCONSISTENT,
  guardActionDisposition,
  guardDecisionV2Action,
  isActionBearingKey,
  isGuardAction,
  isRecognizedGuardActionInput,
  mostRestrictiveGuardAction,
  normalizeGuardAction,
} from "./guard-action";
import type {
  GuardActionEnvelope,
  GuardAction,
  GuardActionType,
  GuardApprovalPage,
  GuardApprovalPageFilters,
  GuardApprovalPageStatus,
  PackageFirewallActionResponse,
  PackageFirewallActionState,
  PackageFirewallActionType,
  PackageFirewallCliFallback,
  PackageFirewallEntitlement,
  PackageFirewallGlobalActionType,
  PackageFirewallReceipt,
  PackageShimEntry,
  PackageFirewallStatusResponse,
  GuardApprovalRequest,
  GuardArtifactDiff,
  GuardDecisionV2,
  GuardInventoryItem,
  GuardHarnessAction,
  GuardHarnessActionErrorPayload,
  GuardHarnessActionResult,
  GuardManagedInstall,
  GuardNotificationSetupResult,
  GuardPolicyDecision,
  GuardCloudException,
  PackageManagerProtection,
  CodexResumeStatus,
  GuardCodexResumeResult,
  GuardQueueResolutionCopy,
  GuardQueueResolutionResult,
  GuardQueueSummary,
  GuardReceipt,
  GuardReceiptAnalytics,
  GuardInsightsShareResult,
  GuardReceiptAnalyticsBucket,
  GuardReceiptArtifactStat,
  GuardReceiptDailyActivity,
  GuardReceiptHarnessStat,
  GuardRuntimeState,
  GuardRuntimeSnapshot,
  GuardCloudConnectStatusResponse,
  SupplyChainBundle,
  SupplyChainRepairResult,
  SupplyChainSnapshot,
  GuardSettingsPayload,
  GuardPulseConfirmation,
  GuardPulseSettingsPayload,
  GuardSettingsExport,
  GuardHarnessPosturePatch,
  GuardSettings,
  GuardUpdateScheduleResult,
  GuardDaemonReconnectAuthorization,
  GuardUpdateReconnectOptions,
  GuardUpdateStatus,
  GuardUpdateVersionCheck,
  DecisionScope,
  GuardApprovalResolutionInput,
  RiskSignalV2,
  RiskSignalV2Category,
  RiskSignalV2RedactionLevel,
  RiskSignalV2Severity,
} from "./guard-types";
import {
  getDemoDiff,
  getDemoPolicy,
  getDemoReceipts,
  getDemoRequest,
  getDemoRequests,
  demoPresentationSettings,
  isGuardDemoMode
} from "./guard-demo";
import { normalizeApprovalExtensionCoverage } from "./approval-extension-coverage";
import { normalizeApprovalExtensionRecommendation } from "./approval-extension-recommendation";
import { normalizeRuntimeUpgradeAdvice } from "./runtime-upgrade-advice";
import { observeDashboardBuild } from "./dashboard-build";
import { withDeadline } from "./use-automatic-retry";
import {
  decisionRefusedSession,
  decisionSessionCandidates,
  decisionSessionVerdict,
  GuardDecisionSignInRequiredError,
  markAnonymousDecisionRefused,
  markSessionRefused,
  rememberLinkedGuardSession,
  type GuardDecisionSessionVerdict,
} from "./dashboard-decision-session";
import { applyHarnessCigarPatch } from "./fleet-app-modes";
import {
  pulseEnrollmentBody,
  pulseSetupRefusalMessage,
  pulseShowCommandBody,
  sendWithPulseApproval,
  type PulseMinTier,
  type PulseWaitTiming,
} from "./pulse-approval";

const GUARD_TOKEN_PARAM = "guard-token";
const GUARD_DAEMON_PARAM = "guardDaemon";
const GUARD_UPDATE_CHANNEL_STORAGE_KEY = "guard-update-channel";
const GUARD_SURFACE_PROTOCOL_VERSIONS = ["1.1", "1.0"] as const;
const DEFAULT_GUARD_DAEMON_PORT = 4781;
const GUARD_DAEMON_PORT_RANGE = 1000;
const GUARD_DAEMON_DISCOVERY_PROBE_COUNT = 25;
const GUARD_DAEMON_DISCOVERY_PROBE_BATCH_SIZE = 5;
const GUARD_DAEMON_PROBE_TIMEOUT_MS = 800;
// A known daemon gets time for its busy retries; only the port scan stays short.
const GUARD_DAEMON_CANDIDATE_TIMEOUT_MS = 10_000;
const GUARD_DAEMON_RECONNECT_PROTOCOL_VERSION = 1;
const GUARD_DAEMON_RECONNECT_NONCE_BYTES = 32;
const RUNTIME_HEARTBEAT_MAX_AGE_MS = 30_000;
const RUNTIME_HEARTBEAT_FUTURE_TOLERANCE_MS = 5_000;
let guardTokenOverride: string | null = null;
let guardTokenLocationKey: string | null = null;
let guardDaemonReconnectDiagnostic = "dashboard_reconnect_not_started";

type RawGuardApprovalRequest = Omit<
  GuardApprovalRequest,
  | "action_envelope_json"
  | "decision_v2_json"
  | "policy_action"
  | "decision_contract_error"
  | "recommended_scope"
  | "allowed_scopes"
  | "scope_contract_version"
  | "scope_contract_digest"
  | "allowed_scopes_by_action"
  | "recommended_scope_by_action"
  | "scope_restrictions"
  | "task_capability_eligibility"
  | "extension_recommendation"
  | "extension_coverage"
  | "runtime_upgrade"
> & {
  extension_recommendation?: unknown;
  extension_coverage?: unknown;
  runtime_upgrade?: unknown;
  action_envelope_json?: unknown;
  decision_v2_json?: unknown;
  policy_action?: unknown;
  decision_contract_error?: unknown;
  recommended_scope?: unknown;
  allowed_scopes?: unknown;
  scope_contract_version?: unknown;
  scope_contract_digest?: unknown;
  allowed_scopes_by_action?: unknown;
  recommended_scope_by_action?: unknown;
  scope_restrictions?: unknown;
  task_capability_eligibility?: unknown;
};

type RawGuardReceipt = Omit<GuardReceipt, "action_envelope_json" | "policy_decision"> & {
  action_envelope_json?: unknown;
  policy_decision?: unknown;
};

type RawGuardInventoryItem = Omit<GuardInventoryItem, "last_policy_action"> & {
  last_policy_action?: unknown;
};

type ApprovalRequestListPayload = {
  native_business_queue_error?: unknown;
  native_business_queue_checked?: unknown;
  items?: RawGuardApprovalRequest[] | null;
  next_cursor?: unknown;
  total_pending_count?: unknown;
  total_count?: unknown;
  status?: unknown;
};

type RuntimeSnapshotPayload = Omit<
  GuardRuntimeSnapshot,
  | "items"
  | "queue_summary"
  | "supply_chain"
  | "managed_installs"
  | "cloud_command_capability"
  | "operator_health"
  | "protection_health"
  | "runtime_state"
  | "latest_receipts"
  | "inventory"
> & {
  items?: RawGuardApprovalRequest[] | null;
  latest_receipts?: RawGuardReceipt[] | null;
  inventory?: RawGuardInventoryItem[] | null;
  queue_summary?: unknown;
  supply_chain?: unknown;
  managed_installs?: unknown;
  cloud_command_capability?: unknown;
  operator_health?: unknown;
  protection_health?: unknown;
  runtime_state?: unknown;
};

type QueueResolutionPayload = Omit<
  GuardQueueResolutionResult,
  | "item"
  | "resolved_request"
  | "remaining_pending_summaries"
  | "resolved_duplicate_ids"
  | "resolved_scope_ids"
  | "copy"
  | "codexResume"
> & {
  item?: RawGuardApprovalRequest | null;
  resolved_request?: RawGuardApprovalRequest | null;
  remaining_pending_summaries?: RawGuardApprovalRequest[] | null;
  resolved_duplicate_ids?: unknown;
  resolved_scope_ids?: unknown;
  copy?: unknown;
  codexResume?: unknown;
};

async function readJson<T>(input: RequestInfo, init?: RequestInit): Promise<T> {
  const response = await fetchWithGuardAuth(input, init);
  if (!response.ok) {
    throw new Error(await requestErrorMessage(response, `Request failed with ${response.status}`));
  }
  return (await response.json()) as T;
}

/** Longer than a busy Guard needs for these reads, so only one that hangs runs into it. */
export const STATE_READ_LIMIT_MS = 20_000;

/**
 * A read that ends even when Guard takes the request and never answers. The
 * dashboard polls one read at a time, so a hung one would stop it for good.
 */
export async function readJsonInTime<T>(
  input: RequestInfo,
  init: Pick<RequestInit, "signal"> = {},
  limitMs = STATE_READ_LIMIT_MS,
): Promise<T> {
  const request = new AbortController();
  const cancel = () => request.abort();
  if (init.signal?.aborted) cancel();
  init.signal?.addEventListener("abort", cancel);
  try {
    return await withDeadline(readJson<T>(input, { signal: request.signal }), limitMs);
  } finally {
    init.signal?.removeEventListener("abort", cancel);
    request.abort();
  }
}

export class GuardOperationTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GuardOperationTimeoutError";
  }
}

/** Pause and restart a local-protection deadline around a wait on the user. */
export type LocalProtectionDeadline = {
  /** Stop counting: the operation is waiting on the user, not on Guard. */
  pause: () => void;
  /** Count a fresh `timeoutMs` from now: the operation is waiting on Guard again. */
  restart: () => void;
};

/**
 * Run `operation` under a deadline. While a Pulse approval waits on the YID
 * app the operation pauses the deadline (that wait has its own 16-minute
 * window and fails closed), and restarts it for the resubmission, so every
 * call to Guard stays bounded.
 */
export function withLocalProtectionDeadline<T>(
  operation: (signal: AbortSignal, deadline: LocalProtectionDeadline) => Promise<T>,
  timeoutMs: number,
  message: string,
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let expire: () => void = () => undefined;
  const pause = () => {
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
  };
  const restart = () => {
    pause();
    timer = setTimeout(expire, timeoutMs);
  };
  const deadline = new Promise<never>((_, reject) => {
    expire = () => {
      reject(new GuardOperationTimeoutError(message));
      controller.abort();
    };
  });
  restart();
  return Promise.race([
    Promise.resolve().then(() => operation(controller.signal, { pause, restart })),
    deadline,
  ]).finally(pause);
}

function fetchLocalProtectionJson(
  input: string,
  init: RequestInit,
  timeoutMs: number,
  message: string,
): Promise<{ response: Response; payload: unknown }> {
  return withLocalProtectionDeadline(async (signal, deadline) => {
    const response = await fetchWithGuardAuth(
      input,
      { ...init, signal },
      { onPending: deadline.pause, onApproved: deadline.restart },
    );
    const payload = (await response.json().catch(() => null)) as unknown;
    return { response, payload };
  }, timeoutMs, message);
}

async function requestErrorMessage(response: Response, fallback: string): Promise<string> {
  try {
    const payload = await response.clone().json();
    if (!isRecord(payload)) {
      return fallback;
    }
    const message = payload["message"];
    if (typeof message === "string" && message.trim()) {
      return message;
    }
    const error = payload["error"];
    if (typeof error === "string" && error.trim()) {
      return `${error} (${response.status})`;
    }
  } catch {
    return fallback;
  }
  return fallback;
}

export class GuardRequestResolutionError extends Error {
  readonly status: number;
  readonly payload: Record<string, unknown> | null;

  constructor(status: number, payload: Record<string, unknown> | null, fallback: string) {
    const error = typeof payload?.["error"] === "string" ? payload["error"] : null;
    const message = typeof payload?.["message"] === "string" ? payload["message"] : null;
    super(message?.trim() || (error?.trim() ? `${error} (${status})` : fallback));
    this.name = "GuardRequestResolutionError";
    this.status = status;
    this.payload = payload;
  }
}

export class GuardHarnessActionError extends Error {
  readonly status: number;
  readonly payload: GuardHarnessActionErrorPayload | null;

  constructor(status: number, payload: GuardHarnessActionErrorPayload | null) {
    super(payload?.message ?? payload?.error ?? `Harness action failed with ${status}`);
    this.name = "GuardHarnessActionError";
    this.status = status;
    this.payload = payload;
  }
}

function guardParams(): URLSearchParams {
  const params = new URLSearchParams(window.location.search);
  const fragment = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : window.location.hash;
  for (const [key, value] of new URLSearchParams(fragment)) {
    params.set(key, value);
  }
  return params;
}

function guardParam(name: string): string | null {
  return guardParams().get(name);
}

function readBrowserStorage(getStorage: () => Storage, name: string): string | null {
  try {
    return getStorage().getItem(name);
  } catch {
    return null;
  }
}

function readGuardStorage(name: string): string | null {
  return readBrowserStorage(() => window.sessionStorage, name) ?? readBrowserStorage(() => window.localStorage, name);
}

function saveBrowserStorage(getStorage: () => Storage, name: string, value: string): void {
  try {
    getStorage().setItem(name, value);
  } catch {
    // Fall back to whichever storage remains available.
  }
}

function saveGuardStorage(name: string, value: string): void {
  saveBrowserStorage(() => window.sessionStorage, name, value);
  saveBrowserStorage(() => window.localStorage, name, value);
}

function isGuardUpdateChannel(value: unknown): value is "stable" | "alpha" {
  return value === "stable" || value === "alpha";
}

export function readRememberedGuardUpdateChannel(): "stable" | "alpha" | null {
  if (typeof window === "undefined") {
    return null;
  }
  const value = readGuardStorage(GUARD_UPDATE_CHANNEL_STORAGE_KEY);
  return isGuardUpdateChannel(value) ? value : null;
}

function rememberGuardUpdateChannel(channel: "stable" | "alpha"): void {
  if (typeof window !== "undefined") {
    saveGuardStorage(GUARD_UPDATE_CHANNEL_STORAGE_KEY, channel);
  }
}

export function readGuardToken(): string | null {
  const locationKey = `${window.location.origin}${window.location.pathname}${window.location.search}${window.location.hash}`;
  if (guardTokenLocationKey !== locationKey) {
    guardTokenOverride = null;
    guardTokenLocationKey = locationKey;
  }
  if (guardTokenOverride !== null) {
    return guardTokenOverride;
  }
  const guardToken = guardParam(GUARD_TOKEN_PARAM);
  if (guardToken) {
    return rememberLinkedGuardSession(guardToken);
  }
  return readGuardStorage(GUARD_TOKEN_PARAM);
}

export { GuardDecisionSignInRequiredError, type GuardDecisionSessionVerdict } from "./dashboard-decision-session";

/** The session this tab should decide `requestId` with, or why it cannot. */
export function guardDecisionSession(requestId: string): GuardDecisionSessionVerdict {
  if (isGuardDemoMode()) {
    return { kind: "ready", token: null };
  }
  return decisionSessionVerdict(requestId, readGuardToken());
}

/**
 * A decision call sent with each session that may decide its request in
 * turn. A session the daemon refuses is remembered and the next one is
 * tried; when none is left the card asks the user to sign in. A 401 that
 * carries an approval-gate code is the gate's answer and is returned as is.
 */
async function fetchDecisionWithSession(
  requestId: string,
  input: string,
  init: (guardToken: string | null) => RequestInit,
): Promise<Response> {
  const verdict = guardDecisionSession(requestId);
  if (verdict.kind === "sign_in") {
    throw new GuardDecisionSignInRequiredError(requestId, verdict.reason);
  }
  const candidates = isGuardDemoMode() ? [] : decisionSessionCandidates(requestId, readGuardToken());
  const tokens: Array<string | null> = candidates.length > 0 ? candidates : [null];
  for (const token of tokens) {
    // The tab's own session may be renewed by the first call; every Pulse
    // continuation then sends the renewed one, not the session it replaced.
    const tabSession = token !== null && token === readGuardToken();
    const send = (sendInput: RequestInfo, sendInit?: RequestInit): Promise<Response> =>
      tabSession
        ? fetchWithGuardAuthOnce(sendInput, sendInit)
        : daemonFetch(guardApiInput(sendInput), withGuardAuthForToken(sendInit, token));
    const response = await sendWithPulseApproval(send, input, init(token));
    if (!(await decisionRefusedSession(response))) {
      return response;
    }
    if (token === null) {
      markAnonymousDecisionRefused();
      throw new GuardDecisionSignInRequiredError(requestId, "no_session");
    }
    markSessionRefused(token);
  }
  throw new GuardDecisionSignInRequiredError(requestId, "expired");
}

function saveGuardToken(guardToken: string): void {
  guardTokenOverride = guardToken;
  saveGuardStorage(GUARD_TOKEN_PARAM, guardToken);
}

function saveGuardDaemonOrigin(daemonOrigin: string): void {
  saveGuardStorage(GUARD_DAEMON_PARAM, daemonOrigin);
}

function preferredGuardDaemonPort(): number {
  const establishedOrigin = establishedGuardDaemonOriginForReconnect();
  const rawDaemonUrl = guardParam(GUARD_DAEMON_PARAM);
  const suppliedToken = guardParam(GUARD_TOKEN_PARAM);
  const mayUseUnboundHint = Boolean(suppliedToken?.trim()) || !readGuardStorage(GUARD_TOKEN_PARAM);
  const fromOrigin =
    establishedOrigin ??
    (rawDaemonUrl && mayUseUnboundHint ? localGuardDaemonOrigin(rawDaemonUrl) : null) ??
    (() => {
      const storedDaemonUrl = readGuardStorage(GUARD_DAEMON_PARAM);
      return storedDaemonUrl ? localGuardDaemonOrigin(storedDaemonUrl) : null;
    })();
  if (fromOrigin) {
    try {
      const port = Number(new URL(fromOrigin).port);
      if (Number.isInteger(port) && port > 0) {
        return port;
      }
    } catch {
      // fall through
    }
  }
  const port = Number(window.location.port);
  if (Number.isInteger(port) && port > 0) {
    return port;
  }
  return DEFAULT_GUARD_DAEMON_PORT;
}

export function buildGuardDaemonCandidatePorts(preferredPort: number): number[] {
  const ports: number[] = [];
  const inStandardRange =
    preferredPort >= DEFAULT_GUARD_DAEMON_PORT &&
    preferredPort < DEFAULT_GUARD_DAEMON_PORT + GUARD_DAEMON_PORT_RANGE;
  for (let step = 0; step < GUARD_DAEMON_DISCOVERY_PROBE_COUNT; step += 1) {
    if (inStandardRange) {
      const offset = preferredPort - DEFAULT_GUARD_DAEMON_PORT;
      const candidateOffset =
        ((offset + step) % GUARD_DAEMON_PORT_RANGE + GUARD_DAEMON_PORT_RANGE) % GUARD_DAEMON_PORT_RANGE;
      ports.push(DEFAULT_GUARD_DAEMON_PORT + candidateOffset);
    } else {
      ports.push(preferredPort + step);
    }
  }
  return ports;
}

async function probeGuardDaemonHealth(origin: string): Promise<boolean> {
  const candidateOrigin = localGuardDaemonOrigin(origin);
  if (!candidateOrigin) {
    return false;
  }
  try {
    const { response, payload } = await fetchGuardDaemonCandidateJson(
      `${candidateOrigin}/healthz`,
      { redirect: "error" },
      GUARD_DAEMON_PROBE_TIMEOUT_MS,
    );
    if (!response.ok) {
      return false;
    }
    if (!isRecord(payload)) {
      return false;
    }
    return payload.ok === true && payload.compatibility_version === 2;
  } catch {
    return false;
  }
}

async function fetchGuardDaemonCandidateJson(
  input: RequestInfo,
  init: RequestInit,
  timeoutMs = GUARD_DAEMON_CANDIDATE_TIMEOUT_MS,
): Promise<{ response: Response; payload: unknown }> {
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await daemonFetch(input, { ...init, signal: controller.signal });
    const payload: unknown = await response.json();
    return { response, payload };
  } finally {
    window.clearTimeout(timeoutId);
  }
}

async function probeGuardDaemonCandidatePortsInBatches(
  ports: number[],
  probe: (port: number, origin: string) => Promise<boolean>,
): Promise<string | null> {
  for (let index = 0; index < ports.length; index += GUARD_DAEMON_DISCOVERY_PROBE_BATCH_SIZE) {
    const batch = ports.slice(index, index + GUARD_DAEMON_DISCOVERY_PROBE_BATCH_SIZE);
    const results = await Promise.all(
      batch.map(async (port) => {
        const origin = `http://127.0.0.1:${port}`;
        const ok = await probe(port, origin);
        return { port, origin, ok };
      }),
    );
    const active = results.find((result) => result.ok);
    if (active) {
      return active.origin;
    }
  }
  return null;
}

export async function discoverGuardDaemonOrigin(preferredPort = preferredGuardDaemonPort()): Promise<string | null> {
  const ports = buildGuardDaemonCandidatePorts(preferredPort);
  return probeGuardDaemonCandidatePortsInBatches(ports, async (_port, origin) => probeGuardDaemonHealth(origin));
}

export function updateReconnectSucceeded(
  status: GuardUpdateStatus,
  options: GuardUpdateReconnectOptions,
): boolean {
  if (!options.expectedPreviousVersion) {
    return true;
  }
  if (status.update_in_progress === true) {
    return false;
  }
  if (status.update_available !== true) {
    return true;
  }
  if (
    options.expectedLatestVersion &&
    status.current_version === options.expectedLatestVersion
  ) {
    return true;
  }
  if (status.current_version !== options.expectedPreviousVersion) {
    return true;
  }
  if (
    options.scheduledStartedAt &&
    status.update_attempt_started_at === options.scheduledStartedAt &&
    status.update_attempt_message?.trim()
  ) {
    return true;
  }
  return options.sawUpdateInProgress === true;
}

type GuardDaemonReconnectChallenge = {
  protocol_version: 1;
  reconnect_id: string;
  client_nonce: string;
  server_nonce: string;
  state_id: string;
  candidate_origin: string;
  installation_id: string;
  guard_home_id: string;
  surface: "dashboard";
  issued_at_ms: number;
  expires_at_ms: number;
};

function isHexDigest(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

function randomHex(bytes: number): string {
  const value = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(value);
  return [...value].map((item) => item.toString(16).padStart(2, "0")).join("");
}

function hexBytes(value: string): Uint8Array {
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < value.length; index += 2) {
    bytes[index / 2] = Number.parseInt(value.slice(index, index + 2), 16);
  }
  return bytes;
}

function canonicalReconnectPayload(value: Record<string, string | number>): string {
  const entries = Object.entries(value).sort(([left], [right]) => {
    if (left < right) return -1;
    if (left > right) return 1;
    return 0;
  });
  return JSON.stringify(Object.fromEntries(entries));
}

async function dashboardReconnectProof(
  verifier: string,
  proofContext: "server" | "client",
  challenge: GuardDaemonReconnectChallenge,
): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    hexBytes(verifier).buffer as ArrayBuffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const message = new TextEncoder().encode(
    canonicalReconnectPayload({ proof_context: proofContext, ...challenge }),
  ).buffer as ArrayBuffer;
  const signature = await globalThis.crypto.subtle.sign("HMAC", key, message);
  return [...new Uint8Array(signature)].map((item) => item.toString(16).padStart(2, "0")).join("");
}

function constantTimeHexEqual(left: string, right: string): boolean {
  if (!isHexDigest(left) || !isHexDigest(right)) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return difference === 0;
}

function parseReconnectAuthorization(payload: unknown): GuardDaemonReconnectAuthorization | null {
  if (!isRecord(payload)) {
    return null;
  }
  if (
    payload["protocol_version"] !== GUARD_DAEMON_RECONNECT_PROTOCOL_VERSION ||
    payload["surface"] !== "dashboard" ||
    !isHexDigest(payload["reconnect_id"]) ||
    !isHexDigest(payload["verifier"]) ||
    !isHexDigest(payload["installation_id"]) ||
    !isHexDigest(payload["guard_home_id"]) ||
    typeof payload["issued_at_ms"] !== "number" ||
    typeof payload["expires_at_ms"] !== "number" ||
    payload["expires_at_ms"] <= payload["issued_at_ms"]
  ) {
    return null;
  }
  const now = Date.now();
  if (payload["issued_at_ms"] > now + 5_000 || payload["expires_at_ms"] > now + 305_000) {
    return null;
  }
  return {
    protocolVersion: 1,
    reconnectId: payload["reconnect_id"],
    verifier: payload["verifier"],
    surface: "dashboard",
    issuedAtMs: payload["issued_at_ms"],
    expiresAtMs: payload["expires_at_ms"],
    installationId: payload["installation_id"],
    guardHomeId: payload["guard_home_id"],
  };
}

function parseReconnectChallenge(
  payload: unknown,
  authorization: GuardDaemonReconnectAuthorization,
  candidateOrigin: string,
  clientNonce: string,
): { challenge: GuardDaemonReconnectChallenge; proof: string } | null {
  if (!isRecord(payload)) {
    return null;
  }
  const stringFields = ["state_id"] as const;
  if (
    payload["protocol_version"] !== GUARD_DAEMON_RECONNECT_PROTOCOL_VERSION ||
    payload["reconnect_id"] !== authorization.reconnectId ||
    payload["client_nonce"] !== clientNonce ||
    payload["candidate_origin"] !== candidateOrigin ||
    payload["installation_id"] !== authorization.installationId ||
    payload["guard_home_id"] !== authorization.guardHomeId ||
    payload["surface"] !== authorization.surface ||
    !isHexDigest(payload["server_nonce"]) ||
    !isHexDigest(payload["proof"]) ||
    !stringFields.every((field) => typeof payload[field] === "string" && payload[field].length > 0) ||
    typeof payload["issued_at_ms"] !== "number" ||
    typeof payload["expires_at_ms"] !== "number"
  ) {
    return null;
  }
  const challenge: GuardDaemonReconnectChallenge = {
    protocol_version: 1,
    reconnect_id: authorization.reconnectId,
    client_nonce: clientNonce,
    server_nonce: payload["server_nonce"],
    state_id: payload["state_id"] as string,
    candidate_origin: candidateOrigin,
    installation_id: authorization.installationId,
    guard_home_id: authorization.guardHomeId,
    surface: "dashboard",
    issued_at_ms: payload["issued_at_ms"],
    expires_at_ms: payload["expires_at_ms"],
  };
  const now = Date.now();
  if (
    challenge.issued_at_ms > now + 5_000 ||
    challenge.expires_at_ms < now ||
    challenge.expires_at_ms > authorization.expiresAtMs
  ) {
    return null;
  }
  return { challenge, proof: payload["proof"] };
}

export async function prepareGuardDaemonReconnect(): Promise<GuardDaemonReconnectAuthorization> {
  const daemonOrigin = establishedGuardDaemonOriginForReconnect();
  const guardToken = readGuardToken();
  if (!daemonOrigin || !guardToken) {
    guardDaemonReconnectDiagnostic = "dashboard_reconnect_prepare_origin_unavailable";
    throw new Error("Guard could not identify the authenticated daemon for a secure reconnect.");
  }
  let response = await daemonFetch(`${daemonOrigin}/v1/update/reconnect/prepare`, withGuardAuthForToken({
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
    redirect: "error",
  }, guardToken));
  if (response.status === 401) {
    const refreshedToken = await initializeGuardDashboardSessionAtOrigin(daemonOrigin, guardToken);
    if (refreshedToken && refreshedToken !== guardToken) {
      saveGuardToken(refreshedToken);
      response = await daemonFetch(`${daemonOrigin}/v1/update/reconnect/prepare`, withGuardAuthForToken({
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
        redirect: "error",
      }, refreshedToken));
    }
  }
  const authorization = response.ok ? parseReconnectAuthorization(await response.json()) : null;
  if (!authorization || authorization.expiresAtMs <= Date.now()) {
    guardDaemonReconnectDiagnostic = "dashboard_reconnect_prepare_failed";
    throw new Error("Guard could not prepare a secure dashboard reconnect.");
  }
  guardDaemonReconnectDiagnostic = "dashboard_reconnect_prepared";
  return authorization;
}

function establishedGuardDaemonOriginForReconnect(): string | null {
  const pageOrigin = localGuardDaemonOrigin(window.location.origin);
  if (pageOrigin) {
    return pageOrigin;
  }
  const suppliedToken = guardParam(GUARD_TOKEN_PARAM);
  if (suppliedToken?.trim()) {
    const suppliedDaemon = guardParam(GUARD_DAEMON_PARAM);
    const suppliedOrigin = suppliedDaemon ? localGuardDaemonOrigin(suppliedDaemon) : null;
    if (suppliedOrigin) {
      return suppliedOrigin;
    }
  }
  const storedDaemon = readGuardStorage(GUARD_DAEMON_PARAM);
  return storedDaemon ? localGuardDaemonOrigin(storedDaemon) : null;
}

export function readGuardDaemonReconnectDiagnostic(): string {
  return guardDaemonReconnectDiagnostic;
}

async function authenticateGuardDaemonCandidate(
  origin: string,
  authorization: GuardDaemonReconnectAuthorization,
): Promise<boolean> {
  const candidateOrigin = localGuardDaemonOrigin(origin);
  if (!candidateOrigin || authorization.expiresAtMs <= Date.now()) {
    guardDaemonReconnectDiagnostic = "dashboard_reconnect_authorization_expired";
    return false;
  }
  const clientNonce = randomHex(GUARD_DAEMON_RECONNECT_NONCE_BYTES);
  try {
    const { response: challengeResponse, payload: challengePayload } = await fetchGuardDaemonCandidateJson(`${candidateOrigin}/v1/update/reconnect/challenge`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        protocol_version: GUARD_DAEMON_RECONNECT_PROTOCOL_VERSION,
        reconnect_id: authorization.reconnectId,
        client_nonce: clientNonce,
        candidate_origin: candidateOrigin,
      }),
      redirect: "error",
    });
    if (!challengeResponse.ok) {
      guardDaemonReconnectDiagnostic = "dashboard_reconnect_candidate_unavailable";
      return false;
    }
    const parsed = parseReconnectChallenge(
      challengePayload,
      authorization,
      candidateOrigin,
      clientNonce,
    );
    if (!parsed) {
      guardDaemonReconnectDiagnostic = "dashboard_reconnect_challenge_invalid";
      return false;
    }
    const expectedServerProof = await dashboardReconnectProof(
      authorization.verifier,
      "server",
      parsed.challenge,
    );
    if (!constantTimeHexEqual(parsed.proof, expectedServerProof)) {
      guardDaemonReconnectDiagnostic = "dashboard_reconnect_server_proof_invalid";
      return false;
    }
    const clientProof = await dashboardReconnectProof(
      authorization.verifier,
      "client",
      parsed.challenge,
    );
    const { response: verificationResponse, payload: verificationPayload } = await fetchGuardDaemonCandidateJson(`${candidateOrigin}/v1/update/reconnect/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        protocol_version: GUARD_DAEMON_RECONNECT_PROTOCOL_VERSION,
        challenge: parsed.challenge,
        proof: clientProof,
      }),
      redirect: "error",
    });
    if (!verificationResponse.ok) {
      guardDaemonReconnectDiagnostic = "dashboard_reconnect_client_proof_rejected";
      return false;
    }
    if (!isRecord(verificationPayload) || verificationPayload["verified"] !== true) {
      guardDaemonReconnectDiagnostic = "dashboard_reconnect_client_proof_rejected";
      return false;
    }
    guardDaemonReconnectDiagnostic = "dashboard_reconnect_proof_accepted";
    return true;
  } catch {
    guardDaemonReconnectDiagnostic = "dashboard_reconnect_candidate_unavailable";
    return false;
  }
}

async function initializeGuardDashboardSessionAtOrigin(
  origin: string,
  guardToken: string | null,
): Promise<string | null> {
  const candidateOrigin = localGuardDaemonOrigin(origin);
  if (!candidateOrigin) {
    return null;
  }
  try {
    const { response, payload } = await fetchGuardDaemonCandidateJson(`${candidateOrigin}/v1/initialize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(guardToken ? { "X-Guard-Dashboard-Session": guardToken } : {}),
      },
      body: JSON.stringify({
        client_name: "guard-dashboard-web",
        surface: "dashboard",
        supported_protocol_versions: [...GUARD_SURFACE_PROTOCOL_VERSIONS],
      }),
      redirect: "error",
    });
    if (!response.ok) {
      return null;
    }
    return parseDashboardSessionToken(payload);
  } catch {
    return null;
  }
}

export async function ensureGuardDashboardSession(): Promise<boolean> {
  const origin =
    establishedGuardDaemonOriginForReconnect() ?? (await discoverGuardDaemonOrigin());
  if (!origin) {
    return false;
  }
  const existing = readGuardToken();
  let token = await initializeGuardDashboardSessionAtOrigin(origin, existing);
  if (!token && existing) {
    token = await initializeGuardDashboardSessionAtOrigin(origin, null);
  }
  if (!token) {
    return false;
  }
  saveGuardToken(token);
  saveGuardDaemonOrigin(origin);
  return true;
}

export async function fetchGuardUpdateStatusAtOrigin(
  origin: string,
  guardToken: string | null,
): Promise<GuardUpdateStatus> {
  const candidateOrigin = localGuardDaemonOrigin(origin);
  if (!candidateOrigin) {
    throw new Error("Invalid Guard daemon origin");
  }
  const { response, payload } = await fetchGuardDaemonCandidateJson(`${candidateOrigin}/v1/update/status`, {
    headers: guardToken ? { "X-Guard-Dashboard-Session": guardToken } : {},
    redirect: "error",
  });
  if (!response.ok) {
    throw new Error(`Update status failed with ${response.status}`);
  }
  return normalizeGuardUpdateStatus(payload);
}

export function redirectToGuardDaemonOrigin(
  origin: string,
  guardToken: string | null,
): void {
  const candidateOrigin = localGuardDaemonOrigin(origin);
  if (!candidateOrigin) {
    guardDaemonReconnectDiagnostic = "dashboard_reconnect_origin_invalid";
    return;
  }
  const url = new URL(candidateOrigin);
  url.pathname = window.location.pathname;
  url.search = window.location.search;
  const fragmentPairs: string[] = [];
  if (guardToken) {
    fragmentPairs.push(`${GUARD_TOKEN_PARAM}=${encodeURIComponent(guardToken)}`);
  }
  fragmentPairs.push(`${GUARD_DAEMON_PARAM}=${encodeURIComponent(candidateOrigin)}`);
  url.hash = fragmentPairs.join("&");
  window.location.replace(url.toString()); // NOSONAR - re-canonicalized to exact loopback; caller authenticates it
}

export async function reconnectGuardDaemonAfterUpdate(
  options?: GuardUpdateReconnectOptions,
): Promise<{ origin: string | null; status: GuardUpdateStatus | null; sawUpdateInProgress: boolean } | null> {
  const reconnectOptions = options ?? {};
  const authorization = reconnectOptions.authorization;
  if (!authorization) {
    guardDaemonReconnectDiagnostic = "dashboard_reconnect_authorization_missing";
    return null;
  }
  const guardToken = readGuardToken();
  const awaitingVersionChange = Boolean(reconnectOptions.expectedPreviousVersion);
  const ports = buildGuardDaemonCandidatePorts(preferredGuardDaemonPort());
  let sawUpdateInProgress = reconnectOptions.sawUpdateInProgress === true;

  for (let index = 0; index < ports.length; index += GUARD_DAEMON_DISCOVERY_PROBE_BATCH_SIZE) {
    const batch = ports.slice(index, index + GUARD_DAEMON_DISCOVERY_PROBE_BATCH_SIZE);
    const results = await Promise.all(
      batch.map(async (port) => {
        const origin = `http://127.0.0.1:${port}`;
        if (!(await probeGuardDaemonHealth(origin))) {
          return null;
        }
        if (!(await authenticateGuardDaemonCandidate(origin, authorization))) {
          return null;
        }
        try {
          const status = await fetchGuardUpdateStatusAtOrigin(origin, guardToken);
          if (status.update_in_progress === true) {
            return { origin: null, status: null, sawUpdateInProgress: true };
          }
          if (awaitingVersionChange && !updateReconnectSucceeded(status, { ...reconnectOptions, sawUpdateInProgress })) {
            return { origin: null, status: null, sawUpdateInProgress };
          }
          return { origin, status, sawUpdateInProgress };
        } catch {
          return null;
        }
      }),
    );

    const active = results.find((result) => result !== null && result.origin !== null && result.status !== null);
    if (active?.origin && active.status) {
      const refreshedToken = await initializeGuardDashboardSessionAtOrigin(active.origin, guardToken);
      if (refreshedToken) {
        saveGuardToken(refreshedToken);
      }
      saveGuardDaemonOrigin(active.origin);
      return {
        origin: active.origin,
        status: active.status,
        sawUpdateInProgress: active.sawUpdateInProgress,
      };
    }

    const partial = results.find((result) => result !== null);
    if (partial) {
      sawUpdateInProgress = partial.sawUpdateInProgress;
      return { origin: null, status: null, sawUpdateInProgress };
    }
  }

  return null;
}

function readGuardDaemonOrigin(): string | null {
  const rawDaemonUrl = guardParam(GUARD_DAEMON_PARAM);
  if (rawDaemonUrl) {
    const daemonOrigin = localGuardDaemonOrigin(rawDaemonUrl);
    const suppliedToken = guardParam(GUARD_TOKEN_PARAM);
    const hasStoredToken = Boolean(readGuardStorage(GUARD_TOKEN_PARAM));
    if (daemonOrigin && (Boolean(suppliedToken?.trim()) || !hasStoredToken)) {
      saveGuardStorage(GUARD_DAEMON_PARAM, daemonOrigin);
      return daemonOrigin;
    }
  }
  const pageOrigin = standardGuardDaemonOrigin(
    window.location.origin,
    DEFAULT_GUARD_DAEMON_PORT,
    GUARD_DAEMON_PORT_RANGE,
  );
  if (pageOrigin) {
    saveGuardStorage(GUARD_DAEMON_PARAM, pageOrigin);
    return pageOrigin;
  }
  const storedDaemonUrl = readGuardStorage(GUARD_DAEMON_PARAM);
  const storedDaemonOrigin = storedDaemonUrl ? localGuardDaemonOrigin(storedDaemonUrl) : null;
  return storedDaemonOrigin;
}

export { canonicalizeGuardDaemonOrigin } from "./guard-daemon-origin";

function localGuardDaemonOrigin(rawUrl: string): string | null {
  return canonicalizeGuardDaemonOrigin(rawUrl);
}

function guardApiInput(input: RequestInfo): RequestInfo {
  const daemonOrigin = readGuardDaemonOrigin();
  if (!daemonOrigin || typeof input !== "string" || !input.startsWith("/")) {
    return input;
  }
  return `${daemonOrigin}${input}`;
}

function withGuardAuth(init?: RequestInit): RequestInit | undefined {
  return withGuardAuthForToken(init, readGuardToken());
}

// A busy computer can keep Guard's policy check from answering in time. The
// daemon then refuses the request before acting on it, so sending it again
// is safe. A refused restart is not busy and is not retried.
const BUSY_RETRY_DELAYS_MS = [300, 900, 2_000];

async function isBusyRefusal(response: Response): Promise<boolean> {
  if (response.status !== 503) {
    return false;
  }
  try {
    const payload: unknown = await response.clone().json();
    return (
      isRecord(payload) &&
      payload["error"] === "native_route_policy_unavailable" &&
      payload["reason_code"] === undefined
    );
  } catch {
    return false;
  }
}

// An abort during the wait rejects the way fetch does, so callers that
// recover from a timed-out request still see the AbortError.
function waitForRetry(delayMs: number, signal: AbortSignal | null | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, delayMs);
    function onAbort(): void {
      clearTimeout(timer);
      reject(signal?.reason);
    }
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

// Every daemon response names the dashboard bundle it serves; note it so a tab
// left running an older bundle after a Guard update can load the current one.
async function daemonFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  let response = await fetch(input, init);
  observeDashboardBuild(response);
  const resendable = !(input instanceof Request) && (init?.body == null || typeof init.body === "string");
  for (const delayMs of resendable ? BUSY_RETRY_DELAYS_MS : []) {
    if (!(await isBusyRefusal(response))) {
      break;
    }
    await waitForRetry(delayMs, init?.signal);
    response = await fetch(input, init);
    observeDashboardBuild(response);
  }
  return response;
}

function withGuardAuthForToken(
  init: RequestInit | undefined,
  guardToken: string | null,
): RequestInit | undefined {
  if (!guardToken) {
    return init;
  }
  const headers = new Headers(init?.headers);
  headers.set("X-Guard-Dashboard-Session", guardToken);
  return {
    ...init,
    headers
  };
}

export async function fetchWithGuardAuth(
  input: RequestInfo,
  init?: RequestInit,
  pulse?: PulseWaitTiming,
): Promise<Response> {
  // Every gated request goes through the Pulse flow when the gate asks for it.
  return sendWithPulseApproval(fetchWithGuardAuthOnce, input, init, pulse);
}

async function fetchWithGuardAuthOnce(input: RequestInfo, init?: RequestInit): Promise<Response> {
  const requestInput = guardApiInput(input);
  const guardToken = readGuardToken();
  const response = await daemonFetch(requestInput, withGuardAuthForToken(init, guardToken));
  if (response.status !== 401 || !guardToken || input instanceof Request) {
    return response;
  }
  if (typeof input === "string" && input.startsWith("/v1/agent-network/broker/")
    && (await response.clone().json().catch(() => null))?.error === "network_consent_required") {
    return response;
  }
  const refreshedGuardToken = await refreshGuardDashboardSession(guardToken, init?.signal);
  if (!refreshedGuardToken || refreshedGuardToken === guardToken) {
    return response;
  }
  saveGuardToken(refreshedGuardToken);
  return daemonFetch(requestInput, withGuardAuthForToken(init, refreshedGuardToken));
}

export async function fetchCommandActivityApi(input: RequestInfo, init?: RequestInit): Promise<Response> {
  const approvedPath =
    typeof input === "string" &&
    /^\/v1\/(?:command-activity(?:\/(?:analytics|diagnostics|events|feedback))?|command-extensions)(?:\?[^#]*)?$/.test(
      input,
    );
  if (!approvedPath) {
    throw new Error("Invalid command activity API path");
  }
  return fetchWithGuardAuth(input, init);
}

/** The friction report read: one window length from the panel's fixed choices. */
export async function fetchFrictionMetricsApi(input: RequestInfo, init?: RequestInit): Promise<Response> {
  if (typeof input !== "string" || !/^\/v1\/metrics\/friction\?days=(?:7|30|90)$/.test(input)) {
    throw new Error("Invalid friction metrics API path");
  }
  return fetchWithGuardAuth(input, init);
}

export async function fetchExtensionControlApi(input: RequestInfo, init?: RequestInit): Promise<Response> {
  const approvedPath =
    typeof input === "string" &&
    /^\/v1\/extension-controls\/(?:catalog|effective|history|preview|test|apply|refresh|recover-authority|acknowledge-degraded)$/.test(input);
  if (!approvedPath) {
    throw new Error("Invalid extension-control API path");
  }
  return fetchWithGuardAuth(input, init);
}

/** Provider integration routes: the list, one provider, and its preview/apply/test actions. */
export async function fetchProviderIntegrationApi(input: string, init?: RequestInit): Promise<Response> {
  const approvedPath =
    /^\/v1\/integrations\/providers(?:\/provider\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\/(?:connect|settings|disconnect)(?:\/preview)?|\/quiet(?:\/preview|\/undo)?|\/test)?)?$/.test(
      input,
    );
  if (!approvedPath) {
    throw new Error("Invalid provider integration API path");
  }
  return fetchWithGuardAuth(input, init);
}

export async function fetchExtensionCatalogV2Api(input: string, init?: RequestInit): Promise<Response> {
  const approvedPath =
    /^\/v2\/extension-controls\/catalog\/(?:index|permissions|extensions\/command\.[a-z0-9.-]+(?:\/(?:permissions|rules|mcp-tools))?)(?:\?[^#]*)?$/.test(
      input,
    );
  if (!approvedPath) {
    throw new Error("Invalid extension catalog API path");
  }
  return fetchWithGuardAuth(input, init);
}

/** Partition key for in-memory read caches: one daemon origin and session. */
export function guardApiCacheScope(): string {
  return `${readGuardDaemonOrigin() ?? ""}|${readGuardToken() ?? ""}`;
}

export async function fetchLocalCliApi(input: RequestInfo, init?: RequestInit): Promise<Response> {
  const approvedPath =
    typeof input === "string" &&
    /^\/v1\/local-clis(?:\/(?:preview|apply|recognize|discover|forget|provider-actions|provider-workflows|registry-search|registry-setup|refresh-job|skills|mcp-skills))?$/.test(input);
  if (!approvedPath) {
    throw new Error("Invalid local CLI API path");
  }
  return fetchWithGuardAuth(input, init);
}

/**
 * Sponsored extension discovery: authenticated daemon routes only. The
 * browser never calls Guard Cloud directly (connect-src stays 'self'), and
 * these fixed paths, in the v1 and v2 families, are the whole allowlist.
 */
export async function fetchExtensionDiscoveryApi(input: RequestInfo, init?: RequestInit): Promise<Response> {
  const approvedPath =
    typeof input === "string" &&
    /^\/v1\/discovery\/extensions\/(?:(?:v2\/)?(?:placements|renders|events)|settings)$/.test(input);
  if (!approvedPath) {
    throw new Error("Invalid extension discovery API path");
  }
  return fetchWithGuardAuth(input, init);
}

/**
 * Release archive: the daemon projects hol.org's published feed through the
 * native runtime and serves it locally. The browser never reaches hol.org
 * (connect-src stays 'self'), and these two paths are the whole allowlist.
 */
export async function fetchReleaseFeedApi(input: RequestInfo, init?: RequestInit): Promise<Response> {
  const approvedPath =
    typeof input === "string" &&
    /^\/v1\/releases\/(?:index|release)(?:\?[A-Za-z0-9=&_.-]*)?$/.test(input);
  if (!approvedPath) {
    throw new Error("Invalid release feed API path");
  }
  return fetchWithGuardAuth(input, init);
}

/** The browser protection routes (BP-T073, BP-T074): reads, and previewed proof-bound changes. */
export async function fetchBrowserProtectionApi(input: string, init?: RequestInit): Promise<Response> {
  if (input === "/v1/browser/drivers/unlisted") {
    if ((init?.method ?? "GET").toUpperCase() !== "GET" || init?.body != null) {
      throw new Error("Invalid browser protection API path");
    }
    return fetchWithGuardAuth(input, init);
  }
  if (!/^\/v1\/browser\/(?:sessions|routes|grants|drivers|sites|live|live\/control|drivers\/connections|drivers\/updates|holds(?:\/wrong)?|weekly-note|secrets(?:\/remove)?|signed-in(?:\/forget)?|asks\/(?:expired|again)|(?:grants\/revoke|sites\/(?:forget|block)|drivers\/connect|forget-device)(?:\/preview)?|history(?:\/forget)?)$/.test(input)) {
    throw new Error("Invalid browser protection API path");
  }
  return fetchWithGuardAuth(input, init);
}

/** The undo journal routes (GSB-T134): the counts list and a call or session restore. */
export async function fetchUndoJournalApi(input: RequestInfo, init?: RequestInit): Promise<Response> {
  if (input !== "/v1/undo" && input !== "/v1/undo/restore") {
    throw new Error("Invalid undo journal API path");
  }
  return fetchWithGuardAuth(input, init);
}

export async function fetchPluginUpdatesApi(input: RequestInfo, init?: RequestInit): Promise<Response> {
  if (input !== "/v1/plugins/updates" && input !== "/v1/plugins/updates/dismiss") {
    throw new Error("Invalid plugin updates API path");
  }
  return fetchWithGuardAuth(input, init);
}

function guardAuthHeaders(): HeadersInit {
  const guardToken = readGuardToken();
  return guardToken ? { "X-Guard-Dashboard-Session": guardToken } : {};
}

function guardAuthHeadersForToken(guardToken: string | null): HeadersInit {
  return guardToken ? { "X-Guard-Dashboard-Session": guardToken } : {};
}

function parseDashboardSessionToken(payload: unknown): string | null {
  if (!isRecord(payload)) {
    return null;
  }
  const dashboardSessionToken = payload["dashboard_session_token"];
  return typeof dashboardSessionToken === "string" && dashboardSessionToken.trim() ? dashboardSessionToken : null;
}

async function refreshGuardDashboardSession(guardToken: string, signal?: AbortSignal | null): Promise<string | null> {
  try {
    const response = await daemonFetch(guardApiInput("/v1/initialize"), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...guardAuthHeadersForToken(guardToken)
      },
      body: JSON.stringify({
        client_name: "guard-dashboard-web",
        surface: "dashboard",
        supported_protocol_versions: [...GUARD_SURFACE_PROTOCOL_VERSIONS]
      }),
      redirect: "error",
      signal,
    });
    if (!response.ok) {
      return null;
    }
    return parseDashboardSessionToken(await response.json());
  } catch {
    return null;
  }
}

export function guardAwareHref(href: string): string {
  // An app link such as hol-guard-desktop:// opens outside this browser and never carries the session token.
  if (/^[a-z][a-z0-9+.-]*:/i.test(href) && !/^https?:/i.test(href)) {
    return href;
  }
  const guardToken = readGuardToken();
  if (!guardToken) {
    return href;
  }

  const url = new URL(href, window.location.origin);
  const daemonOrigin = readGuardDaemonOrigin();
  if (url.origin !== window.location.origin && url.origin !== daemonOrigin) {
    return href;
  }

  const fragmentPairs = [[GUARD_TOKEN_PARAM, guardToken]];
  if (daemonOrigin) {
    fragmentPairs.push([GUARD_DAEMON_PARAM, daemonOrigin]);
  }
  url.hash = new URLSearchParams(fragmentPairs).toString();
  if (href.startsWith("http://") || href.startsWith("https://")) {
    return url.toString();
  }
  return `${url.pathname}${url.search}${url.hash}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isGuardActionType(value: unknown): value is GuardActionType {
  return typeof value === "string" && GUARD_ACTION_TYPES.some((actionType) => actionType === value);
}

function isStringOrNull(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item): item is string => typeof item === "string");
}

function normalizeStringArray(value: unknown): string[] {
  return isStringArray(value) ? value : [];
}

function isNonNegativeNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isGuardHarnessActionErrorPayload(value: unknown): value is GuardHarnessActionErrorPayload {
  return isRecord(value) && isNonEmptyString(value["error"]);
}

function isApprovalPageStatus(value: unknown): value is GuardApprovalPageStatus {
  return value === "pending" || value === "resolved" || value === "all";
}

function matchingAliasedField(
  raw: Record<string, unknown>,
  snakeKey: string,
  camelKey: string,
): { matches: boolean; value: unknown } {
  const hasSnake = Object.prototype.hasOwnProperty.call(raw, snakeKey);
  const hasCamel = Object.prototype.hasOwnProperty.call(raw, camelKey);
  if (hasSnake && hasCamel && raw[snakeKey] !== raw[camelKey]) {
    return { matches: false, value: undefined };
  }
  return { matches: true, value: hasSnake ? raw[snakeKey] : raw[camelKey] };
}

export function parseActionEnvelope(raw: unknown): GuardActionEnvelope | null {
  if (!isRecord(raw)) {
    return null;
  }
  const allowedActionFields = new Set([
    "action_id",
    "action_type",
    "pre_execution_result",
    "policy_action",
    "actionId",
    "actionType",
    "preExecutionResult",
    "policyAction",
  ]);
  if (Object.keys(raw).some((key) => isActionBearingKey(key) && !allowedActionFields.has(key))) {
    return null;
  }
  const aliasedActionId = matchingAliasedField(raw, "action_id", "actionId");
  const aliasedActionType = matchingAliasedField(raw, "action_type", "actionType");
  const aliasedPreExecutionResult = matchingAliasedField(
    raw,
    "pre_execution_result",
    "preExecutionResult",
  );
  const aliasedPolicyAction = matchingAliasedField(raw, "policy_action", "policyAction");
  if (
    !aliasedActionId.matches ||
    !aliasedActionType.matches ||
    !aliasedPreExecutionResult.matches ||
    !aliasedPolicyAction.matches
  ) {
    return null;
  }
  const schemaVersion = raw["schema_version"];
  const actionId = aliasedActionId.value;
  const harness = raw["harness"];
  const eventName = raw["event_name"];
  const actionType = aliasedActionType.value;
  const workspace = raw["workspace"];
  const workspaceHash = raw["workspace_hash"];
  const toolName = raw["tool_name"];
  const command = raw["command"];
  const promptExcerpt = raw["prompt_excerpt"];
  const promptText = raw["prompt_text"];
  const targetPaths = raw["target_paths"];
  const networkHosts = raw["network_hosts"];
  const mcpServer = raw["mcp_server"];
  const mcpTool = raw["mcp_tool"];
  const packageManager = raw["package_manager"];
  const packageName = raw["package_name"];
  const commandCategory = raw["command_category"];
  const packageIntentKind = raw["package_intent_kind"];
  const packageTargets = raw["package_targets"];
  const preExecutionResult = aliasedPreExecutionResult.value;
  const policyAction = aliasedPolicyAction.value;
  // Native reviews queued before the envelope carried these presentation fields
  // omitted them. Absence is not an action contradiction. A present value with
  // the wrong type still fails closed below.
  const scriptName = raw["script_name"] === undefined ? null : raw["script_name"];
  const rawPayloadRedacted = raw["raw_payload_redacted"] === undefined ? {} : raw["raw_payload_redacted"];
  if (
    typeof schemaVersion !== "number" ||
    typeof actionId !== "string" ||
    typeof harness !== "string" ||
    typeof eventName !== "string" ||
    !isGuardActionType(actionType)
  ) {
    return null;
  }
  if (
    !isStringOrNull(workspace) ||
    !isStringOrNull(workspaceHash) ||
    !isStringOrNull(toolName) ||
    !isStringOrNull(command) ||
    !isStringOrNull(promptExcerpt) ||
    (promptText !== undefined && !isStringOrNull(promptText)) ||
    !isStringOrNull(mcpServer) ||
    !isStringOrNull(mcpTool) ||
    !isStringOrNull(packageManager) ||
    !isStringOrNull(packageName) ||
    (commandCategory !== undefined
      && (!isStringOrNull(commandCategory) || (typeof commandCategory === "string" && commandCategory.length > 160))) ||
    (packageIntentKind !== undefined && !isStringOrNull(packageIntentKind)) ||
    (preExecutionResult !== undefined && preExecutionResult !== null && !isGuardAction(preExecutionResult)) ||
    (policyAction !== undefined && policyAction !== null && !isGuardAction(policyAction)) ||
    !isStringOrNull(scriptName)
  ) {
    return null;
  }
  if (
    !isStringArray(targetPaths) ||
    !isStringArray(networkHosts) ||
    (packageTargets !== undefined && !isStringArray(packageTargets))
  ) {
    return null;
  }
  if (!isRecord(rawPayloadRedacted)) {
    return null;
  }
  const nativeOrigin = parseNativeDecisionSelector(raw["native_origin_receipt"], harness, eventName);
  return {
    schema_version: schemaVersion,
    action_id: actionId,
    harness,
    event_name: eventName,
    action_type: actionType,
    workspace,
    workspace_hash: workspaceHash,
    tool_name: toolName,
    command,
    prompt_excerpt: promptExcerpt,
    prompt_text: isStringOrNull(promptText) ? promptText : null,
    target_paths: targetPaths,
    network_hosts: networkHosts,
    mcp_server: mcpServer,
    mcp_tool: mcpTool,
    package_manager: packageManager,
    package_name: packageName,
    command_category: isStringOrNull(commandCategory) ? commandCategory : null,
    package_intent_kind: isStringOrNull(packageIntentKind) ? packageIntentKind : null,
    package_targets: isStringArray(packageTargets) ? packageTargets : [],
    pre_execution_result: isGuardAction(preExecutionResult) ? preExecutionResult : null,
    ...(policyAction === undefined
      ? {}
      : { policy_action: isGuardAction(policyAction) ? policyAction : null }),
    script_name: scriptName,
    raw_payload_redacted: rawPayloadRedacted,
    ...(nativeOrigin ? { native_origin_receipt: nativeOrigin } : {}),
  };
}

function isDecisionV2Action(value: unknown): value is GuardDecisionV2["action"] {
  return typeof value === "string" && GUARD_DECISION_V2_ACTIONS.some((a) => a === value);
}

function isDecisionV2Confidence(value: unknown): value is GuardDecisionV2["confidence"] {
  return typeof value === "string" && GUARD_DECISION_V2_CONFIDENCES.some((c) => c === value);
}

function isRiskSignalV2Category(value: unknown): value is RiskSignalV2Category {
  return typeof value === "string" && GUARD_RISK_SIGNAL_V2_CATEGORIES.some((category) => category === value);
}

function isRiskSignalV2Severity(value: unknown): value is RiskSignalV2Severity {
  return typeof value === "string" && GUARD_RISK_SIGNAL_V2_SEVERITIES.some((s) => s === value);
}

function isRiskSignalV2RedactionLevel(value: unknown): value is RiskSignalV2RedactionLevel {
  return typeof value === "string" && GUARD_RISK_SIGNAL_V2_REDACTION_LEVELS.some((level) => level === value);
}

function isRiskSignalV2Array(value: unknown): value is RiskSignalV2[] {
  if (!Array.isArray(value)) {
    return false;
  }
  return value.every((item) => {
    if (!isRecord(item)) {
      return false;
    }
    return (
      isNonEmptyString(item["signal_id"]) &&
      isRiskSignalV2Category(item["category"]) &&
      isRiskSignalV2Severity(item["severity"]) &&
      isDecisionV2Confidence(item["confidence"]) &&
      isNonEmptyString(item["detector"]) &&
      isNonEmptyString(item["title"]) &&
      isNonEmptyString(item["plain_reason"]) &&
      isStringOrNull(item["technical_detail"]) &&
      isStringOrNull(item["evidence_ref"]) &&
      isRiskSignalV2RedactionLevel(item["redaction_level"]) &&
      isStringOrNull(item["false_positive_hint"]) &&
      isStringOrNull(item["advisory_id"])
    );
  });
}

export function parseDecisionV2(raw: unknown): GuardDecisionV2 | null {
  if (!isRecord(raw)) {
    return null;
  }
  const allowedActionFields = new Set(["guard_action", "action"]);
  if (Object.keys(raw).some((key) => isActionBearingKey(key) && !allowedActionFields.has(key))) {
    return null;
  }
  const guardAction = raw["guard_action"];
  const action = raw["action"];
  const reason = raw["reason"];
  const userTitle = raw["user_title"];
  const userBody = raw["user_body"];
  const harnessMessage = raw["harness_message"];
  const dashboardPrimaryDetail = raw["dashboard_primary_detail"];
  const approvalScopes = raw["approval_scopes"];
  const retryInstruction = raw["retry_instruction"];
  const signals = raw["signals"];
  const confidence = raw["confidence"];
  if (
    !isGuardAction(guardAction) ||
    !isDecisionV2Action(action) ||
    action !== guardDecisionV2Action(guardAction) ||
    !isNonEmptyString(reason) ||
    !isNonEmptyString(userTitle) ||
    !isNonEmptyString(userBody) ||
    !isNonEmptyString(harnessMessage) ||
    !isNonEmptyString(dashboardPrimaryDetail) ||
    !isStringArray(approvalScopes) ||
    !isStringOrNull(retryInstruction) ||
    !isRiskSignalV2Array(signals) ||
    !isDecisionV2Confidence(confidence)
  ) {
    return null;
  }
  return {
    guard_action: guardAction,
    action,
    reason,
    user_title: userTitle,
    user_body: userBody,
    harness_message: harnessMessage,
    dashboard_primary_detail: dashboardPrimaryDetail,
    approval_scopes: approvalScopes,
    retry_instruction: retryInstruction,
    signals,
    confidence
  };
}

type LegacyPackageActionMetadata = Readonly<{
  recognized: boolean;
  action: GuardAction | null;
  /** Set for a start the package launcher held itself, which names no agent tool. */
  start?: { targets: string[]; command: string };
}>;

/** Recognize the historical package-receipt metadata shape without treating it as a typed action envelope. */
function parseLegacyPackageActionMetadata(raw: unknown): LegacyPackageActionMetadata {
  if (
    !isRecord(raw) ||
    raw["schema_version"] !== undefined ||
    !("policy_action" in raw) ||
    typeof raw["package_manager"] !== "string" ||
    !isStringArray(raw["package_targets"]) ||
    typeof raw["redacted_command"] !== "string"
  ) {
    return { recognized: false, action: null };
  }
  if (Object.keys(raw).some((key) => isActionBearingKey(key) && key !== "policy_action")) {
    return { recognized: false, action: null };
  }
  const action = raw["policy_action"];
  return {
    recognized: true,
    action: isRecognizedGuardActionInput(action) ? normalizeGuardAction(action) : null,
    ...(raw["tool_name"] == null
      ? { start: { targets: raw["package_targets"], command: raw["redacted_command"] } }
      : {}),
  };
}

/**
 * A tool call that Guard's relay judged has no hook event. Its envelope holds the exact version an
 * Always allow binds to, and names no action, so nothing in it can contradict the row's decision.
 */
function isExactToolTargetEnvelope(raw: unknown): boolean {
  return isRecord(raw)
    && raw["exact_identity_kind"] === "tool-target"
    && typeof raw["exact_context_token"] === "string"
    && raw["schema_version"] === undefined
    && raw["event_name"] === undefined
    && !Object.keys(raw).some(isActionBearingKey);
}

/** The tool such an envelope names, in the shape the page reads for a hook's MCP call, or null when it names none. */
function parseRelayedToolEnvelope(raw: unknown, harness: string): GuardActionEnvelope | null {
  if (!isRecord(raw) || !isExactToolTargetEnvelope(raw)) return null;
  const server = raw["mcp_server"];
  const tool = raw["mcp_tool"];
  const payload = raw["raw_payload_redacted"] ?? {};
  if (typeof server !== "string" || typeof tool !== "string" || !isRecord(payload)) return null;
  return {
    schema_version: 1,
    action_id: "",
    harness,
    event_name: "",
    action_type: "mcp_tool",
    workspace: null,
    workspace_hash: null,
    tool_name: tool,
    command: null,
    prompt_excerpt: null,
    prompt_text: null,
    target_paths: [],
    network_hosts: [],
    mcp_server: server,
    mcp_tool: tool,
    package_manager: null,
    package_name: null,
    command_category: null,
    package_intent_kind: null,
    package_targets: [],
    pre_execution_result: null,
    script_name: null,
    raw_payload_redacted: payload,
  };
}

const DECISION_SCOPE_VALUES: ReadonlySet<string> = new Set([
  "artifact",
  "workspace",
  "publisher",
  "harness",
  "global",
]);

function isDecisionScope(value: unknown): value is DecisionScope {
  return typeof value === "string" && DECISION_SCOPE_VALUES.has(value);
}

function parseDecisionScopeList(value: unknown): DecisionScope[] | null {
  if (!Array.isArray(value) || !value.every(isDecisionScope)) {
    return null;
  }
  return [...new Set(value)];
}

function parseStringList(value: unknown): string[] | null {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    return null;
  }
  return [...new Set(value)];
}

function parseOptionalString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value : null;
}

export function normalizeApprovalRequest(item: RawGuardApprovalRequest): GuardApprovalRequest {
  const {
    decision_contract_error: rawContractError,
    extension_recommendation: rawExtensionRecommendation,
    extension_coverage: rawExtensionCoverage,
    runtime_upgrade: rawRuntimeUpgrade,
    ...baseItem
  } = item;
  const runtimeUpgrade = normalizeRuntimeUpgradeAdvice(rawRuntimeUpgrade);
  const extensionRecommendation = normalizeApprovalExtensionRecommendation(rawExtensionRecommendation);
  const extensionCoverage = normalizeApprovalExtensionCoverage(rawExtensionCoverage);
  const policyAction = normalizeGuardAction(item.policy_action);
  const decisionV2 = parseDecisionV2(item.decision_v2_json);
  const actionEnvelope = parseActionEnvelope(item.action_envelope_json)
    ?? parseRelayedToolEnvelope(item.action_envelope_json, item.harness);
  const legacyActionMetadata = parseLegacyPackageActionMetadata(item.action_envelope_json);
  const hasUnknownPolicyAction = !isRecognizedGuardActionInput(item.policy_action);
  const hasMalformedActionEnvelope =
    item.action_envelope_json !== undefined &&
    item.action_envelope_json !== null &&
    actionEnvelope === null &&
    !isExactToolTargetEnvelope(item.action_envelope_json) &&
    !(legacyActionMetadata.recognized && legacyActionMetadata.action !== null);
  const hasContradictoryActionEnvelope =
    (actionEnvelope !== null &&
      [actionEnvelope.pre_execution_result, actionEnvelope.policy_action].some(
        (action) => action !== undefined && action !== null && action !== policyAction,
      )) ||
    (legacyActionMetadata.recognized && legacyActionMetadata.action !== policyAction);
  const hasDecisionContractError =
    rawContractError !== undefined ||
    hasUnknownPolicyAction ||
    hasMalformedActionEnvelope ||
    hasContradictoryActionEnvelope ||
    (item.decision_v2_json !== undefined && item.decision_v2_json !== null && decisionV2 === null) ||
    (decisionV2 !== null &&
      (decisionV2.guard_action !== policyAction || decisionV2.action !== guardDecisionV2Action(policyAction)));
  const failClosedPolicyAction = hasDecisionContractError
    ? mostRestrictiveGuardAction(
        policyAction,
        "require-reapproval",
        decisionV2?.guard_action,
        actionEnvelope?.pre_execution_result,
        actionEnvelope?.policy_action,
        legacyActionMetadata.action,
      )
    : policyAction;
  const hasScopeContract = [
    item.scope_contract_version,
    item.scope_contract_digest,
    item.allowed_scopes_by_action,
    item.recommended_scope_by_action,
    item.scope_restrictions,
    item.task_capability_eligibility,
  ].some((value) => value !== undefined && value !== null);
  const scopeContractVersion = parseOptionalString(item.scope_contract_version);
  const scopeContractDigest = parseOptionalString(item.scope_contract_digest);
  const hasCompleteScopeContract = scopeContractVersion !== null && scopeContractDigest !== null;
  const rawAllowedByAction = isRecord(item.allowed_scopes_by_action)
    ? item.allowed_scopes_by_action
    : {};
  const rawRecommendedByAction = isRecord(item.recommended_scope_by_action)
    ? item.recommended_scope_by_action
    : {};
  const rawTaskEligibility = isRecord(item.task_capability_eligibility)
    ? item.task_capability_eligibility
    : null;
  const taskReasonCodes = parseStringList(rawTaskEligibility?.reason_codes);
  const taskCapabilityEligibility =
    typeof rawTaskEligibility?.eligible === "boolean" && taskReasonCodes !== null
      ? {
          eligible: rawTaskEligibility.eligible,
          reason_codes: taskReasonCodes,
        }
      : undefined;
  const allowedScopes = parseDecisionScopeList(item.allowed_scopes);
  const scopeRestrictions = parseStringList(item.scope_restrictions);
  return {
    ...baseItem,
    superseded_by_request_id: item.status === "expired"
      && typeof item.superseded_by_request_id === "string"
      && /^[A-Za-z0-9-]{1,64}$/.test(item.superseded_by_request_id)
      ? item.superseded_by_request_id : undefined,
    policy_action: failClosedPolicyAction,
    recommended_scope: isDecisionScope(item.recommended_scope) ? item.recommended_scope : null,
    allowed_scopes: allowedScopes ?? undefined,
    scope_contract_version: hasScopeContract ? scopeContractVersion : undefined,
    scope_contract_digest: hasScopeContract ? scopeContractDigest : undefined,
    allowed_scopes_by_action: hasScopeContract
      ? {
          allow: hasCompleteScopeContract ? parseDecisionScopeList(rawAllowedByAction.allow) ?? [] : [],
          block: hasCompleteScopeContract ? parseDecisionScopeList(rawAllowedByAction.block) ?? [] : [],
        }
      : undefined,
    recommended_scope_by_action: hasScopeContract
      ? {
          allow:
            hasCompleteScopeContract && isDecisionScope(rawRecommendedByAction.allow)
              ? rawRecommendedByAction.allow
              : null,
          block:
            hasCompleteScopeContract && isDecisionScope(rawRecommendedByAction.block)
              ? rawRecommendedByAction.block
              : null,
        }
      : undefined,
    scope_restrictions: hasScopeContract ? scopeRestrictions ?? [] : undefined,
    task_capability_eligibility: hasScopeContract ? taskCapabilityEligibility : undefined,
    action_envelope_json: hasDecisionContractError ? null : actionEnvelope,
    package_start: hasDecisionContractError ? null : legacyActionMetadata.start ?? null,
    decision_v2_json: hasDecisionContractError ? null : decisionV2,
    ...(extensionRecommendation !== null && !hasDecisionContractError
      ? { extension_recommendation: extensionRecommendation }
      : {}),
    ...(extensionCoverage !== null && !hasDecisionContractError ? { extension_coverage: extensionCoverage } : {}),
    ...(runtimeUpgrade !== null ? { runtime_upgrade: runtimeUpgrade } : {}),
    ...(hasDecisionContractError
      ? { decision_contract_error: AUTHORITATIVE_DECISION_INCONSISTENT }
      : {}),
  };
}

function normalizeApprovalRequests(items: RawGuardApprovalRequest[] | null | undefined): GuardApprovalRequest[] {
  if (!Array.isArray(items)) {
    return [];
  }
  return items.map(normalizeApprovalRequest);
}

function normalizeOptionalApprovalRequest(item: RawGuardApprovalRequest | null | undefined): GuardApprovalRequest | null {
  return isRecord(item) ? normalizeApprovalRequest(item) : null;
}

function normalizeApprovalPage(
  payload: ApprovalRequestListPayload,
  statusFallback: GuardApprovalPageStatus = "pending"
): GuardApprovalPage {
  recordBusinessQueueReadResult(payload);
  return {
    items: normalizeApprovalRequests(payload.items),
    next_cursor: isStringOrNull(payload.next_cursor) ? payload.next_cursor : null,
    total_pending_count: isNonNegativeNumber(payload.total_pending_count) ? payload.total_pending_count : 0,
    total_count: isNonNegativeNumber(payload.total_count) ? payload.total_count : 0,
    status: isApprovalPageStatus(payload.status) ? payload.status : statusFallback
  };
}

function normalizeQueueSummary(raw: unknown, pendingCount: number): GuardQueueSummary {
  if (!isRecord(raw)) {
    return {
      active_request_id: null,
      next_request_id: null,
      remaining_pending_count: pendingCount,
      next_selectable_request_id: null
    };
  }
  const remainingPendingCount = raw["remaining_pending_count"];
  return {
    active_request_id: isStringOrNull(raw["active_request_id"]) ? raw["active_request_id"] : null,
    next_request_id: isStringOrNull(raw["next_request_id"]) ? raw["next_request_id"] : null,
    remaining_pending_count: isNonNegativeNumber(remainingPendingCount) ? remainingPendingCount : pendingCount,
    next_selectable_request_id: isStringOrNull(raw["next_selectable_request_id"]) ? raw["next_selectable_request_id"] : null
  };
}

function normalizeProcessPathStatus(value: unknown): NonNullable<PackageManagerProtection["process_path_status"]> {
  if (value === "active") {
    return "active";
  }
  if (value === "profile_staged") {
    return "profile_staged";
  }
  return "missing";
}

function normalizePackageManagerProtection(raw: unknown): PackageManagerProtection | undefined {
  if (!isRecord(raw)) {
    return undefined;
  }
  const pathStatus =
    raw["path_status"] === "in_path"
      ? "in_path"
      : raw["path_status"] === "restart_required"
      ? "restart_required"
      : "missing_from_path";
  const processPathStatus = normalizeProcessPathStatus(raw["process_path_status"]);
  const shimDir = typeof raw["shim_dir"] === "string" ? raw["shim_dir"] : "";
  return {
    path_status: pathStatus,
    path_contains_shim_dir: raw["path_contains_shim_dir"] === true,
    restart_shell_required: raw["restart_shell_required"] === true,
    process_path_status: processPathStatus,
    process_restart_required: raw["process_restart_required"] === true,
    shell_profile_configured: raw["shell_profile_configured"] === true,
    shell_profile_path: isStringOrNull(raw["shell_profile_path"]) ? raw["shell_profile_path"] : null,
    shim_dir: shimDir,
    supported_managers: normalizeStringArray(raw["supported_managers"]),
    detected_managers: normalizeStringArray(raw["detected_managers"]),
    installed_managers: normalizeStringArray(raw["installed_managers"]),
    active_managers: normalizeStringArray(raw["active_managers"]),
    missing_shims: normalizeStringArray(raw["missing_shims"]),
    protected_managers: normalizeStringArray(raw["protected_managers"]),
    unprotected_managers: normalizeStringArray(raw["unprotected_managers"]),
  };
}

function normalizeSupplyChainSnapshot(raw: unknown): SupplyChainSnapshot | undefined {
  if (!isRecord(raw)) {
    return undefined;
  }
  const packageManagerProtection = normalizePackageManagerProtection(raw["package_manager_protection"]);
  if (!packageManagerProtection) {
    return undefined;
  }
  return {
    package_manager_protection: packageManagerProtection,
  };
}

function normalizeManagedInstall(raw: unknown): GuardManagedInstall | undefined {
  if (!isRecord(raw)) {
    return undefined;
  }
  const harness = raw["harness"];
  if (typeof harness !== "string") {
    return undefined;
  }
  const active = raw["active"] === true;
  const workspace = isStringOrNull(raw["workspace"]) ? raw["workspace"] : null;
  const manifest = isRecord(raw["manifest"]) ? raw["manifest"] : {};
  const updatedAt = typeof raw["updated_at"] === "string" ? raw["updated_at"] : "";
  return {
    harness,
    active,
    workspace,
    manifest,
    updated_at: updatedAt,
  };
}

function normalizeManagedInstalls(raw: unknown): GuardManagedInstall[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const result: GuardManagedInstall[] = [];
  for (const item of raw) {
    const normalized = normalizeManagedInstall(item);
    if (normalized !== undefined) {
      result.push(normalized);
    }
  }
  return result;
}

function normalizeCloudCommandCapability(raw: unknown): GuardRuntimeSnapshot["cloud_command_capability"] {
  if (!isRecord(raw)) {
    return undefined;
  }
  const pending = Array.isArray(raw["pending_commands"])
    ? raw["pending_commands"].flatMap((item) => {
        if (!isRecord(item)) return [];
        const id = item["id"];
        const operation = item["operation"];
        const issuer = item["issuer"];
        const expiresAt = item["expiresAt"];
        const approveCommand = item["approveCommand"];
        if (
          typeof id !== "string" ||
          typeof operation !== "string" ||
          typeof issuer !== "string" ||
          typeof expiresAt !== "string" ||
          typeof approveCommand !== "string"
        ) {
          return [];
        }
        return [{ id, operation, issuer, expiresAt, approveCommand }];
      })
    : [];
  const operations = Array.isArray(raw["operations"])
    ? raw["operations"].filter((operation): operation is string => typeof operation === "string")
    : [];
  return {
    enabled: raw["enabled"] === true,
    capability_valid: raw["capability_valid"] === true || raw["enabled"] === true,
    reason: typeof raw["reason"] === "string" ? raw["reason"] : null,
    issuer: typeof raw["issuer"] === "string" ? raw["issuer"] : null,
    issued_at: typeof raw["issued_at"] === "string" ? raw["issued_at"] : null,
    expires_at: typeof raw["expires_at"] === "string" ? raw["expires_at"] : null,
    device_id: typeof raw["device_id"] === "string" ? raw["device_id"] : null,
    workspace_id: typeof raw["workspace_id"] === "string" ? raw["workspace_id"] : null,
    operations,
    pending_commands: pending,
    enable_command:
      typeof raw["enable_command"] === "string"
        ? raw["enable_command"]
        : "hol-guard commands enable --operations read-only",
    revoke_command:
      typeof raw["revoke_command"] === "string"
        ? raw["revoke_command"]
        : "hol-guard commands revoke --confirm revoke",
  };
}

export function normalizeRuntimeSnapshot(snapshot: RuntimeSnapshotPayload): GuardRuntimeSnapshot {
  const protectionHealth = normalizeProtectionHealth(snapshot.protection_health);
  const runtimeState = normalizeRuntimeState(snapshot.runtime_state);
  const headline = protectionHeadlineFor({
    health: protectionHealth,
    runtimeActive: runtimeState !== null,
    pendingCount: snapshot.pending_count,
  });
  return {
    ...snapshot,
    ...headline,
    runtime_state: runtimeState,
    items: normalizeApprovalRequests(snapshot.items),
    latest_receipts: normalizeReceipts(snapshot.latest_receipts),
    inventory: normalizeInventory(snapshot.inventory),
    queue_summary: normalizeQueueSummary(snapshot.queue_summary, snapshot.pending_count),
    supply_chain: normalizeSupplyChainSnapshot(snapshot.supply_chain),
    managed_installs: normalizeManagedInstalls(snapshot.managed_installs),
    cloud_command_capability: normalizeCloudCommandCapability(snapshot.cloud_command_capability),
    operator_health: normalizeOperatorHealth(snapshot.operator_health),
    protection_health: protectionHealth,
  };
}

function normalizeRuntimeState(raw: unknown): GuardRuntimeState | null {
  if (!isRecord(raw)) {
    return null;
  }
  const sessionId = raw["session_id"];
  const daemonHost = raw["daemon_host"];
  const daemonPort = raw["daemon_port"];
  const startedAt = raw["started_at"];
  const lastHeartbeatAt = raw["last_heartbeat_at"];
  const approvalCenterUrl = raw["approval_center_url"];
  if (
    typeof sessionId !== "string" ||
    sessionId.length === 0 ||
    typeof daemonHost !== "string" ||
    !isLoopbackRuntimeHost(daemonHost) ||
    typeof daemonPort !== "number" ||
    !Number.isInteger(daemonPort) ||
    daemonPort <= 0 ||
    daemonPort > 65_535 ||
    typeof startedAt !== "string" ||
    parseAwareTimestamp(startedAt) === null ||
    typeof lastHeartbeatAt !== "string" ||
    !isFreshAwareTimestamp(lastHeartbeatAt) ||
    typeof approvalCenterUrl !== "string" ||
    !isMatchingRuntimeUrl(approvalCenterUrl, daemonHost, daemonPort)
  ) {
    return null;
  }
  return {
    session_id: sessionId,
    daemon_host: daemonHost,
    daemon_port: daemonPort,
    started_at: startedAt,
    last_heartbeat_at: lastHeartbeatAt,
    approval_center_url: approvalCenterUrl,
  };
}

function parseAwareTimestamp(value: string): number | null {
  if (!/(?:Z|[+-]\d{2}:\d{2})$/u.test(value)) {
    return null;
  }
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) ? timestamp : null;
}

function isFreshAwareTimestamp(value: string): boolean {
  const timestamp = parseAwareTimestamp(value);
  if (timestamp === null) {
    return false;
  }
  const now = Date.now();
  return (
    timestamp >= now - RUNTIME_HEARTBEAT_MAX_AGE_MS &&
    timestamp <= now + RUNTIME_HEARTBEAT_FUTURE_TOLERANCE_MS
  );
}

function isLoopbackRuntimeHost(value: string): boolean {
  return value === "127.0.0.1" || value === "localhost" || value === "::1";
}

function isMatchingRuntimeUrl(value: string, daemonHost: string, daemonPort: number): boolean {
  try {
    const url = new URL(value);
    const hostname = url.hostname.startsWith("[") ? url.hostname.slice(1, -1) : url.hostname;
    return (
      url.protocol === "http:" &&
      hostname === daemonHost &&
      Number(url.port) === daemonPort &&
      url.username.length === 0 &&
      url.password.length === 0 &&
      url.pathname === "/" &&
      url.search.length === 0 &&
      url.hash.length === 0
    );
  } catch {
    return false;
  }
}

function normalizeQueueCopy(raw: unknown): GuardQueueResolutionCopy | null {
  if (!isRecord(raw)) {
    return null;
  }
  const title = raw["title"];
  const body = raw["body"];
  if (typeof title !== "string" || typeof body !== "string") {
    return null;
  }
  return { title, body };
}

function isCodexResumeStatus(value: unknown): value is CodexResumeStatus {
  return typeof value === "string" && CODEX_RESUME_STATUSES.some((s) => s === value);
}

function normalizeCodexResume(raw: unknown): GuardCodexResumeResult | null {
  if (!isRecord(raw)) {
    return null;
  }
  const status = raw["status"];
  if (!isCodexResumeStatus(status)) {
    return null;
  }
  return {
    request_id: isStringOrNull(raw["request_id"]) ? raw["request_id"] : null,
    operation_id: isStringOrNull(raw["operation_id"]) ? raw["operation_id"] : null,
    harness: isStringOrNull(raw["harness"]) ? raw["harness"] : null,
    resolution_action: isStringOrNull(raw["resolution_action"]) ? raw["resolution_action"] : null,
    strategy: isStringOrNull(raw["strategy"]) ? raw["strategy"] : null,
    supported: raw["supported"] === true,
    status,
    thread_id: isStringOrNull(raw["thread_id"]) ? raw["thread_id"] : null,
    reason: isStringOrNull(raw["reason"]) ? raw["reason"] : null,
    message: isStringOrNull(raw["message"]) ? raw["message"] : null,
    last_error: isStringOrNull(raw["last_error"]) ? raw["last_error"] : null,
    attempt_count: isNonNegativeNumber(raw["attempt_count"]) ? raw["attempt_count"] : 0,
    created_at: isStringOrNull(raw["created_at"]) ? raw["created_at"] : null,
    updated_at: isStringOrNull(raw["updated_at"]) ? raw["updated_at"] : null,
    last_attempt_at: isStringOrNull(raw["last_attempt_at"]) ? raw["last_attempt_at"] : null,
    sent_at: isStringOrNull(raw["sent_at"]) ? raw["sent_at"] : null,
  };
}

function normalizeQueueResolution(payload: QueueResolutionPayload): GuardQueueResolutionResult {
  return {
    resolved: payload.resolved === true,
    item: normalizeOptionalApprovalRequest(payload.item),
    resolved_request: normalizeOptionalApprovalRequest(payload.resolved_request),
    remaining_pending_count: isNonNegativeNumber(payload.remaining_pending_count) ? payload.remaining_pending_count : 0,
    next_selectable_request_id: isStringOrNull(payload.next_selectable_request_id)
      ? payload.next_selectable_request_id
      : null,
    remaining_pending_summaries: normalizeApprovalRequests(payload.remaining_pending_summaries),
    resolved_duplicate_ids: isStringArray(payload.resolved_duplicate_ids) ? payload.resolved_duplicate_ids : [],
    resolved_scope_ids: isStringArray(payload.resolved_scope_ids) ? payload.resolved_scope_ids : undefined,
    resolution_summary: typeof payload.resolution_summary === "string" ? payload.resolution_summary : "",
    retry_hint: isStringOrNull(payload.retry_hint) ? payload.retry_hint : null,
    copy: normalizeQueueCopy(payload.copy),
    codexResume: normalizeCodexResume(payload.codexResume)
  };
}

function queueSearchParams(input: GuardApprovalPageFilters): URLSearchParams {
  const params = new URLSearchParams();
  if (input.status) {
    params.set("status", input.status);
  }
  if (input.harness) {
    params.set("harness", input.harness);
  }
  if (input.search) {
    params.set("search", input.search);
  }
  if (input.cursor) {
    params.set("cursor", input.cursor);
  }
  if (typeof input.limit === "number") {
    params.set("limit", String(input.limit));
  }
  if (input.includeTotals === false) {
    params.set("include_totals", "0");
  }
  return params;
}

function queuePath(basePath: string, params: URLSearchParams): string {
  const query = params.toString();
  return query ? `${basePath}?${query}` : basePath;
}

const PENDING_QUEUE_PAGE_LIMIT = 200;
const MAX_PENDING_QUEUE_PAGES = 50;

export async function fetchAllPendingRequests(): Promise<GuardApprovalRequest[]> {
  if (isGuardDemoMode()) {
    return getDemoRequests();
  }
  const items: GuardApprovalRequest[] = [];
  let cursor: string | undefined;
  for (let pageIndex = 0; pageIndex < MAX_PENDING_QUEUE_PAGES; pageIndex += 1) {
    const page = await fetchApprovalPage({
      status: "pending",
      limit: PENDING_QUEUE_PAGE_LIMIT,
      cursor,
      includeTotals: pageIndex === 0,
    });
    items.push(...page.items);
    if (!page.next_cursor || page.next_cursor === cursor) {
      return items;
    }
    cursor = page.next_cursor;
  }
  return items;
}

function runtimeSnapshotSearchParams(
  input: { activeRequestId?: string; includeItems?: boolean; includeReceipts?: boolean } = {},
): URLSearchParams {
  const params = new URLSearchParams();
  if (input.activeRequestId) {
    params.set("active_request_id", input.activeRequestId);
  }
  if (input.includeItems === false) {
    params.set("include_items", "0");
  }
  if (input.includeReceipts === false) {
    params.set("include_receipts", "0");
  }
  return params;
}

export async function fetchInboxState(input: { activeRequestId?: string } = {}): Promise<{
  snapshot: GuardRuntimeSnapshot;
  items: GuardApprovalRequest[];
}> {
  if (isGuardDemoMode()) {
    const snapshot = buildDemoRuntimeSnapshot();
    return { snapshot, items: snapshot.items };
  }
  const [snapshotPayload, items] = await Promise.all([
    readJsonInTime<RuntimeSnapshotPayload>(
      queuePath("/v1/runtime", runtimeSnapshotSearchParams({ ...input, includeItems: false, includeReceipts: false })),
    ),
    fetchAllPendingRequests(),
  ]);
  return {
    snapshot: normalizeRuntimeSnapshot(snapshotPayload),
    items,
  };
}

export async function fetchRequests(): Promise<GuardApprovalRequest[]> {
  return fetchAllPendingRequests();
}

export async function fetchApprovalPage(input: GuardApprovalPageFilters = {}): Promise<GuardApprovalPage> {
  if (isGuardDemoMode()) {
    const items = getDemoRequests();
    return {
      items,
      next_cursor: null,
      total_pending_count: items.filter((item) => item.status === "pending").length,
      total_count: items.length,
      status: input.status ?? "pending"
    };
  }
  const payload = await readJsonInTime<ApprovalRequestListPayload>(queuePath("/v1/requests", queueSearchParams(input)));
  return normalizeApprovalPage(payload, input.status ?? "pending");
}

export async function fetchRuntimeSnapshot(
  input: { includeItems?: boolean; includeReceipts?: boolean } = {},
  init: Pick<RequestInit, "signal"> = {},
): Promise<GuardRuntimeSnapshot> {
  if (isGuardDemoMode()) {
    return buildDemoRuntimeSnapshot();
  }
  const params = runtimeSnapshotSearchParams(input);
  const query = params.toString();
  const path = query.length > 0 ? `/v1/runtime?${query}` : "/v1/runtime";
  const snapshot = await readJsonInTime<RuntimeSnapshotPayload>(path, init);
  return normalizeRuntimeSnapshot(snapshot);
}

export async function fetchQueueSummary(input: { activeRequestId?: string } = {}): Promise<GuardQueueSummary> {
  if (isGuardDemoMode()) {
    return buildDemoRuntimeSnapshot().queue_summary ?? normalizeQueueSummary(null, getDemoRequests().length);
  }
  const params = new URLSearchParams();
  if (input.activeRequestId) {
    params.set("active_request_id", input.activeRequestId);
  }
  params.set("include_receipts", "0");
  const snapshot = await readJson<RuntimeSnapshotPayload>(queuePath("/v1/runtime", params));
  return normalizeQueueSummary(snapshot.queue_summary, snapshot.pending_count);
}

export type GuardReadStatePayload = { ids: string[] };

export async function fetchReadState(): Promise<GuardReadStatePayload> {
  if (isGuardDemoMode()) {
    return { ids: [] };
  }
  return readJson<GuardReadStatePayload>("/v1/read-state");
}

export async function postReadStateMarkRead(requestId: string): Promise<GuardReadStatePayload> {
  if (isGuardDemoMode()) {
    return { ids: [] };
  }
  return readJson<GuardReadStatePayload>("/v1/read-state", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...guardAuthHeaders() },
    body: JSON.stringify({ action: "mark_read", request_id: requestId }),
  });
}

export async function postReadStateMarkUnread(requestId: string): Promise<GuardReadStatePayload> {
  if (isGuardDemoMode()) {
    return { ids: [] };
  }
  return readJson<GuardReadStatePayload>("/v1/read-state", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...guardAuthHeaders() },
    body: JSON.stringify({ action: "mark_unread", request_id: requestId }),
  });
}

export async function postReadStateMarkAllRead(requestIds: string[]): Promise<GuardReadStatePayload> {
  if (isGuardDemoMode()) {
    return { ids: [] };
  }
  return readJson<GuardReadStatePayload>("/v1/read-state", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...guardAuthHeaders() },
    body: JSON.stringify({ action: "mark_all_read", request_ids: requestIds }),
  });
}

export function buildDemoRuntimeSnapshot(): GuardRuntimeSnapshot {
  const demoRequests = getDemoRequests();
  const demoReceipts = getDemoReceipts();
  const now = new Date().toISOString();
  const cloudState = "paired_waiting";
  const cloudLabel = "Connected";
  const cloudDetail =
    "This machine is connected to Guard Cloud, but the first protected session has not landed yet. Open Watched Apps while the first sync settles.";
  const dashboardUrl = "https://hol.org/guard";
  const inboxUrl = "https://hol.org/guard/inbox";
  const fleetUrl = "https://hol.org/guard/protect";
  const connectUrl = "https://hol.org/guard/connect";
  return {
    generated_at: now,
    approval_center_url: "http://127.0.0.1:4455",
    runtime_state: {
      session_id: "demo-runtime",
      daemon_host: "127.0.0.1",
      daemon_port: 4455,
      started_at: now,
      last_heartbeat_at: now,
      approval_center_url: "http://127.0.0.1:4455"
    },
    device: {
      installation_id: "demo-device-7f4a9c2d",
      device_label: "Demo MacBook Pro",
      local_registered: true
    },
    latest_connect_state: {
      request_id: "demo-connect-request",
      status: "connected",
      milestone: "first_sync_pending",
      reason: "waiting_for_first_sync",
      created_at: now,
      updated_at: now,
      expires_at: now,
      completed_at: now,
      proof: {
        pairing_completed_at: now,
        first_synced_at: null,
        receipts_stored: 0,
        inventory_items: 0,
        runtime_session_id: "demo-runtime",
        runtime_session_synced_at: null
      }
    },
    proof_status: {
      state: "pending",
      label: "First proof pending",
      detail: "Browser pairing finished. Local Guard will retry the first proof sync automatically while the daemon is running, or you can run hol-guard sync now.",
      request_id: "demo-connect-request",
      pairing_completed_at: now,
      first_synced_at: null,
      receipts_stored: 0,
      inventory_items: 0,
      runtime_session_id: "demo-runtime",
      runtime_session_synced_at: null
    },
    pending_count: demoRequests.length,
    receipt_count: demoReceipts.length,
    headline_state: demoRequests.length > 0 ? "needs_decision" : "connected",
    headline_label: demoRequests.length > 0 ? "Decision needed" : "Connected",
    headline_detail:
      demoRequests.length > 0
        ? "An action is waiting for a decision in the review queue."
        : "This machine is connected to Guard Cloud and waiting for the first protected session to appear.",
    sync_configured: true,
    cloud_user_profile: {
      email: "demo@hol.org",
      display_name: "Demo User",
      avatar_url: "",
    },
    cloud_workspace_id: "demo-workspace-282f6ff2",
    cloud_state: cloudState,
    cloud_state_label: cloudLabel,
    cloud_state_detail: cloudDetail,
    cloud_pairing_state: {
      state: cloudState,
      label: cloudLabel,
      detail: cloudDetail,
      sync_configured: true,
      cloud_user_profile: {
        email: "demo@hol.org",
        display_name: "Demo User",
        avatar_url: "",
      },
      workspace_id: "demo-workspace-282f6ff2",
      plan_id: "team",
      plan_name: "HOL Gold",
      plan_credits: "26% of plan usage used, checked 5 min ago",
      dashboard_url: dashboardUrl,
      inbox_url: inboxUrl,
      fleet_url: fleetUrl,
      connect_url: connectUrl
    },
    cloud_sync_health: {
      state: "pending",
      label: "Cloud sync pending",
      detail: "Waiting for the first shared Cloud proof from this machine.",
      pending_events: 1,
      last_synced_at: null,
      next_retry_after: null
    },
    dashboard_url: dashboardUrl,
    inbox_url: inboxUrl,
    fleet_url: fleetUrl,
    connect_url: connectUrl,
    items: demoRequests,
    queue_summary: {
      active_request_id: null,
      next_request_id: demoRequests[0]?.request_id ?? null,
      remaining_pending_count: demoRequests.length,
      next_selectable_request_id: demoRequests[0]?.request_id ?? null
    },
    latest_receipts: demoReceipts.slice(0, 10)
  };
}

export async function fetchInventory(signal?: AbortSignal): Promise<GuardInventoryItem[]> {
  if (isGuardDemoMode()) {
    return [];
  }
  const payload = await readJson<{ items: RawGuardInventoryItem[] }>("/v1/inventory", { signal });
  return normalizeInventory(payload.items);
}

export async function fetchSettings(init?: Pick<RequestInit, "signal">): Promise<GuardSettingsPayload> {
  if (isGuardDemoMode()) {
    return {
      guard_home: "~/.hol-guard",
      config_path: "~/.hol-guard/config.toml",
      settings: { ...demoPresentationSettings,
        mode: "prompt",
        security_level: "balanced",
        default_action: "warn",
        unknown_publisher_action: "review",
        changed_hash_action: "require-reapproval",
        new_network_domain_action: "warn",
        subprocess_action: "warn",
        risk_actions: {
          local_secret_read: "require-reapproval",
          credential_exfiltration: "require-reapproval",
          data_flow_exfiltration: "require-reapproval",
          destructive_shell: "require-reapproval",
          encoded_execution: "require-reapproval",
          network_egress: "warn"
        },
        risk_action_overrides: {},
        harness_risk_actions: {
          codex: {}
        },
        approval_wait_timeout_seconds: 120,
        approval_surface_policy: "attention-aware",
        blocked_request_mode: "safe-alternative",
        approval_browser_delay_seconds: 20,
        approval_browser_immediate_severity: "critical",
        telemetry: false,
        sync: false,
        billing: false
      }
    };
  }
  return readJson<GuardSettingsPayload>("/v1/settings", init);
}

export async function cancelAgentNetworkContextSend(digest: string) {
  if (!/^[a-f0-9]{64}$/.test(digest)) throw new Error();
  const response = await fetchWithGuardAuth(`/v1/agent-network/hooks/effect/${digest}/cancel`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
  });
  const result = response.ok && await response.json();
  if (result?.state !== "canceled" || result.effect_digest !== digest) throw new Error();
}

export type InboxConfirmation = Pick<AgentNetworkInvite, "network_id" | "owner_fingerprint_sha256" | "expires_at">;
export type AgentNetworkContextRecipient = {
  key_id: string; uaid: string; owner_questions?: boolean; local_label?: string;
  confirmation?: InboxConfirmation;
};
export type AgentNetworkContextApproval = Record<string, unknown> & { effect_digest: string };
export type AgentNetworkPendingContextSend = {
  can_cancel?: boolean;
  message_id: string;
  expires_at?: string;
  state: "approved" | "accepted";
  recipient_uaid: string;
  binding: AgentNetworkContextApproval;
};

export type AgentNetworkLocalStatus = {
  desktop_apps?: ("muse" | "grok_bot")[];
  /** Installed apps Guard can start for a conversation. Missing when this computer can’t start any. */
  startable_apps?: ("codex" | "omp")[];
  /** Apps with settings on this computer, whether or not Guard protects them. */
  used_apps?: string[];
  enrollment_auth?: "cloud_dpop_v1";
  schema_version: string;
  alpha_eligible: boolean;
  enabled: boolean;
  device_key_id: string | null;
  networks: number;
  removed_network_ids?: string[];
  enrollment_available?: boolean;
  local_networks?: {
    network_id: string;
    device_enrollment_ref?: string;
    local_app_setup?: boolean;
    can_start_codex?: boolean;
    can_start_omp?: boolean;
    display_name: string;
    can_invite: boolean;
    membership_removed?: boolean;
    messaging_setup?: boolean;
    mls_epoch?: number | null;
    mls_epoch_update_required?: boolean;
    context_recipients?: AgentNetworkContextRecipient[];
    pending_context_sends?: AgentNetworkPendingContextSend[];
  }[];
  pending_envelopes: number;
  agents?: number;
  work?: number;
  hook_effects?: number;
  audit?: number;
  recovery_required?: boolean;
  secure_storage?: string;
  capability?: string;
  broker: string;
};

export async function fetchAgentNetworkStatus(signal?: AbortSignal): Promise<AgentNetworkLocalStatus> {
  const status = await readJson<AgentNetworkLocalStatus>("/v1/agent-network/status", signal && { signal });
  // Keep removal notices addressable without offering these Clusters in any picker.
  const removed = status.local_networks?.filter(n => n.membership_removed);
  if (!removed?.length) return status;
  const active = status.local_networks!.filter(n => !n.membership_removed);
  return { ...status, networks: active.length, local_networks: active,
    removed_network_ids: removed.map(n => n.network_id) };
}

export async function fetchAgentNetworkCapability(): Promise<Record<string, unknown>> {
  return readJson<Record<string, unknown>>("/v1/agent-network/capability");
}

export type AgentNetworkInvite = {
  network_id: string;
  display_name: string;
  invite_id: string;
  expires_at: string;
  owner_public_key: string;
  owner_fingerprint_sha256: string;
  signature: string;
};

export type AgentNetworkJoinInvite = AgentNetworkInvite & {
  mls_welcome: string;
  mls_ratchet_tree: string;
  mls_material_signature: string;
};

export type AgentNetworkMembershipUpdate = {
  network_id: string;
  commit: string;
  mls_commit_signature: string;
};

export type AgentNetworkPreparedInvite = {
  epoch?: number;
  inviteQueued?: boolean;
  invite: AgentNetworkJoinInvite;
  membershipUpdate: AgentNetworkMembershipUpdate;
  relayEnabled: boolean;
  relayQueued: boolean;
};

export type AgentNetworkJoinRequest = { key_package: string; relay_uaid?: string; device_key_id?: string };

export async function connectAgentNetworkRelay(pairingCode: string): Promise<{ relay_uaid: string | null }> {
  return readJson("/v1/agent-network/connect-relay", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pairing_code: pairingCode }),
  });
}

export async function createAgentNetworkJoinRequest(): Promise<AgentNetworkJoinRequest> {
  return readJson("/v1/agent-network/key-package", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
}

export async function prepareAgentNetworkInvite(
  networkId: string,
  keyPackage: string,
  confirmedRelayUaid?: string,
  mode: "approve" | "lookup" = "approve",
  ownerQuestions = false,
  localLabel?: string,
): Promise<AgentNetworkPreparedInvite | "queue_full" | "invalid_request" | "already_member" | "connect_owner"> {
  type Prepared = AgentNetworkMembershipUpdate & {
    mls_epoch?: number;
    invite: AgentNetworkInvite;
    welcome: string;
    ratchet_tree: string;
    mls_material_signature: string;
    relay_enabled?: boolean;
    invite_queued?: boolean;
    relay_queued?: boolean;
  };
  const result = await fetchWithGuardAuth("/v1/agent-network/members", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      network_id: networkId,
      [mode === "lookup" ? "receipt_for_package" : "key_package"]: keyPackage,
      confirmed_relay_uaid: confirmedRelayUaid,
      deliver_invite: confirmedRelayUaid ? true : undefined,
      owner_questions: ownerQuestions || undefined,
      local_label: localLabel,
    }),
  });
  if (mode === "lookup" && result.status !== 200) throw new Error("Invite unavailable");
  if (!result.ok) {
    if (result.status === 400 || result.status === 409 || (confirmedRelayUaid && result.status === 429)) {
      const payload: unknown = await result.json();
      if (payload && typeof payload === "object" && "error" in payload) {
        if (result.status === 400 && payload.error === "network_mls_key_package_invalid") return "invalid_request";
        if (result.status === 409 && payload.error === "network_mls_member_exists") return "already_member";
        if (confirmedRelayUaid && result.status === 409 && payload.error === "broker_pairing_required") return "connect_owner";
        if (result.status === 429 && payload.error === "network_membership_outbox_full") return "queue_full";
      }
    }
    throw new Error("Invite failed");
  }
  const response = await result.json() as Prepared;
  if (response.network_id !== networkId || response.invite?.network_id !== networkId ||
      !response.welcome || !response.ratchet_tree || !response.mls_material_signature ||
      !response.commit || !response.mls_commit_signature) throw new Error("Incomplete invite");
  return {
    epoch: response.mls_epoch,
    relayEnabled: response.relay_enabled === true,
    inviteQueued: response.invite_queued === true,
    relayQueued: response.relay_queued !== false,
    invite: {
      ...response.invite,
      mls_welcome: response.welcome,
      mls_ratchet_tree: response.ratchet_tree,
      mls_material_signature: response.mls_material_signature,
    },
    membershipUpdate: {
      network_id: response.network_id,
      commit: response.commit,
      mls_commit_signature: response.mls_commit_signature,
    },
  };
}

export async function applyAgentNetworkMembershipUpdate(update: AgentNetworkMembershipUpdate) {
  const result = await readJson<{ network_id: string; state: string; mls_epoch: number; deduplicated?: boolean }>("/v1/agent-network/commits", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(update),
    signal: AbortSignal.timeout(15000),
  });
  if (result.network_id !== update.network_id || result.state !== "committed" || !Number.isSafeInteger(result.mls_epoch)) {
    throw new Error("Unconfirmed membership update");
  }
  return result;
}

export function refreshAgentNetworkKeys(networkId: string, epoch: number) {
  return readJson<AgentNetworkMembershipUpdate & { mls_epoch: number; relay_queued: boolean }>(
    "/v1/agent-network/commits/rekey", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ network_id: networkId, mls_epoch: epoch }),
    },
  );
}

export type ClusterDevice = { member_index: number; code: string };

export async function clusterDevices(networkId: string) {
  const query = new URLSearchParams({ network_id: networkId, devices: "1" });
  const result = await readJson<{ network_id: string; epoch: number; local: string; peers: ClusterDevice[] }>(
    `/v1/agent-network/membership-updates?${query}`, { signal: AbortSignal.timeout(15000) });
  const valid = (code: unknown) => typeof code === "string" && /^[a-f0-9]{24}$/.test(code);
  if (result.network_id !== networkId || !Number.isSafeInteger(result.epoch) || !valid(result.local) ||
      !Array.isArray(result.peers) || result.peers.some(peer => !valid(peer.code) || !Number.isSafeInteger(peer.member_index))) {
    throw new Error("Invalid Cluster devices");
  }
  return result;
}

export async function removeClusterDevice(networkId: string, epoch: number, device: ClusterDevice) {
  const result = await readJson<{ network_id: string; state: string; mls_epoch: number }>(
    "/v1/agent-network/members/remove", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ network_id: networkId, epoch, member_index: device.member_index,
        device_code: device.code, request_id: crypto.randomUUID() }),
    });
  if (result.state !== "member_removed" || result.network_id !== networkId || result.mls_epoch !== epoch + 1) {
    throw new Error("Removal not confirmed");
  }
}

export async function listAgentNetworkMembershipUpdates(networkId: string): Promise<{
  items: (AgentNetworkMembershipUpdate & { mls_epoch: number })[];
}> {
  const query = new URLSearchParams({ network_id: networkId });
  return readJson(`/v1/agent-network/membership-updates?${query}`);
}

export async function createAgentNetwork(displayName: string, signal?: AbortSignal): Promise<{ network_id: string; device_key_id: string; device_fingerprint: string; join_uri: string; invite: AgentNetworkInvite }> {
  return readJson("/v1/agent-network/networks", {
    method: "POST",
    signal,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ display_name: displayName }),
  });
}

export type AgentNetworkContextProposal = {
  package: {
    package_id: string;
    source_digest: string;
    revision: number;
    disclosure_class: string;
    expires_at: string;
  };
  state: "quarantined" | "admitted" | "rejected" | "reported";
  verified_source?: { network_id: string; sender_key_id: string; ciphertext_digest: string };
  cigar_scope_id?: string | null;
  contains_local_evidence?: boolean;
};

export async function fetchAgentNetworkContextProposals(): Promise<{ items: AgentNetworkContextProposal[] }> {
  return readJson<{ items: AgentNetworkContextProposal[] }>("/v1/agent-network/context/proposals", {
    signal: AbortSignal.timeout(20_000),
  });
}

export type NetworkSenderSelection = { scope: string; profile_id: string; name: string };

export function prepareAgentNetworkContext(input: {
  sender?: NetworkSenderSelection;
  disclosure?: "work-request-v1" | "question-v1" | "owner-question-v1" | "peer-release-v1";
  networkId: string;
  recipientKeyId: string;
  packageId: string;
  expiresAt: string;
  text: string;
}) {
  return readJson<{ envelope: Record<string, unknown> }>("/v1/agent-network/encrypt", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      network_id: input.networkId,
      context_documents: {
        sender: input.sender,
        recipient_key_id: input.recipientKeyId, package_id: input.packageId,
        disclosure_class: input.disclosure ?? "summary", expires_at: input.expiresAt,
        documents: [{ id: "context-note", text: input.text, start_line: 1 }],
      },
    }),
  });
}

export type NetworkWorkPreview = {
  mode: "plan" | "run";
  budget_units: number;
  deadline_at: string;
  capability_pack_digest: string;
  network_id: string;
  sender_key_id: string;
  source_digest: string;
};

export function previewAgentNetworkContext(packageId: string, signal: AbortSignal) {
  return readJson<{ package_id: string; ciphertext_digest: string; documents: { id: string; text: string }[]; work?: NetworkWorkPreview; sender?: { name: string; profile_tag: string } | null }>(
    `/v1/agent-network/context/proposals/${encodeURIComponent(packageId)}/preview`,
    { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}", signal, cache: "no-store" },
  );
}

export async function updateAgentNetworkContextProposal(
  packageId: string,
  action: "admit" | "reject" | "report",
  ciphertext_digest?: string,
  reason?: string,
): Promise<{ package_id: string; state: string }> {
  return readJson(`/v1/agent-network/context/proposals/${encodeURIComponent(packageId)}/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ciphertext_digest, reason }),
  });
}

export class AgentNetworkContextApprovalStaleError extends Error {
  constructor() {
    super("This approval expired. Review and approve the note again before sending.");
    this.name = "AgentNetworkContextApprovalStaleError";
  }
}

export type AgentNetworkDeliveryState = "accepted" | "acknowledged" | "peer_verified" | "expired";

export async function submitAgentNetworkHookEffect(effect: Record<string, unknown>, signal?: AbortSignal): Promise<"rate_limited" | { unavailableVersion: string } | {
  review: { decision: string; reason_code: string };
  dispatch?: { message_id: string; state: AgentNetworkDeliveryState };
}> {
  const response = await fetchWithGuardAuth("/v1/agent-network/hooks/effect", {
    signal,
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(effect),
  });
  if (response.status === 409) throw new AgentNetworkContextApprovalStaleError();
  if (response.status === 429) return "rate_limited";
  if (response.status === 503) {
    const detail = await response.json().catch(() => null);
    if (detail?.error === "alpha_capability_unavailable" && typeof detail.version === "string" &&
        /^\d{1,8}\.\d{1,8}\.\d{1,8}a\d{1,8}$/.test(detail.version)) return { unavailableVersion: detail.version };
    throw new Error("Guard is waiting for relay confirmation.");
  }
  if (!response.ok) throw new Error(await requestErrorMessage(response, "Guard is waiting for relay confirmation."));
  return response.json();
}

export type AgentNetworkWorkItem = {
  work_id: string;
  origin?: { network_id: string; sender_key_id: string; epoch: number; package_id: string; scope_id?: string } | null;
  capability_pack_digest?: string;
  pending_control?: { action: "pause" | "stop" | "cancel" | "expire"; requested_at: string } | null;
  mode: "plan" | "run";
  state: "awaiting_approval" | "approved" | "dispatching" | "running" | "paused" | "stopped" | "canceled" | "expired" | "completed" | "failed";
  budget_units: number;
  deadline_at: string;
  result_digest: string | null;
  created_at: string;
  updated_at: string;
};

export async function fetchAgentNetworkWork(): Promise<{ items: AgentNetworkWorkItem[] }> {
  return readJson<{ items: AgentNetworkWorkItem[] }>("/v1/agent-network/work", {
    signal: AbortSignal.timeout(20_000),
  });
}

export async function requestAgentNetworkWork(request: {
  schema_version: "guard-agent-network-work/v1";
  work_id: string;
  mode: "plan" | "run";
  capability_pack_digest: string;
  budget_units: number;
  deadline_at: string;
  cancellation_digest: string;
}): Promise<{ work_id: string; mode: string; state: string; deduplicated: boolean }> {
  return readJson("/v1/agent-network/work", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
  });
}

export async function updateAgentNetworkWork(
  workId: string,
  action: "pause" | "stop" | "cancel" | "expire",
): Promise<{ work_id: string; state: string; result_digest: string | null }> {
  return readJson(`/v1/agent-network/work/${encodeURIComponent(workId)}/${action}`, {
    method: "POST",
    signal: AbortSignal.timeout(20_000),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
}

export type AgentNetworkAgent = {
  agent_id: string;
  network_id: string;
  display_name: string;
  provider: string;
  fingerprint_prefix: string;
  capability_state: "verified" | "pending";
  state: "pending_pairing" | "paired" | "paused" | "revoked" | "local";
  registered_at: string;
  last_seen_at: string;
};

export async function fetchAgentNetworkAgents(signal?: AbortSignal): Promise<{ items: AgentNetworkAgent[]; recovery_required: boolean }> {
  return readJson<{ items: AgentNetworkAgent[]; recovery_required: boolean }>("/v1/agent-network/agents", signal && { signal });
}

export async function registerAgentNetworkAgent(input: { network_id: string; device_ref: string; local_app: string } | {
  network_id: string;
  agent_id: string;
  display_name: string;
  provider: string;
  fingerprint_sha256: string;
  capability_digest: string;
  public_key: string;
}, signal?: AbortSignal): Promise<{ agent_id: string; network_id: string; state: string; deduplicated: boolean }> {
  return readJson("/v1/agent-network/agents", {
    method: "POST",
    signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(20_000)]) : AbortSignal.timeout(20_000),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
}

export async function updateAgentNetworkAgent(
  agentId: string,
  action: "approve" | "pause" | "revoke",
  body: Record<string, unknown> = {},
): Promise<{ agent_id: string; state: string }> {
  return readJson(`/v1/agent-network/agents/${encodeURIComponent(agentId)}/${action}`, {
    method: "POST",
    signal: AbortSignal.timeout(20_000),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export type AgentNetworkAuditRecord = {
  event_id: string;
  action: string;
  target_digest: string;
  outcome: string;
  at: string;
};

export async function fetchAgentNetworkAudit(): Promise<{ items: AgentNetworkAuditRecord[]; recovery_required: boolean }> {
  const audit = await readJson<{ items: AgentNetworkAuditRecord[]; recovery_required: boolean }>("/v1/agent-network/audit");
  if (!Array.isArray(audit?.items) || !audit.items.every(event =>
    event && [event.event_id, event.action, event.target_digest, event.outcome, event.at].every(field => typeof field === "string")
  )) throw new Error("Invalid Cluster audit response");
  return audit;
}

export type AgentNetworkRecovery = {
  required: boolean;
  reason_code: string | null;
  acknowledged_at: string | null;
  action: string;
};

export async function fetchAgentNetworkRecovery(): Promise<AgentNetworkRecovery> {
  return readJson<AgentNetworkRecovery>("/v1/agent-network/recovery");
}

export async function acknowledgeAgentNetworkRecovery(): Promise<AgentNetworkRecovery> {
  return readJson<AgentNetworkRecovery>("/v1/agent-network/recovery", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "acknowledge" }),
  });
}

export type CloudReviewSettingsStatus = {
  enabled: boolean;
  connected: boolean;
  reconnect_required: boolean;
  reason: string | null;
  expires_at: string | null;
  workspace_id: string | null;
  source: string | null;
  pending_uploads: number;
  held_events: number;
  isolated_events: number;
  last_synced_at: string | null;
  delivery_state: string;
  approval_gate: import("./guard-types").GuardApprovalGatePublicConfig;
  activation_error?: string | null;
};

export async function fetchCloudReviewSettings(): Promise<CloudReviewSettingsStatus> {
  return readJson<CloudReviewSettingsStatus>("/v1/cloud-review", { cache: "no-store" });
}

export async function changeCloudReviewSettings(input: {
  action: "enable" | "disable";
  workspace_id: string | null;
  source: string | null;
  include_held_requests: boolean;
} & ApprovalGateWriteProof): Promise<CloudReviewSettingsStatus> {
  return readJson<CloudReviewSettingsStatus>("/v1/cloud-review", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...input, confirm: `cloud-review.${input.action}` }),
  });
}

function applyHarnessPosturePatch(
  current: GuardSettings["harness_postures"],
  patch: GuardHarnessPosturePatch,
): NonNullable<GuardSettings["harness_postures"]> {
  const next = { ...(current ?? {}) };
  for (const [harness, posture] of Object.entries(patch)) {
    if (posture === null) delete next[harness];
    else next[harness] = posture;
  }
  return next;
}

export type GuardSettingsUpdate = Omit<Partial<GuardSettings>, "harness_postures" | "harness_cigar" | "context_assistance_diagnostic" | "context_assistance_requested" | "context_assistance_effective_ready" | "cigar_apps"> & {
  harness_postures?: GuardHarnessPosturePatch;
  /** Per-app CIGAR patch: `"off"` stops CIGAR for the app, `null` lets it follow CIGAR again. */
  harness_cigar?: Record<string, "off" | null>;
  /** The Watch entries in this update get no auto-revert window (an app keeping only CIGAR). */
  harness_watch_untimed?: boolean;
};

export async function updateSettings(settings: GuardSettingsUpdate, proof?: { currentPassword?: string; totpCode?: string }): Promise<GuardSettingsPayload> {
  if (isGuardDemoMode()) {
    const current = await fetchSettings();
    const { harness_postures: posturePatch, harness_cigar: cigarPatch, harness_watch_untimed: _untimed, ...rest } = settings;
    return {
      ...current,
      settings: {
        ...current.settings,
        ...rest,
        ...(posturePatch === undefined
          ? {}
          : { harness_postures: applyHarnessPosturePatch(current.settings.harness_postures, posturePatch) }),
        ...(cigarPatch === undefined
          ? {}
          : { harness_cigar: applyHarnessCigarPatch(current.settings.harness_cigar, cigarPatch) }),
      },
    };
  }
  return readJson<GuardSettingsPayload>("/v1/settings", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders()
    },
    body: JSON.stringify({ settings,
      ...(proof?.currentPassword ? { approval_password: proof.currentPassword } : {}),
      ...(proof?.totpCode ? { approval_totp_code: proof.totpCode } : {}) })
  });
}

export async function exportSettings(): Promise<GuardSettingsExport> {
  if (isGuardDemoMode()) {
    const current = await fetchSettings();
    return {
      schema_version: 1,
      privacy_warning: "Exports include local Guard preferences but not secrets or receipt evidence.",
      settings: current.settings
    };
  }
  return readJson<GuardSettingsExport>("/v1/settings/export");
}

export type ApprovalGateWriteProof = {
  approval_password?: string;
  approval_totp_code?: string;
};

export async function importSettings(
  settingsExport: GuardSettingsExport,
  proof?: ApprovalGateWriteProof,
): Promise<GuardSettingsPayload> {
  if (isGuardDemoMode()) {
    return { guard_home: "~/.hol-guard", config_path: "~/.hol-guard/config.toml", settings: settingsExport.settings };
  }
  return readJson<GuardSettingsPayload>("/v1/settings/import", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders()
    },
    body: JSON.stringify({
      ...settingsExport,
      ...(proof?.approval_password ? { approval_password: proof.approval_password } : {}),
      ...(proof?.approval_totp_code ? { approval_totp_code: proof.approval_totp_code } : {}),
    })
  });
}

export async function resetSettings(proof?: ApprovalGateWriteProof): Promise<GuardSettingsPayload> {
  if (isGuardDemoMode()) {
    return fetchSettings();
  }
  return readJson<GuardSettingsPayload>("/v1/settings/reset", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders()
    },
    body: JSON.stringify({
      confirm: "reset-local-settings",
      ...(proof?.approval_password ? { approval_password: proof.approval_password } : {}),
      ...(proof?.approval_totp_code ? { approval_totp_code: proof.approval_totp_code } : {}),
    })
  });
}

export async function fetchBusinessReviewSummary(
  requestId: string, signal?: AbortSignal,
): Promise<import("./business-review-summary").BusinessReviewSummary | null> {
  if (isGuardDemoMode()) return null;
  const response = await fetchWithGuardAuth(
    `/v1/requests/${encodeURIComponent(requestId)}/business-summary`,
    { signal, cache: "no-store" },
  );
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) throw new Error("Saved business details are unavailable.");
  const { parseBusinessReviewSummary } = await import("./business-review-summary");
  const summary = parseBusinessReviewSummary(await response.json(), requestId);
  if (!summary) throw new Error("Saved business details are unavailable.");
  return summary;
}

export async function fetchRequest(requestId: string): Promise<GuardApprovalRequest> {
  if (isGuardDemoMode()) {
    return getDemoRequest(requestId);
  }
  const payload = await readJson<RawGuardApprovalRequest>(`/v1/requests/${requestId}`);
  return normalizeApprovalRequest(payload);
}

function normalizeReceipt(item: RawGuardReceipt): GuardReceipt {
  const policyAction = normalizeGuardAction(item.policy_decision);
  const actionEnvelope = parseActionEnvelope(item.action_envelope_json);
  const legacyActionMetadata = parseLegacyPackageActionMetadata(item.action_envelope_json);
  const hasUnknownPolicyAction = !isRecognizedGuardActionInput(item.policy_decision);
  const hasMalformedActionEnvelope =
    item.action_envelope_json !== undefined &&
    item.action_envelope_json !== null &&
    actionEnvelope === null &&
    !(legacyActionMetadata.recognized && legacyActionMetadata.action !== null);
  const hasContradictoryActionEnvelope =
    (actionEnvelope !== null &&
      [actionEnvelope.pre_execution_result, actionEnvelope.policy_action].some(
        (action) => action !== undefined && action !== null && action !== policyAction,
      )) ||
    (legacyActionMetadata.recognized && legacyActionMetadata.action !== policyAction);
  const hasDecisionContractError =
    item.decision_contract_error !== undefined ||
    hasUnknownPolicyAction ||
    hasMalformedActionEnvelope ||
    hasContradictoryActionEnvelope;
  const failClosedPolicyAction = hasDecisionContractError
    ? mostRestrictiveGuardAction(
        policyAction,
        "require-reapproval",
        actionEnvelope?.pre_execution_result,
        actionEnvelope?.policy_action,
        legacyActionMetadata.action,
      )
    : policyAction;
  return {
    ...item,
    policy_decision: failClosedPolicyAction,
    action_envelope_json: hasDecisionContractError ? null : actionEnvelope,
    ...(hasDecisionContractError
      ? { decision_contract_error: AUTHORITATIVE_DECISION_INCONSISTENT }
      : {}),
  };
}

function normalizeReceipts(items: RawGuardReceipt[] | null | undefined): GuardReceipt[] {
  if (!Array.isArray(items)) {
    return [];
  }
  return items.map(normalizeReceipt);
}

function normalizeInventory(items: RawGuardInventoryItem[] | null | undefined): GuardInventoryItem[] {
  if (!Array.isArray(items)) {
    return [];
  }
  return items.map((item) => {
    const hasDecisionContractError =
      item.decision_contract_error !== undefined || !isRecognizedGuardActionInput(item.last_policy_action);
    return {
      ...item,
      last_policy_action: hasDecisionContractError
        ? mostRestrictiveGuardAction(item.last_policy_action, "require-reapproval")
        : normalizeGuardAction(item.last_policy_action),
      ...(hasDecisionContractError
        ? { decision_contract_error: AUTHORITATIVE_DECISION_INCONSISTENT }
        : {}),
    };
  });
}

export async function fetchReceipts(signal?: AbortSignal): Promise<GuardReceipt[]> {
  if (isGuardDemoMode()) {
    return getDemoReceipts();
  }
  const payload = await readJson<{ items: RawGuardReceipt[] }>("/v1/receipts", { signal });
  return normalizeReceipts(payload.items);
}

function normalizeReceiptAnalyticsBucket(raw: unknown): GuardReceiptAnalyticsBucket | null {
  if (!isRecord(raw)) return null;
  const dateKey = raw["date_key"];
  const label = raw["label"];
  if (typeof dateKey !== "string" || typeof label !== "string") return null;
  return {
    date_key: dateKey,
    label: label,
    allowed: isNonNegativeNumber(raw["allowed"]) ? raw["allowed"] : 0,
    blocked: isNonNegativeNumber(raw["blocked"]) ? raw["blocked"] : 0,
    reviewed: isNonNegativeNumber(raw["reviewed"]) ? raw["reviewed"] : 0,
  };
}

export function normalizeReceiptAnalytics(raw: unknown): GuardReceiptAnalytics | null {
  if (!isRecord(raw)) return null;
  const dailyRaw = raw["daily_activity"];
  const trendRaw = raw["trend_buckets"];
  const harnessRaw = raw["by_harness"];
  const artifactRaw = raw["top_artifacts"];
  const daily_activity = Array.isArray(dailyRaw)
    ? dailyRaw
        .map((entry) => {
          if (!isRecord(entry) || typeof entry["date_key"] !== "string") return null;
          return {
            date_key: entry["date_key"],
            total: isNonNegativeNumber(entry["total"]) ? entry["total"] : 0,
          };
        })
        .filter((entry): entry is GuardReceiptDailyActivity => entry !== null)
    : [];
  const trend_buckets = Array.isArray(trendRaw)
    ? trendRaw.map(normalizeReceiptAnalyticsBucket).filter((entry): entry is GuardReceiptAnalyticsBucket => entry !== null)
    : [];
  const by_harness = Array.isArray(harnessRaw)
    ? harnessRaw
        .map((entry) => {
          if (!isRecord(entry) || typeof entry["harness"] !== "string") return null;
          return {
            harness: entry["harness"],
            total: isNonNegativeNumber(entry["total"]) ? entry["total"] : 0,
            allowed: isNonNegativeNumber(entry["allowed"]) ? entry["allowed"] : 0,
            blocked: isNonNegativeNumber(entry["blocked"]) ? entry["blocked"] : 0,
          };
        })
        .filter((entry): entry is GuardReceiptHarnessStat => entry !== null)
    : [];
  const top_artifacts = Array.isArray(artifactRaw)
    ? artifactRaw
        .map((entry) => {
          if (!isRecord(entry) || typeof entry["name"] !== "string") return null;
          return {
            name: entry["name"],
            total: isNonNegativeNumber(entry["total"]) ? entry["total"] : 0,
            allowed: isNonNegativeNumber(entry["allowed"]) ? entry["allowed"] : 0,
            blocked: isNonNegativeNumber(entry["blocked"]) ? entry["blocked"] : 0,
          };
        })
        .filter((entry): entry is GuardReceiptArtifactStat => entry !== null)
    : [];

  return {
    total: isNonNegativeNumber(raw["total"]) ? raw["total"] : 0,
    allowed: isNonNegativeNumber(raw["allowed"]) ? raw["allowed"] : 0,
    blocked: isNonNegativeNumber(raw["blocked"]) ? raw["blocked"] : 0,
    reviewed: isNonNegativeNumber(raw["reviewed"]) ? raw["reviewed"] : 0,
    first_activity_at: isStringOrNull(raw["first_activity_at"]) ? raw["first_activity_at"] : null,
    last_activity_at: isStringOrNull(raw["last_activity_at"]) ? raw["last_activity_at"] : null,
    active_day_streak: isNonNegativeNumber(raw["active_day_streak"]) ? raw["active_day_streak"] : 0,
    peak_day_total: isNonNegativeNumber(raw["peak_day_total"]) ? raw["peak_day_total"] : 0,
    daily_activity,
    trend_buckets,
    by_harness,
    top_artifacts,
    loaded_sample_limit: isNonNegativeNumber(raw["loaded_sample_limit"]) ? raw["loaded_sample_limit"] : 200,
  };
}

function buildReceiptAnalyticsFromSample(receipts: GuardReceipt[]): GuardReceiptAnalytics {
  const allowed = receipts.filter((r) => guardActionDisposition(r.policy_decision) === "allowed").length;
  const blocked = receipts.filter((r) => guardActionDisposition(r.policy_decision) === "blocked").length;
  const reviewed = receipts.length - allowed - blocked;
  const timestamps = receipts.map((r) => r.timestamp).sort();
  const trend_buckets: GuardReceiptAnalyticsBucket[] = computeTrendBuckets(receipts, 7).map((bucket) => ({
    date_key: bucket.dateKey,
    label: bucket.label,
    allowed: bucket.allowed,
    blocked: bucket.blocked,
    reviewed: bucket.reviewed,
  }));
  const dailyMap = new Map<string, number>();
  for (const receipt of receipts) {
    const d = new Date(receipt.timestamp);
    const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
    dailyMap.set(key, (dailyMap.get(key) ?? 0) + 1);
  }
  const daily_activity: GuardReceiptDailyActivity[] = [];
  const oneDay = 24 * 60 * 60 * 1000;
  const nowMs = Date.now();
  for (let offset = 89; offset >= 0; offset -= 1) {
    const d = new Date(nowMs - offset * oneDay);
    const date_key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
    daily_activity.push({ date_key, total: dailyMap.get(date_key) ?? 0 });
  }
  let active_day_streak = 0;
  const streakEntries = [...daily_activity].reverse();
  if (streakEntries[0]?.total === 0) {
    streakEntries.shift();
  }
  for (const entry of streakEntries) {
    if (entry.total > 0) active_day_streak += 1;
    else break;
  }
  return {
    total: receipts.length,
    allowed,
    blocked,
    reviewed,
    first_activity_at: timestamps[0] ?? null,
    last_activity_at: timestamps[timestamps.length - 1] ?? null,
    active_day_streak,
    peak_day_total: Math.max(...daily_activity.map((entry) => entry.total), 0),
    daily_activity,
    trend_buckets,
    by_harness: [],
    top_artifacts: [],
    loaded_sample_limit: receipts.length,
  };
}

/** Shared by every page that shows it, so it ends by itself instead of with one of those pages. */
const ANALYTICS_READ_LIMIT_MS = 30_000;

export async function fetchReceiptAnalytics(): Promise<GuardReceiptAnalytics> {
  if (isGuardDemoMode()) {
    return buildReceiptAnalyticsFromSample(getDemoReceipts());
  }
  const payload = await readJsonInTime<unknown>("/v1/receipts/analytics?activity_days=90&trend_days=7&top_limit=8", {}, ANALYTICS_READ_LIMIT_MS);
  const normalized = normalizeReceiptAnalytics(payload);
  if (!normalized) {
    throw new Error("Invalid receipt analytics payload");
  }
  return normalized;
}

export async function publishInsightsShare(input: {
  includeTopArtifacts?: boolean;
  showDisplayName?: boolean;
  displayName?: string;
}): Promise<GuardInsightsShareResult> {
  if (isGuardDemoMode()) {
    return {
      slug: "demo-share",
      publicUrl: "https://hol.org/guard/insights/demo-share",
      ogImageUrl: "https://hol.org/hol-og-image.jpg",
      expiresAt: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString(),
    };
  }
  const payload = await readJson<unknown>("/v1/insights/share", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      includeTopArtifacts: input.includeTopArtifacts ?? false,
      showDisplayName: input.showDisplayName ?? false,
      displayName: input.displayName,
    }),
  });
  if (!payload || typeof payload !== "object") {
    throw new Error("Invalid insights share response");
  }
  const record = payload as Record<string, unknown>;
  const slug = record.slug;
  const publicUrl = record.publicUrl;
  const ogImageUrl = record.ogImageUrl;
  const expiresAt = record.expiresAt;
  if (
    typeof slug === "string" &&
    typeof publicUrl === "string" &&
    typeof ogImageUrl === "string" &&
    typeof expiresAt === "string"
  ) {
    return { slug, publicUrl, ogImageUrl, expiresAt };
  }
  if (typeof record.message === "string" && record.message.trim()) {
    throw new Error(record.message);
  }
  if (typeof record.error === "string" && record.error.trim()) {
    throw new Error(record.error);
  }
  throw new Error("Invalid insights share response");
}

function normalizeGuardCloudConnectStatus(value: unknown): GuardCloudConnectStatusResponse {
  if (!isRecord(value)) {
    return { connect_required: false, connect_flow: null };
  }
  return {
    connect_required: value.connect_required === true,
    connect_flow: normalizePackageFirewallConnectFlow(value.connect_flow),
  };
}

export async function fetchGuardCloudConnectStatus(signal?: AbortSignal): Promise<GuardCloudConnectStatusResponse> {
  return normalizeGuardCloudConnectStatus(await readJson<unknown>("/v1/cloud/connect", { signal }));
}
export async function startGuardCloudConnect(signal?: AbortSignal): Promise<GuardCloudConnectStatusResponse> {
  return normalizeGuardCloudConnectStatus(
    await readJson<unknown>("/v1/cloud/connect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
      signal,
    }),
  );
}
export async function fetchLatestReceipt(
  artifactId: string,
  harness: string
): Promise<GuardReceipt | null> {
  if (isGuardDemoMode()) {
    return getDemoReceipts().find((entry) => entry.artifact_id === artifactId) ?? null;
  }
  const response = await fetchGuardApi(
    `/v1/receipts/latest?harness=${encodeURIComponent(harness)}&artifact_id=${encodeURIComponent(artifactId)}`
  );
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw new Error(`Receipt request failed with ${response.status}`);
  }
  return normalizeReceipt((await response.json()) as RawGuardReceipt);
}

export async function fetchPolicy(harness: string): Promise<GuardPolicyDecision[]> {
  if (isGuardDemoMode()) {
    return getDemoPolicy(harness);
  }
  const payload = await readJson<{ items: GuardPolicyDecision[] }>(
    `/v1/policy?harness=${encodeURIComponent(harness)}`
  );
  return payload.items;
}


export async function fetchCloudExceptions(harness?: string): Promise<GuardCloudException[]> {
  if (isGuardDemoMode()) {
    return [];
  }
  const query = harness ? `?harness=${encodeURIComponent(harness)}` : "";
  const payload = await readJson<{ items: GuardCloudException[] }>(`/v1/policy/cloud-exceptions${query}`);
  return payload.items;
}

export type GuardCloudExceptionRequestCreateInput = {
  scope: "artifact" | "publisher" | "harness" | "workspace";
  harness?: string | null;
  artifactId?: string | null;
  publisher?: string | null;
  requestedBy: string;
  reason: string;
  owner: string;
  requestedExpiresAt: string;
  sourceReceiptId?: string | null;
  sourceReviewItemId?: string | null;
  projectId?: string | null;
  workspaceId?: string | null;
  workingDirectory?: string | null;
  teamId?: string | null;
  stepUpChallengeId?: string | null;
};

export type GuardCloudExceptionRequestItem = {
  requestId: string;
  scope: GuardCloudExceptionRequestCreateInput["scope"];
  status: "pending" | "approved" | "rejected";
  reason: string;
  owner: string;
  requestedAt: string;
  requestedExpiresAt: string;
};

export type GuardCloudExceptionRequestListResponse = {
  generatedAt: string;
  items: GuardCloudExceptionRequestItem[];
};

export async function fetchCloudExceptionRequests(): Promise<GuardCloudExceptionRequestListResponse> {
  if (isGuardDemoMode()) {
    return { generatedAt: new Date().toISOString(), items: [] };
  }
  return readJson<GuardCloudExceptionRequestListResponse>("/v1/policy/cloud-exception-requests");
}

export async function createCloudExceptionRequest(
  input: GuardCloudExceptionRequestCreateInput,
): Promise<GuardCloudExceptionRequestListResponse> {
  if (isGuardDemoMode()) {
    return {
      generatedAt: new Date().toISOString(),
      items: [
        {
          requestId: "demo-exception-request",
          scope: input.scope,
          status: "pending",
          reason: input.reason,
          owner: input.owner,
          requestedAt: new Date().toISOString(),
          requestedExpiresAt: input.requestedExpiresAt,
        },
      ],
    };
  }
  return readJson<GuardCloudExceptionRequestListResponse>("/v1/policy/cloud-exception-requests", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders(),
    },
    body: JSON.stringify(input),
  });
}

// ---------------------------------------------------------------------------
// Command-policy exception requests (Phase 11)
// ---------------------------------------------------------------------------

export type GuardCommandPolicyRequestedDuration =
  | "once"
  | "session"
  | "machine"
  | "workspace"
  | "30d"
  | "90d";

/**
 * Input for a command-policy exception request. Carries ONLY correlation
 * identifiers — never the raw command, regex, graph, or policy action.
 * The Cloud re-fetches the bound pending command server-side.
 */
export type GuardCommandPolicyExceptionRequestInput = {
  kind: "command-policy";
  sourceLocalRequestId: string;
  sourceMachineInstallationId: string;
  workspaceId: string;
  requestedDuration: GuardCommandPolicyRequestedDuration;
  reason: string;
  note?: string;
};

export type GuardCommandPolicyExceptionRequestResult =
  | { status: "created"; requestId: string; proposalId: string; triageItemId: string | null }
  | { status: "duplicate"; requestId: string; proposalId: string }
  | { status: "rejected"; reason: string };

/**
 * Submit a command-policy exception request through the daemon proxy.
 *
 * The daemon validates the payload locally (no raw command/graph keys
 * allowed), forces the local-request snapshot sync, then forwards to
 * Cloud using the existing runtime sync auth. The Cloud re-fetches the
 * bound pending command server-side using the correlation identifiers.
 */
export async function createCommandPolicyExceptionRequest(
  input: GuardCommandPolicyExceptionRequestInput,
): Promise<GuardCommandPolicyExceptionRequestResult> {
  if (isGuardDemoMode()) {
    return {
      status: "created",
      requestId: "demo-command-policy-request",
      proposalId: "demo-policy-proposal",
      triageItemId: null,
    };
  }
  return readJson<GuardCommandPolicyExceptionRequestResult>("/v1/policy/cloud-exception-requests", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders(),
    },
    body: JSON.stringify(input),
  });
}

export async function fetchPolicies(signal?: AbortSignal): Promise<GuardPolicyDecision[]> {
  if (isGuardDemoMode()) {
    return getDemoPolicy("codex");
  }
  const payload = await readJson<{ items: GuardPolicyDecision[] }>("/v1/policy", { signal });
  return payload.items;
}

export async function savePolicyDecision(input: {
  harness: string;
  scope: DecisionScope;
  action: string;
  artifact_id?: string;
  workspace?: string;
  publisher?: string;
  reason?: string;
  approval_password?: string;
  approval_totp_code?: string;
}): Promise<{ saved: boolean }> {
  if (isGuardDemoMode()) {
    return { saved: true };
  }
  return readJson<{ saved: boolean }>("/v1/policy/decisions", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders(),
    },
    body: JSON.stringify(input),
  });
}

export async function clearPolicy(input: {
  harness?: string;
  all?: boolean;
  source?: string;
  scope?: DecisionScope;
  artifact_id?: string;
  artifact_hash?: string;
  artifact_id_is_null?: boolean;
  artifact_hash_is_null?: boolean;
  workspace?: string;
  publisher?: string;
  approval_password?: string;
  approval_totp_code?: string;
}): Promise<{ cleared: number; harness: string | null; source: string | null }> {
  if (isGuardDemoMode()) {
    return { cleared: 0, harness: input.harness ?? null, source: input.source ?? null };
  }
  return readJson<{ cleared: number; harness: string | null; source: string | null }>("/v1/policy/clear", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders()
    },
    body: JSON.stringify({
      harness: input.harness,
      all: input.all ?? false,
      source: input.source,
      scope: input.scope,
      artifact_id: input.artifact_id,
      artifact_hash: input.artifact_hash,
      artifact_id_is_null: input.artifact_id_is_null,
      artifact_hash_is_null: input.artifact_hash_is_null,
      workspace: input.workspace,
      publisher: input.publisher,
      approval_password: input.approval_password,
      approval_totp_code: input.approval_totp_code
    })
  });
}

export async function clearReviewQueue(input: {
  status?: "pending" | "resolved" | "expired";
  harness?: string;
  approval_password?: string;
  approval_totp_code?: string;
}): Promise<{ cleared: number; status: string; harness: string | null }> {
  if (isGuardDemoMode()) {
    return { cleared: 0, status: input.status ?? "pending", harness: input.harness ?? null };
  }
  return readJson<{ cleared: number; status: string; harness: string | null }>("/v1/requests/clear", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders()
    },
    body: JSON.stringify({
      status: input.status ?? "pending",
      harness: input.harness,
      approval_gate:
        input.approval_password || input.approval_totp_code
          ? {
              password: input.approval_password,
              totp_code: input.approval_totp_code
            }
          : undefined
    })
  });
}

export function formatHarnessCommand(command: string[]): string {
  return command
    .map((part) => (/\s/.test(part) ? JSON.stringify(part) : part))
    .join(" ");
}

export async function runHarnessAction(input: {
  harness: string;
  action: GuardHarnessAction;
  dryRun?: boolean;
  confirmationPhrase?: string;
}): Promise<GuardHarnessActionResult> {
  if (isGuardDemoMode()) {
    return {
      harness: input.harness,
      action: input.action,
      dry_run: input.action === "verify" ? false : input.dryRun ?? true,
      safe: input.action === "verify" ? true : undefined,
      steps: [],
      managed_install:
        input.action === "install" || input.action === "repair"
          ? {
              harness: input.harness,
              active: true,
              workspace: null,
              manifest: { notes: ["Demo mode only."] },
              updated_at: new Date().toISOString()
            }
          : undefined
    };
  }
  const response = await fetchGuardApi(
    `/v1/harnesses/${encodeURIComponent(input.harness)}/${input.action}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...guardAuthHeaders()
      },
      body: JSON.stringify({
        dry_run: input.dryRun ?? input.action !== "verify",
        confirmation_phrase: input.confirmationPhrase
      })
    }
  );
  const payload = (await response.json().catch(() => null)) as unknown;
  if (!response.ok) {
    throw new GuardHarnessActionError(
      response.status,
      isGuardHarnessActionErrorPayload(payload) ? payload : null
    );
  }
  return payload as GuardHarnessActionResult;
}

export async function fetchDiff(
  artifactId: string,
  harness: string
): Promise<GuardArtifactDiff | null> {
  if (isGuardDemoMode()) {
    return getDemoDiff(artifactId, harness);
  }
  const response = await fetchGuardApi(
    `/v1/artifacts/${encodeURIComponent(artifactId)}/diff?harness=${encodeURIComponent(harness)}`
  );
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw new Error(`Diff request failed with ${response.status}`);
  }
  return (await response.json()) as GuardArtifactDiff;
}

export function fetchGuardApi(input: RequestInfo, init?: RequestInit): Promise<Response> {
  return fetchWithGuardAuth(input, init);
}

export async function resolveRequest(input: GuardApprovalResolutionInput): Promise<void> {
  await resolveRequestWithQueueResult(input);
}

export type GuardApprovalGateTotpEnrollment = {
  manual_key: string;
  otpauth_uri: string;
  expires_at: string;
};

export type GuardApprovalGateTotpSettingsPayload = GuardSettingsPayload & {
  enrollment?: GuardApprovalGateTotpEnrollment;
};

export async function revokeApprovalGateCooldown(password: string, totpCode?: string): Promise<GuardSettingsPayload> {
  if (isGuardDemoMode()) {
    return fetchSettings();
  }
  const response = await daemonFetch(guardApiInput("/v1/approval-gate/cooldown/revoke"), withGuardAuth({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders()
    },
    body: JSON.stringify({
      approval_gate: {
        ...(password.trim().length > 0 ? { password } : {}),
        ...(totpCode !== undefined && totpCode.trim().length > 0 ? { totp_code: totpCode } : {})
      }
    })
  }));
  if (!response.ok) {
    throw new Error(await requestErrorMessage(response, `Request failed with ${response.status}`));
  }
  return (await response.json()) as GuardSettingsPayload;
}

export async function enrollApprovalGateTotp(
  currentPassword: string,
  deviceLabel: string
): Promise<GuardApprovalGateTotpSettingsPayload> {
  if (isGuardDemoMode()) {
    return {
      ...(await fetchSettings()),
      enrollment: {
        manual_key: "DEMOSECRET123456",
        otpauth_uri:
          "otpauth://totp/HOL%20Guard:local-device?secret=DEMOSECRET123456&issuer=HOL%20Guard&algorithm=SHA1&digits=6&period=30",
        expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString()
      }
    };
  }
  return readJson<GuardApprovalGateTotpSettingsPayload>("/v1/approval-gate/totp/enroll", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders()
    },
    body: JSON.stringify({
      device_label: deviceLabel,
      approval_gate: {
        password: currentPassword
      }
    })
  });
}

export async function verifyApprovalGateTotp(
  currentPassword: string,
  code: string
): Promise<GuardSettingsPayload> {
  if (isGuardDemoMode()) {
    return fetchSettings();
  }
  return readJson<GuardSettingsPayload>("/v1/approval-gate/totp/verify", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders()
    },
    body: JSON.stringify({
      approval_gate: {
        password: currentPassword
      },
      approval_totp_code: code
    })
  });
}

export async function disableApprovalGateTotp(
  currentPassword: string,
  code: string
): Promise<GuardSettingsPayload> {
  if (isGuardDemoMode()) {
    return fetchSettings();
  }
  return readJson<GuardSettingsPayload>("/v1/approval-gate/totp/disable", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders()
    },
    body: JSON.stringify({
      approval_gate: {
        ...(currentPassword.trim().length > 0 ? { password: currentPassword } : {})
      },
      approval_totp_code: code
    })
  });
}

export async function resolveRequestWithQueueResult(
  input: GuardApprovalResolutionInput,
): Promise<GuardQueueResolutionResult> {
  if (isGuardDemoMode()) {
    return {
      resolved: true,
      item: null,
      resolved_request: null,
      remaining_pending_count: 0,
      next_selectable_request_id: null,
      remaining_pending_summaries: [],
      resolved_duplicate_ids: [],
      resolution_summary: "Decision saved.",
      retry_hint: null,
      copy: null,
      codexResume: null
    };
  }
  const actionPath = input.action === "allow" ? "approve" : "block";
  const path = `/v1/requests/${encodeURIComponent(input.requestId)}/${actionPath}`;
  const init = (guardToken: string | null): RequestInit => ({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeadersForToken(guardToken)
    },
    body: JSON.stringify({
      action: input.action,
      scope: input.scope,
      workspace: input.workspace || undefined,
      reason: input.reason || undefined,
      ...(input.scope_contract_version !== undefined
        ? { scope_contract_version: input.scope_contract_version }
        : {}),
      ...(input.scope_contract_digest !== undefined
        ? { scope_contract_digest: input.scope_contract_digest }
        : {}),
      ...(input.persist_policy !== undefined ? { persist_policy: input.persist_policy } : {}),
      ...(input.mcp_grant_target !== undefined ? { mcp_grant_target: input.mcp_grant_target } : {}),
      ...(input.mcp_grant_duration !== undefined ? { mcp_grant_duration: input.mcp_grant_duration } : {}),
      ...(input.local_tool_grant_target !== undefined
        ? { local_tool_grant_target: input.local_tool_grant_target }
        : {}),
      ...(input.local_tool_grant_duration !== undefined
        ? { local_tool_grant_duration: input.local_tool_grant_duration }
        : {}),
      ...(input.approval_password !== undefined ? { approval_password: input.approval_password } : {}),
      ...(input.approval_totp_code !== undefined ? { approval_totp_code: input.approval_totp_code } : {}),
      ...(input.approval_gate_use_cooldown !== undefined ? { approval_gate_use_cooldown: input.approval_gate_use_cooldown } : {})
    })
  });
  const response = await fetchDecisionWithSession(input.requestId, path, init);
  if (!response.ok) {
    let payload: Record<string, unknown> | null = null;
    try {
      const candidate: unknown = await response.clone().json();
      payload = isRecord(candidate) ? candidate : null;
    } catch {
      payload = null;
    }
    throw new GuardRequestResolutionError(
      response.status,
      payload,
      await requestErrorMessage(response, `Request failed with ${response.status}`),
    );
  }
  const payload = (await response.json()) as QueueResolutionPayload;
  return normalizeQueueResolution(payload);
}

export type BulkAllowReadOnceResult = {
  resolved_count: number;
  failed: Array<{ request_id: string; error: string }>;
  resolution_summary: string;
};

export async function bulkAllowReadOnce(input: {
  requestIds: string[];
  approval_password?: string;
  approval_totp_code?: string;
  approval_gate_use_cooldown?: boolean;
  approval_gate_pulse?: boolean;
}): Promise<BulkAllowReadOnceResult> {
  if (isGuardDemoMode()) {
    return {
      resolved_count: input.requestIds.length,
      failed: [],
      resolution_summary: `${input.requestIds.length} read-only file reads approved once.`,
    };
  }
  const payload = await readJson<BulkAllowReadOnceResult>("/v1/requests/bulk-allow-once", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders(),
    },
    body: JSON.stringify({
      request_ids: input.requestIds,
      ...(input.approval_password !== undefined ? { approval_password: input.approval_password } : {}),
      ...(input.approval_totp_code !== undefined ? { approval_totp_code: input.approval_totp_code } : {}),
      approval_gate_use_cooldown: input.approval_gate_use_cooldown ?? false,
      ...(input.approval_gate_pulse === true ? { approval_gate_pulse: true } : {}),
    }),
  });
  return {
    resolved_count: payload.resolved_count ?? 0,
    failed: Array.isArray(payload.failed) ? payload.failed : [],
    resolution_summary: payload.resolution_summary ?? "",
  };
}

export async function clearEvidence(): Promise<void> {
  if (isGuardDemoMode()) {
    return;
  }
  await readJson<{ deleted: number }>("/v1/evidence", {
    method: "DELETE",
    headers: guardAuthHeaders()
  });
}

export async function exportDiagnostics(): Promise<Blob> {
  if (isGuardDemoMode()) {
    return new Blob([JSON.stringify({ demo: true, generated_at: new Date().toISOString() })], { type: "application/json" });
  }
  const response = await fetchWithGuardAuth("/v1/evidence/export");
  if (!response.ok) {
    throw new Error(`Export diagnostics failed with ${response.status}`);
  }
  return response.blob();
}

export async function repairApprovalCenter(): Promise<{ repaired: boolean; cleared: string[] }> {
  if (isGuardDemoMode()) {
    return { repaired: true, cleared: ["locator", "daemon_state"] };
  }
  const response = await fetchWithGuardAuth("/v1/daemon/repair", {
    method: "POST",
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) {
    throw new Error(`Repair failed with ${response.status}`);
  }
  return response.json() as Promise<{ repaired: boolean; cleared: string[] }>;
}

export type GuardProtectionRepairResult = {
  repaired: boolean;
  repair_scope: "local_integrity";
  check_ids: string[];
  message: string;
};

export class GuardProtectionRepairError extends Error {
  readonly status: number;
  readonly code: string | null;
  readonly repairScope: "local_integrity" | null;
  readonly failedCheckIds: string[];
  readonly failedHarnesses: string[];
  readonly pendingCheckIds: string[];
  readonly checkReasons: Record<string, string>;

  constructor(status: number, payload: Record<string, unknown> | null) {
    const message = payload === null ? null : stringValue(payload.message);
    super(message ?? `Protection repair failed with ${status}`);
    this.name = "GuardProtectionRepairError";
    this.status = status;
    this.code = payload === null ? null : stringValue(payload.error);
    this.repairScope = payload?.repair_scope === "local_integrity" ? "local_integrity" : null;
    this.failedCheckIds = stringArrayValue(payload?.failed_check_ids);
    this.failedHarnesses = stringArrayValue(payload?.failed_harnesses);
    this.pendingCheckIds = stringArrayValue(payload?.pending_check_ids);
    this.checkReasons = checkReasonMapValue(payload?.check_reasons);
  }
}

function stringArrayValue(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string" && item.trim().length > 0);
}

export async function repairProtectionCheck(checkId: string): Promise<GuardProtectionRepairResult> {
  if (isGuardDemoMode()) {
    return {
      repaired: true,
      repair_scope: "local_integrity",
      check_ids: [checkId],
      message: "Protection restored.",
    };
  }
  const response = await fetchWithGuardAuth("/v1/protection/repair", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ check_id: checkId }),
  });
  const payload = (await response.json().catch(() => null)) as unknown;
  if (!response.ok) {
    throw new GuardProtectionRepairError(response.status, isRecord(payload) ? payload : null);
  }
  if (
    !isRecord(payload)
    || payload.repaired !== true
    || payload.repair_scope !== "local_integrity"
    || !Array.isArray(payload.check_ids)
  ) {
    throw new Error("Guard returned an invalid protection repair result.");
  }
  return {
    repaired: true,
    repair_scope: "local_integrity",
    check_ids: payload.check_ids.filter((value): value is string => typeof value === "string"),
    message: stringValue(payload.message) ?? "Protection restored.",
  };
}

function normalizeGuardUpdateVersionCheck(raw: unknown): GuardUpdateVersionCheck {
  const value = isRecord(raw) ? raw : {};
  return {
    source: stringValue(value.source) ?? "pypi",
    status: stringValue(value.status) ?? "unavailable",
    current_version: stringValue(value.current_version),
    latest_version: stringValue(value.latest_version),
    update_available:
      typeof value.update_available === "boolean" ? value.update_available : null,
  };
}

export function normalizeGuardUpdateStatus(
  raw: unknown,
  fallbackReleaseChannel: "stable" | "alpha" | null = null,
): GuardUpdateStatus {
  const value = isRecord(raw) ? raw : {};
  const versionCheck = normalizeGuardUpdateVersionCheck(value.version_check);
  const currentVersion = stringValue(value.current_version) ?? versionCheck.current_version ?? "unknown";
  const latestVersion = stringValue(value.latest_version) ?? versionCheck.latest_version;
  return {
    current_version: currentVersion,
    latest_version: latestVersion,
    installer: stringValue(value.installer) ?? "pip",
    version_check: versionCheck,
    auto_updatable: booleanValue(value.auto_updatable),
    update_available: booleanValue(value.update_available),
    blocked_reason: stringValue(value.blocked_reason),
    recovery_reinstall_available:
      value.recovery_reinstall_available === true ? true : undefined,
    recovery_reinstall_command:
      typeof value.recovery_reinstall_command === "string"
        ? value.recovery_reinstall_command
        : undefined,
    update_in_progress:
      typeof value.update_in_progress === "boolean" ? value.update_in_progress : undefined,
    update_suppressed: value.update_suppressed === true ? true : undefined,
    retry_command: typeof value.retry_command === "string" ? value.retry_command : undefined,
    update_attempt_message:
      typeof value.update_attempt_message === "string" ? value.update_attempt_message : undefined,
    update_attempt_started_at: stringValue(value.update_attempt_started_at) ?? undefined,
    release_channel: isGuardUpdateChannel(value.release_channel)
      ? value.release_channel
      : (fallbackReleaseChannel ?? "stable"),
    update_mode: value.update_mode === "ask" || value.update_mode === "off" ? value.update_mode : "automatic",
  };
}

export async function fetchGuardUpdateStatus(): Promise<GuardUpdateStatus> {
  if (isGuardDemoMode()) {
    return normalizeGuardUpdateStatus({
      current_version: "0.0.0-demo",
      latest_version: "0.0.0-demo",
      installer: "pip",
      version_check: {
        source: "pypi",
        status: "current",
        current_version: "0.0.0-demo",
        latest_version: "0.0.0-demo",
        update_available: false,
      },
      auto_updatable: true,
      update_available: false,
      blocked_reason: null,
    });
  }
  const payload = await readJson<unknown>("/v1/update/status", { cache: "no-store" });
  const declaredChannel = isRecord(payload) && isGuardUpdateChannel(payload.release_channel)
    ? payload.release_channel
    : null;
  const status = normalizeGuardUpdateStatus(payload, readRememberedGuardUpdateChannel());
  if (declaredChannel) {
    rememberGuardUpdateChannel(declaredChannel);
  }
  return status;
}

export async function scheduleGuardUpdate(
  options?: { forcePypiReinstall?: boolean },
): Promise<GuardUpdateScheduleResult> {
  if (isGuardDemoMode()) {
    return {
      scheduled: true,
      message: "Demo mode cannot update Guard.",
    };
  }
  const body =
    options?.forcePypiReinstall === true
      ? JSON.stringify({ force_pypi_reinstall: true })
      : undefined;
  const response = await fetchWithGuardAuth("/v1/update", {
    method: "POST",
    redirect: "error",
    ...(body
      ? { headers: { "Content-Type": "application/json" }, body }
      : {}),
  });
  const payload = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  if (!response.ok) {
    const message =
      stringValue(payload.message) ??
      stringValue(payload.error) ??
      `Guard update failed with ${response.status}`;
    throw new Error(message);
  }
  return {
    scheduled: booleanValue(payload.scheduled),
    started_at: stringValue(payload.started_at) ?? undefined,
    message: stringValue(payload.message) ?? undefined,
    error: stringValue(payload.error) ?? undefined,
  };
}

export type GuardDesktopHandoffResult = {
  handoff_requested: boolean;
  latest_version: string | null;
};

/**
 * Asks the daemon to record an update request for the HOL Guard app. The
 * dashboard inside the Desktop window cannot call the app updater itself;
 * Desktop watches for the request and opens its own visible update flow,
 * which re-verifies the release before installing anything.
 */
/** A refusal or failure answered by the daemon: the request reached Guard. */
export class GuardDesktopHandoffError extends Error {
  readonly code: string | null;
  readonly status: number;

  constructor(message: string, code: string | null, status: number) {
    super(message);
    this.name = "GuardDesktopHandoffError";
    this.code = code;
    this.status = status;
  }
}

export async function requestGuardDesktopHandoff(
  offeredVersion: string | null = null,
): Promise<GuardDesktopHandoffResult> {
  if (isGuardDemoMode()) {
    return { handoff_requested: false, latest_version: null };
  }
  // Bounded: an unanswered request must release the banner into its
  // failure state instead of disabling its actions forever.
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 10_000);
  let response: Response;
  try {
    response = await fetchWithGuardAuth("/v1/update", {
      method: "POST",
      redirect: "error",
      headers: { "Content-Type": "application/json" },
      // The version the banner offered: when Guard's own re-check briefly
      // cannot confirm it, the daemon still hands it to the app, which
      // re-verifies the release before installing anything.
      body: JSON.stringify(
        offeredVersion
          ? { handoff_to_desktop: true, latest_version: offeredVersion }
          : { handoff_to_desktop: true },
      ),
      signal: controller.signal,
    });
  } finally {
    window.clearTimeout(timeout);
  }
  const payload = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  if (!response.ok) {
    const message =
      stringValue(payload.message) ??
      stringValue(payload.error) ??
      `Guard update failed with ${response.status}`;
    throw new GuardDesktopHandoffError(message, stringValue(payload.error), response.status);
  }
  return {
    handoff_requested: payload.handoff_requested === true,
    latest_version: stringValue(payload.latest_version),
  };
}

export type GuardUpdateChannelProof = {
  approval_password?: string;
  approval_totp_code?: string;
};

export type GuardUpdateMode = "automatic" | "ask" | "off";

export async function setGuardUpdateMode(
  mode: GuardUpdateMode,
  proof?: GuardUpdateChannelProof,
): Promise<GuardUpdateStatus> {
  if (isGuardDemoMode()) {
    return normalizeGuardUpdateStatus({
      ...(await fetchGuardUpdateStatus()),
      update_mode: mode,
    });
  }
  const response = await fetchWithGuardAuth("/v1/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ settings: { update_mode: mode }, ...proof }),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const value = isRecord(payload) ? payload : {};
    throw new Error(stringValue(value.message) ?? `Update preference failed with ${response.status}`);
  }
  return fetchGuardUpdateStatus();
}

export async function setGuardUpdateChannel(
  channel: "stable" | "alpha",
  proof?: GuardUpdateChannelProof,
): Promise<GuardUpdateStatus> {
  if (isGuardDemoMode()) {
    return normalizeGuardUpdateStatus({
      ...(await fetchGuardUpdateStatus()),
      release_channel: channel,
    });
  }
  const response = await fetchWithGuardAuth("/v1/update/channel", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ update_channel: channel, ...proof }),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const value = isRecord(payload) ? payload : {};
    throw new Error(stringValue(value.message) ?? `Update channel failed with ${response.status}`);
  }
  const declaredChannel = isRecord(payload) && isGuardUpdateChannel(payload.release_channel)
    ? payload.release_channel
    : channel;
  rememberGuardUpdateChannel(declaredChannel);
  return normalizeGuardUpdateStatus(payload, declaredChannel);
}

export async function setupDesktopNotifications(): Promise<GuardNotificationSetupResult> {
  if (isGuardDemoMode()) {
    return {
      platform: "Darwin",
      supported: true,
      preview_sent: true,
      settings_opened: true,
      settings_url:
        "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=fr.julienxx.oss.terminal-notifier",
      already_prompted: false,
      notifier_path: "/usr/local/bin/terminal-notifier",
      guidance:
        "macOS may open the general Notifications list. Choose terminal-notifier, enable Allow Notifications, then enable Banners or Alerts plus Sounds."
    };
  }
  return readJson<GuardNotificationSetupResult>("/v1/notifications/setup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({})
  });
}

export async function fetchResumeStatus(requestId: string): Promise<GuardCodexResumeResult | null> {
  if (isGuardDemoMode()) {
    return null;
  }
  const path = `/v1/requests/${encodeURIComponent(requestId)}/resume`;
  const response = await fetchGuardApi(path);
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw new Error(`Resume status request failed with ${response.status}`);
  }
  const payload = (await response.json()) as unknown;
  return normalizeCodexResume(payload);
}

export async function retryResume(requestId: string): Promise<GuardCodexResumeResult | null> {
  if (isGuardDemoMode()) {
    return null;
  }
  const path = `/v1/requests/${encodeURIComponent(requestId)}/resume`;
  let response: Response;
  try {
    response = await fetchDecisionWithSession(requestId, path, (guardToken) => ({
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...guardAuthHeadersForToken(guardToken)
      },
      body: JSON.stringify({})
    }));
  } catch (error) {
    if (error instanceof GuardDecisionSignInRequiredError) {
      throw new Error("Sign in to retry resuming: open this request from Guard on this device.");
    }
    throw error;
  }
  if (!response.ok) {
    throw new Error(`Resume retry failed with ${response.status}`);
  }
  const payload = (await response.json()) as unknown;
  return normalizeCodexResume(payload);
}

export type StatusPageData = {
  snapshot: GuardRuntimeSnapshot;
};

export async function loadStatusPage(): Promise<StatusPageData> {
  const snapshot = await fetchRuntimeSnapshot();
  return { snapshot };
}

export type SupplyChainPageData = {
  snapshot: GuardRuntimeSnapshot;
};

export async function loadSupplyChainPage(): Promise<SupplyChainPageData> {
  const snapshot = await fetchRuntimeSnapshot();
  return { snapshot };
}

export type AuditPageData = {
  snapshot: GuardRuntimeSnapshot;
  receipts: GuardReceipt[];
};

export async function loadAuditPage(): Promise<AuditPageData> {
  const [snapshot, receipts] = await Promise.all([
    fetchRuntimeSnapshot(),
    fetchReceipts(),
  ]);
  return { snapshot, receipts };
}

function stringValue(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

function booleanValue(value: unknown): boolean {
  return value === true;
}

function numberValue(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function normalizePackageFirewallEntitlement(value: unknown): PackageFirewallEntitlement {
  const record = isRecord(value) ? value : {};
  return {
    allowed: booleanValue(record.allowed),
    reason: stringValue(record.reason) ?? "unknown",
    tier: stringValue(record.tier) ?? "free",
    upgrade_cta: stringValue(record.upgrade_cta),
    upgrade_url: stringValue(record.upgrade_url),
  };
}

function normalizePackageFirewallReceipt(value: unknown): PackageFirewallReceipt | null {
  if (!isRecord(value)) {
    return null;
  }
  const id = stringValue(value.id);
  const operation = stringValue(value.operation);
  const status = stringValue(value.status);
  const timestamp = stringValue(value.timestamp);
  if (id === null || operation === null || status === null || timestamp === null) {
    return null;
  }
  return { id, operation, status, timestamp };
}

function normalizePackageFirewallActions(
  value: unknown,
): PackageFirewallStatusResponse["actions"] {
  if (!isRecord(value)) {
    return {};
  }
  const allowedStates = new Set([
    "available",
    "connect_required",
    "paid_required",
    "reconnect_required",
    "pending",
    "disabled",
  ]);
  const entries = Object.entries(value).filter(
    (entry): entry is [PackageFirewallActionType | PackageFirewallGlobalActionType, PackageFirewallActionState] =>
      typeof entry[1] === "string" && allowedStates.has(entry[1]),
  );
  return Object.fromEntries(entries);
}

function normalizePackageFirewallCliFallback(value: unknown): PackageFirewallCliFallback | null {
  if (!isRecord(value)) {
    return null;
  }
  const fallback: PackageFirewallCliFallback = {};
  const connect = stringValue(value.connect);
  const install = stringValue(value.install);
  const status = stringValue(value.status);
  const remove = stringValue(value.remove);
  if (connect !== null) {
    fallback.connect = connect;
  }
  if (install !== null) {
    fallback.install = install;
  }
  if (status !== null) {
    fallback.status = status;
  }
  if (remove !== null) {
    fallback.remove = remove;
  }
  return Object.keys(fallback).length > 0 ? fallback : null;
}

function normalizePackageFirewallConnectFlow(
  value: unknown,
): PackageFirewallStatusResponse["connect_flow"] {
  if (!isRecord(value)) {
    return null;
  }
  const state = value.state;
  if (state !== "idle" && state !== "starting" && state !== "running" && state !== "failed") {
    return null;
  }
  const title = stringValue(value.title);
  const detail = stringValue(value.detail);
  const actionLabel = stringValue(value.action_label);
  const connectUrl = stringValue(value.connect_url);
  if (title === null || detail === null || actionLabel === null || connectUrl === null) {
    return null;
  }
  return {
    state,
    title,
    detail,
    action_label: actionLabel,
    connect_url: connectUrl,
    authorize_url: isStringOrNull(value.authorize_url) ? value.authorize_url : null,
    browser_opened: value.browser_opened === true ? true : value.browser_opened === false ? false : null,
    request_id: isStringOrNull(value.request_id) ? value.request_id : null,
    poll_after_ms: numberValue(value.poll_after_ms),
  };
}

function readPackageShimField(
  status: Record<string, unknown>,
  snakeKey: string,
  camelKey: string,
): unknown {
  if (status[snakeKey] !== undefined) {
    return status[snakeKey];
  }
  return status[camelKey];
}

function readPackageShimStringArray(
  status: Record<string, unknown>,
  snakeKey: string,
  camelKey: string,
): string[] {
  return normalizeStringArray(readPackageShimField(status, snakeKey, camelKey));
}

function buildPackageShimPathSummary(detail: Record<string, unknown> | null): string | null {
  if (detail === null) {
    return null;
  }
  const shimPath = stringValue(detail.shim_path);
  const realBinaryPath = stringValue(detail.real_binary_path);
  const pathActive = booleanValue(detail.path_active);
  if (shimPath !== null && realBinaryPath !== null) {
    return pathActive
      ? `${shimPath} precedes ${realBinaryPath}`
      : `${realBinaryPath} precedes ${shimPath}`;
  }
  if (shimPath !== null) {
    return shimPath;
  }
  return stringValue(detail.path_state);
}

function readLastInterceptProofAtByManager(status: Record<string, unknown>): Record<string, string> {
  const merged: Record<string, string> = {};
  const sources = [
    readPackageShimField(status, "last_intercept_proof_at", "lastInterceptProofAt"),
    readPackageShimField(status, "last_test_at", "lastTestAt"),
  ];
  for (const source of sources) {
    if (!isRecord(source)) {
      continue;
    }
    for (const [manager, timestamp] of Object.entries(source)) {
      const normalized = stringValue(timestamp);
      if (normalized !== null) {
        merged[manager] = normalized;
      }
    }
  }
  return merged;
}

function normalizePackageShimEntry(
  manager: string,
  detail: Record<string, unknown> | null,
  pathStatus: PackageManagerProtection["path_status"],
  coverage: {
    detected: boolean;
    pathBroken: boolean;
    tested: boolean;
    lastInterceptProofAt: string | null;
  },
): PackageShimEntry {
  const integrity = stringValue(detail?.integrity) ?? "uninstalled";
  const installed = detail !== null && integrity !== "missing";
  const active = booleanValue(detail?.path_active);
  const pathBroken =
    pathStatus !== "restart_required" &&
    (coverage.pathBroken || detail?.path_broken === true);
  let activation_state: PackageShimEntry["activation_state"];
  if (!installed) {
    activation_state = "uninstalled";
  } else if (integrity === "tampered") {
    activation_state = "repair_required";
  } else if (active) {
    activation_state = "protected";
  } else if (pathStatus === "restart_required") {
    activation_state = "restart_required";
  } else {
    activation_state = "repair_required";
  }
  return {
    active,
    activation_state,
    detected: coverage.detected,
    installed,
    integrity,
    last_intercept_proof_at: coverage.lastInterceptProofAt,
    manager,
    path_broken: pathBroken,
    path_index: numberValue(detail?.path_index),
    path_summary: buildPackageShimPathSummary(detail),
    real_binary_found: booleanValue(detail?.real_binary_found),
    real_binary_path: stringValue(detail?.real_binary_path),
    real_binary_path_index: numberValue(detail?.real_binary_path_index),
    shim_path: stringValue(detail?.shim_path),
    tested: coverage.tested,
  };
}

function normalizePackageShimEntries(
  value: unknown,
  supportedManagers: string[],
  pathStatus: PackageManagerProtection["path_status"],
): PackageShimEntry[] {
  const status = isRecord(value) ? value : {};
  const managerDetailsValue = readPackageShimField(status, "manager_details", "managerDetails");
  const detailRows = Array.isArray(managerDetailsValue) ? managerDetailsValue.filter(isRecord) : [];
  const detailByManager = new Map<string, Record<string, unknown>>();
  for (const detail of detailRows) {
    const manager = stringValue(detail.manager);
    if (manager !== null) {
      detailByManager.set(manager, detail);
    }
  }
  const detectedManagers = readPackageShimStringArray(status, "detected_managers", "detectedManagers");
  const installedManagers = readPackageShimStringArray(status, "installed_managers", "installedManagers");
  const testedManagers = readPackageShimStringArray(status, "tested_managers", "testedManagers");
  const pathBrokenManagers = new Set([
    ...readPackageShimStringArray(status, "path_broken_managers", "pathBrokenManagers"),
  ]);
  const bypassesValue = readPackageShimField(status, "bypasses", "bypasses");
  if (Array.isArray(bypassesValue)) {
    for (const entry of bypassesValue) {
      if (!isRecord(entry)) {
        continue;
      }
      const manager = stringValue(entry.manager);
      if (manager !== null) {
        pathBrokenManagers.add(manager);
      }
    }
  }
  const lastInterceptProofAtByManager = readLastInterceptProofAtByManager(status);
  const detectedSet = new Set(detectedManagers);
  const installedSet = new Set(installedManagers);
  const testedSet = new Set(testedManagers);
  const managers = new Set([
    ...detectedManagers,
    ...installedManagers,
    ...testedManagers,
    ...detailByManager.keys(),
  ]);
  return Array.from(managers)
    .filter((manager) => detectedSet.has(manager) || installedSet.has(manager) || testedSet.has(manager))
    .sort()
    .map((manager) =>
      normalizePackageShimEntry(manager, detailByManager.get(manager) ?? null, pathStatus, {
        detected: detectedSet.has(manager),
        pathBroken: pathBrokenManagers.has(manager),
        tested: testedSet.has(manager),
        lastInterceptProofAt: lastInterceptProofAtByManager[manager] ?? null,
      }),
    );
}

function actionResultSummary(operation: string, detail: Record<string, unknown>): string {
  const countKeys = ["installed_now_count", "repaired_count"];
  for (const key of countKeys) {
    const count = numberValue(detail[key]);
    if (count !== null) {
      return `${operation} completed for ${count} manager${count === 1 ? "" : "s"}.`;
    }
  }
  const tested = normalizeStringArray(detail.tested_managers);
  if (tested.length > 0) {
    return `Test completed for ${tested.join(", ")}.`;
  }
  return `${operation} completed.`;
}

export function normalizePackageFirewallStatus(value: unknown): PackageFirewallStatusResponse {
  const record = isRecord(value) ? value : {};
  const supportedManagers = normalizeStringArray(record.supported_managers);
  const shimStatus = isRecord(record.package_shims) ? record.package_shims : {};
  const installedManagers = readPackageShimStringArray(shimStatus, "installed_managers", "installedManagers");
  const activeManagers = readPackageShimStringArray(shimStatus, "active_managers", "activeManagers");
  const missingManagers = readPackageShimStringArray(shimStatus, "missing_managers", "missingManagers");
  const detectedManagers = readPackageShimStringArray(shimStatus, "detected_managers", "detectedManagers");
  const pathStatusValue = readPackageShimField(shimStatus, "path_status", "pathStatus");
  const rawPathStatus =
    pathStatusValue === "in_path"
      ? "in_path"
      : pathStatusValue === "restart_required"
      ? "restart_required"
      : "missing_from_path";
  const processPathStatusValue = readPackageShimField(
    shimStatus,
    "process_path_status",
    "processPathStatus",
  );
  const processPathStatus = normalizeProcessPathStatus(processPathStatusValue);
  const packageShims = normalizePackageShimEntries(record.package_shims, supportedManagers, rawPathStatus);
  const protectedManagers = packageShims
    .filter((shim) => shim.activation_state === "protected")
    .map((shim) => shim.manager);
  const protectedSet = new Set(protectedManagers);
  const lastAuditProofAt =
    stringValue(readPackageShimField(shimStatus, "last_audit_proof_at", "lastAuditProofAt")) ?? null;
  const auditWorkspaceDir = stringValue(record.audit_workspace_dir) ?? null;
  const shellProfilePath = readPackageShimField(shimStatus, "shell_profile_path", "shellProfilePath");
  const protection: PackageManagerProtection = {
    path_status: rawPathStatus,
    path_contains_shim_dir:
      readPackageShimField(shimStatus, "path_contains_shim_dir", "pathContainsShimDir") === true,
    restart_shell_required:
      readPackageShimField(shimStatus, "restart_shell_required", "restartShellRequired") === true,
    process_path_status: processPathStatus,
    process_restart_required:
      readPackageShimField(shimStatus, "process_restart_required", "processRestartRequired") === true,
    shell_profile_configured:
      readPackageShimField(shimStatus, "shell_profile_configured", "shellProfileConfigured") === true,
    shell_profile_path: isStringOrNull(shellProfilePath) ? (shellProfilePath as string | null) : null,
    shim_dir: stringValue(readPackageShimField(shimStatus, "shim_dir", "shimDir")) ?? "",
    supported_managers: supportedManagers,
    detected_managers: detectedManagers,
    installed_managers: installedManagers,
    active_managers: activeManagers,
    missing_shims: missingManagers,
    protected_managers: protectedManagers,
    unprotected_managers: detectedManagers.filter((manager) => !protectedSet.has(manager)),
  };
  return {
    actions: normalizePackageFirewallActions(record.actions),
    audit_workspace_dir: auditWorkspaceDir,
    cli_fallback: normalizePackageFirewallCliFallback(record.cli_fallback),
    connect_flow: normalizePackageFirewallConnectFlow(record.connect_flow),
    detected_managers: detectedManagers,
    entitlement: normalizePackageFirewallEntitlement(record.entitlement),
    last_audit_proof_at: lastAuditProofAt,
    operation: stringValue(record.operation) ?? "status",
    package_shims: packageShims,
    protection,
    status: stringValue(record.status) ?? "unknown",
    supported_managers: supportedManagers,
  };
}

function normalizePackageFirewallAction(value: unknown): PackageFirewallActionResponse {
  const record = isRecord(value) ? value : {};
  const result = isRecord(record.result) ? record.result : {};
  const operation = stringValue(record.operation) ?? "unknown";
  return {
    entitlement: normalizePackageFirewallEntitlement(record.entitlement),
    operation,
    receipt: normalizePackageFirewallReceipt(record.receipt),
    result: typeof record.result === "string" ? record.result : actionResultSummary(operation, result),
    result_detail: result,
    status: stringValue(record.status) ?? "unknown",
  };
}

export async function fetchPackageFirewallStatus(): Promise<PackageFirewallStatusResponse> {
  const status = await withLocalProtectionDeadline(
    (signal) => readJson<unknown>("/v1/supply-chain/package-shims", { signal }),
    15_000,
    "Guard did not respond to the package status check. Check that Guard is running, then retry.",
  );
  return normalizePackageFirewallStatus(status);
}

export async function startPackageFirewallConnect(): Promise<PackageFirewallStatusResponse["connect_flow"]> {
  return normalizePackageFirewallConnectFlow(
    await readJson<unknown>("/v1/supply-chain/package-shims/connect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  );
}

export async function fetchSupplyChainBundle(): Promise<SupplyChainBundle | null> {
  const wrapper = await readJson<unknown>("/v1/supply-chain/bundle");
  if (!wrapper || typeof wrapper !== "object") {
    return null;
  }
  const bundle = (wrapper as Record<string, unknown>).bundle;
  if (bundle === null || bundle === undefined) {
    return null;
  }
  return bundle as SupplyChainBundle;
}

export async function runPackageFirewallAction(
  action: PackageFirewallActionType,
  manager: string | null,
  credentials?: { approval_password?: string; approval_totp_code?: string },
): Promise<PackageFirewallActionResponse> {
  const payload = {
    ...(manager !== null ? { managers: [manager] } : {}),
    ...(credentials?.approval_password !== undefined
      ? { approval_password: credentials.approval_password }
      : {}),
    ...(credentials?.approval_totp_code !== undefined
      ? { approval_totp_code: credentials.approval_totp_code }
      : {}),
  };
  const { response, payload: payloadBody } = await fetchLocalProtectionJson(
    `/v1/supply-chain/package-shims/${action}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...guardAuthHeaders(),
      },
      body: JSON.stringify(payload),
    },
    45_000,
    "Guard is still checking this package tool. Refresh status before retrying the action.",
  );
  if (!response.ok) {
    throw new GuardHarnessActionError(
      response.status,
      isGuardHarnessActionErrorPayload(payloadBody) ? payloadBody : null,
    );
  }
  return normalizePackageFirewallAction(payloadBody);
}

export async function activatePackageFirewallRuntime(): Promise<void> {
  const { response, payload: payloadBody } = await fetchLocalProtectionJson(
    "/v1/supply-chain/package-shims/activate",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...guardAuthHeaders(),
      },
      body: JSON.stringify({}),
    },
    45_000,
    "Guard is still activating package protection. Refresh status before retrying.",
  );
  if (response.ok) {
    return;
  }
  if (isRecord(payloadBody) && typeof payloadBody.message === "string" && payloadBody.message.trim()) {
    throw new Error(payloadBody.message);
  }
  throw new Error("Unable to activate package protection.");
}

export type AuditRemediationAction = "package_shim_path";

export type AuditRemediationInput = {
  action: AuditRemediationAction;
  manager: string;
  approval_password?: string;
  approval_totp_code?: string;
};

export async function runAuditRemediation(input: AuditRemediationInput): Promise<PackageFirewallActionResponse> {
  if (isGuardDemoMode()) {
    return {
      entitlement: { allowed: true, reason: "demo", tier: "demo", upgrade_cta: null, upgrade_url: null },
      operation: input.action,
      receipt: null,
      result: `${input.action} completed for ${input.manager}.`,
      result_detail: { manager: input.manager, demo: true },
      status: "completed",
    };
  }
  const { response, payload } = await fetchLocalProtectionJson(
    `/v1/audit/remediations/${input.action}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...guardAuthHeaders(),
      },
      body: JSON.stringify({
        manager: input.manager,
        ...(input.approval_password !== undefined ? { approval_password: input.approval_password } : {}),
        ...(input.approval_totp_code !== undefined ? { approval_totp_code: input.approval_totp_code } : {}),
      }),
    },
    45_000,
    "Guard is still repairing this package tool. Refresh status before retrying.",
  );
  if (!response.ok) {
    throw new GuardHarnessActionError(
      response.status,
      isGuardHarnessActionErrorPayload(payload) ? payload : null,
    );
  }
  return normalizePackageFirewallAction(payload);
}

export async function chooseSupplyChainAuditFolder(): Promise<{
  workspaceDir: string | null;
  cancelled: boolean;
}> {
  const response = await fetchGuardApi("/v1/supply-chain/choose-folder", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders(),
    },
    body: "{}",
  });
  const payloadBody = (await response.json().catch(() => null)) as unknown;
  if (!response.ok) {
    throw new GuardHarnessActionError(
      response.status,
      isGuardHarnessActionErrorPayload(payloadBody) ? payloadBody : null,
    );
  }
  const record = payloadBody !== null && typeof payloadBody === "object" ? payloadBody as Record<string, unknown> : {};
  const workspaceDir = typeof record.workspace_dir === "string" && record.workspace_dir.trim()
    ? record.workspace_dir.trim()
    : null;
  return {
    workspaceDir,
    cancelled: record.cancelled === true || workspaceDir === null,
  };
}

export async function runPackageAudit(input?: {
  workspaceDir?: string | null;
}): Promise<PackageFirewallActionResponse> {
  const workspaceDir = input?.workspaceDir?.trim() ?? null;
  const body: Record<string, string> = {};
  if (workspaceDir) {
    body.workspace_dir = workspaceDir;
  }
  const response = await fetchGuardApi("/v1/supply-chain/audit", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...guardAuthHeaders(),
    },
    body: JSON.stringify(body),
  });
  const payloadBody = (await response.json().catch(() => null)) as unknown;
  if (!response.ok) {
    throw new GuardHarnessActionError(
      response.status,
      isGuardHarnessActionErrorPayload(payloadBody) ? payloadBody : null,
    );
  }
  return normalizePackageFirewallAction(payloadBody);
}

/** How long the dashboard waits for a supply-chain sync before it stops waiting and rechecks status. */
export const SUPPLY_CHAIN_SYNC_TIMEOUT_MS = 45_000;

export async function runPackageSync(credentials?: {
  approval_password?: string;
  approval_totp_code?: string;
}): Promise<PackageFirewallActionResponse> {
  const { response, payload: payloadBody } = await fetchLocalProtectionJson(
    "/v1/supply-chain/sync",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...guardAuthHeaders(),
      },
      body: JSON.stringify({
        ...(credentials?.approval_password !== undefined
          ? { approval_password: credentials.approval_password }
          : {}),
        ...(credentials?.approval_totp_code !== undefined
          ? { approval_totp_code: credentials.approval_totp_code }
          : {}),
      }),
    },
    SUPPLY_CHAIN_SYNC_TIMEOUT_MS,
    "Guard Cloud did not answer the intel sync in time. Guard rechecked the feed status; try syncing again if it is still out of date.",
  );
  if (!response.ok) {
    throw new GuardHarnessActionError(
      response.status,
      isGuardHarnessActionErrorPayload(payloadBody) ? payloadBody : null,
    );
  }
  return normalizePackageFirewallAction(payloadBody);
}

export async function repairSupplyChainProtection(credentials?: {
  approval_password?: string;
  approval_totp_code?: string;
}): Promise<SupplyChainRepairResult> {
  if (isGuardDemoMode()) {
    return {
      repaired: true,
      completed_steps: ["package_shims", "runtime_activation", "intelligence_sync"],
      failed_steps: [],
      remaining_steps: [],
      message: "Supply-chain protection restored and refreshed.",
    };
  }
  const { response, payload: payloadBody } = await fetchLocalProtectionJson(
    "/v1/supply-chain/repair",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...guardAuthHeaders(),
      },
      body: JSON.stringify({
        ...(credentials?.approval_password !== undefined
          ? { approval_password: credentials.approval_password }
          : {}),
        ...(credentials?.approval_totp_code !== undefined
          ? { approval_totp_code: credentials.approval_totp_code }
          : {}),
      }),
    },
    45_000,
    "Guard is still restoring package protection. Refresh status before retrying repair.",
  );
  if (!response.ok) {
    throw new GuardHarnessActionError(
      response.status,
      isGuardHarnessActionErrorPayload(payloadBody) ? payloadBody : null,
    );
  }
  if (!isRecord(payloadBody) || !isRecord(payloadBody.result)) {
    throw new Error("Guard returned an invalid supply-chain repair result.");
  }
  const result = payloadBody.result;
  return normalizeSupplyChainRepairResult(result);
}

export type EvidencePageData = {
  receipts: GuardReceipt[];
};

export async function loadEvidencePage(): Promise<EvidencePageData> {
  const receipts = await fetchReceipts();
  return { receipts };
}

export type PolicyPageData = {
  snapshot: GuardRuntimeSnapshot;
  policies: GuardPolicyDecision[];
};

export async function loadPolicyPage(): Promise<PolicyPageData> {
  const [snapshot, policies] = await Promise.all([
    fetchRuntimeSnapshot(),
    fetchPolicies(),
  ]);
  return { snapshot, policies };
}

export type FeedPageData = {
  snapshot: GuardRuntimeSnapshot;
};

export async function loadFeedPage(): Promise<FeedPageData> {
  const snapshot = await fetchRuntimeSnapshot();
  return { snapshot };
}

// ── MCP policy creation requests (VPC045–047/056) ──────────────────────────
// Dashboard surface for staged MCP policy creation. Loads sanitized detail
// from GET /v1/mcp-policy/requests/<id> and resolves via
// POST /v1/mcp-policy/requests/<id>/decision. The daemon never returns the
// canonical policy YAML, plan JSON, or approval credentials; we only ever
// render the sanitized summary the daemon provides.

export type McpPolicyWritePlan = {
  additions: readonly string[];
  replacements: readonly string[];
  removals: readonly string[];
};

export type McpPolicySemanticDiff = {
  additionCount: number;
  replacementCount: number;
  removalCount: number;
};

export type McpPolicyApplyResult = {
  inserted: number;
  replaced: number;
};

export type McpPolicyRequestStatus =
  | "pending"
  | "applied"
  | "declined"
  | "expired"
  | "failed";

export type McpPolicyRequest = {
  requestId: string;
  status: McpPolicyRequestStatus;
  documentId: string;
  candidateDigest: string;
  expectedCurrentDigest: string | null;
  expectedPolicyGeneration: number | null;
  mode: "merge" | "replace";
  createdAt: string;
  expiresAt: string;
  resolvedAt: string | null;
  failureCode: string | null;
  isTerminal: boolean;
  isExpired: boolean;
  result: McpPolicyApplyResult;
  writePlan: McpPolicyWritePlan;
  semanticDiff: McpPolicySemanticDiff;
  activeEnforcementWarning: boolean;
};

export type McpPolicyDecisionResult = {
  resolved: boolean;
  requestId: string;
  status: McpPolicyRequestStatus;
  resolvedAt: string | null;
  failureCode?: string | null;
  message?: string;
};

const MCP_POLICY_TERMINAL_STATUSES: Record<McpPolicyRequestStatus, true> = {
  applied: true,
  declined: true,
  expired: true,
  failed: true,
  pending: false,
};

function normalizeMcpPolicyStatus(value: unknown): McpPolicyRequestStatus {
  if (typeof value === "string" && value in MCP_POLICY_TERMINAL_STATUSES) {
    return value as McpPolicyRequestStatus;
  }
  return "pending";
}

function normalizeMcpPolicyApplyResult(value: unknown): McpPolicyApplyResult {
  const record = isRecord(value) ? value : {};
  const inserted = record["inserted"];
  const replaced = record["replaced"];
  return {
    inserted:
      typeof inserted === "number" && Number.isFinite(inserted) ? inserted : 0,
    replaced:
      typeof replaced === "number" && Number.isFinite(replaced) ? replaced : 0,
  };
}

function asStringList(value: unknown): readonly string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

function normalizeMcpPolicyWritePlan(value: unknown): McpPolicyWritePlan {
  const record = isRecord(value) ? value : {};
  return {
    additions: asStringList(record["additions"]),
    replacements: asStringList(record["replacements"]),
    removals: asStringList(record["removals"]),
  };
}

function normalizeMcpPolicySemanticDiff(value: unknown): McpPolicySemanticDiff {
  const record = isRecord(value) ? value : {};
  const additionCount = record["additionCount"];
  const replacementCount = record["replacementCount"];
  const removalCount = record["removalCount"];
  return {
    additionCount:
      typeof additionCount === "number" && Number.isFinite(additionCount) ? additionCount : 0,
    replacementCount:
      typeof replacementCount === "number" && Number.isFinite(replacementCount)
        ? replacementCount
        : 0,
    removalCount:
      typeof removalCount === "number" && Number.isFinite(removalCount) ? removalCount : 0,
  };
}

// Defensively normalize an opaque daemon payload into the dashboard view
// model. Never trusts unknown keys; only the explicitly-sanitized fields
// surface. The canonical YAML / plan JSON never arrive here.
function normalizeMcpPolicyRequest(raw: unknown): McpPolicyRequest {
  const record = isRecord(raw) ? raw : {};
  const expectedPolicyGeneration = record["expectedPolicyGeneration"];
  return {
    requestId: typeof record["requestId"] === "string" ? record["requestId"] : "",
    status: normalizeMcpPolicyStatus(record["status"]),
    documentId: typeof record["documentId"] === "string" ? record["documentId"] : "",
    candidateDigest: typeof record["candidateDigest"] === "string" ? record["candidateDigest"] : "",
    expectedCurrentDigest:
      typeof record["expectedCurrentDigest"] === "string" ? record["expectedCurrentDigest"] : null,
    expectedPolicyGeneration:
      typeof expectedPolicyGeneration === "number" && Number.isFinite(expectedPolicyGeneration)
        ? expectedPolicyGeneration
        : null,
    mode: record["mode"] === "replace" ? "replace" : "merge",
    createdAt: typeof record["createdAt"] === "string" ? record["createdAt"] : "",
    expiresAt: typeof record["expiresAt"] === "string" ? record["expiresAt"] : "",
    resolvedAt: typeof record["resolvedAt"] === "string" ? record["resolvedAt"] : null,
    failureCode: typeof record["failureCode"] === "string" ? record["failureCode"] : null,
    isTerminal: record["isTerminal"] === true,
    isExpired: record["isExpired"] === true,
    result: normalizeMcpPolicyApplyResult(record["result"]),
    writePlan: normalizeMcpPolicyWritePlan(record["writePlan"]),
    semanticDiff: normalizeMcpPolicySemanticDiff(record["semanticDiff"]),
    activeEnforcementWarning: record["activeEnforcementWarning"] === true,
  };
}

/**
 * GET /v1/mcp-policy/requests/<id>
 *
 * Loads the sanitized MCP policy request detail. The daemon never returns
 * the canonical policy YAML or the full plan JSON — only the summary this
 * surface renders. Returns null when the request does not exist (404) so
 * callers can distinguish "not an MCP request" from a real fetch failure.
 */
export async function fetchMcpPolicyRequest(requestId: string): Promise<McpPolicyRequest | null> {
  const response = await fetchGuardApi(`/v1/mcp-policy/requests/${encodeURIComponent(requestId)}`, {
    method: "GET",
  });
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw new Error(await requestErrorMessage(response, `Request failed with ${response.status}`));
  }
  const payload = (await response.json().catch(() => null)) as unknown;
  return normalizeMcpPolicyRequest(payload);
}

/**
 * POST /v1/mcp-policy/requests/<id>/decision
 *
 * Resolves an MCP policy creation request with `action: "approve" | "decline"`.
 * Authenticated via the existing dashboard session header (withGuardAuth) and
 * idempotent: re-submitting on a terminal request returns the current
 * resolved state with `resolved: true` rather than an error.
 */
export async function resolveMcpPolicyRequest(input: {
  requestId: string;
  action: "approve" | "decline";
  approval_password?: string;
  approval_totp_code?: string;
}): Promise<McpPolicyDecisionResult> {
  const response = await fetchDecisionWithSession(
    input.requestId,
    `/v1/mcp-policy/requests/${encodeURIComponent(input.requestId)}/decision`,
    () => ({
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: input.action,
        ...(input.approval_password ? { approval_password: input.approval_password } : {}),
        ...(input.approval_totp_code ? { approval_totp_code: input.approval_totp_code } : {}),
      }),
    }),
  );
  const payloadBody = (await response.json().catch(() => null)) as unknown;
  if (!response.ok) {
    throw new GuardHarnessActionError(
      response.status,
      isGuardHarnessActionErrorPayload(payloadBody) ? payloadBody : null,
    );
  }
  const record = isRecord(payloadBody) ? payloadBody : {};
  return {
    resolved: record["resolved"] === true,
    requestId: typeof record["requestId"] === "string" ? record["requestId"] : "",
    status: normalizeMcpPolicyStatus(record["status"]),
    resolvedAt: typeof record["resolvedAt"] === "string" ? record["resolvedAt"] : null,
    failureCode: typeof record["failureCode"] === "string" ? record["failureCode"] : null,
    message: typeof record["message"] === "string" ? record["message"] : undefined,
  };
}

export {
  derivePackageWorkbenchFromReceipts,
  filterPackageWorkbenchFindings,
  normalizeSupplyChainAuditSnapshot,
  packageWorkbenchEcosystems,
  sortPackageWorkbenchFindings,
} from "./supply-chain-audit-normalize";

export type GuardPulseEnrollment = {
  status: "pending";
  request_id: string;
  match_code: string;
  yid_hint: string;
  decide_by: string;
};

/** Step 1 of Pulse setup: check the approval password (and authenticator code) only. */
export async function authorizeApprovalGatePulseSetup(payload: {
  approval_password: string;
  approval_totp_code?: string;
}): Promise<{ status: "authorized"; expires_at: string }> {
  return readJson("/v1/approval-gate/pulse/enroll", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...payload, step: "authorize" }),
  });
}

/**
 * Send the enrollment request to the YID app. After step 1, the same session
 * needs only the agent key for 15 minutes.
 */
export async function beginApprovalGatePulseEnrollment(payload: {
  pulse_agent_key: string;
  min_tier: PulseMinTier;
}): Promise<GuardSettingsPayload & { pulse_enrollment: GuardPulseEnrollment }> {
  const response = await fetchWithGuardAuth("/v1/approval-gate/pulse/enroll", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(pulseEnrollmentBody(payload.pulse_agent_key, payload.min_tier)),
  });
  if (!response.ok) {
    let code: unknown = null;
    try {
      const refused: unknown = await response.clone().json();
      code = isRecord(refused) ? refused["error"] : null;
    } catch {
      code = null;
    }
    throw new Error(
      pulseSetupRefusalMessage(code, payload.min_tier)
        ?? (await requestErrorMessage(response, `Request failed with ${response.status}`)),
    );
  }
  return (await response.json()) as GuardSettingsPayload & { pulse_enrollment: GuardPulseEnrollment };
}

/** One bounded poll of a Pulse request. */
export async function pollApprovalGatePulse(requestId: string): Promise<{ status: "pending" | "approved" | "rejected" | "expired" }> {
  return readJson("/v1/approval-gate/pulse/poll", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ request_id: requestId }),
  });
}

/** Finish Pulse setup. The response carries the one-time recovery code. */
export async function confirmApprovalGatePulseEnrollment(payload: {
  request_id: string;
  cooldown_seconds: 0 | 900 | 3600;
}): Promise<GuardPulseConfirmation> {
  return readJson("/v1/approval-gate/pulse/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

/**
 * Return to the approval password. The Pulse layer asks the YID app first;
 * aborting `signal` stops waiting for it.
 */
export async function disableApprovalGatePulse(signal?: AbortSignal): Promise<GuardPulseSettingsPayload> {
  return readJson("/v1/approval-gate/pulse/disable", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
    signal,
  });
}

/**
 * Show or hide the agent's command in the YID app. It is a settings save, so
 * the Pulse layer asks the YID app first and the approval covers exactly this
 * change; aborting `signal` stops waiting for it.
 */
export async function setApprovalGatePulseShowCommand(
  show: boolean,
  signal?: AbortSignal,
): Promise<GuardSettingsPayload> {
  return readJson("/v1/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...guardAuthHeaders() },
    body: JSON.stringify(pulseShowCommandBody(show)),
    signal,
  });
}

/** Lost the YID app: the approval password and the one-time recovery code turn Pulse off. */
export async function recoverApprovalGatePulse(payload: {
  approval_password: string;
  pulse_recovery_code: string;
}): Promise<GuardPulseSettingsPayload> {
  return readJson("/v1/approval-gate/pulse/recover", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}
