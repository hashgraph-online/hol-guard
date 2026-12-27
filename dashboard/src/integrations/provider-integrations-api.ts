import { fetchProviderIntegrationApi } from "../guard-api";

/** Mirrors `ProviderConnectionStateV1`. */
export type ProviderState = "not_connected" | "connected" | "key_invalid" | "disabled";
export type ProviderEffect = "observe" | "tighten" | "enforce";

export type ProviderSummary = {
  id: string;
  name: string;
  summary: string;
  verified: boolean;
  /** The loopback test provider a live test run serves. Never a real integration. */
  fixture: boolean;
  state: ProviderState;
  capabilities: string[];
};

export type ProviderCapabilitySetting = {
  capability: string;
  effect: ProviderEffect;
  requireFreshCheck: boolean;
};

/** Mirrors `ProviderDetailV1`, minus fields this page does not show. Holds no secret material. */
export type ProviderDetail = {
  summary: ProviderSummary;
  publisherName: string;
  publisherUrl: string | null;
  surfaces: string[];
  hosts: string[];
  privacyUrl: string;
  termsUrl: string;
  obtainUrl: string | null;
  shares: string[];
  enabledOptInFacts: string[];
  settings: ProviderCapabilitySetting[];
  lastVerifiedAtMs: number | null;
  noise: ProviderNoise;
  /** The checks that only record findings now, set beside Guard's own decisions (BPN-T100). */
  comparisons: ProviderComparison[];
  /** Reason codes the person stopped being asked about (BP-T177), sorted. Each can be undone. */
  quietedReasons: string[];
};

/** Mirrors `ProviderNoiseV1`: what the provider did to decisions over the counted window. */
export type ProviderNoise = {
  windowDays: number;
  reviews: number;
  allowedThrough: number;
  blocks: number;
  wouldHaveReviewed: number;
  quietedReasonCodes: Array<{ code: string; count: number }>;
};

/** Mirrors `ProviderComparisonV1`: one count per site or script checked. */
export type ProviderComparison = {
  capability: string;
  compared: number;
  agreed: number;
  providerOnly: number;
  guardOnly: number;
  needed: number;
};

export class ProviderIntegrationApiError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, status: number) {
    super(code);
    this.name = "ProviderIntegrationApiError";
    this.code = code;
    this.status = status;
  }
}

const STATES: readonly ProviderState[] = ["not_connected", "connected", "key_invalid", "disabled"];
const EFFECTS: readonly ProviderEffect[] = ["observe", "tighten", "enforce"];
const PROVIDER_ID = /^provider\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
/** Mirrors `provider_reason_code_is_valid`. */
const REASON_CODE = /^[a-z][a-z0-9_]{0,63}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function strings(value: unknown): string[] {
  if (!Array.isArray(value)) throw new Error("Invalid provider list field");
  return value.map((item) => {
    if (typeof item !== "string") throw new Error("Invalid provider list item");
    return item;
  });
}

function text(value: unknown): string {
  if (typeof value !== "string") throw new Error("Invalid provider text field");
  return value;
}

function optionalText(value: unknown): string | null {
  return value === null || value === undefined ? null : text(value);
}

/** Only `https:` links leave the dashboard; anything else is dropped rather than rendered. */
export function safeHttpsUrl(value: string | null): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password ? url.toString() : null;
  } catch {
    return null;
  }
}

export function isProviderId(value: string): boolean {
  return PROVIDER_ID.test(value);
}

export function isReasonCode(value: string): boolean {
  return REASON_CODE.test(value);
}

export function normalizeProviderSummary(value: unknown): ProviderSummary {
  if (!isRecord(value)) throw new Error("Invalid provider summary");
  const id = text(value.id);
  if (!isProviderId(id)) throw new Error("Invalid provider id");
  const state = text(value.state) as ProviderState;
  if (!STATES.includes(state)) throw new Error("Invalid provider state");
  if (typeof value.verified !== "boolean") throw new Error("Invalid provider verification");
  if (value.fixture !== undefined && typeof value.fixture !== "boolean") {
    throw new Error("Invalid provider fixture mark");
  }
  return {
    id,
    name: text(value.name),
    summary: text(value.summary),
    verified: value.verified,
    fixture: value.fixture === true,
    state,
    capabilities: strings(value.capabilities),
  };
}

export function normalizeProviderList(value: unknown): ProviderSummary[] {
  if (!isRecord(value) || !Array.isArray(value.providers)) throw new Error("Invalid provider list");
  return value.providers.map(normalizeProviderSummary);
}

function normalizeSetting(value: unknown): ProviderCapabilitySetting {
  if (!isRecord(value)) throw new Error("Invalid provider setting");
  const effect = text(value.effect) as ProviderEffect;
  if (!EFFECTS.includes(effect)) throw new Error("Invalid provider effect");
  if (typeof value.require_fresh_check !== "boolean") throw new Error("Invalid fresh-check setting");
  return { capability: text(value.capability), effect, requireFreshCheck: value.require_fresh_check };
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

/** An answer from a Guard without the noise record reads as an empty week. */
export function normalizeProviderNoise(value: unknown): ProviderNoise {
  const noise = isRecord(value) ? value : {};
  const codes = isRecord(noise.quieted_reason_codes) ? noise.quieted_reason_codes : {};
  return {
    windowDays: count(noise.window_days) || 7,
    reviews: count(noise.reviews),
    allowedThrough: count(noise.allowed_through),
    blocks: count(noise.blocks),
    wouldHaveReviewed: count(noise.would_have_reviewed),
    quietedReasonCodes: Object.entries(codes)
      .map(([code, value]) => ({ code, count: count(value) }))
      .filter((entry) => entry.count > 0)
      .sort((left, right) => right.count - left.count || left.code.localeCompare(right.code)),
  };
}

/** An answer from a Guard without the trial counts has none to show. */
function normalizeComparisons(value: unknown): ProviderComparison[] {
  if (!Array.isArray(value)) return [];
  return value.filter(isRecord).map((row) => ({
    capability: text(row.capability),
    compared: count(row.compared),
    agreed: count(row.agreed),
    providerOnly: count(row.provider_only),
    guardOnly: count(row.guard_only),
    needed: count(row.needed),
  }));
}

export function normalizeProviderDetail(value: unknown): ProviderDetail {
  if (!isRecord(value)) throw new Error("Invalid provider detail");
  if (!Array.isArray(value.settings)) throw new Error("Invalid provider settings");
  const verifiedAt = value.last_verified_at_ms;
  return {
    summary: normalizeProviderSummary(value.summary),
    publisherName: text(value.publisher_name),
    publisherUrl: safeHttpsUrl(optionalText(value.publisher_url)),
    surfaces: strings(value.surfaces),
    hosts: strings(value.hosts),
    privacyUrl: text(value.privacy_url),
    termsUrl: text(value.terms_url),
    obtainUrl: safeHttpsUrl(optionalText(value.obtain_url)),
    shares: strings(value.shares),
    enabledOptInFacts: strings(value.enabled_opt_in_facts),
    settings: value.settings.map(normalizeSetting),
    lastVerifiedAtMs: typeof verifiedAt === "number" && Number.isFinite(verifiedAt) ? verifiedAt : null,
    noise: normalizeProviderNoise(value.noise),
    comparisons: normalizeComparisons(value.comparisons),
    quietedReasons: quietedReasons(value.settings),
  };
}

/** A quieted reason holds for the whole provider, so every setting lists it; a malformed code is dropped. */
function quietedReasons(settings: unknown[]): string[] {
  const codes = new Set<string>();
  for (const setting of settings) {
    const listed = isRecord(setting) && Array.isArray(setting.quieted_reason_codes) ? setting.quieted_reason_codes : [];
    for (const code of listed) {
      if (typeof code === "string" && isReasonCode(code)) codes.add(code);
    }
  }
  return [...codes].sort();
}

async function readProviderJson(response: Response): Promise<unknown> {
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const code = isRecord(payload) && typeof payload.error === "string" ? payload.error : "provider_request_failed";
    throw new ProviderIntegrationApiError(code, response.status);
  }
  return payload;
}

export async function fetchProviderList(signal?: AbortSignal): Promise<ProviderSummary[]> {
  return normalizeProviderList(await readProviderJson(await fetchProviderIntegrationApi("/v1/integrations/providers", { signal })));
}

export async function fetchProviderDetail(providerId: string, signal?: AbortSignal): Promise<ProviderDetail> {
  if (!isProviderId(providerId)) throw new ProviderIntegrationApiError("provider_not_found", 404);
  const response = await fetchProviderIntegrationApi(`/v1/integrations/providers/${providerId}`, { signal });
  return normalizeProviderDetail(await readProviderJson(response));
}

/** Mirrors `ProviderConnectPreviewV1`: the exact share set and a one-use proof. */
export type ProviderConnectPreview = {
  providerId: string;
  shares: string[];
  optInFacts: string[];
  hosts: string[];
  challenge: string;
  expiresAtMs: number;
};

export function normalizeConnectPreview(value: unknown): ProviderConnectPreview {
  if (!isRecord(value)) throw new Error("Invalid connect preview");
  const challenge = text(value.challenge);
  const expiresAtMs = value.expires_at_ms;
  if (!challenge || typeof expiresAtMs !== "number" || !Number.isFinite(expiresAtMs)) {
    throw new Error("Invalid connect preview proof");
  }
  return {
    providerId: text(value.provider_id),
    shares: strings(value.shares),
    optInFacts: strings(value.opt_in_facts),
    hosts: strings(value.hosts),
    challenge,
    expiresAtMs,
  };
}

function postJson(path: string, body: unknown): Promise<Response> {
  return fetchProviderIntegrationApi(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function previewProviderConnect(providerId: string): Promise<ProviderConnectPreview> {
  if (!isProviderId(providerId)) throw new ProviderIntegrationApiError("provider_not_found", 404);
  const response = await postJson(`/v1/integrations/providers/${providerId}/connect/preview`, {});
  return normalizeConnectPreview(await readProviderJson(response));
}

/** Sends the key once, with the preview's proof. The answer is the provider detail, never the key. */
export async function connectProvider(
  providerId: string,
  request: { key: string; proof: string; enabledOptInFacts: string[] },
): Promise<ProviderDetail> {
  if (!isProviderId(providerId)) throw new ProviderIntegrationApiError("provider_not_found", 404);
  const response = await postJson(`/v1/integrations/providers/${providerId}/connect`, {
    key: request.key,
    proof: request.proof,
    enabled_opt_in_facts: request.enabledOptInFacts,
  });
  return normalizeProviderDetail(await readProviderJson(response));
}

/**
 * Stops asking about one reason from the provider, after the person chose it on the card (BP-T177).
 * The preview issues a one-use proof only while the offer stands; the apply spends it.
 */
export async function quietProviderReason(providerId: string, reasonCode: string): Promise<boolean> {
  if (!isProviderId(providerId)) throw new ProviderIntegrationApiError("provider_not_found", 404);
  if (!isReasonCode(reasonCode)) throw new ProviderIntegrationApiError("invalid_request", 400);
  const base = `/v1/integrations/providers/${providerId}/quiet`;
  const preview = await readProviderJson(await postJson(`${base}/preview`, { reason_code: reasonCode }));
  const challenge = isRecord(preview) ? text(preview.challenge) : "";
  if (!challenge) throw new ProviderIntegrationApiError("provider_request_failed", 502);
  const payload = await readProviderJson(await postJson(base, { reason_code: reasonCode, proof: challenge }));
  return isRecord(payload) && payload.quieted === true;
}

/** Asks again about a quieted reason. Needs no proof: undo only restores Guard's prompt. */
export async function undoProviderQuiet(providerId: string, reasonCode: string): Promise<boolean> {
  if (!isProviderId(providerId)) throw new ProviderIntegrationApiError("provider_not_found", 404);
  if (!isReasonCode(reasonCode)) throw new ProviderIntegrationApiError("invalid_request", 400);
  const response = await postJson(`/v1/integrations/providers/${providerId}/quiet/undo`, { reason_code: reasonCode });
  const payload = await readProviderJson(response);
  return isRecord(payload) && payload.undone === true;
}
