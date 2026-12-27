import { fetchGuardApi } from "./guard-api";

export type EffectOutcome = "silent" | "notify" | "held" | "denied";

/**
 * One rule of a stored policy. Target digests are only counted: `targets` is
 * null when the rule names none and applies to every target, and 0 when its
 * list is empty and it applies to none.
 */
export type EffectPolicyRule = {
  id: string;
  classes: string[];
  selects: string[];
  targets: number | null;
  outcome: EffectOutcome;
};

export type EffectPolicyDocument = { id: string; source: string; rules: EffectPolicyRule[] };

/** A class's default outcome and what the stored rules make of an effect with no named target. */
export type EffectPolicyClass = {
  id: string;
  summary: string;
  default: EffectOutcome;
  relaxable: boolean;
  /** Null when the stored file does not load. */
  outcome: EffectOutcome | null;
  /** The outcome with the strict profile's preset added; null when the file does not load. */
  strict: EffectOutcome | null;
};

/** `GET /v1/effects/policy`, the same view `hol-guard effects policy` prints. */
export type EffectPolicyView = {
  state: "none" | "loaded" | "invalid";
  error: string | null;
  policies: EffectPolicyDocument[];
  classes: EffectPolicyClass[];
};

const OUTCOMES: readonly string[] = ["silent", "notify", "held", "denied"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value);
}

function outcome(value: unknown): EffectOutcome | null {
  return typeof value === "string" && OUTCOMES.includes(value) ? (value as EffectOutcome) : null;
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function readRule(value: unknown): EffectPolicyRule | null {
  if (!isRecord(value) || typeof value.id !== "string") return null;
  const ruled = outcome(value.outcome);
  if (ruled == null) return null;
  const targets = typeof value.targets === "number" && Number.isSafeInteger(value.targets) && value.targets >= 0
    ? value.targets : null;
  return { id: value.id, classes: strings(value.classes), selects: strings(value.selects), targets, outcome: ruled };
}

function readDocument(value: unknown): EffectPolicyDocument | null {
  if (!isRecord(value) || typeof value.id !== "string") return null;
  const rules = Array.isArray(value.rules) ? value.rules.map(readRule) : [];
  return {
    id: value.id,
    source: typeof value.source === "string" ? value.source : "",
    rules: rules.filter((rule): rule is EffectPolicyRule => rule != null),
  };
}

function readClass(value: unknown): EffectPolicyClass | null {
  if (!isRecord(value) || typeof value.class !== "string") return null;
  const fallback = outcome(value.default);
  if (fallback == null) return null;
  return {
    id: value.class,
    summary: typeof value.summary === "string" ? value.summary : "",
    default: fallback,
    relaxable: value.relaxable === true,
    outcome: outcome(value.outcome),
    strict: outcome(value.strict),
  };
}

export function readEffectPolicy(value: unknown): EffectPolicyView | null {
  if (!isRecord(value)) return null;
  const state = value.state === "loaded" || value.state === "invalid" ? value.state : "none";
  const policies = Array.isArray(value.policies) ? value.policies.map(readDocument) : [];
  const classes = Array.isArray(value.classes) ? value.classes.map(readClass) : [];
  return {
    state,
    error: typeof value.error === "string" ? value.error : null,
    policies: policies.filter((item): item is EffectPolicyDocument => item != null),
    classes: classes.filter((item): item is EffectPolicyClass => item != null),
  };
}

/** The stored effect policy. */
export async function fetchEffectPolicy(signal?: AbortSignal): Promise<EffectPolicyView> {
  const response = await fetchGuardApi("/v1/effects/policy", { signal });
  const payload: unknown = await response.json().catch(() => null);
  const view = response.ok ? readEffectPolicy(payload) : null;
  if (view == null) throw new Error("The effect policy could not be loaded. Try again.");
  return view;
}
