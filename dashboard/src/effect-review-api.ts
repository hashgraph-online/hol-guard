import { fetchGuardApi, GuardHarnessActionError } from "./guard-api";

export type EffectChoice = "allow-once" | "always-allow";

export type EffectReview = {
  reviewId: string;
  kind: "held" | "proposal";
  effectClass: string;
  tier: string;
  effectKey: string;
  effectDigest: string;
  preview: { destination: string; operation: string; items: string[] };
  choices: EffectChoice[];
  preselected: EffectChoice;
  presenceRequired: boolean;
  migrated: boolean;
};

export type EffectAnswer = {
  released: boolean;
  review: EffectReview;
};

const CHOICES: readonly EffectChoice[] = ["allow-once", "always-allow"];

const ANSWER_ERRORS: Record<string, string> = {
  approval_gate_invalid_password: "The approval password was not accepted. Enter it again.",
  approval_gate_password_required: "Enter your local approval password to answer this review.",
  approval_gate_totp_required: "Enter a fresh authenticator code to answer this review.",
  approval_gate_totp_invalid: "The authenticator code was not accepted. Enter a fresh code.",
  approval_gate_configuration_required: "Set up local approval before answering this review.",
  approval_gate_recovery_required: "Restore local approval settings before answering this review.",
  approval_gate_locked: "Approval is temporarily locked. Wait before trying again.",
  approval_gate_required: "Fresh local approval proof is required.",
  presence_required: "Confirm this answer on HOL Guard Desktop. Held effects need it.",
  presence_device_missing: "Pair HOL Guard Desktop with this Guard before answering held effects.",
  presence_device_unknown: "This device is no longer paired with Guard. Pair it again in HOL Guard Desktop.",
  presence_challenge_unknown: "That confirmation was already used or has expired. Answer again.",
  presence_expired: "That confirmation expired. Answer again.",
  presence_mismatch: "That confirmation was for a different answer. Answer again.",
  presence_signature: "Guard could not verify that confirmation. Nothing was released.",
  presence_assertion_invalid: "Guard could not read that confirmation. Nothing was released.",
  effect_review_not_pending: "This review was already answered or is no longer waiting. Refresh to see the current list.",
  effect_request_invalid: "Guard could not read this answer. Refresh and try again.",
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value);
}

function isChoice(value: unknown): value is EffectChoice {
  return typeof value === "string" && (CHOICES as readonly string[]).includes(value);
}

/** A review as the daemon sent it, or `null` when any field is off. */
export function readEffectReview(value: unknown): EffectReview | null {
  if (!isRecord(value) || !isRecord(value.preview)) return null;
  const { preview } = value;
  const items = preview.items;
  const choices = value.choices;
  if (typeof value.reviewId !== "string" || (value.kind !== "held" && value.kind !== "proposal") ||
      typeof value.effectClass !== "string" || typeof value.tier !== "string" ||
      typeof value.effectKey !== "string" || typeof value.effectDigest !== "string" ||
      typeof preview.destination !== "string" || typeof preview.operation !== "string" ||
      !Array.isArray(items) || !items.every((item) => typeof item === "string") ||
      !Array.isArray(choices) || !choices.every(isChoice) || !isChoice(value.preselected) ||
      typeof value.presenceRequired !== "boolean" || typeof value.migrated !== "boolean") {
    return null;
  }
  // Every review offers both choices. A row without both is not shown, so the
  // card never renders a review with a missing button.
  if (!CHOICES.every((choice) => choices.includes(choice))) return null;
  return {
    reviewId: value.reviewId, kind: value.kind, effectClass: value.effectClass, tier: value.tier,
    effectKey: value.effectKey, effectDigest: value.effectDigest,
    preview: { destination: preview.destination, operation: preview.operation, items: items as string[] },
    choices: [...CHOICES], preselected: value.preselected,
    presenceRequired: value.presenceRequired, migrated: value.migrated,
  };
}

/** The pending effect reviews. An older daemon without the route has none. */
export async function fetchEffectReviews(signal?: AbortSignal): Promise<EffectReview[]> {
  const response = await fetchGuardApi("/v1/effects/reviews", { signal });
  if (response.status === 404) return [];
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok || !isRecord(payload) || !Array.isArray(payload.reviews)) {
    throw new Error("Effect reviews could not be loaded. Refresh to try again.");
  }
  return payload.reviews.map(readEffectReview).filter((review): review is EffectReview => review != null);
}

/** What the resident asks a paired device to sign for one answer. */
export type PresenceChallenge = {
  schema: string;
  requestId: string;
  purpose: string;
  subject: string;
  nonce: string;
  expiresAt: number;
};

function failure(response: Response, payload: unknown,
  fallback = "Guard could not save this answer. Nothing was released."): GuardHarnessActionError {
  const code = isRecord(payload) && typeof payload.error === "string" && Object.hasOwn(ANSWER_ERRORS, payload.error)
    ? payload.error : "effect_answer_failed";
  return new GuardHarnessActionError(response.status, { error: code, message: ANSWER_ERRORS[code] ?? fallback });
}

/** True when Guard refused an answer because it needs a fresh authenticator code. */
export function needsFreshCode(error: unknown): boolean {
  return error instanceof GuardHarnessActionError && error.payload?.error === "approval_gate_totp_required";
}

/** Open the presence challenge for one answer to one held review. */
export async function openEffectChallenge(input: { reviewId: string; choice: EffectChoice }): Promise<PresenceChallenge> {
  const response = await fetchGuardApi("/v1/effects/reviews/challenge", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ review_id: input.reviewId, choice: input.choice }),
  });
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) throw failure(response, payload);
  const challenge = isRecord(payload) ? payload.challenge : null;
  if (!isRecord(challenge) || typeof challenge.requestId !== "string" || challenge.requestId !== input.reviewId ||
      typeof challenge.schema !== "string" || typeof challenge.purpose !== "string" ||
      typeof challenge.subject !== "string" || typeof challenge.nonce !== "string" ||
      typeof challenge.expiresAt !== "number") {
    throw new Error("Guard did not issue a confirmation for this answer. Refresh and try again.");
  }
  return {
    schema: challenge.schema, requestId: challenge.requestId, purpose: challenge.purpose,
    subject: challenge.subject, nonce: challenge.nonce, expiresAt: challenge.expiresAt,
  };
}

export async function answerEffectReview(input: {
  reviewId: string;
  choice: EffectChoice;
  approval_password?: string;
  approval_totp_code?: string;
  presence?: unknown;
}): Promise<EffectAnswer> {
  const response = await fetchGuardApi("/v1/effects/reviews/decision", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      review_id: input.reviewId,
      choice: input.choice,
      approval_password: input.approval_password,
      approval_totp_code: input.approval_totp_code,
      presence: input.presence,
    }),
  });
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) throw failure(response, payload);
  const review = isRecord(payload) ? readEffectReview(payload.review) : null;
  if (!isRecord(payload) || payload.answered !== true || review == null || review.reviewId !== input.reviewId ||
      typeof payload.released !== "boolean") {
    throw new Error("Guard did not confirm this answer. Refresh before trying again.");
  }
  return { released: payload.released, review };
}

/** A saved answer: Always allow for a kind of effect on a target, or an unspent Allow once. */
export type EffectDecision = {
  decisionId: string;
  choice: EffectChoice;
  effectClass: string;
  effectKey: string;
  effectDigest: string | null;
  createdAt: string;
};

export function readEffectDecision(value: unknown): EffectDecision | null {
  if (!isRecord(value) || typeof value.decisionId !== "string" || !isChoice(value.choice) ||
      typeof value.effectClass !== "string" || typeof value.effectKey !== "string" ||
      (value.effectDigest != null && typeof value.effectDigest !== "string") || typeof value.createdAt !== "string") {
    return null;
  }
  return {
    decisionId: value.decisionId, choice: value.choice, effectClass: value.effectClass, effectKey: value.effectKey,
    effectDigest: typeof value.effectDigest === "string" ? value.effectDigest : null, createdAt: value.createdAt,
  };
}

/** The saved effect answers. An older daemon without the route has none. */
export async function fetchEffectDecisions(signal?: AbortSignal): Promise<EffectDecision[]> {
  const response = await fetchGuardApi("/v1/effects/decisions", { signal });
  if (response.status === 404) return [];
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok || !isRecord(payload) || !Array.isArray(payload.decisions)) {
    throw new Error("Saved effect answers could not be loaded. Try again.");
  }
  return payload.decisions.map(readEffectDecision).filter((decision): decision is EffectDecision => decision != null);
}

/** Remove one saved answer. Guard asks for the same local approval proof as answering. */
export async function removeEffectDecision(input: {
  decisionId: string;
  approval_password?: string;
  approval_totp_code?: string;
}): Promise<boolean> {
  const response = await fetchGuardApi("/v1/effects/decisions/remove", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      decision_id: input.decisionId,
      approval_password: input.approval_password,
      approval_totp_code: input.approval_totp_code,
    }),
  });
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) throw failure(response, payload, "Guard could not remove this answer. It still applies.");
  if (!isRecord(payload) || typeof payload.removed !== "boolean") {
    throw new Error("Guard did not confirm the removal. Refresh before trying again.");
  }
  return payload.removed;
}
