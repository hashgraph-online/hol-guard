import type { GuardBrowserCardSecretV1, GuardBrowserSecretKindV1 } from "../guard-types";
import type { McpConsequence } from "./mcp-call-types";

/** What the row calls each kind of secret, and where the step puts it (PRD B4). */
const SECRETS: Record<GuardBrowserSecretKindV1, { noun: string; into: string }> = {
  password: { noun: "Password", into: "Types into a password field" },
  one_time_code: { noun: "One-time code", into: "Types a one-time code" },
  payment: { noun: "Payment details", into: "Types payment details" },
  sign_in_details: { noun: "Sign-in details", into: "Uses sign-in details" },
};

/** What whoever runs a wrong site can do with the secret. */
const LOSS: Record<GuardBrowserSecretKindV1, string> = {
  password: "sign in as you",
  one_time_code: "sign in as you",
  payment: "pay with your card",
  sign_in_details: "sign in as you",
};

/** Names are kept in this shape by Core, so anything else is not a saved name. */
const SAVED_NAME = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const MAX_SAVED = 8;

/** The secret this step moves, or null when it moves none or the kind is unknown. */
export function parseBrowserSecret(value: unknown): GuardBrowserCardSecretV1 | null {
  if (typeof value !== "object" || value === null) return null;
  const record = value as Record<string, unknown>;
  const kind = record.kind;
  if (typeof kind !== "string" || !Object.hasOwn(SECRETS, kind)) return null;
  const saved = Array.isArray(record.saved) ? record.saved : [];
  return {
    kind: kind as GuardBrowserSecretKindV1,
    saved: saved.filter((name): name is string => typeof name === "string" && SAVED_NAME.test(name)).slice(0, MAX_SAVED),
    first_here: record.first_here === true,
  };
}

/** The kind of secret, never the secret. A saved one goes by the name the person gave it. */
export function browserSecretSummary(secret: GuardBrowserCardSecretV1): string {
  const noun = SECRETS[secret.kind].noun;
  if (secret.saved.length === 0) return noun;
  return `${noun} saved as ${secret.saved.join(", ")}`;
}

/** Why a secret's site may not be the one the person meant. */
export type BrowserSecretSiteDoubt = "left-granted-site" | "first-visit" | null;

const SECRET_DOUBT_WHERE: Record<Exclude<BrowserSecretSiteDoubt, null>, string> = {
  "left-granted-site": "outside the site you allowed",
  "first-visit": "a site this task only just reached",
};

/**
 * Typing a secret. A look-alike sign-in page is the usual way an agent is tricked into
 * handing one over, so the card leads with whose site receives it, and turns red when the
 * agent left the site the person allowed or reached the site only partway through the task.
 */
export function browserSecretEntryConsequence(
  kind: GuardBrowserSecretKindV1,
  site: string | null,
  doubt: BrowserSecretSiteDoubt,
): McpConsequence {
  const on = site ?? "this page";
  const into = SECRETS[kind].into;
  if (doubt) {
    return {
      tone: "danger",
      text: `${into} on ${on}, ${SECRET_DOUBT_WHERE[doubt]}. If this is not the site you meant, whoever runs it gets it and can ${LOSS[kind]}.`,
    };
  }
  return { tone: "care", text: `${into} on ${on}. ${kind === "sign_in_details" ? "They go" : "What is typed goes"} to that site.` };
}
