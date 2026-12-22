import type { PresenceChallenge } from "./effect-review-api";

/**
 * The signer HOL Guard Desktop exposes to the dashboard it hosts. It asks the
 * person to confirm with platform biometrics or the system password, then
 * signs the challenge with the device key it pinned. The key never reaches
 * this page; a plain browser has no signer and answers held effects nowhere.
 */
export type PresenceSigner = (challenge: PresenceChallenge) => Promise<unknown>;

type PresenceHost = { holGuardPresence?: { sign?: unknown } };

export function presenceSigner(host: unknown = globalThis): PresenceSigner | null {
  const sign = (host as PresenceHost | null)?.holGuardPresence?.sign;
  return typeof sign === "function" ? (challenge) => Promise.resolve(sign(challenge)) : null;
}
