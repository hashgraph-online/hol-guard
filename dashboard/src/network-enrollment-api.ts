import { fetchWithGuardAuth, type AgentNetworkJoinRequest, type AgentNetworkJoinInvite as ManualInvite } from "./guard-api";

type AgentNetworkJoinInvite = ManualInvite & {
  reply_route?: { device: string; owner: string; recipient: string; signature: string; owner_questions?: true };
};

export class NetworkInviteRejected extends Error {}
export class NetworkInviteProfileMismatch extends Error {}

const inviteFields = {
  network_id: 128,
  display_name: 120,
  invite_id: 128,
  expires_at: 64,
  owner_public_key: 64,
  owner_fingerprint_sha256: 64,
  signature: 128,
  mls_welcome: 128 * 1024,
  mls_ratchet_tree: 128 * 1024,
  mls_material_signature: 128,
} satisfies Record<keyof ManualInvite, number>;

function validFields(value: unknown, limits: Record<string, number>): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (Object.keys(value).length !== Object.keys(limits).length) return false;
  return Object.entries(limits).every(([key, limit]) => {
    const field = (value as Record<string, unknown>)[key];
    return typeof field === "string" && field.length > 0 && field.length <= limit;
  });
}
export const maxInviteLength = 260 * 1024;

export function readInvite(input: string): AgentNetworkJoinInvite | null {
  if (input.length > maxInviteLength) return null;
  try {
    const value: unknown = JSON.parse(input);
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const { reply_route, ...fields } = value as Record<string, unknown>;
    if (!validFields(fields, inviteFields)) return null;
    if (reply_route !== undefined) {
      if (!reply_route || typeof reply_route !== "object" || Array.isArray(reply_route)) return null;
      const { owner_questions, ...route } = reply_route as Record<string, unknown>;
      if (owner_questions !== undefined && owner_questions !== true) return null;
      if (!validFields(route, { device: 128, owner: 512, recipient: 512, signature: 128 })) return null;
    }
    const invite = value as AgentNetworkJoinInvite;
    if (!/^[a-f0-9]{64}$/.test(invite.owner_fingerprint_sha256)) return null;
    return invite;
  } catch {
    return null;
  }
}

export async function previewClusterInvite(keyPackage: string, address: string, signal?: AbortSignal): Promise<{ invite: AgentNetworkJoinInvite | null; more?: boolean }> {
  const response = await fetchWithGuardAuth("/v1/agent-network/invite-preview", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    signal,
    body: JSON.stringify({ key_package: keyPackage, relay_uaid: address }),
  });
  if (!response.ok) throw new Error("Invite check failed");
  return response.json();
}

export async function joinAgentNetwork(invite: AgentNetworkJoinInvite, confirmedOwnerFingerprint: string): Promise<string> {
  const response = await fetchWithGuardAuth("/v1/agent-network/join", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...invite, confirmed_owner_fingerprint_sha256: confirmedOwnerFingerprint }),
  });
  const payload = await response.json();
  if (response.status === 403 && payload?.error === "network_mls_welcome_invalid") throw new NetworkInviteRejected();
  if (response.status === 409 && ["network_reply_profile_mismatch", "broker_pairing_required"].includes(payload?.error)) {
    throw new NetworkInviteProfileMismatch();
  }
  if (!response.ok || payload?.state !== "joined" || payload.network_id !== invite.network_id) {
    throw new Error("Unexpected join receipt");
  }
  return invite.network_id;
}

export type AgentNetworkEnrollmentQuote = {
  profile_scope?: string;
  billing: { account_suffix: string; workspace_suffix: string };
  intent_id: string;
  quote_id: string | null;
  expires_at: string;
  registration_fee_credits: number | null;
};

export type AgentNetworkEnrollment = {
  runtime_id: string;
  uaid: string | null;
  registration: "pending" | "registered" | "failed";
  awaiting_credits: boolean;
};

export type AgentNetworkEnrollmentConfirmation = {
  intent_id: string;
  display_name: string;
  declared_provider: string;
  quote_id: string | null;
  accepted_fee_credits: number;
};

export type DeviceProfilePage = {
  scope: string;
  account: { account_suffix: string; workspace_suffix: string };
  profiles: { id: string; name: string; isDefault: boolean; thisDevice: boolean }[];
};

export type ProfileAction =
  | { action: "list" }
  | { action: "setup"; name: string; scope: string }
  | { action: "create"; name: string; scope: string; request_id: string }
  | { action: "rename"; name: string; scope: string; profile_id: string; expected_name: string }
  | { action: "default"; profile_id: string; scope: string };

export type DeviceRequest = { requestId: string; expiresAt: string };
export async function inboxRequests(scope: string, profile_id: string) {
  const result = await enrollmentRequest<{ scope: string; requests: AgentNetworkJoinRequest[] }>(
    "pair", { profile_version: 1, action: "join_requests", scope, profile_id });
  if (result.scope !== scope || !Array.isArray(result.requests)) throw new NetworkSelectionChanged();
  return result.requests;
}
export type DeviceReview = {
  release?: { version: string; commit: string };
  devices: { id: string; current: boolean }[];
  pending: DeviceRequest[];
};
export type DeviceAction =
  | { action: "request_device" | "review_devices" }
  | { action: "approve_device" | "deny_device"; request_id: string }
  | { action: "remove_device"; device_id: string };

export async function profileDevices(scope: string, profile_id: string, input: DeviceAction) {
  const result = await enrollmentRequest<(DeviceReview | DeviceRequest | { updated: true }) & { scope: string }>(
    "pair", { profile_version: 1, scope, profile_id, ...input });
  if (result.scope !== scope) throw new NetworkSelectionChanged();
  return result;
}

export async function connectPrivateInbox(page: DeviceProfilePage, profileId: string, network_id: string | undefined, device: string) {
  const profile = page.profiles.find(p => p.id === profileId && p.thisDevice);
  if (!profile) throw new NetworkSelectionChanged();
  return activateInbox(page.scope, profile.id, profile.name, network_id, device);
}

export type InboxRecipient = { scope: string; recipient_profile_id: string };

export function activateRecipient(recipient: InboxRecipient, name: string, network: string | undefined, device: string) {
  return activateInbox(recipient.scope, recipient.recipient_profile_id, name, network, device);
}

async function activateInbox(scope: string, profile_id: string, expected_name: string, network_id: string | undefined, device: string) {
  const result = await enrollmentRequest<{ state: string; relay_uaid?: string }>("pair", {
    profile_version: 1, scope, profile_id, expected_name,
    ...(network_id === undefined
      ? { action: "join_inbox", device_key_id: device }
      : { action: "private_inbox", network_id, agent_ref: device }),
  });
  if (result.state !== "paired") throw new NetworkSelectionChanged();
  if (network_id === undefined) {
    if (!result.relay_uaid?.startsWith("uaid:cluster:")) throw new NetworkSelectionChanged();
    return result.relay_uaid;
  }
}

export function deviceProfiles(input: ProfileAction): Promise<DeviceProfilePage>;
export function deviceProfiles(input: { action: "list" }, inbox: true): Promise<DeviceProfilePage | InboxRecipient>;
export async function deviceProfiles(input: ProfileAction, inbox = false) {
  const result = await enrollmentRequest<DeviceProfilePage | InboxRecipient>("pair", { profile_version: 1, ...input });
  if ("recipient_profile_id" in result) {
    if (inbox && input.action === "list" && result.scope && result.recipient_profile_id) return result;
    throw new NetworkSelectionChanged();
  }
  if (!Array.isArray(result.profiles) || !result.account || !result.scope ||
      (input.action === "setup" && (!result.profiles[0]?.isDefault || !result.profiles[0].thisDevice)) ||
      (input.action !== "list" && result.scope !== input.scope)) throw new NetworkSelectionChanged();
  return result;
}

export class AgentNetworkEnrollmentConflictError extends Error {}
export class NetworkConsentRequired extends Error {}
export class NetworkAuthorizationUnavailable extends Error {}
export class NetworkAccessError extends Error {
  constructor(readonly reason: "alpha" | "service", message: string) {
    super(message);
  }
}
export class NetworkSelectionChanged extends Error {}
export class NetworkRunEnded extends Error {}
export class NetworkQuoteUnspent extends Error {}

async function enrollmentRequest<T>(action: "quote" | "register" | "registration" | "pair" | "intent", payload: object): Promise<T> {
  const response = await fetchWithGuardAuth(`/v1/agent-network/broker/${action}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
  });
  if (response.ok) return response.json();
  const reason = (await response.json().catch(() => null))?.error;
  if (reason === "network_consent_required") throw new NetworkConsentRequired();
  if (reason === "network_authorization_unavailable") throw new NetworkAuthorizationUnavailable();
  if (reason === "alpha_capability_unavailable") {
    throw new NetworkAccessError("alpha", "Online Clusters setup isn’t available for this version of Guard yet. You can still use your local projects.");
  }
  if (reason === "alpha_capability_invalid") {
    throw new NetworkAccessError("alpha", "Guard couldn’t verify online Clusters access. Try again. Your local projects are still available.");
  }
  if (reason === "network_enrollment_unavailable") {
    throw new NetworkAccessError("service", "Online Clusters aren’t available right now. You can still use local apps on this computer. No need to sign in again.");
  }
  if (reason === "broker_network_unavailable" || reason === "broker_unavailable") {
    throw new NetworkAccessError("service", "The Clusters service is unavailable. Try again later. If this continues, ask your administrator to check service access.");
  }
  if (reason === "network_reply_profile_mismatch") throw new NetworkInviteProfileMismatch();
  if (reason === "network_selection_changed") throw new NetworkSelectionChanged();
  if (reason === "network_run_ended") throw new NetworkRunEnded();
  if (reason === "network_quote_unspent") throw new NetworkQuoteUnspent();
  if (reason === "broker_enrollment_conflict") throw new AgentNetworkEnrollmentConflictError();
  throw new Error("Enrollment unavailable");
}

export type OwnedPage = { agents: { uaid: string; name: string | null }[]; more: boolean };

export function listOwnedAgents(offset: number): Promise<OwnedPage> {
  return enrollmentRequest("register", { list_owned: true, offset });
}

type OwnedNetworkIdentity = { link_existing_uaid: string; display_name: string; declared_provider: string };

export function quoteAgentNetworkEnrollment(agent_ref: string, network_id: string, link?: OwnedNetworkIdentity): Promise<AgentNetworkEnrollmentQuote> {
  return enrollmentRequest("quote", { agent_ref, network_id, ...link });
}

export function linkNetworkIdentity(intent_id: string, link: OwnedNetworkIdentity): Promise<{
  intent_id: string; runtime_id: string; registration: "linked"; uaid: string;
}> {
  return enrollmentRequest("register", { intent_id, ...link });
}

export function recoverNetworkIntent(intent_id: string, quote_id: string | null, checkLink = false): Promise<{ runtime_id: string | null; confirmed: boolean; expired: boolean; cancelled?: boolean; connected?: boolean }> {
  return enrollmentRequest("intent", { intent_id, quote_id, ...(checkLink && quote_id === null ? { check_link: true } : {}) });
}

export function confirmAgentNetworkEnrollment(
  { intent_id, display_name, declared_provider, quote_id, accepted_fee_credits }: AgentNetworkEnrollmentConfirmation,
): Promise<AgentNetworkEnrollment> {
  if (!quote_id) throw new NetworkSelectionChanged();
  return enrollmentRequest("register", { intent_id, display_name, declared_provider, quote_id, accepted_fee_credits });
}

export function checkAgentNetworkEnrollment(intent_id: string, runtime_id: string): Promise<AgentNetworkEnrollment> {
  return enrollmentRequest("registration", { intent_id, runtime_id });
}

export function checkEarlierEnrollment(legacy_runtime_id: string): Promise<AgentNetworkEnrollment> {
  return enrollmentRequest("registration", { legacy_runtime_id });
}

export function connectAgentNetworkEnrollment(intent_id: string, runtime_id: string, agent_ref?: string): Promise<{ runtime_id: string; state: string; relay_uaid: string; journal_pending?: boolean }> {
  return enrollmentRequest("pair", { intent_id, runtime_id, agent_ref });
}
