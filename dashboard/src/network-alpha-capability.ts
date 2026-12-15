export const AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1 = "network-alpha-capability/v1" as const;
export const AGENT_NETWORK_PROTOCOL_VERSION_V1 = "hol-agent-network/1" as const;

export type AgentNetworkAlphaCapabilityV1 = {
  schema_version: typeof AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1;
  build_identity: string;
  package_version: string;
  release_channel: "alpha";
  artifact_reference: string;
  runtime_public_key: string;
  protocol_version: string;
  issued_at: string;
  expires_at: string;
  revocation_reference: string;
  signing_key_id: string;
  signature: string;
};

export function isCanonicalAlphaVersion(value: string): boolean {
  return /^\d+\.\d+\.\d+a[1-9]\d*$/.test(value) && !/(^|\.)0\d/.test(value);
}

export function isValidAgentNetworkAlphaCapability(value: unknown): value is AgentNetworkAlphaCapabilityV1 {
  if (typeof value !== "object" || value === null) return false;
  const capability = value as Partial<AgentNetworkAlphaCapabilityV1>;
  const allowedKeys = new Set([
    "schema_version",
    "build_identity",
    "package_version",
    "release_channel",
    "artifact_reference",
    "runtime_public_key",
    "protocol_version",
    "issued_at",
    "expires_at",
    "revocation_reference",
    "signing_key_id",
    "signature",
  ]);
  if (Object.keys(capability).some((key) => !allowedKeys.has(key))) return false;
  const boundedAscii = (field: unknown): field is string => typeof field === "string" && field.length > 0 && field.length <= 512 && /^[\x21-\x7e]+$/.test(field);
  return capability.schema_version === AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1
    && capability.release_channel === "alpha"
    && boundedAscii(capability.build_identity)
    && typeof capability.package_version === "string"
    && isCanonicalAlphaVersion(capability.package_version)
    && typeof capability.artifact_reference === "string"
    && /^sha256:[a-f0-9]{64}$/.test(capability.artifact_reference)
    && boundedAscii(capability.runtime_public_key)
    && capability.protocol_version === AGENT_NETWORK_PROTOCOL_VERSION_V1
    && boundedAscii(capability.issued_at)
    && boundedAscii(capability.expires_at)
    && boundedAscii(capability.signing_key_id)
    && typeof capability.signature === "string"
    && capability.signature.length >= 64
    && capability.signature.length <= 256
    && /^[A-Za-z0-9_-]+={0,2}$/.test(capability.signature)
    && typeof capability.revocation_reference === "string"
    && /^[A-Za-z0-9._:-]{1,128}$/.test(capability.revocation_reference);
}
