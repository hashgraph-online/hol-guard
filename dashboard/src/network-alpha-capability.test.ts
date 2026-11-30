import {
  AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1,
  isCanonicalAlphaVersion,
  isValidAgentNetworkAlphaCapability,
} from "./network-alpha-capability";

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

assert(isCanonicalAlphaVersion("3.61.0a1"), "canonical alpha versions are accepted");
assert(!isCanonicalAlphaVersion("3.61.0"), "stable versions are rejected");
assert(!isCanonicalAlphaVersion("3.61.0a01"), "noncanonical alpha versions are rejected");

const valid = {
  schema_version: AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1,
  build_identity: "sha256:build",
  package_version: "3.61.0a1",
  release_channel: "alpha" as const,
  artifact_reference: `sha256:${"a".repeat(64)}`,
  runtime_public_key: "key:runtime",
  protocol_version: "hol-agent-network/1",
  issued_at: "2026-11-29T00:00:00Z",
  expires_at: "2026-11-29T01:00:00Z",
  revocation_reference: null,
  signing_key_id: "release-key",
  signature: "A".repeat(86),
};
assert(isValidAgentNetworkAlphaCapability(valid), "valid alpha capability is accepted");
assert(!isValidAgentNetworkAlphaCapability({ ...valid, package_version: "3.61.0" }), "stable capability is rejected");
assert(!isValidAgentNetworkAlphaCapability({ ...valid, plaintext: "forbidden" }), "unknown fields are rejected");

console.log("network-alpha-capability.test.ts: all assertions passed");
