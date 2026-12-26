# Agent Clusters MLS decision record

## Decision

Use OpenMLS `0.8.3` as the first integration target. The newer `0.9.2` release requires Rust 1.91, while the Guard workspace is pinned to Rust 1.89. Keep the dependency behind the `agent_network_mls` alpha-only Cargo feature and do not expose a Cluster until the state machine tests pass. Do not use a release-candidate line for the first alpha.

Use the MLS 1.0 mandatory-to-implement ciphersuite

`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`

The suite gives X25519 key establishment, AES-128-GCM HPKE, SHA-256 HKDF, and Ed25519 signatures. It is the interoperability floor for MLS 1.0. OpenMLS documents RustCrypto as its default provider and lists this suite as supported.

## Integration boundary

- Guard owns the OpenMLS provider, persistent keystore adapter, group state, epoch, membership history, and local admission.
- Broker transports serialized MLS messages and never receives plaintext application content or private state.
- `hol-agent-network-envelope/v1` carries the serialized MLS ciphertext plus the Cluster routing and replay fields. It does not replace MLS group state.
- The existing alpha AEAD helper protects endpoint-local package storage and envelope framing. It is not a substitute for MLS group state.

## Required proof before enabling group messaging

1. Two-member create, add, Welcome, application message, self-update, remove, restart, stale epoch, replay, delayed delivery, malformed message, and forked membership history.
2. Persistence survives restart without restoring skipped message keys after deletion. The alpha provider serializes the complete OpenMLS storage map into the existing authenticated encrypted secret store, restores the original signing key and group state across a process-style reload, and persists an explicit fork-paused decision. The provider snapshot is bounded and never enters a Broker envelope.
3. Removal invalidates the removed member at the next epoch.
4. A broker row, log, webhook, admin projection, or A2A response contains no application plaintext.
5. The provider and ciphersuite are pinned in the Rust lockfile and reviewed before the alpha artifact is built.

## Checking local decisions

Clusters → Audit shows the latest decisions across Clusters on this device. Expand a reference to compare the full value. A send approval authorizes an attempt. Check delivery separately. Accepting a request into a project does not authorize execution.

For a verified context delivery, compare the sender’s `context_send` approval with the recipient’s `context_review` decision. Both use the same target digest. Decode the envelope ciphertext from unpadded base64url, compute SHA-256 and encode that digest as lowercase hex. Prefix the hex string with `hol-agent-network-audit-target|v1|`, then compute SHA-256 of the resulting ASCII bytes and encode as lowercase hex. No project path, text or review reason belongs in the receipt.

To verify a snapshot, use a local dashboard session to request `GET /v1/agent-network/audit?proof=1`. Require a nonempty history, `recovery_required: false`, the exact proof schema `hol-cluster-audit/v1` and an independently pinned device public key. Treat missing proof or a key mismatch as unverified. Keep this device-wide record local.

1. Preserve the response order, oldest first. Map each item to an array of five strings in order `[event_id, action, target_digest, outcome, at]`. Keep the original timestamp string.
2. Serialize the array of rows as compact UTF-8 JSON. Prefix it with the ASCII bytes of `hol-cluster-audit/v1` and one zero byte.
3. Decode `proof.public_key` and `proof.signature` as unpadded base64url. Compare the raw public key with the pinned key, then verify the Ed25519 signature over the prefixed bytes.

The signature authenticates the ordered rows at export. It cannot prove freshness, completeness or who operated the device. At most 4,096 events are retained. Even recent decisions can be absent when a proposal lacks a verified source and the review omits the ciphertext digest. Existing histories may predate context receipts.
