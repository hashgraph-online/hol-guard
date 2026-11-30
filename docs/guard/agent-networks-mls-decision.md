# Agent Networks MLS decision record

## Decision

Use OpenMLS `0.8.3` as the first integration target. The newer `0.9.2` release requires Rust 1.91, while the Guard workspace is pinned to Rust 1.89. Keep the dependency behind the `agent_network_mls` alpha-only Cargo feature and do not expose a Network until the state machine tests pass. Do not use a release-candidate line for the first alpha.

Use the MLS 1.0 mandatory-to-implement ciphersuite

`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`

The suite gives X25519 key establishment, AES-128-GCM HPKE, SHA-256 HKDF, and Ed25519 signatures. It is the interoperability floor for MLS 1.0. OpenMLS documents RustCrypto as its default provider and lists this suite as supported.

## Integration boundary

- Guard owns the OpenMLS provider, persistent keystore adapter, group state, epoch, membership history, and local admission.
- Broker transports serialized MLS messages and never receives plaintext application content or private state.
- `hol-agent-network-envelope/v1` carries the serialized MLS ciphertext plus the Network routing and replay fields. It does not replace MLS group state.
- The existing alpha AEAD helper protects endpoint-local package storage and envelope framing. It is not a substitute for MLS group state.

## Required proof before enabling group messaging

1. Two-member create, add, Welcome, application message, self-update, remove, restart, stale epoch, replay, delayed delivery, malformed message, and forked membership history.
2. Persistence survives restart without restoring skipped message keys after deletion. The current alpha slice covers encrypted Guard local state and an OpenMLS `MlsGroup::load` round trip through `LocalMlsGroup::reload_from_storage`. A production adapter still must serialize the provider state into the existing authenticated encrypted secret store and prove deletion of skipped keys across a real process restart before distribution.
3. Removal invalidates the removed member at the next epoch.
4. A broker row, log, webhook, admin projection, or A2A response contains no application plaintext.
5. The provider and ciphersuite are pinned in the Rust lockfile and reviewed before the alpha artifact is built.
