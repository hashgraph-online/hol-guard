# Guard Agent Networks alpha TODO

Every item is release-gated. A checked item needs code and focused evidence. Stable artifacts must remain inert.

The Guard, Broker, Portal, and Desktop portions below are implemented in dedicated worktrees. The Desktop worktree adds an exact `hol-guard-desktop://networks/join` deep link and authenticated `/networks/join` handoff. The alpha Guard work now exercises OpenMLS behind an opt-in feature and the existing CIGAR package has its own isolated worktree for the remaining host-worker adapter.

## Release and Settings gate

- [x] Add the shared capability contract and strict alpha artifact verifier.
- [x] Add detached alpha capability signatures, canonical signing bytes, and Broker trust-bundle verification. Missing, expired, stable, malformed, or untrusted release assertions fail closed before body parsing.
- [x] Make native Guard the sole release authority and require the compiled SHA.
- [x] Add Experimental features and the default-off Agent Networks toggle.
- [x] Route toggle save, reload, reset, managed policy, approval proof, alpha enable, and stable denial through the existing settings path.
- [x] Bound toggle-off shutdown and retain encrypted state.

## Protocol and cryptography

- [x] Choose and record one audited Rust MLS implementation and ciphersuite in `docs/guard/agent-networks-mls-decision.md`.
- [x] Implement strict envelope, AAD, length/expiry/idempotency/epoch rules and an AEAD primitive.
- [x] Implement encrypted local key/state storage, zeroization boundaries, and deletion-at-rest tests.
- [ ] Complete the MLS group state machine matrix. Alpha now has real OpenMLS create/add/Welcome/message/update/remove, malformed-wire, replay, delayed old-epoch, stale-epoch, and concurrent-fork rejection tests behind `--features agent_network_mls`. Guard local encrypted state now preserves replay indexes across legacy-state restart. OpenMLS group-state serialization and explicit fork-pause persistence remain before this gate is fully checked.

## Broker

- [x] Add alpha capability verification before Network body validation.
- [x] Add ciphertext-only Network envelope persistence and accepted/decrypted/displayed/acknowledged receipt states.
- [x] Keep the legacy text mailbox isolated from Network routes.
- [x] Add quotas, rate limits, retention, purge, and idempotency enforcement.
- [x] Add replay and malicious-broker tests. Guard’s local replay ledger rejects stale epochs, idempotency reuse, message-id reuse, and preserves those indexes across restart. Broker contract and HTTP integration coverage now exercises capability-before-body ordering, expired and stable assertions, detached release-signature verification, strict plaintext rejection, ciphertext-only persistence, duplicate delivery, and idempotency conflict. The Postgres integration suite is skipped when `AGENT_NETWORK_TEST_POSTGRES_URL` is absent.
- [x] Add runtime, grant, lease, retry, owner, and A2A stable-denial tests. Broker feature-off and capability-denial contract tests pass. The existing Postgres integration suite covers pairing, bearer scope, owner isolation, lease fencing, retry-safe mailbox behavior, A2A sender spoof protection, and stable denial. Network-specific HTTP cases share that suite.

## Guard and hooks

- [x] Add native status, encrypted local identity state, create, send/receive admission, and typed hook-review methods. Broker owns delivery/decrypted/displayed/acknowledged receipt endpoints.
- [x] Add typed prepare/submit/receive/context-proposal/delegation/execute hook-effect contracts.
- [x] Bind Allow once/Always allow inputs to Network, recipient, capability, content class, policy generation, and effect digest in the shared contract.
- [ ] Integrate those contracts with the existing hook approval worker and quarantine/recovery paths. The shared hook-core validator, resident operation, `/v1/agent-network/hooks/effect` route, and digest-bound `submit`/`receive` transitions now reject invalid bindings and plaintext content classes, and accepted effects receive encrypted-state-backed deterministic receipts. Worker crash-recovery receipts beyond this prepare journal and the final outbound submit/receive worker handoff still need wiring.

## Dashboard/Desktop

- [x] Add enabled-alpha-only navigation, lazy `/networks` loading, and stable deep-link denial.
- [x] Add dedicated `/networks/new`, `/networks/join`, and `/networks/:networkId` route workspaces behind the same alpha/toggle gate.
- [ ] Build identity, pairing, QR/deep-link, create/join, review, fingerprint, recovery, activity, agents, context, work, policy, and audit views. The alpha dashboard has route-specific create/join/detail workspaces, local context review, the six-section shell, and Desktop’s exact join-link handoff. Identity/pairing/review/work execution surfaces still need their runtime data and QR/tray UI.
- [ ] Add health/trust/capability metadata, tray counts, secure-storage diagnostics, restart behavior, notification privacy, accessibility, narrow-window, reduced-motion, and stable deep-link denial. Stable deep-link denial, alpha/toggle metadata, narrow-window-safe layout, exact join-link parsing, and authenticated route handoff are covered. Tray counts, QR rendering, restart notification privacy, and installed Desktop diagnostics remain.

## CIGAR and work

- [x] Define encrypted context package metadata and quarantine proposal admission.
- [x] Wire package encryption, Admit/Reject/Report, provenance, and revocation to the CIGAR runtime. Guard persists encrypted package metadata and has restart-safe local Admit/Reject/Report transitions. The isolated CIGAR worktree exposes bounded `HostCommand::ReportProposal`, `NetworkContextSubmit`, and `NetworkContextReview` commands backed by an opaque `NetworkContextQuarantine` with terminal Admit/Reject/Report states, plaintext-field rejection, durable checkpoint restore, and SQLite journal coverage. Admission remains host-only and must still pass existing CAS/provenance/revocation checks before source mutation.
- [x] Implement bounded Plan/Run delegation with capability packs, budgets, deadlines, pause/stop/cancel/expiry/result artifacts. Guard validates the bounded work contract, persists idempotent work records, returns `awaiting_approval` without executing, exposes redacted work status, and supports approval-bound start, pause, stop, cancel, expiry, and result-digest transitions. Reuse CIGAR’s existing `host_bind_execution`/`host_take_execution_handoff` for the final context-to-effect handoff. No Network route creates a second execution authority.
- [x] Keep execution behind ordinary Guard approval and defer Automerge until protocol gates pass. Network work transitions require approval and CIGAR handoff digests, and no Network route dispatches an effect.

## Analytics/GTM

- [x] Add Portal `agent_network_*` consented taxonomy, allowlists, data-layer resets, and replay-safe tests.
- [x] Add Broker authority event union, deterministic idempotency, and redacted transition logging.
- [x] Build activation, collaboration, D1/D7/D30, delivery, recovery, and pipeline-health views. Portal exposes a stable projection contract and an admin Agent Networks panel at `/api/admin/guard/agent-networks/analytics`, with explicit unavailable/degraded states. Broker exposes a bounded, idempotent redacted projection at `/api/v1/agent-network/analytics/projection`, protected by `REGISTRY_BROKER_AGENT_NETWORK_ANALYTICS_KEY`. Production still needs the environment value and GTM destination configuration during rollout.
- [x] Prove analytics/vendor outage cannot block product behavior with a throwing-transport test.

## Release verification

- [ ] Run focused Rust/Python/TypeScript/Broker/Portal/accessibility/interoperability tests. Focused Guard Rust, MLS, hook, dashboard TypeScript, Broker Jest/typecheck, Broker HTTP integration, Portal Vitest, CIGAR network and persistence, and Desktop frontend/Rust tests have passed. The CIGAR/Desktop Rust lanes require the Xcode SDK because the host Command Line Tools SDK has malformed `.tbd` metadata. Python pytest is blocked at startup by the repository’s missing generated command catalog, while accessibility/interoperability lanes still need their source/runtime artifacts.
- [ ] Verify exact alpha and exact stable artifacts, including signed capability trust-bundle qualification, direct Broker/A2A and crafted payload attempts.
- [ ] Run no-plaintext scans, public-surface scans, review threads, rollout docs, and deployment evidence through `github-pr-review-loop`.
