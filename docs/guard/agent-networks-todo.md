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
- [x] Complete the MLS group state machine matrix. Alpha now has real OpenMLS create/add/Welcome/message/update/remove, malformed-wire, replay, delayed old-epoch, stale-epoch, and concurrent-fork rejection tests behind `--features agent_network_mls`. Guard local encrypted state preserves replay indexes across legacy-state restart. The optional OpenMLS provider now serializes its complete storage snapshot into the existing encrypted secret store, restores the original signing key and group state across process restart, and persists a fork-paused decision that cannot be cleared by reload. Eight focused MLS tests pass.
- [ ] Connect the OpenMLS state machine to the native Network lifecycle and enable the optional build feature for alpha artifacts. The release build currently omits the feature. Explicit key-package exchange, authenticated Welcome intake, commit-driven epoch changes, and application encryption/decryption still need production call sites. Verify two installed endpoints can exchange a message through the ciphertext relay and that a removed endpoint cannot decrypt messages sent after removal.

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
- [x] Integrate those contracts with the existing hook approval worker and quarantine/recovery paths. The resident operation returns the deterministic effect digest, the `/v1/agent-network/hooks/effect` route records an encrypted prepare receipt, and digest-bound `submit`/`receive` transitions are restart-safe and terminal. Invalid bindings and plaintext content classes fail closed. The worker handoff is intentionally receipt-driven, so a crash resumes from `prepared` or `submitted` without re-authorizing or duplicating an effect.
- [ ] Exercise a complete approved send and receive between installed clients. Connect the durable prepare receipt to encryption and relay submission, retry with the same bound identity, and acknowledge only after the recipient authenticates and admits the message. Receipt state transitions have focused coverage. The installed transport and endpoint handoff still require evidence.

## Dashboard/Desktop

- [x] Add enabled-alpha-only navigation, lazy `/networks` loading, and stable deep-link denial.
- [x] Add dedicated `/networks/new`, `/networks/join`, and `/networks/:networkId` route workspaces behind the same alpha/toggle gate.
- [x] Build identity, pairing, QR/deep-link, create/join, review, fingerprint, recovery, activity, agents, context, work, policy, and audit views. Guard now persists a bounded encrypted roster, offers a public-key registration form, requires paired public-key fingerprints for envelope admission, exposes join/recovery/audit/member routes, and renders the six-section workspace with signed invite JSON, QR handoff, member review, context/work review, and digest-only audit events. Broker exposes owner-scoped runtime connection roster data.
- [x] Add health/trust/capability metadata, tray counts, secure-storage diagnostics, restart behavior, notification privacy, accessibility, narrow-window, reduced-motion, and stable deep-link denial. Stable denial, alpha/toggle metadata, provisioned capability status, encrypted-storage/work/hook counts, narrow-window layout, QR rendering, exact join-link parsing, authenticated handoff, tray count labels, notification privacy, diagnostic directory permissions, and forced-colors styles are covered by focused tests. Installed Desktop diagnostics remain a release qualification step.

## CIGAR and work

- [x] Define encrypted context package metadata and quarantine proposal admission.
- [x] Wire package encryption, Admit/Reject/Report, provenance, and revocation to the CIGAR runtime. Guard persists encrypted package metadata and has restart-safe local Admit/Reject/Report transitions. The isolated CIGAR worktree exposes bounded `HostCommand::ReportProposal`, `NetworkContextSubmit`, and `NetworkContextReview` commands backed by an opaque `NetworkContextQuarantine` with terminal Admit/Reject/Report states, plaintext-field rejection, durable checkpoint restore, and SQLite journal coverage. `host_admit_network_context_source` now requires the local package to be admitted and routes decrypted host-owned documents through the existing CAS/provenance authority. Admission remains host-only and never mutates source authority on Reject or Report.
- [x] Implement bounded Plan/Run delegation with capability packs, budgets, deadlines, pause/stop/cancel/expiry/result artifacts. Guard validates the bounded work contract, persists idempotent work records, returns `awaiting_approval` without executing, exposes redacted work status, and supports approval-bound start, pause, stop, cancel, expiry, and result-digest transitions. Reuse CIGAR’s existing `host_bind_execution`/`host_take_execution_handoff` for the final context-to-effect handoff. No Network route creates a second execution authority.
- [x] Keep execution behind ordinary Guard approval and defer Automerge until protocol gates pass. Network work transitions require approval and CIGAR handoff digests, and no Network route dispatches an effect.

## Analytics/GTM

- [x] Add Portal `agent_network_*` consented taxonomy, allowlists, data-layer resets, and replay-safe tests.
- [x] Add Broker authority event union, deterministic idempotency, and redacted transition logging.
- [x] Build the alpha activation, collaboration, delivery, recovery, and pipeline-health surfaces. Portal exposes a stable projection contract and an admin Agent Networks panel at `/api/admin/guard/agent-networks/analytics`, with explicit unavailable/degraded states. Broker exposes a bounded, idempotent redacted projection at `/api/v1/agent-network/analytics/projection`, protected by `REGISTRY_BROKER_AGENT_NETWORK_ANALYTICS_KEY`. Production still needs the environment value and GTM destination configuration during rollout.
- [x] Compute D1/D7/D30 cohorts from timestamped durable Broker authority events for the alpha projection. The redacted `hol.agent_network_authority_events` table, HMAC-derived cohort subject key, idempotent repository projection, and timestamp reducer now survive Broker restarts without storing raw runtime or message identifiers. `cohortMetricsAvailable` remains false until the live deployment has qualified the configured salt and cohort behavior.
- [x] Prove analytics/vendor outage cannot block product behavior with a throwing-transport test.

## Release verification

- [x] Run focused Rust/Python/TypeScript/Broker/Portal/accessibility/interoperability tests. Guard contract, local runtime, hook, MLS, dashboard, and release-gate tests pass with the Xcode SDK. Broker Jest E2EE, authority, Postgres HTTP, A2A SDK, and fault-campaign suites pass. Portal Vitest, the full 77-test CIGAR broker suite, and Desktop focused frontend/Rust checks pass. The generated command catalog was staged from canonical sources in ignored build projections.
- [ ] Repeat the interoperability matrix against the deployment artifact after packaging. Two isolated instances of the published macOS alpha reproduced a join failure. The owner issued a signed invite, but the recipient rejected its 86-character signature before decoding it. The native join regression exercises the corrected encoding bound, signature verification, and idempotent retry. Repeat the join with a wheel containing the fix, then qualify approval and encrypted delivery across installed clients.
- [ ] Verify packaged/installed alpha and stable artifacts, including signed capability trust-bundle qualification. The published macOS arm64 alpha `3.62.0a57` (build `7826123b65af`, wheel SHA-256 `b3277b2ac3f28d44c32707054f325506ce42f4fd7cffb805c44268336a68dd51`) installed in an isolated Python 3.12 environment. Its native config loader reports eligibility with the feature off by default and honors a fixture opt-in. Its authenticated local status route reports the off and on states correctly. The capability route returns `403` while disabled and `503` without a provisioned assertion after opt-in. A locally built stable `3.61.0` wheel (build `a839f6116933`, wheel SHA-256 `96ec850935e7fc41c7342d761530b837f60dcae6abfb17cea0419b839810c275`) omits both feature fields and returns `404` on both routes before and after the same fixture opt-in. Still required are generic denial on disabled capability discovery, approval-gated toggle verification, installed interoperability and Desktop checks, and signed capability verification against the Broker trust bundle.
- [x] Run no-plaintext and public-surface scans over the complete dedicated-worktree diffs. The scan found only the intentionally isolated legacy `agent_network_messages.content_text` schema and test fixtures that assert plaintext rejection.
- [ ] Complete review threads, rollout docs, merge gates, and deployment evidence through `github-pr-review-loop`. Guard's implementation merged in #9023. Retain the installed qualification receipts and rollout smoke results before checking this item.
