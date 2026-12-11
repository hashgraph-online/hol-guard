# Guard Agent Networks alpha TODO

Every item is release-gated. A checked item needs code and focused evidence. Stable artifacts must remain inert.

Guard's native pairing and membership relay are merged. Desktop includes the exact `hol-guard-desktop://networks/join` deep link and authenticated `/networks/join` handoff. The opt-in Guard runtime uses OpenMLS. The alpha release remains gated on paid enrollment, the approved end-to-end hook and CIGAR flow, and the deployed trust and analytics checks below.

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
- [x] Connect the OpenMLS state machine to the native Network lifecycle. PR #9386 packages the optional feature only into canonical alpha artifacts, persists an owner group in encrypted local state, exposes key-package and authenticated Welcome exchange, returns add-member commits for existing members, provides an owner removal-commit route, and provides local encrypt/decrypt routes that persist the group snapshot. Installed two-endpoint removal qualification remains a release gate.
- [ ] Verify two installed endpoints exchange a message through the ciphertext relay and prove a removed endpoint cannot decrypt post-removal traffic. The signed macOS arm64 `3.63.0a8` wheel and Desktop Core runtime passed signed membership changes with three peers. Two installed endpoints exchanged MLS ciphertext in both directions through the Broker HTTP routes backed by disposable PostgreSQL and a test signer. The removed peer could not decrypt new traffic. Repeat on the deployed relay with its trust bundle before closing this item.

## Broker

- [x] Add alpha capability verification before Network body validation.
- [x] Add ciphertext-only Network envelope persistence and accepted/decrypted/displayed/acknowledged receipt states.
- [x] Keep the legacy text mailbox isolated from Network routes.
- [x] Add quotas, rate limits, retention, purge, and idempotency enforcement.
- [x] Add replay and malicious-broker tests. Guard’s local replay ledger rejects stale epochs, idempotency reuse, message-id reuse, and preserves those indexes across restart. Broker contract and HTTP integration coverage now exercises capability-before-body ordering, expired and stable assertions, detached release-signature verification, strict plaintext rejection, ciphertext-only persistence, duplicate delivery, and idempotency conflict. The Postgres integration suite is skipped when `AGENT_NETWORK_TEST_POSTGRES_URL` is absent.
- [x] Add runtime, grant, lease, retry, owner, and A2A stable-denial tests. Broker feature-off and capability-denial contract tests pass. The existing Postgres integration suite covers pairing, bearer scope, owner isolation, lease fencing, retry-safe mailbox behavior, A2A sender spoof protection, and stable denial. Network-specific HTTP cases share that suite.

## Guard and hooks

- [ ] Qualify native registration on the installed alpha. Agents offers a Broker quote, explicit credit confirmation, and owner-only registration status. The native handlers reuse managed egress, retain the full Registry identity, and keep the existing scoped pairing flow. Browser fixtures cover declined input, exact retries after expiry, reload of a known pending registration, credit holds, and delayed responses. Verify an interrupted enrollment and an insufficient balance through the installed build and live Broker before closing this item.
- [ ] Qualify automatic delivery of retained signed membership updates through the Broker with installed endpoints and the deployment trust bundle. The Dashboard supports optional scoped relay pairing and owner-confirmed recipient addresses. Guard associates the address with the validated MLS device in the same encrypted write as the membership change. The daemon drains the encrypted outbox and polls for membership updates only for active paired Networks. The signed invite and manual membership-update paths remain available offline.
- [ ] Connect approved outbound hook receipts to Broker delivery and local CIGAR admission. The resident heartbeat reads context ciphertext through the existing Broker inbox, verifies the current MLS peer and signed delivery, and acknowledges decryption after encrypted quarantine and the receive ratchet are saved. It retries the display receipt after successful admission to an approved CIGAR scope. Expiring the local evidence preserves the pending receipt for the remaining relay envelope lifetime. See `rust/crates/guard-runtime/src/agent_network_local/broker/membership.rs` and `agent_network_local/context.rs`. Qualify the full path with two real agents, an approved send, recipient quarantine, a durable acknowledgment, and a display receipt after admission.
- [x] Add native status, encrypted local identity state, create, send/receive admission, and typed hook-review methods. Broker owns delivery/decrypted/displayed/acknowledged receipt endpoints.
- [x] Add typed prepare/submit/receive/context-proposal/delegation/execute hook-effect contracts.
- [x] Bind Allow once/Always allow inputs to Network, recipient, capability, content class, policy generation, and effect digest in the shared contract.
- [x] Integrate those contracts with the existing hook approval worker and quarantine/recovery paths. The resident operation returns the deterministic effect digest, the `/v1/agent-network/hooks/effect` route records an encrypted prepare receipt, and digest-bound `submit`/`receive` transitions are restart-safe and terminal. Invalid bindings and plaintext content classes fail closed. The worker handoff is intentionally receipt-driven, so a crash resumes from `prepared` or `submitted` without re-authorizing or duplicating an effect.

## Dashboard/Desktop

- [x] Add enabled-alpha-only navigation, lazy `/networks` loading, and stable deep-link denial.
- [x] Add dedicated `/networks/new`, `/networks/join`, and `/networks/:networkId` route workspaces behind the same alpha/toggle gate.
- [x] Build identity, pairing, QR/deep-link, create/join, review, fingerprint, recovery, activity, agents, context, work, policy, and audit views. Guard now persists a bounded encrypted roster, offers a public-key registration form, requires paired public-key fingerprints for envelope admission, exposes join/recovery/audit/member routes, and renders the six-section workspace with signed invite JSON, QR handoff, member review, context/work review, and digest-only audit events. Broker exposes owner-scoped runtime connection roster data.
- [x] Add health/trust/capability metadata, tray counts, secure-storage diagnostics, restart behavior, notification privacy, accessibility, narrow-window, reduced-motion, and stable deep-link denial. Stable denial, alpha/toggle metadata, provisioned capability status, encrypted-storage/work/hook counts, narrow-window layout, QR rendering, exact join-link parsing, authenticated handoff, tray count labels, notification privacy, diagnostic directory permissions, and forced-colors styles are covered by focused tests. Installed Desktop diagnostics remain a release qualification step.

## CIGAR and work

- [x] Define encrypted context package metadata and quarantine proposal admission.
- [x] Wire package encryption, Admit/Reject/Report, provenance, and revocation to the CIGAR runtime. Guard persists encrypted package metadata and has restart-safe local Admit/Reject/Report transitions. The isolated CIGAR worktree exposes bounded `HostCommand::ReportProposal`, `NetworkContextSubmit`, and `NetworkContextReview` commands backed by an opaque `NetworkContextQuarantine` with terminal Admit/Reject/Report states, plaintext-field rejection, durable checkpoint restore, and SQLite journal coverage. `host_admit_network_context_source` now requires the local package to be admitted and routes decrypted host-owned documents through the existing CAS/provenance authority. Admission remains host-only and never mutates source authority on Reject or Report.
- [ ] Verify reviewed evidence from the installed alpha Guard and CIGAR worker. The native tests cover an encrypted package, explicit local preview, scope-bound admission, and content-key removal. The worker tests cover altered evidence and replay. Qualify admission through the signed worker and verify which agents can retrieve the evidence from the selected scope after restart and membership changes.
- [x] Implement bounded Plan/Run delegation with capability packs, budgets, deadlines, pause/stop/cancel/expiry/result artifacts. Guard validates the bounded work contract, persists idempotent work records, returns `awaiting_approval` without executing, exposes redacted work status, and supports approval-bound start, pause, stop, cancel, expiry, and result-digest transitions. Reuse CIGAR’s existing `host_bind_execution`/`host_take_execution_handoff` for the final context-to-effect handoff. No Network route creates a second execution authority.
- [x] Keep execution behind ordinary Guard approval and defer Automerge until protocol gates pass. Network work transitions require approval and CIGAR handoff digests, and no Network route dispatches an effect.

## Analytics/GTM

- [x] Add Portal `agent_network_*` consented taxonomy, allowlists, data-layer resets, and replay-safe tests.
- [x] Add Broker authority event union, deterministic idempotency, and redacted transition logging.
- [x] Build the alpha activation, collaboration, delivery, recovery, and pipeline-health surfaces. Portal exposes a stable projection contract and an admin Agent Networks panel at `/api/admin/guard/agent-networks/analytics`, with explicit unavailable/degraded states. Broker exposes a bounded, idempotent redacted projection at `/api/v1/agent-network/analytics/projection`, protected by `REGISTRY_BROKER_AGENT_NETWORK_ANALYTICS_KEY`. Production still needs the environment value and GTM destination configuration during rollout.
- [x] Compute D1/D7/D30 cohorts from timestamped durable Broker authority events for the alpha projection. The redacted `hol.agent_network_authority_events` table, HMAC-derived cohort subject key, idempotent repository projection, and timestamp reducer now survive Broker restarts without storing raw runtime or message identifiers. `cohortMetricsAvailable` remains false until the live deployment has qualified the configured salt and cohort behavior.
- [x] Prove analytics/vendor outage cannot block product behavior with a throwing-transport test.

## Release verification

- [x] Run focused Rust/Python/TypeScript/Broker/Portal/accessibility/interoperability tests. Guard contract, local runtime, hook, MLS, dashboard, and release-gate tests pass with the Xcode SDK. Broker Jest E2EE, authority, Postgres HTTP, A2A SDK, and fault-campaign suites pass. Portal Vitest, the full 77-test CIGAR broker suite, and Desktop focused frontend/Rust checks pass. The generated command catalog was staged from canonical sources in ignored build projections. The reviewed Guard head also passes required CI and the cargo-deny supply-chain gate after removing an obsolete advisory exception.
- [x] Repeat the interoperability matrix against packaged artifacts. The signed macOS arm64 wheel and Desktop Core from [Guard 3.63.0a11](https://github.com/hashgraph-online/hol-guard/releases/tag/alpha%2Fv3.63.0a11) passed the A2A and MCP checks below.
- [ ] Verify packaged/installed alpha and stable artifacts, including signed capability trust-bundle qualification. Stable `3.62.0` denied access on opted-in alpha profiles on macOS arm64, Windows arm64, and Linux arm64 and x86_64. Returning to alpha recovered the device identity and Network. Repeat enrollment with the deployment trust bundle and verify expiry and revocation before closing this item.
- [x] Run no-plaintext and public-surface scans over the complete dedicated-worktree diffs. The scan found only the intentionally isolated legacy `agent_network_messages.content_text` schema and test fixtures that assert plaintext rejection.
- [ ] Complete review threads, rollout docs, merge gates, and deployment evidence through `github-pr-review-loop`. The initial relay and Desktop handoff changes passed review and merged. The handoff is available in Desktop 3.0.154. Close this item after the remaining changes merge and the deployed relay, alpha artifacts, and analytics projection pass live verification.

### Packaged interoperability evidence

The [publication run](https://github.com/hashgraph-online/hol-guard/actions/runs/48853562912) built `3.63.0a11` from `d6702a2e562c44da87c27ce4cd1f87f8b3672d79`. The [macOS Core](https://github.com/hashgraph-online/hol-guard/actions/runs/48863563749) and [Linux Core](https://github.com/hashgraph-online/hol-guard/actions/runs/48863568209) artifacts passed provenance, manifest and bundled-runtime verification.

The native runtime in the Linux x86_64 Core executable matched the runtime in the installed Linux wheel `hol_guard-3.63.0a11-py3-none-manylinux_2_17_x86_64.whl` byte for byte. Both runtime files had SHA-256 `33fc87bc63b008a81540500c8c9c02723d4a0221fb61bb1ef0e88a5f82f51dfb`.

- Both macOS runtimes passed all 880 cases in `tests/fixtures/mcp_sensitive_read/parity_vectors.json` with Networks enabled. Hook checks covered default-off denial, deterministic preparation, refusal to submit without approval and content-free receipt.
- Both sent encrypted context through a local HTTP relay backed by disposable PostgreSQL. The A2A SDK read the advertised agent card, and a task lookup using the encrypted message ID disclosed no task or ciphertext. The recipient quarantined the document. Repeated acknowledgments preserved the first receipt without recording a display.
- The signed macOS Core also passed three-member key updates, bidirectional ciphertext delivery, removal retry and denial of decryption after removal. The relay used a test signing key. Production enrollment remains open.

The native enrollment and membership changes passed 20 focused runtime tests, including encrypted grant storage, local Dashboard authorization, owner routing, and restart-safe MLS receipts. Chromium fixtures at 375 px and 1280 px verified one-use pairing input, manual fallback, address confirmation, and stable denial. Qualify the same flow on the installed alpha with the deployment trust bundle.
