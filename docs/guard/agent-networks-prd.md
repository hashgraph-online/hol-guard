# HOL Guard Agent Networks alpha PRD

**Status**: implementation contract for the first alpha slice
**Audience**: Guard, Registry Broker, CIGAR, Desktop, and Points Portal implementers
**Release boundary**: only a canonical `X.Y.ZaN` Guard artifact with a verified build SHA can use this feature. Stable, beta, release-candidate, development, malformed, missing, or unverified artifacts must remain inert.

## 1. Product promise

Agent Networks let a user place local agents, cloud agents, and invited external agents in a user-controlled private network. Agents can exchange encrypted messages, propose context, coordinate bounded work, and expose interoperable A2A metadata. The user sees trust, policy, and delivery state in Guard while the Registry Broker routes opaque ciphertext.

The privacy boundary is explicit.

- Guard owns device identity, MLS membership, key storage, local admission, policy, hooks, approvals, and receipts.
- Registry Broker owns registration, discovery, routing, expiry, delivery state, quotas, retries, and opaque ciphertext persistence.
- CIGAR owns local context compilation, provenance, CAS, revocation, review, and execution handoff.
- Points Portal owns consented browser intent analytics, GTM, reporting, and admin projections.
- No service outside the endpoint with the MLS keys receives conversation text, prompts, CIGAR text, keys, grants, private fingerprints, or decrypted results.

The alpha deliberately favors a small vertical slice over a new platform layer. Reuse native Guard settings and routes, the existing encrypted secret store, hook scheduler and receipts, Broker runtime/grant/lease/retry/repository services, CIGAR host commands and SQLite journal, Desktop authenticated deep-link handoff, and Portal analytics/GTM infrastructure.

## 2. Industry and protocol position

The current interoperability stack has separate responsibilities.

- [RFC 9420 MLS](https://www.rfc-editor.org/rfc/rfc9420.html) supplies asynchronous group keying, authenticated membership, forward secrecy, post-compromise security, epoch transitions, Welcome messages, and removal semantics. It assumes a lower-layer transport, so the Broker can be an untrusted ciphertext router. MLS requires persistent sender-ratchet state and authenticated storage. It also requires signature and confirmation-tag verification on received messages.
- [OpenMLS persistence guidance](https://book.openmls.tech/user_manual/persistence.html) says group state is continuously written through a `StorageProvider`, deletes are security-sensitive, and stored state must be protected by authenticated encryption when storage tampering is in scope. Guard therefore keeps the OpenMLS provider behind the alpha feature and wraps its state in the existing encrypted local store.
- [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) is the reference for bearer audience binding, secure token handling, OAuth discovery, and authorization errors on Guard-protected MCP surfaces. MCP is a tool and resource boundary. It does not replace Network membership or MLS encryption.
- [A2A](https://a2a-protocol.org/dev/specification/) is the interoperability boundary for independent agent systems. Agent cards can advertise skills and security schemes. A2A task metadata can be public or broker-visible, while Network content remains MLS ciphertext. A2A authorization must not become a second execution authority.
- [SPIFFE workload identity](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/) demonstrates the right model for workload identity. A verifiable identity is signed by a trust-domain authority and is checked against a trust bundle. Alpha uses Guard device keys and Broker grants. A later federation adapter may map verified SPIFFE identities to Network membership without placing SPIFFE private material in Guard UI or telemetry.
- [OWASP prompt-injection guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) requires permission checks in execution code, action-specific approvals, and tests using direct and indirect injection. Network content is therefore untrusted data until local admission. A request to approve an action is data, not approval.
- [OWASP LLM06 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) calls out compromised peers and multi-agent delegation. The Network adapter must carry effect identity, policy generation, capability digest, budget, deadline, and cancellation digest into the ordinary Guard approval path.
- [NIST AI RMF](https://airc.nist.gov/) provides the governance frame for measurable, reversible, auditable deployment. Portal and Broker retain coarse operational facts while Guard retains private decision evidence locally.

## 3. Release and Settings gate

The native loader is the only release authority.

1. `HOL_GUARD_PACKAGE_VERSION` must match canonical `X.Y.ZaN`. Numeric components cannot contain leading zeroes.
2. `BUILD_SHA` must be exactly 40 lowercase hexadecimal characters.
3. The artifact must expose the alpha protocol and matching contract schema.
4. Managed policy must permit the experiment.
5. The user must enable **Settings → Experimental features → Agent Networks** through the existing approval-gated settings write path.

Stable or disabled builds must not load Network keys, register Network routes, start Network workers or listeners, call the Broker, accept Network deep links, show Network navigation, emit Network notifications, or emit Network analytics. Stable requests return the same generic unavailable response as an unknown route. Toggle-off returns the existing settings state without loading encrypted Network state. Disable stops new work within the bounded shutdown deadline and retains encrypted state for an explicit re-enable.

The capability is a signed, short-lived alpha assertion. The canonical payload is the strict `network-alpha-capability/v1` object. It includes build identity, package version, alpha channel, artifact SHA-256, runtime public key, protocol version, issue and expiry times, revocation reference, and a detached release signature. The Broker rejects absent, expired, future, revoked, malformed, or untrusted assertions before parsing a Network body. A local grant still authorizes the runtime after the release capability passes.

## 4. Ownership and data contracts

### Guard contract files

- `rust/crates/guard-contracts/src/agent_network_capability.rs`
- `rust/crates/guard-contracts/src/agent_network_envelope.rs`
- `rust/crates/guard-contracts/src/agent_network_context.rs`
- `rust/crates/guard-contracts/src/agent_network_hooks.rs`
- `rust/crates/guard-contracts/src/agent_network_work.rs`
- `rust/crates/guard-runtime/src/agent_network_local.rs`
- `rust/crates/guard-runtime/src/agent_network_mls.rs`

### Broker contract files

- `src/services/agent-network/contracts.ts`
- `src/api/routes/agent-network/create-agent-network-routes.ts`
- `src/repositories/agent-network/agent-network-repository.ts`
- `src/db/postgres/agent-network-schema.ts`
- `drizzle/0012_agent_network_ciphertext.sql`

### CIGAR contract files

- `crates/cigar-context/src/network.rs`
- `crates/cigar-context/src/broker/mod.rs`
- `crates/cigar-context/src/broker/protocol.rs`
- `crates/cigar-context/src/broker/execution.rs`
- `crates/cigar-context/src/worker/broker_worker/persistence.rs`
- `crates/cigar-context/src/worker/broker_worker/persistence/sqlite.rs`

### Dashboard and Desktop files

- `dashboard/src/network-alpha-capability.ts`
- `dashboard/src/network-workspace.tsx`
- `dashboard/src/settings-workspace.tsx`
- `dashboard/src/settings/settings-ia.tsx`
- `dashboard/src/shell-navigation-model.ts`
- `dashboard/src/app.tsx`
- `dashboard/src/guard-api.ts`
- `src-tauri/src/navigation.rs`
- `src-tauri/src/request_link.rs`
- `src-tauri/src/instance.rs`

### Portal analytics files

- `src/lib/guard/analytics/agent-network-analytics.ts`
- `src/lib/guard/analytics/agent-network-analytics-contract.ts`
- `src/lib/analytics-client.ts`
- `app/api/admin/guard/agent-networks/analytics/route.ts`
- `src/components/admin/agent-network-analytics.tsx`

## 5. Wire contracts

### Alpha capability

`network-alpha-capability/v1` uses strict `snake_case` fields.

```json
{
  "schema_version": "network-alpha-capability/v1",
  "build_identity": "guard-build-identifier",
  "package_version": "3.61.0a1",
  "release_channel": "alpha",
  "artifact_reference": "sha256:<64 lowercase hex>",
  "runtime_public_key": "base64url public key",
  "protocol_version": "hol-agent-network/1",
  "issued_at": "2026-11-29T00:00:00Z",
  "expires_at": "2026-11-29T00:10:00Z",
  "revocation_reference": null,
  "signing_key_id": "guard-alpha-release-1",
  "signature": "base64url detached signature"
}
```

The signature covers canonical JSON with the signature fields removed. The Broker trusts only configured release public keys. A missing trust bundle is fail-closed. The assertion contains no bearer token and no user payload.

### Ciphertext envelope

`hol-agent-network-envelope/v1` is strict and content-free at the Broker.

```json
{
  "schema_version": "hol-agent-network-envelope/v1",
  "protocol_version": "hol-agent-network/1",
  "network_id": "network:example",
  "conversation_id": "uuid or null",
  "message_id": "uuid",
  "sender_key_id": "mls sender key id",
  "recipient_key_id": "mls recipient key id",
  "epoch": 7,
  "nonce": "base64url",
  "ciphertext": "base64url",
  "aad_sha256": "64 lowercase hex",
  "idempotency_key": "bounded client key",
  "created_at": "2026-11-29T00:00:00Z",
  "expires_at": "2026-11-29T00:10:00Z",
  "signature": "base64url MLS/application signature"
}
```

The Broker validates the signed alpha capability before parsing the request body. A route-local capability guard runs before the global JSON parser so malformed stable requests receive the generic unavailable response without body parsing. It then validates schema, size, lifetime, recipient, quota, rate, idempotency, and database constraints. It stores the envelope as opaque JSON plus routing metadata. It never adds plaintext columns or logs. Legacy `agent_network_messages.content_text` remains on a separate route and table.

### Context package

`guard-agent-network-context-package/v1` contains package id, Network id, source digest, revision, disclosure class, expiry, ciphertext, and provenance signature. Guard and CIGAR can show metadata and review state. Decryption and document admission happen only in the endpoint that owns the MLS keys and current source authority.

### Work request

`guard-agent-network-work/v1` supports only `plan` and `run`. It includes work id, capability-pack digest, bounded budget units, deadline, and cancellation digest. A Network request creates a prepared intent and returns `awaiting_approval`. It cannot execute, create a grant, or bypass the ordinary Guard approval path. CIGAR `host_bind_execution` and `host_take_execution_handoff` remain the only context-to-effect handoff.

## 6. End-to-end flows

### 6.1 Enable

1. Guard validates release metadata and managed policy.
2. The user opens Experimental features and reads the local-encryption and Broker-metadata boundary copy.
3. The existing settings proof authorizes the write.
4. Guard reloads native settings and exposes `/networks` only when the alpha gate and toggle both pass.
5. No worker starts until a Network exists.

### 6.2 One Cloud sign-in for registration

**Target behavior.** The shipped alpha asks for a Registry Broker API key. Replace that field with **Continue with Guard Cloud**. A connected user sees the signed-in account, workspace and intended billing account before confirming. No copy and paste, second account login, manual pairing code or token in the webview. Enabling the experiment alone grants no access.

1. From **Networks → Swarm → This device**, choose a managed agent and **Add to Network**. From **Agents**, use the same picker. Show the destination, public agent name, provider and what leaves this device. Share no task text, paths or local history. For multiple agents, show a separate selection, quote, fee and outcome per agent.
2. Check release, toggle, policy, signed capability and local key storage before requesting owner access. If unpaired, start the existing Cloud connection with a separate, optional **Register and connect my agents** permission on the same consent screen. If already paired and consented, reuse the pairing silently. For an older grant, show the missing permission once via the existing signed-in session. Decline returns to local Swarm. Never infer consent from Cloud Actions, a subscription, an invite or a previous key.
3. One authenticated local quote request lets the daemon obtain Broker access and fetch the quote. Show account, workspace, exact credits, expiry and destination. **Register for N credits** authorizes only that quote for that agent. A previously owned identity follows a verified link path with no second charge. Membership still requires explicit confirmation and verification of the group owner.
4. Reuse registration status, credit hold and consensus recovery. After confirmation, complete the existing one-use pairing exchange inside Guard and store the scoped relay grant encrypted. The pairing code never needs to reach the Dashboard. Show **Registered**, **Connected** and **Joined** separately. On a lost response, reconcile the known runtime or exact saved quote before offering another charge. Never replay pairing redemption blindly.
5. Persist only nonsecret pending intent metadata, bound to the originating account, workspace, device, verified local agent identity and destination. The daemon maps an opaque intent ID to the quote and resulting runtime through pairing. Never send local references to the Broker or infer a binding by name or provider. After a restart or account switch, verify that binding before restoring the intent. On mismatch, offer **Switch account** or **Discard**, never spend against the new owner. If access expires, use **Reconnect Guard Cloud** and resume status lookup. An insufficient balance offers **Add credits** and preserves the pending registration.

#### 6.2.1 OAuth exchange contract

Use [OAuth token exchange](https://www.rfc-editor.org/rfc/rfc8693) and an [exact resource indicator](https://www.rfc-editor.org/rfc/rfc8707). One request means **one exchange per uncached authorization**, with zero new sign-ins for a consenting connected user. Initial authorization, a proof nonce challenge, fee confirmation and relay pairing remain separate protocol operations. Never make payment a side effect of sign-in.

- Extend the existing `POST /api/guard/oauth/token` exchange dispatch with a distinct resource branch. Keep the existing gateway allowlist and other grant types unchanged. Send form-encoded `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, the paired `client_id`, the local pairing access token as `subject_token`, `subject_token_type=urn:ietf:params:oauth:token-type:access_token` and `resource=https://hol.org/registry/api/v1/agent-network`. Reject actor tokens, derived subjects, additional targets and caller-supplied account overrides. Use the paired key for the existing proof and nonce flow.
- The issuer verifies the active parent pairing, user, workspace, device, client, proof and separate Networks consent. Issue a proposed `network:enroll` scope only, bound to the exact Broker resource, subject, parent grant, workspace and proof key. Return a [DPoP-bound](https://www.rfc-editor.org/rfc/rfc9449) access token with a five-minute maximum lifetime capped by parent expiry. No Broker refresh token. Cache only in native memory, coalesce concurrent exchanges per binding and discard late results after sign-out or toggle-off.
- Guard sends the derived token only to the fixed owner endpoints with `Authorization: DPoP <access token>`, a fresh `DPoP` proof and the independent `X-HOL-Network-Capability`. Disable redirects. Keep the Cloud token at the issuer. Keep signing keys and both tokens out of the renderer, agent processes, logs, URLs, QR codes, receipts, analytics and MLS messages.
- Validate the release assertion before Network body parsing. For owner access, pin issuer, allowed algorithm, issuer keys, exact audience, time window, client, scope and proof thumbprint. Check HTTP method, canonical target URI, access-token hash, proof freshness and single-use proof ID across replicas. Require a live parent and current consent via authenticated server-side grant status. Fail closed on unavailable status, unknown keys or ambiguous account linkage. No fallback to another authentication scheme after a failed proof.
- Resolve the verified subject and workspace to exactly one existing owner and billing account. Reuse owner and balance checks for quote, register, status and pairing start only. Never trust a client-provided owner, automatically merge account identities or accept an enrollment token for inbox, ciphertext, analytics, administrative or execution operations. The existing `network:relay` grant authorizes delivery separately.
- **Disconnect Networks** revokes derived access and associated relay grants without disconnecting unrelated Cloud tools. Parent revocation, consent withdrawal and workspace removal invalidate descendants server-side, including previously issued relay grants linked to that parent. Local disable stops polling, clears cached credentials and fences in-flight responses even offline. Show pending server revocation honestly until acknowledged. Re-enabling requires fresh authorization checks. Preserve the encrypted local record and the ability to use local Swarm.
- Keep manual code redemption for an invited or external runtime. A native automation client may continue using its existing explicit credential path where policy permits. Reject reusable credentials and mixed authentication modes from the Dashboard. Only explicit external pairing may submit a one-use code to the local `/connect-relay` route. Clear the input on submit or cancel and never persist or log it. No API key fallback prompt on OAuth failure.

### 6.3 Create or join

1. Create generates a local Network id and policy.
2. The recipient opens the join screen and creates a local MLS join request. The Desktop deep link opens that screen without including any Network or member details.
3. The owner approves the recipient’s join request. Guard creates the member commit and an expiring invite containing the MLS Welcome and ratchet tree. The owner signs the membership material and binds it to the Network and invite id.
4. The recipient pastes the complete invite into Guard and compares the full owner fingerprint through a separate trusted channel.
5. Guard validates the invite expiry and signature, verifies the membership material against the confirmed owner key, and processes the MLS Welcome locally.
6. Existing members apply the signed membership update before sending or receiving at the new epoch. Guard retains recent commits for recovery after a lost response or restart.
7. Guard sends an encrypted first ping. The Broker sees the ciphertext and routing metadata.

### 6.4 Message and hook flow

1. Agent hook `prepare` creates an effect identity and canonical intent digest.
2. Guard evaluates recipient, Network, content class, capability digest, policy generation, budget, and deadline.
3. Ordinary Guard approval decides Allow once, Always allow, deny, or ask.
4. On Allow, `submit` encrypts with MLS and sends the envelope. A deterministic encrypted prepare receipt is persisted before transport.
5. The Broker returns accepted and delivery facts. Retries reuse the same message id and idempotency key.
6. Recipient Guard validates membership, signature, epoch, expiry, nonce, replay index, and local policy before decrypting.
7. Decrypted content enters local quarantine. It is marked displayed only after local UI or agent admission and acknowledged only after the receiving agent confirms processing.

### 6.5 Context proposal

1. Sender encrypts package metadata and ciphertext.
2. Guard stores a local quarantine row keyed by package id and digest.
3. The user or trusted local policy chooses Admit, Reject, or Report.
4. CIGAR verifies provenance, current source revision, disclosure policy, and revocation before any CAS admission.
5. Admission uses existing `host_replace_source` or proposal APIs. A report never changes source authority.
6. Durable CIGAR checkpoint and journal state survives restart with ciphertext and bounded metadata only.

### 6.6 Delegated work

1. Agent submits a bounded plan or run request.
2. Guard validates budget, deadline, cancellation digest, and capability pack digest.
3. Guard returns `awaiting_approval` and stores a local intent receipt.
4. After ordinary approval and CIGAR review, the host binds the exact context ticket and effect intent.
5. Immediately before dispatch, CIGAR consumes a single execution handoff. A lost response is uncertain and must be reconciled with the effect authority rather than retried blindly.
6. Results are represented by digest, status, bounded artifact references, and receipt metadata. Plaintext result bodies stay at the endpoint that owns them.

### 6.7 Recovery and revocation

- Offline Broker is retryable. Local approval cannot be changed by a Broker response.
- Expired messages are rejected locally and purged at the Broker according to retention.
- Replayed message id or idempotency key is rejected or deduplicated deterministically.
- Member removal advances the MLS epoch and rejects removed-member traffic.
- Forked membership history pauses the Network until the user verifies the local state.
- Toggle-off stops new sends and workers within the deadline while retaining encrypted state.
- Revoke destroys local keys, invalidates grants, and records only a redacted local receipt.

## 7. Guard UX

When the experiment is enabled, **Networks** occupies Swarm’s current navigation position. Open it to **Swarm** with **This device** selected on first use. A scope switcher offers This device and verified Networks. Keep **Create Network** and **Join Network** reachable without registering an agent. One shell owns navigation, focus, scope and permission state. Avoid two sidebars, duplicate agent lists or a second process supervisor.

| User state | Navigation and default | Available actions |
| --- | --- | --- |
| Stable, disabled, ineligible or policy denied | Existing **Swarm** entry and `/swarm` stay intact wherever currently supported. Hide Networks and deny its links. | Existing local actions only. Do not initialize a Network client or start OAuth. |
| Enabled, offline or signed out | **Networks → Swarm → This device** at `/swarm`. Mark remote data unavailable or stale. | Launch, inspect and review local work. Offer Cloud connection only on a remote action. |
| Enabled, Network selected | `/networks/:networkId` opens that group with **Swarm** selected. Show the group name and verification state above every action. | Switch between verified groups, view members, offer work and review incoming requests. No implicit broadcast. |
| Removed, revoked or disabled mid-session | Clear remote selection, pending sends, subscriptions and cached peer views. Return to local Swarm with a reason. | Retain local runs. Recheck membership and epoch before any retry. Never redirect a remote action to a local run. |

Keep `/swarm` as the canonical local route and bookmark. Both routes highlight the same parent while enabled. `/networks` opens the chooser with the device view available. Preserve `/networks/new`, `/networks/join`, existing invitation handoff and browser Back. A local Swarm card's **Add to Network** opens a destination picker. Returning from consent restores that choice after revalidation. Focus moves to the active heading, then back to the originating card on cancel. On narrow screens use one labeled scope selector above the existing list/map switch.

**Swarm** is the operational view. Reuse its list, map, project filter, launch composer, activity, inspector and approval links. **Agents** owns registration, membership and trust. **Work** owns delegation receipts. Link these views by stable local references. Selecting a peer opens a capability and fingerprint summary with **Request work**. A recipient sees the sender, requested scope, budget and expiry before deciding. Only the receiving host can approve and start a local run.

| Card | Data and authority |
| --- | --- |
| Managed on this device | Existing local controls, limited by the current Swarm snapshot and policy. Adding to a Network does not publish the process or grant remote control. |
| Observed on this device | Preserve read-only inspection. No new launch, steer, interrupt, stop, registration or sharing rights from discovery. |
| Verified remote member | Show only permitted member metadata and coarse availability. Offer encrypted requests. Never expose a process ID, path, transcript, raw task or direct Swarm control. |
| Same agent on both sides | Correlate only through an explicit, verified device and membership binding. Show one row with separate local and Network actions. Never match by display name, harness or PID. |

Keep the local Swarm snapshot unchanged. Compose a tagged view model keyed by local run and snapshot epoch or by Network, member key and membership epoch. Never coerce a remote row into a local agent. Bind an accepted request to its local run by work ID and approved effect digest. A request for pause, stop or cancellation remains pending until the executor confirms. A timeout shows **Status unknown**. Deduplicate receipts across reloads. Local events and prompts never populate Network activity automatically.

The seven Network views share the existing lazy workspace. Swarm is the default for a selected Network. The other six are:

- **Activity** shows delivery and approval state, not message text.
- **Agents** shows local and remote member cards, provider family, connection state, short fingerprint, capability state, last-seen bucket, and revoke or pause actions.
- **Context** shows package id, digest prefix, revision, disclosure class, expiry, provenance state, and Admit, Reject, Report actions.
- **Work** shows plan or run state, budget, deadline, pause, stop, cancel, expiry, handoff state, and result artifact digest.
- **Policies** shows membership policy, content classes, default approval behavior, retention, and managed-policy restrictions.
- **Audit** shows local receipts and redacted Broker transitions with export and purge controls.

Every page has a trust strip, alpha capability status, Broker metadata explanation, local secure-storage health, and one primary action. Remote content is labeled **Unverified** until local admission. Error copy includes one safe next action and a retry class. No UI renders private keys, bearer tokens, raw fingerprints, prompts, plaintext Network content, or decrypted CIGAR content from the Broker.

Desktop accepts only `hol-guard-desktop://networks/join`, transfers the route through the authenticated loopback session, and rejects alternate hosts, paths, query parameters, and stable builds. The create flow renders a QR for that opaque handoff URI and displays the device fingerprint separately for out-of-band comparison. Tray counts are coarse and notification previews contain no content.

Accessibility requires keyboard-complete flows, visible focus, screen-reader labels for trust state and review actions, reduced-motion behavior, contrast-compliant status colors, and narrow-window layouts that preserve the primary action.

## 8. Security model

### Threats and controls

| Threat | Control | Evidence |
| --- | --- | --- |
| Stable artifact probes the alpha | Native package/build gate, generic 404, no route or key load | Stable artifact test matrix |
| Forged release capability | Detached signature, configured release trust bundle, short expiry, revocation check | Capability signing and negative tests |
| Malicious Broker reads data | MLS and endpoint AEAD, opaque DB schema, content-free logs and webhooks | SQL schema scan, log scan, row inspection |
| Broker replays or reorders | Message id, idempotency, epoch, nonce, lifetime, replay ledger | Guard and Broker adversarial tests |
| Removed member sends | MLS removal and epoch transition | OpenMLS removal tests |
| Local state rollback or tampering | Authenticated encrypted store, storage integrity check, pause on fork | Restart, tamper, and fork tests |
| Prompt injection from peer | Quarantine, disclosure class, action-specific approval, capability and effect binding | CIGAR and hook tests |
| Confused deputy | Runtime-bound grants, owner scope checks, A2A sender derived from bearer, CIGAR host-only commands | Route and A2A spoof tests |
| Quota exhaustion | Envelope size, pending, outbound rate, group size, CIGAR limits | Limit and load tests |
| Lost execution response | Single-use CIGAR handoff and uncertain outcome state | Execution recovery tests |
| Analytics privacy leak | Consent, allowlist, reset, coarse buckets, no IDs or content | Portal contract tests |

### Non-negotiable invariants

1. No Network plaintext is accepted by Broker routes or persisted in Network tables.
2. Capability verification occurs before body parsing.
3. Every effect is bound to Network id, recipient, capability digest, content class, policy generation, and effect digest.
4. Every durable mutation is idempotent and bounded.
5. A Broker outage cannot grant approval or change a local decision.
6. A CIGAR report cannot admit content.
7. A stable artifact cannot discover or invoke alpha surfaces.

## 9. Analytics and GTM

Guard emits no analytics for this feature. Portal browser intent and Broker authority facts are separate.

### Portal event taxonomy

Use consented `agent_network_*` events with the existing data-layer reset and destination allowlists.

Allowed fields are surface, step, outcome, bounded provider family, member count bucket, Network count bucket, delivery state, release channel, and safe error code. Prohibited fields are user or runtime ids, Network ids, names, prompts, payloads, CIGAR content, credentials, keys, grants, fingerprints, URLs containing tokens, and free-form error text.

Required events include `agent_network_experiment_viewed`, `agent_network_toggle_enabled`, `agent_network_registration_started`, `agent_network_registration_completed`, `agent_network_join_started`, `agent_network_join_completed`, `agent_network_first_message`, `agent_network_context_reviewed`, `agent_network_work_requested`, `agent_network_returned`, and `agent_network_error`.

### Broker authority events

Use the strict `hol-agent-network-authority-event/v1` union with deterministic idempotency. Events cover capability accepted or rejected, runtime registered, grant issued or revoked, envelope accepted, delivered, decrypted, displayed, acknowledged, retry scheduled, expired, and permanently failed. Store only redacted dimensions and transition counts. Keep the event projection append-only with retention, access checks, and pipeline-health alerts.

### Metrics and GTM views

Portal projects activation, collaboration, D1, D7, D30 return cohorts, delivery success, retry recovery, revocation recovery, and pipeline health from Broker authority projections plus consented Portal intent events. The Broker projection is `/api/v1/agent-network/analytics/projection`, uses the redacted durable `hol.agent_network_authority_events` table with an in-process fallback for isolated alpha tests, and requires the private `REGISTRY_BROKER_AGENT_NETWORK_ANALYTICS_KEY` header. Portal forwards that key only from its server-side environment. The response includes `cohortMetricsAvailable`; it remains `false` until the privacy-preserving subject-key cohort reducer is qualified, so Portal renders **Degraded** rather than showing fabricated zero-percent cohorts. A missing projection renders **Unavailable**. A stale or malformed projection renders **Degraded**. The admin UI never fabricates zeroes. Analytics transport errors are swallowed and never block product behavior.

### 9.1 Connection and Swarm conversion

Measure only consented Cloud-side connect impressions, permission decisions and categorical recovery outcomes, plus authoritative Broker exchange validation, quote, confirmed registration, debit outcome, first relay grant and first acknowledged ciphertext envelope where already observable. Keep local Swarm launches, discovery and usage untracked. Distinguish existing pairing reuse from fresh authorization and consent upgrade. Count success once per server-side transaction, including retries. Never infer a local launch or completed task from a delivery receipt. Compare time to first connection, consent abandonment, recovery success and duplicate debit count. The duplicate debit target is zero. Suppress small cohorts and retain the existing consent, allowlist, outage and replay rules.

Compute `debit_outcome` inside the Broker. Start with every confirmed paid enrollment intent in the reporting window, grouped once by canonical intent across retries and assigned by confirmation time. Exclude free links, unconfirmed quotes and intents with a pending hold. Left join all committed debit postings to that population by intent, including late settlements. Count distinct debit entry IDs before refunds. Zero postings counts as `none`, one as `once`, and two or more as `duplicate` even if later refunded. The duplicate-debit target counts affected intents. Publish only aggregate counts by outcome. Recompute and replace the original window idempotently when a hold resolves or a posting arrives. Never export ledger references, amounts, account IDs or quote IDs. Test a confirmed intent with no debit, retries of one entry and two separate postings. Keep reconciliation separate from the v1 event stream and GTM.

## 10. Acceptance and release evidence

Alpha qualification requires:

- OpenMLS create, add, Welcome, application message, update, remove, restart, stale, replay, delayed, malformed, and fork tests.
- Authenticated OpenMLS state persistence through an encrypted `StorageProvider` or an explicitly documented alpha limitation with a pause gate.
- Broker route and persistence tests for malformed capability, expired capability, stable capability, signature failure, replay, idempotency conflict, message-id conflict, quota, retention, owner scope, lease fencing, retry, grant revocation, and A2A spoofing.
- Guard hook prepare, submit, receive, quarantine, crash recovery, and final outbound or receive handoff tests.
- CIGAR CAS, provenance, revocation, durable checkpoint, journal, execution bind, handoff, result, and restart tests.
- Dashboard and Desktop tests for stable denial, toggle, registration, QR, deep link, fingerprint, review, tray privacy, accessibility, reduced motion, and narrow windows.
- Portal and Broker analytics contract, projection, consent, reset, idempotency, outage, and admin-state tests.
- No-plaintext scans across source, schema, logs, webhook payloads, admin views, A2A responses, analytics, and outgoing PR text.
- Exact alpha and exact stable artifact checks. A source build or merged PR is not installed-runtime proof.
- Review-thread resolution, canonical sync, deployment evidence, and live qualification through the repository’s PR review loop.

## 11. Explicit non-goals for alpha

- No public Network directory.
- No server-side decryption, semantic indexing, or model inference over Network content.
- No Automerge or shared mutable document state before MLS, admission, and removal gates pass.
- No automatic execution from a Network message.
- No second grant, approval, scheduler, persistence, or analytics system.
- No stable-channel exposure, even behind an undocumented environment variable.
