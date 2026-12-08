# Secret Management Remediation TODO

This checklist implements [Secret Management Outcome Remediation PRD](./secret-management-remediation-prd.md).
Each item needs code or documentation, a focused regression test, and the evidence named here. A checked box
means the behavior is usable through its normal entry point. A fixture-only implementation is not complete.

## Rules for every item

- New runtime hot-path logic belongs in Rust. Python remains a thin CLI, rendering, or native-runtime shim.
- Read `docs/guard/approval-invariant.md` before changing approval tokens, saved decisions, scope contracts,
  retry bindings, or review cards. Keep Allow once and Always allow where the route supports review.
- Values never enter agent text, tool arguments or results, logs, receipts, telemetry, dashboard responses,
  public fixtures, or public pull-request text.
- External providers are disabled until a local administrator enables them. Provider manifests cannot run
  arbitrary code, add authority, weaken a local block, or select an undeclared network destination.
- Do not read `.env` files or request real credentials during implementation. All fixtures use synthetic values.
- Use the repository's supported generation flow for generated projections. Do not hand-edit generated outputs.
- Run focused checks through `agent-heavy --focused -- ...` and keep toolchain failures distinct
  from test failures.

## Current checkpoint

The following implementation evidence is recorded without checking the end-to-end boxes below.

- Resident approval-bound materialization, metadata-only resident response handling, and removal of the
  unsupported file-descriptor sink landed in PR #9034. The public `secrets exec` entry point remains unavailable
  until it can construct the normal approval request and provide the approval invariant's saved-decision path.
- The origin-bound browser secret-input contract landed in PR #9061. It validates metadata only. No browser/CDP
  driver consumes it yet.
- The Pi continuation dependency is pinned to `cross-spawn` 7.1.1 (first 7.1.0, then 7.1.1 for a later Windows advisory) because the repository security gate reported
  the older transitive version as critical. This does not count as provider or browser qualification.
- Three Guard development-test preflights were reattempted at source head
  `1d89faf9cb384209b155f38436ffa07a20bdc7ee`. Oh My Pi, Codex, and Claude Code each stopped before inference with
  `native_unavailable`. Keep RM-T060 through RM-T067 open until an exact matching native runtime and real model
  turns are available.
- PR #9161 merged the native device-protection slice at
  `ea37f7d9c08cf1dbe7a86ace583d88580e8adcfd`. Native records now use an authenticated AES-256-GCM envelope,
  a separate OS-protected key item, account-bound associated data, fail-closed handling for legacy or damaged
  records, and bounded Windows credential chunks. Keep RM-T010 through RM-T016 open until platform access-state,
  rotation, deletion, crash, and installed-runtime evidence cover every supported platform.

## Phase 0. Correct the contract and public claims

- [ ] **RM-T001** Add a gap inventory to the remediation PRD and link it from the original PRD. Mark the
  original plan as superseded only after this checklist is accepted.
- [ ] **RM-T002** Remove or gate `secret-exec`, file-descriptor delivery, provider resolve, and browser
  capabilities from advertised feature manifests until their implementations exist.
- [ ] **RM-T003** Add a threat model that distinguishes model and telemetry egress, authorized process
  delivery, authorized browser form delivery, and post-delivery target exfiltration.
- [ ] **RM-T004** Add synthetic acceptance fixtures for native, provider, browser, egress, cancellation,
  stale lease, changed binding, and unavailable runtime cases.
- [ ] **RM-T005** Pin and validate the Rust toolchain required by the workspace. A mismatched compiler must
  stop the qualification workflow before it produces a misleading pass.

## Phase 1. Device-protected storage

- [ ] **RM-T010** Qualify the native envelope implementation across supported platforms. Each write must use a
  fresh random data-encryption key stored as a separate OS-protected credential item, with only the AEAD
  ciphertext, schema version, key id, nonce, and bound associated data in the record.
- [ ] **RM-T011** Define macOS Keychain access classes and optional user-presence policy. Use a Secure
  Enclave key only for wrapping or cryptographic operations. Test locked, denied, cancelled, and deleted
  item states.
- [ ] **RM-T012** Define Windows Credential Manager and DPAPI or equivalent device-bound behavior. Test
  profile mismatch, denied access, missing item, and successful rekey.
- [ ] **RM-T013** Define Linux Secret Service behavior. Return typed unavailable for a missing session bus,
  locked collection, or denied prompt. Do not introduce a plaintext or silent file fallback.
- [ ] **RM-T014** Add zeroizing value wrappers and redaction tests for errors, tracing, panic paths,
  `Debug`, child cleanup, and failed provider requests.
- [ ] **RM-T015** Add platform tests for per-write key rotation, delete verification, stale ciphertext
  rejection, orphan-key cleanup, and crash recovery. Prove an old key cannot decrypt a new record.
- [ ] **RM-T016** Re-evaluate whether the current approval-enrollment backend is an acceptable user-secret
  boundary. If it is retained, document its independent storage scope and access policy. Otherwise add a
  dedicated backend before enabling production reads.

## Phase 2. Resident materialization and egress control

- [ ] **RM-T020** Add a resident-only constructor for `ApprovedExecutionBinding` after approval validation.
  Bind provider connection, canonical reference, version, capability, sink, destination, process,
  workspace, purpose, policy, extension, expiry, and one-use state.
- [ ] **RM-T021** Wire native lookup through `secret_broker` for `resolve` and `materialize`. Keep the value
  inside the resident and delivery scope. Outward responses remain metadata-only.
- [ ] **RM-T022** Complete `hol-guard secrets exec` for environment and stdin. Propagate child status,
  bound output, timeout, cancellation, and cleanup. Reject secret-bearing arguments, URLs, files, shell
  history, clipboard, and direct agent text.
- [ ] **RM-T023** Implement file-descriptor delivery with the same binding and cleanup guarantees, or remove
  it from the v1 schema and help text until every supported platform has the route.
- [ ] **RM-T024** Launch children with a cleared environment and a network-disabled sandbox by default.
  Add an explicit Guard-owned egress broker for any reviewed network destination.
- [ ] **RM-T025** Add output redaction as defense in depth. Test secret reflection near output limits,
  binary output, stderr, process crash, timeout, and partial writes.
- [ ] **RM-T026** Add concurrency and replay tests. A binding cannot be reused by another process, sink,
  workspace, version, or retry after it is consumed or expires.
- [ ] **RM-T027** Add negative tests proving direct environment and sensitive-file reads remain protected
  even when a secret reference exists.

## Phase 3. External provider contribution path

- [ ] **RM-T030** Define `secret-provider.v2` with closed fields, exact HTTPS origins, bounded requests and
  responses, no redirects, no query credentials, typed capabilities, health, lease, revoke, and disconnect.
- [ ] **RM-T031** Define a typed adapter interface for metadata, resolve, version, lease, revoke, health, and
  purge. Prohibit shell, arbitrary binaries, arbitrary URLs, and provider-supplied policy code.
- [ ] **RM-T032** Add `hol-guard extensions generate --secret-provider` and `validate --secret-provider`.
  Generate the manifest, trust binding, synthetic server fixture, privacy statement, docs skeleton, and
  conformance test from one provider template. PR #9106 merged the default-off manifest generator and native
  conformance validator. Trust binding, server fixture, docs skeleton, and conformance-test generation remain
  open, as do the provider runtime items below.
- [ ] **RM-T032a** Extend the generator output to include the provider trust binding, synthetic HTTPS server
  fixture, contributor docs skeleton, and a runnable conformance-test template. Keep every generated value
  synthetic and keep the provider disabled until local enablement.
- [ ] **RM-T033** Wire the existing synthetic Vault-style adapter through the real broker with a local HTTPS
  fixture. Disabled means zero network calls. Enabled means a resident-only value and metadata-only receipt.
- [ ] **RM-T034** Implement a first real Vault KV v2 connection using short-lived OIDC or JWT workload
  identity where available. Keep tokens and leases in the native store and test version selectors.
- [ ] **RM-T035** Add provider rotation, revocation, rate limits, stale leases, malformed responses,
  certificate failure, redirect rejection, oversized body, and outage tests.
- [ ] **RM-T036** Add provider trust and default-off tests. A provider can tighten a decision but never lower
  a local block or create an approval.
- [ ] **RM-T037** Document the sponsor path. A provider contribution needs a public manifest, conformance
  result, supported versions, privacy statement, synthetic fixtures, and maintainer review.
- [ ] **RM-T038** Add one provider-neutral adapter test suite that can run unchanged against Vault, a cloud
  provider, and a password-manager connection.

## Phase 4. Browser and CDP secret input

- [ ] **RM-T040** Define `browser.secret_input` with reference digest, browser session, target, origin,
  frame, field identity, purpose, expiry, and one-use binding.
- [ ] **RM-T041** Require an owned browser session or supported browser driver. Reject unowned debugging
  ports, remote targets, cross-origin frames, and target changes.
- [ ] **RM-T042** Inject through a protected input channel. Do not use the clipboard, screenshots, page
  content reads, storage-state files, or model-visible `Runtime.evaluate` results.
- [ ] **RM-T043** Add origin, form-action, request, and frame allowlists. Make the authorized web submission
  explicit and keep it distinct from model, telemetry, and undeclared network egress.
- [ ] **RM-T044** Clear or expire the value on cancellation, navigation, disconnect, timeout, and session
  close where the browser API permits. Never persist it in browser local storage or a profile file.
- [ ] **RM-T045** Add synthetic browser E2E tests with a page collector, a forbidden second origin, a CDP
  event recorder, screenshot inspection, and a network collector.
- [ ] **RM-T046** Add browser review-card and dashboard states for target, origin, field, purpose, expiry,
  and provider. Never display the value.

## Phase 5. Vault screen and operator workflow

- [ ] **RM-T050** Replace `localStorage` as Vault authority with resident or loopback operations. Keep only
  non-sensitive display metadata in the browser cache.
- [ ] **RM-T051** Make native add, metadata, test, and delete operations call the native store. Verify delete
  by rereading metadata and surface unavailable or denied platform states.
- [ ] **RM-T052** Add external-provider status, local enablement, connection setup, scope, health, lease,
  test, rotate, disconnect, and purge views. Credentials are write-only and never returned to the UI.
- [ ] **RM-T053** Add provider discovery and sponsorship metadata as separate display data. Sponsorship cannot
  alter provider trust, policy, ordering, or approval outcomes.
- [ ] **RM-T054** Add dashboard tests for native delete, provider disconnect, failed setup cleanup, refresh,
  unavailable platform, and stale browser cache.

## Phase 6. Actual agent inference through Guard development testing

- [ ] **RM-T060** Build the exact native runtime from the tested source commit and install the matching wheel
  or bundle. Record source and runtime identities in a redacted evidence manifest.
- [ ] **RM-T061** Run the native-delivery, denied-delivery, provider, browser, egress, and cleanup cases
  through Oh My Pi with the pinned SDK and model route.
- [ ] **RM-T062** Run the same cases through Codex using the Guard development-testing harness.
- [ ] **RM-T063** Run the same cases through Claude Code using the Guard development-testing harness.
- [ ] **RM-T064** Require real model turns, tool calls, Guard reviews, resident receipts, child status, and
  browser collector results. A direct CLI response or a unit test is not an inference pass.
- [ ] **RM-T065** Add an evidence scrubber that fails if a secret-like value occurs in model transcripts,
  tool arguments or results, screenshots, CDP events, logs, telemetry, or public summaries.
- [ ] **RM-T066** Preserve unavailable evidence with the exact preflight reason. Do not convert a missing
  native runtime, missing API key, or skipped harness into a pass.
- [ ] **RM-T067** Re-run after any source, native-runtime, provider, browser, or model change invalidates
  the evidence identity.

## Phase 7. Release and documentation

- [ ] **RM-T070** Add focused Rust, Python, dashboard, provider conformance, browser, and cross-platform
  checks for every changed route.
- [ ] **RM-T071** Run `git diff --check`, schema validation, generated projection checks, and package-content
  checks. Keep full-suite and typecheck baselines separate from focused evidence.
- [ ] **RM-T072** Update the original PRD and TODO only when the acceptance matrix is green. Document all
  unsupported OS, headless, provider, and browser states.
- [ ] **RM-T073** Re-scan all public docs and review text for local paths, credentials, internal hosts,
  account identifiers, request ids, and secret-like values.
- [ ] **RM-T074** Publish the supported-provider contribution guide with a synthetic quickstart and a complete
  example that can be validated without a real provider key.
- [ ] **RM-T075** Add a release switch that leaves existing Guard protections unchanged when the secret
  broker, provider routes, browser input, or cloud policy is disabled.
