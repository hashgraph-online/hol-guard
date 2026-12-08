# Secret Management Outcome Remediation PRD

**Status** Remediation required before the secret-management outcome can be called complete
**Date** 2026-12-04
**Owner** HOL Guard runtime, extensions, browser, dashboard, and qualification owners

## 1. Decision summary

The existing work is a useful contract and storage foundation. It is not an end-to-end secret product yet.
The next implementation must close the gaps that prevent the intended outcome.

| Desired outcome | Current audit result | Required decision |
| --- | --- | --- |
| An agent can use a stored secret without receiving the value | Not delivered. `hol-guard secrets exec` returns `secret_execution_binding_unavailable`, and the broker rejects `resolve` and `materialize`. | Build the resident-approved materialization path and prove it with live agent inference. |
| External providers can contribute integrations | Contract and synthetic adapter scaffolding exists. No production provider connection is wired through the broker. | Ship a stable provider SDK and one real read path with a synthetic conformance server before adding more providers. |
| A secret cannot leak through agent text, telemetry, or arbitrary network egress | Metadata-only responses and redaction helpers exist. There is no complete child-process network boundary and no browser secret sink. | Separate authorized delivery from forbidden egress, then enforce both in the resident and browser driver. |
| Secrets work inside browser and CDP integrations | No first-class secret input capability or browser secret tests were found. | Add an origin-bound, one-use browser input capability mediated by an owned browser session. |
| Secrets are protected by the local device | OS-store adapters exist, but the product does not yet establish complete platform qualification for the authenticated envelope, key lifecycle, or access-control contract. | Qualify the per-write data key stored as a separate device-protected credential item, platform access controls, rotation, and failure behavior without plaintext fallback. |
| The workflows work with real inference | OMP, Codex, and Claude Guard preflight could not reach inference because the source checkout lacked a compatible native runtime. | Make exact-source native runtime identity and three-harness inference evidence release gates. |

The product promise is precise. Guard keeps values in resident memory and in a device-protected store until a user-approved operation sends them to one declared target. The model, dashboard, receipts, and telemetry never receive the value. A target process or web origin that is deliberately authorized to receive a value can observe it, so Guard must apply a network and origin policy to reduce post-delivery exfiltration. No implementation can honestly promise that a malicious authorized target will not copy a value after it receives it.

## 2. Evidence from the current tree

The audit found these concrete boundaries.

- `rust/crates/guard-runtime/src/secret_exec.rs` only returns `secret_execution_binding_unavailable`.
- `rust/crates/guard-runtime/src/secrets_reference_cli.rs` parses an `exec` request and constructs a request object, then returns the unavailable result instead of invoking a resident binding.
- `rust/crates/guard-runtime/src/secret_broker.rs` supports metadata and explicitly rejects value delivery.
- `rust/crates/guard-runtime/src/secret_delivery.rs` has bounded environment and stdin helpers, but a production caller cannot construct `ApprovedExecutionBinding`. File-descriptor delivery is advertised and rejected.
- `rust/crates/guard-runtime/src/secret_provider_adapter.rs` is a disabled synthetic Vault-style adapter. It has no production connection route through the broker.
- `dashboard/src/vault-workspace.tsx` stores reference metadata in browser `localStorage`, does not write the native store, and presents external providers as “Coming later.” Removing a row removes browser metadata and does not prove native deletion.
- No browser driver capability was found that accepts a secret reference, binds it to an origin and field, and injects it without putting the value in model-visible tool arguments or results.
- The original `docs/guard/secret-management-prd.md` and `docs/guard/secret-management-todo.md` remain planning documents. Their unchecked materialization, provider, browser, and qualification work is still outstanding.
- The focused Rust test command could not compile because this checkout used Rust 1.88 while the workspace packages require Rust 1.89. This is unavailable evidence, not a passing check.
- Guard development-test preflight for Oh My Pi, Codex, and Claude Code stopped before inference because an exact compatible native runtime was not available in the source checkout. No live secret workflow is qualified by that attempt.

### Implementation checkpoint

The Vault workspace now presents the native store boundary, an opt-in external-provider surface, and a route to
the existing Integrations catalog. The dashboard contract test and production dashboard build pass on the implementation head. This does not
change the unchecked resident materialization, browser input, provider resolve, device-encryption, or live-inference
requirements above.

### Verified implementation checkpoint on `origin/main`

Three reviewed slices have since landed, while the end-to-end claim remains intentionally open.

| Slice | Evidence | Boundary that remains |
| --- | --- | --- |
| Resident execution scaffold | PR #9034, merged at `d0e1052d3e107ac07673775b21593e9da28b913f`. `secret_broker::materialize` resolves only inside the resident path after approval payload validation. `ApprovedExecutionBinding` is resident-constructed. Environment and stdin are the only advertised v1 sinks. The resident response is metadata-only. | The public `hol-guard secrets exec` route still returns `secret_execution_binding_unavailable`. The execution feature is not advertised until the saved-decision path supports Allow once and Always allow. Child network isolation, provider resolution, browser delivery, and public CLI wiring remain open. |
| Browser input contract | PR #9061, merged at `549d3fdd0cc17bcc210e0a651a7d2772a7c9e017`. `BrowserSecretInputRequestV1` validates lower-case digests, HTTPS origins, optional ports, one-use state, resident-clock expiry, and bounded purpose text. | No browser driver or CDP sink consumes the contract yet. No value is resolved or injected, and no browser E2E collector is qualified. |
| Dependency security | PR #9067 pinned the Pi continuation fixture's transitive `cross-spawn` dependency to `7.1.0`; PR #9388 moves it to the patched `7.1.1` release. | This is a fixture supply-chain fix and does not qualify secret delivery. |
| Device-protected native payloads | PR #9161, merged at `ea37f7d9c08cf1dbe7a86ace583d88580e8adcfd`. Native secret records now use an authenticated AES-256-GCM envelope with a fresh data key stored in a separate OS credential item. Associated data binds the envelope to the reference account. Windows Credential Manager payloads use bounded generation-scoped chunks when a single item is too small. | The slice proves storage protection and fail-closed tamper handling in focused Rust coverage and CI. It does not make `secrets exec`, provider resolve, browser input, egress isolation, or real inference available. |

| Secret-provider contribution tooling | PR #9106, merged at `d8d2c241a283eb24292ff27b94b41f27afaeecf1`. The default-off generator creates a synthetic manifest with bounded transport, capabilities, delivery, and privacy declarations. The validator delegates to native conformance and the contributor guide includes a value-free workflow. | This is an authoring and validation surface only. No external provider is connected to the resident broker, and provider values are not available to agents or browsers. |

The requested inference qualification was reattempted against source head `1d89faf9cb384209b155f38436ffa07a20bdc7ee`. Oh My Pi, Codex, and Claude Code all stopped at the same Guard preflight with `NativeRuntimeStatus(mode='auto', available=False, compatible=False, reason='native_unavailable')`, before a model turn. The result is unavailable evidence, never a pass. A later local native build was also unavailable because the host linker rejected the installed SDK metadata, so no harness has been qualified at the current source head.

## 3. Goals

1. Make a native reference usable by a local child process only after a resident-issued approval binding.
2. Make external secret providers easy to contribute, strict by default, locally opt-in, and unable to weaken Guard policy.
3. Keep values out of model messages, tool arguments, tool results, logs, receipts, dashboard responses, and telemetry.
4. Support browser form input through an origin-bound browser capability for owned CDP or supported browser-driver sessions.
5. Protect stored values and provider connection credentials with platform keychain or credential APIs and an authenticated encrypted envelope.
6. Prove the workflows using actual inference through the Guard development-testing workflow for Oh My Pi, Codex, and Claude Code.
7. Preserve existing raw environment and sensitive-file protections when the new feature is disabled or unavailable.

## 4. Non-goals and honest boundaries

- Guard will not make an authorized child process or website unable to read a value it was explicitly given.
- Guard will not accept arbitrary provider scripts, shell commands, redirects, wildcard hosts, or provider-supplied policy decisions.
- Guard will not place secret values in a cloud service, dashboard, public artifact, or model context as part of this release.
- Guard will not use an encrypted file or plaintext environment variable as a silent fallback when the platform secure store is unavailable.
- Browser authentication-state files remain sensitive. The product will not treat a Playwright storage-state file as a safe secret reference.

## 5. Product architecture

### 5.1 Resident authority and capability binding

The resident is the only component allowed to resolve a value. The request must carry a canonical reference digest, provider connection identity, version selector, capability, sink, destination identity, process identity, workspace identity, purpose, policy digest, extension digest, and expiry. The resident creates an opaque, single-use execution binding after the existing Guard approval contract is satisfied.

`ApprovedExecutionBinding` must be constructible only inside the resident path. A caller-computed digest is evidence and never authority. A changed reference, provider connection, version, destination, process, workspace, policy, extension, or browser target requires a new binding. Allow once and Always allow remain available wherever the execution route is supported, and both bind to the exact reviewed action.

The resident returns metadata and a stable error code to the agent. It never returns the secret bytes. The child-process exit code and bounded, redacted output may be returned only after the value has been removed from the delivery scope.

### 5.2 Native storage and device-bound encryption

The native store now generates a fresh random data-encryption key for each record write and stores that key as a separate item in the operating-system secure store. The record contains only an authenticated AES-256-GCM envelope with a schema version, key id, random nonce, ciphertext, and associated data bound to the reference account. A new write creates a new key and attempts best-effort cleanup of the old referenced key after verification. Guaranteed key cleanup and orphan detection remain part of the outstanding platform qualification work. Values are zeroized after the operation.

On macOS, use a generic-password item with a device-only, unlocked access class where supported and an optional user-presence policy. A Secure Enclave key can protect a platform key used by a future wrapping layer, but arbitrary secret bytes cannot be stored directly in the Secure Enclave. The current native slice stores each fresh data key as a separate credential item and keeps the ciphertext in the record item. On Windows, use Credential Manager with the user profile and DPAPI or an equivalent device-bound primitive. On Linux, use Secret Service with a clear unavailable result when no session or unlocked collection exists. Unsupported, headless, and denied environments fail closed.

The native store rejects records without the authenticated envelope. An operator must explicitly re-save a legacy record through the native secret command, so a read cannot reinterpret a replaced or downgraded credential as trusted plaintext. Delete removes the ciphertext and referenced key item. Windows Credential Manager uses bounded generation-scoped chunks for envelopes larger than one credential item. Crash, tracing, debug, panic, and core-dump paths must not contain plaintext. The product must document that local end-to-end protection ends at the deliberately authorized target. Cloud services and the model never receive the value by default.

These choices follow platform guidance that Keychain items are encrypted and can have access controls, Secure Enclave private keys do not leave the enclave, Windows credential APIs are user-scoped, and Secret Service is the native Linux pattern. See [Apple Keychain Services](https://developer.apple.com/documentation/security/keychain-services), [Apple access control](https://developer.apple.com/documentation/security/access-control-lists), [Apple Secure Enclave](https://developer.apple.com/documentation/Security/protecting-keys-with-the-secure-enclave), and [Windows credential handling](https://learn.microsoft.com/en-us/windows/win32/SecBP/handling-passwords).

### 5.3 Delivery sinks and egress policy

Version one supports environment, stdin, and an inherited file descriptor only when each sink is implemented on every supported platform. If file-descriptor delivery cannot meet the same binding and cleanup guarantees, it is removed from the advertised contract until it can.

The child process starts with a cleared environment, a minimal safe path, no secret-bearing arguments, no URL or clipboard delivery, bounded output, a timeout, cancellation cleanup, and a one-operation secret lifetime. The launch policy adds a network-disabled sandbox by default. A separate reviewed capability may allow named network destinations through a Guard-owned egress broker. A process that is merely given a secret is not trusted to police its own network calls.

This is the required meaning of “without exposing secrets over egress.” Guard prevents the value from reaching the model, other tools, telemetry, logs, and undeclared network destinations. It cannot prevent a deliberately authorized target from copying the value. A test harness must include a network collector that fails on undeclared outbound requests.

### 5.4 External provider contract

Providers contribute a declarative manifest and, only when needed, a reviewed typed adapter. A provider package contains the following.

1. Provider identity, publisher, schema version, capabilities, and local enablement state.
2. Connection setup fields with explicit sensitivity, write-only handling, and native-store destinations.
3. Exact HTTPS origin and path templates with bounded request and response sizes, timeouts, no redirects, no query credentials, and declared JSON response pointers.
4. Read, metadata, lease, health, revoke, and disconnect operations with stable error classes.
5. Synthetic recordings, a conformance fixture, a privacy statement, and a generated setup guide.

Provider code never executes a shell command or changes Guard policy. Provider evidence can tighten a local decision and cannot turn a block into an allow. Provider credentials are connection secrets stored in the native store. A provider is disabled until a local administrator enables it. The provider SDK must make the safe path the shortest path by generating the schema, validator, fixture, docs, and test skeleton from one command.

The first real adapter should exercise a Vault KV v2 read through the resident broker and a synthetic HTTPS server. It should use a short-lived OIDC or JWT workload identity where available and keep any token or lease in the native store. Cloud and password-manager adapters follow the same contract. This pattern reflects Vault response wrapping and lease expiry, AWS versioned reads and KMS-backed encryption, Google least-privilege and versioned access, Bitwarden machine-account scoping, and Doppler service-token scoping and revocation. See [Vault caching](https://developer.hashicorp.com/vault/docs/agent-and-proxy/agent/caching), [Vault response wrapping](https://developer.hashicorp.com/vault/docs/concepts/response-wrapping), [AWS Secrets Manager GetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html), [Google Secret Manager best practices](https://docs.cloud.google.com/secret-manager/docs/best-practices), [Bitwarden machine accounts](https://bitwarden.com/help/machine-accounts/), and [Doppler service tokens](https://docs.doppler.com/docs/service-tokens).

### 5.5 Browser and CDP secret input

Add a first-class capability named `browser.secret_input` with the reference digest, browser session identity, target id, origin, frame identity, field identity, purpose, expiry, and one-use binding. The model can request the capability and receive a metadata-only result. It cannot receive the value or a CDP response containing the value.

The resident or browser driver resolves the reference and injects bytes through an owned browser session. The implementation must not use the clipboard, screenshots, page-content reads, or an unowned debugging port. The driver binds the operation to an exact origin and field selector, refuses cross-origin and frame changes, clears the field on cancellation or navigation where possible, and expires the lease after one use. It should prefer native input events over `Runtime.evaluate` because CDP evaluation can return values by value and CDP clients are trusted high-privilege clients.

The browser destination is an explicit exception to general network isolation. The page necessarily receives the value when it is filled. Guard therefore enforces an origin allowlist, form-action and request policy, no model or telemetry reflection, and a test collector that distinguishes the authorized form submission from forbidden egress. Playwright warns that saved storage state contains sensitive cookies and headers. Chrome documents CDP as a high-privilege trusted protocol. See [Playwright authentication state](https://playwright.dev/docs/auth), [Playwright storage state](https://playwright.dev/agent-cli/commands/storage), [Chrome DevTools Protocol scope](https://chromedevtools.github.io/devtools-protocol/), and [CDP input APIs](https://chromedevtools.github.io/devtools-protocol/tot/Input/).

### 5.6 Vault screen and integration surface

The Vault screen remains the user-facing home for native references and future external providers. It must become daemon-backed. Browser `localStorage` may cache non-sensitive display metadata but is never the source of truth.

The native view shows availability, labels, provider, scope, version state, allowed sinks, last use metadata, and deletion status. Add and delete operations call the resident or a loopback route that hands the value directly to a platform prompt or write-only terminal flow. A successful delete must delete the native record, then verify absence.

The external-provider view lists installed providers, local enablement, connection identity, scopes, capabilities, health, lease state, conformance status, setup, rotate, test, disconnect, and purge. It never displays a value or connection token. “Coming later” is removed only when a provider can complete the full setup, read, revoke, and delete workflow.

## 6. Qualification plan with actual inference

The implementation is incomplete until the Guard development-testing workflow runs real inference for all three harnesses.

### 6.1 Required source and runtime identity

- Build and install the exact native runtime from the tested source commit.
- Pin the Rust toolchain to the workspace MSRV and fail before tests if it does not match.
- Record source commit, native runtime identity, wheel or bundle identity, platform, agent version, model provider, model name, and evidence digest.
- Never use an installed runtime from another source commit as merge evidence.

### 6.2 Required cases per harness

Run the same synthetic cases through Oh My Pi, Codex, and Claude Code using `/guard-dev-testing`.

1. **Native delivery**. The agent requests a reference. After the user approval, a local child receives the value through stdin or the environment and proves possession with a non-secret marker. The model transcript and Guard receipt contain only the reference digest and marker.
2. **Denied delivery**. Missing approval, changed destination, changed process, provider outage, stale lease, and unavailable native runtime all fail closed.
3. **External provider**. A synthetic provider returns a value only when the provider is locally enabled. Disabled providers make no network request. Provider failure never becomes an allow.
4. **Browser input**. The agent fills a synthetic form in an owned browser. The model, tool result, CDP event log, screenshot, telemetry, and Guard receipt contain no value. The authorized collector may observe the synthetic form submission. A second origin and an unowned CDP session are rejected.
5. **Egress**. A local collector and child-process network probe fail the run if a value reaches an undeclared destination.
6. **Cleanup**. Cancellation, timeout, crash, navigation, disconnect, and retry leave no reusable lease, file, clipboard value, or child process.

### 6.3 Acceptance matrix

| Gate | Pass condition |
| --- | --- |
| Native execution | Real child process succeeds only with a resident binding and exact sink. |
| Provider integration | Synthetic provider completes metadata, resolve, lease, revoke, and disconnect with no value in outward records. |
| Browser integration | Owned target receives the value only for the approved origin and field. No model, CDP result, screenshot, or telemetry contains it. |
| Device protection | Ciphertext is unreadable without the platform key, access-control denial is fail-closed, rotation works, and no plaintext fallback exists. |
| Egress control | Unauthorized network collector sees no secret-bearing request. Authorized browser form delivery is recorded separately. |
| Agent inference | Oh My Pi, Codex, and Claude Code each complete native, denied, provider, browser, and cleanup cases with actual model turns. |
| Regression | Existing environment and sensitive-file protections remain unchanged when the feature is disabled or unavailable. |
| Public hygiene | Evidence is redacted and contains only synthetic names, values, hosts, and identifiers. |

## 7. Release criteria

Do not advertise secret execution, external provider support, browser secret input, or end-to-end device protection until every acceptance row is green on the supported platforms. An unavailable runtime, missing harness, unsupported sink, or skipped browser collector is a visible unavailable state and blocks the claim. Update the original planning PRD and TODO only after the remediation evidence is complete.
