# Secret Management Remediation Takeaway Prompt

Copy this prompt into the implementation agent after the remediation PRD and TODO are accepted.

```text
You are finishing the HOL Guard secret-management remediation. The original outcome is not complete until
all required paths work end to end through the resident and actual agent inference.

Read first

- docs/guard/secret-management-prd.md
- docs/guard/secret-management-todo.md
- docs/guard/secret-management-remediation-prd.md
- docs/guard/secret-management-remediation-todo.md
- docs/guard/secret-management-remediation-research.md
- docs/guard/approval-invariant.md
- docs/guard/extensions/contributing.md
- The `guard-dev-testing` skill
- The `github-pr-review-loop` skill when preparing a PR

Current implementation checkpoint

- PR #9034 is merged. It adds a resident-only approval-bound materialization scaffold, metadata-only results,
  and environment/stdin delivery metadata. The public `hol-guard secrets exec` command still refuses because its
  normal approval and saved-decision path is not wired.
- PR #9061 is merged. It adds the validated origin-bound, one-use browser secret-input contract. No browser/CDP
  driver consumes the contract yet.
- PR #9067 is merged. It pins the Pi continuation fixture's vulnerable transitive `cross-spawn` dependency to
  7.1.0; PR #9388 moves it to 7.1.1 for a later Windows advisory.
- PR #9161 is merged at `ea37f7d9c08cf1dbe7a86ace583d88580e8adcfd`. Native secret records now use an
  authenticated AES-256-GCM envelope, a fresh per-write data key stored in a separate OS credential item,
  account-bound associated data, fail-closed legacy/tamper handling, and bounded Windows credential chunks.
  This is a storage-protection slice. It does not qualify native execution, provider reads, browser input,
  egress isolation, or real agent inference.
- The Vault UI slice is merged. Treat its provider preview as unavailable until a complete provider setup/read/
  revoke/disconnect route exists.
- PR #9106 is merged at `d8d2c241a283eb24292ff27b94b41f27afaeecf1`. It adds a default-off secret-provider
  manifest generator and native conformance validator with synthetic, value-free authoring fixtures. It does not
  wire provider reads through the resident broker.
- A real-inference preflight was reattempted at source head `1d89faf9cb384209b155f38436ffa07a20bdc7ee` for Oh My Pi,
  Codex, and Claude Code. All stopped before inference with `native_unavailable`. Preserve this as unavailable
  evidence and continue with an exact matching runtime rather than treating it as a pass.

Mission

1. Implement resident-only secret materialization for native references.
2. Add a simple, typed, default-off external-provider contribution path.
3. Add a first-class browser.secret_input capability for owned CDP or supported browser sessions.
4. Protect stored values and provider credentials with a platform keychain or credential API and an
   authenticated encrypted envelope.
5. Prove native, provider, browser, egress, denial, and cleanup behavior with actual inference through
   Oh My Pi, Codex, and Claude Code using the Guard development-testing workflow.

Non-negotiable security contract

- The model, agent text, tool arguments and results, dashboard, logs, receipts, and telemetry never receive
  secret bytes.
- The resident is the only value resolver. A caller-computed digest is not authority.
- Bind every operation to provider connection, canonical reference, version, capability, sink, destination,
  process, workspace, purpose, policy, extension, browser target, origin, expiry, and one-use state.
- External providers are disabled until locally enabled and can only tighten a Guard decision.
- Provider manifests cannot execute scripts, choose arbitrary binaries, follow redirects, use wildcard hosts,
  put credentials in URLs, or change policy.
- Native storage has no plaintext or silent file fallback. Use a fresh random data-encryption key per write,
  store that key as a separate platform-protected credential item, use AEAD ciphertext and associated data,
  zeroize resident values, rotate keys on writes, and verify deletion.
- Environment, stdin, and file-descriptor sinks must all have the same binding, timeout, cancellation, cleanup,
  and output-redaction guarantees. Remove a sink from the public contract if it is not implemented.
- Child processes are network-disabled by default. Any reviewed network destination goes through a Guard-owned
  egress policy. Do not promise that an authorized target cannot copy a value after receiving it.
- Browser input is allowed only for an owned target and approved origin and field. Do not use clipboard,
  screenshots, storage-state files, unowned CDP ports, or model-visible Runtime.evaluate values. The page can
  see a value that Guard deliberately fills, so test that authorized submission separately from forbidden egress.
- Never read .env files or ask for a real provider key. Use synthetic values and hosts in fixtures.

Implementation order

1. Make the source and native-runtime identity explicit. Pin the workspace Rust toolchain and fail fast on
   mismatch. Remove advertised capabilities that are not wired.
2. Implement the resident approval binding and broker resolve/materialize path. Make `hol-guard secrets exec`
   launch a bounded local child only after the resident creates the binding.
3. Add network-disabled child delivery, output redaction, one-use cleanup, replay resistance, and negative
   tests for changed destination, process, version, workspace, policy, and extension.
4. Define secret-provider.v2 and the generator and validator. Wire the existing synthetic Vault-style adapter
   through the broker and a synthetic HTTPS server. Add one real Vault KV v2 path using short-lived identity,
   version selectors, lease metadata, revoke, and disconnect. Keep provider credentials in the native store.
5. Add browser.secret_input for owned CDP or supported browser sessions. Bind target, origin, frame, field,
   purpose, expiry, and one-use state. Add a request collector, forbidden-origin case, CDP event recorder,
   screenshot scan, and network collector.
6. Replace Vault dashboard localStorage authority with resident or loopback operations. Native delete must
   delete the native record. External-provider setup is write-only and shows connection scope, health, lease,
   conformance, rotate, disconnect, and purge without showing values.
7. Run focused tests and then the actual inference matrix below. Keep unavailable evidence as unavailable.

Actual inference qualification

Use /guard-dev-testing and the supported Gauntlet entry points. Build the exact native runtime from the tested
source commit and install the matching wheel or bundle before starting. Record source commit, native runtime
identity, platform, agent version, provider, model, and evidence digest. Do not use a native runtime from another
source commit as passing evidence.

Run the same synthetic cases with each harness

- Oh My Pi
- Codex
- Claude Code

Cases per harness

- Native delivery succeeds only after approval. The child proves possession with a non-secret marker.
- Missing approval and changed binding fail closed.
- Disabled provider makes zero network calls. Enabled provider resolves inside the resident and returns only
  metadata outward.
- Browser input reaches the approved synthetic form. The model transcript, tool result, CDP events, screenshot,
  telemetry, and Guard receipt contain no value. The second origin and unowned CDP session fail.
- Unauthorized child or browser egress is caught by a collector.
- Cancellation, timeout, crash, navigation, disconnect, retry, and delete leave no reusable lease or value.

Use the exact repository command shapes after checking the current Guard skill and CLI help

uv run --no-sync python -m ci.gauntlet run --native-luna-route --sdk-root <pinned-sdk-root> \
  --omp <pinned-omp> --expected-source-sha <tested-source-sha> \
  --case <secret-case> --timeout <seconds> --jobs 1

uv run --no-sync python -m ci.gauntlet run --harness codex --expected-source-sha <tested-source-sha> \
  --case <secret-case> --timeout <seconds> --jobs 1

uv run --no-sync python -m ci.gauntlet run --harness claude-code --expected-source-sha <tested-source-sha> \
  --case <secret-case> --timeout <seconds> --jobs 1

The exact flags may differ in the current checkout. Inspect the skill and CLI help rather than guessing. A
preflight failure because the native runtime, model, provider, or harness is unavailable is not a pass and must
be recorded with its bounded reason.

Evidence and finish condition

- Add focused tests for every changed Rust, Python, dashboard, provider, browser, and platform route.
- Run schema, generated projection, package-content, and diff checks.
- Run the evidence scrubber over transcripts, tool calls, CDP events, screenshots, logs, telemetry, and public
  summaries. Fail on the synthetic secret value or any real secret-like value.
- Update the original PRD and TODO only when the remediation acceptance matrix is green.
- Do not claim external-provider support, browser secret input, secret execution, or device end-to-end
  protection while any path is unavailable, fixture-only, or unqualified by actual inference.
- Preserve unrelated user changes and do not read or modify secret files.
```
