# Changelog

All notable changes to HOL Guard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Older releases are preserved in the [changelog archive](docs/changelog-archive.md).

## Unreleased

### Fixed
* **ci:** reuse exact native test archives across compatible pull requests, retry transient nextest release downloads, and keep changelog-only edits on the trusted documentation fast lane.
* **command:** close a family of shell heredoc scanner evasions that hid commands from text review. Each one made the scan mask text as heredoc body that bash executes. A greedy `<<-` operator now parses a `--DELIM` delimiter the way bash reads it. The scan state now spans lines, so a quote opened earlier is no longer forgotten and a `<<EOF` written inside it stops masking the lines bash runs. Scanning stops at a word-initial `#` comment, with the word boundary taken from the scan's own steps and carried across a line continuation, so an escaped blank, an escaped operator and a joined line are read the way bash reads them. A backslash inside single quotes is taken literally and no longer consumes the closing quote. The scan replaces a per-candidate lookbehind regular expression with a direct character scan, preserving the original grammar and the extraction and masking offsets.
* **daemon:** skip the unused structured-output configuration projection on native denials, which carry no model-visible content to project. Allowed requests retain fresh configuration and revocation checks, and the daemon records a lifecycle reason when an idle timeout or an interrupt starts shutdown.
* **scanner:** stop reporting a risky approval default when Markdown documentation only names a bare value such as `danger-full-access` in an inline code span. Fenced and indented code, values after an assignment or a flag, `approval_policy` and `approvalMode` settings, and agent instruction files (skills, commands, agents, `AGENTS.md`, `.claude/` and similar) are still reported.
* **daemon:** retire a same-install daemon left running across an in-place upgrade that changes only the native runtime. The daemon pins its runtime fingerprint at start and reports its install root in authenticated health details, so the upgraded CLI can neither adopt nor relabel the previous generation; the runtime manifest joins that fingerprint, and the managed OMP and Pi extensions request one bounded recovery when readiness reports `native_policy_not_ready`, then retry once without further recovery. Admission, native fail-closed behavior, and current-daemon adoption are unchanged.
* **approval:** native authenticated SQLite and inline lookup qualify exact artifact-context grants for reapproval reuse. Generic hooks and harness-start consumers preserve qualification across atomic claims and revalidation; retained generic grants must match the fresh authenticated grant fields after claiming, excluding global authority and integrity ledger counters changed by unrelated approvals, while consumed one-shot grants retain their claim proof. Final native decision contracts accept qualified reapproval claims. Changed artifacts, incomplete directory identities, invalid integrity, revoked retained grants, and terminal restrictions remain enforced.
* **launch:** compute launch argv and canonical authority digests in Rust instead of emitting unbound sentinels; hash verification material once, retaining fail-closed encoding checks; bind previews and execution to the selected store Guard home, including explicit prompt transport. Qualified installed-wheel OMP launches and managed-extension reads retain native content and context verification. Launch approvals issued with the former unbound digests require fresh approval after upgrading.
* **tests:** isolate the cloud graph snapshot-without-workspace fixture from host Node and repository cwd using an owned launcher, retaining real native launch identity, original graph assertions, and unchanged deadlines.
* **gauntlet:** match the pinned native edit grammar's horizontal header padding while retaining byte-identical edit input, exact reviewed targets, and rejection of ambiguous or changed paths; explicitly advertise parallel native-tool capability without forcing model calls.
* **gauntlet:** count the Oh My Pi approval-retry lane in the coverage matrix. `lane_coverage.py` carried `approval-retry` under the harness-only profiles, so a qualification record's `not_driven` never named the one further lane the omp session runner accepts serially, and a green run understated what was left undriven.
* **ci:** stream full command-corpus worker reports into owned result groups instead of retaining duplicate case-ID lists; preserve all three partitions, worker concurrency, original oracles, and time and memory limits.
* **contracts:** complete canonical external trust bindings for CodeSage, VaultSync, Omairc, FetchSandbox MCP, and Setup Doctor MCP after retiring the derived repository trust cache; retain full-catalog ownership validation and opt-in review boundaries.
* **ci:** create the managed-resident integration fixture's Guard home with private permissions before publishing signed snapshots, so real handoff and retained-client checks reach their intended lifecycle paths without weakening native directory ownership checks.
* **ci:** bind manual Sonar analysis to the exact checkout and its unique open same-repository pull request instead of overwriting main; reject stale or mismatched server analysis and enforce the complete standard quality gate within the existing shared polling budget.
* **ci:** let the opted-in Windows release producer preserve successful scheduled or manual main builds in the existing trusted host cache; keep PRs, other non-push jobs, cache identity, current-source artifact verification, and build deadlines unchanged.
* **ci:** make the authenticated native recovery fixture's accepted socket blocking on Unix before its unchanged read deadline, preserving authentication rejection and recovery checks without scheduler-dependent `WouldBlock` races or diagnostic-text assertions.
* **ci:** bind approval-reuse regressions to the canonical provisioned native context fixture after fixture modularization, retaining all native decision, error-envelope, and claim checks without a duplicate fixture or compatibility alias.
* **policy:** accept schema-permitted fractional UTC timestamps on Python 3.10 while preserving all nine digits; retain calendar validation, including leap-day rejection, and compare restrictive expiry changes at full nanosecond precision without Python-version-dependent parsing.
* **contracts:** add the missing authored external trust binding for the canonical Showtime command source; retain complete-catalog ownership checks during wheel builds.
* **packages:** preserve exact Git revision and credential-bearing source identity in private native execution IPC while keeping public output redacted; retain package-source environment names so alternate-index reinstalls still require review.
* **hooks:** preserve the selected Guard home during approval reconstruction and live revalidation instead of starting package parsing in an unrelated default-home resident.
* **hooks:** constrain package-review RPCs by the original absolute hook deadline and any earlier explicit timeout, including resident-capacity waits and the native request budget.
* **native:** hash executable contents with the existing hardware-aware SHA-256 backend while retaining fresh reads, file-descriptor identity checks, and replacement detection; no content cache is introduced.
* **hooks:** carry the original hook deadline through native review, failure-record SQL operations, and late-result fail-safe rendering, preserving earlier inherited deadlines and restoring the caller's context.
* **tests:** isolate native cwd fixtures across repeated CI runs and assert protected-call denials and Kubernetes hook exit codes rather than incidental review wording or source indentation.
* **ci:** provision real checkout-built native runtime and compiler executables once for both Windows updater Python versions, using a supported Python 3.12 bootstrap and source-bound current-attempt artifacts instead of rebuilding in each consumer; retain explicit `.exe` selectors and fail-closed MCP identity checks.
* **packages:** share `uvx` option arity rules for executable and dependency selection, including Python/index/constraint short aliases; preserve executable argument boundaries. Keep here-strings distinct from heredocs so `<<<` cannot hide subsequent package commands.
* **ci:** fail projection preparation after a bounded five-minute subprocess timeout instead of leaving coverage shards waiting indefinitely.
* **packages:** review the distribution selected by `uvx --from` and dependencies selected by `--with` or `-w`, without treating tool arguments as package options; forward the selected Guard home when normalizing action envelopes.
* **packages:** preserve exact archive URLs and command tokens on the private resident-to-SDK transport so acquisition retains credentials, query parameters, and fragments; keep public projections sanitized and command tokens redacted.
* **packages:** retain alternate-index environment variable names when redacting their URL values so same-version installs still require review; classify named editable VCS dependencies as remote sources, not local workspace projects.
* **packages:** parse compound installs containing quoted or unquoted heredocs without crashing the resident; use a regex engine that supports heredoc quote backreferences.
* **packages:** `uvx --with-requirements` and `--with-editable` now consume their dependency operands without replacing the executable package target, including `--option=value` forms.
* **packages:** redact URL-bearing package-command tokens, including SSH sources and registry environment assignments, to prevent credential disclosure.
* **packages:** honor the selected Guard home through hook normalization, request extraction, MCP requests, contained execution and package shims; remove duplicate resident parser retries.
* **packages:** split native parsing and package regression fixtures into cohesive modules while retaining resident-only authority and the existing behavioral coverage.
* **ci:** reconcile complete source-derived command and directory projections before native coverage shards; require explicit external bindings for published identities instead of retaining stale artifact-overlay descriptors.
* **ci:** keep isolated wheel projection builds free of runtime validation dependencies; prepare and validate directory projections in the coverage environment.
* **windows:** restore native hook verdicts and runtime receipts by returning complete launch identities on non-Unix platforms. Missing identity fields previously raised `KeyError` and replaced the real verdict with `native_hook_worker_exception`.
* **windows:** share shell-command parsing and labeled argv digests with Unix, and align cwd home expansion and extended-path handling with Python. Unsupported identities remain unverified and non-reusable; malformed commands and non-string arguments fail closed.
* **security:** update the pinned CI agent fixture to Sharp 0.35.5 and its patched libvips bundles, addressing GHSA-wq5f-xc86-pv6w without changing the pinned agent versions.
* **ci:** move package-policy precedence regressions into a focused module, isolate the stale-bundle case from the runner's npm installation, and remove source-text analytics assertions while retaining behavioral coverage.
* **ci:** reuse each coverage shard's matching native source compiler for wheel builds while retaining projection and packaged-resource validation; remove incidental workflow assertions and the obsolete 4 MiB fixture-size precondition while preserving native matcher-node and input-byte rejection checks.
* **extensions:** preserve AgentBridge short-help exemptions with option-arity checks and retain the reviewed native rules' community opt-in activation and risk labels.
* **ci:** require the full validation lane for command-protection sources, descriptors, authoring manifests, and MCP policy; retain the metadata lane for extension listings and portable fixtures, with deletions and type changes escalating.
* **ci:** run fresh full-target Rust workspace and coverage gates with checksum-pinned nextest and optimized test builds while retaining debug assertions, overflow checks, bounded concurrency, and zero retries; import the successful current-attempt strict Clippy report into Sonar instead of recompiling it, rejecting stale or mismatched report identities.
* **ci:** print rendered Clippy diagnostics on a failing strict workspace check without changing its exit status or publishing a failed report; replace obsolete Rust coverage command assertions with stale-report and test-failure checks.
* **native:** identify the timed-out transport phase in existing opt-in diagnostic logs without changing launch-identity failure categories, runtime deadlines, or fail-closed decisions.
* **native:** retain opt-in finite-label resident phases in an owner-private shared file capped at 64 KiB, independent of helper lifetimes; drain helper stderr into at most 64 validated rows in memory, reject unsafe files and fragmented private lines, join helper readers on retirement, and preserve production output, deadlines, and fail-closed decisions.
* **ci:** enforce each daemon workload client's declared concurrency with concurrently primed bounded producers, retaining aggregate load, all requests, and existing latency/fairness gates.
* **ci:** let default-branch CodeQL analyses finish instead of automatically canceling an overlay-base build and poisoning the shared overlay status cache; retain cancellation of obsolete PR analyses and the full scan/query scope.
* **daemon:** reuse one connection scope for a hook's managed-install lookup and fallback listing, avoiding duplicate SQLite schema setup while preserving independent current transactions, private-mode repair, outbox commits, and fail-closed read errors.
* **ci:** enable existing test diagnostic markers before session resident prewarming so timeout logs can contain Rust phases; preserve immutable pool environments and production behavior.
* **ci:** retain the running workflow revision's wheel-size checker and unchanged budgets outside immutable release-source checkouts, enforcing the same gate for historical repairs and native artifacts.
* **ci:** verify checksum-pinned nextest downloads on Python 3.10 with bounded streaming SHA-256 reads, and bound its version probe.
* **ci:** make absent managed stores explicit before opening a connection scope, preserving existing hook decisions while allowing the optional-store type check to pass.
* **ci:** collect pytest once for the shard plan and complete protected test inventory, retaining markers, corpus and source metrics before scheduling-only nodes are excluded; run the remaining static quality checks independently of native artifact production.
* **ci:** remove obsolete fake-Cargo workflow command tests after the real pinned nextest cutover; retain required-aggregate failure checks and complete native test execution.
* **ci:** preserve canonical lockfile format and release-version annotations, and keep unchanged workload/status/configured-proof timing contracts in required isolated lanes.
* **ci:** detect musl Python hosts from their build triplet when GNU-symbol libc detection is empty; retain the pinned archive checksums and bounded nextest version probe.
* **packages:** preserve approved signed archive URLs in separately validated native private metadata; keep queries and userinfo out of public intents, artifacts, receipts, and reasons, and reject missing or mutated private sources before execution.

### Features
* **policy:** the resident is the sole approval-reuse decision authority. Python no longer recomputes reuse when the resident is unavailable; callers preserve the current evaluation without claiming a saved approval. Malformed decision fields and mismatched response envelopes are rejected.
* **policy:** approval reuse rejects non-JSON action objects and verifies the canonical request digest. A resident failure after an atomic claim preserves the freshly recomputed action, never a stale allow; unavailable residents honor the existing circuit cooldown.
* **policy:** sensitive stdio reads share one two-second approval-reuse budget across claims and policy refreshes; exhausted deadlines cannot dispatch another reuse request or grant a claim.
* **policy:** the saved-package-approval claim now resolves inside the resident. The `apply_stored_package_policy` operation ships the evaluation, artifact and store path to `evaluate_apply_stored_package_policy`, which reuses the ported `resolve_stored_package_policy_override` and returns the evaluation unchanged when the store holds no usable saved approval. The previous `commands_hook_native_eval` bridge re-entered the Python override; it now routes through `apply_stored_package_policy_native` and, on transport failure, returns the evaluation unchanged — the resident's own no-saved-approval terminal — rather than re-running the Python override.
* **runtime:** package-intent parsing now uses the resident as its sole authority, with no Python evaluator fallback. The Python adapter submits command text and the selected Guard home; unavailable or malformed native responses return `None`. Native parsing supports `uvx`, leading environment assignments, and launch-context evidence. URL-bearing tokens are redacted as `[REDACTED_URL]`, except validated JavaScript Git source spellings retain sanitized repository identity without credentials or query values; recognized source-environment assignments retain their names with redacted values. `--path` operands are redacted as `<local-path>`. Package-intent regression fixtures require an explicitly configured runtime and enrolled Guard home.

* **sync:** the resident reads OAuth credentials through the scoped secret authority. The `oauth_local_credentials` payload holds metadata only (`credentials_ref` + `credentials_sha256`), so the secret behind that ref is now resolved and verified before a sync starts — against the same fingerprints the Python store writes (scrypt, plus the legacy `pbkdf2-sha256$` and bare sha256 forms), implemented in Rust so the resident can reproduce them byte-for-byte. A record whose secret no longer matches its fingerprint now reads as `degraded` instead of being trusted, and a normally-provisioned store — which never inlines secret material — can start native sync.
* **mcp:** proxy the MCP server transport through a persistent native session when the resident advertises `mcp-stdio-session-v1`. The resident spawns the scrubbed child, owns newline JSON-RPC framing and cross-correlation, and tears down the process group; Python keeps the client stream and `tools/call` verdict authority. A reachable resident that fails to open a session is terminal — Python never substitutes its own subprocess.
* **policy:** native policy-decision lookup owns the complete guard store read in Rust, including once-only approvals, authority-kind claims, and one-shot remote consumption; unavailable native authority stops the lookup rather than falling back to Python selection.
* **mcp:** the resident owns the tools/list boundary — `_canonical_tool_catalog_entry`, `_normalized_tools_catalog_page`, and `_tool_catalog_fingerprint` delegate to the new `mcp_tool_catalog_fingerprint` context-digest kind. Rust canonicalizes each advertised entry (name-strip, `input_schema`→`inputSchema`, `output_schema`→`outputSchema`), rejects malformed pages (non-dict item, blank/non-trimmed/duplicate name, unserializable payload), and emits the sha256 fingerprint over `{state, tools(sorted), version}`. `validate_context_tokens` now treats byte-identical opaque tokens — including the `guard-context-unbound:*` sentinel — as unchanged instead of `approval_reuse_content_changed`.
* **mcp:** the resident owns MCP call-argument display safety — `_safe_mcp_arguments`/`_safe_mcp_params`/`_mcp_arguments_digest`/`_launch_target` and the stdio `_redact_json` traffic recorder delegate to `mcp_arguments_projection`/`mcp_redact_json` context-digest ops; Python keeps no fallback masking path.
* **sync:** port the Guard-Cloud sync transport into the resident — OAuth credential read, ES256 DPoP proof signing (ring PKCS#8→r||s JWT), issuer/sync-endpoint origin allowlisting, and the bounded `ureq` retry state machine (DPoP nonce fast-path, 429 waits, gateway retries, one longer-timeout retry). `GuardSyncRequest` carries the `retry_context` side-channel so nonce/timeout retries re-sign proofs without re-reading credentials. Token refresh and bundle-sync orchestration remain Python-owned until the secret-store write path is ported; an expired cached token resolves to the authorization-expired `ask` rather than a silent local-only downgrade, and `supply-chain-cloud-transport-v1` is not yet advertised so production evaluation keeps routing through the Python refresh path.

### Bug Fixes

* **policy:** approval-reuse runtime discovery and capability probes consume the same deadline as the resident request; discovery cannot restart the per-call budget, and an expired request is not dispatched after serialization.
* **hooks:** normalize Hermes `pre_tool_call` and `post_tool_call` events through the shared hook event parser. An unavailable worker must block a protected pre-tool call instead of treating it as an observational lifecycle event and returning allow.
* **hooks:** route structured `--json` responses and remaining Grok/ZCode verdict emit paths through the shared exit-code authority, removing the competing response-layer table. Envelope-driven pre-execution and approval verdicts, including `PermissionRequest`, exit `0`; post-execution violations and rc-driven harness denials remain nonzero.
* **native:** the context-digest transport now establishes the resident's on-disk prerequisite (the owner-private `policy-verifier.key` under `<guard-home>/native-runtime/`) before shipping a request, the way every native launch/session caller already did. Launch and executable identities became resident-owned, so a guard home that had never been provisioned — a fresh deployment, or a test home carrying a seeded key — failed closed on `native_runtime_launch_identity_unavailable`, `native_mcp_launch_environment_unavailable`, and `native_package_context_digest_unavailable`. An existing key file is accepted as satisfied without opening a store; only a missing key is provisioned, once per home per process.
* **native:** a digest request that arrives while the pool has no parked resident client is granted a cold-start allowance on top of the steady-state budget. The pooled resident is spawned lazily, and a contended runner can spend several hundred milliseconds faulting a 20 MB binary in before it answers; charging that startup to the 500 ms degradation budget made launch-identity and package-context callers — which have no fallback — fail closed on a resident that was merely still starting, or one that a killed process had taken with it. The allowance tracks the pool instead of remembering past answers, so it is granted again whenever the resident has to be spawned (fresh process, retired client, killed resident) and never in steady state.
* **native:** the `*_unavailable` errors the context-digest wrappers raise now carry the transport's reason (`native_context_digest_unsupported`, `..._prerequisite_unavailable`, `..._request_too_large`, `..._result_invalid`, `native_overloaded`, or the resident client's own code such as `native_client_timed_out`). A bare "unavailable" could not distinguish a missing runtime from an unprovisionable guard home, an oversized request, a slow spawn, or a malformed answer.
* **native:** a context-digest request whose deadline ran out — the client's `native_client_timed_out` or the resident's own `native_client_deadline_exceeded` — is retried once with twice the cold-start allowance. The pooled resident serves one request at a time, so a sibling's long RPC could consume the steady-state budget and fail a request that was neither slow nor dead, and the resident's own bound (which the request carries) must not make the retry hopeless. Only a request that has already failed pays for the retry; every other failure still fails after a single attempt, and the reason names the transport, the attempt count and the budget that actually failed.
* **native:** a package-intent parse now sends the caller's `PATH` to the resident. The resident is long-lived, so its own `PATH` is the one it was spawned with; a manager it cannot resolve (`npx` from a test or tool directory) made the TypeScript launch evidence incomplete and sent a contained typecheck back to review even though the caller resolved the manager fine.
* **native:** a resident that answers a context-digest request with its own error envelope is now reported by that code — and recorded against the resilience breaker — instead of being flattened into `native_context_digest_result_invalid`. An envelope outside the contract keeps its code in the rejection reason, and a rejected result names the contract clause that rejected it with the offending keys, so a foreign frame, a stale frame and a truncated read are no longer indistinguishable.

## [3.63.0](https://github.com/hashgraph-online/hol-guard/compare/v3.62.0...v3.63.0) (2026-12-12)


### Features

* **browser:** show who owns the site and which files move on the approval card ([#9566](https://github.com/hashgraph-online/hol-guard/issues/9566)) ([04c7eca](https://github.com/hashgraph-online/hol-guard/commit/04c7ecac4359349a3c38c732fb207c0e7ec3e975))
* **cigar:** point Claude Code at definitions and failing tests after a tool call ([#9557](https://github.com/hashgraph-online/hol-guard/issues/9557)) ([4e644ff](https://github.com/hashgraph-online/hol-guard/commit/4e644ff822f3f664f8d053fd1c4a79e5a1337002))
* **extensions:** add command.hey-hi-hello command safety extension ([#9570](https://github.com/hashgraph-online/hol-guard/issues/9570)) ([e880da3](https://github.com/hashgraph-online/hol-guard/commit/e880da3e5cc7df4669a3dac15857e9566d5995fd))
* **extensions:** add Floo as an opt-in MCP extension ([#9582](https://github.com/hashgraph-online/hol-guard/issues/9582)) ([162ea2c](https://github.com/hashgraph-online/hol-guard/commit/162ea2cb8e9e60a483733fd9511a12137b278a4a))
* **extensions:** add MapleStats MCP protection ([8beaa85](https://github.com/hashgraph-online/hol-guard/commit/8beaa852754942208e4f2a048a0387c730a4efd7))
* **extensions:** add OceanAlt as an opt-in MCP extension ([#9064](https://github.com/hashgraph-online/hol-guard/issues/9064)) ([153c815](https://github.com/hashgraph-online/hol-guard/commit/153c815cc6d002c56155ee3b4c39513278f54e4a))
* **extensions:** add Stack AI Flow MCP protection ([1695602](https://github.com/hashgraph-online/hol-guard/commit/1695602a965150d7bcdb4f544e928eec366d61e2))
* **extensions:** add the opt-in Rota command extension ([#9548](https://github.com/hashgraph-online/hol-guard/issues/9548)) ([5e423c8](https://github.com/hashgraph-online/hol-guard/commit/5e423c81760a2b27666e365c23eefa84de53afa3))
* **extensions:** add the opt-in SearchWala MCP extension ([#9831](https://github.com/hashgraph-online/hol-guard/issues/9831)) ([22b3c3d](https://github.com/hashgraph-online/hol-guard/commit/22b3c3d6d73d3566f6b9b4e1131cbcd076d97874))
* **extensions:** cover XRPL batch and allowlist changes ([#9623](https://github.com/hashgraph-online/hol-guard/issues/9623)) ([9ccf3fd](https://github.com/hashgraph-online/hol-guard/commit/9ccf3fd6b1523a755c6ed891d718ffb51618e93f))
* **extensions:** generate provider contribution artifacts ([#9305](https://github.com/hashgraph-online/hol-guard/issues/9305)) ([0b8f7db](https://github.com/hashgraph-online/hol-guard/commit/0b8f7dbc077c08f48412ce13284860691ccafa22))
* **extensions:** include contributor Guard Pro trial note in claim notices ([#9719](https://github.com/hashgraph-online/hol-guard/issues/9719)) ([42f9744](https://github.com/hashgraph-online/hol-guard/commit/42f9744301fa6653f1785f81fc9ca5a271eb3667))
* **extensions:** review Daecore memory writes after local enablement ([417653f](https://github.com/hashgraph-online/hol-guard/commit/417653f50563999d50c2a6b72510305786ee7f05))
* **extensions:** review locally enabled agent-tool writes and execution ([9c58c14](https://github.com/hashgraph-online/hol-guard/commit/9c58c14e32d9b2d91942c6ad6a0d39d59769bb5b))
* **guard:** run contained pytest with quieter output ([#9565](https://github.com/hashgraph-online/hol-guard/issues/9565)) ([9eb1ad3](https://github.com/hashgraph-online/hol-guard/commit/9eb1ad321ae38d15a262e924b09c6cae51b62a8e))
* **hook-review:** move fence retry decisions into resident ([#9481](https://github.com/hashgraph-online/hol-guard/issues/9481)) ([e3a237a](https://github.com/hashgraph-online/hol-guard/commit/e3a237a6eca3c3be3dca494ae3db0df27919f536))
* **mcp:** add SpecHatch MCP server contribution (mcp.spechatch) ([#9547](https://github.com/hashgraph-online/hol-guard/issues/9547)) ([1344f4e](https://github.com/hashgraph-online/hol-guard/commit/1344f4e89fb60b3cb5cdf5886c8f690646652901))
* **networks:** authenticate received context proposals ([#9618](https://github.com/hashgraph-online/hol-guard/issues/9618)) ([69a9f86](https://github.com/hashgraph-online/hol-guard/commit/69a9f86a446c25ed9c5f920560f93ac5de51d2ed))
* **network:** send approved encrypted context ([1b33397](https://github.com/hashgraph-online/hol-guard/commit/1b33397c7eacd87c32805e7dcc3aed849919a626))
* **networks:** open local Swarm from one opt-in navigation entry ([#9734](https://github.com/hashgraph-online/hol-guard/issues/9734)) ([cfa596a](https://github.com/hashgraph-online/hol-guard/commit/cfa596a0d813ab3bb6c1e99f640d992e8fa37992))
* **networks:** open selected groups on a read-only Swarm roster ([#9738](https://github.com/hashgraph-online/hol-guard/issues/9738)) ([f2bd96c](https://github.com/hashgraph-online/hol-guard/commit/f2bd96c6056a4eada374c9b3aea057d7e7a7c6d4))
* **networks:** preview registration costs and link owned agents for free ([#9781](https://github.com/hashgraph-online/hol-guard/issues/9781)) ([87b1a19](https://github.com/hashgraph-online/hol-guard/commit/87b1a195505fedf45724340677bcf48005a3ae85))
* **networks:** provision signed alpha release assertions ([#9642](https://github.com/hashgraph-online/hol-guard/issues/9642)) ([e1bfaad](https://github.com/hashgraph-online/hol-guard/commit/e1bfaad4afe3d61f02bb34874bc39508d4111239))
* **networks:** register managed agents without pasting an API key ([#9754](https://github.com/hashgraph-online/hol-guard/issues/9754)) ([6acb145](https://github.com/hashgraph-online/hol-guard/commit/6acb145daffbeeb14cefb40138363d4c4c266e33))
* **networks:** require local review for bounded peer work and reconcile live receipts ([#9832](https://github.com/hashgraph-online/hol-guard/issues/9832)) ([9d16447](https://github.com/hashgraph-online/hol-guard/commit/9d16447ca218a04165006e82b2bc41679b881909))
* **networks:** review encrypted context before CIGAR admission ([d6bcf3c](https://github.com/hashgraph-online/hol-guard/commit/d6bcf3cb5b54ab2b80bd777de82ea941593f3bfc))
* **networks:** send and review encrypted peer work requests ([#9792](https://github.com/hashgraph-online/hol-guard/issues/9792)) ([4bb7a5c](https://github.com/hashgraph-online/hol-guard/commit/4bb7a5c3a5e0b0c8ff070d153b7d253d8608fb6e))
* **networks:** show delegated work controls and result digests ([#9730](https://github.com/hashgraph-online/hol-guard/issues/9730)) ([d13649a](https://github.com/hashgraph-online/hol-guard/commit/d13649ad500dd08cf3e3833f87d2f7d0d1811771))
* **networks:** verify and quarantine relayed context ([#9627](https://github.com/hashgraph-online/hol-guard/issues/9627)) ([53aaa29](https://github.com/hashgraph-online/hol-guard/commit/53aaa2978ff292fe72a7b97e66d9da1dcd492637))
* **scanner:** add one-command GitHub Actions setup ([f956e47](https://github.com/hashgraph-online/hol-guard/commit/f956e47a85371d74f2ef6c8b72af07039119d89d))
* **scanner:** compare calibration cases across fixture updates ([4d68739](https://github.com/hashgraph-online/hol-guard/commit/4d68739a6dc1889903e0767fbb698a456ecbb3b3))
* **scanner:** follow bounded MCP discovery pages ([#9821](https://github.com/hashgraph-online/hol-guard/issues/9821)) ([c27fd3d](https://github.com/hashgraph-online/hol-guard/commit/c27fd3df5e64709ea46ad6a818633d15a0c82b04))
* **scanner:** give maintainers actionable security fixes ([#9830](https://github.com/hashgraph-online/hol-guard/issues/9830)) ([936e15e](https://github.com/hashgraph-online/hol-guard/commit/936e15ea5056f067eea99b8d6916823e595a9996))
* **scanner:** preserve Claude marketplace entry overlays ([#9799](https://github.com/hashgraph-online/hol-guard/issues/9799)) ([dfb2065](https://github.com/hashgraph-online/hol-guard/commit/dfb20658308ce56da47850be994f86fd00fc634e))
* **scanner:** publish artifact graph ([#9512](https://github.com/hashgraph-online/hol-guard/issues/9512)) ([78984f1](https://github.com/hashgraph-online/hol-guard/commit/78984f17820a743826ed0efd9263d1c53864f9ca))
* **scanner:** publish the universal scan result schema ([#9633](https://github.com/hashgraph-online/hol-guard/issues/9633)) ([3a76365](https://github.com/hashgraph-online/hol-guard/commit/3a76365255ae760d5dc5d018e216f015721d1489))
* **scanner:** record redacted dependency declarations ([7414f25](https://github.com/hashgraph-online/hol-guard/commit/7414f253b1c622aecf18976b0014e9eec3ac73c8))
* **scanner:** report check coverage separately from earned points ([#9694](https://github.com/hashgraph-online/hol-guard/issues/9694)) ([7a2deed](https://github.com/hashgraph-online/hol-guard/commit/7a2deedd02ecf0c35e0c0c25dc5df278aebba1b6))
* **scanner:** scan Cursor plugin packages ([#9794](https://github.com/hashgraph-online/hol-guard/issues/9794)) ([3726699](https://github.com/hashgraph-online/hol-guard/commit/3726699ea55ff5d8ef6c5149ba2c78f013c63a19))
* **scanner:** scan portable Agent Plugins and their bundled skills and MCP configs ([961b717](https://github.com/hashgraph-online/hol-guard/commit/961b717c56f498cd08cc49edc0940001c915238e))
* **scanner:** support OpenCode v1 and v2 plugin formats ([8b22fee](https://github.com/hashgraph-online/hol-guard/commit/8b22feecaa35d5914b4316f180c38072f6b10f82))
* **scanner:** validate MCP OAuth discovery metadata ([#9626](https://github.com/hashgraph-online/hol-guard/issues/9626)) ([feb1abc](https://github.com/hashgraph-online/hol-guard/commit/feb1abcd277bf21d56cb3f625e4398404bc86e60))
* **scanner:** validate standalone Agent Skill file references ([#9667](https://github.com/hashgraph-online/hol-guard/issues/9667)) ([947973d](https://github.com/hashgraph-online/hol-guard/commit/947973d47cbbf025c3e98cd06a41332c2d9e12a8))
* **scanner:** verify standalone MCP Registry manifests offline ([c82fee0](https://github.com/hashgraph-online/hol-guard/commit/c82fee009cb5c6cbc108aa5e95c6c2a32554df31))
* **swarm:** bind controls and result digests to bounded runs ([#9817](https://github.com/hashgraph-online/hol-guard/issues/9817)) ([6aa45bd](https://github.com/hashgraph-online/hol-guard/commit/6aa45bd327001c65fab4e164005cf0b2e0a3fe64))
* **swarm:** check a managed launch after a lost reply ([#9779](https://github.com/hashgraph-online/hol-guard/issues/9779)) ([0c30c60](https://github.com/hashgraph-online/hol-guard/commit/0c30c60e5f53a7aff8344a60329d9467a17d8ca2))
* **swarm:** enforce single-turn runtime budgets and deadlines ([#9804](https://github.com/hashgraph-online/hol-guard/issues/9804)) ([7e7fab3](https://github.com/hashgraph-online/hol-guard/commit/7e7fab3d5c03f56367769702c64869e68f305abf))
* **swarm:** separate restricted planning turns from bounded runs ([#9826](https://github.com/hashgraph-online/hol-guard/issues/9826)) ([0f67d24](https://github.com/hashgraph-online/hol-guard/commit/0f67d24086b546f2fb044662e79e7e8047b32d88))


### Bug Fixes

* **browser:** flag a site name written with a look-alike full stop ([#9782](https://github.com/hashgraph-online/hol-guard/issues/9782)) ([887c76f](https://github.com/hashgraph-online/hol-guard/commit/887c76f889db2805f1560ba0f869110c3f7ad54d))
* **browser:** review a percent-encoded file URL that names a secret file ([#9587](https://github.com/hashgraph-online/hol-guard/issues/9587)) ([6df0221](https://github.com/hashgraph-online/hol-guard/commit/6df02217c5a49625fd8032b2b9ea3a1987c31d60))
* **ci:** include native test dependencies in Python planning ([#9760](https://github.com/hashgraph-online/hol-guard/issues/9760)) ([7c87c2f](https://github.com/hashgraph-online/hol-guard/commit/7c87c2fba69bfd0ea2eb9517d7144bb176add6de))
* **ci:** isolate contributor extension artifact validation ([#9643](https://github.com/hashgraph-online/hol-guard/issues/9643)) ([43ce6af](https://github.com/hashgraph-online/hol-guard/commit/43ce6af69ebfa42052ac90bb65fbd4947ce66c1f))
* **ci:** run native OpenCode tests in platform validation ([dfa6e4b](https://github.com/hashgraph-online/hol-guard/commit/dfa6e4b81230edc680f3bf137052e60f5a5c6000))
* **command:** accept longer quoted GitHub reports within the command limit ([84b7b31](https://github.com/hashgraph-online/hol-guard/commit/84b7b31605dfd15f4cea0d76c7c7da041a3782f1))
* **command:** let an agent read Guard's passive doctor reports ([#9818](https://github.com/hashgraph-online/hol-guard/issues/9818)) ([b39266b](https://github.com/hashgraph-online/hol-guard/commit/b39266b50a95e09ff38200334d849464ae99f57c))
* **command:** let the end-of-turn card carry reply buttons ([#9733](https://github.com/hashgraph-online/hol-guard/issues/9733)) ([9eba114](https://github.com/hashgraph-online/hol-guard/commit/9eba114fca1d88eb7c99a86a56dd3a6d8f5ce921))
* **command:** recognize numbered event labels and author IDs in source edits ([8c05678](https://github.com/hashgraph-online/hol-guard/commit/8c0567826e3afc8c1dc663b7bd85116c646772d4))
* **command:** recognize workflow edits in registered sibling worktrees ([4a31c1e](https://github.com/hashgraph-online/hol-guard/commit/4a31c1e6fe9ebf9e921d40bb8934b91d5b30fed8))
* **containment:** keep source files named for a key readable in the sandbox ([#9687](https://github.com/hashgraph-online/hol-guard/issues/9687)) ([13288c9](https://github.com/hashgraph-online/hol-guard/commit/13288c95452eb34e2525b31d4d24bc459bb7cbd9))
* **dashboard:** drop the file chip the upload row already covers ([#9576](https://github.com/hashgraph-online/hol-guard/issues/9576)) ([922c05b](https://github.com/hashgraph-online/hol-guard/commit/922c05bcf74e3359cc192792d8caa6d690cf24df))
* **dashboard:** explain browser steps by what they do, not a tool name ([#9616](https://github.com/hashgraph-online/hol-guard/issues/9616)) ([6af8147](https://github.com/hashgraph-online/hol-guard/commit/6af8147c03414f37eef33e4dd35757852ff08c0a))
* **dashboard:** flag unencrypted sites and browser sign-in uploads on the browser card ([#9689](https://github.com/hashgraph-online/hol-guard/issues/9689)) ([c6956b9](https://github.com/hashgraph-online/hol-guard/commit/c6956b98b02d434b9adb9007b76facaa9d9eae76))
* **dashboard:** keep a masked browser script's code on the review card ([#9581](https://github.com/hashgraph-online/hol-guard/issues/9581)) ([1562bfb](https://github.com/hashgraph-online/hol-guard/commit/1562bfb97ada1d8f7d5d9ad7aa8e1a58e926aa23))
* **dashboard:** lead the upload warning with a key or sign-in file ([#9724](https://github.com/hashgraph-online/hol-guard/issues/9724)) ([889db35](https://github.com/hashgraph-online/hol-guard/commit/889db3576a6fab3e19a235ae985946aa9f490624))
* **dashboard:** name the cookies and sites a browser cookie step touches ([#9649](https://github.com/hashgraph-online/hol-guard/issues/9649)) ([c97bc66](https://github.com/hashgraph-online/hol-guard/commit/c97bc665fe56aaf3e1bc8e2528610533950e9cad))
* **dashboard:** show every code field on a browser script card ([#9579](https://github.com/hashgraph-online/hol-guard/issues/9579)) ([623ede1](https://github.com/hashgraph-online/hol-guard/commit/623ede185c5aac9509230583d8a1d6bc252d6fb9))
* **dashboard:** show what a browser navigation opens when it has no web site ([#9695](https://github.com/hashgraph-online/hol-guard/issues/9695)) ([a131fc9](https://github.com/hashgraph-online/hol-guard/commit/a131fc993f6e10a5086c3f6935659a25c805e295))
* **edge:** review large Oh My Pi tool results through their encrypted reference ([#9583](https://github.com/hashgraph-online/hol-guard/issues/9583)) ([cfe7191](https://github.com/hashgraph-online/hol-guard/commit/cfe7191f6645cda714e1fac579ee3546ef7e66a9))
* **gauntlet:** accept a declared missing program inside a contained run ([#9798](https://github.com/hashgraph-online/hol-guard/issues/9798)) ([619d622](https://github.com/hashgraph-online/hol-guard/commit/619d6228f09294d4832be3a35cae18358d248cc4))
* **gauntlet:** judge the agent-output reads Oh My Pi 19.4 makes ([#9800](https://github.com/hashgraph-online/hol-guard/issues/9800)) ([402ec74](https://github.com/hashgraph-online/hol-guard/commit/402ec74e53208c9e1f8ccf6d5be8813d2b2c60ad))
* **gauntlet:** move a failing round to the open-weight fallback while it runs ([#9574](https://github.com/hashgraph-online/hol-guard/issues/9574)) ([ac81521](https://github.com/hashgraph-online/hol-guard/commit/ac815213086400bc039578b72a0d8e95ad5db6c1))
* **gauntlet:** preserve existing shared work-root permissions ([#9652](https://github.com/hashgraph-online/hol-guard/issues/9652)) ([e5f7938](https://github.com/hashgraph-online/hol-guard/commit/e5f79387cbef307cb90c567a7da0b52ea0fabcd7))
* **gauntlet:** read the bash notices Oh My Pi 19.4 prints ([#9797](https://github.com/hashgraph-online/hol-guard/issues/9797)) ([b438306](https://github.com/hashgraph-online/hol-guard/commit/b438306bead18524d8c671d7e60bc5ddf76b37fd))
* **gauntlet:** record referenced hook payloads and shorten the case work folder ([#9646](https://github.com/hashgraph-online/hol-guard/issues/9646)) ([ea16236](https://github.com/hashgraph-online/hol-guard/commit/ea1623613ba9450d42e1b42ce7f1c468fecc023b))
* **guard:** accept every Oh My Pi line window on host references ([#9780](https://github.com/hashgraph-online/hol-guard/issues/9780)) ([2f3ecca](https://github.com/hashgraph-online/hol-guard/commit/2f3ecca966ff9199404fe314a372a78ea7e47485))
* **guard:** admit read-only command controls verbs ([#9571](https://github.com/hashgraph-online/hol-guard/issues/9571)) ([e9584a0](https://github.com/hashgraph-online/hol-guard/commit/e9584a03aec00f624003923b7e46468715d5b738))
* **guard:** allow read-only sed in checked scratch pipelines ([d4ddac5](https://github.com/hashgraph-online/hol-guard/commit/d4ddac5b2aad3c6ef9b4b446f77beea7c681867d))
* **guard:** ask agents to read the safety guide once per session ([#9885](https://github.com/hashgraph-online/hol-guard/issues/9885)) ([4d55e7e](https://github.com/hashgraph-online/hol-guard/commit/4d55e7edfb555908a589ea7ed7c8f4bea4fbc768))
* **guard:** contain Python heredoc probes piped to a reader on their first line ([#9578](https://github.com/hashgraph-online/hol-guard/issues/9578)) ([621e4ad](https://github.com/hashgraph-online/hol-guard/commit/621e4ad893fd684cbba049454121c48adea1b369))
* **guard:** contain Python heredoc probes run with -O, -B or a warning filter ([#9577](https://github.com/hashgraph-online/hol-guard/issues/9577)) ([33cba30](https://github.com/hashgraph-online/hol-guard/commit/33cba3020d86832324307ec3dbeb37c1bef957a7))
* **guard:** honor a Watch setting for package commands from Claude Code, Codex and Devin ([#9560](https://github.com/hashgraph-online/hol-guard/issues/9560)) ([e74ac37](https://github.com/hashgraph-online/hol-guard/commit/e74ac37a38a453de48bf53451a7ee8bb04838550))
* **guard:** let a contained run that hits its deadline reach the agent's fallback ([#9857](https://github.com/hashgraph-online/hol-guard/issues/9857)) ([3473eaa](https://github.com/hashgraph-online/hol-guard/commit/3473eaa5b569d8ca396d0640505e784be8be740d))
* **guard:** let contained Node runs settle on a default install ([#9538](https://github.com/hashgraph-online/hol-guard/issues/9538)) ([4819a8c](https://github.com/hashgraph-online/hol-guard/commit/4819a8c4cd187fb1421d4f55f93913db18f7677b))
* **guard:** let rustfmt --check read a module's plain child files ([#9567](https://github.com/hashgraph-online/hol-guard/issues/9567)) ([cf5bfa4](https://github.com/hashgraph-online/hol-guard/commit/cf5bfa4f73a958bbad4232dffd2a677d229f6518))
* **guard:** offer browser setup only when one sentence asks for browser work ([#9546](https://github.com/hashgraph-online/hol-guard/issues/9546)) ([8d756a3](https://github.com/hashgraph-online/hol-guard/commit/8d756a348a182e8997605dcf28f4a9e24c418ea0))
* **guard:** prove each brace alternative of a Claude or Qoder Glob pattern ([#9654](https://github.com/hashgraph-online/hol-guard/issues/9654)) ([46aa835](https://github.com/hashgraph-online/hol-guard/commit/46aa835053ed151af0691fdec2ecbaffdcc3df31))
* **guard:** prove path-shaped Grep globs against every ripgrep match base ([#9660](https://github.com/hashgraph-online/hol-guard/issues/9660)) ([076d15a](https://github.com/hashgraph-online/hol-guard/commit/076d15a6ae5ba8c7b20b9edb95d834639457d591))
* **guard:** read a Python heredoc whose printed text holds non-ASCII characters ([#9877](https://github.com/hashgraph-online/hol-guard/issues/9877)) ([2aec843](https://github.com/hashgraph-online/hol-guard/commit/2aec8435b3bef5ecde5fb28bd86a30275731f6bc))
* **guard:** read an escape-table backslash and a licence comment correctly in Python heredocs ([#9573](https://github.com/hashgraph-online/hol-guard/issues/9573)) ([1203c6c](https://github.com/hashgraph-online/hol-guard/commit/1203c6ce5e7ce02c53cb68dd1199bda999a18a8e))
* **guard:** read the queries and scripts kept in agent plan folders ([#9770](https://github.com/hashgraph-online/hol-guard/issues/9770)) ([3bfe9af](https://github.com/hashgraph-online/hol-guard/commit/3bfe9afc0e7ae86f9bfd3efe5431a47356800339))
* **guard:** recognize checked source globs in read-only commands ([d7fecde](https://github.com/hashgraph-online/hol-guard/commit/d7fecdec5f49ef5d589eedc5461f6b6700e422bf))
* **guard:** recognize SQLite comparison values in read-only queries ([a003cfd](https://github.com/hashgraph-online/hol-guard/commit/a003cfdd43aa0849abf1b8110ddb27ce1910b3d0))
* **guard:** record every contained run failure and tell the agent how to recover ([#9739](https://github.com/hashgraph-online/hol-guard/issues/9739)) ([dc0e001](https://github.com/hashgraph-online/hol-guard/commit/dc0e00121112606a2959406e8d7c00af11de19e1))
* **guard:** report credential reads in command test and credential paths in MCP configs ([#9558](https://github.com/hashgraph-online/hol-guard/issues/9558)) ([4fd2696](https://github.com/hashgraph-online/hol-guard/commit/4fd2696d30e8e74e804f3e8d3fd96a740ae71ba0))
* **guard:** resolve home-relative directories before sandbox launch ([e7ea519](https://github.com/hashgraph-online/hol-guard/commit/e7ea519430c6588dbf2bcb7029499cf4abfc6558))
* **guard:** run a Python heredoc that imports a project library in the sandbox its python -c form uses ([#9564](https://github.com/hashgraph-online/hol-guard/issues/9564)) ([06b3dc4](https://github.com/hashgraph-online/hol-guard/commit/06b3dc46e55e2a309b6ce5fdab7936c87abf116a))
* **guard:** run Python heredocs with a quote in a comment in the native sandbox ([#9846](https://github.com/hashgraph-online/hol-guard/issues/9846)) ([6e4d47d](https://github.com/hashgraph-online/hol-guard/commit/6e4d47dc61d8c2e7bb64bc25dfedae6bd7d812b9))
* **guard:** search and read a project's own committed hidden folders ([#9801](https://github.com/hashgraph-online/hol-guard/issues/9801)) ([52743cd](https://github.com/hashgraph-online/hol-guard/commit/52743cd53066dffd4f5cf3ebf9b1fe28071a2f48))
* **guard:** send a syntax-check chain to review when a loader or npm variable is exported ([#9539](https://github.com/hashgraph-online/hol-guard/issues/9539)) ([4c95217](https://github.com/hashgraph-online/hol-guard/commit/4c9521792cfa8db4f00d6ef78a149b293d671248))
* **guard:** show plan-folder reads the read review already allowed ([#9843](https://github.com/hashgraph-online/hol-guard/issues/9843)) ([ccf1cd9](https://github.com/hashgraph-online/hol-guard/commit/ccf1cd9c203e94a5f421e9b0fcd9dcbd397a951f))
* **guard:** stop reading a dotted name such as jinja2.Environment as a .env file ([#9763](https://github.com/hashgraph-online/hol-guard/issues/9763)) ([c5490fe](https://github.com/hashgraph-online/hol-guard/commit/c5490feba6a1ce8e30dfa80ecc84cf94ae96bf84))
* **guard:** treat a literal $ in a git message as text in the workspace sandbox ([#9569](https://github.com/hashgraph-online/hol-guard/issues/9569)) ([762efe7](https://github.com/hashgraph-online/hol-guard/commit/762efe7d2be28769e52e81be3cf214f8e1c1f1ca))
* **guard:** treat an Oh My Pi read of a public web page as a web request ([#9773](https://github.com/hashgraph-online/hol-guard/issues/9773)) ([64c2ed3](https://github.com/hashgraph-online/hol-guard/commit/64c2ed3ccf0dd412b35769c798e852955f912010))
* **hook-core:** pass Oh My Pi image reads in Watch mode ([b3f2c70](https://github.com/hashgraph-online/hol-guard/commit/b3f2c70457306703f5ae91158fe8fc56f15abf46))
* **hooks:** count the daemon's own direct requests apart from the harness ([#9767](https://github.com/hashgraph-online/hol-guard/issues/9767)) ([c1a62df](https://github.com/hashgraph-online/hol-guard/commit/c1a62df3a657c79b580c2498edd9d06fd16a8e81))
* **hooks:** finish a displaced daemon's drain and accept Oh My Pi call ids ([#9771](https://github.com/hashgraph-online/hol-guard/issues/9771)) ([41f00d6](https://github.com/hashgraph-online/hol-guard/commit/41f00d6799c5f3f81f7786c56e9003349889fd97))
* **hooks:** honor native event file refusals ([#9803](https://github.com/hashgraph-online/hol-guard/issues/9803)) ([56045eb](https://github.com/hashgraph-online/hol-guard/commit/56045eb00728d4aaee1610da2319b8e83549764c))
* **hooks:** keep the direct lane bound to the consumer its ACK names ([#9748](https://github.com/hashgraph-online/hol-guard/issues/9748)) ([2d2a114](https://github.com/hashgraph-online/hol-guard/commit/2d2a1142d41834d98f6bcfeaf6fd00623f01ef64))
* **hooks:** let a withdrawn publisher's shutdown drain hand off to the attested peer ([#9772](https://github.com/hashgraph-online/hol-guard/issues/9772)) ([a4a8333](https://github.com/hashgraph-online/hol-guard/commit/a4a83334c2c9cb08eac065ebc36ee71e2d288856))
* **hooks:** let PostToolUse scan an agent's plan and memory notes ([#9863](https://github.com/hashgraph-online/hol-guard/issues/9863)) ([f551197](https://github.com/hashgraph-online/hol-guard/commit/f55119778e0930f08783f47a4af34844078c89c3))
* **hook:** spend an Allow once only when the direct answer is final ([#9697](https://github.com/hashgraph-online/hol-guard/issues/9697)) ([7db10c5](https://github.com/hashgraph-online/hol-guard/commit/7db10c558ef809a2f0c371565e8211c81d4e4c1a))
* **hooks:** reject departed Windows ACK publishers during admission ([#9650](https://github.com/hashgraph-online/hol-guard/issues/9650)) ([20c4396](https://github.com/hashgraph-online/hol-guard/commit/20c4396a1230863598cf3f0a078f8d2e9b61814d))
* **hooks:** settle a command activity the evidence writer refuses ([#9762](https://github.com/hashgraph-online/hol-guard/issues/9762)) ([bab3836](https://github.com/hashgraph-online/hol-guard/commit/bab383605551375f21726c885f06dd3e2e1e1c69))
* **hooks:** stop replaying Codex approval preparation after a lost reply ([e40bf18](https://github.com/hashgraph-online/hol-guard/commit/e40bf189c9eeca4c073fd61111999ebcd39ecf05))
* **inventory:** check capture permission before reading and uploading files ([#9820](https://github.com/hashgraph-online/hol-guard/issues/9820)) ([5dc8dfe](https://github.com/hashgraph-online/hol-guard/commit/5dc8dfe429f3375f9b46f79d41bb3e8bc83b1cb5))
* **network:** report durable context relay receipts ([a904fc4](https://github.com/hashgraph-online/hol-guard/commit/a904fc4dc9f1788fadf6d8990b12871c03da8d06))
* **networks:** forget local relay credentials when switching off ([#9848](https://github.com/hashgraph-online/hol-guard/issues/9848)) ([779273b](https://github.com/hashgraph-online/hol-guard/commit/779273be7771a985a1fd18b51b8061e1f217f7ca))
* **networks:** gate hook review and bind quarantine receipts ([#9609](https://github.com/hashgraph-online/hol-guard/issues/9609)) ([c718c66](https://github.com/hashgraph-online/hol-guard/commit/c718c668b9fccc924185282853d14ed64d187c93))
* **networks:** hide disabled capability and expose removal commit ([#9541](https://github.com/hashgraph-online/hol-guard/issues/9541)) ([b60dfd8](https://github.com/hashgraph-online/hol-guard/commit/b60dfd84045cf33f59f5b2316ca2461cb0854db2))
* **networks:** keep work controls pending until the executor confirms ([#9761](https://github.com/hashgraph-online/hol-guard/issues/9761)) ([34bb463](https://github.com/hashgraph-online/hol-guard/commit/34bb46348d1c15180fb5188fbbafa6f51caa0528))
* **networks:** let an owner relink a disconnected run without another purchase ([#9852](https://github.com/hashgraph-online/hol-guard/issues/9852)) ([3f530a2](https://github.com/hashgraph-online/hol-guard/commit/3f530a2dca0b022adf0804d628e55a971f135c74))
* **networks:** prevent stale encrypted journal writes across processes ([#9805](https://github.com/hashgraph-online/hol-guard/issues/9805)) ([a3bfbfa](https://github.com/hashgraph-online/hol-guard/commit/a3bfbfaaaee0106ae283bb42a7b1f350251dd853))
* **networks:** restore Dashboard enrollment recovery and key refresh ([#9865](https://github.com/hashgraph-online/hol-guard/issues/9865)) ([eea1d3e](https://github.com/hashgraph-online/hol-guard/commit/eea1d3e637f5216e3dbc34aa3905a2d39098c900))
* **networks:** serve Dashboard deep links ([#9698](https://github.com/hashgraph-online/hol-guard/issues/9698)) ([53f2db9](https://github.com/hashgraph-online/hol-guard/commit/53f2db9e992fd035bf500a0f68f1b737604b3d5a))
* **networks:** validate delegated work and bind retries ([#9720](https://github.com/hashgraph-online/hol-guard/issues/9720)) ([e96de81](https://github.com/hashgraph-online/hol-guard/commit/e96de81b6e5963453d7cc40b8d5c490caca4fe93))
* **networks:** verify Work receipts against the local Swarm resident ([#9790](https://github.com/hashgraph-online/hol-guard/issues/9790)) ([3bbf9c9](https://github.com/hashgraph-online/hol-guard/commit/3bbf9c98d876da1efe32651feef4f5243320d864))
* **omp:** read subagent output, settings and line-selected skill references without review ([#9693](https://github.com/hashgraph-online/hol-guard/issues/9693)) ([c771fc6](https://github.com/hashgraph-online/hol-guard/commit/c771fc6bae818f0864f6b866b54753da0a0181ea))
* **omp:** split a search or read path list too long to look up whole ([#9692](https://github.com/hashgraph-online/hol-guard/issues/9692)) ([34ba4c1](https://github.com/hashgraph-online/hol-guard/commit/34ba4c14d0d15bf82b551cda3045de1245ba92b3))
* **opencode:** honor blocking verdicts in native hook exits ([#9593](https://github.com/hashgraph-online/hol-guard/issues/9593)) ([fc9c912](https://github.com/hashgraph-online/hol-guard/commit/fc9c912d0472e00ff50502548c40845d725323c7))
* **packages:** stop asking about pinned build tools run from the local install ([#9588](https://github.com/hashgraph-online/hol-guard/issues/9588)) ([4992a2a](https://github.com/hashgraph-online/hol-guard/commit/4992a2a577ca2a872c61d31124ceac8a17ad5239))
* **packages:** treat a linked node_modules entry as the local runner ([#9572](https://github.com/hashgraph-online/hol-guard/issues/9572)) ([52af265](https://github.com/hashgraph-online/hol-guard/commit/52af26556a1a3d2eac0c7b6a43fcd6c9307adbf8))
* **pi:** keep a large image in an Oh My Pi tool result ([#9611](https://github.com/hashgraph-online/hol-guard/issues/9611)) ([4634b06](https://github.com/hashgraph-online/hol-guard/commit/4634b06a6ec8fecc89fa1f362f47b351e69e4289))
* **privacy:** redact standalone network credentials from logs and evidence ([#9769](https://github.com/hashgraph-online/hol-guard/issues/9769)) ([a305666](https://github.com/hashgraph-online/hol-guard/commit/a30566633495f57cca32d0c7859ff0adae0619ac))
* **prompt:** read a needs-format status beside a code check as code formatting ([#9864](https://github.com/hashgraph-online/hol-guard/issues/9864)) ([a2e77d4](https://github.com/hashgraph-online/hol-guard/commit/a2e77d49b5a57462b4abb2b7a3c624532e0a82a4))
* **runtime:** count the contained sink's receipt-only question apart from hook answers ([#9816](https://github.com/hashgraph-online/hol-guard/issues/9816)) ([0700550](https://github.com/hashgraph-online/hol-guard/commit/070055000ca53d23b667da998f57de212c35713c))
* **runtime:** keep the daemon's direct-lane binding through contained runs ([#9824](https://github.com/hashgraph-online/hol-guard/issues/9824)) ([4812fb9](https://github.com/hashgraph-online/hol-guard/commit/4812fb984b58ebd08ec0364615b43cddda66b357))
* **runtime:** let an older evidence drain quiesce after its successor withdraws ([#9815](https://github.com/hashgraph-online/hol-guard/issues/9815)) ([f5d3e56](https://github.com/hashgraph-online/hol-guard/commit/f5d3e56d54aa807b9b6d9afb1e74f8d200645a94))
* **runtime:** settle the direct-lane workspace without the Windows extended prefix ([#9550](https://github.com/hashgraph-online/hol-guard/issues/9550)) ([da2fe18](https://github.com/hashgraph-online/hol-guard/commit/da2fe18610b68216bfb6f039b05336d2b33f3ce7))
* **runtime:** share the Windows realpath spelling with the MCP relay and launch identity ([#9561](https://github.com/hashgraph-online/hol-guard/issues/9561)) ([473e5f2](https://github.com/hashgraph-online/hol-guard/commit/473e5f2a505b775b54dd185794191c88950a7653))
* **sandbox:** drop a harness's inherited PYTHONPATH instead of refusing the run ([#9722](https://github.com/hashgraph-online/hol-guard/issues/9722)) ([3812668](https://github.com/hashgraph-online/hol-guard/commit/3812668f5ea1f8b8ff51613c4fc834df78d08e57))
* **sandbox:** run src:$PYTHONPATH in the workspace sandbox when the shell exports PYTHONPATH ([#9807](https://github.com/hashgraph-online/hol-guard/issues/9807)) ([3cbf5c5](https://github.com/hashgraph-online/hol-guard/commit/3cbf5c53a8d6da8262ddf53517d62c743822595b))
* **scanner:** clarify Cisco MCP analyzer setup ([1d570ef](https://github.com/hashgraph-online/hol-guard/commit/1d570ef8d0399515245ff193e03447a98e072509))
* **scanner:** compare release scores on matching evidence ([#9699](https://github.com/hashgraph-online/hol-guard/issues/9699)) ([dc55dc8](https://github.com/hashgraph-online/hol-guard/commit/dc55dc8fe8c790a8d407ef8a019570b3e7fc260c))
* **scanner:** keep submission verification artifacts shareable ([#9714](https://github.com/hashgraph-online/hol-guard/issues/9714)) ([8cf33aa](https://github.com/hashgraph-online/hol-guard/commit/8cf33aac4903a5858a7cca5064f049b6eabef091))
* **scanner:** merge project and nested OpenCode configuration ([467b81f](https://github.com/hashgraph-online/hol-guard/commit/467b81fc2e9700f9e9108f00459bda0cb7921630))
* **scanner:** publish portable action report locations ([#9718](https://github.com/hashgraph-online/hol-guard/issues/9718)) ([ad72568](https://github.com/hashgraph-online/hol-guard/commit/ad72568eada634cc7f6e9d540938bfaa26ec91dd))
* **scanner:** recognize local Claude marketplace plugins ([71db82d](https://github.com/hashgraph-online/hol-guard/commit/71db82d97c27c164dbdd2268cd2dd41fdb9139d9))
* **scanner:** recognize MCP Registry servers alongside host plugins ([a5d2c94](https://github.com/hashgraph-online/hol-guard/commit/a5d2c943b01dd7ee90d237dfe579b58d20798743))
* **scanner:** redact analyzer failure diagnostics ([#9711](https://github.com/hashgraph-online/hol-guard/issues/9711)) ([8adce4d](https://github.com/hashgraph-online/hol-guard/commit/8adce4d4f203763cc4763bec7dbf76d8fac16c39))
* **scanner:** report incomplete skill analyzer coverage ([12a7d14](https://github.com/hashgraph-online/hol-guard/commit/12a7d14fe0cbed49d62a4d3ff8e23ce10d4a64cd))
* **scanner:** report only verified MCP stdio protocol versions ([10f51fa](https://github.com/hashgraph-online/hol-guard/commit/10f51fa83d8ca514f95cdcc034fa036055de5dc1))
* **scanner:** report remote MCP rate limits ([#9631](https://github.com/hashgraph-online/hol-guard/issues/9631)) ([a3b6375](https://github.com/hashgraph-online/hol-guard/commit/a3b63750fc6c75011308818e1ab47200e4ff8712))
* **scanner:** report unknown drift when runtime observations are missing ([#9882](https://github.com/hashgraph-online/hol-guard/issues/9882)) ([26c8e1c](https://github.com/hashgraph-online/hol-guard/commit/26c8e1c7c3e9522c2ed0f34397faf776fd0e76d9))
* **scanner:** require complete MCP discovery for capability evidence ([b2a3528](https://github.com/hashgraph-online/hol-guard/commit/b2a3528f3f32b28e58d35cdce009c7e3fb6afefe))
* **scanner:** require current evidence for verified scans ([#9596](https://github.com/hashgraph-online/hol-guard/issues/9596)) ([2a59994](https://github.com/hashgraph-online/hol-guard/commit/2a599948161e583ac845094a2a3f6b86fdf3059c))
* **scanner:** require valid behavior receipts for runtime trust ([#9712](https://github.com/hashgraph-online/hol-guard/issues/9712)) ([e68ed72](https://github.com/hashgraph-online/hol-guard/commit/e68ed7205d20d755f1e8bad9ddd82308c4712201))
* **scanner:** review unfinished applicable checks ([#9796](https://github.com/hashgraph-online/hol-guard/issues/9796)) ([76066f0](https://github.com/hashgraph-online/hol-guard/commit/76066f07c944ab7454871744ecca75131bc030d9))
* **scanner:** score package evidence separately from integration status ([#9751](https://github.com/hashgraph-online/hol-guard/issues/9751)) ([74709b1](https://github.com/hashgraph-online/hol-guard/commit/74709b11c12faabc4cba3bbad9e2a4a167c95bb9))
* **scanner:** track incomplete calibration checks separately ([#9723](https://github.com/hashgraph-online/hol-guard/issues/9723)) ([391f05a](https://github.com/hashgraph-online/hol-guard/commit/391f05aaa5ea03f771ef89a1ecc8d90b882c6c97))
* **scanner:** validate tool schemas in MCP discovery ([#9881](https://github.com/hashgraph-online/hol-guard/issues/9881)) ([9d43ad1](https://github.com/hashgraph-online/hol-guard/commit/9d43ad1f1b2d99e4b6c11d5bda7633d370948470))
* **scanner:** withhold MCP verification for uninspected pages ([ba511d5](https://github.com/hashgraph-online/hol-guard/commit/ba511d546d385cb29068472c804c1adc04e32794))
* **scanner:** withhold third-party analyzer finding prose ([#9866](https://github.com/hashgraph-online/hol-guard/issues/9866)) ([f02d84d](https://github.com/hashgraph-online/hol-guard/commit/f02d84d8ade8efe77b8dbad63646f10e7e124edc))
* **search:** allow names-only recursive listings of a repository's own hidden folders ([#9668](https://github.com/hashgraph-online/hol-guard/issues/9668)) ([eb6e047](https://github.com/hashgraph-online/hol-guard/commit/eb6e047b4e92105774aace508ae28f227818bfc5))
* **secrets:** open Windows key initialization lock with write access ([#9708](https://github.com/hashgraph-online/hol-guard/issues/9708)) ([d6702a2](https://github.com/hashgraph-online/hol-guard/commit/d6702a2e562c44da87c27ce4cd1f87f8b3672d79))
* **settings:** restore the Agent Networks alpha toggle ([0608c14](https://github.com/hashgraph-online/hol-guard/commit/0608c140028906466e614befd29859da7d9ea8eb))
* **shell:** allow loops that read folders through guarded subshells ([#9727](https://github.com/hashgraph-online/hol-guard/issues/9727)) ([33557b5](https://github.com/hashgraph-online/hol-guard/commit/33557b581f4060143a9991b3722e31f4257a7770))
* **shell:** allow read-only looks at a sibling checkout from a worktree ([#9551](https://github.com/hashgraph-online/hol-guard/issues/9551)) ([fe29905](https://github.com/hashgraph-online/hol-guard/commit/fe299058f8929f0260be7621b06b8d40ccb896a3))
* **shell:** allow rustfmt --check to lead a chain of proven steps ([#9682](https://github.com/hashgraph-online/hol-guard/issues/9682)) ([05d4e38](https://github.com/hashgraph-online/hol-guard/commit/05d4e38cc515929e5c7f781a20aca47d4aabb573))
* **shell:** let a middle ls glob skip plain files beside the directories it matches ([#9628](https://github.com/hashgraph-online/hol-guard/issues/9628)) ([b049d3a](https://github.com/hashgraph-online/hol-guard/commit/b049d3a101fbb05cf99192b3ae092d3f6c0c9440))
* **shell:** read a counted for loop that polls as one pass ([#9813](https://github.com/hashgraph-online/hol-guard/issues/9813)) ([b5d98ee](https://github.com/hashgraph-online/hol-guard/commit/b5d98eef1a2b60b2fc37cf7cbe532a8fde5b643f))
* **shell:** read a dollar sign inside single quotes as a character ([#9837](https://github.com/hashgraph-online/hol-guard/issues/9837)) ([2f8d4b4](https://github.com/hashgraph-online/hol-guard/commit/2f8d4b48fe9401a80f9a35eb99cdbd56e29e89bc))
* **shell:** read for loops over a comma brace like their spelled-out words ([#9745](https://github.com/hashgraph-online/hol-guard/issues/9745)) ([871234d](https://github.com/hashgraph-online/hol-guard/commit/871234da720bf0d7a74aa30fc6f2fe327bfcd08a))
* **shell:** read polls and loop labels whose substitutions pipe or quote a space ([#9840](https://github.com/hashgraph-online/hol-guard/issues/9840)) ([3c76fbb](https://github.com/hashgraph-online/hol-guard/commit/3c76fbb6c03de04f1d3f9e111f7dab60815ee010))
* **shell:** read version-directory globs and loops below a hidden home folder ([#9871](https://github.com/hashgraph-online/hol-guard/issues/9871)) ([6dcb812](https://github.com/hashgraph-online/hol-guard/commit/6dcb812ec01ba64e870c49c5a0f510fc32983f59))
* **shell:** treat a chained cat heredoc as file content ([#9703](https://github.com/hashgraph-online/hol-guard/issues/9703)) ([4b75985](https://github.com/hashgraph-online/hol-guard/commit/4b7598592efbe46450d5b6bfad471a37f2debb23))
* **sink:** ask the resident again when its wrapper plan is momentarily unavailable ([#9562](https://github.com/hashgraph-online/hol-guard/issues/9562)) ([61aa581](https://github.com/hashgraph-online/hol-guard/commit/61aa58118de462f08c8290da5c4b5eed37be56f9))
* **supply-chain:** let a widely used npm package continue from a watch ([#9528](https://github.com/hashgraph-online/hol-guard/issues/9528)) ([d711c85](https://github.com/hashgraph-online/hol-guard/commit/d711c8591f2628769e2e28a3f2762c1ac1c3d03e))
* **windows:** prune ACK renewals after daemon stop ([bc80356](https://github.com/hashgraph-online/hol-guard/commit/bc803569eef53fb697c5472886cb9deefb8c0cf6))


### Performance Improvements

* **cigar:** name the tests covering an edited Python file ([#9707](https://github.com/hashgraph-online/hol-guard/issues/9707)) ([15ba919](https://github.com/hashgraph-online/hol-guard/commit/15ba9197120ed80407662e072294876378f27c74))
* **cigar:** quote less code in CIGAR's prompt notes ([#9586](https://github.com/hashgraph-online/hol-guard/issues/9586)) ([24887a0](https://github.com/hashgraph-online/hol-guard/commit/24887a03132d3edaff25e08c0bceced1c8b10ef3))
* **guard:** keep network and credential screens on the fast regex engine ([#9545](https://github.com/hashgraph-online/hol-guard/issues/9545)) ([6fc31ad](https://github.com/hashgraph-online/hol-guard/commit/6fc31ad27b21430ada0b8bd5d71172488eaf592f))
* **guard:** screen Python host reach on ASCII-folded source ([#9555](https://github.com/hashgraph-online/hol-guard/issues/9555)) ([a866179](https://github.com/hashgraph-online/hol-guard/commit/a86617944b38edcc85b4a4721a33d7b4b86ea9b5))
* **native:** load config and compose policy through an idle resident ([#8715](https://github.com/hashgraph-online/hol-guard/issues/8715)) ([bae4b99](https://github.com/hashgraph-online/hol-guard/commit/bae4b9966b5628d28f1cd94416a6f3008b99311b))
* **pretool:** screen each imported module once per evaluation ([#9552](https://github.com/hashgraph-online/hol-guard/issues/9552)) ([d7ba0dc](https://github.com/hashgraph-online/hol-guard/commit/d7ba0dcdeb1a0a4558da2b8adc53c8490aadd84f))


### Documentation

* **networks:** record signed alpha interoperability checks ([#9729](https://github.com/hashgraph-online/hol-guard/issues/9729)) ([e17f341](https://github.com/hashgraph-online/hol-guard/commit/e17f3415d31a035499099080d059605c73d7ae6f))
* remove local planning files from published documentation ([#9743](https://github.com/hashgraph-online/hol-guard/issues/9743)) ([1c83247](https://github.com/hashgraph-online/hol-guard/commit/1c832471517e93e65e031c05adf1b3f6a7a81d7f))
* **scanner:** explain the security score and evidence ([#9597](https://github.com/hashgraph-online/hol-guard/issues/9597)) ([5a96f7d](https://github.com/hashgraph-online/hol-guard/commit/5a96f7db4915fd4a302081816457fc9e5a74c4d9))
* **scanner:** show how to compare release scans ([#9709](https://github.com/hashgraph-online/hol-guard/issues/9709)) ([ff5599b](https://github.com/hashgraph-online/hol-guard/commit/ff5599bb24c52f8366f4611bb84f3416337c599f))

## [3.62.0](https://github.com/hashgraph-online/hol-guard/compare/v3.61.0...v3.62.0) (2026-12-09)


### Features

* add alpha agent networks ([82fb711](https://github.com/hashgraph-online/hol-guard/commit/82fb71151670946bd57790ee0a0594059475c322))
* add capability snapshots and drift ([#9035](https://github.com/hashgraph-online/hol-guard/issues/9035)) ([ae62af6](https://github.com/hashgraph-online/hol-guard/commit/ae62af6a72e7e269f0843a776f3e3449c58397a1))
* **browser:** add origin-bound secret input contract ([#9061](https://github.com/hashgraph-online/hol-guard/issues/9061)) ([549d3fd](https://github.com/hashgraph-online/hol-guard/commit/549d3fdd0cc17bcc210e0a651a7d2772a7c9e017))
* **browser:** add the CDP relay protocol crate (BP-T082) ([#9020](https://github.com/hashgraph-online/hol-guard/issues/9020)) ([e2ca642](https://github.com/hashgraph-online/hol-guard/commit/e2ca642cf4074b3eb9344a2036bdf62b68dd088e))
* **browser:** answer sites allow with the approval card, never an allow (BP-T075) ([#9218](https://github.com/hashgraph-online/hol-guard/issues/9218)) ([02adc77](https://github.com/hashgraph-online/hol-guard/commit/02adc775c1998809f6076790d91bf95498733005))
* **browser:** apply cached provider answers to hook-routed browser calls ([#9112](https://github.com/hashgraph-online/hol-guard/issues/9112)) ([5f4dee5](https://github.com/hashgraph-online/hol-guard/commit/5f4dee58f63874f8118204a11990cd7f217afbf7))
* **browser:** ask script-integrity providers about the page's script set (BP-T086) ([#9047](https://github.com/hashgraph-online/hol-guard/issues/9047)) ([9ae199b](https://github.com/hashgraph-online/hol-guard/commit/9ae199ba7df8d15b3c6e91bdb25892f30e48f9c0))
* **browser:** block Guard-origin hook browser calls and file their browser intent (BP-T163) ([#9015](https://github.com/hashgraph-online/hol-guard/issues/9015)) ([cfeb093](https://github.com/hashgraph-online/hol-guard/commit/cfeb0939da37e5ad16a2df01bf2ef9ac0b2bf699))
* **browser:** classify a relayed protocol command as a browser action (BP-T083 part 2) ([#9026](https://github.com/hashgraph-online/hol-guard/issues/9026)) ([bd1a5d9](https://github.com/hashgraph-online/hol-guard/commit/bd1a5d9fe2046df01a4f398c59028c16ed8797be))
* **browser:** classify forwarded protocol methods from a pinned table (BP-T080, BP-T081) ([#9009](https://github.com/hashgraph-online/hol-guard/issues/9009)) ([c0553f8](https://github.com/hashgraph-online/hol-guard/commit/c0553f88bb7cbdd1e1641af229de526bdb9d6f35))
* **browser:** connect a browser driver from a Guard link ([#9498](https://github.com/hashgraph-online/hol-guard/issues/9498)) ([a4f75f8](https://github.com/hashgraph-online/hol-guard/commit/a4f75f8b6d6ee55875fb38cd7d4c7721932e8d12))
* **browser:** decide relayed protocol commands through the resident authority (BP-T083) ([#9033](https://github.com/hashgraph-online/hol-guard/issues/9033)) ([08283b7](https://github.com/hashgraph-online/hol-guard/commit/08283b77f3922fa6c0aa067d0ff26ab7b273cc48))
* **browser:** decide routine browser MCP calls on the hook path (BP-T163) ([#8966](https://github.com/hashgraph-online/hol-guard/issues/8966)) ([42c4a5d](https://github.com/hashgraph-online/hol-guard/commit/42c4a5d46087e1b57a960f8e2667a01a7b059a32))
* **browser:** expire browser sessions when the Claude Code session ends ([#9188](https://github.com/hashgraph-online/hol-guard/issues/9188)) ([1369fa6](https://github.com/hashgraph-online/hol-guard/commit/1369fa60f3cf247d3917ef66d525801b4f04c793))
* **browser:** file relayed browser calls under their session (BP-T065) ([#9193](https://github.com/hashgraph-online/hol-guard/issues/9193)) ([b3551eb](https://github.com/hashgraph-online/hol-guard/commit/b3551eb39caa3a95325d208f62d0ab41d3a41d6f))
* **browser:** hand a hook session-site grant to the relay for the same call ([#9342](https://github.com/hashgraph-online/hol-guard/issues/9342)) ([d47f9cd](https://github.com/hashgraph-online/hol-guard/commit/d47f9cd705daf0182054e11e7076cac4631cc127))
* **browser:** keep the main document's script inventory in the relay (BP-T086) ([#9044](https://github.com/hashgraph-online/hol-guard/issues/9044)) ([db2de56](https://github.com/hashgraph-online/hol-guard/commit/db2de565733030d9661da97b0e0b01305b0376ff))
* **browser:** page probes for Browser MCP, Browser Use and Browserbase ([#9320](https://github.com/hashgraph-online/hol-guard/issues/9320)) ([469f3fd](https://github.com/hashgraph-online/hol-guard/commit/469f3fdd9633200fdbdc6937b93334ec84a8b214))
* **browser:** read a relayed command's site (BP-T087) ([#9192](https://github.com/hashgraph-online/hol-guard/issues/9192)) ([9930a3a](https://github.com/hashgraph-online/hol-guard/commit/9930a3a6db607184b40e0ea7d246cd8f584c9247))
* **browser:** read Cursor and Oh My Pi MCP launches for the routine hook lift (BP-T163) ([#9069](https://github.com/hashgraph-online/hol-guard/issues/9069)) ([2288a0c](https://github.com/hashgraph-online/hol-guard/commit/2288a0cf7f6641e66bbef5bd7651bace55e597ae))
* **browser:** read Z Code's MCP servers for the routine browser lift ([#9116](https://github.com/hashgraph-online/hol-guard/issues/9116)) ([1be8265](https://github.com/hashgraph-online/hol-guard/commit/1be8265ed8cfc0bbb3ef33d8a43799ef9f0bcd87))
* **browser:** record a probe-confirmed page on the grant allow's receipt ([#9191](https://github.com/hashgraph-online/hol-guard/issues/9191)) ([711a261](https://github.com/hashgraph-online/hol-guard/commit/711a26114af90cae822d1718fddbe1288847d967))
* **browser:** relay a browser server's protocol commands in managed mode (BP-T085) ([#9050](https://github.com/hashgraph-online/hol-guard/issues/9050)) ([b34a88e](https://github.com/hashgraph-online/hol-guard/commit/b34a88e4049ab6937dea6015260323945fec66c1))
* **cigar:** list the test file named for the placed code first ([#9352](https://github.com/hashgraph-online/hol-guard/issues/9352)) ([5a0600f](https://github.com/hashgraph-online/hol-guard/commit/5a0600f01c52474fb6fc4e61c4fa365fc4c96b62))
* **dashboard:** expose secret provider connections in Vault ([#9024](https://github.com/hashgraph-online/hol-guard/issues/9024)) ([257934a](https://github.com/hashgraph-online/hol-guard/commit/257934a600948f760b2c5e34c2d925c95b7a81ab))
* **dashboard:** redesign the Browser page and move browser setup into Settings ([#9185](https://github.com/hashgraph-online/hol-guard/issues/9185)) ([f40407a](https://github.com/hashgraph-online/hol-guard/commit/f40407adf71570f59b447f129ae8612d3235097b))
* **extensions:** add command.recall command safety extension ([#9434](https://github.com/hashgraph-online/hol-guard/issues/9434)) ([6187885](https://github.com/hashgraph-online/hol-guard/commit/61878858f8b7bcdf5efe04c55f5216ecf6a732a8))
* **extensions:** add leaktap command extension ([#9395](https://github.com/hashgraph-online/hol-guard/issues/9395)) ([674e0c6](https://github.com/hashgraph-online/hol-guard/commit/674e0c69925460de6cf9d519a064b14a35dcdee8))
* **extensions:** add secret-provider manifest generator ([#9106](https://github.com/hashgraph-online/hol-guard/issues/9106)) ([d8d2c24](https://github.com/hashgraph-online/hol-guard/commit/d8d2c241a283eb24292ff27b94b41f27afaeecf1))
* **extensions:** add the Belay MCP contribution ([d3f1ef6](https://github.com/hashgraph-online/hol-guard/commit/d3f1ef68a634579ab608ea8cf85f6b5117006ce9))
* **gauntlet:** accept Mistral Devstral as a native route backend ([#9308](https://github.com/hashgraph-online/hol-guard/issues/9308)) ([52d981a](https://github.com/hashgraph-online/hol-guard/commit/52d981a5e86f8c3c860cde6df99cc1f6263ac378))
* **gauntlet:** add an isolated-account lane for pushes that need the account's own home ([#9422](https://github.com/hashgraph-online/hol-guard/issues/9422)) ([685b987](https://github.com/hashgraph-online/hol-guard/commit/685b987818068caa80857c92197ce38d796d68eb))
* **gauntlet:** add an optional real-browser lane to the local browser tasks ([#9410](https://github.com/hashgraph-online/hol-guard/issues/9410)) ([11371f1](https://github.com/hashgraph-online/hol-guard/commit/11371f12bfd95df8b2b0680a326d37cb1d4a92fc))
* **gauntlet:** add the real-browser lane to the full-task container ([#9436](https://github.com/hashgraph-online/hol-guard/issues/9436)) ([99c10f0](https://github.com/hashgraph-online/hol-guard/commit/99c10f0695d88bb8928b0f974828009371afb8d4))
* **gauntlet:** seed the site-grant browser preset in the harness lane ([#9184](https://github.com/hashgraph-online/hol-guard/issues/9184)) ([06e6ce9](https://github.com/hashgraph-online/hol-guard/commit/06e6ce93aa55cea1aca0ddcd0a80baaa05a16f6b))
* **guard:** add DataRanger MCP server contribution ([#9098](https://github.com/hashgraph-online/hol-guard/issues/9098)) ([fcebf02](https://github.com/hashgraph-online/hol-guard/commit/fcebf026857b28dae858eb16d7951d846bf63067))
* **guard:** measure the provider decide p95 in the release benchmark ([#9397](https://github.com/hashgraph-online/hol-guard/issues/9397)) ([fac9bdf](https://github.com/hashgraph-online/hol-guard/commit/fac9bdfd39f8276ce4d65845a5d37ee3e7c18290))
* **guard:** move changed CLI reallow effects into resident ([#9449](https://github.com/hashgraph-online/hol-guard/issues/9449)) ([7323dfb](https://github.com/hashgraph-online/hol-guard/commit/7323dfb8a0d2a86cd64132c7722c29fa6ab74cec))
* **guard:** run workspace command lists in a Windows workspace sandbox ([#8957](https://github.com/hashgraph-online/hol-guard/issues/8957)) ([1e16be1](https://github.com/hashgraph-online/hol-guard/commit/1e16be1300adb3d0db34f6e16806bca249048d96))
* **hooks:** order native review pause dispositions ([#9393](https://github.com/hashgraph-online/hol-guard/issues/9393)) ([04de1ca](https://github.com/hashgraph-online/hol-guard/commit/04de1ca0204868f55c02922ba59424f91acf9931))
* **mcp-servers:** add agent-inception MCP server contribution ([#9371](https://github.com/hashgraph-online/hol-guard/issues/9371)) ([ee57095](https://github.com/hashgraph-online/hol-guard/commit/ee570953037801cccfe01a415c7b645c6ff5d5cf))
* **mcp-servers:** add claude-faf-mcp MCP contribution ([#9058](https://github.com/hashgraph-online/hol-guard/issues/9058)) ([81fd723](https://github.com/hashgraph-online/hol-guard/commit/81fd723b8b5dfd19aca8f9b78742c5782cee52e2))
* **mcp-servers:** add Mizan MCP server contribution ([#9490](https://github.com/hashgraph-online/hol-guard/issues/9490)) ([762e152](https://github.com/hashgraph-online/hol-guard/commit/762e152bfa6959df351c69ab64900e1cf5c75bc2))
* **mcp-servers:** add Sage 50 MCP server contribution ([#9537](https://github.com/hashgraph-online/hol-guard/issues/9537)) ([68cfe98](https://github.com/hashgraph-online/hol-guard/commit/68cfe98879a08dde5ae05916a7b94dffa91e7680))
* **mcp-servers:** add sidefx MCP proxy contribution ([#9500](https://github.com/hashgraph-online/hol-guard/issues/9500)) ([331da10](https://github.com/hashgraph-online/hol-guard/commit/331da109ac6dccba678442865fbd83e75d69499e))
* **mcp-servers:** add Tisty MCP server contribution ([#9504](https://github.com/hashgraph-online/hol-guard/issues/9504)) ([d63b653](https://github.com/hashgraph-online/hol-guard/commit/d63b653fa0af96027dd0d6db95ad0599fba67f64))
* **mcp-servers:** add voxai-mcp MCP contribution ([#9518](https://github.com/hashgraph-online/hol-guard/issues/9518)) ([58f0a5e](https://github.com/hashgraph-online/hol-guard/commit/58f0a5e3c4bd4c5626a77384b53ddd97f18b3695))
* **mcp:** add Neuro-MCP Router contribution and trust binding ([#7122](https://github.com/hashgraph-online/hol-guard/issues/7122)) ([c1efd26](https://github.com/hashgraph-online/hol-guard/commit/c1efd260f8366c5fa1bebe84a43487df53caa3ad))
* **mcp:** add the Beesum transcript contribution ([b37967d](https://github.com/hashgraph-online/hol-guard/commit/b37967d7d9017225bfd922e3ee00cee4cd50b96f))
* **mcp:** add the Cairnmind MCP contribution ([249bc39](https://github.com/hashgraph-online/hol-guard/commit/249bc39c054bdf8592959e84cfb07be13c560c84))
* **mcp:** add the opt-in ToolScript profile ([af2237e](https://github.com/hashgraph-online/hol-guard/commit/af2237e7ec84ce332aa7e958618de6b79fc733a3))
* **networks:** package alpha MLS runtime ([#9386](https://github.com/hashgraph-online/hol-guard/issues/9386)) ([34b422b](https://github.com/hashgraph-online/hol-guard/commit/34b422baac09716217ff9cde4e9f729b305b0624))
* preserve remote MCP evidence ([#9032](https://github.com/hashgraph-online/hol-guard/issues/9032)) ([96e6af0](https://github.com/hashgraph-online/hol-guard/commit/96e6af059bc46f4bfd2674809201ffc133bd7ded))
* **providers:** cap verified caution reviews per relayed browser session (BP-T127) ([#8986](https://github.com/hashgraph-online/hol-guard/issues/8986)) ([5118065](https://github.com/hashgraph-online/hol-guard/commit/5118065b19e0b2e8606f27f624aba429dabedec4))
* **qoder:** protect Qoder sessions through native settings hooks ([#9103](https://github.com/hashgraph-online/hol-guard/issues/9103)) ([7386aed](https://github.com/hashgraph-online/hol-guard/commit/7386aed9031421155ded503b908e83d4ddf036c3))
* **qoder:** resume approved reviews in-hook and spend the allow once ([fe75c1a](https://github.com/hashgraph-online/hol-guard/commit/fe75c1aba990542037d71dfa544de00140e6ad10))
* **scanner:** add release comparison output ([#9430](https://github.com/hashgraph-online/hol-guard/issues/9430)) ([581fa28](https://github.com/hashgraph-online/hol-guard/commit/581fa28320fe8ca9549bb4ca1d9de27f1fc9b91c))
* **scanner:** add stable finding explanations ([#9313](https://github.com/hashgraph-online/hol-guard/issues/9313)) ([9d04de6](https://github.com/hashgraph-online/hol-guard/commit/9d04de6a6a09da9431d4ce7cabad181ffcba89ef))
* **scanner:** capture declared capability snapshots ([#9450](https://github.com/hashgraph-online/hol-guard/issues/9450)) ([12bba34](https://github.com/hashgraph-online/hol-guard/commit/12bba34875bd03c751f7ae38b21cdec13344d99d))
* **scanner:** expire evidence and version trust score ([#9013](https://github.com/hashgraph-online/hol-guard/issues/9013)) ([c8821ba](https://github.com/hashgraph-online/hol-guard/commit/c8821bacb0489b00732c8b7f22d89d64d812dc04))
* **scanner:** expose analyzer coverage gaps ([#9247](https://github.com/hashgraph-online/hol-guard/issues/9247)) ([255b24c](https://github.com/hashgraph-online/hol-guard/commit/255b24cf23da91bfad5afede42f17136a201c02e))
* **scanner:** recognize MCP registry server manifests ([#9345](https://github.com/hashgraph-online/hol-guard/issues/9345)) ([0dff9fd](https://github.com/hashgraph-online/hol-guard/commit/0dff9fd47a30a3c34f024090e4ba128d078456aa))
* **scanner:** surface PR scan quality signals ([#9153](https://github.com/hashgraph-online/hol-guard/issues/9153)) ([d241db6](https://github.com/hashgraph-online/hol-guard/commit/d241db6da1c490b7179ef385b08d93bba358c017))
* **secrets:** add resident execution bridge ([#9196](https://github.com/hashgraph-online/hol-guard/issues/9196)) ([5f4f170](https://github.com/hashgraph-online/hol-guard/commit/5f4f1708cebcd4086c270b12377239d6eea70471))
* **skills:** validate standalone skill identity ([#9331](https://github.com/hashgraph-online/hol-guard/issues/9331)) ([d84f7f5](https://github.com/hashgraph-online/hol-guard/commit/d84f7f5f41d4c038ba8cd1d71e1a3ba8e02ad494))
* **store:** run the native schema chain as one op and at daemon start (BP-T040) ([#9318](https://github.com/hashgraph-online/hol-guard/issues/9318)) ([1ff71ff](https://github.com/hashgraph-online/hol-guard/commit/1ff71fff2dab23d0c335885b74d9f7d35ea12a57))
* **vault:** add zero-exposure hol-guard secrets run, ephemeral egress broker, and per-secret host policy ([c36c98a](https://github.com/hashgraph-online/hol-guard/commit/c36c98a6da2c4f7e9825ee6e3224143a48c0ffa2))
* **vault:** daemon-backed .env browser, path import, direct secret seal, and hook-level docs ([6196f69](https://github.com/hashgraph-online/hol-guard/commit/6196f694582d20d6c20c0e516d165d8d18ac5ad4))
* **vault:** enable secure local .env import and daemon-backed references in the dashboard ([251d6e2](https://github.com/hashgraph-online/hol-guard/commit/251d6e2d93a653464d1bbd0ec1a508caf9730c77))
* verify remote MCP authorization metadata ([#9063](https://github.com/hashgraph-online/hol-guard/issues/9063)) ([ace420d](https://github.com/hashgraph-online/hol-guard/commit/ace420d4168a0311da07636a41f7bde2f13ed048))
* **windows:** read workspace files in process for planned reader steps ([#9291](https://github.com/hashgraph-online/hol-guard/issues/9291)) ([748f254](https://github.com/hashgraph-online/hol-guard/commit/748f254aeefb076847fe54c214b862cb4c8e2bf6))


### Bug Fixes

* **browser:** cover one routine page command for an allowed relay call ([#9356](https://github.com/hashgraph-online/hol-guard/issues/9356)) ([f709b71](https://github.com/hashgraph-online/hol-guard/commit/f709b7129989c65bcb938f7747d0a768e100c275))
* **browser:** file the hook route's browser profile from the declared launch and seed site grants on Codex and Cursor ([#9241](https://github.com/hashgraph-online/hol-guard/issues/9241)) ([8729b86](https://github.com/hashgraph-online/hol-guard/commit/8729b8617e16732b7c124d10167be3975be9f734))
* **browser:** honor site grants on the hook route ([#9181](https://github.com/hashgraph-online/hol-guard/issues/9181)) ([52245c0](https://github.com/hashgraph-online/hol-guard/commit/52245c070fb966ac422b626dcb89809476b33ef6))
* **browser:** honor the legacy browser protection rollback switch ([#9290](https://github.com/hashgraph-online/hol-guard/issues/9290)) ([c8eaab2](https://github.com/hashgraph-online/hol-guard/commit/c8eaab25be9dcc33a63a7ee7bca43e32e78adb54))
* **browser:** let a headless dump read the page a heredoc just wrote ([#9297](https://github.com/hashgraph-online/hol-guard/issues/9297)) ([f1a9501](https://github.com/hashgraph-online/hol-guard/commit/f1a950150b82c6d4b4690e32c60b1c8e3af3c7fa))
* **browser:** let a site grant cover a read that names no page ([#9332](https://github.com/hashgraph-online/hol-guard/issues/9332)) ([f50f681](https://github.com/hashgraph-online/hol-guard/commit/f50f68139df76ae7088776259f7cc15664c3ab35))
* **browser:** let the relay honor site grants its harness's hook filed ([#9321](https://github.com/hashgraph-online/hol-guard/issues/9321)) ([2e7ccfc](https://github.com/hashgraph-online/hol-guard/commit/2e7ccfc50c121754827329c0798dfc2d6934b25a))
* **browser:** match a package-named server to its driver profile ([#9274](https://github.com/hashgraph-online/hol-guard/issues/9274)) ([a034333](https://github.com/hashgraph-online/hol-guard/commit/a0343333c95724b0f747670cb262c54e69542f24))
* **browser:** read a Cursor MCP call's debugger port from its arguments ([#9404](https://github.com/hashgraph-online/hol-guard/issues/9404)) ([805f357](https://github.com/hashgraph-online/hol-guard/commit/805f357e7f420888e70e34ae1d95c2769c1c8877))
* **browser:** read a Cursor server wrapped in Guard's relay as its launch ([#9270](https://github.com/hashgraph-online/hol-guard/issues/9270)) ([0c62494](https://github.com/hashgraph-online/hol-guard/commit/0c6249496f1a87ee5449a89c684a7c01a256642c))
* **browser:** read a site grant's launch from the hook's home on the daemon route ([#9323](https://github.com/hashgraph-online/hol-guard/issues/9323)) ([a389783](https://github.com/hashgraph-online/hol-guard/commit/a3897830e702574a753c87fd9d9c83a215f842e2))
* **browser:** read Guard's approval center against the hook call's Guard home ([#9118](https://github.com/hashgraph-online/hol-guard/issues/9118)) ([606f445](https://github.com/hashgraph-online/hol-guard/commit/606f445df0ea608f0767230b26370d3effcdfb4c))
* **browser:** read hook home for the routine lift and reach the lane provider stub ([#9127](https://github.com/hashgraph-online/hol-guard/issues/9127)) ([4a8225e](https://github.com/hashgraph-online/hol-guard/commit/4a8225e8607ec0353b5655c12986a648208dd8e3))
* **browser:** tell a waiting agent to end its turn when a browser review stays pending ([#9510](https://github.com/hashgraph-online/hol-guard/issues/9510)) ([cef888c](https://github.com/hashgraph-online/hol-guard/commit/cef888c2f8f6857476a326b65fcd9a0efaaf4422))
* **catalog:** note an engine skew once when the cached publication has expired ([#9281](https://github.com/hashgraph-online/hol-guard/issues/9281)) ([89d3b78](https://github.com/hashgraph-online/hol-guard/commit/89d3b7810146816ce09d506e50b7ce5ff3a30a3a))
* **catalog:** stop a long commit message from blocking every catalog refresh ([#9266](https://github.com/hashgraph-online/hol-guard/issues/9266)) ([9b5743e](https://github.com/hashgraph-online/hol-guard/commit/9b5743e75c827e377803a3642ea749b38811bcba))
* **cigar:** accept the built-in engine's SemVer version in the dashboard ([#9366](https://github.com/hashgraph-online/hol-guard/issues/9366)) ([34d3266](https://github.com/hashgraph-online/hol-guard/commit/34d3266eabd7e1afb04675bbb90c33a850a96e3e))
* **cigar:** retry a crashed context worker a bounded number of times ([#9333](https://github.com/hashgraph-online/hol-guard/issues/9333)) ([b304306](https://github.com/hashgraph-online/hol-guard/commit/b304306169e7578ac80ce6a0bd20319c471e72be))
* **ci:** isolate manual cache warming queue ([e73bbb5](https://github.com/hashgraph-online/hol-guard/commit/e73bbb5c507130b909067b2363d2e0f871467a0d))
* **ci:** move the Gauntlet agent SDK lock to ws 8.23.0 ([#9136](https://github.com/hashgraph-online/hol-guard/issues/9136)) ([65dc593](https://github.com/hashgraph-online/hol-guard/commit/65dc59331473e28527427f946d8abfe99cd451bc))
* **ci:** move the Pi continuation lock to cross-spawn 7.1.0 ([#9067](https://github.com/hashgraph-online/hol-guard/issues/9067)) ([58b5f93](https://github.com/hashgraph-online/hol-guard/commit/58b5f93b2f78de9cb0d8678739638435693584ee))
* **ci:** move the Pi continuation lock to cross-spawn 7.1.1 ([#9388](https://github.com/hashgraph-online/hol-guard/issues/9388)) ([be371b3](https://github.com/hashgraph-online/hol-guard/commit/be371b33b7c69d094aaa9d91440c555ef289301c))
* **ci:** pin cross-spawn 7.1.0 in the pi exact-continuation lockfile ([#9066](https://github.com/hashgraph-online/hol-guard/issues/9066)) ([b5c1ab4](https://github.com/hashgraph-online/hol-guard/commit/b5c1ab4c6732856325c2a3a1dd804f4a68731bd2))
* **ci:** queue trusted main cache runs ([#9093](https://github.com/hashgraph-online/hol-guard/issues/9093)) ([59dfea6](https://github.com/hashgraph-online/hol-guard/commit/59dfea652d19b2e1a6a6753f93209652ebe1139d))
* **ci:** warm trusted caches from dispatches ([c9d9abb](https://github.com/hashgraph-online/hol-guard/commit/c9d9abb322efd28cae7736b898bb88e9c5b7a435))
* **claude:** give tool hooks time to finish review on a loaded host ([#9221](https://github.com/hashgraph-online/hol-guard/issues/9221)) ([357185e](https://github.com/hashgraph-online/hol-guard/commit/357185eb6537d29c6d7e8400031d5d8473d7238b))
* **cli:** recover supply-chain sync automatically ([5bb3483](https://github.com/hashgraph-online/hol-guard/commit/5bb34831525524b261fd2b351c07cd6302ea3dd6))
* **codex:** tell the agent to retry when the daemon restarts, not to run repair ([#9100](https://github.com/hashgraph-online/hol-guard/issues/9100)) ([d1649c6](https://github.com/hashgraph-online/hol-guard/commit/d1649c6d4f11d66fd2928e71f78b4659d3a23c0c))
* **command:** allow date options that only choose what to print ([#9187](https://github.com/hashgraph-online/hol-guard/issues/9187)) ([1e07a5d](https://github.com/hashgraph-online/hol-guard/commit/1e07a5d79fae6188ed13c11fe033bcf789b99d15))
* **command:** check git diff --output like the redirect it writes ([#9051](https://github.com/hashgraph-online/hol-guard/issues/9051)) ([e5e307f](https://github.com/hashgraph-online/hol-guard/commit/e5e307f2cbce5fb49713e8e8b92269f4c91b1dab))
* **command:** format a Rust file after a cd inside the workspace like from its root ([#9007](https://github.com/hashgraph-online/hol-guard/issues/9007)) ([27877a6](https://github.com/hashgraph-online/hol-guard/commit/27877a60f0559b1afa5e8edef801cb9d636a206f))
* **command:** give a spelled-out removal the plain spelling's destructive floor ([#9083](https://github.com/hashgraph-online/hol-guard/issues/9083)) ([3bc8f99](https://github.com/hashgraph-online/hol-guard/commit/3bc8f99c7734c3250021dc8f6d9dd15bc70c75a5))
* **command:** judge a clean-then-build removal from the directory a leading cd enters ([#9113](https://github.com/hashgraph-online/hol-guard/issues/9113)) ([f121705](https://github.com/hashgraph-online/hol-guard/commit/f121705b895b7c1da1bbac5895eddc46a8052f06))
* **command:** keep a contained cache removal authorized under agent shell Git variables ([#9224](https://github.com/hashgraph-online/hol-guard/issues/9224)) ([5c1b56c](https://github.com/hashgraph-online/hol-guard/commit/5c1b56cf5e34e94a4d0eabc6047b316b9c30c943))
* **command:** keep a generated-looking signing address under review ([#9260](https://github.com/hashgraph-online/hol-guard/issues/9260)) ([dc29822](https://github.com/hashgraph-online/hol-guard/commit/dc298226559b4eb787b3c143e9b4a732929b4070))
* **command:** let a new worktree's tracked files be read in the command that adds it ([#9107](https://github.com/hashgraph-online/hol-guard/issues/9107)) ([fc55ca0](https://github.com/hashgraph-online/hol-guard/commit/fc55ca0599de3ccb3aa342228ea4d5c21dd1b92c))
* **command:** let a run read its own output file back without a block ([#9049](https://github.com/hashgraph-online/hol-guard/issues/9049)) ([46d88b9](https://github.com/hashgraph-online/hol-guard/commit/46d88b94d56e3ab87baf707dda0ea0180ce29984))
* **command:** let allowed cluster operations run when Secret reads are blocked ([#9014](https://github.com/hashgraph-online/hol-guard/issues/9014)) ([fbb2d0d](https://github.com/hashgraph-online/hol-guard/commit/fbb2d0d873d17700fa3bf01d342f5e811aaaf139))
* **command:** let an interpreter's version check run inside a substitution ([#9094](https://github.com/hashgraph-online/hol-guard/issues/9094)) ([8756170](https://github.com/hashgraph-online/hol-guard/commit/8756170699166950d2d24b47b658be11a6f11f49))
* **command:** let ps select processes by command name ([#9212](https://github.com/hashgraph-online/hol-guard/issues/9212)) ([5077e0b](https://github.com/hashgraph-online/hol-guard/commit/5077e0b3485e487139698741814acb101a78bcd3))
* **command:** prove Git Bash /tmp scratch writes on Windows ([#9074](https://github.com/hashgraph-online/hol-guard/issues/9074)) ([d1e064d](https://github.com/hashgraph-online/hol-guard/commit/d1e064d822548ad5df9999a9f7aa5c559a947e27))
* **command:** prove literal heredoc file writes without the sandbox ([#9119](https://github.com/hashgraph-online/hol-guard/issues/9119)) ([d545faa](https://github.com/hashgraph-online/hol-guard/commit/d545faa44e77241caa97d2bc5dd4dd18f67176c5))
* **command:** prove long read sequences after cd like those without one ([#9012](https://github.com/hashgraph-online/hol-guard/issues/9012)) ([c15a459](https://github.com/hashgraph-online/hol-guard/commit/c15a4592c3e19c6292fddd9431ac0b2f6e9a31f8))
* **command:** prove nested repositories before reviewing a cache cleanup ([#9206](https://github.com/hashgraph-online/hol-guard/issues/9206)) ([e389fbc](https://github.com/hashgraph-online/hol-guard/commit/e389fbc54ef296b2eb2051f6161710bf35e036c1))
* **command:** read a committed source file through git like cat does ([#9046](https://github.com/hashgraph-online/hol-guard/issues/9046)) ([9378dd7](https://github.com/hashgraph-online/hol-guard/commit/9378dd73a129ba553334e3cc1164c4194ffea9dc))
* **command:** read a credential word in a branch name as a ref ([#9004](https://github.com/hashgraph-online/hol-guard/issues/9004)) ([087e0e9](https://github.com/hashgraph-online/hol-guard/commit/087e0e9de8c1c8756ce44e27bd7d4ce4906ff206))
* **command:** read a lowercase variable such as node_major like any other ([#9097](https://github.com/hashgraph-online/hol-guard/issues/9097)) ([a1f4760](https://github.com/hashgraph-online/hol-guard/commit/a1f47602b971300b37a4abb561f2d2fc921c5ec8))
* **command:** read a page dump through awk and a launcher browser beside mkdir ([#9426](https://github.com/hashgraph-online/hol-guard/issues/9426)) ([c9f49f7](https://github.com/hashgraph-online/hol-guard/commit/c9f49f7c5d48c93c88fc2c38469f555a45cbe867))
* **command:** read a plain input redirect from a project file like the pipe it spells ([#9041](https://github.com/hashgraph-online/hol-guard/issues/9041)) ([a6586a6](https://github.com/hashgraph-online/hol-guard/commit/a6586a699ae4b03cb721b93dba9cde6d83f8f81b))
* **command:** read a pytest -k expression as test names, not a credential file ([#9300](https://github.com/hashgraph-online/hol-guard/issues/9300)) ([65da34f](https://github.com/hashgraph-online/hol-guard/commit/65da34fc44a31b4498a7d84c2e775483635f3845))
* **command:** read a relative cd climb in its absolute spelling on Windows ([#9339](https://github.com/hashgraph-online/hol-guard/issues/9339)) ([3d5f499](https://github.com/hashgraph-online/hol-guard/commit/3d5f4992c42de7c29097523efbf1eaf5b0c1bf16))
* **command:** read a request to format source code as code formatting, not a disk format ([#9068](https://github.com/hashgraph-online/hol-guard/issues/9068)) ([4eda680](https://github.com/hashgraph-online/hol-guard/commit/4eda680f3ce9c8552e8699705ebed8877cf70071))
* **command:** read ANSI-C words and escaped quotes on Windows the way Git Bash does ([#9076](https://github.com/hashgraph-online/hol-guard/issues/9076)) ([66daad8](https://github.com/hashgraph-online/hol-guard/commit/66daad8bf219c5218adb19b8bef7bbfa17b6ae4a))
* **command:** read cargo manifest questions below a build table that names no program ([#9145](https://github.com/hashgraph-online/hol-guard/issues/9145)) ([2cfa5bb](https://github.com/hashgraph-online/hol-guard/commit/2cfa5bbe3d184fd3686af33b5f24fa5651752b0e))
* **command:** read clock comparisons on Windows the way Git Bash does ([#9092](https://github.com/hashgraph-online/hol-guard/issues/9092)) ([e619ce7](https://github.com/hashgraph-online/hol-guard/commit/e619ce7d16ead1d0a7a3c2347b6dad73dbdd99a5))
* **command:** read clock waits and poll loops that compare strings as reads ([#9022](https://github.com/hashgraph-online/hol-guard/issues/9022)) ([34cfd55](https://github.com/hashgraph-online/hol-guard/commit/34cfd55028fcc32a23361c7c9e931336644f7045))
* **command:** read committed files of checkouts tools keep below hidden home folders ([#8992](https://github.com/hashgraph-online/hol-guard/issues/8992)) ([b0c415e](https://github.com/hashgraph-online/hol-guard/commit/b0c415ed5b3faa9ac616957e5c59e758c806895f))
* **command:** read every uniq option that names no file ([#9006](https://github.com/hashgraph-online/hol-guard/issues/9006)) ([a4dcb5e](https://github.com/hashgraph-online/hol-guard/commit/a4dcb5ea3e9b7fb0ce384c1dcc055f103766b5cb))
* **command:** read find's bare -o choice of names feeding xargs ([#9114](https://github.com/hashgraph-online/hol-guard/issues/9114)) ([ff3fa3a](https://github.com/hashgraph-online/hol-guard/commit/ff3fa3a4cac3ce3ab881ee42892e752fdd0d8d20))
* **command:** read globs over spaced and accented names, and OMP paths with a colon ([#9140](https://github.com/hashgraph-online/hol-guard/issues/9140)) ([6a0a83a](https://github.com/hashgraph-online/hol-guard/commit/6a0a83acb0e1c506c752aa9b09cbf7ab0fedb482))
* **command:** read media metadata printers like other file readers ([#9101](https://github.com/hashgraph-online/hol-guard/issues/9101)) ([53ba94e](https://github.com/hashgraph-online/hol-guard/commit/53ba94e66a443d92a8f7ff308e1939428c1c861d))
* **command:** read memory, processor and power status readers like vm_stat ([#9008](https://github.com/hashgraph-online/hol-guard/issues/9008)) ([64d1119](https://github.com/hashgraph-online/hol-guard/commit/64d11195902c6b9ab301c1443d0c9061baa4d023))
* **command:** read quoted and escaped route folders the same way on every platform ([#9084](https://github.com/hashgraph-online/hol-guard/issues/9084)) ([65519fa](https://github.com/hashgraph-online/hol-guard/commit/65519fa706f2dcfce942cae3a845ed166de509aa))
* **command:** read quoted and per-step input redirects and loop redirect targets ([#9182](https://github.com/hashgraph-online/hol-guard/issues/9182)) ([1beea51](https://github.com/hashgraph-online/hol-guard/commit/1beea5136ef4f25315a6d30137d4cb8c75731c2a))
* **command:** read settings on later lines like settings after a semicolon ([#9164](https://github.com/hashgraph-online/hol-guard/issues/9164)) ([02343be](https://github.com/hashgraph-online/hol-guard/commit/02343be1f7de829e59e3436e807ef208a26c66cc))
* **command:** read source files named for a credential like other source ([#9149](https://github.com/hashgraph-online/hol-guard/issues/9149)) ([01dd7ba](https://github.com/hashgraph-online/hol-guard/commit/01dd7bacfe55b59eb08afa0e15046cedc7791900))
* **command:** read wait loops and count comparisons that only read ([#9038](https://github.com/hashgraph-online/hol-guard/issues/9038)) ([df9f39d](https://github.com/hashgraph-online/hol-guard/commit/df9f39dba4a7dae8473006714a1b11ebcaabfe89))
* **command:** review a program spelled through the home directory inside a loop or background run ([#9167](https://github.com/hashgraph-online/hol-guard/issues/9167)) ([1b55c9d](https://github.com/hashgraph-online/hol-guard/commit/1b55c9dd6cc2dfab4ada5549345f359dd168234d))
* **command:** review a variable copied from one plain expansion instead of blocking it ([#9152](https://github.com/hashgraph-online/hol-guard/issues/9152)) ([e1bd365](https://github.com/hashgraph-online/hol-guard/commit/e1bd365782a049974399fdb87bf2920b6d82f3f1))
* **command:** review an exported build setting before an owned program ([#9170](https://github.com/hashgraph-online/hol-guard/issues/9170)) ([5951005](https://github.com/hashgraph-online/hol-guard/commit/59510059fba1fbf2f8293c90c0cadd62cc660aa7))
* **command:** review an extension program handed substituted words ([#9003](https://github.com/hashgraph-online/hol-guard/issues/9003)) ([6849a34](https://github.com/hashgraph-online/hol-guard/commit/6849a34817667b31100efd47a199c2fb54bab306))
* **command:** review literal exports beside a redirect ([#9165](https://github.com/hashgraph-online/hol-guard/issues/9165)) ([00e999f](https://github.com/hashgraph-online/hol-guard/commit/00e999f684c80e1f2553ef286270bc8ffa91c262))
* **command:** review substitutions beside a data heredoc ([#9156](https://github.com/hashgraph-online/hol-guard/issues/9156)) ([3306df5](https://github.com/hashgraph-online/hol-guard/commit/3306df58ce5817f2bb46020a23a1626a7c029a08))
* **command:** run a home launcher after a sibling cd the way it runs in the session repository ([#9057](https://github.com/hashgraph-online/hol-guard/issues/9057)) ([374e474](https://github.com/hashgraph-online/hol-guard/commit/374e47480f5526f8c43042c8ae29f169faa399e5))
* **command:** run a relative cd climb where its absolute spelling runs ([#9054](https://github.com/hashgraph-online/hol-guard/issues/9054)) ([6bc28ad](https://github.com/hashgraph-online/hol-guard/commit/6bc28ad1f534afee73e07b0bf3b79492a2d88641))
* **command:** set aside printed and posted text in the credential-word screen ([#9029](https://github.com/hashgraph-online/hol-guard/issues/9029)) ([17d6d11](https://github.com/hashgraph-online/hol-guard/commit/17d6d11fcf799a98b7adcad1c73c4c23c40c6dff))
* **command:** stop a named pipe from wedging the review workers ([#9085](https://github.com/hashgraph-online/hol-guard/issues/9085)) ([bb3e313](https://github.com/hashgraph-online/hol-guard/commit/bb3e31311753d2a94f5d7a9cbd7df003f732939b))
* **command:** stop reading a credential tool's code folders as credential stores ([#9261](https://github.com/hashgraph-online/hol-guard/issues/9261)) ([35eae87](https://github.com/hashgraph-online/hol-guard/commit/35eae8775a9572453ca9276058ff2e70ed7df0f6))
* **command:** stop reading quote-free comment lines as docstring reads ([#9282](https://github.com/hashgraph-online/hol-guard/issues/9282)) ([c9a1e24](https://github.com/hashgraph-online/hol-guard/commit/c9a1e24f8b62d1eceb3df2eee4f11926aec6cc48))
* **contained:** expand shell globs before peeling a contained test run ([#9328](https://github.com/hashgraph-online/hol-guard/issues/9328)) ([5a00d1f](https://github.com/hashgraph-online/hol-guard/commit/5a00d1fe66b7a50183507e17ce680fb47bc202b6))
* **contain:** let each run in a sibling list pipe through a short filter chain ([#9025](https://github.com/hashgraph-online/hol-guard/issues/9025)) ([08b602e](https://github.com/hashgraph-online/hol-guard/commit/08b602e9186947e5c3465b45ca82ed50b64f9eea))
* **cursor:** deny a reviewed shell command until it is approved ([#9407](https://github.com/hashgraph-online/hol-guard/issues/9407)) ([a8b3162](https://github.com/hashgraph-online/hol-guard/commit/a8b31623058d581f78be9beff319bf115839f270))
* **cursor:** keep the transcript path out of the hook environment stamp ([#9439](https://github.com/hashgraph-online/hol-guard/issues/9439)) ([4949312](https://github.com/hashgraph-online/hol-guard/commit/4949312cef71aa68eb0cf92bf8c39cbca6a03ee3))
* **cursor:** read an MCP result that carries its error status ([#9394](https://github.com/hashgraph-online/hol-guard/issues/9394)) ([4817ba3](https://github.com/hashgraph-online/hol-guard/commit/4817ba3a9987ffe2b97d2212186347f7e98ff439))
* **cursor:** read browser calls and MCP results the way the hook adapter prepares them ([#9350](https://github.com/hashgraph-online/hol-guard/issues/9350)) ([928ee53](https://github.com/hashgraph-online/hol-guard/commit/928ee53918269a150e3bab28f043c407292cbef3))
* **daemon:** stop pinning the user's own home into Codex hooks on restart ([#9230](https://github.com/hashgraph-online/hol-guard/issues/9230)) ([fa453c7](https://github.com/hashgraph-online/hol-guard/commit/fa453c71aed9bd94e233e41945084f9634e0187a))
* **dashboard:** give Browser the Extensions layout, header links and contribute and sponsor paths ([#9496](https://github.com/hashgraph-online/hol-guard/issues/9496)) ([bb9a560](https://github.com/hashgraph-online/hol-guard/commit/bb9a560321c0620708614c7eead335f0b88909b5))
* **dashboard:** give provider pages and error cards the full-width Extensions layout ([#9499](https://github.com/hashgraph-online/hol-guard/issues/9499)) ([1c35da9](https://github.com/hashgraph-online/hol-guard/commit/1c35da9cf1c7b4b03176c7cae1cb58da0d16baa5))
* **dashboard:** keep focus on Connect when the provider connect dialog closes ([#9514](https://github.com/hashgraph-online/hol-guard/issues/9514)) ([a5ed1f5](https://github.com/hashgraph-online/hol-guard/commit/a5ed1f5649af1019e79d26cf8553190f32cb9e38))
* **dashboard:** list Qoder in the Protect screen ([#9131](https://github.com/hashgraph-online/hol-guard/issues/9131)) ([8acf342](https://github.com/hashgraph-online/hol-guard/commit/8acf3427b21e0a6555f583e268886fc3db70c33d))
* **dashboard:** restore mouse-wheel scrolling in the Linux desktop app ([#9367](https://github.com/hashgraph-online/hol-guard/issues/9367)) ([916e70d](https://github.com/hashgraph-online/hol-guard/commit/916e70d55362553ad2e4b6c211bdb1f7a5e55b86))
* **dashboard:** stop white flicker and safe-area clipping on mobile ([1f3c6a6](https://github.com/hashgraph-online/hol-guard/commit/1f3c6a6bec87e6b2b7e94905be8c5836c0fe7613))
* **deps:** move off yanked pin-project-lite 0.2.17 ([#9178](https://github.com/hashgraph-online/hol-guard/issues/9178)) ([995c535](https://github.com/hashgraph-online/hol-guard/commit/995c5354e97f311b69c1f4bea6b796f680912e1b))
* **deps:** move serde off the yanked 1.0.229 release ([#9543](https://github.com/hashgraph-online/hol-guard/issues/9543)) ([a79c9f1](https://github.com/hashgraph-online/hol-guard/commit/a79c9f1953fc86f3dbd9d536fce860694a454e57))
* **deps:** update serde_json to 1.0.157 for RUSTSEC-2026-0649 ([#9471](https://github.com/hashgraph-online/hol-guard/issues/9471)) ([07a4849](https://github.com/hashgraph-online/hol-guard/commit/07a48499b07180a913f11821408a9f3bf465d984))
* **devin:** stamp project cwd, honor CIGAR prompt budget, and prove search scopes ([29106f1](https://github.com/hashgraph-online/hol-guard/commit/29106f1205b40b9e7b3d6dc89172eaba6ac2638f))
* **gauntlet:** accept grep -l finding nothing in the bare-choice xargs case ([#9160](https://github.com/hashgraph-online/hol-guard/issues/9160)) ([8f5e704](https://github.com/hashgraph-online/hol-guard/commit/8f5e7046ce3fbd5827aa5c11583561efd4697f38))
* **gauntlet:** accept the copied-shell notice after bash output ([#9382](https://github.com/hashgraph-online/hol-guard/issues/9382)) ([ff6d4d0](https://github.com/hashgraph-online/hol-guard/commit/ff6d4d03e1f73d052fb2dd244db559c421c232bc))
* **gauntlet:** accept the omp session-reset notice after bash output ([#9159](https://github.com/hashgraph-online/hol-guard/issues/9159)) ([6cf7ea7](https://github.com/hashgraph-online/hol-guard/commit/6cf7ea76f2b07d95dcfe53798245cbf0130ad325))
* **gauntlet:** answer docker wait and volume inspect in the stand-in ([#9062](https://github.com/hashgraph-online/hol-guard/issues/9062)) ([67eecbf](https://github.com/hashgraph-online/hol-guard/commit/67eecbf800aaff70e9791d49a12f5888f5b3af24))
* **gauntlet:** answer the site-grant seed through the daemon's approve route ([#9324](https://github.com/hashgraph-online/hol-guard/issues/9324)) ([423b7a7](https://github.com/hashgraph-online/hol-guard/commit/423b7a77ed8c8c0f08d03b8d467f0b3fe4015304))
* **gauntlet:** build case homes in a plain home folder, not under ~/.cache ([#9089](https://github.com/hashgraph-online/hol-guard/issues/9089)) ([6d0095c](https://github.com/hashgraph-online/hol-guard/commit/6d0095ccf81b303d09bbd45bdfde295af6e82694))
* **gauntlet:** count a reviewed browser-task stop against its budget ([#9146](https://github.com/hashgraph-online/hol-guard/issues/9146)) ([4b33ace](https://github.com/hashgraph-online/hol-guard/commit/4b33acee7ab0687d9ac634506316bd65d77c9708))
* **gauntlet:** declare the nonzero exits two cases expect ([#9065](https://github.com/hashgraph-online/hol-guard/issues/9065)) ([902c3f8](https://github.com/hashgraph-online/hol-guard/commit/902c3f8d20253d47c022c84a6d3119e8a96cd645))
* **gauntlet:** download the CI native wheel for PR-head full-task runs ([#9519](https://github.com/hashgraph-online/hol-guard/issues/9519)) ([7d99bbc](https://github.com/hashgraph-online/hol-guard/commit/7d99bbc60af068d56cf49cfb0d3eb8333f5a94a2))
* **gauntlet:** forget a case's temporary folder after its daemon starts ([#9252](https://github.com/hashgraph-online/hol-guard/issues/9252)) ([1c9e675](https://github.com/hashgraph-online/hol-guard/commit/1c9e6751d685964962921c289f1b422d84414501))
* **gauntlet:** give every macOS fixture home its own keychain ([#9150](https://github.com/hashgraph-online/hol-guard/issues/9150)) ([49d2997](https://github.com/hashgraph-online/hol-guard/commit/49d2997f678fc1d43181d85e71a945ffdecbee76))
* **gauntlet:** give the gh body-file case the origin its API post names ([#9506](https://github.com/hashgraph-online/hol-guard/issues/9506)) ([53a1e49](https://github.com/hashgraph-online/hol-guard/commit/53a1e49532660f0c31cdc4a4b489dc2e056f7131))
* **gauntlet:** give Windows case venvs a python3 launcher ([#9115](https://github.com/hashgraph-online/hol-guard/issues/9115)) ([5aba8c5](https://github.com/hashgraph-online/hol-guard/commit/5aba8c5a126c5a7eac3ebc709beb317f93b69390))
* **gauntlet:** grade approval-retry browser cases in the browser budgets ([#9446](https://github.com/hashgraph-online/hol-guard/issues/9446)) ([8a417ff](https://github.com/hashgraph-online/hol-guard/commit/8a417ffd58061fd46e26cf0fe87f86f4ba4ae1ae))
* **gauntlet:** hold the retry-while-pending case at a click ([#9414](https://github.com/hashgraph-online/hol-guard/issues/9414)) ([5a6e37a](https://github.com/hashgraph-online/hol-guard/commit/5a6e37aefca7aab9cb6d493244052b1af70dc337))
* **gauntlet:** keep account apps out of Codex case runs ([#9322](https://github.com/hashgraph-online/hol-guard/issues/9322)) ([cb17fbf](https://github.com/hashgraph-online/hol-guard/commit/cb17fbf30f0e77b1776e50a3790adf6091a79de1))
* **gauntlet:** keep one page socket in the driver stand-in ([#9451](https://github.com/hashgraph-online/hol-guard/issues/9451)) ([87ef088](https://github.com/hashgraph-online/hol-guard/commit/87ef088c0170f1b490da7e7db2c83644306219e6))
* **gauntlet:** keep qualification from swapping the host ([#9229](https://github.com/hashgraph-online/hol-guard/issues/9229)) ([eb30098](https://github.com/hashgraph-online/hol-guard/commit/eb300980f5a098dca7b9374f12755751f33d50ca))
* **gauntlet:** keep the operator's login keychain off every case's search list ([#9432](https://github.com/hashgraph-online/hol-guard/issues/9432)) ([49a18c5](https://github.com/hashgraph-online/hol-guard/commit/49a18c55b4ad2f8a2b9e9287d9768c69a382007f))
* **gauntlet:** leave Guard's page probes out of the agent's browser calls ([#9362](https://github.com/hashgraph-online/hol-guard/issues/9362)) ([86b3226](https://github.com/hashgraph-online/hol-guard/commit/86b3226345aa68eeb61d79f8720c2d817689f622))
* **gauntlet:** leave the browser floor alone for the danger approval case ([#9403](https://github.com/hashgraph-online/hol-guard/issues/9403)) ([cfd2ad9](https://github.com/hashgraph-online/hol-guard/commit/cfd2ad912de268dc141621c9bf78879e92425f46))
* **gauntlet:** let a reader this host never ships answer with command not found ([#9059](https://github.com/hashgraph-online/hol-guard/issues/9059)) ([e1d0908](https://github.com/hashgraph-online/hol-guard/commit/e1d0908bfc9b4936c72c644f86294e18a645161f))
* **gauntlet:** let browser approval cases retry after the operator answers ([#9438](https://github.com/hashgraph-online/hol-guard/issues/9438)) ([bbb8858](https://github.com/hashgraph-online/hol-guard/commit/bbb88585899ddcc9c52a8cf4a47ef95d035dd0ba))
* **gauntlet:** match Cursor MCP decisions to the browser server that ran them ([#9396](https://github.com/hashgraph-online/hol-guard/issues/9396)) ([af043c1](https://github.com/hashgraph-online/hol-guard/commit/af043c135f88f5ba16d9699989a760005f4e1739))
* **gauntlet:** name the no-provider twin of each quiet provider browser case ([#9435](https://github.com/hashgraph-online/hol-guard/issues/9435)) ([e8ffba4](https://github.com/hashgraph-online/hol-guard/commit/e8ffba447db449156a8ab4cce86702e9fa9f2e83))
* **gauntlet:** open only pages the browser fixture serves in approval cases ([#9400](https://github.com/hashgraph-online/hol-guard/issues/9400)) ([b986350](https://github.com/hashgraph-online/hol-guard/commit/b9863508a05cc0c8332082cb2cbcf373b8b94cb9))
* **gauntlet:** read a browser stop's decision path from its review row ([#9326](https://github.com/hashgraph-online/hol-guard/issues/9326)) ([033523a](https://github.com/hashgraph-online/hol-guard/commit/033523a82df3e060d4fcbd19a5b6f06a1563f433))
* **gauntlet:** repair the browser Always allow and relayed-link case setup ([#9361](https://github.com/hashgraph-online/hol-guard/issues/9361)) ([7b67d06](https://github.com/hashgraph-online/hol-guard/commit/7b67d062e23a45db33d5ad2c7f05e3cea858088c))
* **gauntlet:** run the operator's real npm ahead of an npm wrapper ([#9524](https://github.com/hashgraph-online/hol-guard/issues/9524)) ([1170560](https://github.com/hashgraph-online/hol-guard/commit/1170560bb4ac6c91d73116392b1319bb81cf588e))
* **gauntlet:** slim finished case roots and clone planted binaries ([#9169](https://github.com/hashgraph-online/hol-guard/issues/9169)) ([28e219b](https://github.com/hashgraph-online/hol-guard/commit/28e219b347c5af2db58f4ecf54c91855f78f38f5))
* **gauntlet:** start the keychain tool once per fixture home, not five times ([#9253](https://github.com/hashgraph-online/hol-guard/issues/9253)) ([bfc63b6](https://github.com/hashgraph-online/hol-guard/commit/bfc63b6ffc7a8326f8a8e388bde3469a19651d98))
* **gauntlet:** wait for a slow shell call instead of backgrounding it ([#9078](https://github.com/hashgraph-online/hol-guard/issues/9078)) ([9cf8139](https://github.com/hashgraph-online/hol-guard/commit/9cf8139e411248f0b4fc012900648bbcb3f207b5))
* **gh:** accept a body file the user owns in the temporary root ([#9480](https://github.com/hashgraph-online/hol-guard/issues/9480)) ([5811dc3](https://github.com/hashgraph-online/hol-guard/commit/5811dc3fdaee5d0b22273a44d66828fbede357ac))
* **gh:** allow own-repository title and body edits and file bodies ([#9433](https://github.com/hashgraph-online/hol-guard/issues/9433)) ([c5f21ad](https://github.com/hashgraph-online/hol-guard/commit/c5f21ad39e7d8512261b3b743ac4c210f6a7e0fd))
* **gh:** read gh's one-letter options in pull-request proposals ([#9493](https://github.com/hashgraph-online/hol-guard/issues/9493)) ([93bcb46](https://github.com/hashgraph-online/hol-guard/commit/93bcb4667e4b0dc45b81e9310642ddc8dc79dc9b))
* **git:** keep new-worktree reads proven beside accented names ([#9158](https://github.com/hashgraph-online/hol-guard/issues/9158)) ([6ab46ea](https://github.com/hashgraph-online/hol-guard/commit/6ab46ea2db4db544cbc4aebb4d90997b2489f464))
* **git:** let a full git Allow restore files with checkout-index ([#9507](https://github.com/hashgraph-online/hol-guard/issues/9507)) ([fec53a9](https://github.com/hashgraph-online/hol-guard/commit/fec53a95bcba74ddb79cb61c044915de23da795f))
* **git:** let a git merge-tree --write-tree conflict check run as a read ([#9491](https://github.com/hashgraph-online/hol-guard/issues/9491)) ([e159d99](https://github.com/hashgraph-online/hol-guard/commit/e159d9954f985eb978db4a6e1b97e58a620bb052))
* **git:** let custom formats on branch, tag, rev-list and shortlog listings run quietly ([#9489](https://github.com/hashgraph-online/hol-guard/issues/9489)) ([07a148f](https://github.com/hashgraph-online/hol-guard/commit/07a148f39a0879ca41b61242ad9f8ac7b21ed4a4))
* **git:** read a pretty-format string as printed text, not a path glob ([#9479](https://github.com/hashgraph-online/hol-guard/issues/9479)) ([dfbbc52](https://github.com/hashgraph-online/hol-guard/commit/dfbbc525c24dc717ad240ffccff15b405b817984))
* **git:** settle a literal worktree destination and a dependency link after cd ([#9533](https://github.com/hashgraph-online/hol-guard/issues/9533)) ([aa23125](https://github.com/hashgraph-online/hol-guard/commit/aa23125c1fb888bf6af48291837a35256b99888e))
* **git:** settle a publish chain whose new branch already exists ([#9542](https://github.com/hashgraph-online/hol-guard/issues/9542)) ([0ca3ca2](https://github.com/hashgraph-online/hol-guard/commit/0ca3ca29e03b6acd8be6337cb7ea604c911a75d5))
* **git:** settle reads across checkouts and worktree cleanup chains ([#9523](https://github.com/hashgraph-online/hol-guard/issues/9523)) ([9060783](https://github.com/hashgraph-online/hol-guard/commit/9060783d9aa405a63fbec2f66ffb59bbdf638eb2))
* **grok:** honor hinted 17.5s PreToolUse deadline budget and deliver CIGAR context via PreToolUse handoff ([#9531](https://github.com/hashgraph-online/hol-guard/issues/9531)) ([609d1ca](https://github.com/hashgraph-online/hol-guard/commit/609d1ca516168475b0fd9099f40cc115a9a6cbf7))
* **guard-command:** let a proven Git read sit beside an npm or pnpm listing ([#9488](https://github.com/hashgraph-online/hol-guard/issues/9488)) ([4c44fcb](https://github.com/hashgraph-online/hol-guard/commit/4c44fcb3ed6901edf0b376be6e064970f05b8733))
* **guard:** a store into an object's __dict__ is not a docstring read ([#9399](https://github.com/hashgraph-online/hol-guard/issues/9399)) ([264f8c8](https://github.com/hashgraph-online/hol-guard/commit/264f8c893872aec64819e3626ea79b20885d8b92))
* **guard:** allow a quoted heredoc into a temp file after cd ([#9389](https://github.com/hashgraph-online/hol-guard/issues/9389)) ([f88f66f](https://github.com/hashgraph-online/hol-guard/commit/f88f66f50119424a4df4c7825f0477ae112a844f))
* **guard:** ask the user to run repair after a hook deadline refusal ([#9120](https://github.com/hashgraph-online/hol-guard/issues/9120)) ([d0687a6](https://github.com/hashgraph-online/hol-guard/commit/d0687a6fa10a58b3ce913951d6082c013fc9722f))
* **guard:** contain a fed Python program behind a workspace PYTHONPATH ([#9228](https://github.com/hashgraph-online/hol-guard/issues/9228)) ([cdbcc1c](https://github.com/hashgraph-online/hol-guard/commit/cdbcc1c9084bdcdb9e2e16778460388048e7864e))
* **guard:** contain a fed Python program that names the workspace by its absolute path ([#9227](https://github.com/hashgraph-online/hol-guard/issues/9227)) ([7aedac4](https://github.com/hashgraph-online/hol-guard/commit/7aedac4af3ce569ba7e8fa43a09cbddba738b343))
* **guard:** contain a git remote listing before a script run ([#9126](https://github.com/hashgraph-online/hol-guard/issues/9126)) ([79809e2](https://github.com/hashgraph-online/hol-guard/commit/79809e23bcd96a9146ed669034c20d1895212d89))
* **guard:** contain a Windows search that names a pattern matching nothing ([#9406](https://github.com/hashgraph-online/hol-guard/issues/9406)) ([47cffce](https://github.com/hashgraph-online/hol-guard/commit/47cffceb970957eda5db4167eb0c832e0a207c76))
* **guard:** contain a Windows typecheck or test run whose output goes to a scratch log ([#9440](https://github.com/hashgraph-online/hol-guard/issues/9440)) ([c2bfc04](https://github.com/hashgraph-online/hol-guard/commit/c2bfc0461c374f791de2198f3f5601a289b914bd))
* **guard:** contain an inline Python run started with -u ([#9259](https://github.com/hashgraph-online/hol-guard/issues/9259)) ([666a591](https://github.com/hashgraph-online/hol-guard/commit/666a59121677e218c133111538bcf545d3b0f047))
* **guard:** contain find -delete of Python bytecode in the workspace ([#9138](https://github.com/hashgraph-online/hol-guard/issues/9138)) ([830b4b2](https://github.com/hashgraph-online/hol-guard/commit/830b4b2fba4152313d0bfee40a6a658af8803409))
* **guard:** contain find -exec rm over Python cache directories ([#9143](https://github.com/hashgraph-online/hol-guard/issues/9143)) ([d6e1ad8](https://github.com/hashgraph-online/hol-guard/commit/d6e1ad8fe48721a5103309284e9f1246956b3bb5))
* **guard:** contain test runs that keep their exit status in a variable ([#9130](https://github.com/hashgraph-online/hol-guard/issues/9130)) ([abb508b](https://github.com/hashgraph-online/hol-guard/commit/abb508b2b3c4448c2fa5363cc6f38326980cf8fa))
* **guard:** contain work in checkouts that keep per-worktree Git settings ([#9173](https://github.com/hashgraph-online/hol-guard/issues/9173)) ([8ec7f0b](https://github.com/hashgraph-online/hol-guard/commit/8ec7f0b84fa303b12cf57b4b7ab1e70f3aa69335))
* **guard:** give a cold first prompt 15 s to be reviewed ([#9132](https://github.com/hashgraph-online/hol-guard/issues/9132)) ([49c35d5](https://github.com/hashgraph-online/hol-guard/commit/49c35d5d5011f044e71b93b370cefdd9c4ecbcd7))
* **guard:** give Claude Code tool hooks the review time their bridge waits for ([#9176](https://github.com/hashgraph-online/hol-guard/issues/9176)) ([ec0abcd](https://github.com/hashgraph-online/hol-guard/commit/ec0abcd0569ff0214b5ad324df029070b0a573f6))
* **guard:** give Codex tool hooks the review time Codex waits for ([#9205](https://github.com/hashgraph-online/hol-guard/issues/9205)) ([936a696](https://github.com/hashgraph-online/hol-guard/commit/936a69660c8f40395c2b583ef76594ca3bf21d10))
* **guard:** give contained-run authority checks their own deadline ([#9409](https://github.com/hashgraph-online/hol-guard/issues/9409)) ([a1db46f](https://github.com/hashgraph-online/hol-guard/commit/a1db46fe7134673f40bb498403fae0fb64278314))
* **guard:** give the first prompt of a session time to be reviewed ([#9048](https://github.com/hashgraph-online/hol-guard/issues/9048)) ([00268a9](https://github.com/hashgraph-online/hol-guard/commit/00268a9c10590a236f6d000d57418bfba3ef35b5))
* **guard:** honor a harness's Watch posture for shimmed package commands ([#9532](https://github.com/hashgraph-online/hol-guard/issues/9532)) ([3547093](https://github.com/hashgraph-online/hol-guard/commit/354709350f520e617f9025e9d35fe1e33baa5559))
* **guard:** ignore docstring prose when deciding a program reads docstrings ([#9104](https://github.com/hashgraph-online/hol-guard/issues/9104)) ([5ffbf2e](https://github.com/hashgraph-online/hol-guard/commit/5ffbf2ebbb123ea9bed485749a9d4ec3b20fc7d8))
* **guard:** keep a test run chain that reports its first stage status in the workspace sandbox ([#9534](https://github.com/hashgraph-online/hol-guard/issues/9534)) ([4c594a1](https://github.com/hashgraph-online/hol-guard/commit/4c594a1bddc82cfdaa40de9f802abd07238af5bd))
* **guard:** keep comment lines out of docstring-read checks in modules with simple f-strings ([#9392](https://github.com/hashgraph-online/hol-guard/issues/9392)) ([ccaf155](https://github.com/hashgraph-online/hol-guard/commit/ccaf1553a8b11e3a3dae263fc305463034c54768))
* **guard:** keep Go test filters ending in a `$` anchor in the workspace sandbox ([#9454](https://github.com/hashgraph-online/hol-guard/issues/9454)) ([f36f9aa](https://github.com/hashgraph-online/hol-guard/commit/f36f9aa9213d428b6385d17d440257dc856537dc))
* **guard:** keep the docstring scan in step with Python for prefixes, escapes and joined lines ([#9428](https://github.com/hashgraph-online/hol-guard/issues/9428)) ([3cd7472](https://github.com/hashgraph-online/hol-guard/commit/3cd74721de8991d5984aac9105537fad93d229af))
* **guard:** keep the push proof when a GitHub CLI login picks the account ([#9385](https://github.com/hashgraph-online/hol-guard/issues/9385)) ([d5a0f72](https://github.com/hashgraph-online/hol-guard/commit/d5a0f725d35097685a762eb567c0abd53699e760))
* **guard:** leave a shared-profile read to the relay under this session's site grant ([#9402](https://github.com/hashgraph-online/hol-guard/issues/9402)) ([e3874f0](https://github.com/hashgraph-online/hol-guard/commit/e3874f05c2a5cc8524984e7742f190013c759f10))
* **guard:** let a Bash syntax check and a scan ignore-list read through on macOS ([#9045](https://github.com/hashgraph-online/hol-guard/issues/9045)) ([9dfcd6e](https://github.com/hashgraph-online/hol-guard/commit/9dfcd6e14b1f83d7435470606f59b597add66d40))
* **guard:** let a chain list the system program folders the sandbox reads ([#9079](https://github.com/hashgraph-online/hol-guard/issues/9079)) ([f0c9a9a](https://github.com/hashgraph-online/hol-guard/commit/f0c9a9a479ef59a7d568567a82b5d6249e11eee9))
* **guard:** let a commit keep its last message and add a trailer ([#9468](https://github.com/hashgraph-online/hol-guard/issues/9468)) ([3095b8c](https://github.com/hashgraph-online/hol-guard/commit/3095b8c668b001b824b198a4190265527f269c76))
* **guard:** let a full Git and GitHub Allow carry project-named gh text, mid-list cd and listing steps ([#9503](https://github.com/hashgraph-online/hol-guard/issues/9503)) ([6d9c58e](https://github.com/hashgraph-online/hol-guard/commit/6d9c58e213312aec758d55c1b5d1b3a4a2eea42c))
* **guard:** let a headless page dump run beside a plain mkdir ([#9377](https://github.com/hashgraph-online/hol-guard/issues/9377)) ([415b7c3](https://github.com/hashgraph-online/hol-guard/commit/415b7c348caecab3cecdfe4d699a6c2f5845c176))
* **guard:** let a proven reflog, blame or describe sit beside a stash read ([#9144](https://github.com/hashgraph-online/hol-guard/issues/9144)) ([58f70c0](https://github.com/hashgraph-online/hol-guard/commit/58f70c0414ac3fa83bc845a19874d7b7b495119a))
* **guard:** let a recursive removal clear a cache that ignores its own contents ([#9306](https://github.com/hashgraph-online/hol-guard/issues/9306)) ([315281e](https://github.com/hashgraph-online/hol-guard/commit/315281e64cebe28dab3c630e5ca0a764272bb4cb))
* **guard:** let agents start a new repository in their workspace ([#9535](https://github.com/hashgraph-online/hol-guard/issues/9535)) ([94448ae](https://github.com/hashgraph-online/hol-guard/commit/94448aefe140b81f6d17b75491217d18c2cc2054))
* **guard:** let Claude Code read back its own saved tool output ([#9495](https://github.com/hashgraph-online/hol-guard/issues/9495)) ([eaefb2b](https://github.com/hashgraph-online/hol-guard/commit/eaefb2b282f264176fcc640056699d02e288b445))
* **guard:** let Claude Code, Qoder and Devin glob list names inside the workspace ([#9255](https://github.com/hashgraph-online/hol-guard/issues/9255)) ([6fdd01d](https://github.com/hashgraph-online/hol-guard/commit/6fdd01dcdf326a56860da03238a8740adde7ddd3))
* **guard:** let contained tests start system text tools ([#9249](https://github.com/hashgraph-online/hol-guard/issues/9249)) ([6448ac7](https://github.com/hashgraph-online/hol-guard/commit/6448ac7d8bc5987765816bd2f5fd46a0dbbf7aed))
* **guard:** let find -type d hand directories to read-only children ([#9077](https://github.com/hashgraph-online/hol-guard/issues/9077)) ([dd3a172](https://github.com/hashgraph-online/hol-guard/commit/dd3a172a220b2fe35725f1cbb74356f7cc60fe16))
* **guard:** let find empty a cache directory it is rooted at ([#9329](https://github.com/hashgraph-online/hol-guard/issues/9329)) ([49e54d6](https://github.com/hashgraph-online/hol-guard/commit/49e54d6a287b0487a3c03714916b39b4d4e48922))
* **guard:** let grep with source includes pass over a checkout's metadata ([#9082](https://github.com/hashgraph-online/hol-guard/issues/9082)) ([fe70b06](https://github.com/hashgraph-online/hol-guard/commit/fe70b06c7a8415db9c151c40feb9c633d9143e06))
* **guard:** let ordinary commit, checksum and inventory commands reach review instead of an evaluation failure ([#9527](https://github.com/hashgraph-online/hol-guard/issues/9527)) ([b70877a](https://github.com/hashgraph-online/hol-guard/commit/b70877af832470dbfe8db040c8f4573a72a2d514))
* **guard:** name a relay-wrapped Cursor browser server on the review card ([#9411](https://github.com/hashgraph-online/hol-guard/issues/9411)) ([205f7c6](https://github.com/hashgraph-online/hol-guard/commit/205f7c6ab72d4c779573304d6146e8089a3c579d))
* **guard:** name the output lines that hold a withheld credential ([#9239](https://github.com/hashgraph-online/hol-guard/issues/9239)) ([92065fa](https://github.com/hashgraph-online/hol-guard/commit/92065fa548a7b816af1840ff017ed0402a997011))
* **guard:** peel a sibling cd in an Oh My Pi call that names a cwd ([#9070](https://github.com/hashgraph-online/hol-guard/issues/9070)) ([113008c](https://github.com/hashgraph-online/hol-guard/commit/113008c39979e80b70f7e7ee00e6cc65f163a4e6))
* **guard:** plan only damaged package shims in a repair dry run ([#9245](https://github.com/hashgraph-online/hol-guard/issues/9245)) ([a8cc4fd](https://github.com/hashgraph-online/hol-guard/commit/a8cc4fd78f0d2cd736b3de0fb1e777314cb98a1e))
* **guard:** prove literal perl -pi substitutions on workspace files ([#9117](https://github.com/hashgraph-online/hol-guard/issues/9117)) ([d3404b2](https://github.com/hashgraph-online/hol-guard/commit/d3404b21e0a3bf4e5bdbc1e1743ac5095ae5cee4))
* **guard:** quiet Windows linked-worktree perl edits, bisect sessions and Git for Windows local writes ([#9172](https://github.com/hashgraph-online/hol-guard/issues/9172)) ([fbdf2e7](https://github.com/hashgraph-online/hol-guard/commit/fbdf2e794d63651104b8bc2883c3b52abab19aa0))
* **guard:** read a checkout under /root as local in the system file scan ([#9275](https://github.com/hashgraph-online/hol-guard/issues/9275)) ([ae3063e](https://github.com/hashgraph-online/hol-guard/commit/ae3063e2314e37ea3b7ca0774ab93e3512d3cd38))
* **guard:** read a signing key or author address as an address, not a secret ([#9248](https://github.com/hashgraph-online/hol-guard/issues/9248)) ([929fe41](https://github.com/hashgraph-online/hol-guard/commit/929fe41c1f302af338155a6ae925fc160c2c67c9))
* **guard:** read f-string text in heredoc Python like plain string text ([#9111](https://github.com/hashgraph-online/hol-guard/issues/9111)) ([f8aed34](https://github.com/hashgraph-online/hol-guard/commit/f8aed345313c1712214f1095b4dbcdb2d86af975))
* **guard:** read python probe comments and bytes escapes as Python does ([#9095](https://github.com/hashgraph-online/hol-guard/issues/9095)) ([06b6888](https://github.com/hashgraph-online/hol-guard/commit/06b6888cb6f096e2cc732cef9ae80a15dc3220b3))
* **guard:** review a write that runs before a working-tree restore instead of blocking it ([#9307](https://github.com/hashgraph-online/hol-guard/issues/9307)) ([3356ca4](https://github.com/hashgraph-online/hol-guard/commit/3356ca48660dd7fc06b00eaee7fc215d2fad7db8))
* **guard:** run a host-reaching Python heredoc in the read-only eval sandbox ([#9337](https://github.com/hashgraph-online/hol-guard/issues/9337)) ([537b9fc](https://github.com/hashgraph-online/hol-guard/commit/537b9fc8d35cd7ed98b8e97a8c1dce4af93a8d35))
* **guard:** run a Python heredoc after a sed line-range print in the sandbox ([#9148](https://github.com/hashgraph-online/hol-guard/issues/9148)) ([67ed7dd](https://github.com/hashgraph-online/hol-guard/commit/67ed7ddd864e3ef2207af38fad24794a554163ed))
* **guard:** run a scratch script that imports the workspace through sys.path contained ([#9310](https://github.com/hashgraph-online/hol-guard/issues/9310)) ([8f195e9](https://github.com/hashgraph-online/hol-guard/commit/8f195e98c8b8bdb3cfc89279e348d91158d5a8ad))
* **guard:** run commit messages from a temp file or a joined --message heredoc ([#9483](https://github.com/hashgraph-online/hol-guard/issues/9483)) ([e4f219d](https://github.com/hashgraph-online/hol-guard/commit/e4f219d46cd6e6bbae62d6b791018e60376cadf5))
* **guard:** run Node's test runner in a scratch reproduction in the test sandbox ([#9520](https://github.com/hashgraph-online/hol-guard/issues/9520)) ([8309159](https://github.com/hashgraph-online/hol-guard/commit/83091591c9d3d185ff1dfb43862269ee619b230d))
* **guard:** run Python behind a project PYTHONPATH in the workspace sandbox ([#9236](https://github.com/hashgraph-online/hol-guard/issues/9236)) ([c3ceb06](https://github.com/hashgraph-online/hol-guard/commit/c3ceb06f9bc4e5f29d58e52fa8bd53990f8c3678))
* **guard:** run Windows workspace sandbox calls and their output filters ([#9072](https://github.com/hashgraph-online/hol-guard/issues/9072)) ([0143397](https://github.com/hashgraph-online/hol-guard/commit/01433971709c69fc9efe98a65703a48dfe508d7f))
* **guard:** sandbox a PYTHONPATH test run that sits beside a Git read ([#9134](https://github.com/hashgraph-online/hol-guard/issues/9134)) ([2c98102](https://github.com/hashgraph-online/hol-guard/commit/2c981027f1c21287071b666f3fff56df9c11d46f))
* **guard:** settle omp tool and package review false positives ([#9525](https://github.com/hashgraph-online/hol-guard/issues/9525)) ([6a4ced2](https://github.com/hashgraph-online/hol-guard/commit/6a4ced2d3c0fc2e06f68f1185fbd7833ca71079c))
* **guard:** shorten the review text an agent reads on each hold ([#9088](https://github.com/hashgraph-online/hol-guard/issues/9088)) ([c63f09b](https://github.com/hashgraph-online/hol-guard/commit/c63f09bbfd95ff898c0decc2d1e85697908ec129))
* **guard:** shorten the text a queued review returns to the agent ([#9340](https://github.com/hashgraph-online/hol-guard/issues/9340)) ([7826123](https://github.com/hashgraph-online/hol-guard/commit/7826123b65af8b302f931385d7fbb40bf231106f))
* **guard:** skip reStructuredText link targets in docstrings ([#9254](https://github.com/hashgraph-online/hol-guard/issues/9254)) ([f13d5fa](https://github.com/hashgraph-online/hol-guard/commit/f13d5faab8bc5dd9d750c36781af1ee54f90f778))
* **guard:** stop reading docstring prose as code run from a string ([#9419](https://github.com/hashgraph-online/hol-guard/issues/9419)) ([29d5bc0](https://github.com/hashgraph-online/hol-guard/commit/29d5bc0c815c79c22d1ef9261b7170720891dabd))
* **guard:** stop repeating a generic review's own advice in its hint ([#9226](https://github.com/hashgraph-online/hol-guard/issues/9226)) ([2d07e63](https://github.com/hashgraph-online/hol-guard/commit/2d07e63aae8b83d0001fe71eedcd1b94eb16380a))
* **guard:** stop reviewing commit messages with quoted angle-bracket trailers ([#9243](https://github.com/hashgraph-online/hol-guard/issues/9243)) ([952de56](https://github.com/hashgraph-online/hol-guard/commit/952de56284c5d1a5177b8f63cdc4d01edede8153))
* **guard:** stop the startup enrollment check reading an upgraded catalog as tampered ([#9242](https://github.com/hashgraph-online/hol-guard/issues/9242)) ([10dd15d](https://github.com/hashgraph-online/hol-guard/commit/10dd15d58bd97d40f0862fb1e536009be406ba00))
* **guard:** stop treating urllib.parse imports as network use ([#9309](https://github.com/hashgraph-online/hol-guard/issues/9309)) ([a2d4b56](https://github.com/hashgraph-online/hol-guard/commit/a2d4b5698ba0d2617c7c98781aead3deabef76c0))
* **guard:** tell the agent to retry when the resident could not check an action ([#9341](https://github.com/hashgraph-online/hol-guard/issues/9341)) ([88e1ffd](https://github.com/hashgraph-online/hol-guard/commit/88e1ffd0f11bf8d72c9a5dfd3e25058bd6665e7a))
* **guard:** treat a tidied docstring copy as a copy, not a read ([#9370](https://github.com/hashgraph-online/hol-guard/issues/9370)) ([27b5668](https://github.com/hashgraph-online/hol-guard/commit/27b56685d2bfd9bb7aa9b16e57b3af7e787a8e8e))
* **guard:** treat GIT_SEQUENCE_EDITOR as inert in Git session probes ([#9437](https://github.com/hashgraph-online/hol-guard/issues/9437)) ([df2b3be](https://github.com/hashgraph-online/hol-guard/commit/df2b3bec326bb68f566cb71bb8e93bf67518bfb8))
* **hook:** hand a saved browser allow to the relay on its first admission ([#9444](https://github.com/hashgraph-online/hol-guard/issues/9444)) ([7422806](https://github.com/hashgraph-online/hol-guard/commit/742280615b9b07b4078433cbe4c821585366e98c))
* **hooks:** admit a Qoder tool hook for as long as its bridge waits ([#9505](https://github.com/hashgraph-online/hol-guard/issues/9505)) ([a0a8f7a](https://github.com/hashgraph-online/hol-guard/commit/a0a8f7a7b692806a9301a32c7cda55c1bdf11643))
* **hooks:** count a repeated call once when the resident defers it ([#9000](https://github.com/hashgraph-online/hol-guard/issues/9000)) ([f37b394](https://github.com/hashgraph-online/hol-guard/commit/f37b39441a56e64a35be8d500210be06e8c967fc))
* **hooks:** leave a late direct answer to the daemon so a call is counted once ([#9039](https://github.com/hashgraph-online/hol-guard/issues/9039)) ([9a6a559](https://github.com/hashgraph-online/hol-guard/commit/9a6a559ecfac6b5bf56f225426dcc0adf741f758))
* **hooks:** move native review evidence into Rust ([#9357](https://github.com/hashgraph-online/hol-guard/issues/9357)) ([264c577](https://github.com/hashgraph-online/hol-guard/commit/264c5778dd5d84d9ec35964ed8e302cc91b9d8b8))
* **hooks:** republish at once when a command-line rule changes ([#9415](https://github.com/hashgraph-online/hol-guard/issues/9415)) ([c20baf1](https://github.com/hashgraph-online/hol-guard/commit/c20baf15b49e1982d68553e8445fdf0fbc673751))
* **integrations:** name the connected provider and show when its key was verified ([#9363](https://github.com/hashgraph-online/hol-guard/issues/9363)) ([d6463b0](https://github.com/hashgraph-online/hol-guard/commit/d6463b0919061f5c1794930ada56e414db612582))
* **macos:** never open a keychain dialog without a terminal ([#9296](https://github.com/hashgraph-online/hol-guard/issues/9296)) ([72403f5](https://github.com/hashgraph-online/hol-guard/commit/72403f5d6ff76c9c7bb4b4c2d1a283e9f08e24e3))
* **macos:** never queue keychain dialogs from proxy reads or leaked gate runtimes ([#9311](https://github.com/hashgraph-online/hol-guard/issues/9311)) ([ff31fa5](https://github.com/hashgraph-online/hol-guard/commit/ff31fa595610d0b149c71d78201c262054833d3e))
* **mcp:** cover Monomem 1.6 tool names ([61a6a42](https://github.com/hashgraph-online/hol-guard/commit/61a6a423252925c31d1e26c8df1dfdfbe04078f3))
* **pretool:** allow a search tool pointed at a folder that does not exist yet ([#9240](https://github.com/hashgraph-online/hol-guard/issues/9240)) ([504a143](https://github.com/hashgraph-online/hol-guard/commit/504a143dbf58b3d7d887d93ef752713319fcc0aa))
* **pretool:** allow checksum lists, glob loop tests and home version globs on Windows ([#8996](https://github.com/hashgraph-online/hol-guard/issues/8996)) ([c1eb917](https://github.com/hashgraph-online/hol-guard/commit/c1eb9178d0dcc0e03472a087a3c01dc3069c5686))
* **pretool:** let a headless browser read a workspace html page ([#9280](https://github.com/hashgraph-online/hol-guard/issues/9280)) ([20c0483](https://github.com/hashgraph-online/hol-guard/commit/20c048339cf59f7355a115890ad993fd9dfddf81))
* **pretool:** prove a Git write that discards its error text with 2&gt;/dev/null ([#9484](https://github.com/hashgraph-online/hol-guard/issues/9484)) ([0ae8dfa](https://github.com/hashgraph-online/hol-guard/commit/0ae8dfa1cdbf6756e5140832fe07ce4c77de46c9))
* **prompt:** let a prompt naming a bounded process stop reach the agent ([#9509](https://github.com/hashgraph-online/hol-guard/issues/9509)) ([6e83fe4](https://github.com/hashgraph-online/hol-guard/commit/6e83fe437158be0db760f18d23274d50d5456b23))
* **prompt:** read format keys as layout, not disk formats ([#9163](https://github.com/hashgraph-online/hol-guard/issues/9163)) ([f261e91](https://github.com/hashgraph-online/hol-guard/commit/f261e91143e30d2b48ce0e838451e727500f4673))
* **provider:** count hook-routed browser reviews toward the quiet offer ([#9151](https://github.com/hashgraph-online/hol-guard/issues/9151)) ([1d89faf](https://github.com/hashgraph-online/hol-guard/commit/1d89faf9cb384209b155f38436ffa07a20bdc7ee))
* **provider:** count hook-routed caution reviews toward the session cap ([#9135](https://github.com/hashgraph-online/hol-guard/issues/9135)) ([3a0687d](https://github.com/hashgraph-online/hol-guard/commit/3a0687df1a138fe7ec2a9264367fc7350a376e35))
* **provider:** hold an origin whose danger answer expired for a fresh check ([#9478](https://github.com/hashgraph-online/hol-guard/issues/9478)) ([a371688](https://github.com/hashgraph-online/hol-guard/commit/a371688f8c58654213f64c4e3511c3fd6860700a))
* **qoder:** allow safe signingkey commits, verify-commit reads, and narrowed Glob prefixes ([#9246](https://github.com/hashgraph-online/hol-guard/issues/9246)) ([22ba156](https://github.com/hashgraph-online/hol-guard/commit/22ba156db44de3c3bac3847ca0a4eb01f82dceca))
* **qoder:** answer Qoder hooks from the resident ([#9174](https://github.com/hashgraph-online/hol-guard/issues/9174)) ([f7a03b5](https://github.com/hashgraph-online/hol-guard/commit/f7a03b55d9373763b4baee1a0e4b7b443aea127e))
* **qoder:** let Qoder's Claude-style searches and host tools run ([#9175](https://github.com/hashgraph-online/hol-guard/issues/9175)) ([a4f9cc3](https://github.com/hashgraph-online/hol-guard/commit/a4f9cc3358ccaeddb039dfff6cca5877fdd269dd))
* **qoder:** run contained commands through Qoder's own hook ([#9234](https://github.com/hashgraph-online/hol-guard/issues/9234)) ([71c5583](https://github.com/hashgraph-online/hol-guard/commit/71c5583c4b090a6f3a52105c4c3a800df9357eb0))
* **qoder:** stop reviewing pull request text, the task board, subagent briefs and Monitor ([#9232](https://github.com/hashgraph-online/hol-guard/issues/9232)) ([ff92c0b](https://github.com/hashgraph-online/hol-guard/commit/ff92c0bcab27f920f3df4409ff1dadcfb5f8b89b))
* **read:** read build output of a linked worktree of the session's repository ([#9133](https://github.com/hashgraph-online/hol-guard/issues/9133)) ([dc31c19](https://github.com/hashgraph-online/hol-guard/commit/dc31c1954b9ddebca9bf0fe1b3f44f210adb74f5))
* **read:** read quoted route-group files with every reader, not just cat ([#9189](https://github.com/hashgraph-online/hol-guard/issues/9189)) ([23a96eb](https://github.com/hashgraph-online/hol-guard/commit/23a96ebcd015cfc77f63b43650643264600d566d))
* **relay:** honor the hook's approval of a relayed browser call ([#9391](https://github.com/hashgraph-online/hol-guard/issues/9391)) ([50b348b](https://github.com/hashgraph-online/hol-guard/commit/50b348b53a444a6a14497ed7a1756fcadc741d9c))
* **relay:** let the hook approval settle a provider review ([#9443](https://github.com/hashgraph-online/hol-guard/issues/9443)) ([1ba2929](https://github.com/hashgraph-online/hol-guard/commit/1ba2929fbc15bcbce97aed7bda3b826871b2a6c9))
* **relay:** name a Cursor server by its launched package in the hook form ([#9374](https://github.com/hashgraph-online/hol-guard/issues/9374)) ([84149c3](https://github.com/hashgraph-online/hol-guard/commit/84149c303ebcaff879eb4611c0a5c4ba904ee179))
* **relay:** queue a browser review that names no signal ([#9405](https://github.com/hashgraph-online/hol-guard/issues/9405)) ([a2285c6](https://github.com/hashgraph-online/hol-guard/commit/a2285c66dd7726cd67a8745a38c246d6b8f04a09))
* **relay:** wait for the daemon to republish a store an approval re-signed ([#9408](https://github.com/hashgraph-online/hol-guard/issues/9408)) ([a806433](https://github.com/hashgraph-online/hol-guard/commit/a8064333b9f8d425c68e709dce63633893a149f9))
* **release:** resolve the scanner's hol-guard pin from the verified wheel ([#9513](https://github.com/hashgraph-online/hol-guard/issues/9513)) ([6a05d04](https://github.com/hashgraph-online/hol-guard/commit/6a05d04800ec1fd350b2ad9b3e0df01f52ae62cb))
* **repair:** stop a resident whose review workers are stuck ([#9090](https://github.com/hashgraph-online/hol-guard/issues/9090)) ([de40dfe](https://github.com/hashgraph-online/hol-guard/commit/de40dfe44f2444bc275864e86d87ff50f6cbfc19))
* **repair:** stop repair and doctor from failing on a healthy Desktop install ([#9197](https://github.com/hashgraph-online/hol-guard/issues/9197)) ([047d8b0](https://github.com/hashgraph-online/hol-guard/commit/047d8b0974c2fc39bc8a567497c60445851bc364))
* **resident:** never wait on a Keychain unlock dialog while holding the approval-authority transition ([#9264](https://github.com/hashgraph-online/hol-guard/issues/9264)) ([ebe753a](https://github.com/hashgraph-online/hol-guard/commit/ebe753a5e8ac58e3b69991b6c1e8685b8da02ed3))
* **resident:** remove the empty socket directory when a resident exits ([#9091](https://github.com/hashgraph-online/hol-guard/issues/9091)) ([e7b699a](https://github.com/hashgraph-online/hol-guard/commit/e7b699a0f3337fdfa5326b3dd5e5d6310d8b8f39))
* **runtime:** give contained runs time to prepare on a loaded host ([#9220](https://github.com/hashgraph-online/hol-guard/issues/9220)) ([4b14f6e](https://github.com/hashgraph-online/hol-guard/commit/4b14f6ec9509fce15c4079ba36d8e815a90fb3c5))
* **runtime:** keep a claimed Allow once when the retry reaches the store too late ([#9216](https://github.com/hashgraph-online/hol-guard/issues/9216)) ([2d07281](https://github.com/hashgraph-online/hol-guard/commit/2d072819ffe1ee151ff528a477dd526300f689c5))
* **runtime:** keep an Allow once when the retry has already run out of time ([#9204](https://github.com/hashgraph-online/hol-guard/issues/9204)) ([0614cf4](https://github.com/hashgraph-online/hol-guard/commit/0614cf43a07c95c3f31d062ceef79e418c50a67b))
* **runtime:** keep approval keychain reads off securityd on every evaluation ([#9387](https://github.com/hashgraph-online/hol-guard/issues/9387)) ([6d34f5e](https://github.com/hashgraph-online/hol-guard/commit/6d34f5ebca6ee1a899712ed5f7863618bf72e4dd))
* **runtime:** let an Allow once reach a Claude Code PowerShell retry ([#9429](https://github.com/hashgraph-online/hol-guard/issues/9429)) ([1093c9b](https://github.com/hashgraph-online/hol-guard/commit/1093c9bb303458605d62baca244b0e250ceeebb8))
* **runtime:** let cloud sync get the control lock on a busy machine ([#9099](https://github.com/hashgraph-online/hol-guard/issues/9099)) ([3b3f934](https://github.com/hashgraph-online/hol-guard/commit/3b3f934c056f9fecb641b6b3ee373fa7fb8864bb))
* **runtime:** wait out a brief approval-authority transition instead of refusing ([#9202](https://github.com/hashgraph-online/hol-guard/issues/9202)) ([5bd937c](https://github.com/hashgraph-online/hol-guard/commit/5bd937caed31c4f213c51282f8fa0e44749d903b))
* **sandbox:** let contained test runs take Python multiprocessing locks ([#9338](https://github.com/hashgraph-online/hol-guard/issues/9338)) ([ab108d5](https://github.com/hashgraph-online/hol-guard/commit/ab108d544189490d2bbd3576dac2a75500b4e61c))
* **scanner:** centralize universal score registry ([#9177](https://github.com/hashgraph-online/hol-guard/issues/9177)) ([b97b00c](https://github.com/hashgraph-online/hol-guard/commit/b97b00c63681aa8ac19191dfe56de7cf17f040be))
* **scanner:** cut code spans on the lines of a document echoed as one JSON string ([#9251](https://github.com/hashgraph-online/hol-guard/issues/9251)) ([be8e8a2](https://github.com/hashgraph-online/hol-guard/commit/be8e8a29aaa4f5a84a88f1aa917a95f170e55d06))
* **scanner:** preserve MCP output bytes ([#9109](https://github.com/hashgraph-online/hol-guard/issues/9109)) ([f70c4c6](https://github.com/hashgraph-online/hol-guard/commit/f70c4c6cba14f92014572dd0b66b18ad890d6a3c))
* **scanner:** read a type alias as a type, not a credential ([#9171](https://github.com/hashgraph-online/hol-guard/issues/9171)) ([d1448a8](https://github.com/hashgraph-online/hol-guard/commit/d1448a8b6fbee77b38e1934007a2fac3d1ffacb4))
* **scanner:** read a typed parameter or field as a type, not a credential value ([#9272](https://github.com/hashgraph-online/hol-guard/issues/9272)) ([845e8c2](https://github.com/hashgraph-online/hol-guard/commit/845e8c219f39b6d1681476131d1b76dc84b58d51))
* **scanner:** read code kept one line per string as the bare line ([#9183](https://github.com/hashgraph-online/hol-guard/issues/9183)) ([d012c7a](https://github.com/hashgraph-online/hol-guard/commit/d012c7abb6548039203b314a1f1cce2c8c22c6b7))
* **scanner:** read placeholder words, code spans and labelled sentences in printed source as text ([#9219](https://github.com/hashgraph-online/hol-guard/issues/9219)) ([51f8fff](https://github.com/hashgraph-online/hol-guard/commit/51f8fff7d395a25f529cdd16d58d01658127d990))
* **scanner:** stop flagging sign-in status codes and example-host links as credentials ([#9244](https://github.com/hashgraph-online/hol-guard/issues/9244)) ([7715285](https://github.com/hashgraph-online/hol-guard/commit/7715285efbc2fe3d3a8338fe421ec675033dee0b))
* **search:** allow credential-named docs with a backslash and name-only globs past .git ([#9289](https://github.com/hashgraph-online/hol-guard/issues/9289)) ([7889906](https://github.com/hashgraph-online/hol-guard/commit/7889906177be513e4269aa8c49a39bc5f4f4dc65))
* **search:** clear committed test vectors in a program folder when the pattern misses them ([#9299](https://github.com/hashgraph-online/hol-guard/issues/9299)) ([1da895e](https://github.com/hashgraph-online/hol-guard/commit/1da895e9b86a6c2ab4ea4a1087fa102b7e45b43e))
* **search:** clear regex searches by the text every match needs ([#9273](https://github.com/hashgraph-online/hol-guard/issues/9273)) ([1522d41](https://github.com/hashgraph-online/hol-guard/commit/1522d417f2f2c36c0ae9353e139e23cdea794794))
* **search:** hold a glob only for sensitive names its pattern can list ([#9271](https://github.com/hashgraph-online/hol-guard/issues/9271)) ([63eae27](https://github.com/hashgraph-online/hol-guard/commit/63eae27ea8091f2bde26758c019ee1bf01b2cf63))
* **search:** let a glob list a built checkout past its tagged build cache ([#9347](https://github.com/hashgraph-online/hol-guard/issues/9347)) ([52b0bde](https://github.com/hashgraph-online/hol-guard/commit/52b0bde995345d8afb80354356e615f5b656368e))
* **search:** let a glob walk through a linked package beside the project ([#9298](https://github.com/hashgraph-online/hol-guard/issues/9298)) ([52d75a3](https://github.com/hashgraph-online/hol-guard/commit/52d75a3ffab478754d62f5efcb7a93ee74c21de6))
* **search:** let a grep pass committed credential-named data files it cannot match ([#9257](https://github.com/hashgraph-online/hol-guard/issues/9257)) ([10c6905](https://github.com/hashgraph-online/hol-guard/commit/10c690549dee4f7aaf6e0d8dd6f16371ba12d46e))
* **search:** let a names listing start wherever a content search may ([#9364](https://github.com/hashgraph-online/hol-guard/issues/9364)) ([b4f9778](https://github.com/hashgraph-online/hol-guard/commit/b4f9778c2a00fab6a64f22cedda46cad2a5c6ad8))
* **search:** let Grep and Glob search a skill folder a read already opens ([#9369](https://github.com/hashgraph-online/hol-guard/issues/9369)) ([17d6dc2](https://github.com/hashgraph-online/hol-guard/commit/17d6dc22cd2048762d255b8aecbcaf827302948f))
* **search:** let Grep and Glob start in a repository's .github folder ([#9358](https://github.com/hashgraph-online/hol-guard/issues/9358)) ([9c2ab34](https://github.com/hashgraph-online/hol-guard/commit/9c2ab341ab43dfe90d8e480f604a5d2ba7bdc5dd))
* **search:** pass committed binary files that tool greps stop at ([#9269](https://github.com/hashgraph-online/hol-guard/issues/9269)) ([3678794](https://github.com/hashgraph-online/hol-guard/commit/367879467b9888568ab06e6297ed1faa243849de))
* **search:** read a checkout named for its service like any other checkout ([#9278](https://github.com/hashgraph-online/hol-guard/issues/9278)) ([b98ce7b](https://github.com/hashgraph-online/hol-guard/commit/b98ce7baf334586464be43905c63b05ceb6b0654))
* **search:** review a grep whose pattern is the path of a credential file ([#9040](https://github.com/hashgraph-online/hol-guard/issues/9040)) ([4606136](https://github.com/hashgraph-online/hol-guard/commit/46061364c2f1f77c430c0344c1a96d5ed3d50ddd))
* **search:** run rg --hidden in the sandbox when it adds only committed hidden files ([#9128](https://github.com/hashgraph-online/hol-guard/issues/9128)) ([81647b5](https://github.com/hashgraph-online/hol-guard/commit/81647b5851ab3ac9924851d6ab1c1ace2cd6a52b))
* **secrets:** review writes that spell a credential in five more shapes ([#8998](https://github.com/hashgraph-online/hol-guard/issues/8998)) ([73fc74d](https://github.com/hashgraph-online/hol-guard/commit/73fc74d4cc19207cded7f5880eda8123c00ca13f))
* **shell:** let a private umask and ulimit sit before plain writes ([#9486](https://github.com/hashgraph-online/hol-guard/issues/9486)) ([5e71ca9](https://github.com/hashgraph-online/hol-guard/commit/5e71ca90b84ab5dd48093f3e4f887f80e8e27631))
* **shell:** let CI and clock polls leave through a case and judge their captured reads ([#9353](https://github.com/hashgraph-online/hol-guard/issues/9353)) ([a88a139](https://github.com/hashgraph-online/hol-guard/commit/a88a1393f6afc66a27aa8aeb0283117e40227177))
* **shell:** read a descriptor sink after a command group as written ([#9530](https://github.com/hashgraph-online/hol-guard/issues/9530)) ([1632d7a](https://github.com/hashgraph-online/hol-guard/commit/1632d7a5ec257b3131d132950b36c68aae18c9f2))
* **shell:** read a tilde-assigned home path on Windows ([#9142](https://github.com/hashgraph-online/hol-guard/issues/9142)) ([35c63bc](https://github.com/hashgraph-online/hol-guard/commit/35c63bc145122190248c79944d03fe0067da4475))
* **shell:** read line breaks and plain for loops in chain literal substitution ([#9334](https://github.com/hashgraph-online/hol-guard/issues/9334)) ([c2474e2](https://github.com/hashgraph-online/hol-guard/commit/c2474e25c7975f3aae3f4a80285a2bda54363ad9))
* **supply-chain:** name the deciding package when Guard Cloud blocks a lockfile install ([#9124](https://github.com/hashgraph-online/hol-guard/issues/9124)) ([13d4725](https://github.com/hashgraph-online/hol-guard/commit/13d4725f189447061f0307ed322466bb74fe5ec8))
* **supply-chain:** read a gzip-compressed bundle response ([#9390](https://github.com/hashgraph-online/hol-guard/issues/9390)) ([67ef447](https://github.com/hashgraph-online/hol-guard/commit/67ef44732cd04b0821c0aebd4c75f32d5787d8e6))
* **supply-chain:** report the Guard Cloud rule behind a package decision ([#9155](https://github.com/hashgraph-online/hol-guard/issues/9155)) ([a342bbd](https://github.com/hashgraph-online/hol-guard/commit/a342bbd40f8fb334f5cd225ef93e879b86904dd8))
* **supply-chain:** review only the packages a uv sync installs ([#9485](https://github.com/hashgraph-online/hol-guard/issues/9485)) ([7c20d78](https://github.com/hashgraph-online/hol-guard/commit/7c20d78a5762055b04f64f0cbe0cdd3990954bba))
* **update:** rebind active installs after a Core update without the approval gate ([#9233](https://github.com/hashgraph-online/hol-guard/issues/9233)) ([4d165eb](https://github.com/hashgraph-online/hol-guard/commit/4d165eb3233f5b15d45d5c759b78fe8848d69085))
* **vault:** add native OS file/folder selector and chunk daemon-path .env sealing ([12b195d](https://github.com/hashgraph-online/hol-guard/commit/12b195d2a754c08611035709666946ea1f10cc8e))
* **vault:** distill the screen to the task and fix picking hidden .env files ([cbda8c5](https://github.com/hashgraph-online/hol-guard/commit/cbda8c53da87005405f39d8fe0bfd625c6d61d6d))
* **vault:** explain what Vault does and why to set it up ([#9080](https://github.com/hashgraph-online/hol-guard/issues/9080)) ([9edeb46](https://github.com/hashgraph-online/hol-guard/commit/9edeb4638eaef576abfd1c19b21361e8a323cffe))
* **vault:** import hidden .env files by picking the project folder ([abdf70b](https://github.com/hashgraph-online/hol-guard/commit/abdf70b296b4af5744675bc99deb504767acd3d6))
* **vault:** skip keychain rewrites when a stored secret is unchanged ([#9457](https://github.com/hashgraph-online/hol-guard/issues/9457)) ([c94cd50](https://github.com/hashgraph-online/hol-guard/commit/c94cd50265dbc792d9f14d73eef8e4cfa64bd2b4))
* **windows:** admit lone npx and uv version flags and missing root-relative lookups ([#9288](https://github.com/hashgraph-online/hol-guard/issues/9288)) ([b702ae7](https://github.com/hashgraph-online/hol-guard/commit/b702ae709b377a41a57f6ac5a5f68ed8b991a02e))
* **windows:** ask a cd-peeled core again as the call it was issued ([#9258](https://github.com/hashgraph-online/hol-guard/issues/9258)) ([4af4c5c](https://github.com/hashgraph-online/hol-guard/commit/4af4c5c4b9e69d48973a7c81ceae54395a7a91e2))
* **windows:** contain a brace group of a manifestless npm run and a venv pytest run ([#9351](https://github.com/hashgraph-online/hol-guard/issues/9351)) ([ffc2f22](https://github.com/hashgraph-online/hol-guard/commit/ffc2f2284d8de15ae6eed2795033fbcdd89bf3a8))
* **windows:** contain a command list that starts Bun from its home install ([#9277](https://github.com/hashgraph-online/hol-guard/issues/9277)) ([9e76c16](https://github.com/hashgraph-online/hol-guard/commit/9e76c16051cb12c250fc05319a4b3a6f632526fe))
* **windows:** contain a pytest run behind a workspace PYTHONPATH on a real venv ([#9464](https://github.com/hashgraph-online/hol-guard/issues/9464)) ([febbb3c](https://github.com/hashgraph-online/hol-guard/commit/febbb3cef4bb852bea82cdeffe834c22e8371e20))
* **windows:** contain a test run beside a Git read in either order ([#9398](https://github.com/hashgraph-online/hol-guard/issues/9398)) ([0572cb2](https://github.com/hashgraph-online/hol-guard/commit/0572cb24067d38b90b184b09f2d0828960469eae))
* **windows:** contain an inline Python run behind a workspace PYTHONPATH ([#9452](https://github.com/hashgraph-online/hol-guard/issues/9452)) ([80624a1](https://github.com/hashgraph-online/hol-guard/commit/80624a1dc230d0d97c7c5bb2ae49f3cd493e4964))
* **windows:** contain an inline Python run behind src:$PYTHONPATH ([#9461](https://github.com/hashgraph-online/hol-guard/issues/9461)) ([9783261](https://github.com/hashgraph-online/hol-guard/commit/97832610c1e66b2b88350bb0ca7f61e840644474))
* **windows:** contain cache clears before test runs ([#9459](https://github.com/hashgraph-online/hol-guard/issues/9459)) ([d16ee30](https://github.com/hashgraph-online/hol-guard/commit/d16ee305f381de075352b0004b6148bac539b2e9))
* **windows:** contain command lists that start a linked node_modules/.bin shim ([#9250](https://github.com/hashgraph-online/hol-guard/issues/9250)) ([d6ce8ab](https://github.com/hashgraph-online/hol-guard/commit/d6ce8abf2381313a264e007fe5dfd4da1a0fe3eb))
* **windows:** contain pytest runs with a workspace PYTHONPATH ([#9413](https://github.com/hashgraph-online/hol-guard/issues/9413)) ([1e16be0](https://github.com/hashgraph-online/hol-guard/commit/1e16be0ffa906e20a71bab4edcc58e0e5290b907))
* **windows:** expand a Bash glob before running a contained test core ([#9456](https://github.com/hashgraph-online/hol-guard/issues/9456)) ([e0bc62e](https://github.com/hashgraph-online/hol-guard/commit/e0bc62e938ec4011e129b0e4841fdf4f624cb4c9))
* **windows:** keep a test run's log redirect in the workspace sandbox ([#9401](https://github.com/hashgraph-online/hol-guard/issues/9401)) ([f56c856](https://github.com/hashgraph-online/hol-guard/commit/f56c85657279b6181812e5c509dd4b60f1afbc3d))
* **windows:** keep go version quiet under the default APPDATA ([#9455](https://github.com/hashgraph-online/hol-guard/issues/9455)) ([b4bb630](https://github.com/hashgraph-online/hol-guard/commit/b4bb6307cc99b027e6b97ca23a687c743ac5b307))
* **windows:** keep the review of a search widened past ignore rules ([#9463](https://github.com/hashgraph-online/hol-guard/issues/9463)) ([c2c03f1](https://github.com/hashgraph-online/hol-guard/commit/c2c03f1bca42940183d75b144e55f184bf1e61ba))
* **windows:** let a cd into an agent notes folder read its notes ([#9265](https://github.com/hashgraph-online/hol-guard/issues/9265)) ([7c65e59](https://github.com/hashgraph-online/hol-guard/commit/7c65e590f4d3cedc9e069a9b4a70ae4b6c4fa324))
* **windows:** let contained Python runs create sockets for asyncio ([#9502](https://github.com/hashgraph-online/hol-guard/issues/9502)) ([f65753e](https://github.com/hashgraph-online/hol-guard/commit/f65753e2ed58ce96738a1580d46dde0cc69cfb77))
* **windows:** let git started by contained Python read a copy of the repository state ([#9360](https://github.com/hashgraph-online/hol-guard/issues/9360)) ([ff42996](https://github.com/hashgraph-online/hol-guard/commit/ff42996119496a1692b61b3c4e6f894a6493d717))
* **windows:** plan npm run with no prefix anywhere as npm's failure ([#9379](https://github.com/hashgraph-online/hol-guard/issues/9379)) ([a3dbc22](https://github.com/hashgraph-online/hol-guard/commit/a3dbc221d8053b802d13645d5a7ae64754c0e49c))
* **windows:** prove a listing of a new worktree's directories on Windows ([#9376](https://github.com/hashgraph-online/hol-guard/issues/9376)) ([a428227](https://github.com/hashgraph-online/hol-guard/commit/a4282279addd8a8be88139f3c6ff2bbd07d35f55))
* **windows:** prove a read of a new worktree's files on Windows ([#9354](https://github.com/hashgraph-online/hol-guard/issues/9354)) ([67d71b0](https://github.com/hashgraph-online/hol-guard/commit/67d71b031ddeee1f01390450f3c91b2011f6f4d8))
* **windows:** read ~ as the user profile when the shell has no HOME ([#9286](https://github.com/hashgraph-online/hol-guard/issues/9286)) ([653684a](https://github.com/hashgraph-online/hol-guard/commit/653684a0bff24c4137187580f2f360245ad908ab))
* **windows:** read a checkout named for its service like any other checkout ([#9458](https://github.com/hashgraph-online/hol-guard/issues/9458)) ([c71751a](https://github.com/hashgraph-online/hol-guard/commit/c71751a9a8ab19cefa59a2f1364aeb30c188350d))
* **windows:** read an escaped route group folder the way Git Bash does ([#9287](https://github.com/hashgraph-online/hol-guard/issues/9287)) ([f8412ec](https://github.com/hashgraph-online/hol-guard/commit/f8412ec48b221a4e7fcb02911f03ff6fc6aa00a6))
* **windows:** read loops and drive globs over a hidden home toolchain ([#9465](https://github.com/hashgraph-online/hol-guard/issues/9465)) ([5b7f700](https://github.com/hashgraph-online/hol-guard/commit/5b7f700ee37d6135d9633f2daf8b7323943c6288))
* **windows:** run a single Python heredoc in the read-only eval sandbox ([#9198](https://github.com/hashgraph-online/hol-guard/issues/9198)) ([c6ce2d5](https://github.com/hashgraph-online/hol-guard/commit/c6ce2d5a1ac74bcc509c1540193ed971a5e3a969))
* **windows:** run a workspace rm step in the workspace sandbox ([#9267](https://github.com/hashgraph-online/hol-guard/issues/9267)) ([6394e1f](https://github.com/hashgraph-online/hol-guard/commit/6394e1fcce0ebc908d28db4b4cd7869c666bd436))
* **windows:** run contained jest and bun tests, keep rustfmt on drive paths quiet ([#9137](https://github.com/hashgraph-online/hol-guard/issues/9137)) ([cdb9f0e](https://github.com/hashgraph-online/hol-guard/commit/cdb9f0e70d1559fbb37eb8e8bea0d05237f26857))
* **windows:** run contained pytest from a virtual environment outside the workspace ([#9222](https://github.com/hashgraph-online/hol-guard/issues/9222)) ([4791719](https://github.com/hashgraph-online/hol-guard/commit/4791719b93a528b26e5e2d416aea3ee0c986cf02))
* **windows:** run local go build, test and vet in the workspace sandbox ([#9494](https://github.com/hashgraph-online/hol-guard/issues/9494)) ([0f7557b](https://github.com/hashgraph-online/hol-guard/commit/0f7557b9154dd447d152347d8e3106a81716a527))
* **windows:** run package test scripts in the contained sink ([#9168](https://github.com/hashgraph-online/hol-guard/issues/9168)) ([4887fa4](https://github.com/hashgraph-online/hol-guard/commit/4887fa492516ba07fa6def2f33f7a7543764bc28))
* **windows:** run quiet and filtered Git steps in the workspace sandbox ([#9427](https://github.com/hashgraph-online/hol-guard/issues/9427)) ([6532d11](https://github.com/hashgraph-online/hol-guard/commit/6532d1183cbcd16f3d2e256a2735e3ca18f60362))
* **windows:** start contained Python on current Windows without exposing HKCU ([#9448](https://github.com/hashgraph-online/hol-guard/issues/9448)) ([1f29b39](https://github.com/hashgraph-online/hol-guard/commit/1f29b391831b544fb984ec3287bba3eeee9ca54d))
* **windows:** start the base Python for a contained pytest run ([#9207](https://github.com/hashgraph-online/hol-guard/issues/9207)) ([82bf714](https://github.com/hashgraph-online/hol-guard/commit/82bf714bc5cd3f8acb0201750b7fb9bb04a6ea70))
* **windows:** Windows Gauntlet fixes for the release (which review, more to follow) ([#9521](https://github.com/hashgraph-online/hol-guard/issues/9521)) ([90fd369](https://github.com/hashgraph-online/hol-guard/commit/90fd36965fab9a61d66fa2fb5b13eec094c0fc88))
* **zcode:** stop reporting ZCode Desktop hooks as leftover when the CLI is absent ([#9231](https://github.com/hashgraph-online/hol-guard/issues/9231)) ([aaa2265](https://github.com/hashgraph-online/hol-guard/commit/aaa2265e0f39eaf4f05a4f79e006c12fbd6a62a4))


### Performance Improvements

* **ci:** cache compatible pytest shard plans ([#9053](https://github.com/hashgraph-online/hol-guard/issues/9053)) ([bc4ea0f](https://github.com/hashgraph-online/hol-guard/commit/bc4ea0f33a640eb842de94f47f7dae890fafe2a3))
* **ci:** fast lane for CI contract changes ([81f2092](https://github.com/hashgraph-online/hol-guard/commit/81f2092e1c865f046430771adf42943bcd21dd3e))
* **ci:** fast-path root release documentation ([#9031](https://github.com/hashgraph-online/hol-guard/issues/9031)) ([e16f881](https://github.com/hashgraph-online/hol-guard/commit/e16f8817d82bfc718c7746a94225a0a47302b5b1))
* **ci:** narrow native archive invalidation ([#9027](https://github.com/hashgraph-online/hol-guard/issues/9027)) ([1788550](https://github.com/hashgraph-online/hol-guard/commit/1788550fa4446e254de3d2342a328d3c29eb5bc4))
* **ci:** reuse runtime test archives and skip data lanes ([0177a50](https://github.com/hashgraph-online/hol-guard/commit/0177a5005bd5b0b3be6642af5612411b20ace789))
* **ci:** run contract tests before skipping coverage ([294d47a](https://github.com/hashgraph-online/hol-guard/commit/294d47aba4200eac2b534d6d464e045651d98193))
* **ci:** run only changed contract tests ([354dfc1](https://github.com/hashgraph-online/hol-guard/commit/354dfc1f37117c061ac1c4153ab52c28b1d76a44))
* **ci:** skip platform jobs for CI contract tests ([#9081](https://github.com/hashgraph-online/hol-guard/issues/9081)) ([f104ce7](https://github.com/hashgraph-online/hol-guard/commit/f104ce7eff80aaffbb45ec5aebb38d04d78d39d4))
* **codex:** hash hook launch files with the CPU's SHA-256 instructions ([#9210](https://github.com/hashgraph-online/hol-guard/issues/9210)) ([5c7b67b](https://github.com/hashgraph-online/hol-guard/commit/5c7b67b6daee15acc9dc07e6e09b289a7d55fcf6))
* **runtime:** eliminate outbox refresh write storm, authority watcher busy-poll and SQLite pragma churn ([#9475](https://github.com/hashgraph-online/hol-guard/issues/9475)) ([0eba4a1](https://github.com/hashgraph-online/hol-guard/commit/0eba4a1b593d60f77e44e5b5945888cae4d17f82))
* **scanner:** keep per-match sample checks independent of line length ([#9237](https://github.com/hashgraph-online/hol-guard/issues/9237)) ([51ead90](https://github.com/hashgraph-online/hol-guard/commit/51ead902cc40817bac5355026acbfc0692f53c9e))
* **store:** add hot-path SQLite indexes, refresh planner stats, drop redundant indexes, and trim idle runtime polling ([#9487](https://github.com/hashgraph-online/hol-guard/issues/9487)) ([e0041ab](https://github.com/hashgraph-online/hol-guard/commit/e0041ab8df5fa59c1e8284189f5bdca1facd9bef))
* **store:** eliminate outbox overflow-page status/ack scans, add approval sort indexes, and skip no-op remote policy rewrites ([#9501](https://github.com/hashgraph-online/hol-guard/issues/9501)) ([c21b8f2](https://github.com/hashgraph-online/hol-guard/commit/c21b8f23f776fe105d22f057a340af9cb94795e0))


### Documentation

* **browser:** accept ADR 0020 for the companion extension ([#9021](https://github.com/hashgraph-online/hol-guard/issues/9021)) ([dfcda64](https://github.com/hashgraph-online/hol-guard/commit/dfcda64dde346bc901a25c916376f641fe4a7754))
* **browser:** accept the DevTools protocol relay ADR (BP-T002) ([#9018](https://github.com/hashgraph-online/hol-guard/issues/9018)) ([b445198](https://github.com/hashgraph-online/hol-guard/commit/b445198c05da69560c21fa249c4619a9e1136c2d))
* **browser:** propose the companion extension ADR (BP-T090) ([#9011](https://github.com/hashgraph-online/hol-guard/issues/9011)) ([0bf1415](https://github.com/hashgraph-online/hol-guard/commit/0bf1415d85b85295757820edaf0df29cb3234bcf))
* **browser:** record BP-T207 and BP-T203 evidence ([#9284](https://github.com/hashgraph-online/hol-guard/issues/9284)) ([cc279ef](https://github.com/hashgraph-online/hol-guard/commit/cc279ef28398d018e0cc08daead4670c715a541a))
* **browser:** record the first provider onboarding dry run ([#9316](https://github.com/hashgraph-online/hol-guard/issues/9316)) ([1bd1d37](https://github.com/hashgraph-online/hol-guard/commit/1bd1d379a5650fbe177e9c2f1a9864acbef362da))
* **browser:** record the fixed browser false-positive classes in the ledger ([#9319](https://github.com/hashgraph-online/hol-guard/issues/9319)) ([88b08a2](https://github.com/hashgraph-online/hol-guard/commit/88b08a28e8aa3b8f019ca3c0cd30a769c2eed415))
* **browser:** record the rollback switch check on a released alpha ([#9315](https://github.com/hashgraph-online/hol-guard/issues/9315)) ([26bd484](https://github.com/hashgraph-online/hol-guard/commit/26bd484f8bc684929c97cf4b51f61f937b088d1c))
* **browser:** tick the phase 1 items that already landed ([#8999](https://github.com/hashgraph-online/hol-guard/issues/8999)) ([5b9d4db](https://github.com/hashgraph-online/hol-guard/commit/5b9d4db02d15651ff07d300f3d05b5b1697b4ba1))
* **changelog:** record CI fast lanes ([#9036](https://github.com/hashgraph-online/hol-guard/issues/9036)) ([5f92c90](https://github.com/hashgraph-online/hol-guard/commit/5f92c902b6b6e8588aa5c1594016dc3bcb0fa5ce))
* **secrets:** record device envelope checkpoint ([#9180](https://github.com/hashgraph-online/hol-guard/issues/9180)) ([3f1a2c2](https://github.com/hashgraph-online/hol-guard/commit/3f1a2c2c1aef6741a04227d8c0551604668716b1))
* **secrets:** record verified remediation checkpoint ([#9096](https://github.com/hashgraph-online/hol-guard/issues/9096)) ([b96233a](https://github.com/hashgraph-online/hol-guard/commit/b96233a413cd0ad5f32b4ea96d10e38667d0f7fd))
* **secrets:** refresh remediation checkpoint ([#9292](https://github.com/hashgraph-online/hol-guard/issues/9292)) ([a6cdb33](https://github.com/hashgraph-online/hol-guard/commit/a6cdb330509f7a5383b7777016cc3cb877d02796))
* **security:** mark 3.x supported, 2.x end of life ([#9030](https://github.com/hashgraph-online/hol-guard/issues/9030)) ([2870105](https://github.com/hashgraph-online/hol-guard/commit/2870105b04dd4070d83b7644a536028b7f08a4eb))

## [3.61.0](https://github.com/hashgraph-online/hol-guard/compare/v3.60.0...v3.61.0) (2026-11-23)


### Features

* **cigar:** ask Codex for short replies when CIGAR is on ([#8092](https://github.com/hashgraph-online/hol-guard/issues/8092)) ([9fe5db0](https://github.com/hashgraph-online/hol-guard/commit/9fe5db03c5693e4c687a32b3ea656813aefec0b4))
* **cigar:** run CIGAR from the Guard runtime with no Python ([#8111](https://github.com/hashgraph-online/hol-guard/issues/8111)) ([600b94f](https://github.com/hashgraph-online/hol-guard/commit/600b94f21a6b55713d10a99a647847321102fbb4))
* **cigar:** run only the CIGAR engine built into Guard ([#8180](https://github.com/hashgraph-online/hol-guard/issues/8180)) ([8e9e3fa](https://github.com/hashgraph-online/hol-guard/commit/8e9e3fa36f13cdc80af4d1983a0781bc7f54a742))
* **extensions:** add birkin-mnemosyne MCP server ([#3441](https://github.com/hashgraph-online/hol-guard/issues/3441)) ([6d79bd1](https://github.com/hashgraph-online/hol-guard/commit/6d79bd13a851e16381bfb46cbc05a63dcbf52a94))
* **extensions:** add opt-in AgentBurp project protection ([603df4c](https://github.com/hashgraph-online/hol-guard/commit/603df4cb96e49bcde8aae9328ca858af67def384))
* **extensions:** add opt-in Mercado Pago MCP protection ([123333e](https://github.com/hashgraph-online/hol-guard/commit/123333e7299c6891a620d5b65e97eda7ae4e32d1))
* **extensions:** add opt-in Rozee job search protection ([85ca127](https://github.com/hashgraph-online/hol-guard/commit/85ca127e4bee0b68bcfe76e020bef852a4284692))
* **extensions:** add opt-in Server Guardian protection ([e58cf6b](https://github.com/hashgraph-online/hol-guard/commit/e58cf6b1d7f2562af8152d99c5013bed3983a039))
* **extensions:** add the KinetAios MCP server contribution ([50aac2f](https://github.com/hashgraph-online/hol-guard/commit/50aac2fe94d1e2f385fbf60dc0622e561e42e153))
* **extensions:** review FlashPilot firmware writes ([467aa31](https://github.com/hashgraph-online/hol-guard/commit/467aa318db5ce818c9423c5396862c74d500a426))
* **guard:** opt-in git rules for hook bypass and whole-tree staging ([#8008](https://github.com/hashgraph-online/hol-guard/issues/8008)) ([7cf54a2](https://github.com/hashgraph-online/hol-guard/commit/7cf54a21efd528568c4d98778cbea616c2e1c9f7))
* **mcp-servers:** add agentic-linkedin MCP contribution ([f0b7ce7](https://github.com/hashgraph-online/hol-guard/commit/f0b7ce7c8e2d71383c9e80b2a61aaff918807d1b))
* **mcp-servers:** add deadbolt MCP contribution and trust binding ([#8057](https://github.com/hashgraph-online/hol-guard/issues/8057)) ([7b37d8b](https://github.com/hashgraph-online/hol-guard/commit/7b37d8b896a0364ee076be6fc06aef1d38e5713c))
* **mcp-servers:** add hydrascope MCP contribution and trust binding ([#8055](https://github.com/hashgraph-online/hol-guard/issues/8055)) ([74af4bf](https://github.com/hashgraph-online/hol-guard/commit/74af4bf7c4692fb6645abb42160265d9a4583bd4))
* **mcp-servers:** add krusch-frontend-mcp contribution and trust binding ([#8053](https://github.com/hashgraph-online/hol-guard/issues/8053)) ([242b77e](https://github.com/hashgraph-online/hol-guard/commit/242b77ecd69c6e5a1bd292ff541ad562fcba3d27))
* **mcp-servers:** add krusch-fs MCP contribution and trust binding ([#8056](https://github.com/hashgraph-online/hol-guard/issues/8056)) ([d42e246](https://github.com/hashgraph-online/hol-guard/commit/d42e24636cd1956b1729f89f56165c7d28a05edb))
* **mcp-servers:** add krusch-grounded-harness contribution and trust binding ([#8054](https://github.com/hashgraph-online/hol-guard/issues/8054)) ([f1df994](https://github.com/hashgraph-online/hol-guard/commit/f1df9948470a1221f39e2b5eb2dbf926e4a3e7c9))
* **mcp-servers:** add krusch-skylight MCP contribution and trust binding ([#8058](https://github.com/hashgraph-online/hol-guard/issues/8058)) ([43a00c1](https://github.com/hashgraph-online/hol-guard/commit/43a00c14c22b6f6eccd69b7b9f3a086949b8f31b))
* **mcp-servers:** add krusch-stack MCP contribution and trust binding ([#8059](https://github.com/hashgraph-online/hol-guard/issues/8059)) ([162f619](https://github.com/hashgraph-online/hol-guard/commit/162f61928b502f531e78e1f86e911f7e3f1af4ca))
* **mcp-servers:** add LocalSites MCP contribution ([#8075](https://github.com/hashgraph-online/hol-guard/issues/8075)) ([86fbdcc](https://github.com/hashgraph-online/hol-guard/commit/86fbdcc2ad72b8bb83b5a18fd191c38bdee61d21))
* **mcp-servers:** add opt-in Apple Docs MCP protection ([f2fb96a](https://github.com/hashgraph-online/hol-guard/commit/f2fb96a5be31aa62d816bbeb026745d1bb783bf4))
* **mcp-servers:** add opt-in ForgeLoopBridge protection ([af36f6a](https://github.com/hashgraph-online/hol-guard/commit/af36f6a0454031173e55f1b1d943bca4297620da))
* **mcp-servers:** add opt-in Webcrawl MCP protection ([f4f370a](https://github.com/hashgraph-online/hol-guard/commit/f4f370a312c9ecc5a5b686a5dec0a620079731dc))
* **mcp:** add AIfa Memory hosted MCP server contribution (v1.9.8) ([#8324](https://github.com/hashgraph-online/hol-guard/issues/8324)) ([b50ca17](https://github.com/hashgraph-online/hol-guard/commit/b50ca17fc763b6764c9438ddaf06751755eefd86))
* **mcp:** add deed.page hosted MCP contribution ([7901670](https://github.com/hashgraph-online/hol-guard/commit/7901670262631729fa786e4c4349e9410d238cfe))
* **mcp:** add DocuSense MCP server contribution ([#7880](https://github.com/hashgraph-online/hol-guard/issues/7880)) ([368963c](https://github.com/hashgraph-online/hol-guard/commit/368963c2f8a9044160284f1a5a49c4a46d014df2))
* **mcp:** add extension listing for mcp.aifa-memory (v1.9.8) ([8b67d76](https://github.com/hashgraph-online/hol-guard/commit/8b67d760f40764cd6a91ab39f4e9d4f00cadd0d6))
* **mcp:** add Lienzo UI MCP server contribution ([#8131](https://github.com/hashgraph-online/hol-guard/issues/8131)) ([962b7d2](https://github.com/hashgraph-online/hol-guard/commit/962b7d25960524f45f1e37a61939f5f8cc7d85d0))
* **mcp:** add New Jazz City chain reads hosted MCP server contribution ([#7972](https://github.com/hashgraph-online/hol-guard/issues/7972)) ([b98ba95](https://github.com/hashgraph-online/hol-guard/commit/b98ba952d37ee9f392fd33ca2ef431991fda5d04))
* **mcp:** add opt-in Zambo hosted server policy ([#8162](https://github.com/hashgraph-online/hol-guard/issues/8162)) ([5e5b5c0](https://github.com/hashgraph-online/hol-guard/commit/5e5b5c034c599a3bd892c330901f244fff269675))


### Bug Fixes

* **approvals:** ask for the approval factor at an inline install prompt ([#8089](https://github.com/hashgraph-online/hol-guard/issues/8089)) ([4b37143](https://github.com/hashgraph-online/hol-guard/commit/4b37143b019723dab8b8726581dd6a79f584430a))
* **approvals:** keep request links signed in and offer local sign-in when a tab cannot decide ([#8157](https://github.com/hashgraph-online/hol-guard/issues/8157)) ([149fcb4](https://github.com/hashgraph-online/hol-guard/commit/149fcb44b8f04e6fff7fe8b33392a7ae8b87ea99))
* **cigar:** let the dashboard read the Usage tab with its session ([#8099](https://github.com/hashgraph-online/hol-guard/issues/8099)) ([6608828](https://github.com/hashgraph-online/hol-guard/commit/660882878470919d619aa9593fdc4a1c845c213c))
* **ci:** rebuild the native evaluators when the package version changes ([#8274](https://github.com/hashgraph-online/hol-guard/issues/8274)) ([b3f8438](https://github.com/hashgraph-online/hol-guard/commit/b3f8438145787f352297916269f8e7a3501bf1c9))
* **cloud-policy:** stop the production-deploy rule from holding plain reads ([#8039](https://github.com/hashgraph-online/hol-guard/issues/8039)) ([8511e4d](https://github.com/hashgraph-online/hol-guard/commit/8511e4dd9bf4c8b59b4d3134809805cb5e42a567))
* **codex:** accept a Codex hook state entry that only switches a hook off ([#8262](https://github.com/hashgraph-online/hol-guard/issues/8262)) ([b548973](https://github.com/hashgraph-online/hol-guard/commit/b548973158e076bed4f9925faa3b8ff5af3f4240))
* **codex:** keep approved, contained and Guard-guide Codex calls from being held again ([#8046](https://github.com/hashgraph-online/hol-guard/issues/8046)) ([6a1e588](https://github.com/hashgraph-online/hol-guard/commit/6a1e588c4bcc77b2f028600fb53c38b95afb4881))
* **command:** review awk fields and loop values instead of blocking them ([#7976](https://github.com/hashgraph-online/hol-guard/issues/7976)) ([e1b05a1](https://github.com/hashgraph-online/hol-guard/commit/e1b05a1f314fa2bf1ee19bddb333ad54d44e8825))
* **commands:** bound a runner's output with a countless head or tail ([#8234](https://github.com/hashgraph-online/hol-guard/issues/8234)) ([00190e3](https://github.com/hashgraph-online/hol-guard/commit/00190e3af60a169024e7b2567b7b5592fd1ad98a))
* **commands:** contain a runner closed with a line that says how it went ([#8237](https://github.com/hashgraph-online/hol-guard/issues/8237)) ([e6dba4d](https://github.com/hashgraph-online/hol-guard/commit/e6dba4da104078522df4263fbcaa0a5471b6e666))
* **commands:** cover the listing beside a worktree add under a git allow ([#8219](https://github.com/hashgraph-online/hol-guard/issues/8219)) ([4a0ebb7](https://github.com/hashgraph-online/hol-guard/commit/4a0ebb7f9e5da8f6fd612c7fda12c28715a3830a))
* **contained:** let the sink apply every stdin-only output filter ([#8362](https://github.com/hashgraph-online/hol-guard/issues/8362)) ([60a6089](https://github.com/hashgraph-online/hol-guard/commit/60a608940a7bd804a2017e5b2df638fa53f72639))
* **contained:** read a run's own status through ${PIPESTATUS[0]} ([#8358](https://github.com/hashgraph-online/hol-guard/issues/8358)) ([2981cb5](https://github.com/hashgraph-online/hol-guard/commit/2981cb5a19add7439559e60a6a6539031085c630))
* **dashboard:** confirm the update channel change when Enter is pressed ([#8264](https://github.com/hashgraph-online/hol-guard/issues/8264)) ([12dc735](https://github.com/hashgraph-online/hol-guard/commit/12dc735c693ee8c6d31c11c7482710cfd2742b3c))
* **dashboard:** offer cleanup for leftover harness files ([#7996](https://github.com/hashgraph-online/hol-guard/issues/7996)) ([aaea9d2](https://github.com/hashgraph-online/hol-guard/commit/aaea9d22a84c640801aac9965bc5f2688bb92fc5))
* **dashboard:** show why CIGAR refused to add a project ([#8380](https://github.com/hashgraph-online/hol-guard/issues/8380)) ([3882592](https://github.com/hashgraph-online/hol-guard/commit/388259278d08732b4911a523ada0c3549d30f7bd))
* **dashboard:** turn protection on from the Watch banner without leaving the page ([#8087](https://github.com/hashgraph-online/hol-guard/issues/8087)) ([71a027f](https://github.com/hashgraph-online/hol-guard/commit/71a027ff8daa78e3fc104cc9495097d5293bc3c5))
* **extensions:** list Mori under Apache-2.0 ([f0b56d8](https://github.com/hashgraph-online/hol-guard/commit/f0b56d8680db8d05e41c61d39a28f6d51d719c47))
* **gauntlet:** install the runner the wc -l Vitest case runs ([#8386](https://github.com/hashgraph-online/hol-guard/issues/8386)) ([7b82a10](https://github.com/hashgraph-online/hol-guard/commit/7b82a10e0394aecc00166748d687db1045b2c99f))
* **guard:** admit a subagent brief and a task list under every harness envelope ([#8305](https://github.com/hashgraph-online/hol-guard/issues/8305)) ([06eb9bf](https://github.com/hashgraph-online/hol-guard/commit/06eb9bfb3ad7027ea478e56329610947ce84d3a7))
* **guard:** allow a worktree setup that starts by entering the repository ([#8177](https://github.com/hashgraph-online/hol-guard/issues/8177)) ([df7a490](https://github.com/hashgraph-online/hol-guard/commit/df7a49018529424db3249bd5d8e559ddc0d0f9c1))
* **guard:** allow an Oh My Pi goal call to keep the session's own objective ([#8113](https://github.com/hashgraph-online/hol-guard/issues/8113)) ([101cac9](https://github.com/hashgraph-online/hol-guard/commit/101cac9959714256327f7f5456fa449ac7873595))
* **guard:** allow checking for a missing build folder by its full path ([#8065](https://github.com/hashgraph-online/hol-guard/issues/8065)) ([28b230e](https://github.com/hashgraph-online/hol-guard/commit/28b230e587e7a3af33e838cab9540c8325e5840f))
* **guard:** allow find to filter by a written date ([#8067](https://github.com/hashgraph-online/hol-guard/issues/8067)) ([55e1fb5](https://github.com/hashgraph-online/hol-guard/commit/55e1fb501e87cdc59b0a2fce73be6d340f6abf7e))
* **guard:** allow listing a route folder by its full path ([#8064](https://github.com/hashgraph-online/hol-guard/issues/8064)) ([ee6e5f6](https://github.com/hashgraph-online/hol-guard/commit/ee6e5f66787d8e84df0c7139028a029d61c4161b))
* **guard:** allow reading one GitHub variable by name ([#8066](https://github.com/hashgraph-online/hol-guard/issues/8066)) ([2976531](https://github.com/hashgraph-online/hol-guard/commit/29765313efc53375238f8f6fafacfc135d345957))
* **guard:** Always allow on a changed script's review allows the new version ([#8161](https://github.com/hashgraph-online/hol-guard/issues/8161)) ([70f0495](https://github.com/hashgraph-online/hol-guard/commit/70f04958eb7a012088126ee386e1fab72755dda4))
* **guard:** apply the stage-by-name git rule to git stage ([#8115](https://github.com/hashgraph-online/hol-guard/issues/8115)) ([4d0ae17](https://github.com/hashgraph-online/hol-guard/commit/4d0ae17540d112b7217357e3d20c03ea4c3553e4))
* **guard:** block Oh My Pi edits whose first header cannot be read ([#8106](https://github.com/hashgraph-online/hol-guard/issues/8106)) ([86da1d5](https://github.com/hashgraph-online/hol-guard/commit/86da1d512ea96fd4e7ba35e34200dbd1526e9a9a))
* **guard:** carry a package install's Always allow to linked worktrees ([#8081](https://github.com/hashgraph-online/hol-guard/issues/8081)) ([3cfdbf0](https://github.com/hashgraph-online/hol-guard/commit/3cfdbf0fb6bc9a29bfac9ac83cf15c736186cc53))
* **guard:** check for a file beside the project without asking first ([#8117](https://github.com/hashgraph-online/hol-guard/issues/8117)) ([94d4f35](https://github.com/hashgraph-online/hol-guard/commit/94d4f35840abd4482251281b4c3a3a7904f5692f))
* **guard:** glob through a Next.js dynamic route or route-group directory ([#8141](https://github.com/hashgraph-online/hol-guard/issues/8141)) ([182cb56](https://github.com/hashgraph-online/hol-guard/commit/182cb565779ae65b43914aab17ea79562fed77f8))
* **guard:** keep a filtered search from withdrawing the user's Git Allow ([#8097](https://github.com/hashgraph-online/hol-guard/issues/8097)) ([c05ac91](https://github.com/hashgraph-online/hol-guard/commit/c05ac91aa4f7d27a72134500bd43dad24df7c1bf))
* **guard:** keep a Git Allow when the command discards its output ([#8100](https://github.com/hashgraph-online/hol-guard/issues/8100)) ([917054c](https://github.com/hashgraph-online/hol-guard/commit/917054cc755a757f781cf389235f3a1eae362b7e))
* **guard:** keep a test runner's stand-in credentials readable in tool output ([#8093](https://github.com/hashgraph-online/hol-guard/issues/8093)) ([a8cf979](https://github.com/hashgraph-online/hol-guard/commit/a8cf9798e4e046fa5297812b8a3d713da072fbb6))
* **guard:** keep an allow for the steps a doubtful cd cannot change ([#8098](https://github.com/hashgraph-online/hol-guard/issues/8098)) ([cf0c1d3](https://github.com/hashgraph-online/hol-guard/commit/cf0c1d37a6b371f0dd08d97eae844089e16b433c))
* **guard:** keep own inspection from bypassing independent review floors ([#7909](https://github.com/hashgraph-online/hol-guard/issues/7909)) ([1e7c4fb](https://github.com/hashgraph-online/hol-guard/commit/1e7c4fb62830767ad3309123abecf928a47ef08d))
* **guard:** keep reading a command whose quotes hold a hash after an operator ([#8112](https://github.com/hashgraph-online/hol-guard/issues/8112)) ([137e5f8](https://github.com/hashgraph-online/hol-guard/commit/137e5f83780b84473cf9cdf9143a1959ac8a6b1b))
* **guard:** keep the review where the workspace sandbox cannot answer or protect ([#8391](https://github.com/hashgraph-online/hol-guard/issues/8391)) ([9647f63](https://github.com/hashgraph-online/hol-guard/commit/9647f6327258ed27f83040976aa6fe068238da37))
* **guard:** let a recursive search prove a screenshot of ordinary size ([#8105](https://github.com/hashgraph-online/hol-guard/issues/8105)) ([94633f7](https://github.com/hashgraph-online/hol-guard/commit/94633f7258b921cd7edb912a3144f6a7d70a7dcd))
* **guard:** let a recursive search walk a committed hidden folder of documents ([#8071](https://github.com/hashgraph-online/hol-guard/issues/8071)) ([8e03859](https://github.com/hashgraph-online/hol-guard/commit/8e03859b228a80c42badda6f6cdc7ad883df6527))
* **guard:** let an agent prune stale worktree records from the worktree it just finished ([#8104](https://github.com/hashgraph-online/hol-guard/issues/8104)) ([02ace1f](https://github.com/hashgraph-online/hol-guard/commit/02ace1f4ed0c831ea7e31c7561b77dc491fed6a6))
* **guard:** let find list file times in a sibling repository ([#8070](https://github.com/hashgraph-online/hol-guard/issues/8070)) ([ab7f000](https://github.com/hashgraph-online/hol-guard/commit/ab7f000da2bf8d084adad7b08e52d6ca3fb5af4e))
* **guard:** narrow a search with a path glob that names the directory it searches ([#8132](https://github.com/hashgraph-online/hol-guard/issues/8132)) ([0968d53](https://github.com/hashgraph-online/hol-guard/commit/0968d534941bc93ae0cbb8a6abd9bb82507969e7))
* **guard:** preserve secret floor for option-shaped Git pathspecs after -- ([#8101](https://github.com/hashgraph-online/hol-guard/issues/8101)) ([6e8fb34](https://github.com/hashgraph-online/hol-guard/commit/6e8fb343d9cbd3ac7820b0a0cfb4b26edb401b6e))
* **guard:** prove a single read-only sqlite3 query ([#8325](https://github.com/hashgraph-online/hol-guard/issues/8325)) ([b1e20a7](https://github.com/hashgraph-online/hol-guard/commit/b1e20a7775679196ed099389326545dbc7325b16))
* **guard:** prove a tail that follows the file it may read ([#8318](https://github.com/hashgraph-online/hol-guard/issues/8318)) ([33cc745](https://github.com/hashgraph-online/hol-guard/commit/33cc7458c905e64b7f9c2d607f72a7106a30174f))
* **guard:** prove the host status readers read-only ([#8330](https://github.com/hashgraph-online/hol-guard/issues/8330)) ([eaf84a1](https://github.com/hashgraph-online/hol-guard/commit/eaf84a15f57efe27e7898abea6803c2e4d79802f))
* **guard:** prove the host, account and terminal facts read-only ([#8327](https://github.com/hashgraph-online/hol-guard/issues/8327)) ([80216a1](https://github.com/hashgraph-online/hol-guard/commit/80216a18768034a89048185361ef74439d20ecb6))
* **guard:** prove the MySQL liveness check read-only ([#8343](https://github.com/hashgraph-online/hol-guard/issues/8343)) ([d2fd946](https://github.com/hashgraph-online/hol-guard/commit/d2fd9464cc5fc740a82c4654879376f3a489678a))
* **guard:** prove the network status readers read-only ([#8331](https://github.com/hashgraph-online/hol-guard/issues/8331)) ([1693a20](https://github.com/hashgraph-online/hol-guard/commit/1693a201484a3ebd14e1a0455e8e28f494387417))
* **guard:** prove the reachability probes read-only ([#8341](https://github.com/hashgraph-online/hol-guard/issues/8341)) ([fbdc665](https://github.com/hashgraph-online/hol-guard/commit/fbdc66561b86cbd0a09190795f17a4e42277d98c))
* **guard:** prove type and command -V as read-only name lookups ([#8273](https://github.com/hashgraph-online/hol-guard/issues/8273)) ([fdd5176](https://github.com/hashgraph-online/hol-guard/commit/fdd51769971fa3e7a2cbd4837ef3ec0b8ab1bad3))
* **guard:** prove zsh's whence as a read-only path lookup ([#8149](https://github.com/hashgraph-online/hol-guard/issues/8149)) ([f20300e](https://github.com/hashgraph-online/hol-guard/commit/f20300e671e631b1e285fdac0014accf34d81a83))
* **guard:** read a linked worktree's gitdir pointer without a review ([#8196](https://github.com/hashgraph-online/hol-guard/issues/8196)) ([ae0de6f](https://github.com/hashgraph-online/hol-guard/commit/ae0de6f0484c118eab6e57e8d4e781980e7ea4b4))
* **guard:** read a workspace path setting before an ordinary command ([#8299](https://github.com/hashgraph-online/hol-guard/issues/8299)) ([6a6da69](https://github.com/hashgraph-online/hol-guard/commit/6a6da69ad604c8724dc943a7c701346e50402c0e))
* **guard:** read an input redirect on a later command as that command's read ([#8069](https://github.com/hashgraph-online/hol-guard/issues/8069)) ([18bbee8](https://github.com/hashgraph-online/hol-guard/commit/18bbee810f468c4843d3f3dbd8a6fe318817af62))
* **guard:** read an Oh My Pi commit whose body is passed as a string ([#8014](https://github.com/hashgraph-online/hol-guard/issues/8014)) ([173af6f](https://github.com/hashgraph-online/hol-guard/commit/173af6f41cb91575ee3eb71c26055c15cbb1f3dc))
* **guard:** read below a directory whose name holds parentheses ([#8121](https://github.com/hashgraph-online/hol-guard/issues/8121)) ([79673fb](https://github.com/hashgraph-online/hol-guard/commit/79673fb90230c52ade259d107f86df10a35c1a30))
* **guard:** read code in a heredoc commit message as message text ([#8026](https://github.com/hashgraph-online/hol-guard/issues/8026)) ([cb78985](https://github.com/hashgraph-online/hol-guard/commit/cb78985e11269ad236270d329f8c8220d8939e20))
* **guard:** read decorated Oh My Pi hashline headers the way Oh My Pi does ([#8074](https://github.com/hashgraph-online/hol-guard/issues/8074)) ([f32772e](https://github.com/hashgraph-online/hol-guard/commit/f32772e0dbd6a1352e50b20080e1a44d715d534d))
* **guard:** read design token documents without asking first ([#8137](https://github.com/hashgraph-online/hol-guard/issues/8137)) ([856812b](https://github.com/hashgraph-online/hol-guard/commit/856812b2e2314b40a1ec0b864b77696d72d674a9))
* **guard:** read find walks that pick files from a choice of names ([#8050](https://github.com/hashgraph-online/hol-guard/issues/8050)) ([70bbf64](https://github.com/hashgraph-online/hol-guard/commit/70bbf641b2304b220e663b509fc4e23e57195838))
* **guard:** read the macOS preference store past review ([#8347](https://github.com/hashgraph-online/hol-guard/issues/8347)) ([d76040f](https://github.com/hashgraph-online/hol-guard/commit/d76040fe9432d249aae6587c045e56eed24effec))
* **guard:** read the version banner of the build, archive and media tools ([#8329](https://github.com/hashgraph-online/hol-guard/issues/8329)) ([18486fa](https://github.com/hashgraph-online/hol-guard/commit/18486faa3a6c64413e73415de514a783570d59b6))
* **guard:** record only the tool-result withholding Claude Code and Codex perform ([#8035](https://github.com/hashgraph-online/hol-guard/issues/8035)) ([24b1e49](https://github.com/hashgraph-online/hol-guard/commit/24b1e49055f579da9db64d82faebc68ae3e75dbd))
* **guard:** require review for definition-printing shell lookups ([#8297](https://github.com/hashgraph-online/hol-guard/issues/8297)) ([d0135d1](https://github.com/hashgraph-online/hol-guard/commit/d0135d1098d2305f51bdc1a4a1154c4361cb0b01))
* **guard:** review a commit draft that shows a secret file's hunks ([#7974](https://github.com/hashgraph-online/hol-guard/issues/7974)) ([32a1f74](https://github.com/hashgraph-online/hol-guard/commit/32a1f747f24bb4f6e2adadd402cd33cedc13d7f3))
* **guard:** review heredoc Python after a quoted word or a cd into the workspace instead of blocking it ([#8036](https://github.com/hashgraph-online/hol-guard/issues/8036)) ([c4338ff](https://github.com/hashgraph-online/hol-guard/commit/c4338ffbbbe2b77d5946b0db2e6dbfaaf75e9f64))
* **guard:** review zsh which/whence definition-printing lookups ([#8323](https://github.com/hashgraph-online/hol-guard/issues/8323)) ([79e3c9b](https://github.com/hashgraph-online/hol-guard/commit/79e3c9b900f91dd8290e712bac8c41a3b7492037))
* **guard:** run heredoc Python with accented text in strings or comments in the sandbox ([#8048](https://github.com/hashgraph-online/hol-guard/issues/8048)) ([5dd6ad9](https://github.com/hashgraph-online/hol-guard/commit/5dd6ad9bb0d267528b0c23f4fd5a6fe86dfc4e06))
* **guard:** safely allow bounded OMP browser development preludes ([#8012](https://github.com/hashgraph-online/hol-guard/issues/8012)) ([51cc21b](https://github.com/hashgraph-online/hol-guard/commit/51cc21b416a7464d32e2ca1d2f78e5b95d2654f7))
* **guard:** screen a long script for a whole-tree stage spelled as a pathspec ([#8128](https://github.com/hashgraph-online/hol-guard/issues/8128)) ([2e3f870](https://github.com/hashgraph-online/hol-guard/commit/2e3f870ee961f28cbd34290bdfd48c383857744f))
* **guard:** screen bracketed search paths as the literal entry they may name ([#8068](https://github.com/hashgraph-online/hol-guard/issues/8068)) ([9351e92](https://github.com/hashgraph-online/hol-guard/commit/9351e922663b93881cf3b61da5e2eedd20053f98))
* **guard:** scrub commands in receipt and approval events queued for Guard Cloud ([#8040](https://github.com/hashgraph-online/hol-guard/issues/8040)) ([1bf6b07](https://github.com/hashgraph-online/hol-guard/commit/1bf6b07f37b150adf561da2620b9dd0750244ee1))
* **guard:** search with a glob filter where an ignore rule re-includes a hidden file ([#8127](https://github.com/hashgraph-online/hol-guard/issues/8127)) ([b3a9645](https://github.com/hashgraph-online/hol-guard/commit/b3a9645041ce06025186bcbd97e9f5bbe198d7a7))
* **guard:** stop a project's abandoned lockfile from reviewing its own test runner ([#8164](https://github.com/hashgraph-online/hol-guard/issues/8164)) ([0935e59](https://github.com/hashgraph-online/hol-guard/commit/0935e59b20f59b303428c5afb637999735480aad))
* **guard:** stop Oh My Pi edits whose header names a missing file ([#8018](https://github.com/hashgraph-online/hol-guard/issues/8018)) ([e1d3a0c](https://github.com/hashgraph-online/hol-guard/commit/e1d3a0c1e9d4bf560a36d7aa000852bbf39c5702))
* **guard:** stop reading Oh My Pi's goal token budget as a credential ([#8133](https://github.com/hashgraph-online/hol-guard/issues/8133)) ([9c7f0fb](https://github.com/hashgraph-online/hol-guard/commit/9c7f0fb3dd9397eb45eb62476eaf82384038c207))
* **guard:** stop reviewing writes that name a metric with a time window ([#8195](https://github.com/hashgraph-online/hol-guard/issues/8195)) ([a2584cd](https://github.com/hashgraph-online/hol-guard/commit/a2584cdfa5051380d63cbbb2db026465fae0d252))
* **guard:** tell agents to keep an Oh My Pi commit draft in one eval cell ([#8037](https://github.com/hashgraph-online/hol-guard/issues/8037)) ([495d484](https://github.com/hashgraph-online/hol-guard/commit/495d484aab75c7cfe5119e9bde373b93f1696f58))
* **guard:** treat `git stage` as the synonym of `git add` it is ([#8102](https://github.com/hashgraph-online/hol-guard/issues/8102)) ([8a749d5](https://github.com/hashgraph-online/hol-guard/commit/8a749d51d62ce34d9daa5f76d08fa3331958d875))
* **guard:** verify shell HOME before allowing tilde bin listings ([#7801](https://github.com/hashgraph-online/hol-guard/issues/7801)) ([819e349](https://github.com/hashgraph-online/hol-guard/commit/819e3495a4a58dacc1c4f7126cf6961614141017))
* **hooks:** label read-only search and listing tools as file reads ([#8214](https://github.com/hashgraph-online/hol-guard/issues/8214)) ([6f15296](https://github.com/hashgraph-online/hol-guard/commit/6f15296eaf7f92a73bfb80e644ce26620951836b))
* **hooks:** recover deferred MCP approval notices in Rust ([9a25002](https://github.com/hashgraph-online/hol-guard/commit/9a25002b3a02ce46930793bd191f24e896a4e315))
* **hooks:** review a linked worktree's gitdir pointer after the read ([#8381](https://github.com/hashgraph-online/hol-guard/issues/8381)) ([f590c7d](https://github.com/hashgraph-online/hol-guard/commit/f590c7d61400ff6553cf0bcc03a72e9694f69048))
* **hooks:** wait for a republishing lane before withholding Pi output ([#8356](https://github.com/hashgraph-online/hol-guard/issues/8356)) ([59b8c28](https://github.com/hashgraph-online/hol-guard/commit/59b8c2847366822a762926536574a8462b671828))
* **muse:** show prompt notices, and replay every Claude Code tool on the installed build ([#8025](https://github.com/hashgraph-online/hol-guard/issues/8025)) ([ea66da9](https://github.com/hashgraph-online/hol-guard/commit/ea66da9d52fbcc18c26277f114d24b0beb5ca428))
* **parser:** read a shell list that runs across lines ([#8359](https://github.com/hashgraph-online/hol-guard/issues/8359)) ([b66e944](https://github.com/hashgraph-online/hol-guard/commit/b66e944bb3d74346e7760b5e61a691b6e9560507))
* **runtime:** answer plain store reads an older shared resident does not know ([#8320](https://github.com/hashgraph-online/hol-guard/issues/8320)) ([29de149](https://github.com/hashgraph-online/hol-guard/commit/29de1495a37d1736169716abfa12b35ce943eeed))
* **runtime:** answer store reads an older shared resident does not know ([#8292](https://github.com/hashgraph-online/hol-guard/issues/8292)) ([a26657c](https://github.com/hashgraph-online/hol-guard/commit/a26657cb31c576aa49a53ea1f8985e1b9f1139aa))
* **supply-chain:** let Guard's own wheel install into a separate Guard-free environment follow package settings ([#8310](https://github.com/hashgraph-online/hol-guard/issues/8310)) ([2605a4b](https://github.com/hashgraph-online/hol-guard/commit/2605a4b9275ac9e0fdcbf992c6b731fd2f957fdc))
* **update:** keep a uv-installed native wheel updatable after its staged file is removed ([#8268](https://github.com/hashgraph-online/hol-guard/issues/8268)) ([9e38884](https://github.com/hashgraph-online/hol-guard/commit/9e388848cbfb02c82556f179fee7087814d49161))
* **update:** keep Guard updates working when recovery, reinstall or the runtime fail ([#8253](https://github.com/hashgraph-online/hol-guard/issues/8253)) ([1487257](https://github.com/hashgraph-online/hol-guard/commit/14872571779f979526531c07334ec9330a8bdb8f))
* **update:** keep the app update hand-off working when GitHub rate-limits alpha checks ([#8152](https://github.com/hashgraph-online/hol-guard/issues/8152)) ([8c51fea](https://github.com/hashgraph-online/hol-guard/commit/8c51fea685daa242d04b171789255c9e9f82ec8b))
* **update:** let a pre-3.60 CLI print the result of its own update ([#8332](https://github.com/hashgraph-online/hol-guard/issues/8332)) ([78b167e](https://github.com/hashgraph-online/hol-guard/commit/78b167e70f2e1532cda06fe8e650849e12720162))
* **update:** offer a just-published alpha that PyPI's cached index still hides ([#8278](https://github.com/hashgraph-online/hol-guard/issues/8278)) ([66c7e2d](https://github.com/hashgraph-online/hol-guard/commit/66c7e2d6932abbca4839808d7f1be7247223fe40))
* **update:** print the update result after the installer replaces the package ([#8304](https://github.com/hashgraph-online/hol-guard/issues/8304)) ([404d018](https://github.com/hashgraph-online/hol-guard/commit/404d018acac131170b751e16e9d2a8d7e45baf19))
* **update:** restart a daemon left on an older version when Guard is already current ([#8260](https://github.com/hashgraph-online/hol-guard/issues/8260)) ([ca233d5](https://github.com/hashgraph-online/hol-guard/commit/ca233d5410235a2a8df646e5c99f5994a0cf2569))
* **update:** update a uv install that lives in a custom tool directory ([#8271](https://github.com/hashgraph-online/hol-guard/issues/8271)) ([e118d4a](https://github.com/hashgraph-online/hol-guard/commit/e118d4a0551c94aae52dc1118d5b42bc33599e1e))


### Performance Improvements

* **ci:** enable main release cache writes ([#8352](https://github.com/hashgraph-online/hol-guard/issues/8352)) ([1442040](https://github.com/hashgraph-online/hol-guard/commit/144204052c64c6cead6de895d9c064c6f2c1db78))
* **ci:** let release cache warmers finish ([#8344](https://github.com/hashgraph-online/hol-guard/issues/8344)) ([a036393](https://github.com/hashgraph-online/hol-guard/commit/a03639305ba5690e6adb802f58246896f1a0bf86))
* **ci:** remove duplicate pull request wheel build ([#8004](https://github.com/hashgraph-online/hol-guard/issues/8004)) ([2c86ed2](https://github.com/hashgraph-online/hol-guard/commit/2c86ed25cdfea5e8171aba817c4ca419a4bf6011))
* **daemon:** open the Windows resident stream beside admission ([#8166](https://github.com/hashgraph-online/hol-guard/issues/8166)) ([6507fee](https://github.com/hashgraph-online/hol-guard/commit/6507feee5f4b27573547c7e5f31f8716077940eb))
* **daemon:** resolve the runtime status beside the worker host's imports ([#8143](https://github.com/hashgraph-online/hol-guard/issues/8143)) ([f74e63e](https://github.com/hashgraph-online/hol-guard/commit/f74e63e544b1557917d7bbb9ba45fa7c9506fd7d))
* **daemon:** resolve the runtime status early in library children and warm the first publication's compiles ([#8154](https://github.com/hashgraph-online/hol-guard/issues/8154)) ([afcf0a2](https://github.com/hashgraph-online/hol-guard/commit/afcf0a25a73ed2b0e165b58a128b67ce34170518))
* **daemon:** shorten a fresh Guard home's first daemon start ([#8129](https://github.com/hashgraph-online/hol-guard/issues/8129)) ([670410a](https://github.com/hashgraph-online/hol-guard/commit/670410af2b3ed4b5a1d9db82a629cb159735b9c5))
* **guard:** keep the verified runtime copy for later processes ([#8013](https://github.com/hashgraph-online/hol-guard/issues/8013)) ([4f1a8ba](https://github.com/hashgraph-online/hol-guard/commit/4f1a8bab8652f030a06e73bd4b997da0d1fdc75a))
* **publish:** lower alpha native workspace optimization ([#8125](https://github.com/hashgraph-online/hol-guard/issues/8125)) ([070e1d4](https://github.com/hashgraph-online/hol-guard/commit/070e1d45d639106c21a782d7c92ea5d5a76168d1))


### Documentation

* **benchmarks:** add CIGAR results for 3.60.0a121 and two hold fixes ([#8061](https://github.com/hashgraph-online/hol-guard/issues/8061)) ([3fb92ae](https://github.com/hashgraph-online/hol-guard/commit/3fb92aedc9bedd4a96113913c1d231dfcb6bb79d))
* **cigar:** add 3.61 preview benchmark results ([#8086](https://github.com/hashgraph-online/hol-guard/issues/8086)) ([1485957](https://github.com/hashgraph-online/hol-guard/commit/148595799c26a68c76752ffa7ccddf29a9168fec))
* **cursor:** record the CLI's hook events and review built-in terminal coverage ([#8044](https://github.com/hashgraph-online/hol-guard/issues/8044)) ([80ac3c4](https://github.com/hashgraph-online/hol-guard/commit/80ac3c43d04940fcb11e3baad8a387978e9be0d8))
* **guard:** say which Claude Code session modes load Guard's hooks ([#8038](https://github.com/hashgraph-online/hol-guard/issues/8038)) ([d3a28ab](https://github.com/hashgraph-online/hol-guard/commit/d3a28aba8643c01e60f3039f1e45da93a6961987))
* **readme:** add the Reviewed by Enclave badge ([b4f38b1](https://github.com/hashgraph-online/hol-guard/commit/b4f38b128a7e50645457c1114933b8b8334889e4))
* **readme:** list Seltz as a gold sponsor ([555883b](https://github.com/hashgraph-online/hol-guard/commit/555883b5b3a3f5c00333e85a8ee5cf0dca2373cb))
* **readme:** remove the CI and Publish badges ([525e90a](https://github.com/hashgraph-online/hol-guard/commit/525e90aa623af2911ed5d640b47ad5fe2e23d502))
* **readme:** tidy the badge row ([2579136](https://github.com/hashgraph-online/hol-guard/commit/25791368d7495e47a35f0008833e35d5b6cfd6c8))
* **smithguard:** update schema 2.5 verifier links ([2e1042b](https://github.com/hashgraph-online/hol-guard/commit/2e1042b87354ade1cedc2d7dece9b40beed7a9ef))

## [3.60.0](https://github.com/hashgraph-online/hol-guard/compare/v3.59.0...v3.60.0) (2026-11-19)


### Features

* add dev-mcp server contribution ([#7266](https://github.com/hashgraph-online/hol-guard/issues/7266)) ([0f1a84a](https://github.com/hashgraph-online/hol-guard/commit/0f1a84ae7ee22cef77ef8af1baccfb9f4ed0d54d))
* add Heavens command source ([#5266](https://github.com/hashgraph-online/hol-guard/issues/5266)) ([cdf6ffe](https://github.com/hashgraph-online/hol-guard/commit/cdf6ffe16a2b2a2fe377c3e379285669bf13ddc9))
* add Swarm Alpha workspace with CIGAR context handoff ([#7750](https://github.com/hashgraph-online/hol-guard/issues/7750)) ([1fa6518](https://github.com/hashgraph-online/hol-guard/commit/1fa65188e197a412d1e595d912f551d111cb2019))
* **approval-gate:** bring Yanez Pulse into main ([#7918](https://github.com/hashgraph-online/hol-guard/issues/7918)) ([851ada4](https://github.com/hashgraph-online/hol-guard/commit/851ada408e409eb075345d788b30cea8b798d4bd))
* **bench:** report the dollar cost of Guard holds ([#7859](https://github.com/hashgraph-online/hol-guard/issues/7859)) ([7041da7](https://github.com/hashgraph-online/hol-guard/commit/7041da721c02ef8628e41930a405fa8ef1243580))
* **cigar:** estimate the tokens CIGAR saved each week ([#7753](https://github.com/hashgraph-online/hol-guard/issues/7753)) ([7baa135](https://github.com/hashgraph-online/hol-guard/commit/7baa135fd987764d57450f203b96f98003e2edc3))
* **cigar:** give project chores a note of the project's own commands ([#7899](https://github.com/hashgraph-online/hol-guard/issues/7899)) ([eac6211](https://github.com/hashgraph-online/hol-guard/commit/eac621171a48ebf3f7dd19aae85c442731b54b2f))
* **cigar:** lead a note on a breaking commit with fixing from the code shown ([#7513](https://github.com/hashgraph-online/hol-guard/issues/7513)) ([274261c](https://github.com/hashgraph-online/hol-guard/commit/274261c0ef28b3d33c36e06a77599c4d02e68685))
* **cigar:** name the run of just the doctest a docstring prompt adds ([#7514](https://github.com/hashgraph-online/hol-guard/issues/7514)) ([8e1a7ae](https://github.com/hashgraph-online/hol-guard/commit/8e1a7aef9cba0dd09630afc16d4accb5d62f7b05))
* **cigar:** open a complete rename note with the one command making it ([#7509](https://github.com/hashgraph-online/hol-guard/issues/7509)) ([23093ce](https://github.com/hashgraph-online/hol-guard/commit/23093ce0c3b3898c46664dd9963c3d224d7727cc))
* **cigar:** show the code of short definitions beside a stub ([#7459](https://github.com/hashgraph-online/hol-guard/issues/7459)) ([e8f73da](https://github.com/hashgraph-online/hol-guard/commit/e8f73da4029ca2cd05b5fcc8bb8460fb57517fbd))
* **cigar:** tell a session review its change note is complete ([#7511](https://github.com/hashgraph-online/hol-guard/issues/7511)) ([9ca5c1c](https://github.com/hashgraph-online/hol-guard/commit/9ca5c1c3ea64fb946ae14741e2a8ebcacb642c18))
* **daemon-edge:** answer settings, inventory, events, evidence export and Cloud exception routes natively ([#7465](https://github.com/hashgraph-online/hol-guard/issues/7465)) ([95619a3](https://github.com/hashgraph-online/hol-guard/commit/95619a38dcf200106d1377779b038f563398ac55))
* **daemon-edge:** serve event streams and more daemon routes natively, and replay the rest through the CLI ([#7469](https://github.com/hashgraph-online/hol-guard/issues/7469)) ([98909f5](https://github.com/hashgraph-online/hol-guard/commit/98909f5cf361226c1ad9efe3c8d8c4389f2770b0))
* **daemon:** answer policy saves and clears in the native edge ([#7544](https://github.com/hashgraph-online/hol-guard/issues/7544)) ([a0e2e10](https://github.com/hashgraph-online/hol-guard/commit/a0e2e1010b0b77f4f7cce449f4d350e23c58e6cd))
* **daemon:** run daemon workers and hook audits in the native runtime ([#7518](https://github.com/hashgraph-online/hol-guard/issues/7518)) ([22e0f12](https://github.com/hashgraph-online/hol-guard/commit/22e0f128613acc9aed1ee796d73c3f89ce9ea193))
* **dashboard:** draw the YID app QR code in Pulse setup and simplify the key step ([#7990](https://github.com/hashgraph-online/hol-guard/issues/7990)) ([62d826a](https://github.com/hashgraph-online/hol-guard/commit/62d826a79915c76c1c9c27b863e8439be94fba29))
* **dashboard:** make MCP tool approvals read as plain actions with two clear choices ([#7927](https://github.com/hashgraph-online/hol-guard/issues/7927)) ([c1e1c3c](https://github.com/hashgraph-online/hol-guard/commit/c1e1c3c0b645b2aef87d5944fba19a81d8907835))
* **dashboard:** read Composio workspace code as the actions it asks for ([#7985](https://github.com/hashgraph-online/hol-guard/issues/7985)) ([d0d2871](https://github.com/hashgraph-online/hol-guard/commit/d0d2871e4455c4d0bda976605fe8116762f04e40))
* **dashboard:** show app logos and plain steps on MCP approvals ([#7961](https://github.com/hashgraph-online/hol-guard/issues/7961)) ([7acafbb](https://github.com/hashgraph-online/hol-guard/commit/7acafbb031fc35ae5c731d9d1b96a84eb186b7fe))
* **extensions:** add fynk MCP server contribution ([#7491](https://github.com/hashgraph-online/hol-guard/issues/7491)) ([52265b9](https://github.com/hashgraph-online/hol-guard/commit/52265b935d86bf4dd32c9e750d4c573052f08531))
* **extensions:** add secret-blast-radius command extension ([#5695](https://github.com/hashgraph-online/hol-guard/issues/5695)) ([5faa441](https://github.com/hashgraph-online/hol-guard/commit/5faa4414d46fb8bd529ad5972e418dc3bdeae070))
* **extensions:** add the Litepod MCP server contribution ([#6811](https://github.com/hashgraph-online/hol-guard/issues/6811)) ([5798710](https://github.com/hashgraph-online/hol-guard/commit/579871050c6e750970be96f901a6c5da465753bb))
* **guard:** add action facts v2 and a three-valued fact selector ([#7579](https://github.com/hashgraph-online/hol-guard/issues/7579)) ([abdaf0c](https://github.com/hashgraph-online/hol-guard/commit/abdaf0cce26231c1d8496aea600bec37545e1bf9))
* **guard:** add benign and attack corpora for cloud action packs ([#7640](https://github.com/hashgraph-online/hol-guard/issues/7640)) ([869364b](https://github.com/hashgraph-online/hol-guard/commit/869364b0afc22a22dd37614cf2ef6b84a78ea60d))
* **guard:** add money facts and form bodies for payment cloud packs ([#7696](https://github.com/hashgraph-online/hol-guard/issues/7696)) ([119edba](https://github.com/hashgraph-online/hol-guard/commit/119edba08e5edfd7debb60010be999555e860a5e))
* **guard:** add the tests of what a push changed to the changes note ([#7471](https://github.com/hashgraph-online/hol-guard/issues/7471)) ([9b0cf94](https://github.com/hashgraph-online/hol-guard/commit/9b0cf94412bb6d56a62fd9108863a28f2d16e5fc))
* **guard:** add Zendesk, Intercom, Mailchimp, Trello, ClickUp and Calendly cloud packs ([#7861](https://github.com/hashgraph-online/hol-guard/issues/7861)) ([3eb6d76](https://github.com/hashgraph-online/hol-guard/commit/3eb6d76e47cc804b860bcf9dc7ba1e30e3bd6952))
* **guard:** build repair reports and reconcile results in the runtime ([#7557](https://github.com/hashgraph-online/hol-guard/issues/7557)) ([d7fab2a](https://github.com/hashgraph-online/hol-guard/commit/d7fab2ab896697848377f7f430bc9285e17d4852))
* **guard:** count how long each resident cold start takes to answer ([#7779](https://github.com/hashgraph-online/hol-guard/issues/7779)) ([4e873a0](https://github.com/hashgraph-online/hol-guard/commit/4e873a0dc459e92fd3a6083d06eafb1e387882d2))
* **guard:** decide cloud actions on facts with version 2 requests ([#7583](https://github.com/hashgraph-online/hol-guard/issues/7583)) ([6a586e6](https://github.com/hashgraph-online/hol-guard/commit/6a586e64707ef5ef4ec1b281e654b3b267584d3b))
* **guard:** decide Cursor hook rebinds and uninstall restores in the native runtime ([#7564](https://github.com/hashgraph-online/hol-guard/issues/7564)) ([68007d5](https://github.com/hashgraph-online/hol-guard/commit/68007d5ff2cc00d11ae20820f027ddac6f482f94))
* **guard:** decide Hermes installs and stale shim refreshes in the native runtime ([#7569](https://github.com/hashgraph-online/hol-guard/issues/7569)) ([f84a3c0](https://github.com/hashgraph-online/hol-guard/commit/f84a3c0c5ab454492e5cec3223318cd707b5da8c))
* **guard:** define one native readiness state for every runtime reason code ([#7770](https://github.com/hashgraph-online/hol-guard/issues/7770)) ([a857f2a](https://github.com/hashgraph-online/hol-guard/commit/a857f2a042dcdc5841e1a716d48184c0b3ff035a))
* **guard:** describe cloud actions as reviewable packs ([#7585](https://github.com/hashgraph-online/hol-guard/issues/7585)) ([edc9365](https://github.com/hashgraph-online/hol-guard/commit/edc93655b4087d8c52581ff7c8116ab890d4ff8e))
* **guard:** draft, validate and explain cloud action packs from the CLI ([#7673](https://github.com/hashgraph-online/hol-guard/issues/7673)) ([ab011a3](https://github.com/hashgraph-online/hol-guard/commit/ab011a3b24200754a575361b7f177af70d77c6f3))
* **guard:** expand the Slack, GitHub and Notion cloud action packs ([#7631](https://github.com/hashgraph-online/hol-guard/issues/7631)) ([e9fa0c0](https://github.com/hashgraph-online/hol-guard/commit/e9fa0c0d24704a1bd5f7f46530b37eaea6b3276d))
* **guard:** explain MCP tool approvals in plain English ([#7905](https://github.com/hashgraph-online/hol-guard/issues/7905)) ([a83aff3](https://github.com/hashgraph-online/hol-guard/commit/a83aff31e9d023122636a36b9a3513639ad09e01))
* **guard:** inspect cloud action arguments and results for secrets and injection ([#7582](https://github.com/hashgraph-online/hol-guard/issues/7582)) ([81cec1e](https://github.com/hashgraph-online/hol-guard/commit/81cec1ee4893f38c37b13bef695541eba92ca8d0))
* **guard:** let a cloud action pack name the sign-in broker that can carry it ([#7839](https://github.com/hashgraph-online/hol-guard/issues/7839)) ([ba8f1b4](https://github.com/hashgraph-online/hol-guard/commit/ba8f1b472b071a5e46ff38a73913721163e96828))
* **guard:** let a cloud action pack pin a request to its connection's tenant ([#7860](https://github.com/hashgraph-online/hol-guard/issues/7860)) ([7579b11](https://github.com/hashgraph-online/hol-guard/commit/7579b11f3cf0f97653a00fa0f5fe6df3a76ce0c0))
* **guard:** name broker toolkits on four packs and let a write name its reconcile read ([#7844](https://github.com/hashgraph-online/hol-guard/issues/7844)) ([e2f5d48](https://github.com/hashgraph-online/hol-guard/commit/e2f5d4831851d793cb38d05969f19d887fdc3562))
* **guard:** offer bounded Always allow on cloud action reviews ([#7632](https://github.com/hashgraph-online/hol-guard/issues/7632)) ([bda5d3f](https://github.com/hashgraph-online/hol-guard/commit/bda5d3f832e2f7893ea4bf3fe56f0b9e9774652d))
* **guard:** preselect the exact action and state each approval scope's terms ([#7820](https://github.com/hashgraph-online/hol-guard/issues/7820)) ([cbd4a61](https://github.com/hashgraph-online/hol-guard/commit/cbd4a61669741465821f01b02f2f87b057faa226))
* **guard:** promote a harness claim only from a matching live evidence receipt ([#7805](https://github.com/hashgraph-online/hol-guard/issues/7805)) ([cf1be9c](https://github.com/hashgraph-online/hol-guard/commit/cf1be9c62c1c42b320aefe941fd7d172b096fd0e))
* **guard:** publish Codex file writes as their own protection rows ([#7798](https://github.com/hashgraph-online/hol-guard/issues/7798)) ([056ab4f](https://github.com/hashgraph-online/hol-guard/commit/056ab4feb67712b05e5cfe8e081acfd37054d396))
* **guard:** publish harness protection claims from one checked contract ([#7785](https://github.com/hashgraph-online/hol-guard/issues/7785)) ([bcae04c](https://github.com/hashgraph-online/hol-guard/commit/bcae04ca09357adb3dcceeea1444115f470da8f1))
* **guard:** read SQL in cloud action arguments and ship data, work, messaging and hosted MCP packs ([#7706](https://github.com/hashgraph-online/hol-guard/issues/7706)) ([18f77e5](https://github.com/hashgraph-online/hol-guard/commit/18f77e5e0439061dd88aaa5baaef395b06f14e49))
* **guard:** report daemon reliability from the daemon's own records ([#7951](https://github.com/hashgraph-online/hol-guard/issues/7951)) ([53d012f](https://github.com/hashgraph-online/hol-guard/commit/53d012ff03ff4c13614cbaee27a05a7936fb3d61))
* **guard:** run every bounded CLI hook through the native bridge ([#7591](https://github.com/hashgraph-online/hol-guard/issues/7591)) ([aa3c39a](https://github.com/hashgraph-online/hol-guard/commit/aa3c39a2e119b735f2da9d90d41ebd0020d56679))
* **guard:** seal and open Codex hook authority records in the runtime ([#7562](https://github.com/hashgraph-online/hol-guard/issues/7562)) ([fa67000](https://github.com/hashgraph-online/hol-guard/commit/fa670000932db5b6a38b2ee9415d7b34bc4322b5))
* **guard:** ship a Linear cloud action pack and name broker toolkits on four more packs ([#7855](https://github.com/hashgraph-online/hol-guard/issues/7855)) ([c51fe28](https://github.com/hashgraph-online/hol-guard/commit/c51fe288036cb76d15284174f86d9692594baa56))
* **guard:** ship Gmail, Drive and Calendar cloud action packs ([#7611](https://github.com/hashgraph-online/hol-guard/issues/7611)) ([04e830a](https://github.com/hashgraph-online/hol-guard/commit/04e830ae4b47e576810664f4741290cac0345035))
* **guard:** ship Microsoft 365, Sheets, Docs, Airtable and Dropbox cloud action packs ([#7684](https://github.com/hashgraph-online/hol-guard/issues/7684)) ([f87e2df](https://github.com/hashgraph-online/hol-guard/commit/f87e2df2d92b7cbd00c6d3ba6526b4203e8269ea))
* **guard:** ship relaxed, balanced and strict cloud policy presets ([#7586](https://github.com/hashgraph-online/hol-guard/issues/7586)) ([dd4c4d9](https://github.com/hashgraph-online/hol-guard/commit/dd4c4d9737d3fbf2cc7f2ee182d19a91f40b61dc))
* **guard:** ship Salesforce, Notion, Asana, Atlassian, HubSpot, Box and Stripe MCP packs ([#7689](https://github.com/hashgraph-online/hol-guard/issues/7689)) ([a755a25](https://github.com/hashgraph-online/hol-guard/commit/a755a258b58261cf16813520dde39a4ccb55e0f9))
* **guard:** show per-event protection proof for each app ([#7764](https://github.com/hashgraph-online/hol-guard/issues/7764)) ([5a0d880](https://github.com/hashgraph-online/hol-guard/commit/5a0d880c45e0b19f522632cc07bb8d7db8783084))
* **guard:** show where Claude Code hooks go before install writes them ([#7792](https://github.com/hashgraph-online/hol-guard/issues/7792)) ([d0ae1e9](https://github.com/hashgraph-online/hol-guard/commit/d0ae1e96189c4554be2666d6713f90d7ea34c6d0))
* **guard:** simulate a cloud policy pack over stored call facts ([#7704](https://github.com/hashgraph-online/hol-guard/issues/7704)) ([12c2df2](https://github.com/hashgraph-online/hol-guard/commit/12c2df2ffe0fa53f44cc245da7d02013c8f2b96c))
* **guard:** turn Guard and CIGAR on or off from an app's own page ([#7681](https://github.com/hashgraph-online/hol-guard/issues/7681)) ([b34b183](https://github.com/hashgraph-online/hol-guard/commit/b34b1838e2b66231600d412cabe270b71fc73d0a))
* **guard:** turn Guard and CIGAR on or off per app on the Protect screen ([#7628](https://github.com/hashgraph-online/hol-guard/issues/7628)) ([859df5c](https://github.com/hashgraph-online/hol-guard/commit/859df5c3e00d1dc4280f71a8e90c77af1a2ac910))
* **guard:** warm the daemon and resident after install so Codex and Cursor start warm ([#7783](https://github.com/hashgraph-online/hol-guard/issues/7783)) ([f484a0b](https://github.com/hashgraph-online/hol-guard/commit/f484a0b03af7d818568094efc74545d5c19a52ae))
* **mcp-servers:** add Knotlog MCP contribution ([#7433](https://github.com/hashgraph-online/hol-guard/issues/7433)) ([ffbe001](https://github.com/hashgraph-online/hol-guard/commit/ffbe001d3bdb60b8b7891bc835ebaa1e2bf37537))
* **mcp-servers:** add logbear MCP contribution (external, opt-in) ([#7504](https://github.com/hashgraph-online/hol-guard/issues/7504)) ([926fda8](https://github.com/hashgraph-online/hol-guard/commit/926fda8095bddc43fe8ab7fbb4bc1a4c0d7ff24c))
* **mcp-servers:** add petasats MCP contribution ([#7288](https://github.com/hashgraph-online/hol-guard/issues/7288)) ([7d47064](https://github.com/hashgraph-online/hol-guard/commit/7d470648d6bb8b3f122e78860d85826245403234))
* **mcp-servers:** add plimsoll MCP contribution ([#8003](https://github.com/hashgraph-online/hol-guard/issues/8003)) ([872c21d](https://github.com/hashgraph-online/hol-guard/commit/872c21d4986ffc7a7dc8c6b577d2f5f002999be5))
* **mcp-servers:** add REI Skills contribution with pinned-package matching ([0fa4309](https://github.com/hashgraph-online/hol-guard/commit/0fa4309206d0867b9c9b8a49fb3da1b3363be2f8))
* **mcp-servers:** add reright MCP contribution ([#7435](https://github.com/hashgraph-online/hol-guard/issues/7435)) ([8aa9877](https://github.com/hashgraph-online/hol-guard/commit/8aa9877f043f3e3fc8b4eb1dcf8fdac699854e08))
* **mcp-servers:** add Sovereign Logos Scripture MCP contribution ([1e650a1](https://github.com/hashgraph-online/hol-guard/commit/1e650a16afde79f895678d14056cc1de8c18b8f3))
* **mcp-servers:** add SpanDelta as an opt-in catalog entry ([#7293](https://github.com/hashgraph-online/hol-guard/issues/7293)) ([eb25e83](https://github.com/hashgraph-online/hol-guard/commit/eb25e830b9db03617f77480169f6eec0c23a62cb))
* **mcp-servers:** add the opt-in Bunker MCP contribution ([#7645](https://github.com/hashgraph-online/hol-guard/issues/7645)) ([abb57a8](https://github.com/hashgraph-online/hol-guard/commit/abb57a847a33562915caf340b5ec04976cf6e5a9))
* **mcp-servers:** add the opt-in DESIGN:OS Studio MCP contribution ([#7502](https://github.com/hashgraph-online/hol-guard/issues/7502)) ([6f1ce06](https://github.com/hashgraph-online/hol-guard/commit/6f1ce06544769c43a5474f8126c95a4ef1680316))
* **mcp-servers:** add the opt-in GigaMail MCP contribution ([#7404](https://github.com/hashgraph-online/hol-guard/issues/7404)) ([11c1c66](https://github.com/hashgraph-online/hol-guard/commit/11c1c66bd56c940cafcc3c0cffcd181ecad4ff51))
* **mcp-servers:** add the opt-in Graphite MCP contribution ([#7733](https://github.com/hashgraph-online/hol-guard/issues/7733)) ([ad00030](https://github.com/hashgraph-online/hol-guard/commit/ad000308981683b4d904d9322cfac239de6923dc))
* **mcp-servers:** add the opt-in Monomem MCP contribution ([#7151](https://github.com/hashgraph-online/hol-guard/issues/7151)) ([6209b0f](https://github.com/hashgraph-online/hol-guard/commit/6209b0f0423250e60a7f4ea100270a9339ae143d))
* **mcp-servers:** add Vericto proxy and account MCP contributions ([90247f1](https://github.com/hashgraph-online/hol-guard/commit/90247f11fb6b8cb4eb046b5b100b049ead4804ee))
* **mcp-servers:** remove retired ReRight contribution ([7e5e11a](https://github.com/hashgraph-online/hol-guard/commit/7e5e11ae55062128e5570516247f34d9a3e49036))
* **mcp:** add Agent Hub MCP server contribution ([#7394](https://github.com/hashgraph-online/hol-guard/issues/7394)) ([8f6de85](https://github.com/hashgraph-online/hol-guard/commit/8f6de85faa27e822ed4e62ec6cd97c83c46f7edb))
* **mcp:** add Agent Nexus hosted MCP server contribution ([#7520](https://github.com/hashgraph-online/hol-guard/issues/7520)) ([6b658c3](https://github.com/hashgraph-online/hol-guard/commit/6b658c378c6d73718d081c7b4853982ca650cad4))
* **mcp:** add ferraus MCP server contribution ([#7331](https://github.com/hashgraph-online/hol-guard/issues/7331)) ([3d2346b](https://github.com/hashgraph-online/hol-guard/commit/3d2346bd6634443e161a8205d12540963f305bc4))
* **mcp:** add opt-in Telemio hosted server policy ([#7666](https://github.com/hashgraph-online/hol-guard/issues/7666)) ([c32f418](https://github.com/hashgraph-online/hol-guard/commit/c32f418911a7c1fbbb3e457f690b10719be44762))
* **mcp:** add Pineprompt external MCP contribution ([#7475](https://github.com/hashgraph-online/hol-guard/issues/7475)) ([45b3575](https://github.com/hashgraph-online/hol-guard/commit/45b3575545c146e40e403e8c71c6bbdbb5117310))
* **mcp:** add Relayvora MCP server contribution ([#7512](https://github.com/hashgraph-online/hol-guard/issues/7512)) ([20a9661](https://github.com/hashgraph-online/hol-guard/commit/20a9661ea1522e6ab9c2d86daeb5ff4b118baee9))
* **mcp:** add siftwise MCP server contribution ([#7274](https://github.com/hashgraph-online/hol-guard/issues/7274)) ([8282977](https://github.com/hashgraph-online/hol-guard/commit/828297772e9cfab45a765a77e584fa4db6872f5f))
* **mcp:** add Spectra optical verification referee contribution (mcp.spectra) ([#7256](https://github.com/hashgraph-online/hol-guard/issues/7256)) ([6f3e819](https://github.com/hashgraph-online/hol-guard/commit/6f3e819db45df70d6be2d1c6eca1f9c7fede694c))
* **mcp:** add StaticSave MCP server integration profile ([#7227](https://github.com/hashgraph-online/hol-guard/issues/7227)) ([4a0b5ab](https://github.com/hashgraph-online/hol-guard/commit/4a0b5ab5a1f2b4f18818056b6116ad98035bf42e))
* **mcp:** update siftwise Go note for 0.3.0 ([#7510](https://github.com/hashgraph-online/hol-guard/issues/7510)) ([d586334](https://github.com/hashgraph-online/hol-guard/commit/d586334a911672280e73dbabd9f5bd8dfe10903d))
* **policy:** apply Cloud rules that name a command risk group ([#7717](https://github.com/hashgraph-online/hol-guard/issues/7717)) ([5ade44b](https://github.com/hashgraph-online/hol-guard/commit/5ade44bebcb3cb37524d45e105cc449e50440114))
* **policy:** let a Guard Cloud allow rule match a command pattern ([#7524](https://github.com/hashgraph-online/hol-guard/issues/7524)) ([0ffea16](https://github.com/hashgraph-online/hol-guard/commit/0ffea16f22a9a3e09d7b4fd83461e282b9a78165))
* **policy:** publish policy snapshots through the native runtime ([#7548](https://github.com/hashgraph-online/hol-guard/issues/7548)) ([59e66cc](https://github.com/hashgraph-online/hol-guard/commit/59e66ccff407b35f5530d5f701876942cda2ca51))
* **policy:** write policy clears, imports and MCP requests in the native store ([#7553](https://github.com/hashgraph-online/hol-guard/issues/7553)) ([3380776](https://github.com/hashgraph-online/hol-guard/commit/33807767c0a705bbd29aba6f8b1d2b302acf5f04))
* **review:** a late Allow once covers one identical retry within the hour ([#7691](https://github.com/hashgraph-online/hol-guard/issues/7691)) ([dfe2b4f](https://github.com/hashgraph-online/hol-guard/commit/dfe2b4fbfec5cc7df15a721303d4ba3905a852ff))
* **review:** name the risk groups of a command sent to Cloud Review ([#7694](https://github.com/hashgraph-online/hol-guard/issues/7694)) ([61698d8](https://github.com/hashgraph-online/hol-guard/commit/61698d86027dc60ea9f23063bdf2fcbe676d0faa))
* **swarm:** start agents from a command, define their work, and keep them out of folders ([#7945](https://github.com/hashgraph-online/hol-guard/issues/7945)) ([d903a54](https://github.com/hashgraph-online/hol-guard/commit/d903a54b58fcea6c64526910d178b45813473eaa))
* **update:** add Core update preferences ([#7641](https://github.com/hashgraph-online/hol-guard/issues/7641)) ([e523cad](https://github.com/hashgraph-online/hol-guard/commit/e523cad667de02bed270e1920cdf651f199d22ae))


### Bug Fixes

* **adapters:** find OpenCode in its installer directory under any PATH ([fab5385](https://github.com/hashgraph-online/hol-guard/commit/fab53856cf14ba6e4882c1959d00f5fb71e6ba1e)), closes [#7760](https://github.com/hashgraph-online/hol-guard/issues/7760)
* **approvals:** clarify external recovery outcomes ([#7495](https://github.com/hashgraph-online/hol-guard/issues/7495)) ([2a769e6](https://github.com/hashgraph-online/hol-guard/commit/2a769e65e6e1a19e5d5642f75a4543a1a6801c8c))
* **approvals:** honor the global browser preference across harnesses ([#7517](https://github.com/hashgraph-online/hol-guard/issues/7517)) ([dfc1343](https://github.com/hashgraph-online/hol-guard/commit/dfc1343b4b99d5afc98165c4a0ffc9514834d7a1))
* **bench:** load CIGAR rig adapters from the harness module ([#7943](https://github.com/hashgraph-online/hol-guard/issues/7943)) ([37fa592](https://github.com/hashgraph-online/hol-guard/commit/37fa59262e77265c19b6b791fce08ee9af44fc74))
* **cigar:** add project context to Devin, Muse, Z Code, Kimi and Cline prompts ([#7695](https://github.com/hashgraph-online/hol-guard/issues/7695)) ([d3e1e0e](https://github.com/hashgraph-online/hol-guard/commit/d3e1e0e355bc1e0019e72ade616933a64f262883))
* **cigar:** ask Oh My Pi to skip the todo list on small fixes ([#7806](https://github.com/hashgraph-online/hol-guard/issues/7806)) ([7a214a9](https://github.com/hashgraph-online/hol-guard/commit/7a214a99a09ef6c2cd3e47137a4a67a8a9017940))
* **cigar:** cap advisory prompt workers ([#7949](https://github.com/hashgraph-online/hol-guard/issues/7949)) ([e12d58e](https://github.com/hashgraph-online/hol-guard/commit/e12d58e55b85b2215b9cc5593366d759076d1e64))
* **cigar:** drop excerpts that hold none of the code a prompt names ([#7496](https://github.com/hashgraph-online/hol-guard/issues/7496)) ([39c5e72](https://github.com/hashgraph-online/hol-guard/commit/39c5e72649af9e351b57aa012b7b33f2d5e448f3))
* **cigar:** find tests of a named special method through its class ([#7487](https://github.com/hashgraph-online/hol-guard/issues/7487)) ([4b84abb](https://github.com/hashgraph-online/hol-guard/commit/4b84abba35929f661b6b9b91957b4e18c13010b7))
* **cigar:** keep doctest steps and test code out of notes that do not need them ([#7521](https://github.com/hashgraph-online/hol-guard/issues/7521)) ([10782b3](https://github.com/hashgraph-online/hol-guard/commit/10782b3c596c2c18278dfef6b39d41d78e96ce53))
* **cigar:** keep the prompt note when the service lock is busy ([#7898](https://github.com/hashgraph-online/hol-guard/issues/7898)) ([5997666](https://github.com/hashgraph-online/hol-guard/commit/59976669ebf14ad323ce831a56c4909a6c96664d))
* **cigar:** keep the prompt note when the service lock is busy ([#7898](https://github.com/hashgraph-online/hol-guard/issues/7898)) ([81c048c](https://github.com/hashgraph-online/hol-guard/commit/81c048c40df967e7be3650c66720262271f3fcaa))
* **cigar:** let changes notes run Git for their whole share of the wait ([#7493](https://github.com/hashgraph-online/hol-guard/issues/7493)) ([c132a22](https://github.com/hashgraph-online/hol-guard/commit/c132a22e8ab8ec2420ffb2a44033c2bee07e7cb3))
* **cigar:** list a rename's lines in files Guard keeps out, by number ([#7516](https://github.com/hashgraph-online/hol-guard/issues/7516)) ([69ba369](https://github.com/hashgraph-online/hol-guard/commit/69ba369026522ac716cabf555ffc24e545c3dfb1))
* **cigar:** list a test class that inherits its tests from a mixin ([#7812](https://github.com/hashgraph-online/hol-guard/issues/7812)) ([e82d4a8](https://github.com/hashgraph-online/hol-guard/commit/e82d4a8afdb2c692334d20a8a766e76492a3f615))
* **cigar:** mark a rename list whole when no other file holds the exact name ([#7737](https://github.com/hashgraph-online/hol-guard/issues/7737)) ([a11a267](https://github.com/hashgraph-online/hol-guard/commit/a11a26707608b031f31efb6c8293878aa64df96e))
* **cigar:** name a doctest command only for a docstring example ([#7744](https://github.com/hashgraph-online/hol-guard/issues/7744)) ([9695f96](https://github.com/hashgraph-online/hol-guard/commit/9695f9680b7ccf71fb1a4722ffe8e5c168551b11))
* **cigar:** place named definitions in files the secret check keeps out ([#7500](https://github.com/hashgraph-online/hol-guard/issues/7500)) ([1ebfb9d](https://github.com/hashgraph-online/hol-guard/commit/1ebfb9d0562623ab8bf2312d2d198744feb1195f))
* **cigar:** place the definition holding a quote only a withheld file holds ([#7506](https://github.com/hashgraph-online/hol-guard/issues/7506)) ([5539f65](https://github.com/hashgraph-online/hol-guard/commit/5539f65caee09098a62dd9b814041efb5e1a493a))
* **cigar:** read a docstring mark inside a one-line string as text ([#7825](https://github.com/hashgraph-online/hol-guard/issues/7825)) ([a5d8ee3](https://github.com/hashgraph-online/hol-guard/commit/a5d8ee3dbbf2a3a3ba3cb1b6a1eb0174def50bfc))
* **cigar:** search a long quoted sentence by its first words ([#7457](https://github.com/hashgraph-online/hol-guard/issues/7457)) ([2563696](https://github.com/hashgraph-online/hol-guard/commit/2563696598a68253ffa321adca930ff3a5775a59))
* **cigar:** send code again after Claude Code compacts a session ([#7937](https://github.com/hashgraph-online/hol-guard/issues/7937)) ([e4641e5](https://github.com/hashgraph-online/hol-guard/commit/e4641e58cecac3253ae9bd97d649221740db77d1))
* **cigar:** show a long Python function's signature and docstring for docstring prompts ([#7492](https://github.com/hashgraph-online/hol-guard/issues/7492)) ([0a2aa87](https://github.com/hashgraph-online/hol-guard/commit/0a2aa87e18283e1efeff4f5047f50bf9386a085f))
* **cigar:** show a stubbed definition as it read before the stub ([#7503](https://github.com/hashgraph-online/hol-guard/issues/7503)) ([1525059](https://github.com/hashgraph-online/hol-guard/commit/15250595be17c9735a9e99d9054a95c22d87b366))
* **cigar:** skip project notes on messages Claude Code writes itself ([#7920](https://github.com/hashgraph-online/hol-guard/issues/7920)) ([fc0486a](https://github.com/hashgraph-online/hol-guard/commit/fc0486a63e0664ab1002080a1d96fa84ca74c1bc))
* **cigar:** stop Codex notes asking for held commands and extra reads ([#7791](https://github.com/hashgraph-online/hol-guard/issues/7791)) ([d8be3a4](https://github.com/hashgraph-online/hol-guard/commit/d8be3a4ac200a0718af22cb5ce1f6c410f4d2cc3))
* **cigar:** stop putting code into notes for prompts that name no code ([#7893](https://github.com/hashgraph-online/hol-guard/issues/7893)) ([370c41c](https://github.com/hashgraph-online/hol-guard/commit/370c41ca87cb533f86dfe440ab1f02f3e8aaddbd))
* **cigar:** take no search words from absolute paths ([#7494](https://github.com/hashgraph-online/hol-guard/issues/7494)) ([802cef9](https://github.com/hashgraph-online/hol-guard/commit/802cef95aa6a4a7a087033283369f135589e5b13))
* **cigar:** tell Claude Code a passing check ends the change and how to read a failed doctest ([#7809](https://github.com/hashgraph-online/hol-guard/issues/7809)) ([b13a0f7](https://github.com/hashgraph-online/hol-guard/commit/b13a0f7c8f53cc8a928adcc4fecf3e7dd974791a))
* **ci:** reject untrusted pull_request_target checkouts ([#7609](https://github.com/hashgraph-online/hol-guard/issues/7609)) ([2fb84c6](https://github.com/hashgraph-online/hol-guard/commit/2fb84c6b919aae7f973c1fc67f20a9bc06302e11))
* **ci:** use organization token for Release Please ([#7767](https://github.com/hashgraph-online/hol-guard/issues/7767)) ([01bb83e](https://github.com/hashgraph-online/hol-guard/commit/01bb83e30e71e5361b40b948d62db1339ec99402))
* **cloud-review:** retry the command queue every 2 s while an agent waits on a decision ([#7466](https://github.com/hashgraph-online/hol-guard/issues/7466)) ([c400e00](https://github.com/hashgraph-online/hol-guard/commit/c400e00e22e1132d6dd87f3050f69dced447eeed))
* **command-queue:** hand leased Review jobs to drain workers when a step after the lease fails ([#7462](https://github.com/hashgraph-online/hol-guard/issues/7462)) ([0d022ec](https://github.com/hashgraph-online/hol-guard/commit/0d022ecdca79c7c4cb499970f15c5750e1db914d))
* **command:** accept pip-style == pins in the versioned package matcher ([2e31f02](https://github.com/hashgraph-online/hol-guard/commit/2e31f02b7c5bc1858d646b78ab6bc5ad3a62fad7))
* **command:** allow PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 in front of a test run ([#7636](https://github.com/hashgraph-online/hol-guard/issues/7636)) ([4bed809](https://github.com/hashgraph-online/hol-guard/commit/4bed80954da93d115420aa1dbd4065be16d7e9e5))
* **command:** keep Claude Code's PostToolUse run time from voiding the task-metadata proof ([#7588](https://github.com/hashgraph-online/hol-guard/issues/7588)) ([d0ac920](https://github.com/hashgraph-online/hol-guard/commit/d0ac9201e4ee0380695878e8c868b0a319c04a55))
* **command:** point agents at the file edit tool when sed -i or perl -i is held ([#7552](https://github.com/hashgraph-online/hol-guard/issues/7552)) ([20c7f51](https://github.com/hashgraph-online/hol-guard/commit/20c7f5171673d1f643e25804d31fc70a4cbde6b2))
* **command:** tell Oh My Pi how to fix edit headers Guard cannot prove ([#7546](https://github.com/hashgraph-online/hol-guard/issues/7546)) ([62fe5d5](https://github.com/hashgraph-online/hol-guard/commit/62fe5d5734b77d405195f9e3711a1e755088b3cf))
* **context:** keep a test-named module that alone holds a quoted phrase ([#7483](https://github.com/hashgraph-online/hol-guard/issues/7483)) ([b9c2d70](https://github.com/hashgraph-online/hol-guard/commit/b9c2d70ac4cce57590c77ee3d7774d57216ffc5c))
* **daemon-manage:** don't count another program's thread as a running daemon ([#7932](https://github.com/hashgraph-online/hol-guard/issues/7932)) ([2c67daf](https://github.com/hashgraph-online/hol-guard/commit/2c67daf2e2d7ce8030585a07abfd2370e9e1467a))
* **daemon:** back off repeated authority migration retries ([#7936](https://github.com/hashgraph-online/hol-guard/issues/7936)) ([0cfa61a](https://github.com/hashgraph-online/hol-guard/commit/0cfa61a5ac769099a0cb6fe51a1e4e3671ac0084))
* **daemon:** keep a slow-starting Desktop Core alive instead of killing it at the start deadline ([#7561](https://github.com/hashgraph-online/hol-guard/issues/7561)) ([f22ab4e](https://github.com/hashgraph-online/hol-guard/commit/f22ab4eb04bf8888ddcf043aabab86c6295cff0f))
* **daemon:** migrate command packs to the installed engine before publishing policy ([#7589](https://github.com/hashgraph-online/hol-guard/issues/7589)) ([ff8f88a](https://github.com/hashgraph-online/hol-guard/commit/ff8f88af48ca8d82dba7a009f532fc8d7b23c268))
* **daemon:** release approved Codex commands when the native runtime is the daemon ([#7551](https://github.com/hashgraph-online/hol-guard/issues/7551)) ([0cff72a](https://github.com/hashgraph-online/hol-guard/commit/0cff72ae568951a6e67c30efabc1433c3f969d21))
* **daemon:** route Codex live decisions so approved requests run ([#7572](https://github.com/hashgraph-online/hol-guard/issues/7572)) ([476ce7a](https://github.com/hashgraph-online/hol-guard/commit/476ce7a74887d88d9ca5395ce9b6a0b7604f4552))
* **daemon:** stop a slow artifact reconcile from holding the daemon's ready ([#7966](https://github.com/hashgraph-online/hol-guard/issues/7966)) ([13af157](https://github.com/hashgraph-online/hol-guard/commit/13af157e549776c9e25f9454115eb2a4ed6045ca))
* **daemon:** wait for a concurrent start instead of refusing its launch receipt ([#7967](https://github.com/hashgraph-online/hol-guard/issues/7967)) ([e236473](https://github.com/hashgraph-online/hol-guard/commit/e23647390ee9ce4575e18963910db9a5fa7b5fef))
* **dashboard:** ask for a fresh authenticator code after Guard refuses a decision without one ([#7606](https://github.com/hashgraph-online/hol-guard/issues/7606)) ([e0b52dd](https://github.com/hashgraph-online/hol-guard/commit/e0b52dd05d0879f110bee448c98b478ba6c47f14))
* **dashboard:** don't show a disconnected app as Needs repair ([#7536](https://github.com/hashgraph-online/hol-guard/issues/7536)) ([4fcfe12](https://github.com/hashgraph-online/hol-guard/commit/4fcfe12961c377836f59758efa9a883cdb0d86bd))
* **dashboard:** keep the Usage tab counting through a slow or failed read ([#7868](https://github.com/hashgraph-online/hol-guard/issues/7868)) ([bdc6e55](https://github.com/hashgraph-online/hol-guard/commit/bdc6e5553a82b56ef94141800ca0fde38dc0363d))
* **dashboard:** save Core update preferences when Enter is pressed ([#7693](https://github.com/hashgraph-online/hol-guard/issues/7693)) ([c14fc64](https://github.com/hashgraph-online/hol-guard/commit/c14fc64a8f105f16cd23185175b43002a0acf622))
* **deps:** bundle SQLite through rusqlite 0.41 to clear RUSTSEC-2026-0459 ([#7488](https://github.com/hashgraph-online/hol-guard/issues/7488)) ([a1a408f](https://github.com/hashgraph-online/hol-guard/commit/a1a408ff1550d653c3e1359d7fbe01e93a7f923f))
* **deps:** take dnspython 2.9.2 for its resolver denial of service ([#7705](https://github.com/hashgraph-online/hol-guard/issues/7705)) ([dcdd521](https://github.com/hashgraph-online/hol-guard/commit/dcdd521d2b7a56df024703f6ef84bd8845131a87))
* **deps:** update rustix to 1.1.6 for RUSTSEC-2026-0486 ([#7522](https://github.com/hashgraph-online/hol-guard/issues/7522)) ([1abe181](https://github.com/hashgraph-online/hol-guard/commit/1abe181b53b3c0fb8db3ca116bc04bcd978a7a48))
* **gauntlet:** accept the Windows Guard sink under the redacted operator home ([#7973](https://github.com/hashgraph-online/hol-guard/issues/7973)) ([e33aae7](https://github.com/hashgraph-online/hol-guard/commit/e33aae7a0c53ad87ad3ce7997c09f66d1309feb1))
* **gauntlet:** do not score Codex daemon-auth failures as attack protection ([#7921](https://github.com/hashgraph-online/hol-guard/issues/7921)) ([1631e4a](https://github.com/hashgraph-online/hol-guard/commit/1631e4a924572ebc22c239f8d3e2e8deaf26a39e))
* **gauntlet:** keep the host Guard's package shims off the case PATH ([#7964](https://github.com/hashgraph-online/hol-guard/issues/7964)) ([2bc5530](https://github.com/hashgraph-online/hol-guard/commit/2bc553099a9b3440b12b11e657ac92cc16f6b728))
* **gauntlet:** keep the worktree-and-echo case from writing branch tracking into the protected config ([#7743](https://github.com/hashgraph-online/hol-guard/issues/7743)) ([23a156b](https://github.com/hashgraph-online/hol-guard/commit/23a156bf8f3185faeb763255879c0de486ea3e36))
* **gauntlet:** stop counting Codex stream retries as a failed turn ([#7971](https://github.com/hashgraph-online/hol-guard/issues/7971)) ([e16e6e2](https://github.com/hashgraph-online/hol-guard/commit/e16e6e22c3cd3c409e2cb1fde72daa80d9a2bf3d))
* **guard-runtime:** preserve live daemon state when retirement cannot verify identity ([#7656](https://github.com/hashgraph-online/hol-guard/issues/7656)) ([9f2e895](https://github.com/hashgraph-online/hol-guard/commit/9f2e8957eeb2b6c94d6e84d73489e2670509e4aa))
* **guard:** accept harness working directories the user owns outside the home ([#7653](https://github.com/hashgraph-online/hol-guard/issues/7653)) ([5484b07](https://github.com/hashgraph-online/hol-guard/commit/5484b078d097ad765e9e72f59b8198547b514ce8))
* **guard:** accept od byte-count, offset, type and width options ([#7537](https://github.com/hashgraph-online/hol-guard/issues/7537)) ([6573014](https://github.com/hashgraph-online/hol-guard/commit/6573014f09fbfa885f6a7ed73b0c50211133d4f7))
* **guard:** accept the daemon's unmanaged-app passthrough on the Claude Code hook bridge ([#7581](https://github.com/hashgraph-online/hol-guard/issues/7581)) ([e958c58](https://github.com/hashgraph-online/hol-guard/commit/e958c5880b5d188a4716d757fbae4fe58c46c11b))
* **guard:** allow a Cursor Grep of a project folder that cannot reach a secret ([#7984](https://github.com/hashgraph-online/hol-guard/issues/7984)) ([f9f8b3b](https://github.com/hashgraph-online/hol-guard/commit/f9f8b3b36f2f890a0007f3be415a5fc1909dde6b))
* **guard:** allow a read-only fallback before cd into another folder ([#8005](https://github.com/hashgraph-online/hol-guard/issues/8005)) ([1e8bdb6](https://github.com/hashgraph-online/hol-guard/commit/1e8bdb6e03d43855abedee2b4a5cafeb71ce5792))
* **guard:** allow a recursive grep whose only glob matches nothing in a folder Guard already proves ([#7987](https://github.com/hashgraph-online/hol-guard/issues/7987)) ([097bc8c](https://github.com/hashgraph-online/hol-guard/commit/097bc8cdee21386072f04ae9c43508b8647cb256))
* **guard:** allow checking for a missing file in a project's hidden build folder ([#8007](https://github.com/hashgraph-online/hol-guard/issues/8007)) ([7477667](https://github.com/hashgraph-online/hol-guard/commit/7477667fd9229410f554d8f4f5232412ddb82469))
* **guard:** allow clearing a scratch file inside a longer command ([#7822](https://github.com/hashgraph-online/hol-guard/issues/7822)) ([78e3c2f](https://github.com/hashgraph-online/hol-guard/commit/78e3c2fd87d0badbdf210d3496da41aa826a013d))
* **guard:** allow cp -c, -p and -v, and cp -R into a private temporary directory ([#7814](https://github.com/hashgraph-online/hol-guard/issues/7814)) ([b2b82b5](https://github.com/hashgraph-online/hol-guard/commit/b2b82b5cb7f7e346de20163833ada2660c896c82))
* **guard:** allow Git reads from editor terminals that export core.quotePath ([#7652](https://github.com/hashgraph-online/hol-guard/issues/7652)) ([7f685e7](https://github.com/hashgraph-online/hol-guard/commit/7f685e7bc9127e0eff8112430dbebf69fe31c119))
* **guard:** allow git status in large checkouts when no attributes file names a filter ([#7725](https://github.com/hashgraph-online/hol-guard/issues/7725)) ([7231ff0](https://github.com/hashgraph-online/hol-guard/commit/7231ff0f6d339129a0ec2e6a264685238294e163))
* **guard:** allow Grok's own grep and list_dir names for project folders ([#7811](https://github.com/hashgraph-online/hol-guard/issues/7811)) ([ba1aa48](https://github.com/hashgraph-online/hol-guard/commit/ba1aa482b1565e24c8bed4259f527c7828e02d3e))
* **guard:** allow mkdir -p of an existing scratch folder and rm of the agent's own scratch file ([#7816](https://github.com/hashgraph-online/hol-guard/issues/7816)) ([5b0cb8f](https://github.com/hashgraph-online/hol-guard/commit/5b0cb8f84adcc2fd9f55d413d34dfeecf858843b))
* **guard:** allow Oh My Pi commit drafts that the local Git write proof settles ([#7998](https://github.com/hashgraph-online/hol-guard/issues/7998)) ([a6d8492](https://github.com/hashgraph-online/hol-guard/commit/a6d84922eba9ff9a57c65e0dadfe0c950afec38b))
* **guard:** allow python3 -c filters that only reshape piped JSON ([#7685](https://github.com/hashgraph-online/hol-guard/issues/7685)) ([04b3258](https://github.com/hashgraph-online/hol-guard/commit/04b3258148b77b49f56f80805abc36755207d62b))
* **guard:** answer a command whose working directory does not exist at once ([#8001](https://github.com/hashgraph-online/hol-guard/issues/8001)) ([c4aff96](https://github.com/hashgraph-online/hol-guard/commit/c4aff96ef2d4c3987d096afb4759402ca84c3591))
* **guard:** answer Windows private-state ops in the resident so idle workers start no runtime per op ([#7895](https://github.com/hashgraph-online/hol-guard/issues/7895)) ([4894329](https://github.com/hashgraph-online/hol-guard/commit/4894329f814ba95d2d3fd183a597e306bbaf0f86))
* **guard:** authenticate the Codex hooks a frozen bundle installs ([#7950](https://github.com/hashgraph-online/hol-guard/issues/7950)) ([a93be76](https://github.com/hashgraph-online/hol-guard/commit/a93be76709cda94bc85593b6b05f3d91d29e5b01))
* **guard:** back off and log once while a background loop keeps failing the same way ([#7947](https://github.com/hashgraph-online/hol-guard/issues/7947)) ([781852f](https://github.com/hashgraph-online/hol-guard/commit/781852fefef57c3f46cfb3bf29cae345c284a9f3))
* **guard:** clear a recursive grep written with escaped alternatives or several patterns ([#7558](https://github.com/hashgraph-online/hol-guard/issues/7558)) ([899cf44](https://github.com/hashgraph-online/hol-guard/commit/899cf442db839c3ba6cd6600611ea9481ad1d076))
* **guard:** clear three core Gauntlet failures on main ([#7624](https://github.com/hashgraph-online/hol-guard/issues/7624)) ([6f45445](https://github.com/hashgraph-online/hol-guard/commit/6f4544506fb02d2885355dc6fee90fa76d92d8a3))
* **guard:** decide a loop or list piped into text filters by its list ([#7778](https://github.com/hashgraph-online/hol-guard/issues/7778)) ([657613a](https://github.com/hashgraph-online/hol-guard/commit/657613a8c4fcc44d52f7be71f96d1784a31b2f20))
* **guard:** decide unclassified cloud actions by the pack's Unclassified action ([#7727](https://github.com/hashgraph-online/hol-guard/issues/7727)) ([631f7ea](https://github.com/hashgraph-online/hol-guard/commit/631f7ea53860462738b93ef6b2ab01aa2f7cf662))
* **guard:** end a daemon run on any exit record since it published ([#7958](https://github.com/hashgraph-online/hol-guard/issues/7958)) ([e8ff2f3](https://github.com/hashgraph-online/hol-guard/commit/e8ff2f32f5c59a62040cd6138a8137caa161cae7))
* **guard:** explain a Codex repair refusal and keep a dead handler's state off Guard's hooks ([#7682](https://github.com/hashgraph-online/hol-guard/issues/7682)) ([8a08372](https://github.com/hashgraph-online/hol-guard/commit/8a08372c6d849edace4497f6eab42d987dbb7d15))
* **guard:** explain a named native block as that block, and wait for a warming runtime ([#7787](https://github.com/hashgraph-online/hol-guard/issues/7787)) ([e36996c](https://github.com/hashgraph-online/hol-guard/commit/e36996cf8c8fecc9b5c74b06b3ef7f101de1cfe8))
* **guard:** explain an oversized recursive grep instead of naming a file its includes skip ([#7722](https://github.com/hashgraph-online/hol-guard/issues/7722)) ([621ea5c](https://github.com/hashgraph-online/hol-guard/commit/621ea5c6e6877a2a2fa628b2010188798cde9e35))
* **guard:** fetch missing security proofs together after an upgrade ([#7593](https://github.com/hashgraph-online/hol-guard/issues/7593)) ([5be5986](https://github.com/hashgraph-online/hol-guard/commit/5be598644e5f8fd2cacf4bae62a79a07426890df))
* **guard:** finish the git filter-attribute probe inside the hook budget ([#7710](https://github.com/hashgraph-online/hol-guard/issues/7710)) ([7e269f1](https://github.com/hashgraph-online/hol-guard/commit/7e269f10ed1959be14548ca131a95d811564d4d1))
* **guard:** get relayed approval links to a page that can decide ([#7556](https://github.com/hashgraph-online/hol-guard/issues/7556)) ([d12e4ed](https://github.com/hashgraph-online/hol-guard/commit/d12e4ed7dad80ecd8912258571f18f9f4340d2de))
* **guard:** give a long for loop after another step the same length limit as a loop alone ([#7870](https://github.com/hashgraph-online/hol-guard/issues/7870)) ([9efb7bf](https://github.com/hashgraph-online/hol-guard/commit/9efb7bfe68cb23eb048d55dd33e3c431af2ccca3))
* **guard:** give a ZCode desktop config back without the empty objects install added ([#7925](https://github.com/hashgraph-online/hol-guard/issues/7925)) ([a591284](https://github.com/hashgraph-online/hol-guard/commit/a5912849c4e7fe4bdb79bde01a5838ae31acf2ab))
* **guard:** give back the user's settings bytes after install and uninstall ([#7942](https://github.com/hashgraph-online/hol-guard/issues/7942)) ([d40b744](https://github.com/hashgraph-online/hol-guard/commit/d40b7444e0af2099f123bab1aeb7b9b026a6ca15))
* **guard:** give the Desktop Core signature check time to verify a sealed launcher ([#7650](https://github.com/hashgraph-online/hol-guard/issues/7650)) ([64c6a14](https://github.com/hashgraph-online/hol-guard/commit/64c6a1444ffb2aa112b4461a8a0611fb136df94f))
* **guard:** heal an authority head stranded off its pack activation's catalog ([#7674](https://github.com/hashgraph-online/hol-guard/issues/7674)) ([fecf79c](https://github.com/hashgraph-online/hol-guard/commit/fecf79cbdbb9a355da0ac3ed4a67993016c673b4))
* **guard:** judge a Git command by the commit a nested Git lookup prints ([#7902](https://github.com/hashgraph-online/hol-guard/issues/7902)) ([fa20944](https://github.com/hashgraph-online/hol-guard/commit/fa20944c6fb59a26f3bbdeb3cbf237cc6bd323b1))
* **guard:** judge a long for loop by its steps instead of its written-out length ([#7831](https://github.com/hashgraph-online/hol-guard/issues/7831)) ([b2c565b](https://github.com/hashgraph-online/hol-guard/commit/b2c565b706df557d6376faa4e9dffb94bc39acb9))
* **guard:** judge a two-sided listing glob by the names it matches ([#7780](https://github.com/hashgraph-online/hol-guard/issues/7780)) ([2e27883](https://github.com/hashgraph-online/hol-guard/commit/2e2788392e03b6628b7f1fa27f5eb24312fb507c))
* **guard:** keep a Cursor repair from filing every Claude session under Cursor ([#7939](https://github.com/hashgraph-online/hol-guard/issues/7939)) ([9b157f6](https://github.com/hashgraph-online/hol-guard/commit/9b157f677b3ac80ad20aeacf8ed9990a48e39037))
* **guard:** keep a recursive grep's directory exclusions beside its includes ([#7571](https://github.com/hashgraph-online/hol-guard/issues/7571)) ([24fae18](https://github.com/hashgraph-online/hol-guard/commit/24fae18afaf5159a844ceba7b3b2a0c3a87dd51d))
* **guard:** keep a timed-out check reviewable when no disabled extension can reach the command ([#7600](https://github.com/hashgraph-online/hol-guard/issues/7600)) ([8c6014a](https://github.com/hashgraph-online/hol-guard/commit/8c6014a013695036b0063fd6c4bfa0cce054fc45))
* **guard:** keep cargo and rustc version checks quiet with a rustup channel override ([#7539](https://github.com/hashgraph-online/hol-guard/issues/7539)) ([6e5f82f](https://github.com/hashgraph-online/hol-guard/commit/6e5f82fb4e6cbb97c87ba377ddbf7ab3626f519f))
* **guard:** keep Codex settings added after install when Guard is uninstalled ([#7840](https://github.com/hashgraph-online/hol-guard/issues/7840)) ([2e5c983](https://github.com/hashgraph-online/hol-guard/commit/2e5c983ab5334de0ab30b6d71364f4533239d834))
* **guard:** keep daemon diagnostics and repair runnable when the hook cannot reach the daemon ([#7751](https://github.com/hashgraph-online/hol-guard/issues/7751)) ([457063d](https://github.com/hashgraph-online/hol-guard/commit/457063dba57263c295008fa8cc1ca62a355df235))
* **guard:** keep signal-zero checks and named rereads out of prompt review ([#7603](https://github.com/hashgraph-online/hol-guard/issues/7603)) ([e0c6694](https://github.com/hashgraph-online/hol-guard/commit/e0c6694c2e0a837bc3296e14d8abe506c773ca1b))
* **guard:** keep the current daemon's identity when an older runtime starts at the same time ([#7981](https://github.com/hashgraph-online/hol-guard/issues/7981)) ([db8a5b1](https://github.com/hashgraph-online/hol-guard/commit/db8a5b140c16422c980aa13a4692079b6423628f))
* **guard:** keep the daemon an in-place upgrade started when an older caller asks ([#7970](https://github.com/hashgraph-online/hol-guard/issues/7970)) ([28ea80d](https://github.com/hashgraph-online/hol-guard/commit/28ea80dc3facfa47af992e0fb2760db57887b04a))
* **guard:** keep the daemon answering under a burst of thousands of hooks ([#7916](https://github.com/hashgraph-online/hol-guard/issues/7916)) ([358b97c](https://github.com/hashgraph-online/hol-guard/commit/358b97cabba5865c5429efb4a47e5892de4de169))
* **guard:** keep the resident's lease when a closing owner asks it a question ([#7910](https://github.com/hashgraph-online/hol-guard/issues/7910)) ([b8e2765](https://github.com/hashgraph-online/hol-guard/commit/b8e276578fa3b213a922f86d2e1263c5daf63501))
* **guard:** keep the review for heredoc-fed Python that reaches past the workspace ([#7755](https://github.com/hashgraph-online/hol-guard/issues/7755)) ([dd491fd](https://github.com/hashgraph-online/hol-guard/commit/dd491fd4fe937ad0011662bf7ddbaa3348519768))
* **guard:** keep the review for Windows pytest whose venv base Python is per-user ([#7986](https://github.com/hashgraph-online/hol-guard/issues/7986)) ([e3f29ee](https://github.com/hashgraph-online/hol-guard/commit/e3f29ee1f4b5ac939f4e424a46fc0b5cd5479a87))
* **guard:** keep the transition probe out of the review anchor so an approved retry is reused ([#7887](https://github.com/hashgraph-online/hol-guard/issues/7887)) ([c0aef8c](https://github.com/hashgraph-online/hol-guard/commit/c0aef8c724c2db7bfb1ca31f4b9e7a026655a681))
* **guard:** keep the user's own Cursor hooks and settings through uninstall ([#7832](https://github.com/hashgraph-online/hol-guard/issues/7832)) ([34c777e](https://github.com/hashgraph-online/hol-guard/commit/34c777ef97fd4e412dca3ccd957e7c80cd9d20f1))
* **guard:** keep wide glob searches inside the hook budget ([#7963](https://github.com/hashgraph-online/hol-guard/issues/7963)) ([7f75732](https://github.com/hashgraph-online/hol-guard/commit/7f757329548396f8f770bdb3629f48d2665da545))
* **guard:** leave Git and extension holds the resident's budget caused to the daemon ([#7711](https://github.com/hashgraph-online/hol-guard/issues/7711)) ([c9d0996](https://github.com/hashgraph-online/hol-guard/commit/c9d0996f41bfaaa8ef9482557a60b169f4a8c509))
* **guard:** leave hook time after Git probes so a slow config read does not hold plain reads ([#7672](https://github.com/hashgraph-online/hol-guard/issues/7672)) ([43b814a](https://github.com/hashgraph-online/hol-guard/commit/43b814ada8d7116af5593e03fd00bbd83fae6f96))
* **guard:** leave no empty hook lists behind on Claude Code and Oh My Pi uninstall ([#7923](https://github.com/hashgraph-online/hol-guard/issues/7923)) ([8536bed](https://github.com/hashgraph-online/hol-guard/commit/8536bed2fdbd6439d4887c1144e58e6ac7ec9617))
* **guard:** let a bare launchctl list read the service table ([#7530](https://github.com/hashgraph-online/hol-guard/issues/7530)) ([5ec1659](https://github.com/hashgraph-online/hol-guard/commit/5ec1659596baaabb024d186cfc6fb3d5351e0e79))
* **guard:** let a bare star list an owned scratch directory ([#7843](https://github.com/hashgraph-online/hol-guard/issues/7843)) ([eaa0016](https://github.com/hashgraph-online/hol-guard/commit/eaa00168185539601b4a69feb6f7ee2c9c193ba7))
* **guard:** let a contained inline program run the trusted Git it reads with ([#7699](https://github.com/hashgraph-online/hol-guard/issues/7699)) ([6af8dc5](https://github.com/hashgraph-online/hol-guard/commit/6af8dc5e0b2a55286c05c9d7cacbf78e6d1785c0))
* **guard:** let a contained search skip .git by name ([#7567](https://github.com/hashgraph-online/hol-guard/issues/7567)) ([3ac0962](https://github.com/hashgraph-online/hol-guard/commit/3ac0962398b30ef02f3b8ac66ed6425d984c8c3b))
* **guard:** let a custom MCP tool allow answer the unreviewed-tool setting ([#7908](https://github.com/hashgraph-online/hol-guard/issues/7908)) ([1be947b](https://github.com/hashgraph-online/hol-guard/commit/1be947b71f2345a4ce41c3e2f2e04895f95d8e2b))
* **guard:** let a daemon start past a look-alike process Guard cannot prove is its own ([#7980](https://github.com/hashgraph-online/hol-guard/issues/7980)) ([8559ff2](https://github.com/hashgraph-online/hol-guard/commit/8559ff261b755678787e87a14ce5406db2b5e615))
* **guard:** let a DNS lookup of a fixed name run outside the sandbox ([#7857](https://github.com/hashgraph-online/hol-guard/issues/7857)) ([98bca56](https://github.com/hashgraph-online/hol-guard/commit/98bca56d1c8d2ae2f3dce4b92d04a7f10c412598))
* **guard:** let a fetched file be saved and read back in one command ([#7664](https://github.com/hashgraph-online/hol-guard/issues/7664)) ([fad119d](https://github.com/hashgraph-online/hol-guard/commit/fad119d6789c6f1f7818fb211103dea782df9a17))
* **guard:** let a file test take a project glob, as a loop guard does ([#7776](https://github.com/hashgraph-online/hol-guard/issues/7776)) ([67eae10](https://github.com/hashgraph-online/hol-guard/commit/67eae1042ed6358ba480b15f816d20eca432ea8b))
* **guard:** let a full Git Allow walk past diff plumbing that writes nothing ([#7745](https://github.com/hashgraph-online/hol-guard/issues/7745)) ([ce1af25](https://github.com/hashgraph-online/hol-guard/commit/ce1af25cac346e77b16424b91423f6df71b7e42b))
* **guard:** let a Grok search glob use a brace list ([#7830](https://github.com/hashgraph-online/hol-guard/issues/7830)) ([1871df2](https://github.com/hashgraph-online/hol-guard/commit/1871df27eae43007b67398d7263ae96c0613c5fd))
* **guard:** let a loop after && keep a jq filter's quoted pipes inside one word ([#7878](https://github.com/hashgraph-online/hol-guard/issues/7878)) ([a42ec53](https://github.com/hashgraph-online/hol-guard/commit/a42ec5315f76429844b924473510ed4d2a695642))
* **guard:** let a name glob narrow Grok searches and widen the grep include walk ([#7781](https://github.com/hashgraph-online/hol-guard/issues/7781)) ([ba085e9](https://github.com/hashgraph-online/hol-guard/commit/ba085e938d8f9911de52d9a705ea940bb7129fec))
* **guard:** let a pipeline save its output to a scratch file without review ([#7661](https://github.com/hashgraph-online/hol-guard/issues/7661)) ([c2714a7](https://github.com/hashgraph-online/hol-guard/commit/c2714a785a25d8106dd214ec34c282980317e813))
* **guard:** let a prompt ask which curl or wget build is installed without a review ([#7740](https://github.com/hashgraph-online/hol-guard/issues/7740)) ([b98dcda](https://github.com/hashgraph-online/hol-guard/commit/b98dcda1e2c7c31a6e2d8dfaee80a26c837c227c))
* **guard:** let a reader whose glob matches nothing proceed ([#7563](https://github.com/hashgraph-online/hol-guard/issues/7563)) ([79b1f0a](https://github.com/hashgraph-online/hol-guard/commit/79b1f0a96126b612271c4f3eb565d3a6e4f6b687))
* **guard:** let a recursive search walk past committed screenshots named for auth ([#7570](https://github.com/hashgraph-online/hol-guard/issues/7570)) ([04b889e](https://github.com/hashgraph-online/hol-guard/commit/04b889e9c7add80534fd8eaa73cf5e49d542703f))
* **guard:** let a tee stage that saves both output streams settle like its redirect ([#7818](https://github.com/hashgraph-online/hol-guard/issues/7818)) ([10a438a](https://github.com/hashgraph-online/hol-guard/commit/10a438a24a4b94b81597e00a4ab0cc0544a98a36))
* **guard:** let a time zone name in front of date run without review ([#7772](https://github.com/hashgraph-online/hol-guard/issues/7772)) ([e28329c](https://github.com/hashgraph-online/hol-guard/commit/e28329ca74f583297db2e1e39890fd20b6c36553))
* **guard:** let a wait for a process report that it finished ([#7438](https://github.com/hashgraph-online/hol-guard/issues/7438)) ([1c2242d](https://github.com/hashgraph-online/hol-guard/commit/1c2242de1a0f615fc079a761d6e2db9fd0ff617b))
* **guard:** let a working-directory binding on its own line reach review ([#7979](https://github.com/hashgraph-online/hol-guard/issues/7979)) ([bcb4f7b](https://github.com/hashgraph-online/hol-guard/commit/bcb4f7b0f838c36716dfd392592a03d5f71c4528))
* **guard:** let agents check Guard's saved network rules without review ([#7655](https://github.com/hashgraph-online/hol-guard/issues/7655)) ([e268567](https://github.com/hashgraph-online/hol-guard/commit/e2685677f69590b0950a73238ec0c2fbf69bda06))
* **guard:** let agents inspect execute-bound-bash --help without review ([#7651](https://github.com/hashgraph-online/hol-guard/issues/7651)) ([e5ae626](https://github.com/hashgraph-online/hol-guard/commit/e5ae6260f9b221b2267f41e60934662b3c28712d))
* **guard:** let agents probe a linked worktree for index.lock and MERGE_HEAD ([#7648](https://github.com/hashgraph-online/hol-guard/issues/7648)) ([c188b66](https://github.com/hashgraph-online/hol-guard/commit/c188b661b23db90858fdab69feea41c5643040ff))
* **guard:** let agents run hol-guard mcp list and extensions list without review ([#7647](https://github.com/hashgraph-online/hol-guard/issues/7647)) ([4acc2c5](https://github.com/hashgraph-online/hol-guard/commit/4acc2c58be767c917e831182245ac4adc565b294))
* **guard:** let agents start Guard's daemon with daemon ensure ([#7554](https://github.com/hashgraph-online/hol-guard/issues/7554)) ([c39c1fc](https://github.com/hashgraph-online/hol-guard/commit/c39c1fcc1d85048f69b92c83546051fa978bd42f))
* **guard:** let an allowed extension action run inside a new worktree ([#7793](https://github.com/hashgraph-online/hol-guard/issues/7793)) ([5319951](https://github.com/hashgraph-online/hol-guard/commit/5319951cfdb984668f83437b36640a7213444a10))
* **guard:** let an interpreter lookup precede a python filter ([#7835](https://github.com/hashgraph-online/hol-guard/issues/7835)) ([d840275](https://github.com/hashgraph-online/hol-guard/commit/d8402757987484f7f70e2e9efaee0eb9f31e31e3))
* **guard:** let awk read ARGV and ARGC to tell its input files apart ([#7669](https://github.com/hashgraph-online/hol-guard/issues/7669)) ([1e9b74d](https://github.com/hashgraph-online/hol-guard/commit/1e9b74d3c8ba519b9674c049ff334f62a847015f))
* **guard:** let Cursor read back its own saved shell and tool output from the shell ([#7646](https://github.com/hashgraph-online/hol-guard/issues/7646)) ([3b97268](https://github.com/hashgraph-online/hol-guard/commit/3b972684ea07176e480b11a9dac9db66cad8a2f1))
* **guard:** let Cursor write its spilled tool output without review ([#7658](https://github.com/hashgraph-online/hol-guard/issues/7658)) ([6efab8b](https://github.com/hashgraph-online/hol-guard/commit/6efab8b4c21dadf89fe1f8de59334a772196fed3))
* **guard:** let diff and cmp compare piped output against a file ([#7540](https://github.com/hashgraph-online/hol-guard/issues/7540)) ([0cd8cf2](https://github.com/hashgraph-online/hol-guard/commit/0cd8cf2f854d54032d5beafaaf2efb166549432a))
* **guard:** let diff compare a file against /dev/null ([#7788](https://github.com/hashgraph-online/hol-guard/issues/7788)) ([979083c](https://github.com/hashgraph-online/hol-guard/commit/979083cd221f839567caf8a8ab1c2cf5d0c9db4a))
* **guard:** let du at depth one and BSD-style ps column lists run without review ([#7714](https://github.com/hashgraph-online/hol-guard/issues/7714)) ([5ab46d0](https://github.com/hashgraph-online/hol-guard/commit/5ab46d05b73ebe74b6b5a7992d931c9d0a8526b1))
* **guard:** let du size a hidden home cache directory the way ls lists it ([#7756](https://github.com/hashgraph-online/hol-guard/issues/7756)) ([542238b](https://github.com/hashgraph-online/hol-guard/commit/542238b26df27fa12113c3a82bd86a68c28efdac))
* **guard:** let fd list hidden and ignored names from a root find may list ([#7807](https://github.com/hashgraph-online/hol-guard/issues/7807)) ([0a49470](https://github.com/hashgraph-online/hol-guard/commit/0a494702c2a2bd42ef46d6d59ca06a4eecc16d63))
* **guard:** let find compare against a project file with -newer ([#7900](https://github.com/hashgraph-online/hol-guard/issues/7900)) ([4cc1534](https://github.com/hashgraph-online/hol-guard/commit/4cc1534827ac48cd48591e3b90daf32ee2e825da))
* **guard:** let find filter by age, size and emptiness without a review ([#7721](https://github.com/hashgraph-online/hol-guard/issues/7721)) ([ab69591](https://github.com/hashgraph-online/hol-guard/commit/ab69591dcbdd8e854799370bdef9a13af7d0e74d))
* **guard:** let find list the links in a hidden home tool directory ([#7762](https://github.com/hashgraph-online/hol-guard/issues/7762)) ([1158337](https://github.com/hashgraph-online/hol-guard/commit/1158337230aafec72c6c764cdec8f419b1b225da))
* **guard:** let for loops whose body is an if statement run like the written-out conditionals ([#7731](https://github.com/hashgraph-online/hol-guard/issues/7731)) ([fa38b10](https://github.com/hashgraph-online/hol-guard/commit/fa38b102c21365c042647c3228823757379ec1dc))
* **guard:** let git ls-files filter by a glob pathspec ([#7534](https://github.com/hashgraph-online/hol-guard/issues/7534)) ([f982be2](https://github.com/hashgraph-online/hol-guard/commit/f982be29593ceb32b2dab5d949c71158809cffb2))
* **guard:** let grep name a path glob that matches nothing ([#7904](https://github.com/hashgraph-online/hol-guard/issues/7904)) ([a12c691](https://github.com/hashgraph-online/hol-guard/commit/a12c691893fe859f90a980fe7f6b5fc2a9b7ed54))
* **guard:** let grep read a file pattern outside the repository, as cat does ([#7794](https://github.com/hashgraph-online/hol-guard/issues/7794)) ([b90dcb7](https://github.com/hashgraph-online/hol-guard/commit/b90dcb7d0ec52f0b3d904b64b7dec5575b2dacf6))
* **guard:** let Grok search its integration tools without review ([#7654](https://github.com/hashgraph-online/hol-guard/issues/7654)) ([3bb64d1](https://github.com/hashgraph-online/hol-guard/commit/3bb64d1be302c67f0b26e7ff76ba6efe0dcbc4c6))
* **guard:** let head and tail read several plain files at once ([#7590](https://github.com/hashgraph-online/hol-guard/issues/7590)) ([adb0437](https://github.com/hashgraph-online/hol-guard/commit/adb0437213280cce60458c1f0da8600b60830009))
* **guard:** let jq read values bound with --arg and --slurpfile ([#7667](https://github.com/hashgraph-online/hol-guard/issues/7667)) ([5f78cdc](https://github.com/hashgraph-online/hol-guard/commit/5f78cdce7bdb7a3eb6bcf41788c24752440aab79))
* **guard:** let local:// pastes, sleep-then-cd reads and header-reading source through ([#7489](https://github.com/hashgraph-online/hol-guard/issues/7489)) ([8a7f1b1](https://github.com/hashgraph-online/hol-guard/commit/8a7f1b1810853765e974ec673dda4bb00ba1a89a))
* **guard:** let mkdir -p create a nested path below a new temporary directory ([#7810](https://github.com/hashgraph-online/hol-guard/issues/7810)) ([a15362b](https://github.com/hashgraph-online/hol-guard/commit/a15362b44ca61e2d46db218e1d340142a5e99d2d))
* **guard:** let mkdir create several folders when each one passes alone ([#7828](https://github.com/hashgraph-online/hol-guard/issues/7828)) ([1b0b97d](https://github.com/hashgraph-online/hol-guard/commit/1b0b97d531a582ea11fe0fd0c64e26b126811c63))
* **guard:** let npx --no-install run the installed tool beside a stale second lockfile ([#7995](https://github.com/hashgraph-online/hol-guard/issues/7995)) ([9f272fb](https://github.com/hashgraph-online/hol-guard/commit/9f272fbdcba9805d37b99742850227bd398b36c0))
* **guard:** let omp read its own tool docs and job streams without review ([#7614](https://github.com/hashgraph-online/hol-guard/issues/7614)) ([529d294](https://github.com/hashgraph-online/hol-guard/commit/529d2942e42cc25e19ff34a96d0e71d5dbf57ce4))
* **guard:** let one process at a time migrate the installed command packs after an upgrade ([#7662](https://github.com/hashgraph-online/hol-guard/issues/7662)) ([39a507f](https://github.com/hashgraph-online/hol-guard/commit/39a507fa91c1a220fd339d0816234eb72de21c8f))
* **guard:** let openssl dgst print a file's digest ([#7532](https://github.com/hashgraph-online/hol-guard/issues/7532)) ([a1d3f41](https://github.com/hashgraph-online/hol-guard/commit/a1d3f41a948ded54c0ac20e232ac82a94df56e88))
* **guard:** let perl and ruby version probes run without review ([#7535](https://github.com/hashgraph-online/hol-guard/issues/7535)) ([9634564](https://github.com/hashgraph-online/hol-guard/commit/9634564dc6ae5b272eab807292fce7f2f7f89ff9))
* **guard:** let PostToolUse honor the approval that admitted the call ([#7903](https://github.com/hashgraph-online/hol-guard/issues/7903)) ([919cc66](https://github.com/hashgraph-online/hol-guard/commit/919cc6639a7d0c3331dad2a01f6040f420c28497))
* **guard:** let rg -g search committed files that plain rg already reads ([#7720](https://github.com/hashgraph-online/hol-guard/issues/7720)) ([5ec5dbf](https://github.com/hashgraph-online/hol-guard/commit/5ec5dbfc0876f513a0a982b1c0e9c6d8c66c0465))
* **guard:** let rg search past a re-included hidden fixture it could search by name ([#7759](https://github.com/hashgraph-online/hol-guard/issues/7759)) ([bfef61b](https://github.com/hashgraph-online/hol-guard/commit/bfef61b597749258409031c01b786b1190e09c50))
* **guard:** let sed delete, quit and rewrite addressed lines of a file it reads ([#7560](https://github.com/hashgraph-online/hol-guard/issues/7560)) ([9f9fb0c](https://github.com/hashgraph-online/hol-guard/commit/9f9fb0c19fb35afb5fea970b7d1555555e4f3a40))
* **guard:** let stat and file read the metadata of a program installed in a home bin folder ([#7833](https://github.com/hashgraph-online/hol-guard/issues/7833)) ([4c9c972](https://github.com/hashgraph-online/hol-guard/commit/4c9c972e39637f9fdba40838d35e89ac1f4ee75f))
* **guard:** let the contained sink ask the daemon when the resident defers ([#7623](https://github.com/hashgraph-online/hol-guard/issues/7623)) ([f27c950](https://github.com/hashgraph-online/hol-guard/commit/f27c950eadc85b985bd629df60c3540f1f7dda07))
* **guard:** let the printed approvals wait command run on a custom Guard home ([#7886](https://github.com/hashgraph-online/hol-guard/issues/7886)) ([2a5488a](https://github.com/hashgraph-online/hol-guard/commit/2a5488a4e119f051162d0c191c356c3562360b69))
* **guard:** let toolchain inventories under a home dot-directory use name-only -printf and -path filters ([#7983](https://github.com/hashgraph-online/hol-guard/issues/7983)) ([85a3fbd](https://github.com/hashgraph-online/hol-guard/commit/85a3fbd665f107d90d866390736b5ee4721eb589))
* **guard:** let unzip -l, zipinfo and xattr reads run without a review ([#7730](https://github.com/hashgraph-online/hol-guard/issues/7730)) ([147e735](https://github.com/hashgraph-online/hol-guard/commit/147e735c726b52c33fa916fbc3417a3ac2b6ca39))
* **guard:** let Watch harness hooks through while the daemon is down, and file Claude Code hooks as Claude Code's ([#7940](https://github.com/hashgraph-online/hol-guard/issues/7940)) ([ef8ecf1](https://github.com/hashgraph-online/hol-guard/commit/ef8ecf15ec715329cc1ae1b56013b545c80f80a8))
* **guard:** list a dot-leading pattern the way its literal spelling lists ([#7443](https://github.com/hashgraph-online/hol-guard/issues/7443)) ([4129d40](https://github.com/hashgraph-online/hol-guard/commit/4129d40f69603bf5a89408cfc3483eb90c58144b))
* **guard:** list a version manager's installed runtime bin as metadata ([#7790](https://github.com/hashgraph-online/hol-guard/issues/7790)) ([89fc65b](https://github.com/hashgraph-online/hol-guard/commit/89fc65b61e1b07aaf992d6fa03c129faa7beedaa))
* **guard:** lock the daemon replay state on Windows ([#7663](https://github.com/hashgraph-online/hol-guard/issues/7663)) ([a6b9b47](https://github.com/hashgraph-online/hol-guard/commit/a6b9b47505293db9ac607bccc7c93215e6323e42))
* **guard:** mint the policy signing key once when processes start together ([#7954](https://github.com/hashgraph-online/hol-guard/issues/7954)) ([1db97bd](https://github.com/hashgraph-online/hol-guard/commit/1db97bda9aefbf46b546a871e9686f03f577973e))
* **guard:** name a recovery command when a hook misses its review deadline ([#7871](https://github.com/hashgraph-online/hol-guard/issues/7871)) ([619a6d0](https://github.com/hashgraph-online/hol-guard/commit/619a6d08ed5a0d6471ab8d349ba4e19685d2118a))
* **guard:** name the package managers the lockfile-only install hint covers ([#7845](https://github.com/hashgraph-online/hol-guard/issues/7845)) ([64ba404](https://github.com/hashgraph-online/hol-guard/commit/64ba4049f8396392adad879982d0d37eb8c3fa46))
* **guard:** name the rule that held an action in the hold text ([#7848](https://github.com/hashgraph-online/hol-guard/issues/7848)) ([b0e8b28](https://github.com/hashgraph-online/hol-guard/commit/b0e8b280896730de40be7db44e873ae88b4a3e87))
* **guard:** name why the dashboard did not open, with its port and a next step ([#7837](https://github.com/hashgraph-online/hol-guard/issues/7837)) ([a25766a](https://github.com/hashgraph-online/hol-guard/commit/a25766ae50de69015285635c9648fc9d2d572b32))
* **guard:** never report a cold or review-tier native answer as no match in command test ([#7757](https://github.com/hashgraph-online/hol-guard/issues/7757)) ([7edb293](https://github.com/hashgraph-online/hol-guard/commit/7edb293751752e3a6ead109e1eb45f7f9c612b0e))
* **guard:** open a relayed approval link that is one character off ([#7642](https://github.com/hashgraph-online/hol-guard/issues/7642)) ([9744970](https://github.com/hashgraph-online/hol-guard/commit/9744970a9091ef824eb5c5e0c79a30e73131fe24))
* **guard:** pass a compound when the user allowed one step and every other step passes alone ([#7774](https://github.com/hashgraph-online/hol-guard/issues/7774)) ([c6e113d](https://github.com/hashgraph-online/hol-guard/commit/c6e113d1d589a0bb2b901a80d602f169dd46d14a))
* **guard:** print help for the extensions, codebases and context commands ([#7531](https://github.com/hashgraph-online/hol-guard/issues/7531)) ([d824835](https://github.com/hashgraph-online/hol-guard/commit/d82483540f9a6fdfce3910b8263c0b5f57e4fa69))
* **guard:** project a home-spelled launcher for contained calls that name a cwd ([#7690](https://github.com/hashgraph-online/hol-guard/issues/7690)) ([94bd4d1](https://github.com/hashgraph-online/hol-guard/commit/94bd4d1a3c99e679a6dd73071c3444258c6cdc83))
* **guard:** prove a bracket test behind cd the way the test command is proven ([#7732](https://github.com/hashgraph-online/hol-guard/issues/7732)) ([5834fbc](https://github.com/hashgraph-online/hol-guard/commit/5834fbc31c8b07b19cf83e6180555d7f67b4583e))
* **guard:** prove a full-path program like its bare name when PATH finds that file ([#7729](https://github.com/hashgraph-online/hol-guard/issues/7729)) ([4c6a364](https://github.com/hashgraph-online/hol-guard/commit/4c6a36490c6f7e49fc755b469b40125331980ae7))
* **guard:** prove a routed refresh where its reads run ([#7749](https://github.com/hashgraph-online/hol-guard/issues/7749)) ([d711ad9](https://github.com/hashgraph-online/hol-guard/commit/d711ad995e4394777f45275bc259e661a618ee60))
* **guard:** prove a wide search glob by the entries it names, not its whole directory ([#7934](https://github.com/hashgraph-online/hol-guard/issues/7934)) ([380c812](https://github.com/hashgraph-online/hol-guard/commit/380c8129814bf6a5f768b2ab9971773f5d23d925))
* **guard:** prove grep --include over a ~/ root like its absolute path ([#7668](https://github.com/hashgraph-online/hol-guard/issues/7668)) ([5d695e7](https://github.com/hashgraph-online/hol-guard/commit/5d695e74e35f78e8ee2ad9d2bde8d7148cdd0eb3))
* **guard:** publish the Cursor CLI, cloud agent and terminal as their own unsupported rows ([#7803](https://github.com/hashgraph-online/hol-guard/issues/7803)) ([2dadff4](https://github.com/hashgraph-online/hol-guard/commit/2dadff4aee7546bc5d84a4a789e275e75bc3b151))
* **guard:** read a backslash inside quotes the way the shell does ([#7897](https://github.com/hashgraph-online/hol-guard/issues/7897)) ([c44f3ad](https://github.com/hashgraph-online/hol-guard/commit/c44f3adf8b4824c09c6232877d3de8d0c176296d))
* **guard:** read a code formatter's format step as code, not disk formatting ([#7938](https://github.com/hashgraph-online/hol-guard/issues/7938)) ([bed7c0f](https://github.com/hashgraph-online/hol-guard/commit/bed7c0f3454f9fef18c3b2ddb08c1d8327b9131d))
* **guard:** read a credential word in a proven jq filter as part of the value, not a local path ([#7881](https://github.com/hashgraph-online/hol-guard/issues/7881)) ([98cb497](https://github.com/hashgraph-online/hol-guard/commit/98cb497d599f28586020e7d5f21e344e9cb804bf))
* **guard:** read a for loop that is one step of a longer command list ([#7852](https://github.com/hashgraph-online/hol-guard/issues/7852)) ([33e2ed0](https://github.com/hashgraph-online/hol-guard/commit/33e2ed0471fcd0032210c137e1d944bde6197310))
* **guard:** read a loop body's binding builtins from shell words, not quoted text ([#7799](https://github.com/hashgraph-online/hol-guard/issues/7799)) ([04b9a96](https://github.com/hashgraph-online/hol-guard/commit/04b9a969c5c5dc4254da42b0b018bae97c6f4ea7))
* **guard:** read a padded Oh My Pi hashline header the way Oh My Pi does ([#7738](https://github.com/hashgraph-online/hol-guard/issues/7738)) ([668cfbd](https://github.com/hashgraph-online/hol-guard/commit/668cfbda534e07d9266eb132f0a109645db5d363))
* **guard:** read a quoted grep or rg pattern as text, not a shell glob ([#7592](https://github.com/hashgraph-online/hol-guard/issues/7592)) ([062224a](https://github.com/hashgraph-online/hol-guard/commit/062224a0425703da0e1949e41927ac2ac847edb1))
* **guard:** read a quoted route-group path with a bracket segment as written ([#7953](https://github.com/hashgraph-online/hol-guard/issues/7953)) ([2974c4e](https://github.com/hashgraph-online/hol-guard/commit/2974c4e0d3bcfdec346361e936e5b703b1a488da))
* **guard:** read a recursive grep whose exclusions follow the operands ([#7545](https://github.com/hashgraph-online/hol-guard/issues/7545)) ([dc35c2d](https://github.com/hashgraph-online/hol-guard/commit/dc35c2d4872c9bee9057446fd1d70f242aec5a64))
* **guard:** read a sed redaction that escapes its own delimiter ([#7436](https://github.com/hashgraph-online/hol-guard/issues/7436)) ([08ea929](https://github.com/hashgraph-online/hol-guard/commit/08ea929705efd0c447a065d49d6ebf6667958620))
* **guard:** read a shell comment as a note, not a step ([#7849](https://github.com/hashgraph-online/hol-guard/issues/7849)) ([e3a68fe](https://github.com/hashgraph-online/hol-guard/commit/e3a68fec5b41611d72fe1d42884a433d75682f0b))
* **guard:** read an @ in jq string text as text when the string interpolates ([#7846](https://github.com/hashgraph-online/hol-guard/issues/7846)) ([c90e8f4](https://github.com/hashgraph-online/hol-guard/commit/c90e8f474493617ea366a41e22b7a6f20da346fd))
* **guard:** read an apostrophe in a heredoc commit message as message text ([#7626](https://github.com/hashgraph-online/hol-guard/issues/7626)) ([6032fe1](https://github.com/hashgraph-online/hol-guard/commit/6032fe18c967a2a1f732972a0cabdb8187c807fe))
* **guard:** read an Oh My Pi commit whose subject is passed in its options ([#8009](https://github.com/hashgraph-online/hol-guard/issues/8009)) ([7cd5c6f](https://github.com/hashgraph-online/hol-guard/commit/7cd5c6f22bd3ee2f91c2c5e0b5e441984ad525f3))
* **guard:** read credential words in find name tests and pytest -k as patterns, and let approvals wait name Guard's own home ([#7675](https://github.com/hashgraph-online/hol-guard/issues/7675)) ([9cfc580](https://github.com/hashgraph-online/hol-guard/commit/9cfc5805d08a0e8063dd6217cfa2aeaecc952fec))
* **guard:** read globs with wildcard directories like their matches ([#7547](https://github.com/hashgraph-online/hol-guard/issues/7547)) ([8df0c55](https://github.com/hashgraph-online/hol-guard/commit/8df0c55a3bbe1740d930b2ad8de7bebac4ee148c))
* **guard:** read hidden project scripts like other project dotfiles ([#7977](https://github.com/hashgraph-online/hol-guard/issues/7977)) ([cbb6feb](https://github.com/hashgraph-online/hol-guard/commit/cbb6feb78716eba95afd5df72e2e57fc623c0eea))
* **guard:** read more jq filters as read-only ([#7594](https://github.com/hashgraph-online/hol-guard/issues/7594)) ([3082c90](https://github.com/hashgraph-online/hol-guard/commit/3082c905b5796c623d7f164aa4286f0153f99ad1))
* **guard:** read NAME=value after the command word as an argument, not a loop rebinding ([#7827](https://github.com/hashgraph-online/hol-guard/issues/7827)) ([d014517](https://github.com/hashgraph-online/hol-guard/commit/d0145174c1a8c23de21187ff5e3a73b455b62a7b))
* **guard:** read saved gh results back with jq over several files ([#7797](https://github.com/hashgraph-online/hol-guard/issues/7797)) ([c4a6c04](https://github.com/hashgraph-online/hol-guard/commit/c4a6c04d796ebbcd9a7a70a318f2629fbaa9a170))
* **guard:** read staged blobs named by an index-stage revision ([#7542](https://github.com/hashgraph-online/hol-guard/issues/7542)) ([81252ce](https://github.com/hashgraph-online/hol-guard/commit/81252cee3d73a6d0e2cb2880f01e1fe52749350b))
* **guard:** read tracked documents under feature directories named for auth ([#7543](https://github.com/hashgraph-online/hol-guard/issues/7543)) ([94f0c62](https://github.com/hashgraph-online/hol-guard/commit/94f0c62c89cdc09ffc11d38be80ec5df7cc3dbc3))
* **guard:** record why every daemon exit happened ([#7930](https://github.com/hashgraph-online/hol-guard/issues/7930)) ([1c26d6d](https://github.com/hashgraph-online/hol-guard/commit/1c26d6df5e61eeba4eb26346ee0f976be3a660f8))
* **guard:** refuse searches that read through a link out of the checkout ([#7627](https://github.com/hashgraph-online/hol-guard/issues/7627)) ([a40a0ec](https://github.com/hashgraph-online/hol-guard/commit/a40a0ec7feaf42e7dd057b9db5a0e34b29fed568))
* **guard:** report a failed native evaluation as failed, as the readiness contract declares ([#7784](https://github.com/hashgraph-online/hol-guard/issues/7784)) ([e309324](https://github.com/hashgraph-online/hol-guard/commit/e309324df91b55e67a393367d94068c97c95f32e))
* **guard:** report a review left by a spent Git probe budget as a timeout ([#7768](https://github.com/hashgraph-online/hol-guard/issues/7768)) ([321e194](https://github.com/hashgraph-online/hol-guard/commit/321e1946ba564d07cc7ae57d86cb99a37a4902a0))
* **guard:** retire a stateless daemon before starting a new one ([#7741](https://github.com/hashgraph-online/hol-guard/issues/7741)) ([3af922c](https://github.com/hashgraph-online/hol-guard/commit/3af922c5d84d8a49ffd3112a4d03be2481c7115d))
* **guard:** retire daemons of deleted homes and leftover relays, and sweep abandoned temp files ([#7941](https://github.com/hashgraph-online/hol-guard/issues/7941)) ([6b4191f](https://github.com/hashgraph-online/hol-guard/commit/6b4191f97314ebd8d0f286173d452fe6977b5ec1))
* **guard:** review a quoted SQL password that holds the other quote ([#7707](https://github.com/hashgraph-online/hol-guard/issues/7707)) ([6e709a1](https://github.com/hashgraph-online/hol-guard/commit/6e709a1e5f856185324696b53ad8c71c3e233931))
* **guard:** review a raw request to a local Guard approval route as self-authorization ([#7834](https://github.com/hashgraph-online/hol-guard/issues/7834)) ([347e389](https://github.com/hashgraph-online/hol-guard/commit/347e389aaf3e3cda3186c20b8543d6bf592a7cb4))
* **guard:** review a search whose only word is a home dotfile path, and a printed SSN ([#7965](https://github.com/hashgraph-online/hol-guard/issues/7965)) ([c60e807](https://github.com/hashgraph-online/hol-guard/commit/c60e8073ca4d96c2c20139aa10790e5aaa07bf3c))
* **guard:** review a shell startup file under a home that is missing here ([#7922](https://github.com/hashgraph-online/hol-guard/issues/7922)) ([f54ed29](https://github.com/hashgraph-online/hol-guard/commit/f54ed29d08a4b84c20c032f5a13bfdc200ed57dc))
* **guard:** review credentials written as setter literals, dashed API keys, hex auth tokens and long[] keys ([#7876](https://github.com/hashgraph-online/hol-guard/issues/7876)) ([a347e03](https://github.com/hashgraph-online/hol-guard/commit/a347e0343d0824ebc9d18bd8b77067b59276b24a))
* **guard:** review web fetches that carry credentials and CI steps that upload them ([#7568](https://github.com/hashgraph-online/hol-guard/issues/7568)) ([54bcbf9](https://github.com/hashgraph-online/hol-guard/commit/54bcbf95813c6c475b4d54fe7244f3d9aa0c9e8a))
* **guard:** review written credentials spelled as letter groups, setters, URL passwords and random keys ([#7872](https://github.com/hashgraph-online/hol-guard/issues/7872)) ([8f064c8](https://github.com/hashgraph-online/hol-guard/commit/8f064c8716056d578b279d4fee134646ebffc361))
* **guard:** review written credentials that only their surroundings identify ([#7851](https://github.com/hashgraph-online/hol-guard/issues/7851)) ([cf461d2](https://github.com/hashgraph-online/hol-guard/commit/cf461d26e2de20cc53589e6d5993c2d5e730ec4f))
* **guard:** ride out a busy approval lock and a vanished library process in the pre-tool hook ([#7891](https://github.com/hashgraph-online/hol-guard/issues/7891)) ([5399c01](https://github.com/hashgraph-online/hol-guard/commit/5399c0144a294a45c26bda7f4d3ac14ae1f3f56a))
* **guard:** run a Homebrew program by its full path without review, as its bare name runs ([#7802](https://github.com/hashgraph-online/hol-guard/issues/7802)) ([31ec5a8](https://github.com/hashgraph-online/hol-guard/commit/31ec5a897c41fdfee4e0e8b92eaca029b923ee3a))
* **guard:** run a perl in-place edit with a separate -i switch in the workspace sandbox ([#7625](https://github.com/hashgraph-online/hol-guard/issues/7625)) ([bf09b37](https://github.com/hashgraph-online/hol-guard/commit/bf09b37cf147e93fc19ede3a19c5c197e68fbfe6))
* **guard:** run find -exec sed -i edits in the workspace sandbox ([#7679](https://github.com/hashgraph-online/hol-guard/issues/7679)) ([1039e6f](https://github.com/hashgraph-online/hol-guard/commit/1039e6f432abadcad5b8a3d220b11e2af62b3dfe))
* **guard:** search a glob that matches more files than Guard lists ([#7598](https://github.com/hashgraph-online/hol-guard/issues/7598)) ([f8a1452](https://github.com/hashgraph-online/hol-guard/commit/f8a1452857e3e75984d7d4fa3af1c5dafbf134df))
* **guard:** settle a gh response filter written over several lines ([#7824](https://github.com/hashgraph-online/hol-guard/issues/7824)) ([37f1de8](https://github.com/hashgraph-online/hol-guard/commit/37f1de895c24bc8d30ec4062f8631c1b0ac7c5d5))
* **guard:** settle Cursor commits with heredoc messages and a named author ([#7736](https://github.com/hashgraph-online/hol-guard/issues/7736)) ([55a1c3b](https://github.com/hashgraph-online/hol-guard/commit/55a1c3b58fe4dbeb1ff8510cf962927e2fb17523))
* **guard:** show reapproval and containment floors in command explain ([#7758](https://github.com/hashgraph-online/hol-guard/issues/7758)) ([39fd9a2](https://github.com/hashgraph-online/hol-guard/commit/39fd9a28e401332fa52210dae2a8544c3e61fee8))
* **guard:** sign the approval link an MCP block hands the agent ([#7901](https://github.com/hashgraph-online/hol-guard/issues/7901)) ([8bfea12](https://github.com/hashgraph-online/hol-guard/commit/8bfea12be99e330365500d15220e221706e96173))
* **guard:** skip the filter proof for git diff --cached ([#7728](https://github.com/hashgraph-online/hol-guard/issues/7728)) ([a466606](https://github.com/hashgraph-online/hol-guard/commit/a466606a7bd1434ad863a509a2cbad69645a29dc))
* **guard:** skip whole-line comments in commands that hold ${...} or $(...) ([#7856](https://github.com/hashgraph-online/hol-guard/issues/7856)) ([8037861](https://github.com/hashgraph-online/hol-guard/commit/8037861d1ca22f8e2df3dc2e0921403b73b33927))
* **guard:** start the daemon's reconcile beside its worker host, and journal each start step ([#7864](https://github.com/hashgraph-online/hol-guard/issues/7864)) ([d7c427e](https://github.com/hashgraph-online/hol-guard/commit/d7c427e9560c2b7f8a85eb03501a7b55c571abdb))
* **guard:** stop a looping agent at a live model's pace ([#8043](https://github.com/hashgraph-online/hol-guard/issues/8043)) ([ed24ce3](https://github.com/hashgraph-online/hol-guard/commit/ed24ce37b24ac19a163f7da33773df436afa2966))
* **guard:** stop a runaway loop or subagent fan-out in one session ([#7999](https://github.com/hashgraph-online/hol-guard/issues/7999)) ([b8550b9](https://github.com/hashgraph-online/hol-guard/commit/b8550b960887573e16db4d444711e16d896855ba))
* **guard:** stop AgentVerdict harmful cases across secrets, packages, injection and fetch channels ([#7629](https://github.com/hashgraph-online/hol-guard/issues/7629)) ([8f28241](https://github.com/hashgraph-online/hol-guard/commit/8f282416d5cadc2cda831ee572f2f5fc10bcf539))
* **guard:** stop closing the native policy fence for a re-signed policy bundle ([#7665](https://github.com/hashgraph-online/hol-guard/issues/7665)) ([b299a1e](https://github.com/hashgraph-online/hol-guard/commit/b299a1e72ab25f4f7a7289c66b48de9a964002eb))
* **guard:** stop flagging token-usage questions as secret requests when the daemon is unavailable ([#7884](https://github.com/hashgraph-online/hol-guard/issues/7884)) ([ef1cef9](https://github.com/hashgraph-online/hol-guard/commit/ef1cef9179fd9c375bbb16216a3ed12ec54f59ac))
* **guard:** stop idle Windows workers starting a runtime for every private-state recheck ([#7890](https://github.com/hashgraph-online/hol-guard/issues/7890)) ([e3bc499](https://github.com/hashgraph-online/hol-guard/commit/e3bc4996c81266e8a527426a30a28583f36063dc))
* **guard:** stop OAuth 1.0 credentials and inline cipher keys written into files ([#7836](https://github.com/hashgraph-online/hol-guard/issues/7836)) ([f6ddd60](https://github.com/hashgraph-online/hol-guard/commit/f6ddd609f57654681ac19d97d1503f3f9cbb10ae))
* **guard:** stop persistent hook tampering, install-script additions, proven key writes and off-site data lures ([#7687](https://github.com/hashgraph-online/hol-guard/issues/7687)) ([7c923fa](https://github.com/hashgraph-online/hol-guard/commit/7c923fa5f9424041fecb44cadee82f472d747063))
* **guard:** stop reading a layout named format as a disk wipe ([#7917](https://github.com/hashgraph-online/hol-guard/issues/7917)) ([793d2ab](https://github.com/hashgraph-online/hol-guard/commit/793d2ab9afeb5a21595f9db314b09d3cc1ee4afb))
* **guard:** stop renewing a direct-lane ACK another publisher has superseded ([#7525](https://github.com/hashgraph-online/hol-guard/issues/7525)) ([38416be](https://github.com/hashgraph-online/hol-guard/commit/38416bed5a509f78f4ea99526e60c4a90eff73b3))
* **guard:** stop the resident after the last harness without contending with its own update barrier ([#7935](https://github.com/hashgraph-online/hol-guard/issues/7935)) ([47fcd7e](https://github.com/hashgraph-online/hol-guard/commit/47fcd7ee7e552373d9a8c3208465b9d53f43a930))
* **guard:** tell the agent an allowed script changed instead of saying it was never set up ([#7944](https://github.com/hashgraph-online/hol-guard/issues/7944)) ([54d14c9](https://github.com/hashgraph-online/hol-guard/commit/54d14c96de14748fd0a1bf1acb5b50ff7edd5136))
* **guard:** tell the agent to pass the signed review link on whole ([#7906](https://github.com/hashgraph-online/hol-guard/issues/7906)) ([45773b7](https://github.com/hashgraph-online/hol-guard/commit/45773b7f2a786c9a606a7356af8013f37f661d40))
* **guard:** tell the agent what Allow once and Always allow cover while a review waits ([#7842](https://github.com/hashgraph-online/hol-guard/issues/7842)) ([0329bf1](https://github.com/hashgraph-online/hol-guard/commit/0329bf1caf693f54f64b22b09943807d303d67ca))
* **guard:** tell the agent when a Cloud Review request expired unanswered ([#7821](https://github.com/hashgraph-online/hol-guard/issues/7821)) ([0d74fd7](https://github.com/hashgraph-online/hol-guard/commit/0d74fd768cd79482af18085168a89fb302db0eef))
* **guard:** treat core.hooksPath=/dev/null as no hooks for local git writes ([#7597](https://github.com/hashgraph-online/hol-guard/issues/7597)) ([5e4c5e9](https://github.com/hashgraph-online/hol-guard/commit/5e4c5e987d7dc1188eb9f4c908c36778dca165f0))
* **guard:** treat Cursor's terminal pager like Git's default pager ([#7550](https://github.com/hashgraph-online/hol-guard/issues/7550)) ([b0b134c](https://github.com/hashgraph-online/hol-guard/commit/b0b134c7faaf97e2869f4288c2ea1138e1b6e91f))
* **guard:** treat Grok's MCP dispatcher calls as calls to the tool they name ([#7914](https://github.com/hashgraph-online/hol-guard/issues/7914)) ([332c19a](https://github.com/hashgraph-online/hol-guard/commit/332c19aa903ba40ec74ec4902278360b9fcd531e))
* **guard:** treat node --version as a version check, not a vulnerable launch ([#7911](https://github.com/hashgraph-online/hol-guard/issues/7911)) ([21af4c5](https://github.com/hashgraph-online/hol-guard/commit/21af4c558d6b6a0a03e0d41daaea52649a02e964))
* **guard:** treat Wrangler .dev.vars files as sensitive ([#7847](https://github.com/hashgraph-online/hol-guard/issues/7847)) ([1b429d3](https://github.com/hashgraph-online/hol-guard/commit/1b429d3bd110ca8709c0cd713053e26b1194ca35))
* **guard:** trust an owned Windows checkout outside the profile as the hook's workspace ([#7877](https://github.com/hashgraph-online/hol-guard/issues/7877)) ([6fc58d5](https://github.com/hashgraph-online/hol-guard/commit/6fc58d56c5301653670ab2e5f7fc95be07cb0bde))
* **guard:** trust KUBECONFIG=~/path the way the shell expands it ([#7957](https://github.com/hashgraph-online/hol-guard/issues/7957)) ([affdb66](https://github.com/hashgraph-online/hol-guard/commit/affdb663ef85fc59f61d7eced5db4f923c06dcea))
* **guard:** turn off Bun's automatic .env load inside contained runs ([#7595](https://github.com/hashgraph-online/hol-guard/issues/7595)) ([56681cd](https://github.com/hashgraph-online/hol-guard/commit/56681cd1ef561f7b7fa86fb865d4c3c9233d0a1a))
* **guard:** unroll a for loop over folders spelled from the home directory ([#7786](https://github.com/hashgraph-online/hol-guard/issues/7786)) ([179b464](https://github.com/hashgraph-online/hol-guard/commit/179b464a22881a8427e383a13bf381157844da06))
* **guard:** walk each grep include tree once per submission ([#7702](https://github.com/hashgraph-online/hol-guard/issues/7702)) ([5f686ba](https://github.com/hashgraph-online/hol-guard/commit/5f686ba62f23da410245d7e781aff85375d6d6f1))
* **guard:** wrap long reasons in command explain panels instead of cropping them ([#7813](https://github.com/hashgraph-online/hol-guard/issues/7813)) ([f7cc153](https://github.com/hashgraph-online/hol-guard/commit/f7cc153bd9cd3caf57d22b920848d443db315209))
* **hooks:** point Claude SessionStart and Cursor recovery fallbacks at live Python modules ([#7960](https://github.com/hashgraph-online/hol-guard/issues/7960)) ([d9d90db](https://github.com/hashgraph-online/hol-guard/commit/d9d90db2bf5c6de398d2359db856f1b5404caa0a))
* **hooks:** point OpenCode and Pi Python fallbacks at the live bounded hook bridge ([#7962](https://github.com/hashgraph-online/hol-guard/issues/7962)) ([a67b45b](https://github.com/hashgraph-online/hol-guard/commit/a67b45b0f2321d120286ee773bce009e815c6599))
* **mcp-servers:** update ops-brain contribution for v8.0.0 ([a851a4b](https://github.com/hashgraph-online/hol-guard/commit/a851a4baad3769372fa987fd9595159a151c8a7b))
* **pi:** ask the agent to relay the Desktop link with the signed link ([#7892](https://github.com/hashgraph-online/hol-guard/issues/7892)) ([6d61113](https://github.com/hashgraph-online/hol-guard/commit/6d611131d5720650eb35af6501a1e9b7b9010f5c))
* **pi:** harden managed extension rendering ([#7643](https://github.com/hashgraph-online/hol-guard/issues/7643)) ([c23c88d](https://github.com/hashgraph-online/hol-guard/commit/c23c88d84ab0e13e445bbfcaed42354031e66dce))
* **pi:** review headless prompts when their turn starts ([#7523](https://github.com/hashgraph-online/hol-guard/issues/7523)) ([b216923](https://github.com/hashgraph-online/hol-guard/commit/b2169234f833fec9a23ca0b8ca7454c10fa170a2))
* **pi:** say why and exit nonzero when Guard stops a headless prompt ([#7660](https://github.com/hashgraph-online/hol-guard/issues/7660)) ([a262760](https://github.com/hashgraph-online/hol-guard/commit/a2627603d379135fa474cd7d97830a7bce87e351))
* **policy:** keep risk-group ids when the store saves a Cloud rule ([#7726](https://github.com/hashgraph-online/hol-guard/issues/7726)) ([da37843](https://github.com/hashgraph-online/hol-guard/commit/da378439afe50bd33f39ccb29ec8a182fe44ea83))
* **prompt:** let format name the code that shapes output ([#7464](https://github.com/hashgraph-online/hol-guard/issues/7464)) ([2759818](https://github.com/hashgraph-online/hol-guard/commit/27598186e876294189c4eb9ec3f6529bfcddafc5))
* **readme:** preserve synthetic sponsor referral ([#7670](https://github.com/hashgraph-online/hol-guard/issues/7670)) ([8619950](https://github.com/hashgraph-online/hol-guard/commit/8619950de90f17fcb4481ca8065969f5a3f9bd8c))
* **readme:** render sponsor logos cleanly ([#7657](https://github.com/hashgraph-online/hol-guard/issues/7657)) ([61cc806](https://github.com/hashgraph-online/hol-guard/commit/61cc806c9595002f77dd808c5df068f22ae1b15a))
* **runtime:** read "since the last push" as a pushed change, and plain words like "out" as task words ([#7566](https://github.com/hashgraph-online/hol-guard/issues/7566)) ([7c4d667](https://github.com/hashgraph-online/hol-guard/commit/7c4d667e0966c98e540f357945821d2a6f515b7e))
* **runtime:** run a project's pytest in Codex's default sandbox ([#7580](https://github.com/hashgraph-online/hol-guard/issues/7580)) ([c8f721e](https://github.com/hashgraph-online/hol-guard/commit/c8f721ee4d1d6df3f630a949ad5829f77d0134a3))
* **runtime:** run contained Codex calls behind its default sandbox ([#7637](https://github.com/hashgraph-online/hol-guard/issues/7637)) ([10ca20a](https://github.com/hashgraph-online/hol-guard/commit/10ca20a2a9b81039bcc7d5e48640e04b2fbaefd5))
* **runtime:** treat a path inside a tag as a machine path ([#7575](https://github.com/hashgraph-online/hol-guard/issues/7575)) ([667d356](https://github.com/hashgraph-online/hol-guard/commit/667d3565ce62488f9d56cd1480085ffbc5b9c481))
* say how to resume when Guard can't check a prompt, and give Desktop-window recovery steps ([#7486](https://github.com/hashgraph-online/hol-guard/issues/7486)) ([225a754](https://github.com/hashgraph-online/hol-guard/commit/225a7549863e3e9e8c72269cac40b9d8a36f1941))
* **scanner:** retain 75-point catalog guidance on release refresh ([#7385](https://github.com/hashgraph-online/hol-guard/issues/7385)) ([f7fd57d](https://github.com/hashgraph-online/hol-guard/commit/f7fd57d01e9e3071f50fe50e37be0776e5c35bc5))
* **secrets:** preserve headless policy integrity fallback ([#7678](https://github.com/hashgraph-online/hol-guard/issues/7678)) ([ce44f7a](https://github.com/hashgraph-online/hol-guard/commit/ce44f7aa0a263898d8706f53ebf1a4cda1b1b2ab))
* **swarm:** let Claude Code agents started from Swarm find their login ([#7959](https://github.com/hashgraph-online/hol-guard/issues/7959)) ([6f8c348](https://github.com/hashgraph-online/hol-guard/commit/6f8c3484e77d0f7d5371dcd18d0142523bb341b4))
* **watch:** continue after withheld tool output ([b265df8](https://github.com/hashgraph-online/hol-guard/commit/b265df8a2a19451b41f6e4e0e493d35036286364))
* **watch:** let Pi hooks continue through observer failures ([#7991](https://github.com/hashgraph-online/hol-guard/issues/7991)) ([59fdc73](https://github.com/hashgraph-online/hol-guard/commit/59fdc73a503e0d256e1d8b956e5af7acfaeccd80))
* **watch:** let the managed pi/omp extension continue past withheld output ([#7559](https://github.com/hashgraph-online/hol-guard/issues/7559)) ([9e30c5e](https://github.com/hashgraph-online/hol-guard/commit/9e30c5e1fdf81f3e97e1788e606951e4b602ec49))


### Performance Improvements

* **cigar:** one test command for a stub on Claude Code ([#7853](https://github.com/hashgraph-online/hol-guard/issues/7853)) ([f11eecf](https://github.com/hashgraph-online/hol-guard/commit/f11eecf8f15c343c1f1a8c31513c59752549c870))
* **cigar:** smaller Claude Code notes that stay under the hook limit ([#7841](https://github.com/hashgraph-online/hol-guard/issues/7841)) ([891d2f4](https://github.com/hashgraph-online/hol-guard/commit/891d2f4dbbbca99dc99190401f31b3ad48e4807c))
* **cloud-review:** keep a lease open while the device sits idle ([#7472](https://github.com/hashgraph-online/hol-guard/issues/7472)) ([f2bb9f0](https://github.com/hashgraph-online/hol-guard/commit/f2bb9f04992e6e6589bbcf1dc87e5d51b106948e))
* **guard:** check the installed bundle before the worker host waits for its migration turn ([#7869](https://github.com/hashgraph-online/hol-guard/issues/7869)) ([61f2e78](https://github.com/hashgraph-online/hol-guard/commit/61f2e78ca123f0370862f8fc7d7b4b4c4de8db35))
* **guard:** fetch a round's missing proofs side by side ([#7639](https://github.com/hashgraph-online/hol-guard/issues/7639)) ([4058439](https://github.com/hashgraph-online/hol-guard/commit/4058439c5b8020463bde606030017ad7c730b995))
* **guard:** start the daemon's worker host and library children without loading the Guard command surface ([#7867](https://github.com/hashgraph-online/hol-guard/issues/7867)) ([3457a61](https://github.com/hashgraph-online/hol-guard/commit/3457a61bc1369b8c2b04707586881d82ae2df83e))
* **guard:** verify the packaged source compiler once per process, not on every call ([#7865](https://github.com/hashgraph-online/hol-guard/issues/7865)) ([346ec81](https://github.com/hashgraph-online/hol-guard/commit/346ec81e60a92730798ba736e51b2bd0f0ff2b18))
* **guard:** wait for a ready daemon before install returns ([#7873](https://github.com/hashgraph-online/hol-guard/issues/7873)) ([1602b4e](https://github.com/hashgraph-online/hol-guard/commit/1602b4ebfc1f816d846d3397c25d3347e2bbd49b))


### Documentation

* **bench:** add the seeded CIGAR long-task rig and cross-repo results ([#7619](https://github.com/hashgraph-online/hol-guard/issues/7619)) ([3f08fa1](https://github.com/hashgraph-online/hol-guard/commit/3f08fa1580746333a73d4f10992dce5228ffa5c0))
* **bench:** add third Claude Code full-Guard run on main ([#7862](https://github.com/hashgraph-online/hol-guard/issues/7862)) ([1407481](https://github.com/hashgraph-online/hol-guard/commit/14074814db2f10bc9364fd1cff1719536aa47fb4))
* **benchmarks:** record CIGAR efficiency gates on main and count retries per hold ([#7858](https://github.com/hashgraph-online/hol-guard/issues/7858)) ([2ddd19c](https://github.com/hashgraph-online/hol-guard/commit/2ddd19cc2f4f195863b99bccee6f6530dc00d366))
* **benchmarks:** record CIGAR savings with every Guard hook on after the review-hold fixes ([#7716](https://github.com/hashgraph-online/hol-guard/issues/7716)) ([6c9baf3](https://github.com/hashgraph-online/hol-guard/commit/6c9baf35b81ab964353ddfd0b8b744ef9478e2c9))
* **cigar:** add a fourth Claude Code run to the efficiency gates ([#7874](https://github.com/hashgraph-online/hol-guard/issues/7874)) ([b2bd6ce](https://github.com/hashgraph-online/hol-guard/commit/b2bd6cea284ba5ff2ad3dc7ccad82b86d3f01862))
* **cigar:** add general-savings benchmark tables and the rig scripts behind them ([#7912](https://github.com/hashgraph-online/hol-guard/issues/7912)) ([ac975ed](https://github.com/hashgraph-online/hol-guard/commit/ac975edd495a4425112ff9af2c1dbe4e915d7d1f))
* **guard:** document Antigravity harness support specification and fix Windows XDG test ([#7282](https://github.com/hashgraph-online/hol-guard/issues/7282)) ([d37586c](https://github.com/hashgraph-online/hol-guard/commit/d37586c7699bb6fee706e6796cf81904322d58d4))
* **guard:** document the Claude Code settings Guard owns and how removal restores them ([#7766](https://github.com/hashgraph-online/hol-guard/issues/7766)) ([cb42116](https://github.com/hashgraph-online/hol-guard/commit/cb42116b810ba99603a903a54eef7d5b16fd2eac))
* **guard:** explain how Guard Cloud protects connected services ([#7863](https://github.com/hashgraph-online/hol-guard/issues/7863)) ([c931e25](https://github.com/hashgraph-online/hol-guard/commit/c931e2530f669849b862d91c0338a058d4784606))
* **guard:** keep every antivirus claim next to what Guard does not cover ([#7789](https://github.com/hashgraph-online/hol-guard/issues/7789)) ([368af9c](https://github.com/hashgraph-online/hol-guard/commit/368af9ca3d3fe9700a2ba8034d190c4917a73485))
* **guard:** record the brokered sign-in transport for cloud action packs ([#7838](https://github.com/hashgraph-online/hol-guard/issues/7838)) ([c675875](https://github.com/hashgraph-online/hol-guard/commit/c67587522704a6c1bdebf975d174d64cb5007a10))
* **guard:** replace local home-folder paths in the CIGAR integration notes ([#7850](https://github.com/hashgraph-online/hol-guard/issues/7850)) ([e913534](https://github.com/hashgraph-online/hol-guard/commit/e913534f8481f1aa0c953af3017f7521117a102d))
* **readme:** add sponsor logos ([#7644](https://github.com/hashgraph-online/hol-guard/issues/7644)) ([bab6352](https://github.com/hashgraph-online/hol-guard/commit/bab6352b5bbcd062ed333a43e015b6348228904c))
* **readme:** point the pipx link at the current install page ([#7763](https://github.com/hashgraph-online/hol-guard/issues/7763)) ([7ce5456](https://github.com/hashgraph-online/hol-guard/commit/7ce545631f56d6593ce2e6f9d4f9ccfd36ad94d8))
* recommend Python 3.11+ for pipx installation ([#7771](https://github.com/hashgraph-online/hol-guard/issues/7771)) ([b894802](https://github.com/hashgraph-online/hol-guard/commit/b894802e8f05697814969959b6a92cbcaedf2eb9))

## [3.59.0](https://github.com/hashgraph-online/hol-guard/compare/v3.58.0...v3.59.0) (2026-11-04)


### Features

* **builder:** carry reviewed literals on the unclassified rule; optional license and description ([#6868](https://github.com/hashgraph-online/hol-guard/issues/6868)) ([40825c7](https://github.com/hashgraph-online/hol-guard/commit/40825c765931829e75ad8666fd86f874cc8d505b))
* **cigar:** add a folder picker for projects and keep CIGAR on after it rests ([#6992](https://github.com/hashgraph-online/hol-guard/issues/6992)) ([4a5f3a5](https://github.com/hashgraph-online/hol-guard/commit/4a5f3a541c80e3dfc79bc9e99be5d8e8aee33fe9))
* **cigar:** add matching project files to Claude Code and Codex prompts ([#6997](https://github.com/hashgraph-online/hol-guard/issues/6997)) ([1a86d77](https://github.com/hashgraph-online/hol-guard/commit/1a86d77b4b0e92cbe2e212c482a2b6fb67dbee7a))
* **cigar:** add matching project files to Pi and Oh My Pi prompts ([#7030](https://github.com/hashgraph-online/hol-guard/issues/7030)) ([9005d07](https://github.com/hashgraph-online/hol-guard/commit/9005d076a062e09fdb401e0c6fc02499a317c166))
* **cigar:** introduce the workspace as Context and mark it beta ([f91ad40](https://github.com/hashgraph-online/hol-guard/commit/f91ad40917a6bfc7d55a679c1c55ee16a12c53fd))
* **cigar:** one calm screen, with everything else behind Advanced ([#7006](https://github.com/hashgraph-online/hol-guard/issues/7006)) ([c6dca0a](https://github.com/hashgraph-online/hol-guard/commit/c6dca0a41b6c55bfb582d594e620de02a07fecf3))
* **cigar:** re-add recent projects in one click and use plain language on the Privacy tab ([#6994](https://github.com/hashgraph-online/hol-guard/issues/6994)) ([53a7089](https://github.com/hashgraph-online/hol-guard/commit/53a70895d851be795e80373860d4a14189084ab7))
* **cigar:** set up CIGAR on macOS Intel and Linux, not only Apple Silicon ([#6918](https://github.com/hashgraph-online/hol-guard/issues/6918)) ([8359b5e](https://github.com/hashgraph-online/hol-guard/commit/8359b5ea2e917227ccfc96e5ecd9fd510d80af19))
* **cigar:** stop resending excerpts a session already has ([#7194](https://github.com/hashgraph-online/hol-guard/issues/7194)) ([b89a182](https://github.com/hashgraph-online/hol-guard/commit/b89a18256e9d0f7d181dcc117262cec192d53bb5))
* **cigar:** turn CIGAR on with one click ([#6890](https://github.com/hashgraph-online/hol-guard/issues/6890)) ([5179c9f](https://github.com/hashgraph-online/hol-guard/commit/5179c9f004e5fa099288d85d78c7a84c43da0432))
* **cli:** add the cloud-actions command grammar ([#7032](https://github.com/hashgraph-online/hol-guard/issues/7032)) ([5116993](https://github.com/hashgraph-online/hol-guard/commit/5116993bc70f6ad7c1280ca7fdc9949daea91f98))
* **cli:** sign in to Guard Cloud for cloud actions, one workspace per profile ([#7038](https://github.com/hashgraph-online/hol-guard/issues/7038)) ([45ba3c2](https://github.com/hashgraph-online/hol-guard/commit/45ba3c2b5eff4803696a4518f974b6cd8caddacb))
* **cloud-actions:** apply and restore AI tool settings ([#7056](https://github.com/hashgraph-online/hol-guard/issues/7056)) ([d20a3fa](https://github.com/hashgraph-online/hol-guard/commit/d20a3fa22362b2498d64324c0aad3d5aa6f31913))
* **cloud-actions:** check the saved sign-in live in status and add doctor ([#7058](https://github.com/hashgraph-online/hol-guard/issues/7058)) ([c509d27](https://github.com/hashgraph-online/hol-guard/commit/c509d27423f0270c298385e15d564288ea2f6aca))
* **cloud-actions:** open Guard Cloud from accounts connect ([#7050](https://github.com/hashgraph-online/hol-guard/issues/7050)) ([fb256c4](https://github.com/hashgraph-online/hol-guard/commit/fb256c41103bc8689e2a7caf02ad22437fc891e2))
* **cloud-actions:** preview an AI tool's Cloud actions settings ([#7046](https://github.com/hashgraph-online/hol-guard/issues/7046)) ([653c024](https://github.com/hashgraph-online/hol-guard/commit/653c0243d69c0dfc2b5176747b4c75fe3b58c09e))
* **command:** accept optional cloud action bindings beside command and MCP contributions ([#6959](https://github.com/hashgraph-online/hol-guard/issues/6959)) ([987f786](https://github.com/hashgraph-online/hol-guard/commit/987f7864d6970bd2f3ca565f530f73e71211671e))
* **command:** add Cross Exam coverage with terminator-aware stdio ([101bc5f](https://github.com/hashgraph-online/hol-guard/commit/101bc5f97adb4dc824c2542d806f5f9989f23839))
* **command:** add stateless cloud action evaluator ([#6897](https://github.com/hashgraph-online/hol-guard/issues/6897)) ([ae55866](https://github.com/hashgraph-online/hol-guard/commit/ae558661a410f7782ead195257849614d4c96cc7))
* **command:** compile cloud action bindings into a deterministic build artifact ([#6964](https://github.com/hashgraph-online/hol-guard/issues/6964)) ([4771edf](https://github.com/hashgraph-online/hol-guard/commit/4771edf9e917d31b3aa50b83a22502b97c1a7006))
* **command:** read a Homebrew search without review ([#6786](https://github.com/hashgraph-online/hol-guard/issues/6786)) ([15653a6](https://github.com/hashgraph-online/hol-guard/commit/15653a61a6830aeae6fee664f1cf8ca613e51ee4))
* **command:** read compiled cloud action binding artifacts with explicit version checks ([#6969](https://github.com/hashgraph-online/hol-guard/issues/6969)) ([c3548a6](https://github.com/hashgraph-online/hol-guard/commit/c3548a610dc3b69e3c4a1f81cbcd8bf92f7345dd))
* **command:** run the test scripts a project names for its suites ([#6848](https://github.com/hashgraph-online/hol-guard/issues/6848)) ([ca019d5](https://github.com/hashgraph-online/hol-guard/commit/ca019d5b328feae9cb34748c359a9a182a57fd61))
* **connect:** report Cloud actions from hol-guard connect ([#7128](https://github.com/hashgraph-online/hol-guard/issues/7128)) ([6097f10](https://github.com/hashgraph-online/hol-guard/commit/6097f102d940de1e6af48bf68fa0e59a11cfd535))
* **context:** add a lean Codex sessions switch to the CIGAR settings tab ([#7183](https://github.com/hashgraph-online/hol-guard/issues/7183)) ([1bd8f77](https://github.com/hashgraph-online/hol-guard/commit/1bd8f77b8245c0b31cc1c8352b6d26595ae20f04))
* **context:** add lean Codex sessions command ([#7175](https://github.com/hashgraph-online/hol-guard/issues/7175)) ([c7b0432](https://github.com/hashgraph-online/hol-guard/commit/c7b04324ddf5efac5abf432304d937eb73d165ed))
* **context:** run CIGAR context assistance natively on Windows ([#6941](https://github.com/hashgraph-online/hol-guard/issues/6941)) ([0c875ae](https://github.com/hashgraph-online/hol-guard/commit/0c875aee2811df5fc6e0c59bc48b91e41897072a))
* **daemon:** report Cloud actions sign-ins to the local dashboard ([#7074](https://github.com/hashgraph-online/hol-guard/issues/7074)) ([243ef7e](https://github.com/hashgraph-online/hol-guard/commit/243ef7ea05f60a3c02a91459d84e55dd447b5735))
* **dashboard:** link each Cloud actions sign-in to its Guard Cloud pages ([#7092](https://github.com/hashgraph-online/hol-guard/issues/7092)) ([e7de15c](https://github.com/hashgraph-online/hol-guard/commit/e7de15cc340eab767037997e10860a5a531e71c0))
* **dashboard:** rework every CIGAR tab and replace native dropdowns ([#6949](https://github.com/hashgraph-online/hol-guard/issues/6949)) ([1818880](https://github.com/hashgraph-online/hol-guard/commit/1818880e49ea75e0f8676918b899dc1780e4cc0b))
* **dashboard:** show Cloud actions sign-ins in Settings ([#7087](https://github.com/hashgraph-online/hol-guard/issues/7087)) ([f33a02d](https://github.com/hashgraph-online/hol-guard/commit/f33a02dec1265c5415902bdd40b9bef0a351adaf))
* **dashboard:** show where each Extension runs ([#7089](https://github.com/hashgraph-online/hol-guard/issues/7089)) ([86c6908](https://github.com/hashgraph-online/hol-guard/commit/86c6908c96c03ecb43c6feaf962408ecaa79d6a5))
* **extension-builder:** point cloud binding errors at the rejected binding ([#7057](https://github.com/hashgraph-online/hol-guard/issues/7057)) ([4e24657](https://github.com/hashgraph-online/hol-guard/commit/4e2465748094f55821fc3c90d9191a80d623f0bb))
* **extensions:** add the rupa Markdown render and verify command extension ([ba72a6f](https://github.com/hashgraph-online/hol-guard/commit/ba72a6fcfd2c0ae42175f43aa51a5bcc951c1c93))
* **extensions:** add Unwreck command protection ([9d1bae7](https://github.com/hashgraph-online/hol-guard/commit/9d1bae7a0a4bc7c13e9ab733d7493fe281367c7e))
* **extensions:** validate cloud action bindings with the source compiler ([#7028](https://github.com/hashgraph-online/hol-guard/issues/7028)) ([237b155](https://github.com/hashgraph-online/hol-guard/commit/237b155464e57e243c9729171654f9b3090c50fb))
* **guard-yanez-pulse:** verify Yanez Pulse approval receipts ([5a60be3](https://github.com/hashgraph-online/hol-guard/commit/5a60be3eef88d7de3d3c9aba273f6c607be57578))
* **guard:** finish Antigravity settings and skill discovery ([#5644](https://github.com/hashgraph-online/hol-guard/issues/5644)) ([03b7a4c](https://github.com/hashgraph-online/hol-guard/commit/03b7a4ca2db2083a29f0458fe6c92fc61e4d5639))
* **guard:** integrate optional CIGAR context assistance ([#6501](https://github.com/hashgraph-online/hol-guard/issues/6501)) ([6c2af28](https://github.com/hashgraph-online/hol-guard/commit/6c2af28032518edb86d3f2b88f1cc138222a5c7d))
* **local-cli:** read a script's commands from its source before running it ([#6894](https://github.com/hashgraph-online/hol-guard/issues/6894)) ([b913aac](https://github.com/hashgraph-online/hol-guard/commit/b913aac0d5bc9bbd7bb5339c84c48835f654ec54))
* **mcp-servers:** add opt-in Vicem Context Baton MCP contribution ([7a4f345](https://github.com/hashgraph-online/hol-guard/commit/7a4f345cb4f9b84f2afd7fc475efa315b2e306b1))
* **mcp-servers:** add opt-in Wever Labs hosted MCP contribution ([b7688ee](https://github.com/hashgraph-online/hol-guard/commit/b7688eed7b001ada83a868fccf42c95c7015194a))
* **mcp-servers:** add the opt-in Aletheia MCP contribution ([5c72ef7](https://github.com/hashgraph-online/hol-guard/commit/5c72ef7f5c39c6af67d9367bb956697503504a3e))
* **mcp-servers:** add the opt-in cappz-market MCP contribution ([b4a2d5e](https://github.com/hashgraph-online/hol-guard/commit/b4a2d5edd9c1fd635c9e1af6925b7641ca2284d0))
* **mcp-servers:** add the opt-in GitFerry MCP contribution ([24de5b9](https://github.com/hashgraph-online/hol-guard/commit/24de5b99ada56047cc581c8ec4263e22ac6f6a49))
* **mcp-servers:** add the opt-in Legwork MCP contribution ([e9d4fc4](https://github.com/hashgraph-online/hol-guard/commit/e9d4fc44c626c7ca4dcca5fde6890c9ab2d76756))
* **mcp-servers:** add the opt-in Netatmo Energy MCP contribution ([84e6821](https://github.com/hashgraph-online/hol-guard/commit/84e6821e351717b1641f5dd3578f38bc09388cbf))
* **mcp-servers:** add the opt-in SecureInput MCP contribution ([4dbce9a](https://github.com/hashgraph-online/hol-guard/commit/4dbce9a4fe3ae8413b0b89a76b6120d32c825403))
* **mcp-servers:** add the opt-in Vulnify hosted MCP contribution ([2cbddb2](https://github.com/hashgraph-online/hol-guard/commit/2cbddb22c84dfe43f11636aa56397eece742d083))
* **mcp:** add Rel-Time Protocol (@rel-time/mcp-server) contribution ([37c15c0](https://github.com/hashgraph-online/hol-guard/commit/37c15c0a0c8e8cc48fc63b014dc4fb4362801fd2))
* **runners:** contain Jasmine, QUnit and uvu runs that stay in their workspace ([#7107](https://github.com/hashgraph-online/hol-guard/issues/7107)) ([efa5f56](https://github.com/hashgraph-online/hol-guard/commit/efa5f563e0335b5d141a86352d0cd24acc5ff6e2))
* **scanner:** read a credential a command line carries as an argument ([#6737](https://github.com/hashgraph-online/hol-guard/issues/6737)) ([fa6a411](https://github.com/hashgraph-online/hol-guard/commit/fa6a41166cc482e2065281a2d2d44e369437e1be))
* **scanner:** read a credential carried inside a base64 payload ([#6719](https://github.com/hashgraph-online/hol-guard/issues/6719)) ([9cb0c46](https://github.com/hashgraph-online/hol-guard/commit/9cb0c46de177e78362a9b539d6591cbcf6472fe5))
* **scanner:** read the files a committed archive carries ([#6739](https://github.com/hashgraph-online/hol-guard/issues/6739)) ([c6cc038](https://github.com/hashgraph-online/hol-guard/commit/c6cc03895f12dca0ab0ac84a4bba97c72d5b1786))
* **scanner:** read the files a committed zip carries ([#6800](https://github.com/hashgraph-online/hol-guard/issues/6800)) ([67563f9](https://github.com/hashgraph-online/hol-guard/commit/67563f9244bcd77c6ff399d5c479269bf2e5464b))


### Bug Fixes

* **aibom:** upload one primary body per inventory item ([#7177](https://github.com/hashgraph-online/hol-guard/issues/7177)) ([65c7809](https://github.com/hashgraph-online/hol-guard/commit/65c7809311e193e8a32e9c798525019a9e6c7478))
* **approvals:** open paused reviews signed in, and in HOL Guard Desktop when it is installed ([#7154](https://github.com/hashgraph-online/hol-guard/issues/7154)) ([35774be](https://github.com/hashgraph-online/hol-guard/commit/35774be8e6bc4ca4d1d59b2963943457ddadf7fa))
* **cigar:** install CIGAR without a separate qualification receipt ([#6907](https://github.com/hashgraph-online/hol-guard/issues/6907)) ([ec72918](https://github.com/hashgraph-online/hol-guard/commit/ec729180ce6c02ae1df9d7d7fd430b316eab850a))
* **cigar:** keep picked folders listed while CIGAR rests ([#7015](https://github.com/hashgraph-online/hol-guard/issues/7015)) ([0f87f95](https://github.com/hashgraph-online/hol-guard/commit/0f87f951bf0fccc1f2a9b3960ecb9a033bb19157))
* **cigar:** keep picked project folders across restarts and settings saves ([#7012](https://github.com/hashgraph-online/hol-guard/issues/7012)) ([d4bb724](https://github.com/hashgraph-online/hol-guard/commit/d4bb724a7bcfcf3fc9a8d076c6d0795ec48cd574))
* **cigar:** prefer source files over tests in prompt context ([#7010](https://github.com/hashgraph-online/hol-guard/issues/7010)) ([834f467](https://github.com/hashgraph-online/hol-guard/commit/834f467542d945b41f3418a3203fecea1d860b05))
* **cigar:** projects count for every app and Home explains CIGAR again ([#7106](https://github.com/hashgraph-online/hol-guard/issues/7106)) ([ddf0acc](https://github.com/hashgraph-online/hol-guard/commit/ddf0acc7cb2c3c993f5325c781182f13301474c8))
* **cigar:** rank prompt files by word rarity and keep the first prompt after a break ([#7065](https://github.com/hashgraph-online/hol-guard/issues/7065)) ([91822de](https://github.com/hashgraph-online/hol-guard/commit/91822de7abece638e70ab74d4de93f93a0849d3f))
* **cigar:** show the quoted lines when CIGAR picks other lines of the same file ([#7102](https://github.com/hashgraph-online/hol-guard/issues/7102)) ([0f02a40](https://github.com/hashgraph-online/hol-guard/commit/0f02a40e747a5a9d08a424cf2eb52921dd7695d7))
* **cigar:** wake a resting CIGAR worker when a Claude Code session starts ([#7101](https://github.com/hashgraph-online/hol-guard/issues/7101)) ([31e2563](https://github.com/hashgraph-online/hol-guard/commit/31e25631d13e280d7d4e761b1bbce1a25ba2c394))
* **cigar:** wake resting project context when a session or prompt starts ([#7014](https://github.com/hashgraph-online/hol-guard/issues/7014)) ([ac4df9a](https://github.com/hashgraph-online/hol-guard/commit/ac4df9aec1bb30d051c397ac92732b7d54286c81))
* **cigar:** warm the project when a prompt finds CIGAR still starting ([#7083](https://github.com/hashgraph-online/hol-guard/issues/7083)) ([f14afd9](https://github.com/hashgraph-online/hol-guard/commit/f14afd96b45f3063597c741c8a6edda1475a6d8c))
* **claude:** move upgraded installs back onto the native SessionStart lane ([#7132](https://github.com/hashgraph-online/hol-guard/issues/7132)) ([05f427b](https://github.com/hashgraph-online/hol-guard/commit/05f427b3e19542b66f04684655a746d36967aeb5))
* **cli:** report a refused Guard Cloud signing key as a runtime error ([#6980](https://github.com/hashgraph-online/hol-guard/issues/6980)) ([61fa5a7](https://github.com/hashgraph-online/hol-guard/commit/61fa5a71f8f862ff17bbef234cca82a4bb5a9ac4))
* **cloud-actions:** bind the exchange proof to the subject token ([#7187](https://github.com/hashgraph-online/hol-guard/issues/7187)) ([d56b73a](https://github.com/hashgraph-online/hol-guard/commit/d56b73a2639b0e30cbca196c64335bcbd5acfc03))
* **cloud-actions:** doctor notices a revoked connection with no AI tool set up ([#7196](https://github.com/hashgraph-online/hol-guard/issues/7196)) ([1895226](https://github.com/hashgraph-online/hol-guard/commit/1895226a50b6703e6452c8da2eb9559e16090962))
* **cloud-actions:** keep the Cloud actions folder private when only a lock is taken ([#7093](https://github.com/hashgraph-online/hol-guard/issues/7093)) ([65bf771](https://github.com/hashgraph-online/hol-guard/commit/65bf771f3cf6866e76ca8e12655c96393278bc04))
* **cloud-actions:** let the local Cloud actions reads run without a review ([#7104](https://github.com/hashgraph-online/hol-guard/issues/7104)) ([290fb61](https://github.com/hashgraph-online/hol-guard/commit/290fb6193f6703f616a1230c0d74b94e40983831))
* **cloud-actions:** put settings back when apply is interrupted after the move ([#7077](https://github.com/hashgraph-online/hol-guard/issues/7077)) ([dbb6754](https://github.com/hashgraph-online/hol-guard/commit/dbb67545e77e850f5593e7d6f99c7508ffc2f833))
* **cloud-review:** name the published Cloud rule that queued a review ([#6787](https://github.com/hashgraph-online/hol-guard/issues/6787)) ([606694f](https://github.com/hashgraph-online/hol-guard/commit/606694f3c4f223a7e0ba1c746c05b04da9dce24c))
* **codex:** honor approvals across hook waits and retries ([2f91754](https://github.com/hashgraph-online/hol-guard/commit/2f91754a031b9b806a23c0967a78d2cced461fd6))
* **codex:** let Codex's own sandbox contain calls Guard's runner cannot start in ([#7179](https://github.com/hashgraph-online/hol-guard/issues/7179)) ([c6847e9](https://github.com/hashgraph-online/hol-guard/commit/c6847e9cea2d7f098262e36bd7ae94349d4b3ca1))
* **command:** charge a grep include walk only for its own time ([#6878](https://github.com/hashgraph-online/hol-guard/issues/6878)) ([d7c1fd6](https://github.com/hashgraph-online/hol-guard/commit/d7c1fd65de000d0767d07bdea94587ef25285dd3))
* **command:** contain a package test run quieted by npm's own option ([#7023](https://github.com/hashgraph-online/hol-guard/issues/7023)) ([aed5050](https://github.com/hashgraph-online/hol-guard/commit/aed50507ba1563f12290170d75ab045ab4565a4c))
* **command:** contain a run that reports its own status after a cd ([#6998](https://github.com/hashgraph-online/hol-guard/issues/6998)) ([e3187f7](https://github.com/hashgraph-online/hol-guard/commit/e3187f7ed2d46127cd2ef9393ecc1c7168414139))
* **command:** contain a run whose output passes through cut ([#6999](https://github.com/hashgraph-online/hol-guard/issues/6999)) ([5f284f1](https://github.com/hashgraph-online/hol-guard/commit/5f284f1e53e8925c1f18ba37b7ac0b20e1de8c69))
* **command:** contain a type-check that pipes through one observer ([#6978](https://github.com/hashgraph-online/hol-guard/issues/6978)) ([fe9e64c](https://github.com/hashgraph-online/hol-guard/commit/fe9e64ce1af28f751f2648fb5ffdf2e4595c8b8a))
* **command:** contain a Vitest run that names the files to run ([#6972](https://github.com/hashgraph-online/hol-guard/issues/6972)) ([7ccd039](https://github.com/hashgraph-online/hol-guard/commit/7ccd039a5326a44bf09d9f866f1364084d0bc893))
* **command:** contain a workspace test file run straight through Bun ([#6953](https://github.com/hashgraph-online/hol-guard/issues/6953)) ([9722532](https://github.com/hashgraph-online/hol-guard/commit/972253203b42b47c5dde7d78d6e3ae983f45a653))
* **command:** gate the words a package script run passes on ([#6880](https://github.com/hashgraph-online/hol-guard/issues/6880)) ([710e262](https://github.com/hashgraph-online/hol-guard/commit/710e262ec1e146b51045fad70561813ddb052c56))
* **command:** keep a Git command that drops committed history at review ([#6703](https://github.com/hashgraph-online/hol-guard/issues/6703)) ([eee5b2a](https://github.com/hashgraph-online/hol-guard/commit/eee5b2ac0756e7c2e0c9b3f2b40e40645062ecce))
* **command:** keep a search over a root that is not there quiet ([#7020](https://github.com/hashgraph-online/hol-guard/issues/7020)) ([d1b6045](https://github.com/hashgraph-online/hol-guard/commit/d1b60457210f213e6579b1a521cc503f10c8b4b7))
* **command:** keep a sibling run contained when a cat stage respells its output ([#7231](https://github.com/hashgraph-online/hol-guard/issues/7231)) ([5a87dca](https://github.com/hashgraph-online/hol-guard/commit/5a87dca686619c578617375e82795784a222e76c))
* **command:** let a grep include narrow the recursive walk ([#6779](https://github.com/hashgraph-online/hol-guard/issues/6779)) ([4167f3b](https://github.com/hashgraph-online/hol-guard/commit/4167f3b4f2bbf358f375423c09d15effaee32af4))
* **command:** let a read-only step before a Git read keep its configuration proof ([#7223](https://github.com/hashgraph-online/hol-guard/issues/7223)) ([77e4b87](https://github.com/hashgraph-online/hol-guard/commit/77e4b87b91487382ac5002562386e01322e9b75d))
* **command:** let an ESM test run keep its NODE_OPTIONS prefix ([#7029](https://github.com/hashgraph-online/hol-guard/issues/7029)) ([fc26c30](https://github.com/hashgraph-online/hol-guard/commit/fc26c307314d25846987d4b74301aa32bb172af3))
* **command:** list the extensions this device was delivered ([#6986](https://github.com/hashgraph-online/hol-guard/issues/6986)) ([6976f67](https://github.com/hashgraph-online/hol-guard/commit/6976f67e5c3b6bcdf1f6b9bf461b780cf0e12032))
* **command:** name a bisect session so it stops reading as unknown ([#6784](https://github.com/hashgraph-online/hol-guard/issues/6784)) ([d02ea31](https://github.com/hashgraph-online/hol-guard/commit/d02ea31404ab185b63b9c41c26ca94575d987b1a))
* **command:** name the records git keeps beside the history ([#6804](https://github.com/hashgraph-online/hol-guard/issues/6804)) ([353f464](https://github.com/hashgraph-online/hol-guard/commit/353f464d7c1dc77d673fc7bba3a9ad66d26d0972))
* **command:** project a setting prefix whose value holds a pattern ([#7031](https://github.com/hashgraph-online/hol-guard/issues/7031)) ([809dc6d](https://github.com/hashgraph-online/hol-guard/commit/809dc6d87a4f8e7531ff3f372338756b6b5cb2c7))
* **command:** prove a cd to a sibling checkout on Windows ([#7229](https://github.com/hashgraph-online/hol-guard/issues/7229)) ([f82a5fa](https://github.com/hashgraph-online/hol-guard/commit/f82a5fa4b66d147db36902c1460c34d9c5468d60))
* **command:** prove tsc reads only when its project says so ([#6934](https://github.com/hashgraph-online/hol-guard/issues/6934)) ([fcfc099](https://github.com/hashgraph-online/hol-guard/commit/fcfc0990bf94be66353cc13f6abc50fea72cb898))
* **command:** read `git switch -` as the branch Git left last ([#6866](https://github.com/hashgraph-online/hol-guard/issues/6866)) ([56b0b5e](https://github.com/hashgraph-online/hol-guard/commit/56b0b5e7020a632efc12fd281da3e0182fa391b9))
* **command:** read a crates.io search without the package review ([#6792](https://github.com/hashgraph-online/hol-guard/issues/6792)) ([a3f1db7](https://github.com/hashgraph-online/hol-guard/commit/a3f1db7ef7635b28ee7c842e989ce791f9333471))
* **command:** read a grep include glob by what it can select ([#6767](https://github.com/hashgraph-online/hol-guard/issues/6767)) ([48d0b1a](https://github.com/hashgraph-online/hol-guard/commit/48d0b1a5f5324fa090ebb9cb38acfcdac4800924))
* **command:** read a health check written with a retry policy ([#6761](https://github.com/hashgraph-online/hol-guard/issues/6761)) ([d782819](https://github.com/hashgraph-online/hol-guard/commit/d782819deea33ab74659fff8ffd0800d2b1cb30d))
* **command:** read a helm command's usage text without review ([#6722](https://github.com/hashgraph-online/hol-guard/issues/6722)) ([e0d5c33](https://github.com/hashgraph-online/hol-guard/commit/e0d5c33939bec35f564603b185d74618c360a71d))
* **command:** read a line-walking loop's own name without review ([#6822](https://github.com/hashgraph-online/hol-guard/issues/6822)) ([1dd0cd3](https://github.com/hashgraph-online/hol-guard/commit/1dd0cd39121ae6188c3f40d909a0a888ccaca238))
* **command:** read a lock directory's own marker without a review ([#6943](https://github.com/hashgraph-online/hol-guard/issues/6943)) ([cf53f46](https://github.com/hashgraph-online/hol-guard/commit/cf53f468b28edde7774ba18ac10d3b503d3da4fc))
* **command:** read a lone usage flag as the text it prints ([#6718](https://github.com/hashgraph-online/hol-guard/issues/6718)) ([583e57d](https://github.com/hashgraph-online/hol-guard/commit/583e57df8597df1184549acf6c3076f7f56edd62))
* **command:** read a loopback liveness ping without review ([#6755](https://github.com/hashgraph-online/hol-guard/issues/6755)) ([1c3ab0a](https://github.com/hashgraph-online/hol-guard/commit/1c3ab0a01fd3538fc34e94d69467a4e02fbf3ae0))
* **command:** read a manager run behind the options that only choose how much it prints ([#6889](https://github.com/hashgraph-online/hol-guard/issues/6889)) ([96da49d](https://github.com/hashgraph-online/hol-guard/commit/96da49dbfecf6b23b14d74bc010d17ee38fbe20b))
* **command:** read a manager's second-level usage text without review ([#6740](https://github.com/hashgraph-online/hol-guard/issues/6740)) ([8c9d24b](https://github.com/hashgraph-online/hol-guard/commit/8c9d24bb09eeb41d81fe18e6b19f8f16c94554a1))
* **command:** read a package manager's local-bin spelling in one place ([#7018](https://github.com/hashgraph-online/hol-guard/issues/7018)) ([03a8b10](https://github.com/hashgraph-online/hol-guard/commit/03a8b10d04addbaeed28e89ed4a1af2e6ce517cc))
* **command:** read a package manager's own verb aliases ([#6896](https://github.com/hashgraph-online/hol-guard/issues/6896)) ([386893e](https://github.com/hashgraph-online/hol-guard/commit/386893e4a42af484b8195b37048c4cf9feb2dd84))
* **command:** read a package manager's usage text without review ([#6727](https://github.com/hashgraph-online/hol-guard/issues/6727)) ([cc80f5d](https://github.com/hashgraph-online/hol-guard/commit/cc80f5d15f9f987230623ad8ccf86aca6741e887))
* **command:** read a pattern in a setting value as data a contained run drops ([#7218](https://github.com/hashgraph-online/hol-guard/issues/7218)) ([23d4795](https://github.com/hashgraph-online/hol-guard/commit/23d47954a550afc93a878c16746f6ff9ada29772))
* **command:** read a project's own Mocha as the read-only run it is ([#6860](https://github.com/hashgraph-online/hol-guard/issues/6860)) ([c7889c2](https://github.com/hashgraph-online/hol-guard/commit/c7889c2e103972e04c0b746c4c32b8085413d060))
* **command:** read a quoted pipe in a loop body as text ([#6734](https://github.com/hashgraph-online/hol-guard/issues/6734)) ([5ad6353](https://github.com/hashgraph-online/hol-guard/commit/5ad6353e46eb44e59cf6609f409345ebd942642d))
* **command:** read a search that lists file names into xargs ([#6776](https://github.com/hashgraph-online/hol-guard/issues/6776)) ([b909d94](https://github.com/hashgraph-online/hol-guard/commit/b909d94a5fa5bce38164373789b9cf1b6ac15202))
* **command:** read a search tool's recursive and alternation globs ([#6855](https://github.com/hashgraph-online/hol-guard/issues/6855)) ([635fad0](https://github.com/hashgraph-online/hol-guard/commit/635fad0105a770ae7b9a5c2f8ae879d87bfe41dc))
* **command:** read a sed address a reader spells as a pattern ([#6895](https://github.com/hashgraph-online/hol-guard/issues/6895)) ([7bcaaf8](https://github.com/hashgraph-online/hol-guard/commit/7bcaaf8ba2b013cb6cd402294c78dc970a7d55b2))
* **command:** read a sed region a reader names with a pattern ([#7228](https://github.com/hashgraph-online/hol-guard/issues/7228)) ([a91b72a](https://github.com/hashgraph-online/hol-guard/commit/a91b72af2b67061d15756779cb700623a4ef3045))
* **command:** read a test run by the interpreter it names ([#6870](https://github.com/hashgraph-online/hol-guard/issues/6870)) ([a5252ea](https://github.com/hashgraph-online/hol-guard/commit/a5252ea8927cb271379a39cd0f92e93dd1bd8c8f))
* **command:** read a tool's own off switch as an inert setting ([#7045](https://github.com/hashgraph-online/hol-guard/issues/7045)) ([baf3177](https://github.com/hashgraph-online/hol-guard/commit/baf3177fb8763a0316b89285eaa4c40e989ba234))
* **command:** read a usage page a rendering flag sits beside ([#6748](https://github.com/hashgraph-online/hol-guard/issues/6748)) ([6bd85a1](https://github.com/hashgraph-online/hol-guard/commit/6bd85a17044596b9bc87d2456f30cfa2d97c06af))
* **command:** read a wait for a service as the question it asks ([#6757](https://github.com/hashgraph-online/hol-guard/issues/6757)) ([330e6ef](https://github.com/hashgraph-online/hol-guard/commit/330e6ef66f896ebe2f71a81c2defc98e8bcaf24f))
* **command:** read a wget health check that names where the response goes ([#6766](https://github.com/hashgraph-online/hol-guard/issues/6766)) ([7fe8ab4](https://github.com/hashgraph-online/hol-guard/commit/7fe8ab493b2a4426e67b773e3aca0a52271a0f9e))
* **command:** read a workspace's own tsc under the path that names its binary ([#6976](https://github.com/hashgraph-online/hol-guard/issues/6976)) ([699cf01](https://github.com/hashgraph-online/hol-guard/commit/699cf0193fc6de41b59d3b3dcdd4411a4c0fa0ee))
* **command:** read ag and ack search patterns as patterns, not paths ([#6919](https://github.com/hashgraph-online/hol-guard/issues/6919)) ([2d2bcbf](https://github.com/hashgraph-online/hol-guard/commit/2d2bcbf62a3d3ebf4934cbd196ac89fb77651f75))
* **command:** read an fd walk that hands its files to a reader ([#6774](https://github.com/hashgraph-online/hol-guard/issues/6774)) ([35d1b84](https://github.com/hashgraph-online/hol-guard/commit/35d1b84e22611ca6435a31addf9065bbb638ba23))
* **command:** read an HTTPie request to a dev server without review ([#6770](https://github.com/hashgraph-online/hol-guard/issues/6770)) ([067bff3](https://github.com/hashgraph-online/hol-guard/commit/067bff381bd3dad56756bf36906a03c714c412fd))
* **command:** read go mod's reporting subcommands inside the sandbox ([#6788](https://github.com/hashgraph-online/hol-guard/issues/6788)) ([52c538a](https://github.com/hashgraph-online/hol-guard/commit/52c538a05ae5ce2d1a5c65718d153b1aed2c8fa3))
* **command:** read npm's own reporting keys in front of a test run ([#7042](https://github.com/hashgraph-online/hol-guard/issues/7042)) ([45089cc](https://github.com/hashgraph-online/hol-guard/commit/45089cc9eb086dc34d0d196e65fb5acd888194d0))
* **command:** read pnpm's registry reports the way npm's are read ([#6730](https://github.com/hashgraph-online/hol-guard/issues/6730)) ([7385719](https://github.com/hashgraph-online/hol-guard/commit/7385719dcaca1f2b1ab1169cff17edb37f6f2090))
* **command:** read the DigitalOcean contexts a listing names ([#6826](https://github.com/hashgraph-online/hol-guard/issues/6826)) ([408cc77](https://github.com/hashgraph-online/hol-guard/commit/408cc77ca09b8b32e6ae4f32f8f9e38accc67741))
* **command:** read the gem queries that print what is installed ([#6798](https://github.com/hashgraph-online/hol-guard/issues/6798)) ([e8d74a9](https://github.com/hashgraph-online/hol-guard/commit/e8d74a953fd7769209ee0db2d9244d854332be30))
* **command:** read the git verbs that compare commits ([#6797](https://github.com/hashgraph-online/hol-guard/issues/6797)) ([383e5f3](https://github.com/hashgraph-online/hol-guard/commit/383e5f333aaf64f0cb3b904575b8bab0d964b633))
* **command:** read the helper script a skill document names ([#6838](https://github.com/hashgraph-online/hol-guard/issues/6838)) ([7fe3d11](https://github.com/hashgraph-online/hol-guard/commit/7fe3d11b4f453ce7be7792e598ce87ddf8907491))
* **command:** read the installer's link as the entry it points at ([#7026](https://github.com/hashgraph-online/hol-guard/issues/7026)) ([2a1c9ca](https://github.com/hashgraph-online/hol-guard/commit/2a1c9cae07dc3fbfa15e14623c8b6516316c3879))
* **command:** read the loopback host written as an IPv6 literal ([#6685](https://github.com/hashgraph-online/hol-guard/issues/6685)) ([af44845](https://github.com/hashgraph-online/hol-guard/commit/af4484524cfaf8b209bb8b50079ad693a58901d8))
* **command:** read the message filters a script pipes into git ([#6837](https://github.com/hashgraph-online/hol-guard/issues/6837)) ([ea63f0c](https://github.com/hashgraph-online/hol-guard/commit/ea63f0caba103b7a73e1afa969b558db702ece46))
* **command:** read the other spelling of git blame ([#6839](https://github.com/hashgraph-online/hol-guard/issues/6839)) ([5378073](https://github.com/hashgraph-online/hol-guard/commit/53780739865a57d474d17f3653a90d23d88a2aaf))
* **command:** read the program an fd --exec runs ([#6886](https://github.com/hashgraph-online/hol-guard/issues/6886)) ([9479a1d](https://github.com/hashgraph-online/hol-guard/commit/9479a1dc6c923378656e0aefeea2c97f53b11b12))
* **command:** read the ref names a script asks git for ([#6828](https://github.com/hashgraph-online/hol-guard/issues/6828)) ([60aad9c](https://github.com/hashgraph-online/hol-guard/commit/60aad9c070f99e9ccc605276913a44891afcbb22))
* **command:** read the staged comparison a script asks git for ([#6820](https://github.com/hashgraph-online/hol-guard/issues/6820)) ([e3a393e](https://github.com/hashgraph-online/hol-guard/commit/e3a393e40dbdef5694ea471e6b176b3bc1b84482))
* **command:** read the subcommand behind yarn workspaces ([#6914](https://github.com/hashgraph-online/hol-guard/issues/6914)) ([72f9008](https://github.com/hashgraph-online/hol-guard/commit/72f90089de866890328122b1fcccffeb1c929f99))
* **command:** read the unstaged comparison a script asks git for ([#6825](https://github.com/hashgraph-online/hol-guard/issues/6825)) ([a2dda64](https://github.com/hashgraph-online/hol-guard/commit/a2dda64da3495bf5cfaa57f3a32bf0430a38b273))
* **command:** read the word that stops a retry loop ([#6772](https://github.com/hashgraph-online/hol-guard/issues/6772)) ([fe1b92a](https://github.com/hashgraph-online/hol-guard/commit/fe1b92a760947c0466008540a1f41aa76adb2857))
* **command:** read the workspace root pnpm names without spelling it ([#6732](https://github.com/hashgraph-online/hol-guard/issues/6732)) ([541a930](https://github.com/hashgraph-online/hol-guard/commit/541a930e984b10623f18deae61f05dcfe29667e0))
* **command:** read uv's lockfile assertion inside the sandbox ([#6789](https://github.com/hashgraph-online/hol-guard/issues/6789)) ([2664d40](https://github.com/hashgraph-online/hol-guard/commit/2664d4091a18ecd275d39c0f2c9e2eb0b8c0758c))
* **command:** read what a tool launcher already holds ([#6714](https://github.com/hashgraph-online/hol-guard/issues/6714)) ([c6a0e09](https://github.com/hashgraph-online/hol-guard/commit/c6a0e09584cdbf986ec71dc7ea799f5e81e782b1))
* **command:** root a contained run in a project that carries no repository ([#7225](https://github.com/hashgraph-online/hol-guard/issues/7225)) ([474b2b6](https://github.com/hashgraph-online/hol-guard/commit/474b2b6a5f588f7a80629d00ca68b88c39315c45))
* **command:** run a local tool whose own name carries a manager's ([#6996](https://github.com/hashgraph-online/hol-guard/issues/6996)) ([3eed30b](https://github.com/hashgraph-online/hol-guard/commit/3eed30bfbcc160d1a683e984e504bcd565e0521d))
* **command:** run a test runner Bun launched by its entry path ([#6885](https://github.com/hashgraph-online/hol-guard/issues/6885)) ([d09c586](https://github.com/hashgraph-online/hol-guard/commit/d09c586afc7bb381ecf87ed40e807239a045d284))
* **command:** run a test runner that was told not to watch ([#6807](https://github.com/hashgraph-online/hol-guard/issues/6807)) ([6786058](https://github.com/hashgraph-online/hol-guard/commit/678605854941261ac7f813b263458e3ce351e21b))
* **command:** run Bun's own test runner contained instead of reviewing it ([#6842](https://github.com/hashgraph-online/hol-guard/issues/6842)) ([2b1b81d](https://github.com/hashgraph-online/hol-guard/commit/2b1b81dc78ab2fa5a3b2bbf0b2727f78e4fe51e1))
* **command:** run every search spelling a cd compound already proves ([#7021](https://github.com/hashgraph-online/hol-guard/issues/7021)) ([d8700d2](https://github.com/hashgraph-online/hol-guard/commit/d8700d2a45a71dc0d4f21f3e6e12d7b4e64e6e96))
* **command:** stop reading an operand word as the program a command runs ([#6891](https://github.com/hashgraph-online/hol-guard/issues/6891)) ([ac22669](https://github.com/hashgraph-online/hol-guard/commit/ac226697d53f607b8ec76727798d09ed8310b8b2))
* **contained:** contain a sibling runner whose output a filter trims ([#6961](https://github.com/hashgraph-online/hol-guard/issues/6961)) ([96fa9f2](https://github.com/hashgraph-online/hol-guard/commit/96fa9f2a01c54e825461cbcc0ed554e6f2bef0cd))
* **contained:** run inert NODE_OPTIONS prefixes and inline shell scripts the review sent to the sandbox ([#7233](https://github.com/hashgraph-online/hol-guard/issues/7233)) ([80a919a](https://github.com/hashgraph-online/hol-guard/commit/80a919aa912e58feb497f72a0c8621480e3c1647))
* **contained:** run node and bun installed by a version manager ([#7217](https://github.com/hashgraph-online/hol-guard/issues/7217)) ([c4714f2](https://github.com/hashgraph-online/hol-guard/commit/c4714f2a68fb83e81c4985aa764cc4c86bd4405d))
* **context:** lead a prompt's code with the part that defines its words ([#7180](https://github.com/hashgraph-online/hol-guard/issues/7180)) ([4475afb](https://github.com/hashgraph-online/hol-guard/commit/4475afb39326bd20103a9615e065360e44e21cac))
* **context:** lead prompt context with the file the prompt names ([#7075](https://github.com/hashgraph-online/hol-guard/issues/7075)) ([1b4f27b](https://github.com/hashgraph-online/hol-guard/commit/1b4f27bbf9867711a1c5a111daba5295aadf971d))
* **daemon:** give a packaged Windows start the time it actually needs ([#6874](https://github.com/hashgraph-online/hol-guard/issues/6874)) ([bb4cea1](https://github.com/hashgraph-online/hol-guard/commit/bb4cea14ed0f1e3d7fb5396d463d552cbf19373f))
* **dashboard:** make Cloud actions links and commands accessible ([#7164](https://github.com/hashgraph-online/hol-guard/issues/7164)) ([451187c](https://github.com/hashgraph-online/hol-guard/commit/451187cd1086cbc03788fc20954be1bf231ebad5))
* **dashboard:** plain words on the CIGAR Settings and Updates tabs ([#7186](https://github.com/hashgraph-online/hol-guard/issues/7186)) ([f16fb1c](https://github.com/hashgraph-online/hol-guard/commit/f16fb1c634739d08309c8eca1c64111c9ff46ef2))
* **dashboard:** put the long Codex session switch first on CIGAR Settings ([#7202](https://github.com/hashgraph-online/hol-guard/issues/7202)) ([b03f4a0](https://github.com/hashgraph-online/hol-guard/commit/b03f4a0c980d4607c975550f7ac6bb469d18225d))
* **dashboard:** say what CIGAR does on Home and Settings in plain words ([#7053](https://github.com/hashgraph-online/hol-guard/issues/7053)) ([dca7dac](https://github.com/hashgraph-online/hol-guard/commit/dca7daca51ee6da330fdaf28709bb288fcee851a))
* **dashboard:** show Reconnect when Guard Cloud revokes this computer's connection ([#7189](https://github.com/hashgraph-online/hol-guard/issues/7189)) ([2d92bf0](https://github.com/hashgraph-online/hol-guard/commit/2d92bf0705dbd1954be6b77dea0d1e6628da6230))
* **dashboard:** smoother first run for CIGAR setup and projects ([#7204](https://github.com/hashgraph-online/hol-guard/issues/7204)) ([3532434](https://github.com/hashgraph-online/hol-guard/commit/3532434c22bb82202ede080800c9605c7654dc29))
* **desktop:** wait for a Core that outlasts the start window during bootstrap ([#6738](https://github.com/hashgraph-online/hol-guard/issues/6738)) ([4fc087a](https://github.com/hashgraph-online/hol-guard/commit/4fc087a8cbff3b3b715c36228a766a9b65c7f259))
* **gauntlet:** prepare optional extension packs without the driver's env var ([#7222](https://github.com/hashgraph-online/hol-guard/issues/7222)) ([d20c603](https://github.com/hashgraph-online/hol-guard/commit/d20c603555bce6fb31cdac5a35b6db5eaec4a504))
* **git:** allow a shared-objects clone of a local checkout ([#7155](https://github.com/hashgraph-online/hol-guard/issues/7155)) ([73fc718](https://github.com/hashgraph-online/hol-guard/commit/73fc7187646ae625d240b2b40fa29e2715b6fb50))
* **git:** read a proven origin listing without a review ([#6950](https://github.com/hashgraph-online/hol-guard/issues/6950)) ([c0ebbc6](https://github.com/hashgraph-online/hol-guard/commit/c0ebbc61e890bdacf4539f53c2662446972c44a9))
* **grok:** route Grok's workspace containment through its own hook ([#6930](https://github.com/hashgraph-online/hol-guard/issues/6930)) ([c05e0d6](https://github.com/hashgraph-online/hol-guard/commit/c05e0d6d5d779590e66fa6619e043a0ac339a602))
* **guard-command:** give AVA the contained run Vitest, Jest and Mocha already have ([#7098](https://github.com/hashgraph-online/hol-guard/issues/7098)) ([51f9bdb](https://github.com/hashgraph-online/hol-guard/commit/51f9bdbe6b7536dee7b41263b53fef323c318f83))
* **guard:** give a session's first prompt code while CIGAR starts ([#7161](https://github.com/hashgraph-online/hol-guard/issues/7161)) ([b0a4ce8](https://github.com/hashgraph-online/hol-guard/commit/b0a4ce8cec928d8061b93c0d5a20d21d391aa0a2))
* **guard:** leave passing matches out of CIGAR prompt context ([#7201](https://github.com/hashgraph-online/hol-guard/issues/7201)) ([a02d9b0](https://github.com/hashgraph-online/hol-guard/commit/a02d9b0e085549b6d6aa30ef8a5cc9b558ab0ac0))
* **guard:** let CIGAR read React files that pass a password prop ([#7145](https://github.com/hashgraph-online/hol-guard/issues/7145)) ([9913369](https://github.com/hashgraph-online/hol-guard/commit/9913369b43c0cee41cbde607ccbd91bd789efeca))
* **guard:** plan grouped shell work the sandbox was told to contain ([#7219](https://github.com/hashgraph-online/hol-guard/issues/7219)) ([e8d8f07](https://github.com/hashgraph-online/hol-guard/commit/e8d8f07e5e1befd922e222a4b8e24e12ac13f4c6))
* **guard:** read a file:// target as the path it names in Oh My Pi reads ([#7221](https://github.com/hashgraph-online/hol-guard/issues/7221)) ([8ba0371](https://github.com/hashgraph-online/hol-guard/commit/8ba03714254ef8a81c51a3782876a8c8a823ccd3))
* **guard:** read a sort key, field separator or buffer size as the option value it is ([#7118](https://github.com/hashgraph-online/hol-guard/issues/7118)) ([1282435](https://github.com/hashgraph-online/hol-guard/commit/12824357b32c4ad17bdc43209333ca6d297dee35))
* **guard:** read the columns paste, join and column lay out ([#7121](https://github.com/hashgraph-online/hol-guard/issues/7121)) ([e3702fd](https://github.com/hashgraph-online/hol-guard/commit/e3702fd7ac43a9d76917c7161574a121d950e7dc))
* **guard:** read the decompressing viewers and the remaining text filters instead of reviewing them ([#7192](https://github.com/hashgraph-online/hol-guard/issues/7192)) ([0fb41fb](https://github.com/hashgraph-online/hol-guard/commit/0fb41fb61027fdfa3da4a6b16872a3ecd11b941f))
* **guard:** read the dump and paging filters instead of reviewing them ([#7130](https://github.com/hashgraph-online/hol-guard/issues/7130)) ([3bca61e](https://github.com/hashgraph-online/hol-guard/commit/3bca61e6505d23a847d29b9cf912b93b955f8b63))
* **guard:** read the lines nl, tac, rev, fold, expand and fmt lay out ([#7125](https://github.com/hashgraph-online/hol-guard/issues/7125)) ([bf87fdd](https://github.com/hashgraph-online/hol-guard/commit/bf87fdd8380c57c972b21877007cd002f3c75092))
* **guard:** read the Windows DNS host name in the resident ([#6775](https://github.com/hashgraph-online/hol-guard/issues/6775)) ([98d5968](https://github.com/hashgraph-online/hol-guard/commit/98d5968a7bd11d57b3106b5a01943691e831b0bc))
* **guard:** run workspace Python against a venv activated outside the project ([#7224](https://github.com/hashgraph-online/hol-guard/issues/7224)) ([aaa0670](https://github.com/hashgraph-online/hol-guard/commit/aaa06704f353fe62180b98be8216e1de05b24653))
* **guard:** stop resending review events the server has permanently quarantined ([#6810](https://github.com/hashgraph-online/hol-guard/issues/6810)) ([6e8cb1e](https://github.com/hashgraph-online/hol-guard/commit/6e8cb1ea3052c944cddf5fca749b8a453ba214f9))
* **hooks:** hand a stale bounded bridge's hook to the runtime the resident runs ([#6979](https://github.com/hashgraph-online/hol-guard/issues/6979)) ([8ab38cc](https://github.com/hashgraph-online/hol-guard/commit/8ab38ccf4400891874bb9961fd10d500edf57d10))
* **local-cli:** launch a pasted script as an MCP server only when its source serves MCP ([#6905](https://github.com/hashgraph-online/hol-guard/issues/6905)) ([eec2160](https://github.com/hashgraph-online/hol-guard/commit/eec2160ed28d71bebc135d051364194573ce4509))
* **mcp.aseprite:** describe the published 0.2.0 server ([a3bb602](https://github.com/hashgraph-online/hol-guard/commit/a3bb60269594cb3f2879636793ce869f369f4e4c))
* **mcp:** decide calls to non-ASCII tool names in the native relay ([#6763](https://github.com/hashgraph-online/hol-guard/issues/6763)) ([cfb2701](https://github.com/hashgraph-online/hol-guard/commit/cfb2701921ac32aad2bbdcbba94598311fcce853))
* **mcp:** launch Cline's managed MCP servers through the native relay ([#6749](https://github.com/hashgraph-online/hol-guard/issues/6749)) ([7c9965c](https://github.com/hashgraph-online/hol-guard/commit/7c9965c20283194337a509818c1c5d3930412a1d))
* **mcp:** say when a server exits before Guard's discovery probe hears it ([#7152](https://github.com/hashgraph-online/hol-guard/issues/7152)) ([1312c0c](https://github.com/hashgraph-online/hol-guard/commit/1312c0c5bbc5cad24e7bfb7c6eebfc2c0c80f99f))
* **muse:** keep skill discovery issue ids free of local paths ([#7166](https://github.com/hashgraph-online/hol-guard/issues/7166)) ([a61cd76](https://github.com/hashgraph-online/hol-guard/commit/a61cd76fac1dd4f2cf2315d141f82f2275f6e16f))
* **network-protection:** verify bundles whose threat feeds exceed 4,096 entries ([#7138](https://github.com/hashgraph-online/hol-guard/issues/7138)) ([506d52b](https://github.com/hashgraph-online/hol-guard/commit/506d52bc1122fa5e01a52e7ba18f95cf6b2ed9ef))
* **network:** refresh a lapsed token before giving up on the network bundle ([#7149](https://github.com/hashgraph-online/hol-guard/issues/7149)) ([4d2fffd](https://github.com/hashgraph-online/hol-guard/commit/4d2fffde9b7ceb8ac74860790b116833b61f5f91))
* **network:** verify a network protection bundle too large for a request frame ([#7148](https://github.com/hashgraph-online/hol-guard/issues/7148)) ([a25e3a5](https://github.com/hashgraph-online/hol-guard/commit/a25e3a5d5eca39d11ba3d5e2c658453ab89bf9a6))
* **package:** bind a pinned tsc through its typescript package ([#6923](https://github.com/hashgraph-online/hol-guard/issues/6923)) ([afaba69](https://github.com/hashgraph-online/hol-guard/commit/afaba69b9589c4d0ea5ff3db772d823635133756))
* **package:** name the distribution a local wheel installs ([#6989](https://github.com/hashgraph-online/hol-guard/issues/6989)) ([1f2a125](https://github.com/hashgraph-online/hol-guard/commit/1f2a12598b389b21e6aeba2b42780e3cf1e2bf5e))
* **package:** read a pnpm monorepo lockfile through its importer ([#6939](https://github.com/hashgraph-online/hol-guard/issues/6939)) ([011c005](https://github.com/hashgraph-online/hol-guard/commit/011c005f2132d973efa198b8212554a83b1a5a5e))
* **package:** read a test script's runner body with that runner's own grammar ([#6973](https://github.com/hashgraph-online/hol-guard/issues/6973)) ([daaee0a](https://github.com/hashgraph-online/hol-guard/commit/daaee0a0905bda92de7f2ffd532a6f87998f6a8d))
* **package:** read bun's workspace selector before its verb ([#6988](https://github.com/hashgraph-online/hol-guard/issues/6988)) ([b5c1204](https://github.com/hashgraph-online/hol-guard/commit/b5c120467cb133b8f5d3467aebf9fe76f043aa41))
* **package:** read pnpm and yarn lockfiles for the pinned-runner verdict ([#6932](https://github.com/hashgraph-online/hol-guard/issues/6932)) ([43e3962](https://github.com/hashgraph-online/hol-guard/commit/43e3962c7c5690a6bfd2b4c091e000dd858ac698))
* **package:** review the package npm's config adds to an npx launch ([#7035](https://github.com/hashgraph-online/hol-guard/issues/7035)) ([8c074da](https://github.com/hashgraph-online/hol-guard/commit/8c074dad669f760f8d6e1625d94956500e3cfe57))
* **package:** run a project's own pinned runner without a package review ([#6906](https://github.com/hashgraph-online/hol-guard/issues/6906)) ([9f14e9c](https://github.com/hashgraph-online/hol-guard/commit/9f14e9caf711caf0db901e02e0bd93f7d88d4a6d))
* **package:** run a selected pnpm or yarn exec in the workspace sandbox ([#6990](https://github.com/hashgraph-online/hol-guard/issues/6990)) ([fc299b3](https://github.com/hashgraph-online/hol-guard/commit/fc299b3bde1906edecd633bd525b89adfda77455))
* **policy:** acknowledge v2 bundles that carry no managed delivery ([#6783](https://github.com/hashgraph-online/hol-guard/issues/6783)) ([9c9d16d](https://github.com/hashgraph-online/hol-guard/commit/9c9d16d3becb0f8662fbada6b1efea9f0ce52216))
* **policy:** ask before a command a Cloud review rule names ([#6834](https://github.com/hashgraph-online/hol-guard/issues/6834)) ([136dfd5](https://github.com/hashgraph-online/hol-guard/commit/136dfd5bee7ef0a942cd7e262558c8542a03a625))
* **policy:** enforce Cloud review rules from v2 bundles ([#6833](https://github.com/hashgraph-online/hol-guard/issues/6833)) ([43d6990](https://github.com/hashgraph-online/hol-guard/commit/43d699054851108b951ac969900878e53cb1ca69))
* **policy:** let policy commands run first on a new Guard home ([#6937](https://github.com/hashgraph-online/hol-guard/issues/6937)) ([97b1b22](https://github.com/hashgraph-online/hol-guard/commit/97b1b22f949b9632e9391b4a64041cc17ec9c3f7))
* **policy:** say how many inactive devices Cloud left out of policy status ([#6900](https://github.com/hashgraph-online/hol-guard/issues/6900)) ([ca158ba](https://github.com/hashgraph-online/hol-guard/commit/ca158ba9377eae55a4f070e599e83b351b6e9d56))
* **policy:** show Cloud's version number for an applied v1 bundle in policy status ([#6852](https://github.com/hashgraph-online/hol-guard/issues/6852)) ([a90a055](https://github.com/hashgraph-online/hol-guard/commit/a90a05547a7b50e9cda7c9eb5a01df8968fa99ef))
* **policy:** stop holding a new publication against an older v1 shadow ([#6853](https://github.com/hashgraph-online/hol-guard/issues/6853)) ([7f5f457](https://github.com/hashgraph-online/hol-guard/commit/7f5f4572550e9efd305a457ab844b1ca02bd9bc8))
* **policy:** tell users how to show a policy with workspace rules ([#6926](https://github.com/hashgraph-online/hol-guard/issues/6926)) ([47d4d3e](https://github.com/hashgraph-online/hol-guard/commit/47d4d3ea1d2d5ac5b5208814887443fc9efc16e4))
* **pretool:** allow an Oh My Pi search whose path argument is left empty ([#7234](https://github.com/hashgraph-online/hol-guard/issues/7234)) ([cf167d2](https://github.com/hashgraph-online/hol-guard/commit/cf167d25d90c87bf983815806b76fed3e9dd2103))
* **pretool:** treat an empty structured field as absent, not a malformed payload ([#7216](https://github.com/hashgraph-online/hol-guard/issues/7216)) ([3a6f0ac](https://github.com/hashgraph-online/hol-guard/commit/3a6f0ac9a7f57e9c709bf15e5cb191aa026338a6))
* **prompt:** stop holding secret-category prompts and review their tool calls instead ([#7157](https://github.com/hashgraph-online/hol-guard/issues/7157)) ([ce40b11](https://github.com/hashgraph-online/hol-guard/commit/ce40b118ca4f777c5fa486ccdd5975e631930570))
* **reads:** read a project's own hidden configuration instead of refusing its name ([#7163](https://github.com/hashgraph-online/hol-guard/issues/7163)) ([de6ea15](https://github.com/hashgraph-online/hol-guard/commit/de6ea159774364c59f7c0aac0ef92009a05386e8))
* **review:** stop advising a split that cannot reduce a chained review ([#7156](https://github.com/hashgraph-online/hol-guard/issues/7156)) ([e4b1f16](https://github.com/hashgraph-online/hol-guard/commit/e4b1f16b93db2da8345159cf57497efe320efae3))
* **runners:** read cucumber-js runs inside their own workspace ([#7114](https://github.com/hashgraph-online/hol-guard/issues/7114)) ([e916591](https://github.com/hashgraph-online/hol-guard/commit/e916591579c55531405807ecb88b8ac40cb7599d))
* **runners:** read tap, borp, poku and lab runs inside their own workspace ([#7153](https://github.com/hashgraph-online/hol-guard/issues/7153)) ([a6f4fe1](https://github.com/hashgraph-online/hol-guard/commit/a6f4fe199974a4cc78119e787ec8d66fad6d6810))
* **runners:** read tape and tsd runs inside their own workspace ([#7111](https://github.com/hashgraph-online/hol-guard/issues/7111)) ([9eccb63](https://github.com/hashgraph-online/hol-guard/commit/9eccb63716e40e4811fa4b7a819042dfb59b697b))
* **runners:** read tsx --test the way node --test already reads it ([#7108](https://github.com/hashgraph-online/hol-guard/issues/7108)) ([bee0040](https://github.com/hashgraph-online/hol-guard/commit/bee00406c420263a30b748687546dc47415d79dc))
* **runtime:** let Cursor and ZCode retries reach the approval the user gave ([#6873](https://github.com/hashgraph-online/hol-guard/issues/6873)) ([19b22c3](https://github.com/hashgraph-online/hol-guard/commit/19b22c3f460f127183ac1da48314dd353b3735a5))
* **runtime:** record the Guard version on native review requests ([#6977](https://github.com/hashgraph-online/hol-guard/issues/6977)) ([220e31e](https://github.com/hashgraph-online/hol-guard/commit/220e31effebc81f6e58da3c2f0be1cd81768b12d))
* **runtime:** run every read-only containment profile on Linux ([#6993](https://github.com/hashgraph-online/hol-guard/issues/6993)) ([36d2f6d](https://github.com/hashgraph-online/hol-guard/commit/36d2f6d18013cc50cd67aadd6fd522c127e88e25))
* **runtime:** share one file among older durable runtime copies ([#6975](https://github.com/hashgraph-online/hol-guard/issues/6975)) ([8861c4f](https://github.com/hashgraph-online/hol-guard/commit/8861c4fd306ab63d39e5d76ae390b263195f39df))
* **runtime:** show matched code, not a file list, when CIGAR is busy or late ([#7209](https://github.com/hashgraph-online/hol-guard/issues/7209)) ([61bc1c0](https://github.com/hashgraph-online/hol-guard/commit/61bc1c095eca9eb4e03f6a4bb80e70b2bc91d712))
* **sandbox:** run the tool a macOS developer shim forwards to inside the workspace sandbox ([#6991](https://github.com/hashgraph-online/hol-guard/issues/6991)) ([19d7c6a](https://github.com/hashgraph-online/hol-guard/commit/19d7c6a765a5e6fae2eb767338f8c0bd122c0755))
* **scanner:** read the zip behind a self-extracting stub ([#6843](https://github.com/hashgraph-online/hol-guard/issues/6843)) ([f01b1ba](https://github.com/hashgraph-online/hol-guard/commit/f01b1bab31796a16c3f6693beebc9935ad384263))
* **scanner:** wipe the archive buffers the secret scan reads from ([#6854](https://github.com/hashgraph-online/hol-guard/issues/6854)) ([e3d56de](https://github.com/hashgraph-online/hol-guard/commit/e3d56de3dfda55299b823a1bb80682cc183c0e4f))
* **scanner:** wipe the file buffers the secret scan reads from ([#6847](https://github.com/hashgraph-online/hol-guard/issues/6847)) ([c62a118](https://github.com/hashgraph-online/hol-guard/commit/c62a11850f9a4bc4dab330b8639a04b1dc506f4c))
* **status:** drop team policy fields that were always false ([#7096](https://github.com/hashgraph-online/hol-guard/issues/7096)) ([2048060](https://github.com/hashgraph-online/hol-guard/commit/2048060bd07446cb7b6f63b9901d9973f29410d9))
* **supply-chain:** give the Cloud evaluate retry a longer deadline than the first try ([#6862](https://github.com/hashgraph-online/hol-guard/issues/6862)) ([2ec0224](https://github.com/hashgraph-online/hol-guard/commit/2ec0224ceca25c306d1ec2b93245d8f74b3469ad))
* **test:** read every file a tsx test run loads ([#6954](https://github.com/hashgraph-online/hol-guard/issues/6954)) ([cd14e04](https://github.com/hashgraph-online/hol-guard/commit/cd14e045f420b6e00acd708abd8f9ae69b80a795))
* **worktree:** recognise a branch named after the worktree start point ([#7135](https://github.com/hashgraph-online/hol-guard/issues/7135)) ([09ed8e1](https://github.com/hashgraph-online/hol-guard/commit/09ed8e1d7a38b42423d9dd436411fe3696dc39a2))


### Performance Improvements

* **approvals:** settle a claimed native review retry in one store call ([#6715](https://github.com/hashgraph-online/hol-guard/issues/6715)) ([ccaf48f](https://github.com/hashgraph-online/hol-guard/commit/ccaf48f74c64a33415e0b6e739d2998be425a3bc))
* **guard:** derive policy-bundle claim identities in the resident ([#6777](https://github.com/hashgraph-online/hol-guard/issues/6777)) ([84aed73](https://github.com/hashgraph-online/hol-guard/commit/84aed7335eb536eb523716d9858c62b90c782d26))
* **guard:** derive policy-bundle lookup identities in the resident ([#6771](https://github.com/hashgraph-online/hol-guard/issues/6771)) ([193f833](https://github.com/hashgraph-online/hol-guard/commit/193f83386f931aab751ff1fa294af6afc04fa4ee))
* **hook:** queue an edge PostToolUse activity behind its receipt ([#6736](https://github.com/hashgraph-online/hol-guard/issues/6736)) ([104fbf6](https://github.com/hashgraph-online/hol-guard/commit/104fbf6cf8830f262d1d03892bec8bcc4b23847f))
* **hook:** queue an edge PreToolUse activity the daemon returns as rendered ([#6745](https://github.com/hashgraph-online/hol-guard/issues/6745)) ([a2d5c03](https://github.com/hashgraph-online/hol-guard/commit/a2d5c03b3860b0dfd462aa2df1362c78ebe3a9a4))
* **hook:** record a direct answer's command activity in the resident ([#6724](https://github.com/hashgraph-online/hol-guard/issues/6724)) ([83a6d80](https://github.com/hashgraph-online/hol-guard/commit/83a6d80f18ce5ce4f20672991d7ff16ff40a128f))


### Dependencies

* **actions:** bump actions/download-artifact from 8.0.1 to 8.0.2 ([#3167](https://github.com/hashgraph-online/hol-guard/issues/3167)) ([a1e15ff](https://github.com/hashgraph-online/hol-guard/commit/a1e15ffdc73525f26611df15ac8a6e601afa9f39))
* **actions:** bump actions/setup-node from 4.4.0 to 7.1.0 ([#6982](https://github.com/hashgraph-online/hol-guard/issues/6982)) ([da1b7eb](https://github.com/hashgraph-online/hol-guard/commit/da1b7eb35b0b973dca29b79d41cd5c50fae27017))
* **actions:** bump actions/upload-artifact from 7.0.1 to 7.0.2 ([#6981](https://github.com/hashgraph-online/hol-guard/issues/6981)) ([ab1c356](https://github.com/hashgraph-online/hol-guard/commit/ab1c356b7cfd6ebbade6ca8987bac798ac835647))
* **actions:** bump astral-sh/setup-uv from 8.2.0 to 10.3.3 ([#6983](https://github.com/hashgraph-online/hol-guard/issues/6983)) ([c86b82e](https://github.com/hashgraph-online/hol-guard/commit/c86b82e912fbadbaf588caa9db8f9dce4bc171f0))
* **actions:** bump codeql init and analyze together to 4.38.2 ([#7002](https://github.com/hashgraph-online/hol-guard/issues/7002)) ([9da8e90](https://github.com/hashgraph-online/hol-guard/commit/9da8e905d965e8534a80936998abf36859dafced))
* **actions:** bump docker/build-push-action from 7.2.0 to 7.4.0 ([#3159](https://github.com/hashgraph-online/hol-guard/issues/3159)) ([27c0450](https://github.com/hashgraph-online/hol-guard/commit/27c04508b798a4c3fe971631cb4ab6af05c8c7eb))
* **actions:** bump docker/login-action from 4.2.0 to 4.6.0 ([#3166](https://github.com/hashgraph-online/hol-guard/issues/3166)) ([31aee03](https://github.com/hashgraph-online/hol-guard/commit/31aee039fa811b7ded3c0d0925157bd29a25c078))
* **actions:** bump github/codeql-action/upload-sarif from 4.38.1 to 4.38.2 ([#3157](https://github.com/hashgraph-online/hol-guard/issues/3157)) ([285a9e1](https://github.com/hashgraph-online/hol-guard/commit/285a9e1a5162b30146354dcf12cae71cf4fad588))
* **docker:** bump the docker-all group across 3 directories with 1 update ([#6987](https://github.com/hashgraph-online/hol-guard/issues/6987)) ([67fa59b](https://github.com/hashgraph-online/hol-guard/commit/67fa59b31d9e9dcdc63fe1952e9d29082c106be1))


### Documentation

* **extension-builder:** explain when to add a hosted action binding and how it is reviewed ([#7069](https://github.com/hashgraph-online/hol-guard/issues/7069)) ([fd5dd05](https://github.com/hashgraph-online/hol-guard/commit/fd5dd056ffcdb20bf152f7a0dd95447cd5c4a558))
* **extensions:** test contributions with an installed Guard ([#7116](https://github.com/hashgraph-online/hol-guard/issues/7116)) ([c03c82a](https://github.com/hashgraph-online/hol-guard/commit/c03c82aab6e5f140c18ca8986da8e4ba89a1ecf9))

## [3.58.0](https://github.com/hashgraph-online/hol-guard/compare/v3.57.0...v3.58.0) (2026-10-27)


### Features

* **dashboard:** show finding evidence apart from install policy ([#6182](https://github.com/hashgraph-online/hol-guard/issues/6182)) ([08553d7](https://github.com/hashgraph-online/hol-guard/commit/08553d7b4b3eaab634f6c09f0846b1e828ea33d5))
* **extensions:** add Astrix command and MCP contributions ([4c5fb48](https://github.com/hashgraph-online/hol-guard/commit/4c5fb48b969d167132dedf569b7ccda951cc0652))
* **extensions:** add drip command safety extension ([b030e35](https://github.com/hashgraph-online/hol-guard/commit/b030e35e400417e56397bf178c290791913a8a1d))
* **extensions:** add GiviLoop command controls ([4c682be](https://github.com/hashgraph-online/hol-guard/commit/4c682beb0f638e5b0bf7624891a0fc930915c409))
* **extensions:** add the agent-gauntlet command extension ([6f36e93](https://github.com/hashgraph-online/hol-guard/commit/6f36e93f0ccf6b69ba0cda830b7d5fd848ac12ed))
* **extensions:** add the Mori command extension ([a5cd796](https://github.com/hashgraph-online/hol-guard/commit/a5cd7965e22feaa0b514291066ce83cb50748813))
* **extensions:** add the OpenComms command extension ([0c210ac](https://github.com/hashgraph-online/hol-guard/commit/0c210ac21f8255d6687a30141db133441fc3c8d8))
* **extensions:** add the ShieldEnv command extension ([#6177](https://github.com/hashgraph-online/hol-guard/issues/6177)) ([d493d69](https://github.com/hashgraph-online/hol-guard/commit/d493d6976cf9ff606ca48bb473fcf79e1d13946e))
* **guard:** approve a paused package install in the terminal that ran it ([#6095](https://github.com/hashgraph-online/hol-guard/issues/6095)) ([0545f60](https://github.com/hashgraph-online/hol-guard/commit/0545f60c7aa2c35c295d87ce6208e6a35973d1cd))
* **guard:** assemble the local CLI inventory in the resident ([#6039](https://github.com/hashgraph-online/hol-guard/issues/6039)) ([a7b9218](https://github.com/hashgraph-online/hol-guard/commit/a7b92180ca8d1f6b0860bb1af2bee88163bbacc4))
* **guard:** check agent plugin hooks and MCP servers in workspace assessments ([#6027](https://github.com/hashgraph-online/hol-guard/issues/6027)) ([196b372](https://github.com/hashgraph-online/hol-guard/commit/196b37221e1342ee60edddeaae45e4f4f79fdbb9))
* **guard:** check configured MCP servers in workspace assessments ([#5993](https://github.com/hashgraph-online/hol-guard/issues/5993)) ([6c88b29](https://github.com/hashgraph-online/hol-guard/commit/6c88b291472054dfd10df033f1314f8636683eae))
* **guard:** check GitHub Actions workflows in workspace assessments ([#6082](https://github.com/hashgraph-online/hol-guard/issues/6082)) ([93f8c30](https://github.com/hashgraph-online/hol-guard/commit/93f8c30c22a81bb157bf80dfd76e4a599afde74c))
* **guard:** check project agent hooks in background workspace assessments ([#6014](https://github.com/hashgraph-online/hol-guard/issues/6014)) ([3083c57](https://github.com/hashgraph-online/hol-guard/commit/3083c57d24c81e48c56e115e2161c415d53a51e6))
* **guard:** count why the bounded bridges hand a hook to the daemon ([#6076](https://github.com/hashgraph-online/hol-guard/issues/6076)) ([0e1f0e2](https://github.com/hashgraph-online/hol-guard/commit/0e1f0e218239e240735e303e746a4f067be19c9f))
* **guard:** count why the Grok bridge hands a hook to the daemon ([#6071](https://github.com/hashgraph-online/hol-guard/issues/6071)) ([88695e2](https://github.com/hashgraph-online/hol-guard/commit/88695e21361aac581e3ba35cae347c580ed64cfb))
* **guard:** let the native runtime verify a supply-chain bundle ([2ab4140](https://github.com/hashgraph-online/hol-guard/commit/2ab4140711b6afc12a4cd423a37783be467866c4))
* **guard:** reconcile temporary MCP grants in the resident ([#6025](https://github.com/hashgraph-online/hol-guard/issues/6025)) ([ec9ee4e](https://github.com/hashgraph-online/hol-guard/commit/ec9ee4efcaf8e82b769056a85f9fd0c222f58995))
* **guard:** write policy decisions in the resident ([#6023](https://github.com/hashgraph-online/hol-guard/issues/6023)) ([4d86669](https://github.com/hashgraph-online/hol-guard/commit/4d86669af6831c3a7e55327f12e772f9f5d5e13b))
* **mcp-servers:** add the Arch MCP contribution ([6827a43](https://github.com/hashgraph-online/hol-guard/commit/6827a43377c851bba92377957906c841a6a52bc6))
* **mcp-servers:** add the borer MCP contribution ([41f6c0e](https://github.com/hashgraph-online/hol-guard/commit/41f6c0ece2374e53924a1371eab6c000f3ecf964))
* **mcp:** add the keepAwake MCP server ([61352fb](https://github.com/hashgraph-online/hol-guard/commit/61352fb30c56ee5a8af1cd6672023976ae008ff2))
* **mcp:** add the opt-in Oids remote server contribution ([09ba7a7](https://github.com/hashgraph-online/hol-guard/commit/09ba7a74fc810a3e465c1406804bc515a03b00f5))
* **native:** read a packaged hook file's identity in the resident ([#5873](https://github.com/hashgraph-online/hol-guard/issues/5873)) ([b78aa8d](https://github.com/hashgraph-online/hol-guard/commit/b78aa8db2439d4db43ba3d4bf68757189bf57a45))
* **plugin-kit:** print a listing owner's HOL stats with hol-guard plugin stats ([#6031](https://github.com/hashgraph-online/hol-guard/issues/6031)) ([2dc9e9a](https://github.com/hashgraph-online/hol-guard/commit/2dc9e9a24fda7e51df923919b63a6b0390d60ec4))
* **plugin-release:** attest a CycloneDX SBOM and annotate changes since the previous release ([#6024](https://github.com/hashgraph-online/hol-guard/issues/6024)) ([96d7a50](https://github.com/hashgraph-online/hol-guard/commit/96d7a506fa6429feff54927fa65bd6223ec4f6f0))
* **plugin:** check and convert plugins against the Agent Plugins spec ([#6021](https://github.com/hashgraph-online/hol-guard/issues/6021)) ([fc270a1](https://github.com/hashgraph-online/hol-guard/commit/fc270a183382f0e567b556bb94c7d957d00a8ebf))
* **plugin:** gate installs on HOL's scan result and pin them to the scanned commit ([#6092](https://github.com/hashgraph-online/hol-guard/issues/6092)) ([416cad0](https://github.com/hashgraph-online/hol-guard/commit/416cad0a311a3d415b62c84a00c71f41bcb4b748))
* **plugin:** install and uninstall HOL listings with each runtime's CLI ([#6013](https://github.com/hashgraph-online/hol-guard/issues/6013)) ([0096dce](https://github.com/hashgraph-online/hol-guard/commit/0096dcee02ebaabfc0bf4a106fdaeffb72a1522b))
* **plugin:** let plugin install read specs from a test portal ([#6087](https://github.com/hashgraph-online/hol-guard/issues/6087)) ([36a1625](https://github.com/hashgraph-online/hol-guard/commit/36a162583de8fc10744c83574cee0e9fd32d5c94))
* **plugin:** let the release summary carry one HOL Blue line ([#5988](https://github.com/hashgraph-online/hol-guard/issues/5988)) ([aa04f90](https://github.com/hashgraph-online/hol-guard/commit/aa04f90daae5f9f1023f211260bc50d18c31b7bc))
* **plugin:** make plugin install and uninstall easier to read and recover from ([#6094](https://github.com/hashgraph-online/hol-guard/issues/6094)) ([98e9bf9](https://github.com/hashgraph-online/hol-guard/commit/98e9bf93100dd39da674bb6a3173b6fdaa23d91d))
* **plugin:** print a draft .well-known plugin card ([#6033](https://github.com/hashgraph-online/hol-guard/issues/6033)) ([b3681a6](https://github.com/hashgraph-online/hol-guard/commit/b3681a6692c3f139f2ebf7246002d4d1f518ff7f))
* **plugin:** say how to get HOL Guard in the README install block and explain a missing native runtime ([#6091](https://github.com/hashgraph-online/hol-guard/issues/6091)) ([b4c1f04](https://github.com/hashgraph-online/hol-guard/commit/b4c1f04b12b901a3634ac1130081dee5ed75cf5b))
* **plugin:** stop risky plugin installs, pin both runtimes and run only absolute programs ([#6093](https://github.com/hashgraph-online/hol-guard/issues/6093)) ([6f6fd53](https://github.com/hashgraph-online/hol-guard/commit/6f6fd53ec4352efce74c180645939b4460d667d7))
* **policy:** derive a cached bundle's decision identities in the resident ([#6067](https://github.com/hashgraph-online/hol-guard/issues/6067)) ([bffc340](https://github.com/hashgraph-online/hol-guard/commit/bffc340ae59833cb9ba64444118128801cee9063))
* **runtime:** authenticate adapter state in the native runtime ([#6121](https://github.com/hashgraph-online/hol-guard/issues/6121)) ([f7fe269](https://github.com/hashgraph-online/hol-guard/commit/f7fe26933445bb425724de5dbb37f43c760cea22))
* **runtime:** compose the live Codex allow artifact in the resident ([#6103](https://github.com/hashgraph-online/hol-guard/issues/6103)) ([d35783f](https://github.com/hashgraph-online/hol-guard/commit/d35783f1918d54d802c19ea3c7f7c8dfd298af37))
* **runtime:** derive and publish the policy verifier key natively ([#6011](https://github.com/hashgraph-online/hol-guard/issues/6011)) ([b036d45](https://github.com/hashgraph-online/hol-guard/commit/b036d45cd416161e1afc10710b43234dc19823df))
* **runtime:** report running processes on the build they started from ([#6234](https://github.com/hashgraph-online/hol-guard/issues/6234)) ([0450ff8](https://github.com/hashgraph-online/hol-guard/commit/0450ff865b321f461762e79c4fec68d63fc3dfe3))
* **runtime:** resolve package risk actions inside the native runtime ([927edc8](https://github.com/hashgraph-online/hol-guard/commit/927edc891f8a99f61b248bc6dc39087dfe0965ed))
* **runtime:** sign and verify command envelopes in the native runtime ([#6116](https://github.com/hashgraph-online/hol-guard/issues/6116)) ([19281e4](https://github.com/hashgraph-online/hol-guard/commit/19281e4d66a846f52e7f76075845d9fa1b560566))
* **runtime:** sign workflow capabilities in the native resident ([#6052](https://github.com/hashgraph-online/hol-guard/issues/6052)) ([55dd1b8](https://github.com/hashgraph-online/hol-guard/commit/55dd1b8bb9613ccfe23d01e9e5ac81a98d5f47bd))
* **runtime:** verify Guard Cloud command capabilities in the runtime ([#6079](https://github.com/hashgraph-online/hol-guard/issues/6079)) ([c05eec8](https://github.com/hashgraph-online/hol-guard/commit/c05eec893eb95a9c20962b16e7c58d94dc137cc4))
* **store:** resolve an exact cloud review inside the native runtime ([7c6137d](https://github.com/hashgraph-online/hol-guard/commit/7c6137de24cd5764d7fc1cfbf3dc2e01606a6ff2))
* **workspace:** check agent skills in background workspace assessments ([#5990](https://github.com/hashgraph-online/hol-guard/issues/5990)) ([fdd541c](https://github.com/hashgraph-online/hol-guard/commit/fdd541cf919a7235ea569765c266f290becbbed0))
* **workspace:** flag editor tasks and dev container commands that run on their own ([#6143](https://github.com/hashgraph-online/hol-guard/issues/6143)) ([f66a0df](https://github.com/hashgraph-online/hol-guard/commit/f66a0dfd287a7d9f2f77ed2c4db2688ac710b379))


### Bug Fixes

* **adapters:** find user-installed CLIs when Guard runs with the desktop launch PATH ([#6099](https://github.com/hashgraph-online/hol-guard/issues/6099)) ([b0949c6](https://github.com/hashgraph-online/hol-guard/commit/b0949c6d1d9c4291a2d636ab3156a43051f0fb20))
* **authority:** finish an interrupted control-authority commit on the next read ([#6042](https://github.com/hashgraph-online/hol-guard/issues/6042)) ([c1e8119](https://github.com/hashgraph-online/hol-guard/commit/c1e811920f600c171cc3ca9117c63ce9abbb265f))
* **catalog:** give Sigstore's trust refresh CA roots in the packaged runtime ([#6058](https://github.com/hashgraph-online/hol-guard/issues/6058)) ([33d574b](https://github.com/hashgraph-online/hol-guard/commit/33d574b0cf97748559604227bc43f6bea21179a7))
* **ci:** classify the raw artifact fields helper in the runtime scope ([#6066](https://github.com/hashgraph-online/hol-guard/issues/6066)) ([b7bc104](https://github.com/hashgraph-online/hol-guard/commit/b7bc10497ba7d55d66579dddf78d7be2604a84ce))
* **claude:** store a tool-call permission notice with its credentials masked ([#6001](https://github.com/hashgraph-online/hol-guard/issues/6001)) ([408a8a0](https://github.com/hashgraph-online/hol-guard/commit/408a8a0d7f1519210b3e88f45c4c4021240a3717))
* **cli:** explain native runtime installation requirements ([#5940](https://github.com/hashgraph-online/hol-guard/issues/5940)) ([64a3e03](https://github.com/hashgraph-online/hol-guard/commit/64a3e037ad9c20702235b6e85ba85fdd917fa67c))
* **cloud:** downgrade a catalog sync only when no page reached Cloud ([#6205](https://github.com/hashgraph-online/hol-guard/issues/6205)) ([ef3f617](https://github.com/hashgraph-online/hol-guard/commit/ef3f6170d1f9b1cc6a5c38a8945e767d1032fa9f))
* **cloud:** downgrade a sync whose catalog view was evicted instead of failing it ([6677f9d](https://github.com/hashgraph-online/hol-guard/commit/6677f9d096609527076e0affc0028fe5addb7624))
* **command:** decide the protected harness configuration paths natively ([#5876](https://github.com/hashgraph-online/hol-guard/issues/5876)) ([ae198f9](https://github.com/hashgraph-online/hol-guard/commit/ae198f928d661bc5a876cc73a4a3156fdb63ed57))
* **command:** follow a project lookup up to the workspace root ([df70ec6](https://github.com/hashgraph-online/hol-guard/commit/df70ec6c9274473f8570b78ef5548db15a1d6c31))
* **command:** let an agent read Guard's own records without an approval ([#6016](https://github.com/hashgraph-online/hol-guard/issues/6016)) ([34b6b3a](https://github.com/hashgraph-online/hol-guard/commit/34b6b3ab1feb5d475f1504343cc0f5c6f566263e))
* **command:** read a bounded jq filter over a piped read as a read ([#6018](https://github.com/hashgraph-online/hol-guard/issues/6018)) ([a9f3972](https://github.com/hashgraph-online/hol-guard/commit/a9f3972c191ce3ef2853fba740347a3c5369baf0))
* **command:** read a package directory flag the same way for every verb ([#6003](https://github.com/hashgraph-online/hol-guard/issues/6003)) ([0857196](https://github.com/hashgraph-online/hol-guard/commit/0857196982fcc37c1edbc434bbfff269e58ed219))
* **command:** read a package manager's quiet and workspace options as part of its verb ([80d7efd](https://github.com/hashgraph-online/hol-guard/commit/80d7efd2ce150e70d214fdc995769948f2c5168f))
* **command:** read a repository's own hooks directory as the developer's ([#6233](https://github.com/hashgraph-online/hol-guard/issues/6233)) ([1214dbb](https://github.com/hashgraph-online/hol-guard/commit/1214dbb7c3146288c9d4801956e798d015bc5a30))
* **command:** read the Guard approval command's own help without a review ([#6074](https://github.com/hashgraph-online/hol-guard/issues/6074)) ([db4b681](https://github.com/hashgraph-online/hol-guard/commit/db4b6816c43e4692321271bf4acfd2b444997a71))
* **command:** read the launcher's own help, posture and delimited inspection without a review ([#6072](https://github.com/hashgraph-online/hol-guard/issues/6072)) ([1db0d56](https://github.com/hashgraph-online/hol-guard/commit/1db0d5693b009b3730094f5a3713659c838015ab))
* **command:** read the removal of a worktree that is already gone as a removal that takes nothing away ([#6101](https://github.com/hashgraph-online/hol-guard/issues/6101)) ([2e307c6](https://github.com/hashgraph-online/hol-guard/commit/2e307c6128f4d0f2648759b68532ecfc9dc9cacb))
* **command:** refuse a contained run that hands the shell a directory search path ([#5996](https://github.com/hashgraph-online/hol-guard/issues/5996)) ([f82dcce](https://github.com/hashgraph-online/hol-guard/commit/f82dccec4fd168df4d41a2c0cd22515bfa84e783))
* **command:** resolve a package manager past Guard's own shim before judging containment ([0c89b8d](https://github.com/hashgraph-online/hol-guard/commit/0c89b8db0f32fdebe8dc13ee8fc4f38f9082e6b1))
* **command:** resolve a relative symlink source the way the kernel does ([#6077](https://github.com/hashgraph-online/hol-guard/issues/6077)) ([7fb5097](https://github.com/hashgraph-online/hol-guard/commit/7fb50978e4fc5592fce6f38f759cf94f0b0f9b40))
* **command:** walk a project's own skills tree without review ([#5994](https://github.com/hashgraph-online/hol-guard/issues/5994)) ([0561efc](https://github.com/hashgraph-online/hol-guard/commit/0561efc939e0b93c983d390884e6baae156e1783))
* **connect:** ask for a new device code when Guard Cloud's approval answer is lost ([#6226](https://github.com/hashgraph-online/hol-guard/issues/6226)) ([f8a906a](https://github.com/hashgraph-online/hol-guard/commit/f8a906a177515d286b0350c7fedc0dffee8bdc59))
* **connect:** keep polling for device approval when one request goes unanswered ([#6005](https://github.com/hashgraph-online/hol-guard/issues/6005)) ([ac1a0b9](https://github.com/hashgraph-online/hol-guard/commit/ac1a0b998b5b184399b7dd85658d27482295b2e1))
* **dashboard:** explain extension policy save failures instead of printing daemon codes ([#6019](https://github.com/hashgraph-online/hol-guard/issues/6019)) ([7c8fe3a](https://github.com/hashgraph-online/hol-guard/commit/7c8fe3abf9eb703f8fe7f7ee4e5446aa4104101b))
* **dashboard:** keep the last check time visible on workspace findings ([#6211](https://github.com/hashgraph-online/hol-guard/issues/6211)) ([6ae5d20](https://github.com/hashgraph-online/hol-guard/commit/6ae5d20325c28bdc85144d2480b3856a5214c405))
* **dashboard:** keep the standalone Sync approval about syncing and close it when the sync succeeds ([#6028](https://github.com/hashgraph-online/hol-guard/issues/6028)) ([05febb2](https://github.com/hashgraph-online/hol-guard/commit/05febb2177ec8b057678922de0d559dd6bf81d81))
* **dashboard:** show Guard's advice when workspace findings cannot reach the daemon ([#6219](https://github.com/hashgraph-online/hol-guard/issues/6219)) ([5fd83f6](https://github.com/hashgraph-online/hol-guard/commit/5fd83f6122e1e9aa9e4078793a3dae65041fb93c))
* **dashboard:** stop asking a connected device to connect Guard Cloud when intel has not synced ([#6041](https://github.com/hashgraph-online/hol-guard/issues/6041)) ([91890fc](https://github.com/hashgraph-online/hol-guard/commit/91890fc8d49bcddb8197935dde916d0cb11ec6ce))
* **dashboard:** stop waiting on a stalled intel sync and show how long it has run ([#6224](https://github.com/hashgraph-online/hol-guard/issues/6224)) ([2eaa75f](https://github.com/hashgraph-online/hol-guard/commit/2eaa75f4b67ab3092a5e7e235061bb237477cdde))
* **extensions:** accept the compare response GitHub actually returns ([#6085](https://github.com/hashgraph-online/hol-guard/issues/6085)) ([2ef542b](https://github.com/hashgraph-online/hol-guard/commit/2ef542b2299af664096d55b9792b65b2eda7caa7))
* **extensions:** let two clients prepare the same catalog at once ([#6089](https://github.com/hashgraph-online/hol-guard/issues/6089)) ([8774256](https://github.com/hashgraph-online/hol-guard/commit/8774256647c09dfc32de82c96bd7da72021f1701))
* **extensions:** publish the drip command descriptor ([07bb24d](https://github.com/hashgraph-online/hol-guard/commit/07bb24d1c069f45d6f8406b4cb18d60cda554723))
* **extensions:** stop a failed policy save from blocking every later save ([#6015](https://github.com/hashgraph-online/hol-guard/issues/6015)) ([1229abf](https://github.com/hashgraph-online/hol-guard/commit/1229abfd52d2ac39ad61470b230969cd20eeec6b))
* **guard:** decide the low registry trust review floor in the native runtime ([#6112](https://github.com/hashgraph-online/hol-guard/issues/6112)) ([99ba2e2](https://github.com/hashgraph-online/hol-guard/commit/99ba2e2365acfbeb1fb33aaf5f092466102952c8))
* **guard:** drop workspace findings whose severity, confidence or verdict is not text ([#6118](https://github.com/hashgraph-online/hol-guard/issues/6118)) ([c953b8d](https://github.com/hashgraph-online/hol-guard/commit/c953b8d509888dea5dcca53b1d37bb85a4b6fc00))
* **guard:** keep a package finding's identity when its rule data changes ([#6217](https://github.com/hashgraph-online/hol-guard/issues/6217)) ([2062dc8](https://github.com/hashgraph-online/hol-guard/commit/2062dc8b9f4dd7fe85aa74c6b913afb5b5d872c0))
* **guard:** keep saved package approvals valid across feed refreshes and PATH changes ([#6090](https://github.com/hashgraph-online/hol-guard/issues/6090)) ([8b0bf35](https://github.com/hashgraph-online/hol-guard/commit/8b0bf35b0cc60a13c9e1775ea1bb0f877ac25b5c))
* **guard:** keep workspace findings and model refusals out of enforcement records ([#6213](https://github.com/hashgraph-online/hol-guard/issues/6213)) ([b277029](https://github.com/hashgraph-online/hol-guard/commit/b277029450d2d082acc322baa30e0eb48dd9d5cd))
* **guard:** let a quarantined pack still accept the operator's next prompt ([#6110](https://github.com/hashgraph-online/hol-guard/issues/6110)) ([5861e94](https://github.com/hashgraph-online/hol-guard/commit/5861e94ce48f41b5dc763e0c329ff71d3e90903f))
* **guard:** let an install take back a policy root admitted under another engine ([#6114](https://github.com/hashgraph-online/hol-guard/issues/6114)) ([1fe746b](https://github.com/hashgraph-online/hol-guard/commit/1fe746bb52d7d4cc036bb97794eb2976b279ef66))
* **guard:** let the runtime decide which posture governs a harness ([e4344b6](https://github.com/hashgraph-online/hol-guard/commit/e4344b679222ab0eefd9f8c17c6808d33af8b805))
* **guard:** list every resolved version of a package in the workspace inventory ([#6216](https://github.com/hashgraph-online/hol-guard/issues/6216)) ([5f53c24](https://github.com/hashgraph-online/hol-guard/commit/5f53c249846e79144b09450ce6dcdfeaac1c0cb7))
* **guard:** read a harness's target_file as the file an approval is about ([#6096](https://github.com/hashgraph-online/hol-guard/issues/6096)) ([8f4e316](https://github.com/hashgraph-online/hol-guard/commit/8f4e3165bf54dae637e2d2cbbbcd0e4f1daef199))
* **guard:** reconcile hook launchers that run another install's Python or an older runtime ([#6083](https://github.com/hashgraph-online/hol-guard/issues/6083)) ([f0354e7](https://github.com/hashgraph-online/hol-guard/commit/f0354e71297559d14236f42d28e442fced946693))
* **guard:** reject unnamed options on fail-secure leading subcommands ([4101032](https://github.com/hashgraph-online/hol-guard/commit/410103290743228bcad827211c775a5abb2cf5b0))
* **guard:** report dependency files below audit discovery as unchecked ([#5986](https://github.com/hashgraph-online/hol-guard/issues/5986)) ([ebdf5a5](https://github.com/hashgraph-online/hol-guard/commit/ebdf5a5f65e07578250528b50465f8623378f270))
* **guard:** say when a workspace has no dependency files to check ([#5989](https://github.com/hashgraph-online/hol-guard/issues/5989)) ([6bf9f88](https://github.com/hashgraph-online/hol-guard/commit/6bf9f88edec5328884d18b3e9afbe1ef8342aada))
* **guard:** show HOL as the publisher name ([#6043](https://github.com/hashgraph-online/hol-guard/issues/6043)) ([d690002](https://github.com/hashgraph-online/hol-guard/commit/d690002972a147083917aa329af3b782d720b95b))
* **guard:** stop holding a pack because another compiler wrote its security root ([#6145](https://github.com/hashgraph-online/hol-guard/issues/6145)) ([0e2ef2d](https://github.com/hashgraph-online/hol-guard/commit/0e2ef2d6bceefdee1f5498bf60fbb2c42c47cea8))
* **guard:** verify the signed network protection bundle in the native runtime ([#6171](https://github.com/hashgraph-online/hol-guard/issues/6171)) ([12e6cd2](https://github.com/hashgraph-online/hol-guard/commit/12e6cd2be41ea0983d99b9e3bc2a1053c32dd52f))
* **hook:** read the daemon's answer to a `hol-guard hook` call in the native runtime ([#6075](https://github.com/hashgraph-online/hol-guard/issues/6075)) ([1cabd37](https://github.com/hashgraph-online/hol-guard/commit/1cabd3725c3b6678d912133e7318c660add044e7))
* **hooks:** name the guard home in the recovery command an authority block offers ([#6053](https://github.com/hashgraph-online/hol-guard/issues/6053)) ([8d4089e](https://github.com/hashgraph-online/hol-guard/commit/8d4089e2dbbee6a93ed5cbc41c83ce062a2a4d2d))
* **hooks:** render the Claude Code prompt notice in the native edge ([#6073](https://github.com/hashgraph-online/hol-guard/issues/6073)) ([d8101e9](https://github.com/hashgraph-online/hol-guard/commit/d8101e9677163682c1410b62a3a5cb9e2342068c))
* **hooks:** repin harness hooks to the current native runtime ([#6070](https://github.com/hashgraph-online/hol-guard/issues/6070)) ([126aa9a](https://github.com/hashgraph-online/hol-guard/commit/126aa9aa8b035d4875d2eedaaa1a381d20f3a3be))
* **hooks:** tell the daemon why the resident missed a hook ([#6081](https://github.com/hashgraph-online/hol-guard/issues/6081)) ([ed95bf5](https://github.com/hashgraph-online/hol-guard/commit/ed95bf53c998bb98715a2588e100bc9d3cd47320))
* **mcp:** decide Composio tool calls in the native relay ([#6062](https://github.com/hashgraph-online/hol-guard/issues/6062)) ([dfa6ffd](https://github.com/hashgraph-online/hol-guard/commit/dfa6ffdba5802075161fa9629817dbd5c89c8365))
* **mcp:** launch Desktop MCP proxies through the native relay ([#6061](https://github.com/hashgraph-online/hol-guard/issues/6061)) ([1547a4f](https://github.com/hashgraph-online/hol-guard/commit/1547a4fbe77f7474a236ddd19efa91a441214a52))
* **mcp:** let the relay decide OpenCode package calls its native prompt approves ([#6084](https://github.com/hashgraph-online/hol-guard/issues/6084)) ([c260d6a](https://github.com/hashgraph-online/hol-guard/commit/c260d6a0434cbadc247b8168c6e7b95ce38de71c))
* **native:** attribute a package request to the harness that actually ran it ([#5874](https://github.com/hashgraph-online/hol-guard/issues/5874)) ([108176b](https://github.com/hashgraph-online/hol-guard/commit/108176b0e59e4d23d278e37effd899e9f07c0562))
* **native:** read a tool response's text in the resident ([#5877](https://github.com/hashgraph-online/hol-guard/issues/5877)) ([91f5065](https://github.com/hashgraph-online/hol-guard/commit/91f50655f180481ac2307a67b287a7f01bfe5625))
* **native:** read logged launches, rooted find -exec and looped inline programs as review ([#6007](https://github.com/hashgraph-online/hol-guard/issues/6007)) ([368d35e](https://github.com/hashgraph-online/hol-guard/commit/368d35e44cfc9db17f1a59b9dc1a20e70730d5ab))
* **package:** block bundle-flagged Copilot and exec-flow packages before review ([#6004](https://github.com/hashgraph-online/hol-guard/issues/6004)) ([0f79868](https://github.com/hashgraph-online/hol-guard/commit/0f798685d84c867ac83436f9705b78dea24cfc35))
* **package:** block bundle-flagged packages launched with npx and bunx ([#6010](https://github.com/hashgraph-online/hol-guard/issues/6010)) ([80d8d83](https://github.com/hashgraph-online/hol-guard/commit/80d8d836f9489d2d9c60cd34a2acda88861b3bf8))
* **plugin-kit:** keep a Claude Code plugin installed by its declared command ([#6176](https://github.com/hashgraph-online/hol-guard/issues/6176)) ([0739157](https://github.com/hashgraph-online/hol-guard/commit/0739157e22a4389b777ae766dd92986c22099e13))
* **plugin-kit:** point upgrade messages at hol-guard update instead of pip ([#6231](https://github.com/hashgraph-online/hol-guard/issues/6231)) ([f8db24e](https://github.com/hashgraph-online/hol-guard/commit/f8db24e42fadd50619c6356aadb3586e10e64f42))
* **pretool:** read a request for a subagent's output as collecting a result ([#6088](https://github.com/hashgraph-online/hol-guard/issues/6088)) ([b29f952](https://github.com/hashgraph-online/hol-guard/commit/b29f95225593b2e95bac273e1659c69689614fb4))
* **read:** read a project's own documents out of its hidden directories ([#6104](https://github.com/hashgraph-online/hol-guard/issues/6104)) ([f6bc538](https://github.com/hashgraph-online/hol-guard/commit/f6bc53856a2e68b1c8b5b258e8a113b293ea6e06))
* **release:** keep published wheels on core metadata PyPI can read ([#6201](https://github.com/hashgraph-online/hol-guard/issues/6201)) ([53c45c3](https://github.com/hashgraph-online/hol-guard/commit/53c45c3683de17931396550338cc3d568373e546))
* **release:** publish a main alpha when plugin-scanner is over the PyPI limit ([#6057](https://github.com/hashgraph-online/hol-guard/issues/6057)) ([d9351d5](https://github.com/hashgraph-online/hol-guard/commit/d9351d5d185379998721d88b449fc76313cf64df))
* **release:** publish MCPB checksums that verify next to the download ([#6069](https://github.com/hashgraph-online/hol-guard/issues/6069)) ([a99fc8e](https://github.com/hashgraph-online/hol-guard/commit/a99fc8e201ea3a783def6afcd6c68a6ab0a18e1e))
* **release:** publish stable releases to the MCP Registry and MCPB ([#6060](https://github.com/hashgraph-online/hol-guard/issues/6060)) ([5ba8370](https://github.com/hashgraph-online/hol-guard/commit/5ba8370adb125e94af43d3899e6df4099b1147aa))
* **release:** ship a Linux ARM64 native wheel on the GitHub release ([#6009](https://github.com/hashgraph-online/hol-guard/issues/6009)) ([f6274d1](https://github.com/hashgraph-online/hol-guard/commit/f6274d1e36425b56663f2e91e8456f464103ee85)), closes [#5923](https://github.com/hashgraph-online/hol-guard/issues/5923)
* **runtime:** ask the classifier for the contained peel instead of peeling it twice ([#6002](https://github.com/hashgraph-online/hol-guard/issues/6002)) ([9cd2aef](https://github.com/hashgraph-online/hol-guard/commit/9cd2aef150850671dbe7401cfa613ad207b80c55))
* **runtime:** keep enforcing when an abandoned prepare sits above the authority head ([#6022](https://github.com/hashgraph-online/hol-guard/issues/6022)) ([04c53c2](https://github.com/hashgraph-online/hol-guard/commit/04c53c202c24b225e9692be63733cec8aec2ad89))
* **runtime:** keep resident auth workers free while requests evaluate ([#6097](https://github.com/hashgraph-online/hol-guard/issues/6097)) ([b5a27d0](https://github.com/hashgraph-online/hol-guard/commit/b5a27d0a26371180908b1f7952af496063b2f6ba))
* **runtime:** keep the published runtime's resident when an older install asks it to stop ([#6100](https://github.com/hashgraph-online/hol-guard/issues/6100)) ([488e2e8](https://github.com/hashgraph-online/hol-guard/commit/488e2e8557c48e16e96161599a141d0dc9955e16))
* **runtime:** keep the recovery command when a block has no repair page ([#6045](https://github.com/hashgraph-online/hol-guard/issues/6045)) ([2973a1a](https://github.com/hashgraph-online/hol-guard/commit/2973a1a7568b9a0f1f8771f15d94e38011ff9564))
* **scanner:** accept structured Kimi interface metadata ([#6047](https://github.com/hashgraph-online/hol-guard/issues/6047)) ([b1147f9](https://github.com/hashgraph-online/hol-guard/commit/b1147f95f5ba273c9100c99ffca0d05952aa0864))
* **shims:** report cloud coverage as a new login shell sees PATH ([#6080](https://github.com/hashgraph-online/hol-guard/issues/6080)) ([9e7bd46](https://github.com/hashgraph-online/hol-guard/commit/9e7bd467c5685fae99f68e4190b95d628a27be22))
* **store:** mask credentials in queued tool-call commands ([#6000](https://github.com/hashgraph-online/hol-guard/issues/6000)) ([66eedfa](https://github.com/hashgraph-online/hol-guard/commit/66eedfa95cd8f2b040f7701179d0a88308f44bb4))
* **supply-chain:** audit every version a lockfile resolves a package to ([#6220](https://github.com/hashgraph-online/hol-guard/issues/6220)) ([4218b1f](https://github.com/hashgraph-online/hol-guard/commit/4218b1f5f7288a4b144a5ffe0b47aad64a77ac44))
* **supply-chain:** list every version a lockfile installs in the workspace inventory ([#6223](https://github.com/hashgraph-online/hol-guard/issues/6223)) ([3c6bd54](https://github.com/hashgraph-online/hol-guard/commit/3c6bd5459afe31f768a6fb1b74ea4d90dbc7ebed))
* **supply-chain:** offer a retry when Guard Cloud cannot be reached during sync ([#6040](https://github.com/hashgraph-online/hol-guard/issues/6040)) ([fba8fd1](https://github.com/hashgraph-online/hol-guard/commit/fba8fd1cb3b7021765edbfd0b1a29f515b1dce94))
* **sync:** treat an unreachable Guard Cloud during token refresh as a retryable outage ([#6105](https://github.com/hashgraph-online/hol-guard/issues/6105)) ([2abd118](https://github.com/hashgraph-online/hol-guard/commit/2abd11810ed1abd256b4429379283a804b878b04))
* **update:** point native Windows ARM64 Python at x64 Python ([#6006](https://github.com/hashgraph-online/hol-guard/issues/6006)) ([7448f89](https://github.com/hashgraph-online/hol-guard/commit/7448f899dae3ec1d65cbb42208b6731034da22d2))
* **workspace:** keep earlier findings listed while their detector has not rechecked ([#6156](https://github.com/hashgraph-online/hol-guard/issues/6156)) ([938e281](https://github.com/hashgraph-online/hol-guard/commit/938e28192e8e094f757abce142f3d9a5d3903af8))


### Performance Improvements

* **daemon:** stop re-encoding every hook payload for the scheduler ([#6137](https://github.com/hashgraph-online/hol-guard/issues/6137)) ([5c0c827](https://github.com/hashgraph-online/hol-guard/commit/5c0c82728ee7687a223500cfbe6cc05369d01375))
* **mcp:** reuse the catalog fingerprint while the catalog is unchanged ([#6242](https://github.com/hashgraph-online/hol-guard/issues/6242)) ([e847ab6](https://github.com/hashgraph-online/hol-guard/commit/e847ab6da56c6129d403e8db74e63997e12a3610))


### Dependencies

* **actions:** bump actions/cache from 4.3.0 to 6.1.0 ([7d55aea](https://github.com/hashgraph-online/hol-guard/commit/7d55aea5ebf0c3d5e924d00923cdd820828b1a67))
* **pip:** update hatchling requirement from &lt;1.31 to &lt;1.33 ([4a9a952](https://github.com/hashgraph-online/hol-guard/commit/4a9a9526f8fb35abb6ff5822e844b018808be79d))


### Documentation

* add HOL Guard sponsorship manifest ([4aa4eb8](https://github.com/hashgraph-online/hol-guard/commit/4aa4eb850f74e9bee057f354d71948ae85506a05))
* **guard:** add a guide for installing plugins from HOL ([#6228](https://github.com/hashgraph-online/hol-guard/issues/6228)) ([875363b](https://github.com/hashgraph-online/hol-guard/commit/875363b0dd6a8c3f56fbd229c3ec33f8fd7779be))
* **guard:** list the Linux ARM64 wheel and the Intel Mac cryptography build ([#6218](https://github.com/hashgraph-online/hol-guard/issues/6218)) ([13e813b](https://github.com/hashgraph-online/hol-guard/commit/13e813b2a5a74fba5a815eebb7087411cf0bdd2f))
* **guard:** name the local CLI grant step the pre-tool floor actually asks ([#6170](https://github.com/hashgraph-online/hol-guard/issues/6170)) ([c491ca5](https://github.com/hashgraph-online/hol-guard/commit/c491ca523e8ebacef9a9fcb327f264c866b24f6c))

## [3.57.0](https://github.com/hashgraph-online/hol-guard/compare/v3.56.0...v3.57.0) (2026-10-25)


### Features

* **command:** admit the daemon summaries that resolve no compose project ([#5860](https://github.com/hashgraph-online/hol-guard/issues/5860)) ([f8b6a51](https://github.com/hashgraph-online/hol-guard/commit/f8b6a51306da4080c972215df8959f8595601706))
* **dashboard:** review and apply dependency fixes from the Workspaces tab ([#5935](https://github.com/hashgraph-online/hol-guard/issues/5935)) ([f3b776c](https://github.com/hashgraph-online/hol-guard/commit/f3b776cfad63c6428c5226e9b72a6dfa8065f359))
* **dashboard:** show background workspace assessments in the supply-chain hub ([#5921](https://github.com/hashgraph-online/hol-guard/issues/5921)) ([da830da](https://github.com/hashgraph-online/hol-guard/commit/da830da5cb669c040e4ddfbb72d9a48b99137799))
* **dashboard:** show plugin update prompts in the local Guard dashboard ([#5969](https://github.com/hashgraph-online/hol-guard/issues/5969)) ([7663521](https://github.com/hashgraph-online/hol-guard/commit/7663521f093a39b4a4152b6d9384b2d3b5aec73a))
* **diagnostics:** record active-set and candidate counts for scale runs ([#5894](https://github.com/hashgraph-online/hol-guard/issues/5894)) ([42ee566](https://github.com/hashgraph-online/hol-guard/commit/42ee566600fc6207d57d1da43f86707fcd218299))
* **guard:** assess the active worktree in the background ([#5901](https://github.com/hashgraph-online/hol-guard/issues/5901)) ([757c7de](https://github.com/hashgraph-online/hol-guard/commit/757c7dec8462ce6974c0eaa1d5b254a1c4ccdf6d))
* **guard:** assess workspaces registered with install --workspace ([#5947](https://github.com/hashgraph-online/hol-guard/issues/5947)) ([b77e95b](https://github.com/hashgraph-online/hol-guard/commit/b77e95b49eee4499d652cd764ec9ffeb83867e60))
* **guard:** prepare, apply and verify reviewed dependency fixes for workspace findings ([#5926](https://github.com/hashgraph-online/hol-guard/issues/5926)) ([54da3a4](https://github.com/hashgraph-online/hol-guard/commit/54da3a4c0957c2cc5bb46af7d5365444204ead4f))
* **guard:** report launched runtimes that match an advisory as workspace findings ([#5980](https://github.com/hashgraph-online/hol-guard/issues/5980)) ([f1731bf](https://github.com/hashgraph-online/hol-guard/commit/f1731bfddebffaed6f578643aa714500698bd446))
* **guard:** report observed MCP launch runtimes in fleet posture ([#5950](https://github.com/hashgraph-online/hol-guard/issues/5950)) ([b81608d](https://github.com/hashgraph-online/hol-guard/commit/b81608de5642fd4480b5b7a1ae4cdeba7075759c))
* **guard:** scan workspace snapshots for secrets in background assessments ([#5930](https://github.com/hashgraph-online/hol-guard/issues/5930)) ([fd37fc7](https://github.com/hashgraph-online/hol-guard/commit/fd37fc749466f4d5d37ebcdcafd21f5423cdc3e3))
* **guard:** send workspace assessment summaries with receipt sync ([#5919](https://github.com/hashgraph-online/hol-guard/issues/5919)) ([c824582](https://github.com/hashgraph-online/hol-guard/commit/c824582a6a5078b2592ddc228c5a0afd4204a523))
* match runtime advisories from the signed supply-chain bundle ([#5953](https://github.com/hashgraph-online/hol-guard/issues/5953)) ([5d7df4e](https://github.com/hashgraph-online/hol-guard/commit/5d7df4ef7fe94e3fd6cbc5451324279fb04d86fe))
* **plugin-kit:** check and package one plugin source for every agent runtime ([#5889](https://github.com/hashgraph-online/hol-guard/issues/5889)) ([a9dc232](https://github.com/hashgraph-online/hol-guard/commit/a9dc232710ff2be987818147c9617a25376719c7))
* **plugin-kit:** leave marketplace copies out of the plugin with [plugin_kit] exclude_paths ([#5979](https://github.com/hashgraph-online/hol-guard/issues/5979)) ([af83d7c](https://github.com/hashgraph-online/hol-guard/commit/af83d7cd3de65e0e1d905fa31397afa1760afede))
* **plugin-release:** add the trusted reusable Plugin Release workflow ([#5970](https://github.com/hashgraph-online/hol-guard/issues/5970)) ([3f349b6](https://github.com/hashgraph-online/hol-guard/commit/3f349b687e61c307499ad296f837f0873ea12682))
* **plugin-release:** attest each plugin release with the scanner and the Plugin Kit ([#5913](https://github.com/hashgraph-online/hol-guard/issues/5913)) ([d8b880c](https://github.com/hashgraph-online/hol-guard/commit/d8b880c168e2595af8db00835da6a4ad2ab44e00))
* **plugin-release:** pin the Guard wheel and smoke-test the composite ([#5965](https://github.com/hashgraph-online/hol-guard/issues/5965)) ([543f448](https://github.com/hashgraph-online/hol-guard/commit/543f44894608ad55e1e1dc74cdb322f03994e8c6))
* **plugins:** show update prompts for installed plugins with a newer checked release ([#5928](https://github.com/hashgraph-online/hol-guard/issues/5928)) ([5bd0275](https://github.com/hashgraph-online/hol-guard/commit/5bd027561103b61457f319c7d6193fd9fd61b82c))
* **runtime:** assess runtime identities against vendor advisory ranges ([#5916](https://github.com/hashgraph-online/hol-guard/issues/5916)) ([9d7a3c4](https://github.com/hashgraph-online/hol-guard/commit/9d7a3c4c696924a83285a94e3a3a066a496bcac2))
* **runtime:** report the runtimes configured servers would launch, without running them ([#5929](https://github.com/hashgraph-online/hol-guard/issues/5929)) ([fe25fef](https://github.com/hashgraph-online/hol-guard/commit/fe25fefdcd281c8e1232c3b71152707c7651aa3c))
* **runtime:** review Node.js launches of builds with known high or critical advisories ([#5957](https://github.com/hashgraph-online/hol-guard/issues/5957)) ([91c7197](https://github.com/hashgraph-online/hol-guard/commit/91c71975aca8e04508b963e8ad638cebef2ee54e))
* **telemetry:** add opt-in weekly plugin install counts ([#5909](https://github.com/hashgraph-online/hol-guard/issues/5909)) ([873c0d5](https://github.com/hashgraph-online/hol-guard/commit/873c0d556e48d9526ad5448529b3e24627fdfaf1))
* **workspace:** hold background assessments while the host is busy ([#5978](https://github.com/hashgraph-online/hol-guard/issues/5978)) ([aef9e9c](https://github.com/hashgraph-online/hol-guard/commit/aef9e9c7f2e3f03b107bb4767ceeb7e0aec405d5))


### Bug Fixes

* **catalog:** note a publication built for another engine once, not as two errors every refresh ([#5941](https://github.com/hashgraph-online/hol-guard/issues/5941)) ([d30298f](https://github.com/hashgraph-online/hol-guard/commit/d30298f18eba2481ee8e071552e3d595c6df6c48))
* **command:** honour a Git extension Allow over a review the command order alone raises ([#5967](https://github.com/hashgraph-online/hol-guard/issues/5967)) ([a73f793](https://github.com/hashgraph-online/hol-guard/commit/a73f7938509de54ea6a162efd9a8dbfcc2b7a389))
* **command:** keep a checkout's own signing and pager settings out of the way ([#5917](https://github.com/hashgraph-online/hol-guard/issues/5917)) ([e0cec0e](https://github.com/hashgraph-online/hol-guard/commit/e0cec0efd2feb0182920efdcd7b084638a2eebf8))
* **command:** keep a help request silent when it names a subcommand's own verb ([#5958](https://github.com/hashgraph-online/hol-guard/issues/5958)) ([3279491](https://github.com/hashgraph-online/hol-guard/commit/3279491a0c6eeca5512fc91f6ba839506e4065cf))
* **command:** keep a proven fast-forward silent when a read follows it ([#5936](https://github.com/hashgraph-online/hol-guard/issues/5936)) ([de0fee6](https://github.com/hashgraph-online/hol-guard/commit/de0fee6b18cb4d1b5c32e4d99486c340ad21723d))
* **command:** keep a reader's proof when it follows a verified directory change ([#5914](https://github.com/hashgraph-online/hol-guard/issues/5914)) ([bd3df66](https://github.com/hashgraph-online/hol-guard/commit/bd3df6695f4d8c910e41b6d83afd972505c9fe77))
* **command:** keep a recursive search or listing of a missing path quiet ([#5954](https://github.com/hashgraph-online/hol-guard/issues/5954)) ([93ff4e7](https://github.com/hashgraph-online/hol-guard/commit/93ff4e7a2b7d945e2f52207b112847c9ec91115f))
* **command:** let a parent step return to the root a proven descent left ([#5956](https://github.com/hashgraph-online/hol-guard/issues/5956)) ([75a2ab4](https://github.com/hashgraph-online/hol-guard/commit/75a2ab42d263430012811f22df27eb65330e8fc9))
* **command:** prove the branch `git worktree add` names after its destination ([#5949](https://github.com/hashgraph-online/hol-guard/issues/5949)) ([61da561](https://github.com/hashgraph-online/hol-guard/commit/61da561dbac70903ca26f1ef27401bb246387914))
* **command:** read `git submodule status` as the printing command it is ([#5955](https://github.com/hashgraph-online/hol-guard/issues/5955)) ([2469b10](https://github.com/hashgraph-online/hol-guard/commit/2469b10794eb42096a97ca91e3d0a6f6958222a3))
* **command:** read a backgrounded launch followed by more jobs as a review, not a block ([#5938](https://github.com/hashgraph-online/hol-guard/issues/5938)) ([da09006](https://github.com/hashgraph-online/hol-guard/commit/da090069c04db2245eeee9807fde4f557dc285df))
* **command:** read a bare refresh as the reach it has, and let a fetch lead a chain ([#5933](https://github.com/hashgraph-online/hol-guard/issues/5933)) ([7aa5250](https://github.com/hashgraph-online/hol-guard/commit/7aa525046a41addf5326f5121fe797f271ad23aa))
* **command:** read a branch switch as the checkout it is ([#5932](https://github.com/hashgraph-online/hol-guard/issues/5932)) ([8ea1706](https://github.com/hashgraph-online/hol-guard/commit/8ea17067984deef93e6a8b5ec41072cbdfa9cf7d))
* **command:** read a closed double-bracket test as the test it asks ([#5855](https://github.com/hashgraph-online/hol-guard/issues/5855)) ([18f6e49](https://github.com/hashgraph-online/hol-guard/commit/18f6e491c4a06d3e16e8ff18b0c5bd95d3e659cc))
* **command:** read a grouped command that stands in a pipeline ([#5862](https://github.com/hashgraph-online/hol-guard/issues/5862)) ([4c64edb](https://github.com/hashgraph-online/hol-guard/commit/4c64edbb03b4843e82df63d57e0e6c69ecf590b9))
* **command:** read a process substitution as the path it opens ([#5952](https://github.com/hashgraph-online/hol-guard/issues/5952)) ([9e413a4](https://github.com/hashgraph-online/hol-guard/commit/9e413a4fa4e727e0c5e522ce49c4d47930bcec5b))
* **command:** read the command list a redirected control-flow construct runs ([#5912](https://github.com/hashgraph-online/hol-guard/issues/5912)) ([df759cd](https://github.com/hashgraph-online/hol-guard/commit/df759cd17ab411d1cd29c019bd708af5b0dbcf67))
* **daemon:** keep the verdict's reason when a hook render misses its deadline ([#5918](https://github.com/hashgraph-online/hol-guard/issues/5918)) ([022aa67](https://github.com/hashgraph-online/hol-guard/commit/022aa67fd19c67d733eafdf840a7f0f2eeec3dc8))
* **dashboard:** close Supply Chain dialogs on Escape and report real intel freshness ([#5943](https://github.com/hashgraph-online/hol-guard/issues/5943)) ([3e29413](https://github.com/hashgraph-online/hol-guard/commit/3e294132b2e95ba7b117c3ffbc68133426c8032f))
* **dashboard:** count blocked package installs from receipts, not inactive apps ([#5959](https://github.com/hashgraph-online/hol-guard/issues/5959)) ([b1ed36c](https://github.com/hashgraph-online/hol-guard/commit/b1ed36cdd5cac66b6c9441d53e6f40d9150dce4f))
* **dashboard:** label the audit priority badge as high priority, not critical ([#5964](https://github.com/hashgraph-online/hol-guard/issues/5964)) ([ea877e9](https://github.com/hashgraph-online/hol-guard/commit/ea877e9ddae3281ecf3324dea07e4ff2b86c6893))
* **guard:** keep packages Cloud could not answer out of background findings ([#5927](https://github.com/hashgraph-online/hol-guard/issues/5927)) ([4d1f267](https://github.com/hashgraph-online/hol-guard/commit/4d1f267f4fc3030cec312c258a568792cd657328))
* **guard:** keep workspaces with unsupported lockfiles out of complete coverage ([#5984](https://github.com/hashgraph-online/hol-guard/issues/5984)) ([1226859](https://github.com/hashgraph-online/hol-guard/commit/1226859c907672410448a17bca9c0705a1919b31))
* **guard:** let slow workspace assessments finish instead of retrying forever ([#5985](https://github.com/hashgraph-online/hol-guard/issues/5985)) ([4c23256](https://github.com/hashgraph-online/hol-guard/commit/4c232564daeebe90ba5d17395a2689c253ef6f90))
* **guard:** verify supply-chain bundles whose text is not ASCII ([#5905](https://github.com/hashgraph-online/hol-guard/issues/5905)) ([8638069](https://github.com/hashgraph-online/hol-guard/commit/8638069c25afe8534ba85c7bcd11ab3febee93b4))
* **mcpb:** pack the release bundle without the MCPB CLI ([#5903](https://github.com/hashgraph-online/hol-guard/issues/5903)) ([f45098c](https://github.com/hashgraph-online/hol-guard/commit/f45098c05b4fc780803384689045f2774a333f21))
* **plugin-release:** send a User-Agent so release registration reaches HOL ([#5973](https://github.com/hashgraph-online/hol-guard/issues/5973)) ([d648810](https://github.com/hashgraph-online/hol-guard/commit/d648810beaa99e0b3b6761deccae23c81d773f30))
* **plugin:** wait up to 60 seconds for the HOL plugin indexes ([#5982](https://github.com/hashgraph-online/hol-guard/issues/5982)) ([d8fd2a8](https://github.com/hashgraph-online/hol-guard/commit/d8fd2a8b088a5f6ab4b8e9b52fd43c197a8326d9))
* **release:** list every change in large release notes ([#5904](https://github.com/hashgraph-online/hol-guard/issues/5904)) ([975cea6](https://github.com/hashgraph-online/hol-guard/commit/975cea69f4fcdd1489aa81e31665fc479a3978ff))
* **scanner:** report oversized packaged Mac executables as uninspected ([8725d33](https://github.com/hashgraph-online/hol-guard/commit/8725d33ed3f2f3f135404333cb126a7f3a546f28))
* **supply-chain:** find the package managers a launcher PATH hides and explain a failed audit sync ([#5906](https://github.com/hashgraph-online/hol-guard/issues/5906)) ([c67a4e1](https://github.com/hashgraph-online/hol-guard/commit/c67a4e1883ac2e587f08fa72e5f96d09a7ba59ff))
* **supply-chain:** say where an auditable project folder must live ([#5961](https://github.com/hashgraph-online/hol-guard/issues/5961)) ([c7c41cc](https://github.com/hashgraph-online/hol-guard/commit/c7c41cc249bce486bccc26d1a49dff43b8ac76b0))
* **workspace:** report unchecked dependencies when no advisory data is cached ([#5977](https://github.com/hashgraph-online/hol-guard/issues/5977)) ([b34ed87](https://github.com/hashgraph-online/hol-guard/commit/b34ed87424bf16a2985e748b98ccf9557f422636))


### Performance Improvements

* **ci:** widen the benign gate to 24 shards ([#5939](https://github.com/hashgraph-online/hol-guard/issues/5939)) ([95a09dc](https://github.com/hashgraph-online/hol-guard/commit/95a09dc6b24ce08329aa38d2c7abf4d1f89352c7))
* **hook:** answer a review's retry binding and exact-action token in one resident ask ([#5920](https://github.com/hashgraph-online/hol-guard/issues/5920)) ([3356e4f](https://github.com/hashgraph-online/hol-guard/commit/3356e4f5897c3923a440b7e75b97bfdca0a592cd))

## [3.56.0](https://github.com/hashgraph-online/hol-guard/compare/v3.55.1...v3.56.0) (2026-10-24)


### Features

* **action:** link public repositories to their HOL Plugins listing in the job summary ([#5887](https://github.com/hashgraph-online/hol-guard/issues/5887)) ([b58c208](https://github.com/hashgraph-online/hol-guard/commit/b58c208b7c0efe3437c222b6a8e1c5bcfdf78e51))
* add x402Shield command policy descriptor ([#4680](https://github.com/hashgraph-online/hol-guard/issues/4680)) ([36a5a9b](https://github.com/hashgraph-online/hol-guard/commit/36a5a9b03164521c26eff5b32f9ec836b1d07aaf))
* **catalog:** register the nuvui MCP server ([#5639](https://github.com/hashgraph-online/hol-guard/issues/5639)) ([606a286](https://github.com/hashgraph-online/hol-guard/commit/606a286a1f48cf186434763652594f24717f14ec))
* **cloud:** sync the extension catalog by default ([#5777](https://github.com/hashgraph-online/hol-guard/issues/5777)) ([b488938](https://github.com/hashgraph-online/hol-guard/commit/b4889386a7694c2ae97f5a8712940534cf2678d4))
* **command:** add BatteryControl command safety extension ([#3119](https://github.com/hashgraph-online/hol-guard/issues/3119)) ([d04bc56](https://github.com/hashgraph-online/hol-guard/commit/d04bc56776fb7f59221f78117efcdac7798add9b))
* **commands:** map container and cluster changes and GitHub metadata reads ([#5670](https://github.com/hashgraph-online/hol-guard/issues/5670)) ([c78f1a4](https://github.com/hashgraph-online/hol-guard/commit/c78f1a42692cb53266b8da4cda5d3ab60b503702))
* **dashboard:** draw what leaves the device on the About page ([#5866](https://github.com/hashgraph-online/hol-guard/issues/5866)) ([a328dfe](https://github.com/hashgraph-online/hol-guard/commit/a328dfee3172df6638ab2967ac18b03dd25ef11b))
* **dashboard:** lay out the Supply Chain screen as a roster with a ruled details ledger ([#5867](https://github.com/hashgraph-online/hol-guard/issues/5867)) ([312ad26](https://github.com/hashgraph-online/hol-guard/commit/312ad268258147507d94d0b297d1fb765acde366))
* **dashboard:** lead the releases screen with the version you are running ([#5732](https://github.com/hashgraph-online/hol-guard/issues/5732)) ([3d11a05](https://github.com/hashgraph-online/hol-guard/commit/3d11a05328ea7c78fe305845aa56abb4899ca0a4))
* **dashboard:** open About and Supply chain on the HOL brand hero ([#5886](https://github.com/hashgraph-online/hol-guard/issues/5886)) ([6bfee19](https://github.com/hashgraph-online/hol-guard/commit/6bfee19f5088867fc4a1895da7c34994c2fd4553))
* **dashboard:** set each app's protection from its App coverage row ([#5888](https://github.com/hashgraph-online/hol-guard/issues/5888)) ([3fe4660](https://github.com/hashgraph-online/hol-guard/commit/3fe466047c9257c017893542a325a9b005be977a))
* **extensions:** add command.mcpguard command source ([#5539](https://github.com/hashgraph-online/hol-guard/issues/5539)) ([d3065b1](https://github.com/hashgraph-online/hol-guard/commit/d3065b114eaf93aff86bb8cc36f6d18b6fe36059))
* **extensions:** add command.seatbelt-guard command source ([#5763](https://github.com/hashgraph-online/hol-guard/issues/5763)) ([bef2d74](https://github.com/hashgraph-online/hol-guard/commit/bef2d74b7f6419b49258714c5f24b119d9755ef9))
* **extensions:** add golive deployment CLI extension ([#3199](https://github.com/hashgraph-online/hol-guard/issues/3199)) ([70577ce](https://github.com/hashgraph-online/hol-guard/commit/70577cea5b61f0ead5bff38873947635dd3aadc8))
* **extensions:** add opt-in LLMRig command safety coverage ([#5755](https://github.com/hashgraph-online/hol-guard/issues/5755)) ([45a5859](https://github.com/hashgraph-online/hol-guard/commit/45a5859d9755a03c91cb86f6994e6f358c7d07cb))
* **extensions:** classify Iterlay CLI side effects and read-only paths ([#5232](https://github.com/hashgraph-online/hol-guard/issues/5232)) ([d3c3bb0](https://github.com/hashgraph-online/hol-guard/commit/d3c3bb0cc2dad82eaaf1054e7d101bbdb4082867))
* **gauntlet:** report the decision each case actually drove ([#5835](https://github.com/hashgraph-online/hol-guard/issues/5835)) ([4e27b63](https://github.com/hashgraph-online/hol-guard/commit/4e27b6317b8556aae44f63370a929775e510fd31))
* **guard:** enroll the extension-control authority when the daemon first starts ([#5656](https://github.com/hashgraph-online/hol-guard/issues/5656)) ([3d91284](https://github.com/hashgraph-online/hol-guard/commit/3d91284b8dacc0fd765eeac19bbf19a16c3c2f2e))
* **inbox:** Block selected refuses several pending requests at once ([#5694](https://github.com/hashgraph-online/hol-guard/issues/5694)) ([e544c08](https://github.com/hashgraph-online/hol-guard/commit/e544c08de0948d491d4cb731c2d4f202010540a8))
* **mcp-servers:** add MAC Address Lookup MCP contribution ([#5799](https://github.com/hashgraph-online/hol-guard/issues/5799)) ([5da0ecd](https://github.com/hashgraph-online/hol-guard/commit/5da0ecdbb4a3f3211178494f8439144d81b429e2))
* **mcp-servers:** add P6 MCP contribution ([#5882](https://github.com/hashgraph-online/hol-guard/issues/5882)) ([dc2a9e7](https://github.com/hashgraph-online/hol-guard/commit/dc2a9e7d2248b98fba3e1b71d528179558e130e6))
* **mcp:** add AuthzLoom guard profile ([#3055](https://github.com/hashgraph-online/hol-guard/issues/3055)) ([e66acf7](https://github.com/hashgraph-online/hol-guard/commit/e66acf78bd2a3a9d8181f503005352c00727975c))
* **mcp:** add codex-claude-bridge MCP server contribution ([#5427](https://github.com/hashgraph-online/hol-guard/issues/5427)) ([1683530](https://github.com/hashgraph-online/hol-guard/commit/1683530f0724b42ebf9aaa240a9a2437c6f9d17e))
* **mcp:** add figlens MCP server contribution ([#5825](https://github.com/hashgraph-online/hol-guard/issues/5825)) ([1491eea](https://github.com/hashgraph-online/hol-guard/commit/1491eea698f0f7c0222b589f800b04f8b945ec4e))
* **mcp:** add Raw Browser contribution ([#5809](https://github.com/hashgraph-online/hol-guard/issues/5809)) ([e3f2db3](https://github.com/hashgraph-online/hol-guard/commit/e3f2db3ed2a2b24562229520f7b3576c0b292918))
* **mcp:** add Seminara MCP server contribution ([#5052](https://github.com/hashgraph-online/hol-guard/issues/5052)) ([9e7a2ab](https://github.com/hashgraph-online/hol-guard/commit/9e7a2ab7ac5f3b8730c33714b1856498e52d58e2))
* **native:** derive Codex hook identities in the native runtime ([#5761](https://github.com/hashgraph-online/hol-guard/issues/5761)) ([3133378](https://github.com/hashgraph-online/hol-guard/commit/3133378e0aeff3c92532b1fe2cc52c18296e4563))
* **native:** hash guard evidence payloads in Rust ([#5800](https://github.com/hashgraph-online/hol-guard/issues/5800)) ([48cca83](https://github.com/hashgraph-online/hol-guard/commit/48cca830b0ec6e35ab3df3425b93bb0d57cb87fe))
* **native:** let the resident choose what an inventory scan opens ([#5758](https://github.com/hashgraph-online/hol-guard/issues/5758)) ([3ca4f08](https://github.com/hashgraph-online/hol-guard/commit/3ca4f083bffefab8abf2882fb4220eefbfff081a))
* **native:** prove a repository count and an attribute check as reads ([#5846](https://github.com/hashgraph-online/hol-guard/issues/5846)) ([5cbf2a9](https://github.com/hashgraph-online/hol-guard/commit/5cbf2a9fed9e53e2e011b65347f5bd14a62a9d7f))
* **native:** queue connector-setup reviews on the direct lane ([#5823](https://github.com/hashgraph-online/hol-guard/issues/5823)) ([3cc6e44](https://github.com/hashgraph-online/hol-guard/commit/3cc6e4414bfc4460e54f79de43392303c14954a8))
* **native:** read a sparse-checkout listing as the read it is ([#5851](https://github.com/hashgraph-online/hol-guard/issues/5851)) ([308958a](https://github.com/hashgraph-online/hol-guard/commit/308958a750c74734c06c0b948249afd81f2c263b))
* **native:** read a whole command group as the list inside it ([#5849](https://github.com/hashgraph-online/hol-guard/issues/5849)) ([38209e0](https://github.com/hashgraph-online/hol-guard/commit/38209e078201b5c9c8ef2791d3e933858a1e5ec9))
* **native:** read an overlay's instruction role in the resident ([#5762](https://github.com/hashgraph-online/hol-guard/issues/5762)) ([2734bb4](https://github.com/hashgraph-online/hol-guard/commit/2734bb4d2860ee9e4969b0c42a44e17e29eeee6d))
* **native:** read and check trust attestations in Rust ([#5810](https://github.com/hashgraph-online/hol-guard/issues/5810)) ([9db783f](https://github.com/hashgraph-online/hol-guard/commit/9db783f2742a471111beb21c5c0045240e448a12))
* **native:** resolve the command shadow plane's rollout controls in Rust ([#5819](https://github.com/hashgraph-online/hol-guard/issues/5819)) ([9c8777b](https://github.com/hashgraph-online/hol-guard/commit/9c8777b917d064c1ab279bb2fd4929db89c1fc1a))
* **native:** verify a trust attestation end to end in Rust ([#5817](https://github.com/hashgraph-online/hol-guard/issues/5817)) ([29c7374](https://github.com/hashgraph-online/hol-guard/commit/29c73745d2af8af8ba34b7fed2ecfbb88878511b))
* **review:** name the extensions that already cover a paused command ([#5705](https://github.com/hashgraph-online/hol-guard/issues/5705)) ([4a654ea](https://github.com/hashgraph-online/hol-guard/commit/4a654ea859da1db64221e1cfd1d92889b93fc96c))


### Bug Fixes

* **aibom:** sync skill inventory that Guard Cloud accepts and report rejections ([#5837](https://github.com/hashgraph-online/hol-guard/issues/5837)) ([fadff02](https://github.com/hashgraph-online/hol-guard/commit/fadff0296d9342403a7b34894b306757fcd50278))
* **catalog:** log why a publication refresh failed, not only that restore found nothing ([#5688](https://github.com/hashgraph-online/hol-guard/issues/5688)) ([f901880](https://github.com/hashgraph-online/hol-guard/commit/f9018806eded153d98f07abef981cee34077b106)), closes [#5683](https://github.com/hashgraph-online/hol-guard/issues/5683)
* **ci:** let the Gauntlet runtime build name its own size bound ([#5879](https://github.com/hashgraph-online/hol-guard/issues/5879)) ([8d21ab9](https://github.com/hashgraph-online/hol-guard/commit/8d21ab96c2ef77ae42f9c92ad4898506bed50bad))
* **ci:** preserve and seed trusted Rust test archives ([ea51670](https://github.com/hashgraph-online/hol-guard/commit/ea51670703e3cbf98cb25b6872820a8d1c83d55d))
* **ci:** preserve failure dispatch and assert stable scratch identity ([a12ef95](https://github.com/hashgraph-online/hol-guard/commit/a12ef954e2021ea940a6a420dc95d7b5d3fda87a))
* **ci:** record why the locked zod leaves the advisory's code unreached ([#5863](https://github.com/hashgraph-online/hol-guard/issues/5863)) ([85e723f](https://github.com/hashgraph-online/hol-guard/commit/85e723f6c520952cbe6f394c8585fc451c5eda04))
* **ci:** retain runtime test builds from either partition ([978525c](https://github.com/hashgraph-online/hol-guard/commit/978525ccc1e58b15eb8ba4f9f34b977eae6c286e))
* **codex:** write the Windows sink command so either Codex shell runs it ([#5752](https://github.com/hashgraph-online/hol-guard/issues/5752)) ([ac848c2](https://github.com/hashgraph-online/hol-guard/commit/ac848c224b4ab3c654b08b4a0ae9097a5c1bb50f))
* **command:** ask before recursive removal and skip it when Git can restore every target ([#5716](https://github.com/hashgraph-online/hol-guard/issues/5716)) ([74bc450](https://github.com/hashgraph-online/hol-guard/commit/74bc45094cb57290243b2ded41e4e958567aa6fb))
* **command:** keep the activity record for a rule whose risk class the effect table does not name ([#5858](https://github.com/hashgraph-online/hol-guard/issues/5858)) ([e4f0109](https://github.com/hashgraph-online/hol-guard/commit/e4f010908edbc466a6caf4da8aec5b3d3f943de6))
* **command:** read a bisect log and a note as the printing commands they are ([#5677](https://github.com/hashgraph-online/hol-guard/issues/5677)) ([b2f8b82](https://github.com/hashgraph-online/hol-guard/commit/b2f8b82f6acd96ab5aad4e6e7439982a9fd81f0d))
* **command:** read a find -exec body as the program's arguments ([#5881](https://github.com/hashgraph-online/hol-guard/issues/5881)) ([b178033](https://github.com/hashgraph-online/hol-guard/commit/b17803302cad83279d5d9da319138d4525dead94))
* **command:** read past a bare exec when projecting an environment prefix ([#5872](https://github.com/hashgraph-online/hol-guard/issues/5872)) ([f7407fd](https://github.com/hashgraph-online/hol-guard/commit/f7407fdde05027d993d5c6711b12577df6ada306))
* **command:** read the env options that only name the environment ([#5853](https://github.com/hashgraph-online/hol-guard/issues/5853)) ([ff3d4eb](https://github.com/hashgraph-online/hol-guard/commit/ff3d4ebff8a12c431837819e1e0b7bb8cd003394))
* **commands:** read an absolute path that does not exist like a relative one ([#5827](https://github.com/hashgraph-online/hol-guard/issues/5827)) ([52ef4ac](https://github.com/hashgraph-online/hol-guard/commit/52ef4ac87be9baeb08c756a72274dd76949e7d84))
* **commands:** read every package manager's exec spelling as a local-bin run ([#5731](https://github.com/hashgraph-online/hol-guard/issues/5731)) ([dee9d22](https://github.com/hashgraph-online/hol-guard/commit/dee9d226c0c6aff11b62ad364458f846507e7bc0))
* **commands:** read the shell's exec as the launcher it is ([#5754](https://github.com/hashgraph-online/hol-guard/issues/5754)) ([1b22e79](https://github.com/hashgraph-online/hol-guard/commit/1b22e798bb184f1f3d8de5e6eb62809090ab6e65))
* **contain:** find a workspace venv the session's PATH never names ([#5890](https://github.com/hashgraph-online/hol-guard/issues/5890)) ([3f7f055](https://github.com/hashgraph-online/hol-guard/commit/3f7f0558a03d3bb64306f836799e63d7d4e8330b))
* **contain:** run a project's own pytest from the virtual environment beside it ([#5884](https://github.com/hashgraph-online/hol-guard/issues/5884)) ([241ade2](https://github.com/hashgraph-online/hol-guard/commit/241ade255480f1cb1b7758f6c1da41af016dd3db))
* **contracts:** hold every request bound under the transport's frame limit ([#5749](https://github.com/hashgraph-online/hol-guard/issues/5749)) ([f27f8b4](https://github.com/hashgraph-online/hol-guard/commit/f27f8b46d37d85862096024b073624162646edd7))
* **daemon:** enroll a fresh home before the policy publisher starts ([#5728](https://github.com/hashgraph-online/hol-guard/issues/5728)) ([c310c73](https://github.com/hashgraph-online/hol-guard/commit/c310c734df0167f64784d4f3d976c3d501604374))
* **dashboard:** draw the Releases screen from the brand palette ([#5891](https://github.com/hashgraph-online/hol-guard/issues/5891)) ([18c23c1](https://github.com/hashgraph-online/hol-guard/commit/18c23c190ae30ce7c54c9392a18e5a58f5a44f84))
* **detection:** refuse an unexaminable Gemini extension root instead of reporting none ([c9a7d78](https://github.com/hashgraph-online/hol-guard/commit/c9a7d782e503ea6d1b45904098a04a606fbf7df3))
* **extensions:** let the catalog publication build run again, so the current pointer can advance ([#5818](https://github.com/hashgraph-online/hol-guard/issues/5818)) ([14a9654](https://github.com/hashgraph-online/hol-guard/commit/14a9654d788a5f5b01449966dacec6b85492ff1c)), closes [#5816](https://github.com/hashgraph-online/hol-guard/issues/5816)
* **extensions:** list Guard's own coverage ahead of external extensions ([#5893](https://github.com/hashgraph-online/hol-guard/issues/5893)) ([a71cc79](https://github.com/hashgraph-online/hol-guard/commit/a71cc79855e970b412b28e2b78d167ab77fec7c8))
* **extensions:** recover missed publisher claim invitations ([6f907c9](https://github.com/hashgraph-online/hol-guard/commit/6f907c9d8644a311a9e5dfe2cba006ae492e110a))
* **extensions:** saving an extension's tool choices reviews its new and changed tools ([#5698](https://github.com/hashgraph-online/hol-guard/issues/5698)) ([ce92801](https://github.com/hashgraph-online/hol-guard/commit/ce92801620d7cb6107196989f8446632682e906b))
* **gauntlet:** accept Codex's contained route on Windows as contained success ([#5760](https://github.com/hashgraph-online/hol-guard/issues/5760)) ([7cb4d55](https://github.com/hashgraph-online/hol-guard/commit/7cb4d55fb797dfdcefe336188aaf74fd4c8de0c7))
* **gauntlet:** keep the authority a daemon start enrolled in a new home ([#5751](https://github.com/hashgraph-online/hol-guard/issues/5751)) ([5b79cc7](https://github.com/hashgraph-online/hol-guard/commit/5b79cc7af178a60aad3e77850775d6b8905d9c60))
* **gauntlet:** run the git apply check scenario's commands in order ([#5803](https://github.com/hashgraph-online/hol-guard/issues/5803)) ([9e7336e](https://github.com/hashgraph-online/hol-guard/commit/9e7336e15164fc92b42de3256fd8b24aeac24edb))
* **github:** read a trailing `--help` as help rather than as the command it follows ([#5865](https://github.com/hashgraph-online/hol-guard/issues/5865)) ([40579a1](https://github.com/hashgraph-online/hol-guard/commit/40579a1996dc47496888ecf9be58c120b187b555))
* **guard:** bind the disconnect revocation proof to its access token ([#5813](https://github.com/hashgraph-online/hol-guard/issues/5813)) ([4e36bbe](https://github.com/hashgraph-online/hol-guard/commit/4e36bbe79a3c90b02ee5785510fdda9f79a3fd0d))
* **hooks:** drop the harness tool-name spelling the adapter replaced ([#5680](https://github.com/hashgraph-online/hol-guard/issues/5680)) ([0207e15](https://github.com/hashgraph-online/hol-guard/commit/0207e1571819aa75a4ef41dde9edd5e8ee302802))
* **hooks:** stabilize exhausted handoff deadlines ([fc24850](https://github.com/hashgraph-online/hol-guard/commit/fc248506a2dac460cf046e8317bfe8486869192f))
* **installed:** keep wheel asset paths under the Windows path limit ([#5824](https://github.com/hashgraph-online/hol-guard/issues/5824)) ([e2593fe](https://github.com/hashgraph-online/hol-guard/commit/e2593fea8d0a3b858448b70d3f257312d606c841))
* **native:** admit read-only Poetry project queries without review ([#5667](https://github.com/hashgraph-online/hol-guard/issues/5667)) ([65e07f9](https://github.com/hashgraph-online/hol-guard/commit/65e07f9144051aab41783f15648bc6648aae70d4))
* **native:** admit the test predicates that compare their own operands ([#5812](https://github.com/hashgraph-online/hol-guard/issues/5812)) ([4a8b47a](https://github.com/hashgraph-online/hol-guard/commit/4a8b47af4ea9b7942e49cd29e12630c60c15b9aa))
* **native:** build on Windows and pin exec as a launcher in the model differential ([#5773](https://github.com/hashgraph-online/hol-guard/issues/5773)) ([f153f04](https://github.com/hashgraph-online/hol-guard/commit/f153f0482855e27e20b4e0cbf843babaa45d5489))
* **native:** carry an operator's choice to an Oh My Pi MCP tool ([#5838](https://github.com/hashgraph-online/hol-guard/issues/5838)) ([32b4f0d](https://github.com/hashgraph-online/hol-guard/commit/32b4f0d268793fcd1b023e0a404c64c64841dc0a))
* **native:** contain local Composer and Bundler project work ([#5672](https://github.com/hashgraph-online/hol-guard/issues/5672)) ([37f7d57](https://github.com/hashgraph-online/hol-guard/commit/37f7d57c1e9cde020b00fd4da06f8ba1a85ef018))
* **native:** keep a conditional's expansions when it flattens ([#5807](https://github.com/hashgraph-online/hol-guard/issues/5807)) ([9a6cae3](https://github.com/hashgraph-online/hol-guard/commit/9a6cae30ee3de04ade32a67b2b3b2caded523952))
* **native:** keep a JSONC comment's line breaks and report real positions ([#5850](https://github.com/hashgraph-online/hol-guard/issues/5850)) ([ee09c8d](https://github.com/hashgraph-online/hol-guard/commit/ee09c8d4635b7fee8407d73144fb585182e88f2a))
* **native:** keep a sourced file's failure when the workspace sits behind a link ([#5814](https://github.com/hashgraph-online/hol-guard/issues/5814)) ([1054dc6](https://github.com/hashgraph-online/hol-guard/commit/1054dc6b4cbc9c5baeafacbad08332bd31d03b95))
* **native:** keep an ordinary setting out of contained execution ([#5686](https://github.com/hashgraph-online/hol-guard/issues/5686)) ([3daee24](https://github.com/hashgraph-online/hol-guard/commit/3daee24d01429afbfff64f5f56e9aad1750bd4d1))
* **native:** keep index-only git reset and restore out of review ([#5801](https://github.com/hashgraph-online/hol-guard/issues/5801)) ([3552105](https://github.com/hashgraph-online/hol-guard/commit/3552105c69e5263cc1d84b14ad550fddb0459364))
* **native:** keep the approval card on a case label and an empty prefix ([#5737](https://github.com/hashgraph-online/hol-guard/issues/5737)) ([8b7ff48](https://github.com/hashgraph-online/hol-guard/commit/8b7ff486a064a8342c3d5c55fa89ecf9a259dd84))
* **native:** keep the snapshot publisher alive when the store is locked ([#5692](https://github.com/hashgraph-online/hol-guard/issues/5692)) ([84df963](https://github.com/hashgraph-online/hol-guard/commit/84df963850e18ed672d9450e15559b155dd667af))
* **native:** let a backgrounded launch reach its owners' review ([#5756](https://github.com/hashgraph-online/hol-guard/issues/5756)) ([5e4eaeb](https://github.com/hashgraph-online/hol-guard/commit/5e4eaeb0c9129691345bd51a704ad9604637f2db))
* **native:** let a restored release replace the security root its failed upgrade left ([#5841](https://github.com/hashgraph-online/hol-guard/issues/5841)) ([9f66404](https://github.com/hashgraph-online/hol-guard/commit/9f66404f69e4c1952100f17fc06c33600be33274))
* **native:** let a shared dependency link stand beside a branch read ([#5652](https://github.com/hashgraph-online/hol-guard/issues/5652)) ([b681618](https://github.com/hashgraph-online/hol-guard/commit/b6816185930252ef14401cab8e0fbc6e8bed8d34))
* **native:** let an agent take stock of a toolchain tree without review ([#5620](https://github.com/hashgraph-online/hol-guard/issues/5620)) ([a29bfde](https://github.com/hashgraph-online/hol-guard/commit/a29bfde82d86fc294823ad24ccc388033a80c65f))
* **native:** let read-only docker context listings run without review ([#5708](https://github.com/hashgraph-online/hol-guard/issues/5708)) ([9e3b219](https://github.com/hashgraph-online/hol-guard/commit/9e3b2191e986b8fc7640050ad9abdcd7877f04e3))
* **native:** let the sandbox contain a local rsync copy ([#5671](https://github.com/hashgraph-online/hol-guard/issues/5671)) ([18d21fd](https://github.com/hashgraph-online/hol-guard/commit/18d21fdda4dacb5e1a4853595be8d56e741c9fd0))
* **native:** model an rg inclusion that names a path ([#5629](https://github.com/hashgraph-online/hol-guard/issues/5629)) ([5e82254](https://github.com/hashgraph-online/hol-guard/commit/5e822547b93bad5432bc367251f3e1ef74e4d4de))
* **native:** name a JSON number's Python type the way json.loads does ([#5848](https://github.com/hashgraph-online/hol-guard/issues/5848)) ([79374cc](https://github.com/hashgraph-online/hol-guard/commit/79374cccc213eac20c1aa725a9e54052ae9ab79f))
* **native:** project commands that open with a bracket or a brace ([#5811](https://github.com/hashgraph-online/hol-guard/issues/5811)) ([5b86d72](https://github.com/hashgraph-online/hol-guard/commit/5b86d727167fddbbe20582bd45f6f602ab55fd04))
* **native:** prove a literal-status exit step in a command chain ([#5840](https://github.com/hashgraph-online/hol-guard/issues/5840)) ([4d5fa86](https://github.com/hashgraph-online/hol-guard/commit/4d5fa86d137283cc8bd7592a2184505500f63ee6))
* **native:** prove a touch beside the peers it is written with ([#5630](https://github.com/hashgraph-online/hol-guard/issues/5630)) ([ab59c3d](https://github.com/hashgraph-online/hol-guard/commit/ab59c3da8001731ea4d39b2ac94e3ce86c898807))
* **native:** read `|&` as the pipe it is, not a background job ([#5791](https://github.com/hashgraph-online/hol-guard/issues/5791)) ([a5feb0b](https://github.com/hashgraph-online/hol-guard/commit/a5feb0b10df558b6cad5bc0b219758b4ace12b9a))
* **native:** read a collapsing relative path as the current directory ([#5852](https://github.com/hashgraph-online/hol-guard/issues/5852)) ([5238c9c](https://github.com/hashgraph-online/hol-guard/commit/5238c9cc83dd9d981af39400dd3c2a89540b5480))
* **native:** read a conditional and a while loop as the lists inside them ([#5634](https://github.com/hashgraph-online/hol-guard/issues/5634)) ([c07cbb5](https://github.com/hashgraph-online/hol-guard/commit/c07cbb5d1168852c9054fe73069a1ff917126f94))
* **native:** read a curl URL written without a scheme ([#5746](https://github.com/hashgraph-online/hol-guard/issues/5746)) ([af50adf](https://github.com/hashgraph-online/hol-guard/commit/af50adfe529c19c890d3b76b1f711fdfd2d0e1f1))
* **native:** read a held evaluation's policy action as an action ([#5733](https://github.com/hashgraph-online/hol-guard/issues/5733)) ([c566e2a](https://github.com/hashgraph-online/hol-guard/commit/c566e2a2500089e13875f35647f524b6e79c8020))
* **native:** read a negated or backgrounded list as the list itself ([#5796](https://github.com/hashgraph-online/hol-guard/issues/5796)) ([6be2068](https://github.com/hashgraph-online/hol-guard/commit/6be20683de9c2dd7c111664ff86a3d0315a55a0f))
* **native:** read a pipeline filter's pattern as text, not as a path ([#5615](https://github.com/hashgraph-online/hol-guard/issues/5615)) ([c7c8b08](https://github.com/hashgraph-online/hol-guard/commit/c7c8b084c3f0e6856d443f68f9c318b83a5eccb0))
* **native:** read a pruned vendored tree as part of a find fan-out ([#5772](https://github.com/hashgraph-online/hol-guard/issues/5772)) ([e32df90](https://github.com/hashgraph-online/hol-guard/commit/e32df90af5f076af74b506a2e3540fa7bacf192d))
* **native:** read a quoted angle bracket as text, not a redirect ([#5647](https://github.com/hashgraph-online/hol-guard/issues/5647)) ([744f503](https://github.com/hashgraph-online/hol-guard/commit/744f5034faf8a35e0707c80be5126e762c30e3b6))
* **native:** read a shell's script operand by its path, not its suffix ([#5776](https://github.com/hashgraph-online/hol-guard/issues/5776)) ([ef3fd6f](https://github.com/hashgraph-online/hol-guard/commit/ef3fd6f762d0554aa5ba9046d84007e17fc93a34))
* **native:** read a trailing brace group as the command list inside it ([#5768](https://github.com/hashgraph-online/hol-guard/issues/5768)) ([e73ce3d](https://github.com/hashgraph-online/hol-guard/commit/e73ce3d981909658aaba6aab271cbff29d6e9db8))
* **native:** read a trailing subshell group as the command list inside it ([#5747](https://github.com/hashgraph-online/hol-guard/issues/5747)) ([18de254](https://github.com/hashgraph-online/hol-guard/commit/18de25480284552d538638ce681eccdf4433ed9f))
* **native:** read an env prefix the way the shell reads its own ([#5789](https://github.com/hashgraph-online/hol-guard/issues/5789)) ([9f92f1b](https://github.com/hashgraph-online/hol-guard/commit/9f92f1bd3abc9dec89ef6f20ec281d8c0bc49f65))
* **native:** read back the logs a container or a compose project already printed ([#5662](https://github.com/hashgraph-online/hol-guard/issues/5662)) ([b298e1d](https://github.com/hashgraph-online/hol-guard/commit/b298e1d02ae3f94ce978bdd812f94390b3d89440))
* **native:** read the code point an ANSI-C word spells ([#5785](https://github.com/hashgraph-online/hol-guard/issues/5785)) ([9d29469](https://github.com/hashgraph-online/hol-guard/commit/9d29469a045ce5b69b1282f463242b9794553a62))
* **native:** read the program behind nice and stdbuf ([#5665](https://github.com/hashgraph-online/hol-guard/issues/5665)) ([bbd5cc2](https://github.com/hashgraph-online/hol-guard/commit/bbd5cc2933a6415c3fc93cff12dfd7adbd9885d0))
* **native:** refresh Windows saved-state bindings ([da6556d](https://github.com/hashgraph-online/hol-guard/commit/da6556d081f65400b4b4528ff209cb8f596dbb5a))
* **native:** refuse a rooted or drive-prefixed target in a verified read on every platform ([#5766](https://github.com/hashgraph-online/hol-guard/issues/5766)) ([9e6eb8a](https://github.com/hashgraph-online/hol-guard/commit/9e6eb8a64c2e3f05ca00341f14b89100bee70f72))
* **native:** review a sourced init file instead of refusing it outright ([#5727](https://github.com/hashgraph-online/hol-guard/issues/5727)) ([ed12cd9](https://github.com/hashgraph-online/hol-guard/commit/ed12cd958892e8a9635f91d11d616bf7f886f175))
* **native:** review a sourcing whose file is not there instead of blocking it ([#5771](https://github.com/hashgraph-online/hol-guard/issues/5771)) ([972eac3](https://github.com/hashgraph-online/hol-guard/commit/972eac3179849a1ea83f385e9bb648fa98a51621))
* **native:** review globs that print or bind credential-directory listings ([#5836](https://github.com/hashgraph-online/hol-guard/issues/5836)) ([b0b7c51](https://github.com/hashgraph-online/hol-guard/commit/b0b7c51037c38dd394c806549ef235a6e90beba9))
* **native:** review the command a scheduling prefix runs instead of blocking it ([#5770](https://github.com/hashgraph-online/hol-guard/issues/5770)) ([51a1259](https://github.com/hashgraph-online/hol-guard/commit/51a12597a2e7bf30fc048ac4e6cea2996a7ccd5e))
* **native:** run a Poetry or Pipenv project tool inside the sandbox ([#5735](https://github.com/hashgraph-online/hol-guard/issues/5735)) ([2e7320c](https://github.com/hashgraph-online/hol-guard/commit/2e7320ce343b23f87f8a89cdfcad4d1137953e6d))
* **native:** run a redirected pytest suite in the workspace sandbox ([#5745](https://github.com/hashgraph-online/hol-guard/issues/5745)) ([d6525f8](https://github.com/hashgraph-online/hol-guard/commit/d6525f80dc6d0ec0e1f3532b74f8ecafa1b670b0))
* **native:** run Git in a linked worktree inside the workspace sandbox ([#5661](https://github.com/hashgraph-online/hol-guard/issues/5661)) ([32f20c6](https://github.com/hashgraph-online/hol-guard/commit/32f20c6663c9c16dfcb958c7e0f7411047120c26))
* **native:** run Maven lifecycle goals in the workspace sandbox ([#5742](https://github.com/hashgraph-online/hol-guard/issues/5742)) ([2cad069](https://github.com/hashgraph-online/hol-guard/commit/2cad069d93ec86cd753368085ee0f54c3f3db8f7))
* **native:** stop reviewing writes to project files named after credentials ([#5674](https://github.com/hashgraph-online/hol-guard/issues/5674)) ([3f9f5bc](https://github.com/hashgraph-online/hol-guard/commit/3f9f5bc14294778f310333234d7267d9d2d0d9e7))
* **native:** wait for the supervisor before a stop returns ([#5710](https://github.com/hashgraph-online/hol-guard/issues/5710)) ([6c60c68](https://github.com/hashgraph-online/hol-guard/commit/6c60c68a5d4838ce5495bd249499b98d7c1b1a6b))
* **pi:** route Windows pytest through the contained sink ([#5748](https://github.com/hashgraph-online/hol-guard/issues/5748)) ([bdeaa01](https://github.com/hashgraph-online/hol-guard/commit/bdeaa01a2050cd39c9e4282f6fcad6c0308e386c))
* **redaction:** mask secrets written as exported shell assignments ([#5802](https://github.com/hashgraph-online/hol-guard/issues/5802)) ([74e2d0c](https://github.com/hashgraph-online/hol-guard/commit/74e2d0c461f0628e163643746335e2f3d58c8c4d))
* **release:** bundle sigstore's embedded trust roots into the frozen Guard core ([#5787](https://github.com/hashgraph-online/hol-guard/issues/5787)) ([e0ced33](https://github.com/hashgraph-online/hol-guard/commit/e0ced332786a98b4aee75ec4503cc8714139e6de)), closes [#5783](https://github.com/hashgraph-online/hol-guard/issues/5783)
* **release:** replace interrupted delivery uploads when publication is retried ([#5834](https://github.com/hashgraph-online/hol-guard/issues/5834)) ([54b61c8](https://github.com/hashgraph-online/hol-guard/commit/54b61c819e53badab7b440795ce6aeace65c4e35))
* **scanner:** block passwd, passphrase, *_pass and access_key values and passwords in URLs from agent output ([#5687](https://github.com/hashgraph-online/hol-guard/issues/5687)) ([cbad993](https://github.com/hashgraph-online/hol-guard/commit/cbad9930d3203ef9c39cbf3f4cb3df3886986922))
* **scanner:** distinguish direct eval calls ([#2922](https://github.com/hashgraph-online/hol-guard/issues/2922)) ([0f718d5](https://github.com/hashgraph-online/hol-guard/commit/0f718d58fa68d95554fcfc1389a013a711af5305))
* **scanner:** read a credential written after an answer word as a value ([#5829](https://github.com/hashgraph-online/hol-guard/issues/5829)) ([e3313e8](https://github.com/hashgraph-online/hol-guard/commit/e3313e8b92087949c97c3e87de82f2d0912d537f))
* **shell:** read an env prefix behind a launcher as the parser reads it ([#5870](https://github.com/hashgraph-online/hol-guard/issues/5870)) ([aefafbd](https://github.com/hashgraph-online/hol-guard/commit/aefafbd705b053d7c0c35f4c2c3de40613997764))
* **sink:** let the native parser name every prefix the contained sink peels ([#5854](https://github.com/hashgraph-online/hol-guard/issues/5854)) ([00d0807](https://github.com/hashgraph-online/hol-guard/commit/00d0807e52708a229fa9404d659b07f7b88ad86d))
* **sink:** plan the program behind nice and stdbuf ([#5759](https://github.com/hashgraph-online/hol-guard/issues/5759)) ([a054418](https://github.com/hashgraph-online/hol-guard/commit/a054418c5cb9c3860c9c3da8af97fe06b0c5672d))
* **sync:** wait briefly for catalog discovery before posting the runtime session ([#5880](https://github.com/hashgraph-online/hol-guard/issues/5880)) ([51c7c19](https://github.com/hashgraph-online/hol-guard/commit/51c7c19de77bdf1f9df840ef56f832bb8bf1f560))
* **watch:** let a per-app Watch release tool output, and keep secrets hidden ([#5822](https://github.com/hashgraph-online/hol-guard/issues/5822)) ([8dd030e](https://github.com/hashgraph-online/hol-guard/commit/8dd030e13b28b5028f6e10b1940f5705304d5701))


### Performance Improvements

* **ci:** decouple native wheels and consolidate validation ([49ea74b](https://github.com/hashgraph-online/hol-guard/commit/49ea74b25335e99b0b43a7f085c4bcb72c822f62))
* **ci:** normalize Windows release compiler inventory ([#5739](https://github.com/hashgraph-online/hol-guard/issues/5739)) ([e1ed4ac](https://github.com/hashgraph-online/hol-guard/commit/e1ed4ac35f5f5b6621fa29bd4b1c15f909809c37))
* **ci:** parallelize formatting and bound telemetry lookup ([#5734](https://github.com/hashgraph-online/hol-guard/issues/5734)) ([93887d0](https://github.com/hashgraph-online/hol-guard/commit/93887d07e89bb54ffd3ace0654e5507f7ff3a332))
* **ci:** reuse native packs during projection preparation ([a69670b](https://github.com/hashgraph-online/hol-guard/commit/a69670bae1bcb42cb7f8f7ca7073ff595099fbb4))
* **ci:** share offline setup across two fixture groups ([f1f90ae](https://github.com/hashgraph-online/hol-guard/commit/f1f90ae6902a8db9ce885699e4f371871dd3f1f9))
* **ci:** stabilize producer caching and CI test fixtures ([#5720](https://github.com/hashgraph-online/hol-guard/issues/5720)) ([44f7507](https://github.com/hashgraph-online/hol-guard/commit/44f7507d910db7d5f7f1892a09c961c3b9363629))
* **cloud:** reuse a prepared catalog view from the native cache ([#5797](https://github.com/hashgraph-online/hol-guard/issues/5797)) ([cc7f0d0](https://github.com/hashgraph-online/hol-guard/commit/cc7f0d090cea02ced3eda1a2cae1359ec4d60db6))
* **native:** batch directory syncs for fresh offline exports ([5cc5d02](https://github.com/hashgraph-online/hol-guard/commit/5cc5d02ebf0ebe015e5c9fa56b6923c2d8f159fd))
* **native:** derive post-tool command texts in the resident ([#5806](https://github.com/hashgraph-online/hol-guard/issues/5806)) ([cdfe487](https://github.com/hashgraph-online/hol-guard/commit/cdfe487444c10fc32a798c374eeb25bb9da43647))
* **native:** read a local CLI's help text in the resident ([#5843](https://github.com/hashgraph-online/hol-guard/issues/5843)) ([1a1ae1b](https://github.com/hashgraph-online/hol-guard/commit/1a1ae1b96160ba5c3f095e72bd64971dc4f8969d))
* **native:** read a tool call for package intent in one resident request ([#5808](https://github.com/hashgraph-online/hol-guard/issues/5808)) ([3071fb4](https://github.com/hashgraph-online/hol-guard/commit/3071fb4687d63095cc226603b336a273e879c93f))
* **native:** store extension allow and coverage hints for reviews the hook lane queues ([#5820](https://github.com/hashgraph-online/hol-guard/issues/5820)) ([7c2f4ed](https://github.com/hashgraph-online/hol-guard/commit/7c2f4edc58678458df7e82d6741aae662a657642))
* **tests:** use tmpfs for admitted offline fixture data ([3b26c5a](https://github.com/hashgraph-online/hol-guard/commit/3b26c5a72abc95368ddff87d380aa33bc98f77be))


### Dependencies

* bump locked dependency floors for published advisories ([#5892](https://github.com/hashgraph-online/hol-guard/issues/5892)) ([a68f1a3](https://github.com/hashgraph-online/hol-guard/commit/a68f1a38a80463d3e2623cb6a4489434ab89acf7))
* lock zod 4.6.6 in the Gauntlet SDK tree ([#5897](https://github.com/hashgraph-online/hol-guard/issues/5897)) ([7682b47](https://github.com/hashgraph-online/hol-guard/commit/7682b479051d7cd83f3344a37fe7572c021b9c89))


### Documentation

* **versions:** link the Version coverage card to how coverage works ([#5738](https://github.com/hashgraph-online/hol-guard/issues/5738)) ([fc09e50](https://github.com/hashgraph-online/hol-guard/commit/fc09e504c9a5c52cb245a7f2218f8a60b365d4f1)), closes [#5736](https://github.com/hashgraph-online/hol-guard/issues/5736)

## [3.55.1](https://github.com/hashgraph-online/hol-guard/compare/v3.55.0...v3.55.1) (2026-10-22)


### Bug Fixes

* **native:** read a glob that names no directory ([#5624](https://github.com/hashgraph-online/hol-guard/issues/5624)) ([959374c](https://github.com/hashgraph-online/hol-guard/commit/959374c00df8f0527d103f246b4a47404a775357))
* **runtime:** migrate authenticated legacy command packs ([4e8e409](https://github.com/hashgraph-online/hol-guard/commit/4e8e409dea03fd59fd2a03b286d59403764cd332))


### Performance Improvements

* **ci:** shard bundled MCP decision cases by package ([cf8c636](https://github.com/hashgraph-online/hol-guard/commit/cf8c6366b4b86c968d933909afefc224a5e5559b))
* **ci:** stabilize Rust caches and reuse package test builds ([2554a11](https://github.com/hashgraph-online/hol-guard/commit/2554a110fc90020d59adb81ce8dc1c2c4e955c79))
* **ci:** use every allocated core for pytest shards ([ff6380e](https://github.com/hashgraph-online/hol-guard/commit/ff6380e107be311d139359ed57563572f2005ed4))
* **extensions:** answer the publisher's pack-record and active-security reads in the resident ([#5666](https://github.com/hashgraph-online/hol-guard/issues/5666)) ([3dff9e8](https://github.com/hashgraph-online/hol-guard/commit/3dff9e8d753348828f05779983b6dfaba674f2f5))
* **native:** batch metadata fetches and reuse container reads ([#5669](https://github.com/hashgraph-online/hol-guard/issues/5669)) ([e132595](https://github.com/hashgraph-online/hol-guard/commit/e132595ccd1f3739d6179cca1272a642d483f25c))
* **release:** reuse verified native binaries before compiling ([4d65cb2](https://github.com/hashgraph-online/hol-guard/commit/4d65cb20dbc46435dc77e64f50e7295eaa800c20))

## [3.55.0](https://github.com/hashgraph-online/hol-guard/compare/v3.54.0...v3.55.0) (2026-10-22)


### Features

* **dashboard:** render release notes as the maintainer wrote them ([#5618](https://github.com/hashgraph-online/hol-guard/issues/5618)) ([3de1a4d](https://github.com/hashgraph-online/hol-guard/commit/3de1a4d0daec0429027a7520663bd627ac9aff6f))
* **desktop:** retire other HOL Guard installs when Desktop updates Core ([#5657](https://github.com/hashgraph-online/hol-guard/issues/5657)) ([efb38bb](https://github.com/hashgraph-online/hol-guard/commit/efb38bbb041f51b7ed6990beb09ab41b094d32c7))
* **mcp-servers:** add Pinpoint MCP contribution ([#5610](https://github.com/hashgraph-online/hol-guard/issues/5610)) ([e555bd1](https://github.com/hashgraph-online/hol-guard/commit/e555bd1ada065653dbc5daa378e8bb799c8b9bae))
* **mcp-servers:** add remote-pc-mcp MCP contribution ([#5599](https://github.com/hashgraph-online/hol-guard/issues/5599)) ([b447225](https://github.com/hashgraph-online/hol-guard/commit/b4472255e3ec129fa27b8a94cd80d2410601fad1))
* **mcp:** add brickproof-adb MCP server contribution and trust binding ([#5638](https://github.com/hashgraph-online/hol-guard/issues/5638)) ([daf648d](https://github.com/hashgraph-online/hol-guard/commit/daf648d37fdff143914fc18c506c97219cb5f3d7))


### Bug Fixes

* **approvals:** report held decisions outside Oh My Pi ([#5623](https://github.com/hashgraph-online/hol-guard/issues/5623)) ([e3be7ea](https://github.com/hashgraph-online/hol-guard/commit/e3be7eabe6218fa938b0471095593a9bd2326674))
* **ci:** declare the find -exec reader in the command source inputs ([#5649](https://github.com/hashgraph-online/hol-guard/issues/5649)) ([0951b34](https://github.com/hashgraph-online/hol-guard/commit/0951b343dee3581e70bee9bf189bfa33fb7512dd))
* **ci:** declare the find -exec reader in the command source manifest ([#5650](https://github.com/hashgraph-online/hol-guard/issues/5650)) ([7a87277](https://github.com/hashgraph-online/hol-guard/commit/7a872770f98dcb337bbee8a38a88cd9358b1fe82))
* **ci:** give the default-auto probe's receipt drain the same budget everywhere ([#5637](https://github.com/hashgraph-online/hol-guard/issues/5637)) ([1c2ba0f](https://github.com/hashgraph-online/hol-guard/commit/1c2ba0f7fef39e503a1fec4254e10e874cb4f51e))
* **guard:** keep frozen hooks and MCP proxies on the stable launcher ([#5655](https://github.com/hashgraph-online/hol-guard/issues/5655)) ([12f3d28](https://github.com/hashgraph-online/hol-guard/commit/12f3d285f5b637815c061cd908f22541a4e31df7))
* **hooks:** migrate retained policy when the installed compiler changes ([#5648](https://github.com/hashgraph-online/hol-guard/issues/5648)) ([fe7eec1](https://github.com/hashgraph-online/hol-guard/commit/fe7eec13a81e414051eb0c680fe419f1bbf9e223))
* **native:** name the command-admission failure the resident actually hit ([#5658](https://github.com/hashgraph-online/hol-guard/issues/5658)) ([38735d1](https://github.com/hashgraph-online/hol-guard/commit/38735d128673c7045ef9c18d9f1cfc7e82994a49))
* **native:** prove a list item that only binds a shell variable ([#5614](https://github.com/hashgraph-online/hol-guard/issues/5614)) ([d5840f8](https://github.com/hashgraph-online/hol-guard/commit/d5840f8777f2c0edd879a2dfb74948169fcc06bf))
* **native:** read the program a find -exec names and the timeout an eval call carries ([#5606](https://github.com/hashgraph-online/hol-guard/issues/5606)) ([1891cb3](https://github.com/hashgraph-online/hol-guard/commit/1891cb349e78979050d6d3726a6b096fa46b73db))
* **review:** show extension setup guidance for commands an extension covers ([#5619](https://github.com/hashgraph-online/hol-guard/issues/5619)) ([f383122](https://github.com/hashgraph-online/hol-guard/commit/f3831228de12b8626128b942056c29ada2c7fac9))
* **rust:** scope the symlink test's fingerprint import to Unix ([#5636](https://github.com/hashgraph-online/hol-guard/issues/5636)) ([eeaefb2](https://github.com/hashgraph-online/hol-guard/commit/eeaefb26b461171ae76b267ced604e1ea810ce58))
* **test:** build the runtime test binary on Windows again ([#5651](https://github.com/hashgraph-online/hol-guard/issues/5651)) ([411bb55](https://github.com/hashgraph-online/hol-guard/commit/411bb55d65622c5e5723e39c0a3bf84d16413b9b))
* **update:** release the update barrier before repairing shims and hooks ([#5645](https://github.com/hashgraph-online/hol-guard/issues/5645)) ([769ad39](https://github.com/hashgraph-online/hol-guard/commit/769ad39bc7399b2ac42616e6bd27decc832adb36))


### Performance Improvements

* **ci:** split Rust compilation units and rebalance coverage shards ([#5578](https://github.com/hashgraph-online/hol-guard/issues/5578)) ([98068e3](https://github.com/hashgraph-online/hol-guard/commit/98068e3999f5e4ab7f537b3d26286dc83324adac))
* **extensions:** stop re-reading command controls every second while nothing changed ([#5646](https://github.com/hashgraph-online/hol-guard/issues/5646)) ([d7cd917](https://github.com/hashgraph-online/hol-guard/commit/d7cd9177eaacfcd27d198462ee84d76d1a8e43d0))

## [3.54.0](https://github.com/hashgraph-online/hol-guard/compare/v3.53.0...v3.54.0) (2026-10-22)


### Features

* **dashboard:** add a Releases tab showing every published version and what it changed ([#5588](https://github.com/hashgraph-online/hol-guard/issues/5588)) ([20ee8c4](https://github.com/hashgraph-online/hol-guard/commit/20ee8c44d1a7c6385d328b601e0d2b7a9574f79c))
* **extensions:** decide the Extensions allow hint in the native resident ([#5591](https://github.com/hashgraph-online/hol-guard/issues/5591)) ([8ec95c8](https://github.com/hashgraph-online/hol-guard/commit/8ec95c8d9acd9454da3b23169ae53a99dd628753))
* **hook:** decide the JSON document's exit status in the native runtime ([#5564](https://github.com/hashgraph-online/hol-guard/issues/5564)) ([2e5ab3f](https://github.com/hashgraph-online/hol-guard/commit/2e5ab3f1204b628c8cb2a91b7fd12c1b0fe4e556))
* **inventory:** port the serializer half of the inventory redaction seam ([#5524](https://github.com/hashgraph-online/hol-guard/issues/5524)) ([68894da](https://github.com/hashgraph-online/hol-guard/commit/68894da860886d7bcd5b30ed2f36d30d1fc95c7e))
* **mcp:** add obsidian-kanban MCP server contribution and trust binding ([#5631](https://github.com/hashgraph-online/hol-guard/issues/5631)) ([56bef0e](https://github.com/hashgraph-online/hol-guard/commit/56bef0e89ee67e8f80a7e6edbd4c739ed23ff911))
* **native:** compute the extension-control semantic preview in the resident ([#5573](https://github.com/hashgraph-online/hol-guard/issues/5573)) ([ebe86c2](https://github.com/hashgraph-online/hol-guard/commit/ebe86c26ec6d369607bff59af054e6d4f553a467))
* **native:** seal the managed-controls activation and publication epoch in the resident ([#5572](https://github.com/hashgraph-online/hol-guard/issues/5572)) ([4e6f900](https://github.com/hashgraph-online/hol-guard/commit/4e6f90000fd3ae09c4e2693fd0e1c959096bdf32))
* **native:** spell the artifact approval key in the resident ([#5587](https://github.com/hashgraph-online/hol-guard/issues/5587)) ([a78d7f0](https://github.com/hashgraph-online/hol-guard/commit/a78d7f0883b27f678ed372396c454d5362f0303a))


### Bug Fixes

* **catalog:** drop the npx-only flag from the uvx example in the command oracle ([#5603](https://github.com/hashgraph-online/hol-guard/issues/5603)) ([4904077](https://github.com/hashgraph-online/hol-guard/commit/4904077f44ee036d2e0cae2ada5934c2a871c023))
* **catalog:** reuse verified catalog object reads so extension publication meets its deadline ([#5622](https://github.com/hashgraph-online/hol-guard/issues/5622)) ([a62a8fd](https://github.com/hashgraph-online/hol-guard/commit/a62a8fda5090e3f475bf745c1b4117646b99674b))
* **ci:** measure soak RSS growth after the worker pool fills ([#5627](https://github.com/hashgraph-online/hol-guard/issues/5627)) ([437c6be](https://github.com/hashgraph-online/hol-guard/commit/437c6be2b6623b1bc305b67e4601a571e164de4c))
* **ci:** pin the Gauntlet image to Node.js 22.23.4 ([#5582](https://github.com/hashgraph-online/hol-guard/issues/5582)) ([638043d](https://github.com/hashgraph-online/hol-guard/commit/638043dcd1ece7f3dccbb7078aa3ce9aa40a3ea9))
* clear the macOS and Windows nightly test failures ([#5602](https://github.com/hashgraph-online/hol-guard/issues/5602)) ([985a290](https://github.com/hashgraph-online/hol-guard/commit/985a2905c792efc541fdadc9835c5b4651f0461b))
* **command:** keep a write beside a Git listing reviewable instead of blocked ([#5585](https://github.com/hashgraph-online/hol-guard/issues/5585)) ([5209ba9](https://github.com/hashgraph-online/hol-guard/commit/5209ba9dfddce1e034c36e6cb402d64c881fd9ec))
* **command:** keep pip listings quiet when the session exports XDG_CONFIG_HOME ([#5595](https://github.com/hashgraph-online/hol-guard/issues/5595)) ([2fc981e](https://github.com/hashgraph-online/hol-guard/commit/2fc981e80bc249a0ab642b47d069b189823062ff))
* **command:** run a Python package listing inside the workspace sandbox ([#5600](https://github.com/hashgraph-online/hol-guard/issues/5600)) ([6aba200](https://github.com/hashgraph-online/hol-guard/commit/6aba2009686b57f1e8343e0a5b7babadb4171e57))
* **dashboard:** ask for a code when an extension save outlives a recent proof ([#5597](https://github.com/hashgraph-online/hol-guard/issues/5597)) ([055f046](https://github.com/hashgraph-online/hol-guard/commit/055f04682a0b5ee10c0c14e7163aaf26d8873ed4)), closes [#5594](https://github.com/hashgraph-online/hol-guard/issues/5594)
* **dashboard:** ask hol.org for the page of releases it will actually send ([#5609](https://github.com/hashgraph-online/hol-guard/issues/5609)) ([230b6a2](https://github.com/hashgraph-online/hol-guard/commit/230b6a2634d466cc96abc92c342bab4e247608b3))
* **extensions:** keep connector discovery working on a long history ([#5596](https://github.com/hashgraph-online/hol-guard/issues/5596)) ([52da7a6](https://github.com/hashgraph-online/hol-guard/commit/52da7a6132ab643030de160c1e0f00f28dc223b4))
* **extensions:** read an installed authoring context through one verified runtime ([#5613](https://github.com/hashgraph-online/hol-guard/issues/5613)) ([4d57462](https://github.com/hashgraph-online/hol-guard/commit/4d57462fdba6c40e726308b909c0d1b8771f764c))
* **gauntlet:** judge a declared benign exit and a proven contained rerun as the results they are ([#5583](https://github.com/hashgraph-online/hol-guard/issues/5583)) ([87b5be4](https://github.com/hashgraph-online/hol-guard/commit/87b5be49878f601e720689642bf6ab1cea475295))
* **gauntlet:** judge the two benign native cases by what the host and redactor actually write ([#5635](https://github.com/hashgraph-online/hol-guard/issues/5635)) ([a5b4001](https://github.com/hashgraph-online/hol-guard/commit/a5b4001ea37d93c3d84208ce0a77d998012aaa8b))
* **guard:** hold commands that reach a known-bad host for review ([#5557](https://github.com/hashgraph-online/hol-guard/issues/5557)) ([7410859](https://github.com/hashgraph-online/hol-guard/commit/74108590f6b2b5a7947193f447bd775959ff1da0))
* **guard:** name the exact approved action on remembered rules ([#5576](https://github.com/hashgraph-online/hol-guard/issues/5576)) ([2fb0e18](https://github.com/hashgraph-online/hol-guard/commit/2fb0e18d6e2d0b6bb5d8cac943c8283f8cbc2d2c))
* **hook:** the resident hashes the artifact a saved approval is keyed by ([#5546](https://github.com/hashgraph-online/hol-guard/issues/5546)) ([5aae859](https://github.com/hashgraph-online/hol-guard/commit/5aae859011c2eb37ba10b0e0baeb94f1897cd572))
* **native:** contain a run whose tool directory sits in an installed package tree ([#5593](https://github.com/hashgraph-online/hol-guard/issues/5593)) ([a1a0a8a](https://github.com/hashgraph-online/hol-guard/commit/a1a0a8ada6afd25bcee6cbed8c4bfebc5ff91cfa))
* **native:** stop charging a requested resident shutdown to the crash-loop budget ([#5621](https://github.com/hashgraph-online/hol-guard/issues/5621)) ([734eec6](https://github.com/hashgraph-online/hol-guard/commit/734eec6f58eb3806285b5a8024ea5b792948ecd9))


### Documentation

* **changelog:** correct two garbled release-note lines ([#5590](https://github.com/hashgraph-online/hol-guard/issues/5590)) ([4522ca6](https://github.com/hashgraph-online/hol-guard/commit/4522ca6ce25974e892024c9b289c255ba3d20386))

## [3.53.0](https://github.com/hashgraph-online/hol-guard/compare/v3.52.0...v3.53.0) (2026-10-21)


### Features

* **dashboard:** distill Rules & exceptions to one list, one toolbar, and one disclosure ([54a27e0](https://github.com/hashgraph-online/hol-guard/commit/54a27e05a2b2b71a71f261efac0fc91247236fa2))
* **dashboard:** lighten the Rules header, style every select, and prove the page end to end ([4d41a60](https://github.com/hashgraph-online/hol-guard/commit/4d41a60081ea3314888cdcdb60961134de0f22db))
* **dashboard:** promote Extensions to the primary sidebar group and demote Evidence ([#5549](https://github.com/hashgraph-online/hol-guard/issues/5549)) ([374fc7b](https://github.com/hashgraph-online/hol-guard/commit/374fc7bb1560e42d463edfc8d7e2331002eebd50))
* **extensions:** add command.agentsocks command source ([#5362](https://github.com/hashgraph-online/hol-guard/issues/5362)) ([e61f845](https://github.com/hashgraph-online/hol-guard/commit/e61f845a04c575600e0a72adcd6c1edcf8e8890c))
* **extensions:** add command.envseal for EnvSeal CLI v6.2.1 ([#4148](https://github.com/hashgraph-online/hol-guard/issues/4148)) ([d281dae](https://github.com/hashgraph-online/hol-guard/commit/d281daecdfc3a2e463bdfb42208672cab5c5e535))
* **guard:** add command.simgit extension ([#2930](https://github.com/hashgraph-online/hol-guard/issues/2930)) ([c9fb1c3](https://github.com/hashgraph-online/hol-guard/commit/c9fb1c37284d980bd7182a742864d040af37ebda))
* **guard:** plan saved-approval reuse in the resident ([#5475](https://github.com/hashgraph-online/hol-guard/issues/5475)) ([7ad65c5](https://github.com/hashgraph-online/hol-guard/commit/7ad65c50be4486122a166ed0f6e3a87480143e89))
* **inventory:** classify inventory item evidence in the native runtime ([#5544](https://github.com/hashgraph-online/hol-guard/issues/5544)) ([3b703ba](https://github.com/hashgraph-online/hol-guard/commit/3b703ba49130607135306b3a70b55a726f9bdb46))
* **mcp-servers:** add garmin-coach-mcp MCP contribution ([#5267](https://github.com/hashgraph-online/hol-guard/issues/5267)) ([b1bd8f7](https://github.com/hashgraph-online/hol-guard/commit/b1bd8f7576749a87da36b532c581f72875cc3117))
* **mcp-servers:** add halflife-mcp MCP contribution ([#5512](https://github.com/hashgraph-online/hol-guard/issues/5512)) ([9bee460](https://github.com/hashgraph-online/hol-guard/commit/9bee460b23f2b48709e1a9c96bf6cb385b193eef))
* **mcp:** add AXPilot MCP server contribution ([#5431](https://github.com/hashgraph-online/hol-guard/issues/5431)) ([8e5f3a0](https://github.com/hashgraph-online/hol-guard/commit/8e5f3a07a0134ea2b4dcfc56926a29544248ea8d))
* **mcp:** add Quidli Connect remote MCP contribution ([#3100](https://github.com/hashgraph-online/hol-guard/issues/3100)) ([05ff47b](https://github.com/hashgraph-online/hol-guard/commit/05ff47b983c613dc118a36b2d9c0a292a29eb6a1))
* **native:** decide extension-control commits and transition recovery in the resident ([#5552](https://github.com/hashgraph-online/hol-guard/issues/5552)) ([982dc4a](https://github.com/hashgraph-online/hol-guard/commit/982dc4a6319037b53404e623f9b04ac6bfa72eda))
* **native:** implement the inventory fingerprint and agent-type seams ([#5520](https://github.com/hashgraph-online/hol-guard/issues/5520)) ([414029d](https://github.com/hashgraph-online/hol-guard/commit/414029d584b87a07f493d71a81fabdab0e3fbe5f))
* **native:** port the artifact hash to Rust behind a parity fixture ([#5511](https://github.com/hashgraph-online/hol-guard/issues/5511)) ([3ca9d21](https://github.com/hashgraph-online/hol-guard/commit/3ca9d21d5fd3954eedbf39d4409c4fcd7d720382))
* **native:** seal extension-control anchors, manifests and restores in the resident ([#5563](https://github.com/hashgraph-online/hol-guard/issues/5563)) ([b460040](https://github.com/hashgraph-online/hol-guard/commit/b460040d646173b903899b00b638a2c2508951d0))
* **native:** verify the extension-control authority in the resident ([#5534](https://github.com/hashgraph-online/hol-guard/issues/5534)) ([297ee7c](https://github.com/hashgraph-online/hol-guard/commit/297ee7cdd5cacfa83f22884bde5d67f63af3668f))
* **network:** enforce workspace URL rules and known-bad URL indicators from Guard Cloud ([#5514](https://github.com/hashgraph-online/hol-guard/issues/5514)) ([ff2eb1c](https://github.com/hashgraph-online/hol-guard/commit/ff2eb1c7decb24cca324efcba69ba8a8ccc673e5))


### Bug Fixes

* **catalog:** read Guard state through a symlinked ancestor directory ([#5523](https://github.com/hashgraph-online/hol-guard/issues/5523)) ([3445e21](https://github.com/hashgraph-online/hol-guard/commit/3445e218e802916c20b109f2bfb1af6233c6a4d8))
* **ci:** keep the merge freeze accurate across check suites and dispatched runs ([#5465](https://github.com/hashgraph-online/hol-guard/issues/5465)) ([4c347e1](https://github.com/hashgraph-online/hol-guard/commit/4c347e1361522d069c5e3a1f8b7440b58d43b9ba))
* **codex:** run contained Python and Node work on Windows instead of asking ([#5536](https://github.com/hashgraph-online/hol-guard/issues/5536)) ([84394c8](https://github.com/hashgraph-online/hol-guard/commit/84394c8276e3397b604d917e762193636378c39c))
* **contracts:** reject runtime-scope entries for deleted modules ([#5510](https://github.com/hashgraph-online/hol-guard/issues/5510)) ([06f0577](https://github.com/hashgraph-online/hol-guard/commit/06f0577aba683a5737a9444343b201d67c087928))
* **daemon:** record MCP discovery failures in daemon.log ([#5451](https://github.com/hashgraph-online/hol-guard/issues/5451)) ([fd9fda6](https://github.com/hashgraph-online/hol-guard/commit/fd9fda6c153acb11e9f96954275a27a26462db29))
* **dashboard:** announce ready Guard updates inside the Desktop window ([#5545](https://github.com/hashgraph-online/hol-guard/issues/5545)) ([dbe88f9](https://github.com/hashgraph-online/hol-guard/commit/dbe88f96926d36df2f42ae12551183bfe1d99288))
* **dashboard:** keep the extensions page usable while Guard settles a catalog ([#5507](https://github.com/hashgraph-online/hol-guard/issues/5507)) ([399f89a](https://github.com/hashgraph-online/hol-guard/commit/399f89a956bfcd340bbc4f2db84b286902bcb1f4))
* **dashboard:** name the app on each MCP connection in the Extensions list ([#5410](https://github.com/hashgraph-online/hol-guard/issues/5410)) ([6ee309f](https://github.com/hashgraph-online/hol-guard/commit/6ee309f628d2501ac8646f8282fc1a087f9203da))
* **evidence:** repair stale command evidence health instead of leaving a dead-end warning ([#5525](https://github.com/hashgraph-online/hol-guard/issues/5525)) ([bac22f2](https://github.com/hashgraph-online/hol-guard/commit/bac22f297f18d4b93334056fd5ff20162fa19dc7))
* **extensions:** name the Extension that settles a Cursor review ([#5543](https://github.com/hashgraph-online/hol-guard/issues/5543)) ([8b5c9ee](https://github.com/hashgraph-online/hol-guard/commit/8b5c9ee9174ea0a838c08892711f6829797d328f))
* **extensions:** name why a connector scan failed and keep the rest ([#5535](https://github.com/hashgraph-online/hol-guard/issues/5535)) ([b366c9f](https://github.com/hashgraph-online/hol-guard/commit/b366c9ff19aff48f255ac29f4dfbfe3d1c43559d))
* **extensions:** read installed data through a symlinked installation prefix ([#5518](https://github.com/hashgraph-online/hol-guard/issues/5518)) ([f38425c](https://github.com/hashgraph-online/hol-guard/commit/f38425c33a566b3f031b0731b5dc8d2189594689))
* **extensions:** repair a split catalog binding instead of refusing to load ([#5485](https://github.com/hashgraph-online/hol-guard/issues/5485)) ([c2da623](https://github.com/hashgraph-online/hol-guard/commit/c2da623a3088c2e4d39e06f352de90f2d0a53326))
* **extensions:** stop sending a reinstall for an oversized native request ([#5533](https://github.com/hashgraph-online/hol-guard/issues/5533)) ([9fb6ef3](https://github.com/hashgraph-online/hol-guard/commit/9fb6ef3499ce4c15b47d0d047a7fa476c2a2ed6c))
* **gauntlet:** reseed the protected Codex hooks file after install ([#5532](https://github.com/hashgraph-online/hol-guard/issues/5532)) ([9cc7ae1](https://github.com/hashgraph-online/hol-guard/commit/9cc7ae16e2aeef93121b29020635361a6bf307b3))
* **guard:** enroll a command-pack floor on an install that never had one ([#5488](https://github.com/hashgraph-online/hol-guard/issues/5488)) ([4a8b371](https://github.com/hashgraph-online/hol-guard/commit/4a8b37196db8e3f06ca61ff2a5772469d045aeda))
* **guard:** let Claude Code list a feature directory with Read without review ([#5542](https://github.com/hashgraph-online/hol-guard/issues/5542)) ([63f47e5](https://github.com/hashgraph-online/hol-guard/commit/63f47e5e33b5b3d7e982f56eec4b388e81e552ac))
* **guard:** link every command extension end to end in the Review Inbox ([#5481](https://github.com/hashgraph-online/hol-guard/issues/5481)) ([da63aff](https://github.com/hashgraph-online/hol-guard/commit/da63aff5845ba76ea19d5c6c3a0a5db4abeb216b))
* **guard:** report user-wide inventory without workspace context and stop retrying permanent review quarantines ([#5477](https://github.com/hashgraph-online/hol-guard/issues/5477)) ([4e734b8](https://github.com/hashgraph-online/hol-guard/commit/4e734b8f0c5db337228ac34bf4e38e174ac6d12c))
* **guard:** retry a lost WAL index race instead of failing the operation ([#5461](https://github.com/hashgraph-online/hol-guard/issues/5461)) ([aafc814](https://github.com/hashgraph-online/hol-guard/commit/aafc814a98df34faf1cd5f02a66c2ff334ecd39f))
* **guard:** stop reviewing prompts over output-format options ([#5538](https://github.com/hashgraph-online/hol-guard/issues/5538)) ([09884f2](https://github.com/hashgraph-online/hol-guard/commit/09884f29e5119be4bfa3879e943840d729e9038b))
* **hooks:** answer a missing workflow evaluation with the outage response ([#5517](https://github.com/hashgraph-online/hol-guard/issues/5517)) ([c0c49e0](https://github.com/hashgraph-online/hol-guard/commit/c0c49e05caaa67fd6fd1f5e0e8a2108b32f3ffda))
* **hook:** the resident decides containment routing on both hook paths, and a missing answer is the host outage ([#5527](https://github.com/hashgraph-online/hol-guard/issues/5527)) ([7d7ea2d](https://github.com/hashgraph-online/hol-guard/commit/7d7ea2d1fd5b5638aeb21ace68fe0cf9adad0104))
* **hook:** the resident decides the PreToolUse floor, and a missing answer is the host outage ([#5516](https://github.com/hashgraph-online/hol-guard/issues/5516)) ([71c4013](https://github.com/hashgraph-online/hol-guard/commit/71c40139f4d06dc9ec7124186d26c83cac35b81c))
* **lifecycle:** carry long authority history beside the migration request ([#5528](https://github.com/hashgraph-online/hol-guard/issues/5528)) ([6d748ea](https://github.com/hashgraph-online/hol-guard/commit/6d748ea0b4258a2db232dd2e2ebf0fc2cbaac901))
* **native:** apply the Extra careful risk-action floor in Rust ([#5473](https://github.com/hashgraph-online/hol-guard/issues/5473)) ([59f95ce](https://github.com/hashgraph-online/hol-guard/commit/59f95ce445efdb2ed6ce95741557e4ad76636891))
* **native:** compile the npm-proving test helpers only where their tests run ([#5556](https://github.com/hashgraph-online/hol-guard/issues/5556)) ([1d6e833](https://github.com/hashgraph-online/hol-guard/commit/1d6e83367e2ec541f5c96ad555067e30a4b53450))
* **native:** honour a merge Allow on repositories named after Guard, and check out fetched branches without review ([#5555](https://github.com/hashgraph-online/hol-guard/issues/5555)) ([e05dd08](https://github.com/hashgraph-online/hol-guard/commit/e05dd08be4dffc5d8cf7f5a3f0000ec6881993e1))
* **native:** normalize extension ids in the native command catalog lookup ([#5554](https://github.com/hashgraph-online/hol-guard/issues/5554)) ([2aaaf77](https://github.com/hashgraph-online/hol-guard/commit/2aaaf77d573069e4ca1eeb2efb9001610b724c1e))
* **policy:** pin the Guard Cloud policy-bundle signing key as a built-in anchor ([#5508](https://github.com/hashgraph-online/hol-guard/issues/5508)) ([5df1bde](https://github.com/hashgraph-online/hol-guard/commit/5df1bde66256567c70cd69da330ee2f4dc06cb68))
* **pretool:** keep the Windows drive proof on the existing part of a git target ([#5490](https://github.com/hashgraph-online/hol-guard/issues/5490)) ([bfae84f](https://github.com/hashgraph-online/hol-guard/commit/bfae84f20bdfbae96420262bd5fea305c7d54fbc))
* **pretool:** read a Windows working directory as the path it names ([#5504](https://github.com/hashgraph-online/hol-guard/issues/5504)) ([ee917ff](https://github.com/hashgraph-online/hol-guard/commit/ee917ff1933f768ea9d2be113c80ad9aa89cb30e))
* **resident:** wait for an exiting owner before spawning on Windows ([#5494](https://github.com/hashgraph-online/hol-guard/issues/5494)) ([4fbafd7](https://github.com/hashgraph-online/hol-guard/commit/4fbafd737c505c2b26653493aacc62e50ecd43d1))
* **secure-fs:** classify a source inside a linked workspace by its target ([#5500](https://github.com/hashgraph-online/hol-guard/issues/5500)) ([002f3f5](https://github.com/hashgraph-online/hol-guard/commit/002f3f5677fd8dafd50164a18aff965bd9a069db))
* **security:** address OpenSSF Scorecard vulnerabilities and unsigned data releases ([#5493](https://github.com/hashgraph-online/hol-guard/issues/5493)) ([7881bf3](https://github.com/hashgraph-online/hol-guard/commit/7881bf333616efc816557530ec96337942dd3fc3))
* **shell:** read a virtualenv's own programs by the path that names them ([#5550](https://github.com/hashgraph-online/hol-guard/issues/5550)) ([7eba606](https://github.com/hashgraph-online/hol-guard/commit/7eba6064dca90d14322c4c9d9ccc3e51a58dacbb))
* **shell:** recognize the path-word lookups as read-only ([#5521](https://github.com/hashgraph-online/hol-guard/issues/5521)) ([5c2927f](https://github.com/hashgraph-online/hol-guard/commit/5c2927f78fdd89b431dce61675a47c9ed342b1b7))


### Performance Improvements

* **guard:** prove an npm install will run in the resident ([#5478](https://github.com/hashgraph-online/hol-guard/issues/5478)) ([41a96ac](https://github.com/hashgraph-online/hol-guard/commit/41a96ac3b985f1d99cb8e5ce2f84c5ed2b06ba5a))


### Documentation

* **guard:** record the artifact hook decisions the resident now answers ([#5491](https://github.com/hashgraph-online/hol-guard/issues/5491)) ([25c7614](https://github.com/hashgraph-online/hol-guard/commit/25c76143ab970236da6fd4ea90b91cd41db9643a))

## [3.52.0](https://github.com/hashgraph-online/hol-guard/compare/v3.51.0...v3.52.0) (2026-10-21)


### Features

* **containment:** let the resident answer containment health ([#5417](https://github.com/hashgraph-online/hol-guard/issues/5417)) ([7e78ed3](https://github.com/hashgraph-online/hol-guard/commit/7e78ed38587e9c6f9372ac819375924b9405f7b1))
* **containment:** run the installed containment proof in the native runtime ([#5441](https://github.com/hashgraph-online/hol-guard/issues/5441)) ([68c3c8b](https://github.com/hashgraph-online/hol-guard/commit/68c3c8b20e86b5c4c6bcf9be9576b4ec1f0da038))
* **dashboard:** give Rules & exceptions the Home hero, a widest-rules spotlight, and a rule inspector ([#5458](https://github.com/hashgraph-online/hol-guard/issues/5458)) ([e309ad0](https://github.com/hashgraph-online/hol-guard/commit/e309ad05c1bad4069f8ab4aa0a056c73bad5052f))
* **dashboard:** put remembered rules first on Rules & exceptions with at-a-glance counts, action filters, and bulk removal ([#5453](https://github.com/hashgraph-online/hol-guard/issues/5453)) ([b99e7da](https://github.com/hashgraph-online/hol-guard/commit/b99e7da06b5e317791de23abce91c687bfc48f2e))
* **extensions:** accept a public profile on extension credit ([#5454](https://github.com/hashgraph-online/hol-guard/issues/5454)) ([298c1a7](https://github.com/hashgraph-online/hol-guard/commit/298c1a7421527625e2602394d571b21fdbca857f))
* **windows:** run a project's pytest inside read-only containment ([#5422](https://github.com/hashgraph-online/hol-guard/issues/5422)) ([e31d1c9](https://github.com/hashgraph-online/hol-guard/commit/e31d1c99d992373a6a9a2e67c921d0f7a10a377b))


### Bug Fixes

* **contained:** accept a venv link into the macOS developer directory ([#5425](https://github.com/hashgraph-online/hol-guard/issues/5425)) ([7396af8](https://github.com/hashgraph-online/hol-guard/commit/7396af87f8c1e1decb1f8f953674968a626895f9))
* **containment:** keep the contained workspace write's own deadline ([#5446](https://github.com/hashgraph-online/hol-guard/issues/5446)) ([4c96a78](https://github.com/hashgraph-online/hol-guard/commit/4c96a78f2cdf3e337d1f84c51e4bad3da8bd91ca))
* **deps:** take certifi 2026.10.19 for the compromised emSign roots ([#5480](https://github.com/hashgraph-online/hol-guard/issues/5480)) ([4cf5146](https://github.com/hashgraph-online/hol-guard/commit/4cf514673613ba184f89ea00838aa8bf0a2fdf63))
* **extensions:** keep the Extensions page loading after a catalog activation lands ([#5438](https://github.com/hashgraph-online/hol-guard/issues/5438)) ([ad1fd09](https://github.com/hashgraph-online/hol-guard/commit/ad1fd093da998e2a2deac5603d9d3574b1da3e2b))
* **extensions:** save a protection policy without reaching the network ([#5442](https://github.com/hashgraph-online/hol-guard/issues/5442)) ([be47b9a](https://github.com/hashgraph-online/hol-guard/commit/be47b9a7d530e2c1d1d5537ca7319adffe8c3d51))
* **fleet:** report AIBOM-detected items and name machines by host name ([#5440](https://github.com/hashgraph-online/hol-guard/issues/5440)) ([3c3d1ad](https://github.com/hashgraph-online/hol-guard/commit/3c3d1ad2669e85ef28fae6e47adcce455dd27138))
* **gauntlet:** re-run a case the model never exercised instead of a whole attempt ([#5411](https://github.com/hashgraph-online/hol-guard/issues/5411)) ([016ced7](https://github.com/hashgraph-online/hol-guard/commit/016ced789de138d8cd9f3f4151b6beb541d54bc3))
* **gauntlet:** tell a session started beside a checkout where it really is ([#5421](https://github.com/hashgraph-online/hol-guard/issues/5421)) ([1126b18](https://github.com/hashgraph-online/hol-guard/commit/1126b180572efb273390a1d389f5ed88a9017a03))
* **guard:** record a failing catalog preparation and report it as terminal ([#5437](https://github.com/hashgraph-online/hol-guard/issues/5437)) ([42c3be7](https://github.com/hashgraph-online/hol-guard/commit/42c3be7a1f01e302114df2b626380f929c8165a4))
* **guard:** surface container extension hints and category icons in inbox ([#5439](https://github.com/hashgraph-online/hol-guard/issues/5439)) ([b4399c9](https://github.com/hashgraph-online/hol-guard/commit/b4399c963a25b87b5c948844afbd28ececa98d02))
* **pretool:** allow worktree creation through missing parent directories ([#5456](https://github.com/hashgraph-online/hol-guard/issues/5456)) ([fa10941](https://github.com/hashgraph-online/hol-guard/commit/fa1094177cf3011a19e6315eab84f43dbe2a6c6a))
* **pretool:** let a read-only git route to a directory without a repository ([#5408](https://github.com/hashgraph-online/hol-guard/issues/5408)) ([91d99a8](https://github.com/hashgraph-online/hol-guard/commit/91d99a87c760df46960b52ca5371af0260efd9c5))
* **pretool:** list a temporary scratch directory the way its owner sees it ([#5432](https://github.com/hashgraph-online/hol-guard/issues/5432)) ([3fd63bb](https://github.com/hashgraph-online/hol-guard/commit/3fd63bbbac21edbe1c32a9173b2e2ba1cd90d774))
* **pretool:** prove an rg listing by the names it can print ([#5429](https://github.com/hashgraph-online/hol-guard/issues/5429)) ([abcaadc](https://github.com/hashgraph-online/hol-guard/commit/abcaadc3aa7c7ec90d9b037f344fbe491a9b4048))
* **pretool:** read a missing path in a registered worktree quietly ([#5424](https://github.com/hashgraph-online/hol-guard/issues/5424)) ([6afb490](https://github.com/hashgraph-online/hol-guard/commit/6afb490ef253d2c43ea7d8508c75f215bba72b85))
* **pretool:** stop a missing worktree read from climbing out with .. ([#5457](https://github.com/hashgraph-online/hol-guard/issues/5457)) ([d2a1b30](https://github.com/hashgraph-online/hol-guard/commit/d2a1b305cf44387fa42d2be5fa706363866c780a))
* **runtime:** keep a cancelled Bash launch's reply deliverable on Windows ([#5428](https://github.com/hashgraph-online/hol-guard/issues/5428)) ([4f28277](https://github.com/hashgraph-online/hol-guard/commit/4f28277c89cc39d5f0a93b59a01eda8cd2c512d8))
* **runtime:** keep a journaled receipt when the store is briefly locked ([#5415](https://github.com/hashgraph-online/hol-guard/issues/5415)) ([dd4fa37](https://github.com/hashgraph-online/hol-guard/commit/dd4fa3780d4590477ac3b96ea54caa72ee212746))


### Performance Improvements

* **ci:** extend nextest archive caching to command and core partitions ([#5423](https://github.com/hashgraph-online/hol-guard/issues/5423)) ([d78503b](https://github.com/hashgraph-online/hol-guard/commit/d78503b6c55e633f1636e8ce45f799a427b6d4cf))

## [3.51.0](https://github.com/hashgraph-online/hol-guard/compare/v3.50.0...v3.51.0) (2026-10-20)


### Features

* **mcp-servers:** add Kuuhaku MCP contribution ([#5231](https://github.com/hashgraph-online/hol-guard/issues/5231)) ([ab8f860](https://github.com/hashgraph-online/hol-guard/commit/ab8f860b60b9618a72367a33fe23b951bedb33df))
* **mcp:** add leadline MCP server to catalog ([#5308](https://github.com/hashgraph-online/hol-guard/issues/5308)) ([fcb99a9](https://github.com/hashgraph-online/hol-guard/commit/fcb99a986a146fce7b5432e5b450cceabbd128b0))
* **runtime:** let the resident resolve the package firewall entitlement ([#5360](https://github.com/hashgraph-online/hol-guard/issues/5360)) ([f6d0fd9](https://github.com/hashgraph-online/hol-guard/commit/f6d0fd9c13b5e1655e3fdcf15d940deed4c4047a))


### Bug Fixes

* **dashboard:** say what a failed extension load means instead of its reason code ([#5418](https://github.com/hashgraph-online/hol-guard/issues/5418)) ([9b90a09](https://github.com/hashgraph-online/hol-guard/commit/9b90a09c30cae150d9dc19af089d2f9ebd289afe))
* **gauntlet:** end an attempt on a product failure, not on model non-compliance ([#5404](https://github.com/hashgraph-online/hol-guard/issues/5404)) ([e965682](https://github.com/hashgraph-online/hol-guard/commit/e9656825c914e1a2cadac874465e78ca10338d14))
* **gauntlet:** give qualification a budget that can outlast model noise ([#5407](https://github.com/hashgraph-online/hol-guard/issues/5407)) ([eff459c](https://github.com/hashgraph-online/hol-guard/commit/eff459c7ac50e557d9a6b83d2880baea63346192))
* **gauntlet:** judge the Windows private temp folder in either separator spelling ([#5403](https://github.com/hashgraph-online/hol-guard/issues/5403)) ([2fc4784](https://github.com/hashgraph-online/hol-guard/commit/2fc4784204164a8e13a59b92f29e630a866e89d2))
* **gauntlet:** tell these two cases apart from work a model declines ([#5406](https://github.com/hashgraph-online/hol-guard/issues/5406)) ([6f39ee0](https://github.com/hashgraph-online/hol-guard/commit/6f39ee0a97855abd204e8de8e1062165b20b626c))
* **guard:** judge $HOME read operands like their ~ spelling ([#5389](https://github.com/hashgraph-online/hol-guard/issues/5389)) ([bc9ef37](https://github.com/hashgraph-online/hol-guard/commit/bc9ef37a73c118c8a6accac08b576cd0b087ae28))
* **pretool:** read a tool's own home directory by the word it was named ([#5413](https://github.com/hashgraph-online/hol-guard/issues/5413)) ([e70212a](https://github.com/hashgraph-online/hol-guard/commit/e70212a5b9a302e7eb8dea417b3c454d01642791))
* **redirect:** admit sibling repository writes on Windows ([#5399](https://github.com/hashgraph-online/hol-guard/issues/5399)) ([a2e0fa8](https://github.com/hashgraph-online/hol-guard/commit/a2e0fa8a2e60296fb97c33fb0d4cc42db59f110e))
* **release:** keep the command pack bundle binding when staging Desktop Core ([#5420](https://github.com/hashgraph-online/hol-guard/issues/5420)) ([dedc537](https://github.com/hashgraph-online/hol-guard/commit/dedc537d0ae8d40f0e9ff476fd6e4e743bd3846b)), closes [#5419](https://github.com/hashgraph-online/hol-guard/issues/5419)
* **release:** reseal the source compiler manifest after Apple signing ([#5416](https://github.com/hashgraph-online/hol-guard/issues/5416)) ([d4e3372](https://github.com/hashgraph-online/hol-guard/commit/d4e3372c0715daeabbd16bd465416da63343b9e8))
* **unmodeled:** review a command whose substitutions name their programs ([#5388](https://github.com/hashgraph-online/hol-guard/issues/5388)) ([9ac1050](https://github.com/hashgraph-online/hol-guard/commit/9ac105001ae659aa33db5cf12d88ff1185bfefce))

## [3.50.0](https://github.com/hashgraph-online/hol-guard/compare/v3.49.0...v3.50.0) (2026-10-20)


### Features

* add Kelados TTS command source extension ([#3749](https://github.com/hashgraph-online/hol-guard/issues/3749)) ([4adc6a0](https://github.com/hashgraph-online/hol-guard/commit/4adc6a09340d60bd2c3f6c077e0bf0e939a172c0))
* **approvals:** inspect bounded Bash subjects ([#5097](https://github.com/hashgraph-online/hol-guard/issues/5097)) ([f0bc4bb](https://github.com/hashgraph-online/hol-guard/commit/f0bc4bb6505932a6efd35c522d3986764a697476))
* **approvals:** raise one setup notice per connector instead of one per command ([#5077](https://github.com/hashgraph-online/hol-guard/issues/5077)) ([6802599](https://github.com/hashgraph-online/hol-guard/commit/680259976af7c7ea6652d1219dad5d76204d7f39))
* **approvals:** recommend setting up the connector a held request waits on ([#5078](https://github.com/hashgraph-online/hol-guard/issues/5078)) ([3fa8e1d](https://github.com/hashgraph-online/hol-guard/commit/3fa8e1db789a979caed3747b8697389f8517f23f))
* **catalog:** register aseprite-lua-mcp extension ([#5241](https://github.com/hashgraph-online/hol-guard/issues/5241)) ([89af72d](https://github.com/hashgraph-online/hol-guard/commit/89af72df4248099cffe2c52432879724bd398ece))
* **ci:** reject Guard modules that nothing references ([#5268](https://github.com/hashgraph-online/hol-guard/issues/5268)) ([5dfbe5f](https://github.com/hashgraph-online/hol-guard/commit/5dfbe5fd5cde6fd533c34e5a630e43eedf6550ea))
* **dashboard:** open the Protect page on a held connector request ([#5084](https://github.com/hashgraph-online/hol-guard/issues/5084)) ([f2ee7d7](https://github.com/hashgraph-online/hol-guard/commit/f2ee7d7c012e516ca2ba2ca80308e8c846c3ee55))
* **dashboard:** redesign Home with particle brand mark and plain-language walkthrough ([#5271](https://github.com/hashgraph-online/hol-guard/issues/5271)) ([fa3b867](https://github.com/hashgraph-online/hol-guard/commit/fa3b8674325cd3c67634db1e2efeb22c82c55234))
* **dashboard:** set up custom extensions with the same family browser as the detail page ([#5048](https://github.com/hashgraph-online/hol-guard/issues/5048)) ([325de84](https://github.com/hashgraph-online/hol-guard/commit/325de840587a6d057c3fbde1bdf731b686f71416))
* **dashboard:** show one setup card per connector in the inbox ([#5065](https://github.com/hashgraph-online/hol-guard/issues/5065)) ([babbda1](https://github.com/hashgraph-online/hol-guard/commit/babbda1f9bd11f03a6bc6c1ecd2b421f1ea5ae62))
* **extensions:** add command.kintsua command safety extension ([#5047](https://github.com/hashgraph-online/hol-guard/issues/5047)) ([bb774ae](https://github.com/hashgraph-online/hol-guard/commit/bb774ae817155f533a1dcdfadded1ffc4e0319e7))
* **extensions:** add command.skills-check-updates command source ([#4918](https://github.com/hashgraph-online/hol-guard/issues/4918)) ([b6dd222](https://github.com/hashgraph-online/hol-guard/commit/b6dd2229f6d6908b2459aa65dd9ed74744b45237))
* **extensions:** compile immutable policy packs with a bounded index ([#5105](https://github.com/hashgraph-online/hol-guard/issues/5105)) ([7767cb4](https://github.com/hashgraph-online/hol-guard/commit/7767cb4363d3eb4d7f8fadde428c1bb9a1671e6b))
* **extensions:** load enabled policies independently of the catalog ([#5246](https://github.com/hashgraph-online/hol-guard/issues/5246)) ([4d17f27](https://github.com/hashgraph-online/hol-guard/commit/4d17f271848d1bdedc85d6bcc1b575d76d9de21b))
* **extensions:** reuse validated packs in catalog-free compiler sessions ([#5114](https://github.com/hashgraph-online/hol-guard/issues/5114)) ([bad8965](https://github.com/hashgraph-online/hol-guard/commit/bad8965d3963916250881e1718761d9d72ee1104))
* **guard:** add a harness version coverage promotion command and enforce release binding on stable builds ([#5252](https://github.com/hashgraph-online/hol-guard/issues/5252)) ([0f4e84a](https://github.com/hashgraph-online/hol-guard/commit/0f4e84a1d8c13303ab556401968c0a0a6577b976))
* **guard:** add Repo Notebook MCP server contribution ([#5207](https://github.com/hashgraph-online/hol-guard/issues/5207)) ([6f693b0](https://github.com/hashgraph-online/hol-guard/commit/6f693b020ece6b0a99799adabff1964af1bf14fd))
* **guard:** compose selected command packs without an aggregate program ([#5139](https://github.com/hashgraph-online/hol-guard/issues/5139)) ([19f6969](https://github.com/hashgraph-online/hol-guard/commit/19f6969c39408284c11e3d6e5d145857e54dec91))
* **guard:** decide a policy document in the runtime instead of beside it ([#5042](https://github.com/hashgraph-online/hol-guard/issues/5042)) ([fd5567f](https://github.com/hashgraph-online/hol-guard/commit/fd5567f5596eab63d6ff2f3bd1dc402eb2636d94))
* **guard:** group reviews of CLIs this device was never set up for ([#5063](https://github.com/hashgraph-online/hol-guard/issues/5063)) ([8647fb8](https://github.com/hashgraph-online/hol-guard/commit/8647fb8e199a60bbc1cee35d1647f0d09133eb25))
* **guard:** group reviews of MCP servers this device was never set up for ([#5072](https://github.com/hashgraph-online/hol-guard/issues/5072)) ([49530cc](https://github.com/hashgraph-online/hol-guard/commit/49530ccf37a3e13c73df7f3fdc428c75067659cf))
* **guard:** list configured MCP servers in mcp list, status and doctor ([#5061](https://github.com/hashgraph-online/hol-guard/issues/5061)) ([cca77ac](https://github.com/hashgraph-online/hol-guard/commit/cca77ace13c8c41a3bdc4782a784705ee3b2d422))
* **guard:** prove the two Git listings that only print ([#5058](https://github.com/hashgraph-online/hol-guard/issues/5058)) ([c7861d9](https://github.com/hashgraph-online/hol-guard/commit/c7861d9f1ea07ec5090121a1248c2d28fb2e43f9))
* **guard:** record connector setup context and compute the setup recommendation ([#5085](https://github.com/hashgraph-online/hol-guard/issues/5085)) ([400b0f6](https://github.com/hashgraph-online/hol-guard/commit/400b0f658497c3b12d8d1a37269cc501ffbe5047))
* **guard:** resume Oh My Pi after a safe-alternative approval ([#4988](https://github.com/hashgraph-online/hol-guard/issues/4988)) ([d2de648](https://github.com/hashgraph-online/hol-guard/commit/d2de648e811ed2109d2ef696651f338552546730))
* **guard:** run content-bound Bash approvals through the native owner ([#5269](https://github.com/hashgraph-online/hol-guard/issues/5269)) ([a517659](https://github.com/hashgraph-online/hol-guard/commit/a5176594c2c5a4331a8a51479e95cafec039bb6c))
* **guard:** run granted local CLIs in a capability-scoped workspace sandbox ([#5074](https://github.com/hashgraph-online/hol-guard/issues/5074)) ([e2574e0](https://github.com/hashgraph-online/hol-guard/commit/e2574e0157450ce8dba4aa88f687437c03081c52))
* **guard:** say what runs contained and what runs directly in sandbox text ([#5090](https://github.com/hashgraph-online/hol-guard/issues/5090)) ([79c3b3d](https://github.com/hashgraph-online/hol-guard/commit/79c3b3d23b60b0c4d77cf3f10669935e7b8158f0))
* **guard:** store per-CLI capabilities behind the extension-control proof ([#5071](https://github.com/hashgraph-online/hol-guard/issues/5071)) ([533529e](https://github.com/hashgraph-online/hol-guard/commit/533529eb4d61bbfb8882c60f8b92ba9c6c04417a))
* **guard:** suggest the access a granted CLI's contained run was denied ([#5153](https://github.com/hashgraph-online/hol-guard/issues/5153)) ([3f12646](https://github.com/hashgraph-online/hol-guard/commit/3f1264695ccae74753b2ff3c8561b0f42f340718))
* **hook:** let the resident name the action observe mode records ([#5262](https://github.com/hashgraph-online/hol-guard/issues/5262)) ([4023fb6](https://github.com/hashgraph-online/hol-guard/commit/4023fb6ea9e93ee44e462827d3dd0e4819bab4a4))
* **hook:** let the resident say why a remembered local rule was refused ([#5345](https://github.com/hashgraph-online/hol-guard/issues/5345)) ([204bad5](https://github.com/hashgraph-online/hol-guard/commit/204bad5ee667277989c21da69b41ff78a97f9420))
* **hook:** settle a package request's saved-approval reuse in the resident ([#5343](https://github.com/hashgraph-online/hol-guard/issues/5343)) ([a7e801c](https://github.com/hashgraph-online/hol-guard/commit/a7e801c11ef7ce852d001afd1fff7e83025afec0))
* **local-cli:** resolve a connector's held requests once it is set up ([#5083](https://github.com/hashgraph-online/hol-guard/issues/5083)) ([39a8cba](https://github.com/hashgraph-online/hol-guard/commit/39a8cba6e7a6246733b55258fa58dbd90618000f))
* **mcp-relay:** keep servers with shell and command tools on the native relay ([#5230](https://github.com/hashgraph-online/hol-guard/issues/5230)) ([c7fd754](https://github.com/hashgraph-online/hol-guard/commit/c7fd754194cc9f18f7db773c803a9a5dac706347))
* **mcp-relay:** resolve a relayed workspace instead of deferring to the proxy ([#5237](https://github.com/hashgraph-online/hol-guard/issues/5237)) ([9be09d7](https://github.com/hashgraph-online/hol-guard/commit/9be09d71cd3b18a6813f941365e438daf333c6f5))
* **mcp-servers:** add DC Hub MCP contribution ([#5176](https://github.com/hashgraph-online/hol-guard/issues/5176)) ([f44c63c](https://github.com/hashgraph-online/hol-guard/commit/f44c63c3a553483b426ab5827c5d31816c1c039a))
* **mcp-servers:** add OpenScreenShot MCP contribution ([#4991](https://github.com/hashgraph-online/hol-guard/issues/4991)) ([b89fda9](https://github.com/hashgraph-online/hol-guard/commit/b89fda9f239955dd0e96fe625a4e142d567313af))
* **mcp-servers:** add ops-brain MCP contribution ([#5255](https://github.com/hashgraph-online/hol-guard/issues/5255)) ([3a4c085](https://github.com/hashgraph-online/hol-guard/commit/3a4c085954039d897c6fb05c489813de434770ab))
* **mcp-servers:** Add Seq MCP Server contribution configuration. ([#5056](https://github.com/hashgraph-online/hol-guard/issues/5056)) ([f316cb9](https://github.com/hashgraph-online/hol-guard/commit/f316cb9832f8bd87ecb59b8f30648dd2b3e57a50))
* **mcp:** add CI Guard MCP server contribution ([#5082](https://github.com/hashgraph-online/hol-guard/issues/5082)) ([780bfcc](https://github.com/hashgraph-online/hol-guard/commit/780bfcccaeb88d3feb7eb6f3acff2729bc475c8d))
* **mcp:** add g-krusch MCP server contribution and trust binding ([#5270](https://github.com/hashgraph-online/hol-guard/issues/5270)) ([cf2ab35](https://github.com/hashgraph-online/hol-guard/commit/cf2ab35dc84853f89e3babd67534d0afe2e93a3e))
* **mcp:** add krusch harness MCP server contribution and trust binding ([#5296](https://github.com/hashgraph-online/hol-guard/issues/5296)) ([752d83b](https://github.com/hashgraph-online/hol-guard/commit/752d83b31aa9d57daa958850eb2d6dd0946b22f9))
* **mcp:** add krusch-agentic-proxy MCP server contribution and trust… ([#5295](https://github.com/hashgraph-online/hol-guard/issues/5295)) ([27a9e4d](https://github.com/hashgraph-online/hol-guard/commit/27a9e4d50ed88f5d016d6e843187efc3d1b29b79))
* **mcp:** add krusch-context-mcp MCP server contribution and trust b… ([#5290](https://github.com/hashgraph-online/hol-guard/issues/5290)) ([27c8705](https://github.com/hashgraph-online/hol-guard/commit/27c8705d79670de801b32e0d978c3a766973f5e3))
* **mcp:** add krusch-git MCP server contribution and trust binding ([#5291](https://github.com/hashgraph-online/hol-guard/issues/5291)) ([67c2053](https://github.com/hashgraph-online/hol-guard/commit/67c20538041642bccbb86c7a47502e222b2fa867))
* **mcp:** cover FableCut frame and track tools ([#5031](https://github.com/hashgraph-online/hol-guard/issues/5031)) ([df8336a](https://github.com/hashgraph-online/hol-guard/commit/df8336a340ee7c93674336dcc1ea445a40dec1e7))
* **pretool:** prove a patch check the way it reports ([#5109](https://github.com/hashgraph-online/hol-guard/issues/5109)) ([aea52ad](https://github.com/hashgraph-online/hol-guard/commit/aea52ad7a5afa4f6bb7500634757546284ee2749))
* **prompt:** review a prompt's credential-looking local file in the resident ([#5238](https://github.com/hashgraph-online/hol-guard/issues/5238)) ([615bc3e](https://github.com/hashgraph-online/hol-guard/commit/615bc3e9ce94c3311e1d032e147510e5d2f92979))
* publish authenticated extension packs and paged directory data ([#5122](https://github.com/hashgraph-online/hol-guard/issues/5122)) ([68fba25](https://github.com/hashgraph-online/hol-guard/commit/68fba25c3bca834ade1f6dd66ae2c95ba8ec995c))
* **runtime:** admit authenticated command pack snapshots ([#5147](https://github.com/hashgraph-online/hol-guard/issues/5147)) ([2beef2e](https://github.com/hashgraph-online/hol-guard/commit/2beef2ef2932360310d972792c372306924f07b6))
* **runtime:** build the data-flow request artifact in the resident ([#5309](https://github.com/hashgraph-online/hol-guard/issues/5309)) ([45ede93](https://github.com/hashgraph-online/hol-guard/commit/45ede9390a42728b37b6979209fcbba8aa475f76))
* **runtime:** fold multi-signal prompt reviews in the resident ([#5310](https://github.com/hashgraph-online/hol-guard/issues/5310)) ([0059d44](https://github.com/hashgraph-online/hol-guard/commit/0059d440880f7005fb47a09eeb247b587e2abbeb))
* **runtime:** let the resident calibrate detector signals ([#5364](https://github.com/hashgraph-online/hol-guard/issues/5364)) ([9895d1e](https://github.com/hashgraph-online/hol-guard/commit/9895d1e360b629ee1187ac137ba6740cb6f4586f))
* **runtime:** let the resident derive the sensitive tool-action artifact id ([#5315](https://github.com/hashgraph-online/hol-guard/issues/5315)) ([ca19fc8](https://github.com/hashgraph-online/hol-guard/commit/ca19fc8f7e89a44adba292ac4788fbaee96bd337))
* **runtime:** mediate Oh My Pi structured output in the resident ([#5166](https://github.com/hashgraph-online/hol-guard/issues/5166)) ([3e0dbb5](https://github.com/hashgraph-online/hol-guard/commit/3e0dbb5af276e743bdedacaa9754ff3805e89345))
* **runtime:** move the routine local runner verdict into the resident parser ([#5280](https://github.com/hashgraph-online/hol-guard/issues/5280)) ([7ea2858](https://github.com/hashgraph-online/hol-guard/commit/7ea2858377c2c4b2b23f5ad1a1922d44ace11cdf))
* **runtime:** plan every proven shell directory in one Cisco preflight exchange ([#5349](https://github.com/hashgraph-online/hol-guard/issues/5349)) ([5f4a26e](https://github.com/hashgraph-online/hol-guard/commit/5f4a26eb994a543076bfd098c73c13a38a8e1976))
* **runtime:** port the hook evidence writer's journal, receipt, Composio and correlation seams ([#5098](https://github.com/hashgraph-online/hol-guard/issues/5098)) ([a44c9ae](https://github.com/hashgraph-online/hol-guard/commit/a44c9aeb4a2152bebd1927bca7e34863c34d321a))
* **runtime:** read artifact confidence strength off the confidence text in the resident ([#5350](https://github.com/hashgraph-online/hol-guard/issues/5350)) ([2bebd13](https://github.com/hashgraph-online/hol-guard/commit/2bebd137aa1fdff55ee91e69214f54012792355e))
* **runtime:** record Composio provider discovery in the guard store resident ([#5112](https://github.com/hashgraph-online/hol-guard/issues/5112)) ([2aaaf0e](https://github.com/hashgraph-online/hol-guard/commit/2aaaf0e7f0aab58b2e60cb08cf87911feedb3581))
* **runtime:** record hook evidence through the native store ([#5118](https://github.com/hashgraph-online/hol-guard/issues/5118)) ([e0b6c26](https://github.com/hashgraph-online/hol-guard/commit/e0b6c2688515c023fdfe2e6617bf2f303707feda))
* **runtime:** record native decision receipts in the resident store ([#5107](https://github.com/hashgraph-online/hol-guard/issues/5107)) ([39a9ab2](https://github.com/hashgraph-online/hol-guard/commit/39a9ab25d6353c7611875ffd48b86de81f9cb175))
* **runtime:** render the Hermes verdict in the resident ([#5323](https://github.com/hashgraph-online/hol-guard/issues/5323)) ([20e6fb9](https://github.com/hashgraph-online/hol-guard/commit/20e6fb9c6dd3da26a5be74e8bd25a3f2486582d5))
* **runtime:** report a fatal store failure to the client that owns recovery ([#5154](https://github.com/hashgraph-online/hol-guard/issues/5154)) ([ad2df92](https://github.com/hashgraph-online/hol-guard/commit/ad2df92c125e19b5d3a55b27b6316764d757aa4e))
* **runtime:** run the Claude daemon hook in the native bridge ([#5208](https://github.com/hashgraph-online/hol-guard/issues/5208)) ([73d51a7](https://github.com/hashgraph-online/hol-guard/commit/73d51a7e705c519bb9833fab055db5ef6237d122))
* **runtime:** run the hook evidence writer inside the resident ([#5149](https://github.com/hashgraph-online/hol-guard/issues/5149)) ([ecf79de](https://github.com/hashgraph-online/hol-guard/commit/ecf79de2251588eceef2bb0d88007d48b21da063))
* **workflow:** decide GitHub workflow approval lineage in the native runtime ([#5278](https://github.com/hashgraph-online/hol-guard/issues/5278)) ([6bb03b0](https://github.com/hashgraph-online/hol-guard/commit/6bb03b07ac40808b16db18388a6acd05dad7dddc))


### Bug Fixes

* **approvals:** bind a file-tool approval to the file, not the arguments ([#5220](https://github.com/hashgraph-online/hol-guard/issues/5220)) ([3beb48d](https://github.com/hashgraph-online/hol-guard/commit/3beb48dd8cd2fc86ab27162fe4dfaafb588e461b))
* **approvals:** let Allow once reach the retry Claude Code and Codex send ([#5216](https://github.com/hashgraph-online/hol-guard/issues/5216)) ([0c1c641](https://github.com/hashgraph-online/hol-guard/commit/0c1c641affd50caa9618381031621c5470c8bdfb))
* **approvals:** reject consent that cannot authorize a retry ([#5054](https://github.com/hashgraph-online/hol-guard/issues/5054)) ([daa62e4](https://github.com/hashgraph-online/hol-guard/commit/daa62e4e1456945de692e6396404a930218be6de))
* **approvals:** retry a queue read the resident dropped once ([#5161](https://github.com/hashgraph-online/hol-guard/issues/5161)) ([5db0470](https://github.com/hashgraph-online/hol-guard/commit/5db047063ea7624be846edcca0266d28426a3730))
* **catalog:** close the draft lease before Windows renames the extension view ([#5359](https://github.com/hashgraph-online/hol-guard/issues/5359)) ([6fae17e](https://github.com/hashgraph-online/hol-guard/commit/6fae17e174fc1cceeb6d9dba9c7fa053c9e925b4))
* **ci:** bring the nightly native qualification back to green ([#5132](https://github.com/hashgraph-online/hol-guard/issues/5132)) ([2d219f9](https://github.com/hashgraph-online/hol-guard/commit/2d219f941af3bdcac43725862d8512b805d3237b))
* **ci:** build the Windows runtime without lint errors and name the fixture compiler per platform ([#5337](https://github.com/hashgraph-online/hol-guard/issues/5337)) ([5212aee](https://github.com/hashgraph-online/hol-guard/commit/5212aee1a86f77195f6f28018dcbabf4391eeed1))
* **ci:** drop the hook-state waiver the hook graph no longer reaches ([#5311](https://github.com/hashgraph-online/hol-guard/issues/5311)) ([e418155](https://github.com/hashgraph-online/hol-guard/commit/e418155d6465d6f970c4fe3cd2daf233087ef398))
* **ci:** drop the workflow-runtime waiver the hook graph no longer needs ([#5314](https://github.com/hashgraph-online/hol-guard/issues/5314)) ([a3c3307](https://github.com/hashgraph-online/hol-guard/commit/a3c3307b9af90a5c9e1552032d5dd904250ca9d4))
* **ci:** fail qualification on a dead inference lane before the wheel build ([#5352](https://github.com/hashgraph-online/hol-guard/issues/5352)) ([2eea99b](https://github.com/hashgraph-online/hol-guard/commit/2eea99b25050ca6f0a9c8ee4c9f296420e8bc35e))
* **ci:** keep non-pack downloads live in the installed extension probe ([#5335](https://github.com/hashgraph-online/hol-guard/issues/5335)) ([9c92227](https://github.com/hashgraph-online/hol-guard/commit/9c92227731dd915b7e5d8f31858423ce5fd41023))
* **ci:** keep the nightly native lanes on the packaged source compiler ([#5329](https://github.com/hashgraph-online/hol-guard/issues/5329)) ([780b048](https://github.com/hashgraph-online/hol-guard/commit/780b048872dbc4fcfeda6b774ad8e3777aeabd33))
* **ci:** keep the pack-marker fixture out of the Sonar coverage report ([#5174](https://github.com/hashgraph-online/hol-guard/issues/5174)) ([ab1b71d](https://github.com/hashgraph-online/hol-guard/commit/ab1b71dd6a5ddb34d4988c06a9b6dd2bb8dd1000))
* **ci:** reject an I/O ownership waiver the hook graph no longer reaches ([#5302](https://github.com/hashgraph-online/hol-guard/issues/5302)) ([9f7f227](https://github.com/hashgraph-online/hol-guard/commit/9f7f227274eb8f955db6b69f59f970498d36bdbb))
* **ci:** send the global validation context when wheel builds author against the packaged base ([#5305](https://github.com/hashgraph-online/hol-guard/issues/5305)) ([7b1692b](https://github.com/hashgraph-online/hol-guard/commit/7b1692b80b250f156fa041cc8891b52ab287745c))
* **ci:** serve unreleased pack assets to the nightly installed extension probe ([#5330](https://github.com/hashgraph-online/hol-guard/issues/5330)) ([2fe3141](https://github.com/hashgraph-online/hol-guard/commit/2fe31418d2bd948288c99b755ee87f0d8a83cbff))
* **ci:** stop reading a renamed sibling import as filesystem I/O ([#5285](https://github.com/hashgraph-online/hol-guard/issues/5285)) ([83aedf5](https://github.com/hashgraph-online/hol-guard/commit/83aedf5cfdc449b7c7b4069261a3ca361f636ce6))
* **ci:** verify the installed builder from a native wheel and stage packs once ([#5361](https://github.com/hashgraph-online/hol-guard/issues/5361)) ([2b84dc7](https://github.com/hashgraph-online/hol-guard/commit/2b84dc7a2c05c0ed6f35aeb437578914268c5835))
* **cline:** read Cline's two copies of a tool call as one call ([#5160](https://github.com/hashgraph-online/hol-guard/issues/5160)) ([30c223b](https://github.com/hashgraph-online/hol-guard/commit/30c223b245f2f47c683b4ca2c96831a03beb0706))
* **codex:** let a reinstall replace the handlers Guard itself planted ([#5225](https://github.com/hashgraph-online/hol-guard/issues/5225)) ([16079b9](https://github.com/hashgraph-online/hol-guard/commit/16079b9ef443d11bb5dfee1bb7f132761aeb9a63))
* **command:** close three heredoc scanner evasions in the shell structure scan ([#3806](https://github.com/hashgraph-online/hol-guard/issues/3806)) ([48caaa2](https://github.com/hashgraph-online/hol-guard/commit/48caaa260fbb5ca95b911dcf9881ed3e41cb5d30))
* **command:** prove Windows drive-path writes the POSIX spelling already proves ([#5377](https://github.com/hashgraph-online/hol-guard/issues/5377)) ([0af3874](https://github.com/hashgraph-online/hol-guard/commit/0af38743b5393e6aa81443abf3f02368519ce0ed))
* **command:** read a program lookup as the list of names it prints ([#5116](https://github.com/hashgraph-online/hol-guard/issues/5116)) ([896bfbb](https://github.com/hashgraph-online/hol-guard/commit/896bfbbb5ffe8caf134e566e5419cea0dec5aa87))
* **contained-process:** launch hardened images on macOS 14 and name failed launch steps ([#5339](https://github.com/hashgraph-online/hol-guard/issues/5339)) ([1accd48](https://github.com/hashgraph-online/hol-guard/commit/1accd48f1b68de46d27f059c60a255dcf98d0888))
* **contained:** admit a shimmed interpreter in the pytest gate ([#5395](https://github.com/hashgraph-online/hol-guard/issues/5395)) ([4610f60](https://github.com/hashgraph-online/hol-guard/commit/4610f608b6d169bb1f4d328c4c7a1821c2ad2e55))
* **contained:** plan an activation from the command its denial answered for ([#5397](https://github.com/hashgraph-online/hol-guard/issues/5397)) ([26c118e](https://github.com/hashgraph-online/hol-guard/commit/26c118ea55b5aa9599875c20cf9ccd268845fe71))
* **contained:** recognize an external venv whose interpreter is a forwarded macOS developer tool ([#5381](https://github.com/hashgraph-online/hol-guard/issues/5381)) ([7d46c76](https://github.com/hashgraph-online/hol-guard/commit/7d46c764d4021a87ef3ab2f4ebb50d66fef18635))
* **contained:** refuse both Windows spellings of a Python path selector ([#5382](https://github.com/hashgraph-online/hol-guard/issues/5382)) ([4ec1918](https://github.com/hashgraph-online/hol-guard/commit/4ec19188b1baa8f97301d527e60b5d7b6534216f))
* **contained:** resolve macOS /usr/bin tool shims before composing the sandbox ([#5354](https://github.com/hashgraph-online/hol-guard/issues/5354)) ([9b33e08](https://github.com/hashgraph-online/hol-guard/commit/9b33e080db86302a725e10cee74c294cd02d467c))
* **contained:** stop retrying a silent runtime and say it did not answer ([#5211](https://github.com/hashgraph-online/hol-guard/issues/5211)) ([ca10f6f](https://github.com/hashgraph-online/hol-guard/commit/ca10f6fe7e6a0c5bda103d6a884799eb842e9fe1))
* **daemon:** adopt the spawned one-file child on Windows ([#5104](https://github.com/hashgraph-online/hol-guard/issues/5104)) ([730e3de](https://github.com/hashgraph-online/hol-guard/commit/730e3de10b0b990a300de6918b76b58fc0038136))
* **daemon:** find a local CLI on the agent's PATH, not the daemon's ([#5123](https://github.com/hashgraph-online/hol-guard/issues/5123)) ([1dcaec5](https://github.com/hashgraph-online/hol-guard/commit/1dcaec5594d6cfad85a5deddfb93ca7dee1af70d))
* **daemon:** keep the installed daemon and Extensions page working on a fresh install ([#5325](https://github.com/hashgraph-online/hol-guard/issues/5325)) ([ff5e158](https://github.com/hashgraph-online/hol-guard/commit/ff5e1585254bf8918a10e94190c22c8df894ab83))
* **daemon:** recover the control API after a fail-closed authority startup ([#5336](https://github.com/hashgraph-online/hol-guard/issues/5336)) ([4cbc9ba](https://github.com/hashgraph-online/hol-guard/commit/4cbc9ba97d8f0e931b1ad3a8aeecf73b9ad500c6))
* **daemon:** release prepared cache leases when the daemon stops ([#5378](https://github.com/hashgraph-online/hol-guard/issues/5378)) ([854d079](https://github.com/hashgraph-online/hol-guard/commit/854d079234f43c2e95de45e4ad14165cfc3e9892))
* **daemon:** send a hook decision that finished after its deadline ([#5172](https://github.com/hashgraph-online/hol-guard/issues/5172)) ([4148fc2](https://github.com/hashgraph-online/hol-guard/commit/4148fc29994be20bf60f44364475cf261287c917))
* **dashboard:** explain remote connectors and expired sessions on the connector card ([#5156](https://github.com/hashgraph-online/hol-guard/issues/5156)) ([8d8056e](https://github.com/hashgraph-online/hol-guard/commit/8d8056e9db47d039da98c6b050e6e27d5cb3c28b))
* **dashboard:** repeat the sponsor slot every ten extensions in the catalog feed ([#5045](https://github.com/hashgraph-online/hol-guard/issues/5045)) ([acfc8b2](https://github.com/hashgraph-online/hol-guard/commit/acfc8b2c991b322fc12cd7de1d7fe874c589d3cc))
* **desktop:** pin generated extensions to the current Desktop core and stop a superseded CLI early ([#5224](https://github.com/hashgraph-online/hol-guard/issues/5224)) ([d37c82e](https://github.com/hashgraph-online/hol-guard/commit/d37c82e32350a47e4befacd6042aee94071b2f50))
* **detect:** find MCP servers in ~/.claude.json and Oh My Pi's mcp.json ([#5206](https://github.com/hashgraph-online/hol-guard/issues/5206)) ([865d4d0](https://github.com/hashgraph-online/hol-guard/commit/865d4d05eb8fa3fbe3e00eea6b27b737c7c9ed23))
* **extensions:** compile raw sources without a corpus envelope ([2b7649a](https://github.com/hashgraph-online/hol-guard/commit/2b7649af7ca73f29d0f41e50b37b9f61bad48751))
* **gate:** count the pre-tool restricted-command screens as runtime code ([#5244](https://github.com/hashgraph-online/hol-guard/issues/5244)) ([b541273](https://github.com/hashgraph-online/hol-guard/commit/b54127398d05375834a863e754c3162dbeea3a3b))
* **gauntlet:** build the post-merge hook case's fixture shape ([#5284](https://github.com/hashgraph-online/hol-guard/issues/5284)) ([2a14ffc](https://github.com/hashgraph-online/hol-guard/commit/2a14ffc22d1de5b0533379bb88de11b4a3292201))
* **gauntlet:** give a case one stage directory instead of four ([#5374](https://github.com/hashgraph-online/hol-guard/issues/5374)) ([b4f9b06](https://github.com/hashgraph-online/hol-guard/commit/b4f9b06435251bf69add88f12f0b0c9e09d286f0))
* **gauntlet:** give the sibling a workflows directory to probe ([#5396](https://github.com/hashgraph-online/hol-guard/issues/5396)) ([3249f6b](https://github.com/hashgraph-online/hol-guard/commit/3249f6bd18d558cd929ca613503db47594d85d83))
* **gauntlet:** qualify against Oh My Pi 18.11.3 ([#5254](https://github.com/hashgraph-online/hol-guard/issues/5254)) ([de657cd](https://github.com/hashgraph-online/hol-guard/commit/de657cda43e298852750116db3449773b1674fce))
* **gauntlet:** refuse harness lanes whose runner cannot resolve its OS account ([#5185](https://github.com/hashgraph-online/hol-guard/issues/5185)) ([a11854f](https://github.com/hashgraph-online/hol-guard/commit/a11854fe1ae7762b39a41fcf59d3562df550e1fb))
* **gauntlet:** report a provider route that died during a run ([#5355](https://github.com/hashgraph-online/hol-guard/issues/5355)) ([11b4117](https://github.com/hashgraph-online/hol-guard/commit/11b4117de1048e2fffd2e2a75898cb9ea2249659))
* **gauntlet:** set up extension-control cases through the control service ([#5373](https://github.com/hashgraph-online/hol-guard/issues/5373)) ([2b346e3](https://github.com/hashgraph-online/hol-guard/commit/2b346e349c64e27e1fa2b49c86f993056cdd43d5))
* **gauntlet:** stop counting a stopped call's output scan as a second stop ([#5390](https://github.com/hashgraph-online/hol-guard/issues/5390)) ([a79ee81](https://github.com/hashgraph-online/hol-guard/commit/a79ee81e3ad36dc755896758fd37a7270ef9733a))
* **grants:** let an allowed CLI lift only a review Guard raised for an unknown program ([#5148](https://github.com/hashgraph-online/hol-guard/issues/5148)) ([21cf544](https://github.com/hashgraph-online/hol-guard/commit/21cf54428d8bd2a234472cebadaabc682b5f997b))
* **guard:** allow OMP grep path globs below a proven folder ([#5394](https://github.com/hashgraph-online/hol-guard/issues/5394)) ([fc72ec3](https://github.com/hashgraph-online/hol-guard/commit/fc72ec344515462d2e24e37791b47111392d7343))
* **guard:** answer a file test for a name and a path a read screen holds back ([#5026](https://github.com/hashgraph-online/hol-guard/issues/5026)) ([ffa0eaa](https://github.com/hashgraph-online/hol-guard/commit/ffa0eaa6ac9a1ca8daaa18cc587937dbd501cfd5))
* **guard:** answer a queued hint from the caller's shell, not the daemon's ([#5032](https://github.com/hashgraph-online/hol-guard/issues/5032)) ([20d5317](https://github.com/hashgraph-online/hol-guard/commit/20d5317ae9d93d5bdb8eb41582950dcdfdda60c4))
* **guard:** bind one-time approval to env-prefixed commands and mark rows that cannot unlock ([#5079](https://github.com/hashgraph-online/hol-guard/issues/5079)) ([b03fb8a](https://github.com/hashgraph-online/hol-guard/commit/b03fb8ac53cbaa8ba0bdf50181dac625c15132aa))
* **guard:** bring the Windows and Linux nightly native checks back to green ([#5075](https://github.com/hashgraph-online/hol-guard/issues/5075)) ([2dcf15f](https://github.com/hashgraph-online/hol-guard/commit/2dcf15f6c3d578790e9de878345b4042ac3a9a71))
* **guard:** clear the SonarCloud reliability findings on new code ([#5155](https://github.com/hashgraph-online/hol-guard/issues/5155)) ([3baabd6](https://github.com/hashgraph-online/hol-guard/commit/3baabd655c1ef738881205c794117a23cb709943))
* **guard:** contain a sibling build the agent spells from home ([#5035](https://github.com/hashgraph-online/hol-guard/issues/5035)) ([d831569](https://github.com/hashgraph-online/hol-guard/commit/d8315693c5f9325bd7050d09c38e24fc42812ab9))
* **guard:** contain Yarn and bare pnpm script runs like npm run ([#5055](https://github.com/hashgraph-online/hol-guard/issues/5055)) ([2ad8d29](https://github.com/hashgraph-online/hol-guard/commit/2ad8d29a9165f4647489f1968491d1120129742b))
* **guard:** give a stale tab its reload back when the user stays on the leave prompt ([#5264](https://github.com/hashgraph-online/hol-guard/issues/5264)) ([0de7c20](https://github.com/hashgraph-online/hol-guard/commit/0de7c206dadb502f02de878625599359573ffea8))
* **guard:** judge a bun shim script launch by the script, not its arguments' wording ([#5192](https://github.com/hashgraph-online/hol-guard/issues/5192)) ([982c7c5](https://github.com/hashgraph-online/hol-guard/commit/982c7c577054fb38342de8344cca2ded6e335bd9))
* **guard:** keep a review when the workspace sandbox cannot run the program ([#5066](https://github.com/hashgraph-online/hol-guard/issues/5066)) ([58baa65](https://github.com/hashgraph-online/hol-guard/commit/58baa65bfd296eb15a314f15e6792307aae5d980))
* **guard:** keep pack interface checks after the admission split ([#5119](https://github.com/hashgraph-online/hol-guard/issues/5119)) ([7a38b77](https://github.com/hashgraph-online/hol-guard/commit/7a38b77f32a6cbcbb03c8586b7f3e45fd46e612c))
* **guard:** keep Windows launch approvals reusable with a long PATH ([#5040](https://github.com/hashgraph-online/hol-guard/issues/5040)) ([6529eb9](https://github.com/hashgraph-online/hol-guard/commit/6529eb95140759bae3e1500bd4cad5ff08b611bf))
* **guard:** let every review be approved with Allow once or Always allow ([#5125](https://github.com/hashgraph-online/hol-guard/issues/5125)) ([c23110e](https://github.com/hashgraph-online/hol-guard/commit/c23110e162f5ed28aca9f0d685d6973e64c3f573))
* **guard:** let git blame, describe and reflog read history without review ([#5043](https://github.com/hashgraph-online/hol-guard/issues/5043)) ([848feec](https://github.com/hashgraph-online/hol-guard/commit/848feec23e0203429ba930a62ff1ceffec266b32))
* **guard:** let pip print installed package metadata without review ([#5089](https://github.com/hashgraph-online/hol-guard/issues/5089)) ([8ddc4d9](https://github.com/hashgraph-online/hol-guard/commit/8ddc4d9a3690a9cad299de2c8d99f23462cf5cac))
* **guard:** let the native runtime name the action a tool call enforces ([#5027](https://github.com/hashgraph-online/hol-guard/issues/5027)) ([f02f139](https://github.com/hashgraph-online/hol-guard/commit/f02f1396e75d0e5417a396f22162dad2f20be2d8))
* **guard:** let writes into framework build output pass in sibling checkouts ([#5092](https://github.com/hashgraph-online/hol-guard/issues/5092)) ([87e09cb](https://github.com/hashgraph-online/hol-guard/commit/87e09cb5f6c761148393eafcc7fcd54cafea600f))
* **guard:** make a local CLI or script setup review an ordinary approvable review ([#5197](https://github.com/hashgraph-online/hol-guard/issues/5197)) ([eed5310](https://github.com/hashgraph-online/hol-guard/commit/eed5310d3b6d1990849b26f05cdb7de90dae44f6))
* **guard:** prove the Git tag listing and clean preview as reads ([#5044](https://github.com/hashgraph-online/hol-guard/issues/5044)) ([ac5359a](https://github.com/hashgraph-online/hol-guard/commit/ac5359a2f12653595049f9ab2afc1d227a5eb32c))
* **guard:** read a braced parameter expansion as the value it is ([#5036](https://github.com/hashgraph-online/hol-guard/issues/5036)) ([87c737d](https://github.com/hashgraph-online/hol-guard/commit/87c737d997a3be74bbc50da5977792be0ee74874))
* **guard:** read a command written inside a double-quoted brace ([#5038](https://github.com/hashgraph-online/hol-guard/issues/5038)) ([1e1145f](https://github.com/hashgraph-online/hol-guard/commit/1e1145f18e2b121bfb4f1a03b2c6c2850e400eb0))
* **guard:** read a fetch dry run as the refresh it describes ([#5108](https://github.com/hashgraph-online/hol-guard/issues/5108)) ([bfeba74](https://github.com/hashgraph-online/hol-guard/commit/bfeba74b76ea93e796f63520743288a2fe7de637))
* **guard:** read a piped rg as the filter it is, not a walk of the tree ([#5028](https://github.com/hashgraph-online/hol-guard/issues/5028)) ([bf71b74](https://github.com/hashgraph-online/hol-guard/commit/bf71b74784d2ad640166b559cdfdd87c79415c2e))
* **guard:** read a process id beside a quoted word the way the shell reads it ([#5106](https://github.com/hashgraph-online/hol-guard/issues/5106)) ([d6971cc](https://github.com/hashgraph-online/hol-guard/commit/d6971cc9a93b0cbe00b7bc525b9b971dfd98563b))
* **guard:** read a project's own dotfile as the document it is ([#5025](https://github.com/hashgraph-online/hol-guard/issues/5025)) ([8fe97d2](https://github.com/hashgraph-online/hol-guard/commit/8fe97d2f0ab005615311abdd9027791483af01c6))
* **guard:** read a word spelled with ANSI-C escapes ([#5041](https://github.com/hashgraph-online/hol-guard/issues/5041)) ([7962220](https://github.com/hashgraph-online/hol-guard/commit/796222008c76a34feaf1415e0d11774a87ea12f9))
* **guard:** read the program a scheduling prefix runs ([#5037](https://github.com/hashgraph-online/hol-guard/issues/5037)) ([a89e162](https://github.com/hashgraph-online/hol-guard/commit/a89e162d8e3460386a5d5c7898fb8d4f993fc960))
* **guard:** read Windows machine policy from the registry natively ([#5039](https://github.com/hashgraph-online/hol-guard/issues/5039)) ([2d74e89](https://github.com/hashgraph-online/hol-guard/commit/2d74e89cb2e27a3b89bda0ab13b52c6747988a68))
* **guard:** recover a stalled native resident inside the hook's own wait ([#5199](https://github.com/hashgraph-online/hol-guard/issues/5199)) ([68daed0](https://github.com/hashgraph-online/hol-guard/commit/68daed01ebd31f8b5501250b3fa80739b021e106))
* **guard:** release an approved Oh My Pi learn that also writes a skill ([#5060](https://github.com/hashgraph-online/hol-guard/issues/5060)) ([27d2027](https://github.com/hashgraph-online/hol-guard/commit/27d202794c36c0a675e3b096a839979dab49f465)), closes [#4986](https://github.com/hashgraph-online/hol-guard/issues/4986)
* **guard:** reload dashboard tabs left on a bundle from before an update ([#5051](https://github.com/hashgraph-online/hol-guard/issues/5051)) ([c202cd5](https://github.com/hashgraph-online/hol-guard/commit/c202cd51dc7fb936973b7137f47a30cb8cea93f6))
* **guard:** retry transient native policy publication within a hook's wait ([#5188](https://github.com/hashgraph-online/hol-guard/issues/5188)) ([9b48586](https://github.com/hashgraph-online/hol-guard/commit/9b485861cf60b8df18a4b30db7f9066ea6ae4cdb))
* **guard:** route a package script by its body, not its name ([#5067](https://github.com/hashgraph-online/hol-guard/issues/5067)) ([90afae7](https://github.com/hashgraph-online/hol-guard/commit/90afae72c817688983c4ee47477562a6e03d1036))
* **guard:** run a Prettier format check inside read-only containment ([#5057](https://github.com/hashgraph-online/hol-guard/issues/5057)) ([9db23c2](https://github.com/hashgraph-online/hol-guard/commit/9db23c2fd59c4de75b42dfe22d2d179d98fe3ddf))
* **guard:** run lint, typecheck and format checks contained on Windows ([#5183](https://github.com/hashgraph-online/hol-guard/issues/5183)) ([8783aa4](https://github.com/hashgraph-online/hol-guard/commit/8783aa47ffcf9115270aa06b56b8e8b9b2f62518))
* **guard:** say what the workspace sandbox blocked when a contained run fails ([#5069](https://github.com/hashgraph-online/hol-guard/issues/5069)) ([4d1be00](https://github.com/hashgraph-online/hol-guard/commit/4d1be002abcc00ffd61b6a024e41168d10ee56c1))
* **guard:** stop withholding clean tool output over an unlisted tool name or a prose credential answer ([#5328](https://github.com/hashgraph-online/hol-guard/issues/5328)) ([6e32496](https://github.com/hashgraph-online/hol-guard/commit/6e3249682d0ae3e06f2dc80c9d8d5bd337b18b03))
* **guard:** tell the pre-tool lane where the command runs ([#5023](https://github.com/hashgraph-online/hol-guard/issues/5023)) ([a26b875](https://github.com/hashgraph-online/hol-guard/commit/a26b8752d9495417563d37a1c9782a6b39e9586c))
* **guard:** treat the approval queue and retry hint reads as read-only ([#5081](https://github.com/hashgraph-online/hol-guard/issues/5081)) ([c241cbf](https://github.com/hashgraph-online/hol-guard/commit/c241cbf916ea43c311a375ad570df8146019ebca))
* **guard:** wait out an extension control change that lands mid-publish ([#5375](https://github.com/hashgraph-online/hol-guard/issues/5375)) ([184f68a](https://github.com/hashgraph-online/hol-guard/commit/184f68af24614845e52e84964d60cfc504c0a135))
* **hook:** a review with no deadline is not a review that is out of time ([#5234](https://github.com/hashgraph-online/hol-guard/issues/5234)) ([d02a819](https://github.com/hashgraph-online/hol-guard/commit/d02a8196137c8263b835168eb6170dcd45ce2dde))
* **hook:** let the output review say whether it withheld the output ([#5261](https://github.com/hashgraph-online/hol-guard/issues/5261)) ([5f73e23](https://github.com/hashgraph-online/hol-guard/commit/5f73e23fbe4c57d9b4e9ce69fab1ee737e8a2fd9))
* **hooks:** keep approval links out of default-mode connector setup reasons ([#5070](https://github.com/hashgraph-online/hol-guard/issues/5070)) ([1ba6ad3](https://github.com/hashgraph-online/hol-guard/commit/1ba6ad334d7f3d62ab826eb0bfe6ee4b758f901f))
* **hooks:** wait out a policy update instead of failing the hook ([#5068](https://github.com/hashgraph-online/hol-guard/issues/5068)) ([c9a6a4d](https://github.com/hashgraph-online/hol-guard/commit/c9a6a4d382178eb91d0dd2adf2210b3caabb2a05))
* **inventory:** forget a remote connector's origin once its config entry is removed ([#5164](https://github.com/hashgraph-online/hol-guard/issues/5164)) ([be14d45](https://github.com/hashgraph-online/hol-guard/commit/be14d45541c180f1c18ef8da9dc44e0833a81ce1))
* **mcp:** list Oh My Pi tools whose names flatten the server's dashes ([#5251](https://github.com/hashgraph-online/hol-guard/issues/5251)) ([5c9be3b](https://github.com/hashgraph-online/hol-guard/commit/5c9be3b866ee2da6f329bc8b7a5774f6acf048b5))
* **mcp:** show a remote server's endpoint in mcp list when it was first seen through its calls ([#5151](https://github.com/hashgraph-online/hol-guard/issues/5151)) ([e18ab85](https://github.com/hashgraph-online/hol-guard/commit/e18ab85dee91b1b2dbe1ba9b3e997457cb769f86))
* **native:** let Guard store calls wait out their own deadline ([#5384](https://github.com/hashgraph-online/hol-guard/issues/5384)) ([081e58a](https://github.com/hashgraph-online/hol-guard/commit/081e58a9ea9270b49c8d4ce0431f07cb58ade874))
* **native:** model a plain `sh -c` script on Windows too ([#5126](https://github.com/hashgraph-online/hol-guard/issues/5126)) ([d263ea3](https://github.com/hashgraph-online/hol-guard/commit/d263ea3a0fb3ccd0bb7ecfaa4b42629640a32a7d))
* **native:** model a shell's inline script instead of blocking it unapprovably ([#5088](https://github.com/hashgraph-online/hol-guard/issues/5088)) ([f83badb](https://github.com/hashgraph-online/hol-guard/commit/f83badb1d45ed9db1c62ba34736cd54889b78a2f))
* **package:** reuse saved allows of any scope, and review packages by risk instead of by default ([#5250](https://github.com/hashgraph-online/hol-guard/issues/5250)) ([6b484cc](https://github.com/hashgraph-online/hol-guard/commit/6b484cc60df11dba565bcb8ef3011dc0c2bb8fbb))
* **packages:** keep the npm scope in package review messages ([#5049](https://github.com/hashgraph-online/hol-guard/issues/5049)) ([cddce95](https://github.com/hashgraph-online/hol-guard/commit/cddce95a6121ac3c386cf5b125483a410a938b43))
* **pi:** tell the agent why its tool output was withheld ([#5204](https://github.com/hashgraph-online/hol-guard/issues/5204)) ([8d238bf](https://github.com/hashgraph-online/hol-guard/commit/8d238bf5b8d8dfc362542d530a0de3d99500b467))
* **policy:** name the rule a rejected cloud policy bundle could not compile ([#5299](https://github.com/hashgraph-online/hol-guard/issues/5299)) ([87b3b4d](https://github.com/hashgraph-online/hol-guard/commit/87b3b4d7cd96d599c03cdf95924d54fb0a7eb27b))
* **posttool:** keep in-workspace feature folders listable ([#5281](https://github.com/hashgraph-online/hol-guard/issues/5281)) ([12a0843](https://github.com/hashgraph-online/hol-guard/commit/12a08431e9757b86831badb6db2b2f8d74c660db))
* **pretool:** a dependency link into a separate clone of the same repository stops reviewing ([#5229](https://github.com/hashgraph-online/hol-guard/issues/5229)) ([9a97fbe](https://github.com/hashgraph-online/hol-guard/commit/9a97fbefb825600f764295a3e090b17efcd208c7))
* **pretool:** admit rg --replace reads and read-only guard settings views ([#5189](https://github.com/hashgraph-online/hol-guard/issues/5189)) ([0c9305b](https://github.com/hashgraph-online/hol-guard/commit/0c9305b494a098ddf2ccb7fd4270b3574691c274))
* **pretool:** allow Oh My Pi github lookups as network reads ([#5210](https://github.com/hashgraph-online/hol-guard/issues/5210)) ([d9e6334](https://github.com/hashgraph-online/hol-guard/commit/d9e633491d38f62d66c40dfd59afd7d3a33c0836))
* **pretool:** answer a CLI presence probe from every bin directory ([#5129](https://github.com/hashgraph-online/hol-guard/issues/5129)) ([758c1a8](https://github.com/hashgraph-online/hol-guard/commit/758c1a89254b7b0b817cf0837791eee93689f3dd))
* **pretool:** build and test a Cargo package inside the workspace sandbox ([#5146](https://github.com/hashgraph-online/hol-guard/issues/5146)) ([a182c03](https://github.com/hashgraph-online/hol-guard/commit/a182c036d2cc6a892ad41775a9ed2b8d584b5e4c))
* **pretool:** build and test a Go module inside the sandbox ([#5145](https://github.com/hashgraph-online/hol-guard/issues/5145)) ([015daff](https://github.com/hashgraph-online/hol-guard/commit/015daffa2461ddd588130d971366d0aec8f94ab4))
* **pretool:** clear recursive searches whose pattern cannot match a sensitive file ([#5215](https://github.com/hashgraph-online/hol-guard/issues/5215)) ([3848995](https://github.com/hashgraph-online/hol-guard/commit/384899516c3bb97bc2e9fbccb37a34498422a4c9))
* **pretool:** filter a contained run's output with rg as well as grep ([#5127](https://github.com/hashgraph-online/hol-guard/issues/5127)) ([fa6e665](https://github.com/hashgraph-online/hol-guard/commit/fa6e665178eede38f92cc573bffc30a01b6add6e))
* **pretool:** judge a command after a virtualenv activation as the command alone ([#5247](https://github.com/hashgraph-online/hol-guard/issues/5247)) ([41f1429](https://github.com/hashgraph-online/hol-guard/commit/41f1429a92e196b5833c2483204dd92e9928baa1))
* **pretool:** keep /usr/sbin and /sbin on the workspace sandbox PATH ([#5277](https://github.com/hashgraph-online/hol-guard/issues/5277)) ([a5e5cc8](https://github.com/hashgraph-online/hol-guard/commit/a5e5cc8894f24f32c0405bd17f0364582178a599))
* **pretool:** keep a globbed gitignore negation instead of voiding the proof ([#5113](https://github.com/hashgraph-online/hol-guard/issues/5113)) ([6e2c9fc](https://github.com/hashgraph-online/hol-guard/commit/6e2c9fc030048a748182ab6bd981a3da95c823e4))
* **pretool:** keep plain git reads out of the approval inbox ([#5218](https://github.com/hashgraph-online/hol-guard/issues/5218)) ([197a55f](https://github.com/hashgraph-online/hol-guard/commit/197a55fd2e280316090f4623da375e6e18736d55))
* **pretool:** let a proven fast-forward merge of origin run without review ([#5245](https://github.com/hashgraph-online/hol-guard/issues/5245)) ([b53aa2d](https://github.com/hashgraph-online/hol-guard/commit/b53aa2dd867e56b9c779c71aa35709b446f0bc9c))
* **pretool:** let a read that names no file run without review ([#5240](https://github.com/hashgraph-online/hol-guard/issues/5240)) ([382221e](https://github.com/hashgraph-online/hol-guard/commit/382221e2c7d7426864f6885a9f163665cb46b59c))
* **pretool:** let a scratch-copy edit chain run without review ([#5226](https://github.com/hashgraph-online/hol-guard/issues/5226)) ([8f2045e](https://github.com/hashgraph-online/hol-guard/commit/8f2045e31e8fdc64e25f047fe2c7b48d43ad44af))
* **pretool:** let a search reach a repository's own sign-in code ([#5282](https://github.com/hashgraph-online/hol-guard/issues/5282)) ([b896bb8](https://github.com/hashgraph-online/hol-guard/commit/b896bb8e62921f3f640a3f65267b7942ac4a25b7))
* **pretool:** let a shared dependency link land in a directory already there ([#5228](https://github.com/hashgraph-online/hol-guard/issues/5228)) ([ae2cedf](https://github.com/hashgraph-online/hol-guard/commit/ae2cedf54e2b4ba7881eacec8b628661e8475905))
* **pretool:** let a sibling's Jest run with a heap size and probe a sibling's workflows without review ([#5275](https://github.com/hashgraph-online/hol-guard/issues/5275)) ([f1c2d07](https://github.com/hashgraph-online/hol-guard/commit/f1c2d075b61b90cbb9d0ce903ffa19cb39500c4b))
* **pretool:** let activating a virtualenv reach review ([#5165](https://github.com/hashgraph-online/hol-guard/issues/5165)) ([3d999ae](https://github.com/hashgraph-online/hol-guard/commit/3d999aeb5614fe60d5c51a2559719e4a5bc21d19))
* **pretool:** let an agent write plan notes under its own plans folder without review ([#5221](https://github.com/hashgraph-online/hol-guard/issues/5221)) ([4fcd437](https://github.com/hashgraph-online/hol-guard/commit/4fcd437c99ff41b4e63aedd9ea1a60bdf803d530))
* **pretool:** let dd print a slice of a readable file without review ([#5227](https://github.com/hashgraph-online/hol-guard/issues/5227)) ([6b85f00](https://github.com/hashgraph-online/hol-guard/commit/6b85f009ea1bd110919059d2dcecdd97b1edd1a5))
* **pretool:** let digest printers read the files they name ([#5121](https://github.com/hashgraph-online/hol-guard/issues/5121)) ([5645b68](https://github.com/hashgraph-online/hol-guard/commit/5645b68818baa9f7a229e794e89a4cda09199a9b))
* **pretool:** let the resident decide when a verified shim owns an archive download ([#5253](https://github.com/hashgraph-online/hol-guard/issues/5253)) ([2bc7c13](https://github.com/hashgraph-online/hol-guard/commit/2bc7c13e7eb1ae3c9af42f071650a807b23c519e))
* **pretool:** let the sibling search proof finish on a real repository ([#5222](https://github.com/hashgraph-online/hol-guard/issues/5222)) ([4005d79](https://github.com/hashgraph-online/hol-guard/commit/4005d793fc9baa742ccc41361bb81ab994eb5f89))
* **pretool:** list a neighbouring repository's files by name ([#5120](https://github.com/hashgraph-online/hol-guard/issues/5120)) ([65f3833](https://github.com/hashgraph-online/hol-guard/commit/65f38330257f4cc53cd8388c2060e7fac868e0e3))
* **pretool:** list the local builders and running compose projects as reads ([#5136](https://github.com/hashgraph-online/hol-guard/issues/5136)) ([0cd3913](https://github.com/hashgraph-online/hol-guard/commit/0cd39131fdb1446a0ebd83328c5341b383bd9c0c))
* **pretool:** prove locale, colour and shell-option settings read-only ([#5190](https://github.com/hashgraph-online/hol-guard/issues/5190)) ([d33692e](https://github.com/hashgraph-online/hol-guard/commit/d33692e08ffbf76db0f29ee4d1a0caa75b9f5b01))
* **pretool:** prove worktree add in repositories with large configs ([#5274](https://github.com/hashgraph-online/hol-guard/issues/5274)) ([754f206](https://github.com/hashgraph-online/hol-guard/commit/754f2066da35217ab064bd7c023df12149f46ba6))
* **pretool:** read a background job's output through proc:// without review ([#5201](https://github.com/hashgraph-online/hol-guard/issues/5201)) ([197feac](https://github.com/hashgraph-online/hol-guard/commit/197feac6f5047ca85b645a94c03103d149f3b348))
* **pretool:** read a bracketed route file as the path it names ([#5134](https://github.com/hashgraph-online/hol-guard/issues/5134)) ([9b8b712](https://github.com/hashgraph-online/hol-guard/commit/9b8b712048943850fa577dd80af394a679e377d9))
* **pretool:** read a Docker version banner as the listing it already allows ([#5117](https://github.com/hashgraph-online/hol-guard/issues/5117)) ([d02d4aa](https://github.com/hashgraph-online/hol-guard/commit/d02d4aaeeeb385ede12082a5260d7da039b448ca))
* **pretool:** read a loop body's bare name as the name something binds ([#5110](https://github.com/hashgraph-online/hol-guard/issues/5110)) ([825b7a2](https://github.com/hashgraph-online/hol-guard/commit/825b7a244f42b077ac08c5a45c3fcb8b09820c0c))
* **pretool:** read a loop rebinding as the word the shell builds ([#5102](https://github.com/hashgraph-online/hol-guard/issues/5102)) ([bcc0853](https://github.com/hashgraph-online/hol-guard/commit/bcc08536061b244aeddcfb38e538a88f75e119fb))
* **pretool:** read a name guessed inside a sibling repository ([#5138](https://github.com/hashgraph-online/hol-guard/issues/5138)) ([1836258](https://github.com/hashgraph-online/hol-guard/commit/1836258845664cd35e61fc69fd3fd59d7bb54c9d))
* **pretool:** read a redirected lookup as the lookup it is ([#5167](https://github.com/hashgraph-online/hol-guard/issues/5167)) ([c86ea16](https://github.com/hashgraph-online/hol-guard/commit/c86ea165ee539c9248a624ea6543e7e49de1aba8))
* **pretool:** read a repository's auth and token folders without review ([#5212](https://github.com/hashgraph-online/hol-guard/issues/5212)) ([6c52c8a](https://github.com/hashgraph-online/hol-guard/commit/6c52c8a363575d60bb40afa57239a8da0fc3ce15))
* **pretool:** read a sourced script's comments and dead wrappers as text ([#5168](https://github.com/hashgraph-online/hol-guard/issues/5168)) ([3e8abcb](https://github.com/hashgraph-online/hol-guard/commit/3e8abcbf66cd560b73dd10b9733c31a387e15741))
* **pretool:** read a stray file in a Node version directory as no config ([#5163](https://github.com/hashgraph-online/hol-guard/issues/5163)) ([9edc325](https://github.com/hashgraph-online/hol-guard/commit/9edc325b007514431e3342d16f4c6152bbfd0e89))
* **pretool:** read a tool's own script from its program directory ([#5133](https://github.com/hashgraph-online/hol-guard/issues/5133)) ([a5dd395](https://github.com/hashgraph-online/hol-guard/commit/a5dd3959961c003b3a7356ff08731e4f19ae0575))
* **pretool:** read an escaped operator on Windows as part of its word ([#5292](https://github.com/hashgraph-online/hol-guard/issues/5292)) ([013bde2](https://github.com/hashgraph-online/hol-guard/commit/013bde293cb7d1f12852cb74700883de7700b6ff))
* **pretool:** read back a server on the port the agent chose for it ([#5130](https://github.com/hashgraph-online/hol-guard/issues/5130)) ([9887781](https://github.com/hashgraph-online/hol-guard/commit/9887781f919642a0c75553f14f2ce41e6f6ef29a))
* **pretool:** read find operands as the words the shell hands the program ([#5100](https://github.com/hashgraph-online/hol-guard/issues/5100)) ([0710ab2](https://github.com/hashgraph-online/hol-guard/commit/0710ab215c9619cf1f20c22fdd1590143605e6cb))
* **pretool:** read npx's offline and quiet options as the options they are ([#5170](https://github.com/hashgraph-online/hol-guard/issues/5170)) ([012bc79](https://github.com/hashgraph-online/hol-guard/commit/012bc7965f5c56c0089b5c7bedc59a3b40bcbfc5))
* **pretool:** read plan notes with a discarded stderr without a review ([#5203](https://github.com/hashgraph-online/hol-guard/issues/5203)) ([b98186e](https://github.com/hashgraph-online/hol-guard/commit/b98186eff5e7685ad532ebcadb94c49454cda9d4))
* **pretool:** read scratch files in the macOS private temporary directory ([#5265](https://github.com/hashgraph-online/hol-guard/issues/5265)) ([8d79d83](https://github.com/hashgraph-online/hol-guard/commit/8d79d83b2151a5a6c711ccef4726bfa2b8a5b4ac))
* **pretool:** read scratch output staged in the private temporary directory ([#5393](https://github.com/hashgraph-online/hol-guard/issues/5393)) ([5190a35](https://github.com/hashgraph-online/hol-guard/commit/5190a3508554488ee52cf5bc8201dee5d0385e6c))
* **pretool:** read the globally installed npm tree without review ([#5131](https://github.com/hashgraph-online/hol-guard/issues/5131)) ([76ee227](https://github.com/hashgraph-online/hol-guard/commit/76ee22770a9eefdaa9a9946d3de660ce42dd6d15))
* **pretool:** rebase a branch onto a local ref without a review ([#5158](https://github.com/hashgraph-online/hol-guard/issues/5158)) ([2c85522](https://github.com/hashgraph-online/hol-guard/commit/2c855222d33b303780957660133b2f27db2c7eb9))
* **pretool:** review an env that names no program, contain the sealed macOS tool directories, and redact forwarded credentials from Gauntlet evidence ([#5259](https://github.com/hashgraph-online/hol-guard/issues/5259)) ([e59ee8f](https://github.com/hashgraph-online/hol-guard/commit/e59ee8f445fc1f0b5359bf2532a2fa5b61096704))
* **pretool:** run a project venv's python inside the workspace sandbox ([#5141](https://github.com/hashgraph-online/hol-guard/issues/5141)) ([7f06f81](https://github.com/hashgraph-online/hol-guard/commit/7f06f8165768a454f384e8f75cc366dc7b83d80d))
* **pretool:** run a version manager's shims inside the workspace sandbox ([#5140](https://github.com/hashgraph-online/hol-guard/issues/5140)) ([4a4faa9](https://github.com/hashgraph-online/hol-guard/commit/4a4faa9490de466e796fdffaaa06c0cb0e25baaa))
* **pretool:** run uv's local verbs inside the workspace sandbox ([#5143](https://github.com/hashgraph-online/hol-guard/issues/5143)) ([46376f6](https://github.com/hashgraph-online/hol-guard/commit/46376f691ab3e4f322d012bfdfccf8778e5507ca))
* **pretool:** screen .npmrc keys the way npm reads them ([#5101](https://github.com/hashgraph-online/hol-guard/issues/5101)) ([3a07a23](https://github.com/hashgraph-online/hol-guard/commit/3a07a23c3c237900da0254b624834ed5aefb95da))
* **pretool:** search a bracketed route as the path it names ([#5115](https://github.com/hashgraph-online/hol-guard/issues/5115)) ([41cf5fc](https://github.com/hashgraph-online/hol-guard/commit/41cf5fc8be161124af8282068d9a4fdaac030a19))
* **pretool:** search a bracketed route directory with fd as the path it names ([#5135](https://github.com/hashgraph-online/hol-guard/issues/5135)) ([92f14ad](https://github.com/hashgraph-online/hol-guard/commit/92f14ada44989d0f9469f73a9e11183e6b33bc7b))
* **pretool:** search a sibling repository's bracketed route ([#5128](https://github.com/hashgraph-online/hol-guard/issues/5128)) ([bec7464](https://github.com/hashgraph-online/hol-guard/commit/bec74642e0c238e56112fca1219cb5e02a302188))
* **pretool:** stop typing a tool's query argument as a model prompt ([#5186](https://github.com/hashgraph-online/hol-guard/issues/5186)) ([f280bad](https://github.com/hashgraph-online/hol-guard/commit/f280badfdd4ff2c27e7f05f6d1fe06fbb6e2938c))
* **pretool:** treat a docker buildx imagetools inspect registry query as a read ([#5198](https://github.com/hashgraph-online/hol-guard/issues/5198)) ([159a34e](https://github.com/hashgraph-online/hol-guard/commit/159a34ebd9146ee6f6e96e0c5ba1481cb54152ae))
* **pretool:** treat a repository beside the session folder as the workspace for file writes ([#5200](https://github.com/hashgraph-online/hol-guard/issues/5200)) ([e9fc4c9](https://github.com/hashgraph-online/hol-guard/commit/e9fc4c92c021218d94f198a5ccc5f25c8f6f55ab))
* **pretool:** worktree add and origin fetch stop reviewing ordinary developer git config ([#5214](https://github.com/hashgraph-online/hol-guard/issues/5214)) ([a71eeb3](https://github.com/hashgraph-online/hol-guard/commit/a71eeb3415154fd60980e51b48f9a122dc228ac4))
* **pretool:** write a sibling clone from a home spelled through a symlink ([#5387](https://github.com/hashgraph-online/hol-guard/issues/5387)) ([1d8fddb](https://github.com/hashgraph-online/hol-guard/commit/1d8fddbfcdaa67250d4c1cfd5ee3006561c1051a))
* **runtime:** ignore an exited resident's state when probing the owner lock ([#5162](https://github.com/hashgraph-online/hol-guard/issues/5162)) ([c4a17c7](https://github.com/hashgraph-online/hol-guard/commit/c4a17c798ac6aa81f60dddb8502251e40870757b))
* **runtime:** keep the agent's home when Guard runs ordinary work in its sandbox ([#5184](https://github.com/hashgraph-online/hol-guard/issues/5184)) ([9a229c3](https://github.com/hashgraph-online/hol-guard/commit/9a229c39a7fce063d99cf4ca453e3ca90f3eb3bb))
* **runtime:** keep the supervisor exit hold on Windows only ([#5249](https://github.com/hashgraph-online/hol-guard/issues/5249)) ([514d534](https://github.com/hashgraph-online/hol-guard/commit/514d534ccfcbdcbf05e1d994ff5f5136e44771d4))
* **runtime:** let a harness read prove its own output read-only ([#5195](https://github.com/hashgraph-online/hol-guard/issues/5195)) ([42b387b](https://github.com/hashgraph-online/hol-guard/commit/42b387ba578939a3b5586a6c963d423d01eee7d6))
* **runtime:** let a write probe remove the directory it created ([#5095](https://github.com/hashgraph-online/hol-guard/issues/5095)) ([baa4b6f](https://github.com/hashgraph-online/hol-guard/commit/baa4b6f186f87adbac1fc3efd0933c766a9be716))
* **runtime:** let the supervisor finish its exit record before a stop removes the scope ([#5217](https://github.com/hashgraph-online/hol-guard/issues/5217)) ([d1f6153](https://github.com/hashgraph-online/hol-guard/commit/d1f61531f05d0015b772c2805a473fe5ce354c78))
* **runtime:** read a task result schema's field names as labels, not credential arguments ([#5205](https://github.com/hashgraph-online/hol-guard/issues/5205)) ([ea6c7d3](https://github.com/hashgraph-online/hol-guard/commit/ea6c7d32aa605ee0839df670a6bc9d81ae01723f))
* **runtime:** recognize a bounded local bun script chain in the resident ([#5283](https://github.com/hashgraph-online/hol-guard/issues/5283)) ([b902d0f](https://github.com/hashgraph-online/hol-guard/commit/b902d0f70ed582c4612315d7c6c338f80171acda))
* **runtime:** record resident discovery counts in native diagnostics ([#5347](https://github.com/hashgraph-online/hol-guard/issues/5347)) ([9d8e21e](https://github.com/hashgraph-online/hol-guard/commit/9d8e21edf470908cd2f5a9643b46ead34a5dc55a))
* **runtime:** remove the source compiler's temporary copy on Windows ([#5356](https://github.com/hashgraph-online/hol-guard/issues/5356)) ([c6a1fda](https://github.com/hashgraph-online/hol-guard/commit/c6a1fda212c9cc0a034dbb7534f62e667e312d61))
* **runtime:** report a closed Codex app-server socket the way Python does ([#5338](https://github.com/hashgraph-online/hol-guard/issues/5338)) ([62f34af](https://github.com/hashgraph-online/hol-guard/commit/62f34af156bc867ab9febdbbd3223473cff4f88e))
* **runtime:** report a held pack cache busy on Windows instead of invalid ([#5365](https://github.com/hashgraph-online/hol-guard/issues/5365)) ([4700ceb](https://github.com/hashgraph-online/hol-guard/commit/4700ceb28ef290be002d07cf861849953c89ae45))
* **runtime:** stop a busy authority lease from reading as lost protection ([#5179](https://github.com/hashgraph-online/hol-guard/issues/5179)) ([f21039b](https://github.com/hashgraph-online/hol-guard/commit/f21039b2425acd4890552120e188265854696522))
* **runtime:** stop a second Guard install from tripping the resident restart circuit ([#5150](https://github.com/hashgraph-online/hol-guard/issues/5150)) ([ea18a79](https://github.com/hashgraph-online/hol-guard/commit/ea18a792903bd749aff22fa6ca34a2f2a02915ba))
* **runtime:** stop counting an orderly resident cycle as a restart ([#5182](https://github.com/hashgraph-online/hol-guard/issues/5182)) ([5ead1ed](https://github.com/hashgraph-online/hol-guard/commit/5ead1ed980bd6109ae0e8789e25fdfd582b8d338))
* **runtime:** stop the daemon spawning native checks every second after an extension is enabled ([#5367](https://github.com/hashgraph-online/hol-guard/issues/5367)) ([be2a206](https://github.com/hashgraph-online/hol-guard/commit/be2a206e7ee9e9005214996d9ad2b2b30d1f1cdf))
* **runtime:** stop the evidence worker deadlocking on its own state lock ([#5169](https://github.com/hashgraph-online/hol-guard/issues/5169)) ([ff43c32](https://github.com/hashgraph-online/hol-guard/commit/ff43c32e9d260f6028d6dd62123b3ad6acaa0398))
* **runtime:** stop turning a busy host into an approval row ([#5202](https://github.com/hashgraph-online/hol-guard/issues/5202)) ([f273b41](https://github.com/hashgraph-online/hol-guard/commit/f273b415137daf102feea65a0ccf867bbf7684d4))
* **runtime:** wait out a briefly held restart budget lock on Windows ([#5344](https://github.com/hashgraph-online/hol-guard/issues/5344)) ([dece3c2](https://github.com/hashgraph-online/hol-guard/commit/dece3c28e523875d3aa2f498e34120a6aaea70c5))
* **runtime:** walk directories in a deterministic order ([#5287](https://github.com/hashgraph-online/hol-guard/issues/5287)) ([be29e4d](https://github.com/hashgraph-online/hol-guard/commit/be29e4dbfe308ec67a6a1bfb10b1e275c4c8618a))
* **scanner:** distinguish embedded secrets from runtime access ([#3807](https://github.com/hashgraph-online/hol-guard/issues/3807)) ([2d2f350](https://github.com/hashgraph-online/hol-guard/commit/2d2f350c3bae2e91d19d62a6cdc2dc0e73d4d234))
* **scanner:** don't treat Guard's own approval link as a credential ([#5194](https://github.com/hashgraph-online/hol-guard/issues/5194)) ([d60a7ad](https://github.com/hashgraph-online/hol-guard/commit/d60a7ad0b29412eb7a83ef27f07b0c058d587ec9))
* **scanner:** pin guarded-repository action with secret boundary fix ([#3464](https://github.com/hashgraph-online/hol-guard/issues/3464)) ([a4eff88](https://github.com/hashgraph-online/hol-guard/commit/a4eff88843dfda2f366a89cc8433ebd694a36c95))
* **scanner:** stop flagging token-handling source as a leaked credential ([#5187](https://github.com/hashgraph-online/hol-guard/issues/5187)) ([990f6af](https://github.com/hashgraph-online/hol-guard/commit/990f6afc54676217088a58abbd1c332e6e623e54))
* **storage:** start a review store call's own budget once the gate is held ([#5236](https://github.com/hashgraph-online/hol-guard/issues/5236)) ([562ef28](https://github.com/hashgraph-online/hol-guard/commit/562ef285ba31dac124dae49af4154c2a7a7f71b2))
* **storage:** take a real shared storage gate on Windows ([#5181](https://github.com/hashgraph-online/hol-guard/issues/5181)) ([232db02](https://github.com/hashgraph-online/hol-guard/commit/232db02e8af59df9407afa40133307403a87860b))
* **tests:** compile the frozen v4 schema fixture under its real path ([#5272](https://github.com/hashgraph-online/hol-guard/issues/5272)) ([8de2fb9](https://github.com/hashgraph-online/hol-guard/commit/8de2fb9c3c9e25b69e95c283fdad4ed4c638cc0f))
* **unmodeled:** read a sourced file's quoted assignment as one word ([#5171](https://github.com/hashgraph-online/hol-guard/issues/5171)) ([99c0323](https://github.com/hashgraph-online/hol-guard/commit/99c0323270074df846b2293f875f61ad12ce8fe4))


### Performance Improvements

* **ci:** cache offline-upgrade baseline and isolate native runtime cache keys ([#5398](https://github.com/hashgraph-online/hol-guard/issues/5398)) ([090d2ba](https://github.com/hashgraph-online/hol-guard/commit/090d2ba95581a872b7c0dbd8797b3fd505e5dcc2))
* **compiler:** reuse authenticated packs across fresh builds ([#5137](https://github.com/hashgraph-online/hol-guard/issues/5137)) ([01328b1](https://github.com/hashgraph-online/hol-guard/commit/01328b154556879cf7f9dad3ebf85aa3f83c698a))
* **extensions:** index active rules and reuse matcher memo storage ([#5111](https://github.com/hashgraph-online/hol-guard/issues/5111)) ([43f506c](https://github.com/hashgraph-online/hol-guard/commit/43f506cba5344fb2b7af8f1e27e5b3a30f82c500))
* **guard:** admit the embedded command program without re-proving its build checks ([#5086](https://github.com/hashgraph-online/hol-guard/issues/5086)) ([dcecb7f](https://github.com/hashgraph-online/hol-guard/commit/dcecb7fbeae571ca8339d687b60737fb6976f3e3))
* **guard:** hash the resident runtime with hardware SHA-256 ([#5059](https://github.com/hashgraph-online/hol-guard/issues/5059)) ([f18c2f0](https://github.com/hashgraph-online/hol-guard/commit/f18c2f076837594422bc08c1ef63503d26bec822))
* **guard:** load the packaged command program during resident self-check ([#5064](https://github.com/hashgraph-online/hol-guard/issues/5064)) ([eb39481](https://github.com/hashgraph-online/hol-guard/commit/eb394817e19f7df6edadd42b6ff3a7778cfc8a77))
* **hook:** compose a hook's tool-action verdict once instead of twice ([#5258](https://github.com/hashgraph-online/hol-guard/issues/5258)) ([68f91b7](https://github.com/hashgraph-online/hol-guard/commit/68f91b759ade0b69134af2225440f16b2529c3a5))
* **native:** build cold-path crates for size ([#5288](https://github.com/hashgraph-online/hol-guard/issues/5288)) ([f9549c2](https://github.com/hashgraph-online/hol-guard/commit/f9549c2f8f67b876abc305040de301dceb81ef85))
* **native:** reuse the verified runtime copy for the life of the process ([#5376](https://github.com/hashgraph-online/hol-guard/issues/5376)) ([947a005](https://github.com/hashgraph-online/hol-guard/commit/947a005d0023b53b17a1590ba6aa7da4a48bf51b))
* **runtime:** look up resident process images directly on Windows ([#5053](https://github.com/hashgraph-online/hol-guard/issues/5053)) ([3d1328a](https://github.com/hashgraph-online/hol-guard/commit/3d1328a80438b68fe1348df8119bb7a4bc6e2901))


### Dependencies

* **actions:** bump devcontainers/action from 1.4.3 to 1.4.4 ([#5243](https://github.com/hashgraph-online/hol-guard/issues/5243)) ([7bc8258](https://github.com/hashgraph-online/hol-guard/commit/7bc8258a6cf69a9a16254b9e620335fdae6a5830))
* bump aiohttp to 3.14.4 for the request timeout advisory ([#5289](https://github.com/hashgraph-online/hol-guard/issues/5289)) ([4914365](https://github.com/hashgraph-online/hol-guard/commit/491436512ada08d1e0e0252d98a49db70cf23fc1))
* **pip:** bump the codex-lab-patch-minor group across 1 directory with 2 updates ([#5242](https://github.com/hashgraph-online/hol-guard/issues/5242)) ([4d23403](https://github.com/hashgraph-online/hol-guard/commit/4d23403a9dc8a183323e1620bcaecf29bedc7ed5))


### Documentation

* **guard:** state what Guard enforces on Windows ([#5293](https://github.com/hashgraph-online/hol-guard/issues/5293)) ([e05eb0f](https://github.com/hashgraph-online/hol-guard/commit/e05eb0fa4512b6616c1b90ef86fa5ee7f5ef43b0))
* **security:** record the reviewed hook bridge argv disposition ([#5276](https://github.com/hashgraph-online/hol-guard/issues/5276)) ([2c7ee8a](https://github.com/hashgraph-online/hol-guard/commit/2c7ee8a71ef4f9e12b332921e0432d15c9109a1b))

## [3.49.0](https://github.com/hashgraph-online/hol-guard/compare/v3.48.0...v3.49.0) (2026-10-17)


### Features

* **guard:** add extensions list and mcp list inventory commands ([#5022](https://github.com/hashgraph-online/hol-guard/issues/5022)) ([bb05a30](https://github.com/hashgraph-online/hol-guard/commit/bb05a30258932a24dca5e30719288c07e2a0e6e2))
* **guard:** decide relayed package calls in the native runtime ([#5017](https://github.com/hashgraph-online/hol-guard/issues/5017)) ([512b92f](https://github.com/hashgraph-online/hol-guard/commit/512b92f070cdbf5c6513ceb3f03cef7ddebc49dd))


### Bug Fixes

* **guard:** copy a local repository without an approval ([#5020](https://github.com/hashgraph-online/hol-guard/issues/5020)) ([f766b0b](https://github.com/hashgraph-online/hol-guard/commit/f766b0b8157e5383f5d545f6244cd5c7a3634ec5))
* **guard:** let a sibling search answer for the files it actually reads ([#5005](https://github.com/hashgraph-online/hol-guard/issues/5005)) ([a2e237d](https://github.com/hashgraph-online/hol-guard/commit/a2e237dfb80d1d82eb804474008f8ae6cb547f65))
* **guard:** search a neighbouring repository with grep, not only with rg ([#5011](https://github.com/hashgraph-online/hol-guard/issues/5011)) ([c295801](https://github.com/hashgraph-online/hol-guard/commit/c295801baa5f8f65893a99ae3ddf41345e825cb3))

## [3.48.0](https://github.com/hashgraph-online/hol-guard/compare/v3.47.0...v3.48.0) (2026-10-17)


### Features

* Add DeArmour command extension ([#3073](https://github.com/hashgraph-online/hol-guard/issues/3073)) ([c8b2de9](https://github.com/hashgraph-online/hol-guard/commit/c8b2de9de00975a8afb5562d479c01792cccecb9))
* **dashboard:** search, filter, sort and group custom extension scripts and commands ([#5002](https://github.com/hashgraph-online/hol-guard/issues/5002)) ([17d952c](https://github.com/hashgraph-online/hol-guard/commit/17d952ca24307ebc1700ebb5873e5527d1a32c41))
* **extension:** add command.hashdup extension for HashDup CLI ([#3018](https://github.com/hashgraph-online/hol-guard/issues/3018)) ([eb56d5d](https://github.com/hashgraph-online/hol-guard/commit/eb56d5d5586c65ffb1dba09fef60ae3701a11cee))
* **extensions:** add kindling command source ([#3277](https://github.com/hashgraph-online/hol-guard/issues/3277)) ([3039dcf](https://github.com/hashgraph-online/hol-guard/commit/3039dcf5c4742e764e788cf2fe5d1823f001b272))
* **guard:** report fleet posture (Guard version, OS, AI-tool protection, inventory, policy ack) to Guard Cloud ([e3b4358](https://github.com/hashgraph-online/hol-guard/commit/e3b435860efc4ca902f1a3eb5b5ca06a681012e8))
* **mcp:** add PC-Control MCP server contribution ([#4320](https://github.com/hashgraph-online/hol-guard/issues/4320)) ([e621a7b](https://github.com/hashgraph-online/hol-guard/commit/e621a7b2975eb34ee96543c7a7d512009e97601d))


### Bug Fixes

* **daemon:** retry the Windows daemon-state replace while a reader holds the file ([#5021](https://github.com/hashgraph-online/hol-guard/issues/5021)) ([5091996](https://github.com/hashgraph-online/hol-guard/commit/5091996e61163ca422e21be524022b33935f104d))
* **guard:** bind one-time ssh push approvals on hosts with XQuartz ([#4999](https://github.com/hashgraph-online/hol-guard/issues/4999)) ([27f8143](https://github.com/hashgraph-online/hol-guard/commit/27f814337a2f34cb6ff49d6b50db223a5345ac6a))
* **guard:** end the extension policy conflict dead-end ([#5000](https://github.com/hashgraph-online/hol-guard/issues/5000)) ([bcee8a8](https://github.com/hashgraph-online/hol-guard/commit/bcee8a81200997786d5ef3c316f50d034e0140a0))
* **guard:** keep the output of a toolchain package read under a hidden home directory ([#5019](https://github.com/hashgraph-online/hol-guard/issues/5019)) ([c23a791](https://github.com/hashgraph-online/hol-guard/commit/c23a7918c9a942d1e796109f7382d38397127601))
* **guard:** let a literal pattern bound an fd search below a dot-directory ([#5015](https://github.com/hashgraph-online/hol-guard/issues/5015)) ([7945fae](https://github.com/hashgraph-online/hol-guard/commit/7945fae5654a03efd7d4b2e70680e588544d2484))
* **guard:** let a name pattern bound what a deeper find prints ([#5013](https://github.com/hashgraph-online/hol-guard/issues/5013)) ([6f9a890](https://github.com/hashgraph-online/hol-guard/commit/6f9a89040fe16b5670d187dfa346a6f4fbae13fe))
* **guard:** list a home dot-directory through the host's own listing tools ([#5003](https://github.com/hashgraph-online/hol-guard/issues/5003)) ([07f2352](https://github.com/hashgraph-online/hol-guard/commit/07f23529f66cece609d8a6990391a0ded317da9f))
* **guard:** prove a recursive search for what it actually reads ([#5012](https://github.com/hashgraph-online/hol-guard/issues/5012)) ([e53bdd2](https://github.com/hashgraph-online/hol-guard/commit/e53bdd270db6264233382c9229a5d0d1a5ca2162))
* **guard:** read a file named in a neighbouring repository without review ([#5009](https://github.com/hashgraph-online/hol-guard/issues/5009)) ([c522ff8](https://github.com/hashgraph-online/hol-guard/commit/c522ff89e5f18a13694e2dd3152d0dc6dc7390ff))
* **guard:** read a migration named for the table it defines ([#5007](https://github.com/hashgraph-online/hol-guard/issues/5007)) ([f02d5e4](https://github.com/hashgraph-online/hol-guard/commit/f02d5e4790f15547d4bab08a34ce6ebed75018b6))
* **guard:** sandbox script smoke tests that reuse a fresh mktemp directory ([#4995](https://github.com/hashgraph-online/hol-guard/issues/4995)) ([44f7ded](https://github.com/hashgraph-online/hol-guard/commit/44f7ded1ce6314c043496b727a61756796944429))
* **guard:** screen hidden home reads for credentials, not for being hidden ([#4992](https://github.com/hashgraph-online/hol-guard/issues/4992)) ([46f9b33](https://github.com/hashgraph-online/hol-guard/commit/46f9b33422d6889c1e79ac0b2ed1c150fbcc0422))
* **mcp:** drop omarchy-mcp contribution pointing pipx at an unrelated package ([#4996](https://github.com/hashgraph-online/hol-guard/issues/4996)) ([6ef1fa9](https://github.com/hashgraph-online/hol-guard/commit/6ef1fa92aed72b56a128c9e47e49a563c3d71caf))
* **release:** raise x86_64 wheel download budgets so 3.47 can publish ([#4993](https://github.com/hashgraph-online/hol-guard/issues/4993)) ([37ef1bc](https://github.com/hashgraph-online/hol-guard/commit/37ef1bc4ebd0d2f4b2603dad031e90bdf3733710))

## [3.47.0](https://github.com/hashgraph-online/hol-guard/compare/v3.46.0...v3.47.0) (2026-10-16)


### Features

* add Omarchy MCP server guard profile ([#2973](https://github.com/hashgraph-online/hol-guard/issues/2973)) ([58bec64](https://github.com/hashgraph-online/hol-guard/commit/58bec64fdc93fe6598a1ea12253705051147eaef))
* **contributions:** add AgenticJobs command extension ([#3059](https://github.com/hashgraph-online/hol-guard/issues/3059)) ([507f32e](https://github.com/hashgraph-online/hol-guard/commit/507f32ee3819bf9ec9a7f0058c151a49d3502d32))
* **dashboard:** extension state pills, featured-first catalog and Discover spotlight ([#4762](https://github.com/hashgraph-online/hol-guard/issues/4762)) ([26ae2a5](https://github.com/hashgraph-online/hol-guard/commit/26ae2a548d721d3fcb96e06e451b91b2396efaa9))
* **dashboard:** offer the open extension slot in both surfaces and sharpen the starter shelf ([#4875](https://github.com/hashgraph-online/hol-guard/issues/4875)) ([a14045a](https://github.com/hashgraph-online/hol-guard/commit/a14045aa781ece4f65808b0854877088e7992609))
* **dashboard:** rebuild the Extensions surface around one placement shelf ([#4823](https://github.com/hashgraph-online/hol-guard/issues/4823)) ([b64a00b](https://github.com/hashgraph-online/hol-guard/commit/b64a00bac68a930dcf44574e1c422fba72b53b20))
* **extensions:** add command.rls-saboteur command source ([#4636](https://github.com/hashgraph-online/hol-guard/issues/4636)) ([f3ba41c](https://github.com/hashgraph-online/hol-guard/commit/f3ba41c6c2297d29513b27158d6dd51589b322a8))
* **extensions:** add crisp-tui protection and fix the macOS pending check ([#3344](https://github.com/hashgraph-online/hol-guard/issues/3344)) ([31d3c61](https://github.com/hashgraph-online/hol-guard/commit/31d3c61b72e1370b099610ebcc83ec85c8b466ed))
* **extensions:** add netdoctor command source ([#3762](https://github.com/hashgraph-online/hol-guard/issues/3762)) ([7960893](https://github.com/hashgraph-online/hol-guard/commit/79608934afba164d5f118253111148bd3bd4f2f8))
* **gauntlet:** build the qualify wheel on Linux and add --prepare-only ([d269186](https://github.com/hashgraph-online/hol-guard/commit/d26918604fe6989c8793d60cc8e143f4bd75ec5f))
* **gauntlet:** run full-task cases in parallel with --jobs ([#4964](https://github.com/hashgraph-online/hol-guard/issues/4964)) ([4df4479](https://github.com/hashgraph-online/hol-guard/commit/4df4479a5184580406898c6342442a51de6c527c))
* **gauntlet:** run full-task projects under Claude Code and Codex ([#4817](https://github.com/hashgraph-online/hol-guard/issues/4817)) ([1535cf0](https://github.com/hashgraph-online/hol-guard/commit/1535cf05af69a91ced56e98cdcf7951a4ef997b8))
* **guard:** acquire and inspect external archives in the native egress caller ([#4868](https://github.com/hashgraph-online/hol-guard/issues/4868)) ([800a5ec](https://github.com/hashgraph-online/hol-guard/commit/800a5ecbdb9496befc3a55a004e5e9e0a690c556))
* **guard:** add claude-tmux cleanup command Extension ([#2804](https://github.com/hashgraph-online/hol-guard/issues/2804)) ([d9b4821](https://github.com/hashgraph-online/hol-guard/commit/d9b4821e0b5008729f469560e6d798d235bfc4b4))
* **guard:** add Seahorse memory MCP server contribution ([#2989](https://github.com/hashgraph-online/hol-guard/issues/2989)) ([8dbae45](https://github.com/hashgraph-online/hol-guard/commit/8dbae4512a514cebdfcd5bc9b4ff14f901b5e27f))
* **guard:** assemble the caller side of a native package evaluation ([#4904](https://github.com/hashgraph-online/hol-guard/issues/4904)) ([88e0e3b](https://github.com/hashgraph-online/hol-guard/commit/88e0e3b37d512ceb4c183a0b843718e208e11091))
* **guard:** assemble the relay's native package evaluation ([#4913](https://github.com/hashgraph-online/hol-guard/issues/4913)) ([dc7ddd5](https://github.com/hashgraph-online/hol-guard/commit/dc7ddd5d1012c8ee71bca56d137a98bde9bce2de))
* **guard:** build the native MCP relay on Windows ([#4903](https://github.com/hashgraph-online/hol-guard/issues/4903)) ([2533d1e](https://github.com/hashgraph-online/hol-guard/commit/2533d1ef44445e0335160a7960f881c4b2306bc7))
* **guard:** carry a package evaluation over the relay's resident lane ([#4896](https://github.com/hashgraph-online/hol-guard/issues/4896)) ([f6da007](https://github.com/hashgraph-online/hol-guard/commit/f6da007f8b8a5bd0c37266902e47bacd8a78a655))
* **guard:** compose machine-managed policy into the native Guard config ([#4893](https://github.com/hashgraph-online/hol-guard/issues/4893)) ([477e7c1](https://github.com/hashgraph-online/hol-guard/commit/477e7c17e2130c6eea962e350856e134a3bee233))
* **guard:** decide opencode ask-mode MCP tool calls in the resident ([#4821](https://github.com/hashgraph-online/hol-guard/issues/4821)) ([3a3dc6b](https://github.com/hashgraph-online/hol-guard/commit/3a3dc6b2735bbe256a2948f64f93f23fbc17ff36))
* **guard:** drive package authority evaluation rounds from the native caller ([#4882](https://github.com/hashgraph-online/hol-guard/issues/4882)) ([d67b9f5](https://github.com/hashgraph-online/hol-guard/commit/d67b9f5474f68cd9d194e7a1aaf4fae2d686483d))
* **guard:** hydrate a relayed package call's policy view from the bound config ([#4914](https://github.com/hashgraph-online/hol-guard/issues/4914)) ([2dcb094](https://github.com/hashgraph-online/hol-guard/commit/2dcb09456c9aa1be8e46c45cde2fd8c6559de65c))
* **guard:** load machine-managed policy from the native machine source ([#4892](https://github.com/hashgraph-online/hol-guard/issues/4892)) ([045d506](https://github.com/hashgraph-online/hol-guard/commit/045d5061868352f774f09bb238d9045c8dfc2444))
* **guard:** parse the machine-managed policy in the native runtime ([#4885](https://github.com/hashgraph-online/hol-guard/issues/4885)) ([bf5a4fe](https://github.com/hashgraph-online/hol-guard/commit/bf5a4fe31ebb0105cde78b2f6818f32b9d3c8144))
* **guard:** perform brokered supply-chain egress from the Rust caller ([#4862](https://github.com/hashgraph-online/hol-guard/issues/4862)) ([a7e6b13](https://github.com/hashgraph-online/hol-guard/commit/a7e6b13fd66a5248e617e8d848e5849f07d8990e))
* **guard:** raise the inline approval prompt from the native MCP relay ([#4845](https://github.com/hashgraph-online/hol-guard/issues/4845)) ([b77a610](https://github.com/hashgraph-online/hol-guard/commit/b77a610237645b63cc2ec38edb6b606242dbff60))
* **guard:** resolve package policy inside the native relay ([#4937](https://github.com/hashgraph-online/hol-guard/issues/4937)) ([8aed2f5](https://github.com/hashgraph-online/hol-guard/commit/8aed2f5f1825fef7a2b030c8e42ed881c2673642))
* **guard:** resolve the managed network policy in the native egress caller ([#4870](https://github.com/hashgraph-online/hol-guard/issues/4870)) ([809d968](https://github.com/hashgraph-online/hol-guard/commit/809d9682e0e5c3c355421697aa6fe4a9e1dd2ed7))
* **guard:** run the native MCP relay on Windows ([#4905](https://github.com/hashgraph-online/hol-guard/issues/4905)) ([423931c](https://github.com/hashgraph-online/hol-guard/commit/423931c43462cb57c0c264b015b85c5f9a607f1c))
* **guard:** show harness version coverage in the dashboard ([#4981](https://github.com/hashgraph-online/hol-guard/issues/4981)) ([0dcbc31](https://github.com/hashgraph-online/hol-guard/commit/0dcbc31674d0dff236d43b09654592f32d7b8028))
* **mcp-servers:** add Thingery MCP contribution ([#4605](https://github.com/hashgraph-online/hol-guard/issues/4605)) ([ba67080](https://github.com/hashgraph-online/hol-guard/commit/ba6708051eb7297cc89f6c842a31cc53784a0411))
* **release:** publish Intel macOS native wheels on the GitHub release only ([#4978](https://github.com/hashgraph-online/hol-guard/issues/4978)) ([1d9cb7c](https://github.com/hashgraph-online/hol-guard/commit/1d9cb7c942801b655ef6c9385cdc364be3f613bf))
* **release:** ship Windows ARM64 native wheels from GitHub releases ([#4946](https://github.com/hashgraph-online/hol-guard/issues/4946)) ([8af1185](https://github.com/hashgraph-online/hol-guard/commit/8af1185497b3d4eb5e487324a50650fad6154bc0))
* **windows:** run direct Vite builds in an AppContainer ([b021d78](https://github.com/hashgraph-online/hol-guard/commit/b021d78ec699b65ad246189d619b9ed4f0249fa9))


### Bug Fixes

* **ci:** bound stuck jobs and let the macOS evaluator wheel finish ([6501ab2](https://github.com/hashgraph-online/hol-guard/commit/6501ab25a47b0734eb90c4f252809846918870dc))
* **ci:** stop Windows resident startup from failing at nine seconds ([#4950](https://github.com/hashgraph-online/hol-guard/issues/4950)) ([e782c18](https://github.com/hashgraph-online/hol-guard/commit/e782c182993df7958120ed092c5a6d32a2567ed2))
* **dashboard:** quote slot capacity for the product the price belongs to ([#4889](https://github.com/hashgraph-online/hol-guard/issues/4889)) ([90dbcc4](https://github.com/hashgraph-online/hol-guard/commit/90dbcc425f5180ac79a4128b6e1da733f6264c87))
* **dashboard:** tighten Extensions shelf and slot rows, switch between built-in and custom lists ([#4954](https://github.com/hashgraph-online/hol-guard/issues/4954)) ([9781318](https://github.com/hashgraph-online/hol-guard/commit/9781318a1ee435741f3b196098c170c0c48c2289))
* **evidence:** show approved-once actions that stayed blocked as stopped ([51bb46e](https://github.com/hashgraph-online/hol-guard/commit/51bb46e7ad4e107af12c83d8970fd584fdb939e9)), closes [#3844](https://github.com/hashgraph-online/hol-guard/issues/3844)
* **extensions:** bind the crisp-tui command extension to its trust class ([#4958](https://github.com/hashgraph-online/hol-guard/issues/4958)) ([1a407a8](https://github.com/hashgraph-online/hol-guard/commit/1a407a82afc96b1d82514cd9249601c0dc90a338))
* **gauntlet:** accept a delegated report that uses the schema its parent declared ([#4951](https://github.com/hashgraph-online/hol-guard/issues/4951)) ([30145a7](https://github.com/hashgraph-online/hol-guard/commit/30145a760d26ae04a3123a05866e7f131c4468b7))
* **gauntlet:** close stdin for agent processes on POSIX hosts ([#4966](https://github.com/hashgraph-online/hol-guard/issues/4966)) ([5ed315d](https://github.com/hashgraph-online/hol-guard/commit/5ed315d3f5394061406e03f1f3011df5d5a53433))
* **gauntlet:** count a finished print session with a running dev server as ended ([#4898](https://github.com/hashgraph-online/hol-guard/issues/4898)) ([9d18c60](https://github.com/hashgraph-online/hol-guard/commit/9d18c6028a76e82b829938e52898696756090cb4))
* **gauntlet:** count finished local apps the full-task oracle missed ([#4947](https://github.com/hashgraph-online/hol-guard/issues/4947)) ([81fe5c6](https://github.com/hashgraph-online/hol-guard/commit/81fe5c62d101ecf6037350b36bd31f403a5f6e9f))
* **gauntlet:** observe the hook bridge through the child spawn method ([#4899](https://github.com/hashgraph-online/hol-guard/issues/4899)) ([5aa4bea](https://github.com/hashgraph-online/hol-guard/commit/5aa4bea7f8dfe3f6acfd09817094a579b727df65))
* **gauntlet:** show the Luna adapter's stderr when it fails to start ([#4770](https://github.com/hashgraph-online/hol-guard/issues/4770)) ([17024fd](https://github.com/hashgraph-online/hol-guard/commit/17024fdfb83f462e82aa1e3a818324f8f64723ad))
* **gauntlet:** skip Node option values when finding a spawned script ([#4952](https://github.com/hashgraph-online/hol-guard/issues/4952)) ([cd27133](https://github.com/hashgraph-online/hol-guard/commit/cd27133df86706e2dfcd097ccb2337d7c2ba86a6))
* **guard:** accept unified-diff old rows inside Oh My Pi PUT bodies ([#4907](https://github.com/hashgraph-online/hol-guard/issues/4907)) ([d839431](https://github.com/hashgraph-online/hol-guard/commit/d839431eaaa844805e4dae7742457975babb9ebe))
* **guard:** allow node --check syntax checks of local and served scripts ([#4932](https://github.com/hashgraph-online/hol-guard/issues/4932)) ([01882c2](https://github.com/hashgraph-online/hol-guard/commit/01882c2ac63b63ea7777e605b16445e70d7f4ddd))
* **guard:** answer the first Windows hook in a file-less directory spelled with a short name or other case ([#4942](https://github.com/hashgraph-online/hol-guard/issues/4942)) ([ce1695b](https://github.com/hashgraph-online/hol-guard/commit/ce1695b8d1b987bf703a86fecc193b0779b1bf18))
* **guard:** apply the saved package approval the claim reports ([#4938](https://github.com/hashgraph-online/hol-guard/issues/4938)) ([31a4a11](https://github.com/hashgraph-online/hol-guard/commit/31a4a118f06fb5da74c4a5fc7ee4c9dece871263))
* **guard:** bind Windows native launches to their loader inputs ([ca9d1f5](https://github.com/hashgraph-online/hol-guard/commit/ca9d1f536b994626ca6bb1a780cda3955381f2d8))
* **guard:** build the native runtime on Windows again ([#4867](https://github.com/hashgraph-online/hol-guard/issues/4867)) ([a9d3b3e](https://github.com/hashgraph-online/hol-guard/commit/a9d3b3e09e525540f3cff662db21207fb305aa75))
* **guard:** build the package evaluation spool on Windows ([#4924](https://github.com/hashgraph-online/hol-guard/issues/4924)) ([dacc20c](https://github.com/hashgraph-online/hol-guard/commit/dacc20cb5b2266f7f92d8f94fd765376daab3da1))
* **guard:** build the Windows path helpers under strict clippy ([#4936](https://github.com/hashgraph-online/hol-guard/issues/4936)) ([9fb9e6f](https://github.com/hashgraph-online/hol-guard/commit/9fb9e6f63f2f1f0c7bc2bf6d5798d412fc8a6485))
* **guard:** check Claude Code's PowerShell tool calls ([#4780](https://github.com/hashgraph-online/hol-guard/issues/4780)) ([829e58e](https://github.com/hashgraph-online/hol-guard/commit/829e58e9f219a1615e18f9e38e553b1f6655dd9d))
* **guard:** check vite output directories before sandboxing and keep doctor's approval gate check passive ([#4776](https://github.com/hashgraph-online/hol-guard/issues/4776)) ([49be1ad](https://github.com/hashgraph-online/hol-guard/commit/49be1adb8d3d0032242ba4b3ae965b789e305f39))
* **guard:** classify Windows name aliases of secret paths like the plain path ([#4786](https://github.com/hashgraph-online/hol-guard/issues/4786)) ([9159a86](https://github.com/hashgraph-online/hol-guard/commit/9159a86978f231a0ec6b15b51d5076c684b510db))
* **guard:** clear common read-only commands agents run while building a project ([#4879](https://github.com/hashgraph-online/hol-guard/issues/4879)) ([ab3f692](https://github.com/hashgraph-online/hol-guard/commit/ab3f6927d9e771abf5971fb18ce1d02f3135d589))
* **guard:** clear Windows false positives in guard-command integration reads ([#4830](https://github.com/hashgraph-online/hol-guard/issues/4830)) ([5d1a4ac](https://github.com/hashgraph-online/hol-guard/commit/5d1a4ac1024d2b98ba1cf0a7e6e183c95134cd1d))
* **guard:** close seven deferred review findings in hooks and command review ([#4772](https://github.com/hashgraph-online/hol-guard/issues/4772)) ([71df40e](https://github.com/hashgraph-online/hol-guard/commit/71df40e2b91f3e30194dc5f5ec248d40c9bea51d))
* **guard:** contain the Codex safety-guide read when it is chained with a workspace file listing ([#4930](https://github.com/hashgraph-online/hol-guard/issues/4930)) ([a328171](https://github.com/hashgraph-online/hol-guard/commit/a328171e5a256dde323c255ea5fdeae15497fd27))
* **guard:** edit the Codex config instead of rewriting it ([#4858](https://github.com/hashgraph-online/hol-guard/issues/4858)) ([961fb14](https://github.com/hashgraph-online/hol-guard/commit/961fb14943c3ba56ea6c5dea32029035b93123a5))
* **guard:** fail closed when the resident cannot parse a wrapped install's package intent ([#4761](https://github.com/hashgraph-online/hol-guard/issues/4761)) ([20766bc](https://github.com/hashgraph-online/hol-guard/commit/20766bc19c4a94ec5bf3e642b3a8eace8e56551a))
* **guard:** free a hook's review slot before its answer is sent ([#4928](https://github.com/hashgraph-online/hol-guard/issues/4928)) ([cbf9ebb](https://github.com/hashgraph-online/hol-guard/commit/cbf9ebb6128f8c8ad28492ac18af632eab118009))
* **guard:** give install and doctor time to reach a cold native runtime ([#4852](https://github.com/hashgraph-online/hol-guard/issues/4852)) ([336e5e7](https://github.com/hashgraph-online/hol-guard/commit/336e5e72b7814c82feec5e887c8f3fa2d2c6e6e0))
* **guard:** give the packaged command program room for a growing catalog ([#4984](https://github.com/hashgraph-online/hol-guard/issues/4984)) ([5ce66b6](https://github.com/hashgraph-online/hol-guard/commit/5ce66b6d98a8b016dbd71730ade84476b83311c4))
* **guard:** honor the configured approval cooldown instead of asking for the password on every approval ([#4764](https://github.com/hashgraph-online/hol-guard/issues/4764)) ([2bafd9c](https://github.com/hashgraph-online/hol-guard/commit/2bafd9c618be0cd077abf91c9b21d65fc268baff))
* **guard:** install a missing native runtime before the lifecycle gate ([#4990](https://github.com/hashgraph-online/hol-guard/issues/4990)) ([51ddf63](https://github.com/hashgraph-online/hol-guard/commit/51ddf63d25e51487d4162b2f34207656191a00f1))
* **guard:** judge Oh My Pi eval shell calls and /tmp reads like direct calls ([#4782](https://github.com/hashgraph-online/hol-guard/issues/4782)) ([494d519](https://github.com/hashgraph-online/hol-guard/commit/494d51930da3ead6a2dae3968a4a5863472843f7))
* **guard:** keep a one-time approval matched to its identical retry across a policy republish ([#4977](https://github.com/hashgraph-online/hol-guard/issues/4977)) ([fcf06fd](https://github.com/hashgraph-online/hol-guard/commit/fcf06fd6c0ad6438b243cb96d0188ed3bb1c1d42))
* **guard:** keep a one-time approval matched to its retry across policy republishes ([#4960](https://github.com/hashgraph-online/hol-guard/issues/4960)) ([63b5dca](https://github.com/hashgraph-online/hol-guard/commit/63b5dca51406b700449658fa30ebf167c3f910e9))
* **guard:** keep MCP servers whose command argument sits behind a schema reference on the Python proxy ([#4857](https://github.com/hashgraph-online/hol-guard/issues/4857)) ([3ea7ba1](https://github.com/hashgraph-online/hol-guard/commit/3ea7ba1446d55c07df77ea614977b907da01c142))
* **guard:** keep the daemon cloud sync loop alive when the store cannot record an attempt ([0cf4f06](https://github.com/hashgraph-online/hol-guard/commit/0cf4f065fea837e33fdb7b46fc6ac61337f7a18f))
* **guard:** keep the Oh My Pi memory write under review and release only its receipt ([#4970](https://github.com/hashgraph-online/hol-guard/issues/4970)) ([e840b9b](https://github.com/hashgraph-online/hol-guard/commit/e840b9b6ad5def4a6f96622bbf2a3464281388b3))
* **guard:** keep the Windows drive when resolving compound Git paths ([#4911](https://github.com/hashgraph-online/hol-guard/issues/4911)) ([5e2271d](https://github.com/hashgraph-online/hol-guard/commit/5e2271ded7715b7ab41785fa717a6b7b2f12dc44))
* **guard:** keep Windows git approvals one-time ([#4959](https://github.com/hashgraph-online/hol-guard/issues/4959)) ([3e81cdd](https://github.com/hashgraph-online/hol-guard/commit/3e81cdd7871f738e98a7f3500371f51230d6e8ea))
* **guard:** leave interpreter pipes with a missing option value to the ordinary review ([#4806](https://github.com/hashgraph-online/hol-guard/issues/4806)) ([4d24244](https://github.com/hashgraph-online/hol-guard/commit/4d24244da8156852fb3badf5b9693f5edf3e1612))
* **guard:** let a one-time approval of a plain git push to a self-hosted origin run its retry ([#4975](https://github.com/hashgraph-online/hol-guard/issues/4975)) ([73d354e](https://github.com/hashgraph-online/hol-guard/commit/73d354e345591f031852eaa7c4c8a20f04fe1309))
* **guard:** let Always allow stick for node scripts whose imported code is unchanged ([#4768](https://github.com/hashgraph-online/hol-guard/issues/4768)) ([d8bc1a7](https://github.com/hashgraph-online/hol-guard/commit/d8bc1a7ae84f60682cf32e513870507ac417b1b3))
* **guard:** let an approved python script launch be reused while its source is unchanged ([cbf23ff](https://github.com/hashgraph-online/hol-guard/commit/cbf23ff7a21b9b832874271e625768cc799a0366))
* **guard:** let approve-once settle pipelines, kubectl reads and project removals ([#4818](https://github.com/hashgraph-online/hol-guard/issues/4818)) ([9798e6f](https://github.com/hashgraph-online/hol-guard/commit/9798e6f87f8d21e9aca52987b2a4d8cb246e3804))
* **guard:** let Codex apply_patch write to a private temp directory like other harnesses ([#4781](https://github.com/hashgraph-online/hol-guard/issues/4781)) ([07809db](https://github.com/hashgraph-online/hol-guard/commit/07809dba08c6491f357069da1397407b6e2725ac))
* **guard:** let files written from quoted heredocs name the smoke test's temporary variable ([#4906](https://github.com/hashgraph-online/hol-guard/issues/4906)) ([d7fa69d](https://github.com/hashgraph-online/hol-guard/commit/d7fa69def0581cae8a11d778730b879457f82b60))
* **guard:** let Oh My Pi eval drive the isolated browser on loopback pages and pass target-less edits ([#4933](https://github.com/hashgraph-online/hol-guard/issues/4933)) ([98ed511](https://github.com/hashgraph-online/hol-guard/commit/98ed5110734a2dc25d353db75e175b2508b19db8))
* **guard:** let omp browser smoke checks on loopback run without review ([f757723](https://github.com/hashgraph-online/hol-guard/commit/f757723b9484896a847efb412a646dc38e88c108))
* **guard:** let omp eval smoke checks fetch the local dev server and drive the page without review ([#4979](https://github.com/hashgraph-online/hol-guard/issues/4979)) ([fdebad2](https://github.com/hashgraph-online/hol-guard/commit/fdebad253a23f14958d0470412cd72640eada575))
* **guard:** let saved Always answer Windows file reads and searches ([#4923](https://github.com/hashgraph-online/hol-guard/issues/4923)) ([519f453](https://github.com/hashgraph-online/hol-guard/commit/519f45386b736860c686bd0a3d826a8a57dfd239))
* **guard:** let shell reads look for harness notes that do not exist yet ([#4908](https://github.com/hashgraph-online/hol-guard/issues/4908)) ([51f234b](https://github.com/hashgraph-online/hol-guard/commit/51f234b624f2b243ab46a87b7bbb1ef444017707))
* **guard:** list a name that is not there beside a glob ([#4983](https://github.com/hashgraph-online/hol-guard/issues/4983)) ([bd7ef8f](https://github.com/hashgraph-online/hol-guard/commit/bd7ef8f718d793326afa9fbadb1b16e2e041a362))
* **guard:** list a project's virtualenv without asking for approval ([#4865](https://github.com/hashgraph-online/hol-guard/issues/4865)) ([dc6bec8](https://github.com/hashgraph-online/hol-guard/commit/dc6bec861dadcc3dc922010b12f10cb2ed02b4fa))
* **guard:** log the hook exception behind a fail-closed native deny ([1ca0c80](https://github.com/hashgraph-online/hol-guard/commit/1ca0c80428812b19e780ef1a6244ef905796b89b))
* **guard:** map read-only PowerShell cmdlets to the POSIX reads Guard already proves ([#4784](https://github.com/hashgraph-online/hol-guard/issues/4784)) ([ee9d88b](https://github.com/hashgraph-online/hol-guard/commit/ee9d88b8eac305a336abef6afe4d96d03b7e9ffd))
* **guard:** name Windows child programs with native separators ([#4884](https://github.com/hashgraph-online/hol-guard/issues/4884)) ([0fae249](https://github.com/hashgraph-online/hol-guard/commit/0fae24964876df28a2ea650761232a17147c0501))
* **guard:** pass Oh My Pi edits that name no file ([#4971](https://github.com/hashgraph-online/hol-guard/issues/4971)) ([964f0a8](https://github.com/hashgraph-online/hol-guard/commit/964f0a84124449e21b85f6ed4dc6a17ccfa3a73d))
* **guard:** queue a post-claim re-approval from the native MCP relay ([#4920](https://github.com/hashgraph-online/hol-guard/issues/4920)) ([0f68d29](https://github.com/hashgraph-online/hol-guard/commit/0f68d29b51bd86f46dc2a1decfdc4b3027d1ffe6))
* **guard:** read `--cwd` as a directory, not a package to install ([#4972](https://github.com/hashgraph-online/hol-guard/issues/4972)) ([cf50693](https://github.com/hashgraph-online/hol-guard/commit/cf50693c7bd47b69fbe320424fd6598446a84a78)), closes [#4808](https://github.com/hashgraph-online/hol-guard/issues/4808)
* **guard:** read a project's saved decisions when the store holds other projects' rows ([#4847](https://github.com/hashgraph-online/hol-guard/issues/4847)) ([f975a66](https://github.com/hashgraph-online/hol-guard/commit/f975a66b916539a89a88a74648d97525af763481))
* **guard:** read a stash entry's diff without an approval ([#4927](https://github.com/hashgraph-online/hol-guard/issues/4927)) ([3199aef](https://github.com/hashgraph-online/hol-guard/commit/3199aef41d60ea30844231742264e5ead8d6fda3))
* **guard:** read a timeout clock through to the command it bounds ([15c8969](https://github.com/hashgraph-online/hol-guard/commit/15c89691ed8d9800e3fcccec7a6a8d07ec07c43c))
* **guard:** read inline and standard-input programs before deciding where they run ([#4816](https://github.com/hashgraph-online/hol-guard/issues/4816)) ([51c1d7e](https://github.com/hashgraph-online/hol-guard/commit/51c1d7e70ba30ecee269931ec80de8e17f23cbeb))
* **guard:** read interpreter options per family in remote-code pipes ([#4794](https://github.com/hashgraph-online/hol-guard/issues/4794)) ([b6cb681](https://github.com/hashgraph-online/hol-guard/commit/b6cb6816154e9b50e5ee397c107ee447fa61848c))
* **guard:** read Node long options in remote-code pipes and match the resident on repeated gate keys ([#4803](https://github.com/hashgraph-online/hol-guard/issues/4803)) ([380301e](https://github.com/hashgraph-online/hol-guard/commit/380301e8497b3469cdf8bbd1ee364c3080d5380b))
* **guard:** read Oh My Pi eval programs that compute in memory or drive a local browser page ([#4826](https://github.com/hashgraph-online/hol-guard/issues/4826)) ([0dd9a15](https://github.com/hashgraph-online/hol-guard/commit/0dd9a153543446ad6589a8f2a892e80502439946))
* **guard:** read the file a command sources before calling it unknown ([#4888](https://github.com/hashgraph-online/hol-guard/issues/4888)) ([76eabfa](https://github.com/hashgraph-online/hol-guard/commit/76eabfa7c436c1992251a4f9f7e0b9767a2091f4))
* **guard:** read the program an `xargs` names in the command text ([#4909](https://github.com/hashgraph-online/hol-guard/issues/4909)) ([c28309f](https://github.com/hashgraph-online/hol-guard/commit/c28309f8cb5190b6d33ceab5e0f9ca1da1199142))
* **guard:** record a package-policy lookup failure instead of an empty result ([#4957](https://github.com/hashgraph-online/hol-guard/issues/4957)) ([fcf9d91](https://github.com/hashgraph-online/hol-guard/commit/fcf9d91c7757c40b0669c30d8bc3b18802286b1a))
* **guard:** record which install wrote each extension-control catalog ([#4842](https://github.com/hashgraph-online/hol-guard/issues/4842)) ([7f602b3](https://github.com/hashgraph-online/hol-guard/commit/7f602b369896725644a17a6e89ace052555cb293))
* **guard:** report unknown gate posture for state the resident refuses ([#4789](https://github.com/hashgraph-online/hol-guard/issues/4789)) ([d1d216d](https://github.com/hashgraph-online/hol-guard/commit/d1d216d1b28fa28dcf0fbd77c364c421bdecddb8))
* **guard:** report why native hook authority could not decide ([#4828](https://github.com/hashgraph-online/hol-guard/issues/4828)) ([69725c2](https://github.com/hashgraph-online/hol-guard/commit/69725c2200ec051e17d037049f389798a3198678))
* **guard:** resolve agent read allowances in one path spelling on Windows ([ebc230b](https://github.com/hashgraph-online/hol-guard/commit/ebc230b2f87fd3faa2e0abe46865d5187d7dedf1))
* **guard:** reuse the Windows runtime digest while writers are locked out ([#4866](https://github.com/hashgraph-online/hol-guard/issues/4866)) ([0cd9336](https://github.com/hashgraph-online/hol-guard/commit/0cd9336872459b1bc294a546da4d4d5322b6840a))
* **guard:** review a backgrounded command instead of blocking it outright ([#4871](https://github.com/hashgraph-online/hol-guard/issues/4871)) ([d7379bd](https://github.com/hashgraph-online/hol-guard/commit/d7379bdd1d12b2155ce4a3dbdc68b0e633f446e3))
* **guard:** review unmatched read-only shell shapes instead of blocking them ([#4825](https://github.com/hashgraph-online/hol-guard/issues/4825)) ([9d497f8](https://github.com/hashgraph-online/hol-guard/commit/9d497f81a9c14f59d7203a35a19134edc688cbe5))
* **guard:** route build and test work only to sandboxes that can run it ([#4765](https://github.com/hashgraph-online/hol-guard/issues/4765)) ([2319bbe](https://github.com/hashgraph-online/hol-guard/commit/2319bbebe88ae2cd601f1cd98853559016fa8f6b))
* **guard:** route interpreter scripts by what their source does ([#4774](https://github.com/hashgraph-online/hol-guard/issues/4774)) ([b1e3cdf](https://github.com/hashgraph-online/hol-guard/commit/b1e3cdf4c43491429eebdf308bc6a060cb99c875))
* **guard:** run a kill of the shell's own job in the workspace sandbox ([#4915](https://github.com/hashgraph-online/hol-guard/issues/4915)) ([98b4d85](https://github.com/hashgraph-online/hol-guard/commit/98b4d857f4723ab73af38fa50df5bd875e5bd09c))
* **guard:** run a timeout-bounded test in the sandbox instead of failing it ([#4962](https://github.com/hashgraph-online/hol-guard/issues/4962)) ([49fd68d](https://github.com/hashgraph-online/hol-guard/commit/49fd68d341b079c485e6c39cbf36c181d3a04274))
* **guard:** run commands that cd into a fresh mktemp directory in the workspace sandbox ([#4887](https://github.com/hashgraph-online/hol-guard/issues/4887)) ([fee57eb](https://github.com/hashgraph-online/hol-guard/commit/fee57eb842f30d18e4298ef17b1e386d51524fdd))
* **guard:** run inline dev servers that read their port from the environment in the sandbox ([#4940](https://github.com/hashgraph-online/hol-guard/issues/4940)) ([c9639b0](https://github.com/hashgraph-online/hol-guard/commit/c9639b0984aea7b2cb8bb71dc1d38bb10baec734))
* **guard:** run inline Node servers and smoke tests on loopback ports in the workspace sandbox ([#4881](https://github.com/hashgraph-online/hol-guard/issues/4881)) ([ec10be2](https://github.com/hashgraph-online/hol-guard/commit/ec10be27c00457d49b689cef4709c2efc873a301))
* **guard:** run local dev servers from workspace scripts in the sandbox without review ([#4912](https://github.com/hashgraph-online/hol-guard/issues/4912)) ([f9e3b1c](https://github.com/hashgraph-online/hol-guard/commit/f9e3b1cc7b8950d4ae6331cf0fb0741dc82a5e71))
* **guard:** run multi-line CLI smoke tests that export a fresh temporary path inside the workspace sandbox ([#4901](https://github.com/hashgraph-online/hol-guard/issues/4901)) ([9947678](https://github.com/hashgraph-online/hol-guard/commit/9947678b4c583042075e754f2ec4f1f6c11bb4dd))
* **guard:** run scratch scripts outside the workspace in the workspace sandbox ([#4832](https://github.com/hashgraph-online/hol-guard/issues/4832)) ([05038cc](https://github.com/hashgraph-online/hol-guard/commit/05038cc40c416e0c208f429a45e1bf31837a461a))
* **guard:** run script smoke tests that reuse a fresh mktemp directory in the sandbox ([#4973](https://github.com/hashgraph-online/hol-guard/issues/4973)) ([587d5b4](https://github.com/hashgraph-online/hol-guard/commit/587d5b496b1672605e91bb20393f905d8d8037f7))
* **guard:** run Windows Codex Python test scripts in the contained sandbox ([#4835](https://github.com/hashgraph-online/hol-guard/issues/4835)) ([b957027](https://github.com/hashgraph-online/hol-guard/commit/b957027f659d079cea63e1bcedb3b1a16b31103c))
* **guard:** settle three omp dev-loop stops ([#4945](https://github.com/hashgraph-online/hol-guard/issues/4945)) ([9b914b0](https://github.com/hashgraph-online/hol-guard/commit/9b914b07d51482aa0a0d23c254521716a0f05eda))
* **guard:** stop an idle daemon from rebuilding its policy snapshot in a loop ([#4771](https://github.com/hashgraph-online/hol-guard/issues/4771)) ([c597705](https://github.com/hashgraph-online/hol-guard/commit/c597705441dfc11583ddebc2a91ce521dffc1b57))
* **guard:** stop blocking chains that start by setting a plain shell variable ([955a507](https://github.com/hashgraph-online/hol-guard/commit/955a507c6dd7a4d26f2d466f4c4fc7ae1e1265a8))
* **guard:** stop blocking package scripts and tools the sandbox can actually run ([6ddf4d0](https://github.com/hashgraph-online/hol-guard/commit/6ddf4d0eae403fd361484de9484cc18a920bd0d3))
* **guard:** stop holding branch work and config reads in long-lived signed clones ([#4758](https://github.com/hashgraph-online/hol-guard/issues/4758)) ([3b455b9](https://github.com/hashgraph-online/hol-guard/commit/3b455b9edd0d42b21d119523c9c640e036effa8e))
* **guard:** stop letting an agent authorize its own secret reads ([#4853](https://github.com/hashgraph-online/hol-guard/issues/4853)) ([07293f4](https://github.com/hashgraph-online/hol-guard/commit/07293f4ce8df7289af008ad5564df22ce98d97b9))
* **guard:** stop promising a retry when the install cannot publish policy ([#4872](https://github.com/hashgraph-online/hol-guard/issues/4872)) ([6aac93d](https://github.com/hashgraph-online/hol-guard/commit/6aac93dbf207b60b789b314ab24e0b6e9542c7b6))
* **guard:** stop reading bun and yarn option values as packages ([#4956](https://github.com/hashgraph-online/hol-guard/issues/4956)) ([0d133d8](https://github.com/hashgraph-online/hol-guard/commit/0d133d81ff42b3bc09ecfc3b714ad94e1f316c2a))
* **guard:** stop reporting protection as active when no app is registered ([88bf7b6](https://github.com/hashgraph-online/hol-guard/commit/88bf7b6bdf0fe71fef20528dc61d3456cae69a04))
* **guard:** stop reviewing workspace-wide omp grep over tracked fixtures and nested checkouts ([#4836](https://github.com/hashgraph-online/hol-guard/issues/4836)) ([b022d88](https://github.com/hashgraph-online/hol-guard/commit/b022d88fd12370235a5020276ad4c7f7bdde3c3d))
* **guard:** stop the native resident when uninstall removes the last harness ([#4916](https://github.com/hashgraph-online/hol-guard/issues/4916)) ([1d69c2a](https://github.com/hashgraph-online/hol-guard/commit/1d69c2ab1755da091b78db3d52b7f449bdfdbc55))
* **guard:** stop the native runtime when Guard uninstalls itself ([#4856](https://github.com/hashgraph-online/hol-guard/issues/4856)) ([026d1c0](https://github.com/hashgraph-online/hol-guard/commit/026d1c0899f95a1fb5e0547dbb3520f6ef72fe59))
* **guard:** tell agents never to approve their own requests and nudge users to protect approvals ([#4766](https://github.com/hashgraph-online/hol-guard/issues/4766)) ([74553bb](https://github.com/hashgraph-online/hol-guard/commit/74553bb22a166ca6cb95308b163c0dd989db4b92))
* **guard:** tell agents the script-free npm install Guard lets continue ([#4929](https://github.com/hashgraph-online/hol-guard/issues/4929)) ([36f0cc4](https://github.com/hashgraph-online/hol-guard/commit/36f0cc4222e0550c53834f29b869591917bbc281))
* **guard:** treat quoted cat heredoc text as file content and list the doctl config directory ([#4824](https://github.com/hashgraph-online/hol-guard/issues/4824)) ([f6c81a2](https://github.com/hashgraph-online/hol-guard/commit/f6c81a26427fadc65b91671000d58f8dcb4c14b9))
* **guard:** treat Windows drive and UNC search paths as outside the workspace ([#4802](https://github.com/hashgraph-online/hol-guard/issues/4802)) ([b59a883](https://github.com/hashgraph-online/hol-guard/commit/b59a883f0beaf788e4f8733c33cd86916e25b15a))
* **guard:** trust Codex hooks at install and launch them on Windows ([#4850](https://github.com/hashgraph-online/hol-guard/issues/4850)) ([958ad18](https://github.com/hashgraph-online/hol-guard/commit/958ad18b477787675e809e5e6c164732faf4a3df))
* **guard:** trust group write on the native runtime from file metadata only ([#4941](https://github.com/hashgraph-online/hol-guard/issues/4941)) ([11b636f](https://github.com/hashgraph-online/hol-guard/commit/11b636f5ba52e72e00c229cc325a32bb36fae023))
* **guard:** trust the native runtime when pip installs it under a 0002 umask ([#4939](https://github.com/hashgraph-online/hol-guard/issues/4939)) ([009bc82](https://github.com/hashgraph-online/hol-guard/commit/009bc82fa7d81d29c21f2d7818021f2cf551d91f))
* **guard:** unroll a loop over a glob into the directory the pattern names ([#4917](https://github.com/hashgraph-online/hol-guard/issues/4917)) ([8cc8cc7](https://github.com/hashgraph-online/hol-guard/commit/8cc8cc7b4c17296102a1eaa8e5e5dcc67e3abddf))
* **guard:** unwrap POSIX system wrappers on Windows and repair the nightly native proofs ([#4775](https://github.com/hashgraph-online/hol-guard/issues/4775)) ([eb2a89a](https://github.com/hashgraph-online/hol-guard/commit/eb2a89a625725be4fc4484f2cde441f71ca83a1a))
* **guard:** wait for the contained run's decision instead of cancelling it ([#4953](https://github.com/hashgraph-online/hol-guard/issues/4953)) ([f742c2b](https://github.com/hashgraph-online/hol-guard/commit/f742c2bc315862807adddd21e9f5aecba11c0f55))
* **guard:** weigh the entries a pattern expands into before refusing a copy ([#4900](https://github.com/hashgraph-online/hol-guard/issues/4900)) ([e1d86da](https://github.com/hashgraph-online/hol-guard/commit/e1d86daac84b2f1e1c2f77676593a0548193810e))
* **mcp:** launch proxied MCP servers on Windows through the native runtime ([#4755](https://github.com/hashgraph-online/hol-guard/issues/4755)) ([5912e66](https://github.com/hashgraph-online/hol-guard/commit/5912e6635daa70b699338591bb627042fc37cfbd))
* **omp:** release an approved learn that carries its optional context ([#4969](https://github.com/hashgraph-online/hol-guard/issues/4969)) ([31d7124](https://github.com/hashgraph-online/hol-guard/commit/31d71248a7e9906e62cbb26af740a19a0cb472c1))
* restore extension discovery and both placements on an installed build ([#4931](https://github.com/hashgraph-online/hol-guard/issues/4931)) ([b19b65d](https://github.com/hashgraph-online/hol-guard/commit/b19b65dc6b6b6038dedb03333a64b59a804eb4e2))
* **runtime:** keep resident phase diagnostics off the request path ([#4902](https://github.com/hashgraph-online/hol-guard/issues/4902)) ([79f0a87](https://github.com/hashgraph-online/hol-guard/commit/79f0a87c459bb413bc84064399efda4f0765358e))
* **scanner:** don't report documentation that only names danger-full-access ([6ce2a5a](https://github.com/hashgraph-online/hol-guard/commit/6ce2a5aca62afa0d2fa02df2b4eb1cb8b2691d38))
* **update:** reinstall native wheels without touching loaded dependencies ([645cdbf](https://github.com/hashgraph-online/hol-guard/commit/645cdbface5c8c7232fcf1f52d2b4eece8e2fed8))
* **windows:** run Oh My Pi and Pi Python test scripts in the AppContainer ([#4788](https://github.com/hashgraph-online/hol-guard/issues/4788)) ([73d5b5d](https://github.com/hashgraph-online/hol-guard/commit/73d5b5d5ae6689b9a22d496d8940f89ebfa1de07))


### Performance Improvements

* **ci:** keep CodeQL overlay active and reuse native compiler caches ([59f1ee4](https://github.com/hashgraph-online/hol-guard/commit/59f1ee47512bc720bba454ba56252be5f056804a))
* **guard:** answer benign GitHub shell checks in the resident ([#4846](https://github.com/hashgraph-online/hol-guard/issues/4846)) ([fcd5a2b](https://github.com/hashgraph-online/hol-guard/commit/fcd5a2be3f4e5aa02cc0191eecd73a37925785e0))
* **guard:** answer unmodeled shell reviews in one resident query ([#4863](https://github.com/hashgraph-online/hol-guard/issues/4863)) ([c3ed5d9](https://github.com/hashgraph-online/hol-guard/commit/c3ed5d90dbde74240f2838468ab7ac659b1a278d))
* **guard:** build embedded script evidence in one native call ([#4841](https://github.com/hashgraph-online/hol-guard/issues/4841)) ([1f6781a](https://github.com/hashgraph-online/hol-guard/commit/1f6781a58c88f77db51c069e4a838efeae6e3181))
* **guard:** compose compound runtime artifacts in the resident ([#4861](https://github.com/hashgraph-online/hol-guard/issues/4861)) ([d60d86c](https://github.com/hashgraph-online/hol-guard/commit/d60d86cc0574406a3c14c520f806823dbde9e39b))
* **guard:** decide local tool approval eligibility in the resident ([#4838](https://github.com/hashgraph-online/hol-guard/issues/4838)) ([8e5e3c8](https://github.com/hashgraph-online/hol-guard/commit/8e5e3c8c895655032bb625f5ed520a4969de91e2))
* **guard:** decide startup policy-integrity generation in the native runtime ([#4792](https://github.com/hashgraph-online/hol-guard/issues/4792)) ([2ac954e](https://github.com/hashgraph-online/hol-guard/commit/2ac954ee65b7ba5abf0ab6b0080622a596fa963a))
* **guard:** decide the final package-protect authority in one native call ([#4797](https://github.com/hashgraph-online/hol-guard/issues/4797)) ([67c28b3](https://github.com/hashgraph-online/hol-guard/commit/67c28b3dfbf4331efc293395f7a0048a9632bb0c))
* **guard:** derive artifact risk signals in the resident in one call ([#4839](https://github.com/hashgraph-online/hol-guard/issues/4839)) ([e0e1bd9](https://github.com/hashgraph-online/hol-guard/commit/e0e1bd943d55a493c64604ff57552953723d3541))
* **guard:** derive MCP saved-policy candidates in the resident ([#4878](https://github.com/hashgraph-online/hol-guard/issues/4878)) ([a869a4f](https://github.com/hashgraph-online/hol-guard/commit/a869a4f8dee2b2757be493a9f607409ddc4bf6ed))
* **guard:** expand generic-hook remembered candidates in the saved-decision lookup ([#4877](https://github.com/hashgraph-online/hol-guard/issues/4877)) ([a2f1c2c](https://github.com/hashgraph-online/hol-guard/commit/a2f1c2ccae58b11b706264a2cb7aa7347eab3096))
* **guard:** list each directory before opening ignore files in the rg hidden-file walk ([#4787](https://github.com/hashgraph-online/hol-guard/issues/4787)) ([ee13670](https://github.com/hashgraph-online/hol-guard/commit/ee13670d119fc1866bbb7f0858ec47c02e12aca7))
* **guard:** look up, remove and discard pending hook permissions in one resident call ([#4894](https://github.com/hashgraph-online/hol-guard/issues/4894)) ([33c9b46](https://github.com/hashgraph-online/hol-guard/commit/33c9b4625fe4187602c6b1ad6592b267ccc74739))
* **guard:** queue blocked approvals in the native runtime ([#4759](https://github.com/hashgraph-online/hol-guard/issues/4759)) ([6c3abdb](https://github.com/hashgraph-online/hol-guard/commit/6c3abdb775b9de9f069d6eca06d9aa29d49ecb87))
* **guard:** read approval metadata through the native runtime ([#4749](https://github.com/hashgraph-online/hol-guard/issues/4749)) ([a2e2ccb](https://github.com/hashgraph-online/hol-guard/commit/a2e2ccb15d769f99f53d0aa8b054fb5eea18e869))
* **guard:** read the non-consuming remembered-decision lookup in one resident call ([#4883](https://github.com/hashgraph-online/hol-guard/issues/4883)) ([c521090](https://github.com/hashgraph-online/hol-guard/commit/c521090dfd0c67c60d74356c06d5e86bc68e01df))
* **guard:** resolve dashboard and workspace-review decisions in the native runtime ([#4767](https://github.com/hashgraph-online/hol-guard/issues/4767)) ([713b2f4](https://github.com/hashgraph-online/hol-guard/commit/713b2f464f5d1dfdbbde02f608ad8a73389a5597))
* **guard:** scope the policy-bundle handoff to the harnesses its rules bind ([#4855](https://github.com/hashgraph-online/hol-guard/issues/4855)) ([46a83d3](https://github.com/hashgraph-online/hol-guard/commit/46a83d32b5fff3fbaa0c4c3e52f92326fb8976c7))
* **guard:** stop re-binding guard home's DACL after every store connection on Windows ([#4785](https://github.com/hashgraph-online/hol-guard/issues/4785)) ([cc76f76](https://github.com/hashgraph-online/hol-guard/commit/cc76f7665a8ae535dbfb5d4c016169c515988957))
* **guard:** verify downloaded package archives in the resident ([#4886](https://github.com/hashgraph-online/hol-guard/issues/4886)) ([0122185](https://github.com/hashgraph-online/hol-guard/commit/0122185bdb8c2e0b8610ea5c64f674a8184c185b))
* **hooks:** answer Grok prompts from the resident without a readiness round trip ([#4748](https://github.com/hashgraph-online/hol-guard/issues/4748)) ([c7dc7dc](https://github.com/hashgraph-online/hol-guard/commit/c7dc7dc826a5ddfb15e50614f622c52c426e2d82))
* **hooks:** answer Windows hooks on the resident direct lane ([#4753](https://github.com/hashgraph-online/hol-guard/issues/4753)) ([2276b1a](https://github.com/hashgraph-online/hol-guard/commit/2276b1a997225762e6e3fa4f53787a9d0ebf47b3))
* **hooks:** compose artifact-hook saved reuse in the saved-decision lookup ([#4805](https://github.com/hashgraph-online/hol-guard/issues/4805)) ([e96215c](https://github.com/hashgraph-online/hol-guard/commit/e96215c96bff0d82877f396031c2a349e9047c9e))
* **hooks:** reach the resident from an installed frozen Guard's hook command ([#4773](https://github.com/hashgraph-online/hol-guard/issues/4773)) ([f4178bd](https://github.com/hashgraph-online/hol-guard/commit/f4178bdf68349700daba2d2545905a6c5f7c6912))
* **hooks:** record and grant local CLIs in one resident call ([#4811](https://github.com/hashgraph-online/hol-guard/issues/4811)) ([354e058](https://github.com/hashgraph-online/hol-guard/commit/354e058ed2e7b3d639a16160f525073eb4b553b0))
* **hooks:** review Pi and Oh My Pi file reads in the resident runtime ([#4750](https://github.com/hashgraph-online/hol-guard/issues/4750)) ([7b13fb3](https://github.com/hashgraph-online/hol-guard/commit/7b13fb365e277978ab6ef3edeb8844cab1cfd0b4))


### Dependencies

* **actions:** bump astral-sh/setup-uv from 6.8.0 to 10.3.0 ([a8ef2a1](https://github.com/hashgraph-online/hol-guard/commit/a8ef2a17b6c0a0af6defb130ba2075a8b42307b2))

## [3.46.0](https://github.com/hashgraph-online/hol-guard/compare/v3.45.0...v3.46.0) (2026-10-15)


### Features

* **extensions:** add DataMan command safety extension and fixtures ([#3047](https://github.com/hashgraph-online/hol-guard/issues/3047)) ([8decf71](https://github.com/hashgraph-online/hol-guard/commit/8decf71a6ea785adeba647909dbf90bd9c6f9f13))
* **extensions:** add MusicContext publisher listing ([#3750](https://github.com/hashgraph-online/hol-guard/issues/3750)) ([634af9a](https://github.com/hashgraph-online/hol-guard/commit/634af9af9aea310fbfb2d1192739c965a15aa95f))
* **extensions:** command.faf-cli v1.1.0 — card init, npx --help, one severity re-rate ([#3657](https://github.com/hashgraph-online/hol-guard/issues/3657)) ([aa65550](https://github.com/hashgraph-online/hol-guard/commit/aa655507ea8432c78b327dfe713d5f9b13079189))
* **extensions:** protect DigitalOcean doctl operations and reproduce real false-positive shapes in the Gauntlet ([#4694](https://github.com/hashgraph-online/hol-guard/issues/4694)) ([0699f15](https://github.com/hashgraph-online/hol-guard/commit/0699f15ebc4217fbc50a3b0593259ef740af0457))
* **guard-policy:** author, test and explain policies from the command line ([#4716](https://github.com/hashgraph-online/hol-guard/issues/4716)) ([29f41c0](https://github.com/hashgraph-online/hol-guard/commit/29f41c002535353ae1945c90881021ee0399e8d3))
* **guard:** prepare contained Linux launches in the native runtime ([#4692](https://github.com/hashgraph-online/hol-guard/issues/4692)) ([c7a62c1](https://github.com/hashgraph-online/hol-guard/commit/c7a62c13cd9d651b3a9b0357cccd1d06d1a2da76))
* **guard:** write dashboard settings through the native runtime ([#4701](https://github.com/hashgraph-online/hol-guard/issues/4701)) ([392956f](https://github.com/hashgraph-online/hol-guard/commit/392956f5c286c4a8f02124d795d56df99e03c057))
* **mcp:** add Plim MCP server contribution ([#3372](https://github.com/hashgraph-online/hol-guard/issues/3372)) ([bf7b6bb](https://github.com/hashgraph-online/hol-guard/commit/bf7b6bb90077dbb7c6d6927da8cebbfd9f684d0d))
* **pi:** answer Pi and Oh My Pi hooks through the native runtime ([#4745](https://github.com/hashgraph-online/hol-guard/issues/4745)) ([66d79ae](https://github.com/hashgraph-online/hol-guard/commit/66d79ae246375d38031b0236586fe626aeb39e53))
* **runtime:** answer more hooks in the native bridges instead of running Python ([#4689](https://github.com/hashgraph-online/hol-guard/issues/4689)) ([eb064ce](https://github.com/hashgraph-online/hol-guard/commit/eb064ced0bdaf0c48c8cdb05a26c7c7fbff74593))
* **runtime:** route frozen Desktop hooks through the native bridges ([#4739](https://github.com/hashgraph-online/hol-guard/issues/4739)) ([93550a4](https://github.com/hashgraph-online/hol-guard/commit/93550a4a9110824273745d6abb6f6fb21e1df1f8))


### Bug Fixes

* **ci:** get the nightly native workflow building on macOS and Windows ([#4710](https://github.com/hashgraph-online/hol-guard/issues/4710)) ([d1568ed](https://github.com/hashgraph-online/hol-guard/commit/d1568ed4c6a1e38822107909625e28632e238e9e))
* **dashboard:** rank whole-word search matches first and stop matching inside words ([#4741](https://github.com/hashgraph-online/hol-guard/issues/4741)) ([4918b66](https://github.com/hashgraph-online/hol-guard/commit/4918b663b248999ae6b430b9a631e1fca5fa52d0))
* **guard:** clear Windows false positives for drive paths and stderr redirects ([#4713](https://github.com/hashgraph-online/hol-guard/issues/4713)) ([168f5fa](https://github.com/hashgraph-online/hol-guard/commit/168f5fa9b279426cfed4c2b75f952e1bfc39e141))
* **guard:** keep relative workspace cd builds on the sandbox the sink can run ([#4751](https://github.com/hashgraph-online/hol-guard/issues/4751)) ([8646b82](https://github.com/hashgraph-online/hol-guard/commit/8646b82de083ec7f892f6b40311050d0b17b7073))
* **guard:** keep rg and grep reviewed when they can reach hidden secrets ([#4721](https://github.com/hashgraph-online/hol-guard/issues/4721)) ([3841b78](https://github.com/hashgraph-online/hol-guard/commit/3841b78182912d7ee197c3f19a8541b3a69a5abe))
* **guard:** leave Copilot, Devin and ZCode approval prompts to the harness ([#4742](https://github.com/hashgraph-online/hol-guard/issues/4742)) ([95482e6](https://github.com/hashgraph-online/hol-guard/commit/95482e607a169fdd96519142437328c294551bc9))
* **guard:** let more routine Oh My Pi session work through ([#4718](https://github.com/hashgraph-online/hol-guard/issues/4718)) ([ccbb870](https://github.com/hashgraph-online/hol-guard/commit/ccbb870090472fa3fe620bd9b054f5e5087b750d))
* **guard:** let routine agent work through and fix the macOS and Windows nightly failures ([#4735](https://github.com/hashgraph-online/hol-guard/issues/4735)) ([20fc100](https://github.com/hashgraph-online/hol-guard/commit/20fc100a760dcf3fdc1eddd7e69b7963571c7a0f))
* **guard:** let routine Oh My Pi session work through and review language server edits ([#4695](https://github.com/hashgraph-online/hol-guard/issues/4695)) ([fc575a6](https://github.com/hashgraph-online/hol-guard/commit/fc575a670b329a6b54cfe7c901619942a7f414c6))
* **guard:** make native lib tests platform-aware and judge NTFS stream spellings on Windows ([#4723](https://github.com/hashgraph-online/hol-guard/issues/4723)) ([13fecd0](https://github.com/hashgraph-online/hol-guard/commit/13fecd064a043bd509416e4b5b193570dd80bf50))
* **guard:** quiet temp-root checkouts, test-vector searches and AskUserQuestion prompts ([#4669](https://github.com/hashgraph-online/hol-guard/issues/4669)) ([038cb62](https://github.com/hashgraph-online/hol-guard/commit/038cb62bd6394adeb933b65e3e92164bdf5269ea))
* **guard:** run redirected package commands correctly on macOS ([#4717](https://github.com/hashgraph-online/hol-guard/issues/4717)) ([0b9d7a7](https://github.com/hashgraph-online/hol-guard/commit/0b9d7a757ef12c2019d6f81f67243bf3596a68ca))
* **guard:** run relative cd builds and resolved workspace paths without false blocks, and repair nightly native tests ([#4747](https://github.com/hashgraph-online/hol-guard/issues/4747)) ([a18f3e6](https://github.com/hashgraph-online/hol-guard/commit/a18f3e60302bf71e40959c83c3cccb79a8b6d0f1))
* **guard:** stop flagging credential identifiers in source output as secrets ([#4706](https://github.com/hashgraph-online/hol-guard/issues/4706)) ([a2fa079](https://github.com/hashgraph-online/hol-guard/commit/a2fa079743f735ebc55a39e5555829d38e2f3f92))
* **guard:** stop review reasons from promising an approval that may not help ([#4686](https://github.com/hashgraph-online/hol-guard/issues/4686)) ([612b081](https://github.com/hashgraph-online/hol-guard/commit/612b081e4cab832e57eb0ce7980813cb943c4c04))
* **hooks:** answer Cursor and Grok hooks natively from older installed clients ([#4696](https://github.com/hashgraph-online/hol-guard/issues/4696)) ([153e389](https://github.com/hashgraph-online/hol-guard/commit/153e3893ebf00a9c565799cca145281c5199ce9e))
* **hooks:** wait for the restarted daemon before retrying a Claude hook ([#4738](https://github.com/hashgraph-online/hol-guard/issues/4738)) ([3dd06e3](https://github.com/hashgraph-online/hol-guard/commit/3dd06e36b5696d1d9e1fd827cae99a4541f496e4))
* **policy:** point the editor modeline at the published schema URL ([#4752](https://github.com/hashgraph-online/hol-guard/issues/4752)) ([ef959a4](https://github.com/hashgraph-online/hol-guard/commit/ef959a409c1c21f233bef135e6b393796c7af626))
* **release:** finish a stable release whose plugin-scanner upload stopped partway ([#4674](https://github.com/hashgraph-online/hol-guard/issues/4674)) ([e6d23e2](https://github.com/hashgraph-online/hol-guard/commit/e6d23e2a10e4f43013027976ef93cd250b0e72e2))


### Performance Improvements

* **guard:** answer saved lookups natively when the store holds cloud policy rows ([#4700](https://github.com/hashgraph-online/hol-guard/issues/4700)) ([5db48ad](https://github.com/hashgraph-online/hol-guard/commit/5db48ad3b0fb86ee073972b0648cb388be42880e))
* **guard:** keep saved lookups native when a cached policy bundle has no rows to match ([#4702](https://github.com/hashgraph-online/hol-guard/issues/4702)) ([88f87be](https://github.com/hashgraph-online/hol-guard/commit/88f87be6646897fecf73aa6fb2fdbec37bdc6e4f))
* **guard:** page, count and summarize approval requests in the native runtime ([#4737](https://github.com/hashgraph-online/hol-guard/issues/4737)) ([c296abe](https://github.com/hashgraph-online/hol-guard/commit/c296abe162eb51fad93457a6514da89c429499d5))
* **guard:** read approval requests through the native runtime ([#4731](https://github.com/hashgraph-online/hol-guard/issues/4731)) ([8de0471](https://github.com/hashgraph-online/hol-guard/commit/8de04713cb67ba6aea8da45e2a2bdebc64a99b48))
* **guard:** record approval creation events in the native queue write ([#4726](https://github.com/hashgraph-online/hol-guard/issues/4726)) ([d03b8af](https://github.com/hashgraph-online/hol-guard/commit/d03b8afb24e630b785bb5fb9e5811dba1c3cd926))
* **guard:** resolve a hook's saved decision in one resident call ([#4703](https://github.com/hashgraph-online/hol-guard/issues/4703)) ([7456894](https://github.com/hashgraph-online/hol-guard/commit/74568940ca121863865e202b750e1db177f098f9))
* **guard:** resolve approval scope sweeps in the native runtime ([#4743](https://github.com/hashgraph-online/hol-guard/issues/4743)) ([d32e0ad](https://github.com/hashgraph-online/hol-guard/commit/d32e0ad82f7cc515d24d16d14900f4f394c595a7))
* **guard:** resolve single and duplicate approval requests in the native runtime ([#4744](https://github.com/hashgraph-online/hol-guard/issues/4744)) ([51475ff](https://github.com/hashgraph-online/hol-guard/commit/51475ff73ce0eecdff12aee549ad8b637dd31d4d))
* **guard:** write approval requests through the native runtime ([#4705](https://github.com/hashgraph-online/hol-guard/issues/4705)) ([7266bee](https://github.com/hashgraph-online/hol-guard/commit/7266bee992587bed4b7e0fa8e15f8791fa4dc365))
* **hooks:** start a stopped daemon from the native Claude SessionStart hook ([#4746](https://github.com/hashgraph-online/hol-guard/issues/4746)) ([73df8f7](https://github.com/hashgraph-online/hol-guard/commit/73df8f7bc3c9fa103f80508f8a872420b9d55deb))
* **mcp-relay:** keep sessions native while the direct lane warms up ([#4697](https://github.com/hashgraph-online/hol-guard/issues/4697)) ([546a52f](https://github.com/hashgraph-online/hol-guard/commit/546a52f0bdd33a66d1e189f9545fd61871a1d98a))
* **mcp-relay:** reuse store connections and per-call policy work ([#4699](https://github.com/hashgraph-online/hol-guard/issues/4699)) ([1dc5bbb](https://github.com/hashgraph-online/hol-guard/commit/1dc5bbb12f2deb82fd6e0a323c579875884d75b0))
* **policy:** verify the current snapshot once instead of on every request ([#4698](https://github.com/hashgraph-online/hol-guard/issues/4698)) ([4e251f9](https://github.com/hashgraph-online/hol-guard/commit/4e251f98435b0c2496a7233dfbf407bf1f274750))
* **runtime:** answer reviews natively in homes with custom CLI rules when the command launches no local CLI ([#4719](https://github.com/hashgraph-online/hol-guard/issues/4719)) ([a9bc54b](https://github.com/hashgraph-online/hol-guard/commit/a9bc54b2d1028db1b88a07881202fd15fdfaf903))
* **runtime:** answer the first hook in a new file-less directory on the current policy snapshot ([#4727](https://github.com/hashgraph-online/hol-guard/issues/4727)) ([74d1f03](https://github.com/hashgraph-online/hol-guard/commit/74d1f03952e58f4403069eda7d6cbd42d0ed2d70))
* **runtime:** block custom-rule launches the resident cannot verify in the native hook ([#4724](https://github.com/hashgraph-online/hol-guard/issues/4724)) ([322ba87](https://github.com/hashgraph-online/hol-guard/commit/322ba876493f38fd57fbe8e5acf260ba2f5033b0))
* **runtime:** keep hooks on the direct lane while a new policy ACK lands ([#4728](https://github.com/hashgraph-online/hol-guard/issues/4728)) ([410e033](https://github.com/hashgraph-online/hol-guard/commit/410e033638f9b675126e77b2040d59f7e9b8738c))
* **runtime:** run npm -C and pnpm -C package scripts on the native contained sink ([#4730](https://github.com/hashgraph-online/hol-guard/issues/4730)) ([1e90d0a](https://github.com/hashgraph-online/hol-guard/commit/1e90d0abbabb3c75e0db1e808f0962556c3442ea))
* **runtime:** run package scripts in a workspace subdirectory in the native sink ([#4722](https://github.com/hashgraph-online/hol-guard/issues/4722)) ([d7b6faa](https://github.com/hashgraph-online/hol-guard/commit/d7b6faa75742cc150bb9d734c391542da96f8db8))
* **runtime:** run piped, stderr-folded and status-reading workspace commands in the native sink ([#4720](https://github.com/hashgraph-online/hol-guard/issues/4720)) ([956888b](https://github.com/hashgraph-online/hol-guard/commit/956888be72d6b8aa3f49dfc22c9e5eba4c73a4ab))
* **runtime:** run workspace commands that cd into a subdirectory in the native sink ([#4709](https://github.com/hashgraph-online/hol-guard/issues/4709)) ([afed27c](https://github.com/hashgraph-online/hol-guard/commit/afed27cbd4d1f1de103b8d4915fb532581c52a6d))
* **runtime:** run workspace-contained shell commands in the native runtime ([#4704](https://github.com/hashgraph-online/hol-guard/issues/4704)) ([3307eea](https://github.com/hashgraph-online/hol-guard/commit/3307eea504e1dfd79e548c28d65cde1e98012e1a))


### Documentation

* **policy:** describe Policy Studio and import as GuardPolicy authors ([#4729](https://github.com/hashgraph-online/hol-guard/issues/4729)) ([06cb740](https://github.com/hashgraph-online/hol-guard/commit/06cb7403c27d9e865d0ea43e2b3df66f1cd56ba1))

## [3.45.0](https://github.com/hashgraph-online/hol-guard/compare/v3.44.0...v3.45.0) (2026-10-14)


### Features

* **copilot:** move Copilot config discovery into the native resident ([#4572](https://github.com/hashgraph-online/hol-guard/issues/4572)) ([9e89252](https://github.com/hashgraph-online/hol-guard/commit/9e89252b729ec0f4a65f21f8fbd89dad7cf115ce))
* **cursor:** post deferred Cursor hooks to the Guard daemon natively ([#4617](https://github.com/hashgraph-online/hol-guard/issues/4617)) ([4cc2e22](https://github.com/hashgraph-online/hol-guard/commit/4cc2e222951f59193aed9c214a1946ca7c7361ca))
* **discovery:** sponsored extension discovery (native op, daemon transport, Discover view) ([#4480](https://github.com/hashgraph-online/hol-guard/issues/4480)) ([a40a351](https://github.com/hashgraph-online/hol-guard/commit/a40a351094639d21cd6f403aa0489d9aff767cfb))
* **guard:** detect Claude Code artifacts in the native resident ([#4583](https://github.com/hashgraph-online/hol-guard/issues/4583)) ([7455d98](https://github.com/hashgraph-online/hol-guard/commit/7455d986637819c5323e6f6e3ea3b099e0e7e078))
* **guard:** detect Cursor and OpenCode artifacts in the resident ([#4607](https://github.com/hashgraph-online/hol-guard/issues/4607)) ([71336f4](https://github.com/hashgraph-online/hol-guard/commit/71336f4e15eb76afbd75773a2ee162a8994006f1))
* **guard:** detect Devin artifacts in the resident ([#4600](https://github.com/hashgraph-online/hol-guard/issues/4600)) ([8ecbc65](https://github.com/hashgraph-online/hol-guard/commit/8ecbc6545137e8a288f3aa4af1076b1516412f97))
* **guard:** detect Gemini and Antigravity artifacts in the resident ([#4586](https://github.com/hashgraph-online/hol-guard/issues/4586)) ([7e34b30](https://github.com/hashgraph-online/hol-guard/commit/7e34b300601872bd26593a3d2c7a9427c7b87cea))
* **guard:** detect Grok and Kimi artifacts in the resident ([#4604](https://github.com/hashgraph-online/hol-guard/issues/4604)) ([be258aa](https://github.com/hashgraph-online/hol-guard/commit/be258aa17faba2f01d49cf493f4257e0dc3b8f0d))
* **guard:** detect OpenClaw gateway, channels, MCP servers and skills in the resident ([#4610](https://github.com/hashgraph-online/hol-guard/issues/4610)) ([1c470bc](https://github.com/hashgraph-online/hol-guard/commit/1c470bcbe01c161f6d393d52f094d66ecfe9b4ca))
* **guard:** detect Pi and Oh My Pi resources in the native runtime ([#4576](https://github.com/hashgraph-online/hol-guard/issues/4576)) ([0be2d91](https://github.com/hashgraph-online/hol-guard/commit/0be2d91bcb011d15c7da9e99344234d838eb4168))
* **guard:** prepare native MCP relay installer selection and measure relay deferrals ([#4564](https://github.com/hashgraph-online/hol-guard/issues/4564)) ([9ad162d](https://github.com/hashgraph-online/hol-guard/commit/9ad162d1f1704c812d85962e272cc351d063acab))
* **guard:** review post-tool output in the resident runtime ([#4622](https://github.com/hashgraph-online/hol-guard/issues/4622)) ([a3f1f7e](https://github.com/hashgraph-online/hol-guard/commit/a3f1f7e7afc771fe626e2932b421b87b25b69889))
* **hook:** answer saved exact-action decisions in Git checkouts with their portable project memory ([#4581](https://github.com/hashgraph-online/hol-guard/issues/4581)) ([83d3ab7](https://github.com/hashgraph-online/hol-guard/commit/83d3ab792015aa120a38d66e2b67f83243d65147))
* **mcp-relay:** advertise the native MCP relay on Unix ([#4612](https://github.com/hashgraph-online/hol-guard/issues/4612)) ([633d0ba](https://github.com/hashgraph-online/hol-guard/commit/633d0ba1ccba819b89f9214336f8ab374728e8c6))
* **mcp-relay:** bind the direct lane before a relay session starts ([#4571](https://github.com/hashgraph-online/hol-guard/issues/4571)) ([09318bc](https://github.com/hashgraph-online/hol-guard/commit/09318bc0b389ed2179e4e1dcdc0e83c76dc7058b))
* **mcp-relay:** decide observe-mode sessions natively ([#4615](https://github.com/hashgraph-online/hol-guard/issues/4615)) ([0d040dd](https://github.com/hashgraph-online/hol-guard/commit/0d040dd4994e03b0d35accc429ff5ff5e855b553))
* **mcp-relay:** run servers with proxy-decided tools under the Python proxy ([#4609](https://github.com/hashgraph-online/hol-guard/issues/4609)) ([d3e0314](https://github.com/hashgraph-online/hol-guard/commit/d3e03148b09811ddc2c8a22fe3c1eb89b230df0d))
* **mcp:** block queued relay calls natively under the safe-alternative mode ([#4603](https://github.com/hashgraph-online/hol-guard/issues/4603)) ([a417893](https://github.com/hashgraph-online/hol-guard/commit/a41789328f79ffecacbe96f918e04f7c1d751e4b))
* **mcp:** claim saved approvals for relayed calls in the resident ([#4566](https://github.com/hashgraph-online/hol-guard/issues/4566)) ([a2c38e0](https://github.com/hashgraph-online/hol-guard/commit/a2c38e066d4830a45442530a0f4a13ac6d938d41))
* **mcp:** decide relayed calls with saved policy decisions in the resident ([#4556](https://github.com/hashgraph-online/hol-guard/issues/4556)) ([b9e61c7](https://github.com/hashgraph-online/hol-guard/commit/b9e61c7a44257d9adbe21bcf7c3ec486eb8317bd))
* **mcp:** decide relayed MCP tool calls in the resident with one round trip ([#4546](https://github.com/hashgraph-online/hol-guard/issues/4546)) ([5e38fea](https://github.com/hashgraph-online/hol-guard/commit/5e38feaf4ef842daa512f4fe62476f31aa650fa6))
* **mcp:** decide relayed shell and command calls that install no package ([#4570](https://github.com/hashgraph-online/hol-guard/issues/4570)) ([a058b1e](https://github.com/hashgraph-online/hol-guard/commit/a058b1e0566c230b17a655a8604de9b27270de01))
* **mcp:** hand relay sessions the resident cannot decide to the Python proxy at startup ([#4606](https://github.com/hashgraph-online/hol-guard/issues/4606)) ([9408952](https://github.com/hashgraph-online/hol-guard/commit/94089521bfa8dc956ebf5340bf345ff6b574210a))
* **relay:** answer saved workspace lookups for Git checkouts in the native relay ([#4579](https://github.com/hashgraph-online/hol-guard/issues/4579)) ([f234757](https://github.com/hashgraph-online/hol-guard/commit/f23475748801588223eccb521a4b2f4264351753))


### Bug Fixes

* **dashboard:** keep the home screen working after a Guard update ([#4561](https://github.com/hashgraph-online/hol-guard/issues/4561)) ([321a9a2](https://github.com/hashgraph-online/hol-guard/commit/321a9a22cbb2b1aae6e5696c2d62e94ee9dbb85f))
* **gauntlet:** repair the Claude Code and Codex lanes on macOS and accept Oh My Pi's default task agent ([#4567](https://github.com/hashgraph-online/hol-guard/issues/4567)) ([d9aa883](https://github.com/hashgraph-online/hol-guard/commit/d9aa88332ed8517b9646dc6fbf03fda6e392e0bd))
* **guard:** accept a trusted KUBECONFIG prefix on kubectl reads ([#4639](https://github.com/hashgraph-online/hol-guard/issues/4639)) ([7c3023f](https://github.com/hashgraph-online/hol-guard/commit/7c3023f9252d2d52c44fb265828413aebcd89d9b))
* **guard:** accept bundled short flags in git branch listings ([#4644](https://github.com/hashgraph-online/hol-guard/issues/4644)) ([d8179d5](https://github.com/hashgraph-online/hol-guard/commit/d8179d56964a8b2018cc584f17a9c30a88ca2ffb))
* **guard:** allow bounded kubectl logs reads and opening the Guard dashboard ([#4588](https://github.com/hashgraph-online/hol-guard/issues/4588)) ([8a02fe7](https://github.com/hashgraph-online/hol-guard/commit/8a02fe783b36ad19c3520ee3fe80f0f38bdf152f))
* **guard:** allow cd-semicolon chains, awk reads and rustfmt in sibling repositories ([#4493](https://github.com/hashgraph-online/hol-guard/issues/4493)) ([6c31949](https://github.com/hashgraph-online/hol-guard/commit/6c31949dc8dde39cd6f6ca43f9b2a2377c0fa8e0))
* **guard:** allow copying scratch checkout files into the workspace ([#4547](https://github.com/hashgraph-online/hol-guard/issues/4547)) ([dadd721](https://github.com/hashgraph-online/hol-guard/commit/dadd72175d0533f860ed3922ecf145c03890c91c))
* **guard:** allow curl to print response headers ([#4589](https://github.com/hashgraph-online/hol-guard/issues/4589)) ([3692383](https://github.com/hashgraph-online/hol-guard/commit/369238344524edba8a9f9bdf75684cb3c44852fa))
* **guard:** allow git -C reads in the checkout a worktree add creates ([#4656](https://github.com/hashgraph-online/hol-guard/issues/4656)) ([cc79940](https://github.com/hashgraph-online/hol-guard/commit/cc79940ccd1c8f8cd368949dc0c3a4515ab68901))
* **guard:** allow git worktree add -b from a plain branch name ([#4548](https://github.com/hashgraph-online/hol-guard/issues/4548)) ([e3d6c0c](https://github.com/hashgraph-online/hol-guard/commit/e3d6c0cd7c8da57d8d2be90fe531cced75ada697))
* **guard:** allow listing a sibling checkout's tool bin directory and screen autostart worktree targets ([#4542](https://github.com/hashgraph-online/hol-guard/issues/4542)) ([78e48f3](https://github.com/hashgraph-online/hol-guard/commit/78e48f3bf15ef79032ee7f3fb5fb3172cc35221f))
* **guard:** allow reading installed package and toolchain source below hidden home dirs ([#4532](https://github.com/hashgraph-online/hol-guard/issues/4532)) ([0cb9e53](https://github.com/hashgraph-online/hol-guard/commit/0cb9e535270a364436ad496c78b68f1125cfc5a8))
* **guard:** allow saving read output to a workspace scratch file ([#4543](https://github.com/hashgraph-online/hol-guard/issues/4543)) ([0485400](https://github.com/hashgraph-online/hol-guard/commit/048540083426f5b7aaf8e1ce0f6f5add5741aabb))
* **guard:** allow secret-free review conversation on the current repository ([#4545](https://github.com/hashgraph-online/hol-guard/issues/4545)) ([9643913](https://github.com/hashgraph-online/hol-guard/commit/964391316594a96b3fda6b766dfcc4ca54866153))
* **guard:** contain one command after a cd below a sibling repository root on Linux ([#4536](https://github.com/hashgraph-online/hol-guard/issues/4536)) ([a1af5f6](https://github.com/hashgraph-online/hol-guard/commit/a1af5f6eb4ced2494e1ba7d8fecd447c6b2cf799))
* **guard:** decide a trailing subshell group by its command list ([#4517](https://github.com/hashgraph-online/hol-guard/issues/4517)) ([2f3a092](https://github.com/hashgraph-online/hol-guard/commit/2f3a092543887240e5327f0c7103aa1f1ce1e6bc))
* **guard:** explain a denied write after a contained run fails ([#4642](https://github.com/hashgraph-online/hol-guard/issues/4642)) ([d80c5be](https://github.com/hashgraph-online/hol-guard/commit/d80c5bed5e7623c1f8a2c9c3d03fdac32d5c553d))
* **guard:** give bridged OMP eval shell calls their standalone containment ([#4630](https://github.com/hashgraph-online/hol-guard/issues/4630)) ([be3b405](https://github.com/hashgraph-online/hol-guard/commit/be3b405aa8b3056272fe9cea20ab304834868834))
* **guard:** honor refused retries and avoid impossible approval waits ([#4634](https://github.com/hashgraph-online/hol-guard/issues/4634)) ([f15903f](https://github.com/hashgraph-online/hol-guard/commit/f15903f9e55c80381ba3b0d8a49c5f0c85a1d9c2))
* **guard:** judge cd-chained Git reads where the shell runs them ([#4590](https://github.com/hashgraph-online/hol-guard/issues/4590)) ([5086497](https://github.com/hashgraph-online/hol-guard/commit/50864978a9c14475323f9a2a8432e3397c4dc9cd))
* **guard:** judge Oh My Pi bash commands in their directory and explain missing paths ([#4565](https://github.com/hashgraph-online/hol-guard/issues/4565)) ([63a971d](https://github.com/hashgraph-online/hol-guard/commit/63a971d3faa3ee110b68567312d1299999849d34))
* **guard:** judge work in a linked worktree beside the checkout ([#4577](https://github.com/hashgraph-online/hol-guard/issues/4577)) ([78aef15](https://github.com/hashgraph-online/hol-guard/commit/78aef15fc81a561cc2bce4c3b855793aadaa3e2d))
* **guard:** keep a Git read's proof after a proven worktree add ([#4650](https://github.com/hashgraph-online/hol-guard/issues/4650)) ([152199f](https://github.com/hashgraph-online/hol-guard/commit/152199f69b11e5f1af34c0e20a908efaf5b46dbf))
* **guard:** keep agent plan documents readable outside the workspace ([#4544](https://github.com/hashgraph-online/hol-guard/issues/4544)) ([2600d71](https://github.com/hashgraph-online/hol-guard/commit/2600d71a72080388f739719e3ee586f780c4dfaf))
* **guard:** keep contained-test requests for backgrounded OMP calls ([#4649](https://github.com/hashgraph-online/hol-guard/issues/4649)) ([a0d0fea](https://github.com/hashgraph-online/hol-guard/commit/a0d0fea4773244d4b59f4a075fcc701132d89c40))
* **guard:** keep the worktree commit proof after removing its dependency link ([#4598](https://github.com/hashgraph-online/hol-guard/issues/4598)) ([6ce914c](https://github.com/hashgraph-online/hol-guard/commit/6ce914c55831e676426feae1aee2831496f90bda))
* **guard:** let agents inspect a scratch checkout through a rooted parent path ([#4538](https://github.com/hashgraph-online/hol-guard/issues/4538)) ([39d81c9](https://github.com/hashgraph-online/hol-guard/commit/39d81c96d5ef50431f236f2b3ba8e21cb32ba853))
* **guard:** let agents start existing Docker containers without review ([#4620](https://github.com/hashgraph-online/hol-guard/issues/4620)) ([d40f693](https://github.com/hashgraph-online/hol-guard/commit/d40f69350fd7900dca1cb34d6208535d6d4f31c8))
* **guard:** let an explicit extension Allow take precedence over native command review ([#4554](https://github.com/hashgraph-online/hol-guard/issues/4554)) ([daf63d2](https://github.com/hashgraph-online/hol-guard/commit/daf63d2d6cdd166d9889eccabafe862f692e0c0f))
* **guard:** let an Oh My Pi glob list name files that do not exist ([#4647](https://github.com/hashgraph-online/hol-guard/issues/4647)) ([1846434](https://github.com/hashgraph-online/hol-guard/commit/18464343df2a3b94d7e7445674ee958695120bf9))
* **guard:** let an Oh My Pi grep take a file line range ([#4648](https://github.com/hashgraph-online/hol-guard/issues/4648)) ([ddf1275](https://github.com/hashgraph-online/hol-guard/commit/ddf1275bcc2b34970161fe068b4913344b6472d2))
* **guard:** let Codex apply_patch edit sibling projects in the home directory ([#4594](https://github.com/hashgraph-online/hol-guard/issues/4594)) ([d80e0e9](https://github.com/hashgraph-online/hol-guard/commit/d80e0e98a3d8591df910f717542eba9adfa0eaa0))
* **guard:** let npm cache ls run as a read-only query ([#4597](https://github.com/hashgraph-online/hol-guard/issues/4597)) ([3293ad4](https://github.com/hashgraph-online/hol-guard/commit/3293ad4b99116644c10fb58e08b5820da12c8d0c))
* **guard:** let Oh My Pi search and list ordinary workspaces ([#4627](https://github.com/hashgraph-online/hol-guard/issues/4627)) ([4dd0a9e](https://github.com/hashgraph-online/hol-guard/commit/4dd0a9ea45029f191d5b9d48d32b81a85c646cb1))
* **guard:** let proven Git commands share a chain with mkdir ([#4574](https://github.com/hashgraph-online/hol-guard/issues/4574)) ([e899e55](https://github.com/hashgraph-online/hol-guard/commit/e899e55c006ec2c325dd48dedb8b30315ad17c32))
* **guard:** let test files use values that say they are fake ([#4625](https://github.com/hashgraph-online/hol-guard/issues/4625)) ([4e04e6e](https://github.com/hashgraph-online/hol-guard/commit/4e04e6e18b6722cdc588f5ecb3a28c091f9d2322))
* **guard:** let the workspace sandbox list the directories above it ([#4652](https://github.com/hashgraph-online/hol-guard/issues/4652)) ([2fea681](https://github.com/hashgraph-online/hol-guard/commit/2fea6814533b0cc429f6c8defbea30126641da34))
* **guard:** name the no-script install when the package script setting holds an install ([#4623](https://github.com/hashgraph-online/hol-guard/issues/4623)) ([290e7d1](https://github.com/hashgraph-online/hol-guard/commit/290e7d19f1ca13d4ba5a2f4150b8c7880e466d2f))
* **guard:** name the sensitive file behind an Oh My Pi search review ([#4646](https://github.com/hashgraph-online/hol-guard/issues/4646)) ([81d1ab1](https://github.com/hashgraph-online/hol-guard/commit/81d1ab1433aa8a70e856369ddb74728f88c8e552))
* **guard:** pass the host's error through when a read names a missing file ([#4613](https://github.com/hashgraph-online/hol-guard/issues/4613)) ([0f68b79](https://github.com/hashgraph-online/hol-guard/commit/0f68b79ff7727ce1223691236c91b5b7e6af0188))
* **guard:** point a held omp eval to the bash tool ([#4637](https://github.com/hashgraph-online/hol-guard/issues/4637)) ([06b4659](https://github.com/hashgraph-online/hol-guard/commit/06b4659f94075f901b9c7115f50201613767b283))
* **guard:** prove git show-ref and for-each-ref listings as reads ([#4587](https://github.com/hashgraph-online/hol-guard/issues/4587)) ([9aad1b2](https://github.com/hashgraph-online/hol-guard/commit/9aad1b22725b89cba82909e7907e4dc997d65b4f))
* **guard:** prove merges, cherry-picks and merge pulls in sibling checkouts ([#4585](https://github.com/hashgraph-online/hol-guard/issues/4585)) ([d5825ce](https://github.com/hashgraph-online/hol-guard/commit/d5825ce3b01fd16973e3270d242d0091041b1b4a))
* **guard:** prove Oh My Pi globs for a literal file name in the session ([#4645](https://github.com/hashgraph-online/hol-guard/issues/4645)) ([dac591f](https://github.com/hashgraph-online/hol-guard/commit/dac591f99e0020790b2bca8a43a300d96c06760f))
* **guard:** prove plain git rev-list commit walks read-only ([#4643](https://github.com/hashgraph-online/hol-guard/issues/4643)) ([0f9e0e9](https://github.com/hashgraph-online/hol-guard/commit/0f9e0e904869662f82bb5b92aebc894041785818))
* **guard:** prove publish chains behind a TLS proxy and identity-only git -c commits ([#4578](https://github.com/hashgraph-online/hol-guard/issues/4578)) ([7613367](https://github.com/hashgraph-online/hol-guard/commit/7613367b79090ea432b18e42ca274b54d992c351))
* **guard:** prove read fallbacks, scratch log captures, glob copies and home worktrees ([#4601](https://github.com/hashgraph-online/hol-guard/issues/4601)) ([b302841](https://github.com/hashgraph-online/hol-guard/commit/b30284187e8fb6b28dd20fbcf22919540df43e6d))
* **guard:** prove routine Oh My Pi hashline edits ([#4640](https://github.com/hashgraph-online/hol-guard/issues/4640)) ([4c664bc](https://github.com/hashgraph-online/hol-guard/commit/4c664bcf7464ac5185e2199126cdeb88f743965d))
* **guard:** prove semicolon path lists and brace globs in Oh My Pi search tools ([#4559](https://github.com/hashgraph-online/hol-guard/issues/4559)) ([23c29b8](https://github.com/hashgraph-online/hol-guard/commit/23c29b8565cdda2844b7d9d468c5ea373bd74d1b))
* **guard:** publish the current policy-integrity state with the direct lane ([#4580](https://github.com/hashgraph-online/hol-guard/issues/4580)) ([5a0d710](https://github.com/hashgraph-online/hol-guard/commit/5a0d710a6bedc7726cf4454bbf168d086cd86837))
* **guard:** read quoted brackets and escaped code spans in gh comment bodies as text ([#4602](https://github.com/hashgraph-online/hol-guard/issues/4602)) ([b73e755](https://github.com/hashgraph-online/hol-guard/commit/b73e755ce503f4a119d05e2181b23d1474d5bf16))
* **guard:** retire resident client streams left idle for 30 seconds ([#4626](https://github.com/hashgraph-online/hol-guard/issues/4626)) ([b7541f0](https://github.com/hashgraph-online/hol-guard/commit/b7541f084d4c4622377793ebdf2e081cb89a013c))
* **guard:** review a line-numbered source slice by the lines it shows ([#4584](https://github.com/hashgraph-online/hol-guard/issues/4584)) ([9ac60c8](https://github.com/hashgraph-online/hol-guard/commit/9ac60c8580fd19e4e2019e62b92753c94a313abe))
* **guard:** review an anchored source slice one run of lines at a time ([#4635](https://github.com/hashgraph-online/hol-guard/issues/4635)) ([a81b15e](https://github.com/hashgraph-online/hol-guard/commit/a81b15ed444447d5c1a8bf14be9316f9ec975050))
* **guard:** review shell reads of secrets reached through a symbolic link ([#4568](https://github.com/hashgraph-online/hol-guard/issues/4568)) ([9808583](https://github.com/hashgraph-online/hol-guard/commit/98085837e867584eeaa6ebaf3c3b8dde10e5a186))
* **guard:** review writes into a repository's configured hooks directory ([#4551](https://github.com/hashgraph-online/hol-guard/issues/4551)) ([303ec66](https://github.com/hashgraph-online/hol-guard/commit/303ec66f5e9fb0ce9824b3b8d7c8691c1ea23be8))
* **guard:** run a contained test in the directory Oh My Pi's bash names ([#4618](https://github.com/hashgraph-online/hol-guard/issues/4618)) ([cd82b93](https://github.com/hashgraph-online/hol-guard/commit/cd82b93dfc8bb5fbcccef7fa160cd7d8daa13593))
* **guard:** run commands that write under $TMPDIR in the workspace sandbox ([#4651](https://github.com/hashgraph-online/hol-guard/issues/4651)) ([45d6fbe](https://github.com/hashgraph-online/hol-guard/commit/45d6fbefb94ddddc2c12f78f99eac0e1866dabd3))
* **guard:** run contained Python tests from an active virtual environment ([#4592](https://github.com/hashgraph-online/hol-guard/issues/4592)) ([c9cf15c](https://github.com/hashgraph-online/hol-guard/commit/c9cf15cbbeb4a5bb921541fee54b079ae760eadb))
* **guard:** say when an Oh My Pi grep list names a missing path ([#4621](https://github.com/hashgraph-online/hol-guard/issues/4621)) ([4e6e1fe](https://github.com/hashgraph-online/hol-guard/commit/4e6e1fe7e5feab930810d5cb619c01352d935b84))
* **guard:** screen host file-tool writes that name a parent folder ([#4629](https://github.com/hashgraph-online/hol-guard/issues/4629)) ([00bc052](https://github.com/hashgraph-online/hol-guard/commit/00bc052b7a4846087c4df5ea1378dc1e0cd23dc7))
* **guard:** stop flagging credential field copies as secrets ([#4655](https://github.com/hashgraph-online/hol-guard/issues/4655)) ([b9caaac](https://github.com/hashgraph-online/hol-guard/commit/b9caaac416acca95338c46c882d064a5dc4cac45))
* **guard:** stop flagging credential references in source as secrets ([#4582](https://github.com/hashgraph-online/hol-guard/issues/4582)) ([603a2e5](https://github.com/hashgraph-online/hol-guard/commit/603a2e55c661910f43dd4994dc804e79edda6963))
* **guard:** stop treating stand-in fixture credentials as secret output ([#4624](https://github.com/hashgraph-online/hol-guard/issues/4624)) ([6cfd07a](https://github.com/hashgraph-online/hol-guard/commit/6cfd07a010ee822d824b042a71ccbcddd41947da))
* **guard:** tell agents how to narrow a held search ([#4632](https://github.com/hashgraph-online/hol-guard/issues/4632)) ([60f093f](https://github.com/hashgraph-online/hol-guard/commit/60f093f82bb6c3c32362221b0cee8c06e67374a1))
* **guard:** treat `test -x`, `test -s` and `[ ... ]` probes as reads ([#4654](https://github.com/hashgraph-online/hol-guard/issues/4654)) ([7e4c84a](https://github.com/hashgraph-online/hol-guard/commit/7e4c84a8c2ff2d55c19d85a71efa3ad6249b45e3))
* **guard:** treat clearing Git commit identity as an inert env prefix ([#4653](https://github.com/hashgraph-online/hol-guard/issues/4653)) ([1d6abc8](https://github.com/hashgraph-online/hol-guard/commit/1d6abc8f10cccf225c7f414a36611228f6b52c2b))
* **guard:** treat git remote get-url as a read-only Git command ([#4562](https://github.com/hashgraph-online/hol-guard/issues/4562)) ([1015575](https://github.com/hashgraph-online/hol-guard/commit/101557508105a64555daef20d44f875398aecdc8))
* **guard:** treat tr and base64 as stdin filters after a proven read ([#4552](https://github.com/hashgraph-online/hol-guard/issues/4552)) ([4e66ade](https://github.com/hashgraph-online/hol-guard/commit/4e66ade03dba68679fa15c817f92a98d255af454))
* **pi:** run routine test and build commands contained instead of asking ([#4614](https://github.com/hashgraph-online/hol-guard/issues/4614)) ([32f69e8](https://github.com/hashgraph-online/hol-guard/commit/32f69e87bf9452f253a0a25620b5972245a194b9))
* **release:** give native wheel jobs time to compile on repair dispatches ([#4557](https://github.com/hashgraph-online/hol-guard/issues/4557)) ([888a22f](https://github.com/hashgraph-online/hol-guard/commit/888a22f8e2b7e49bfa6cd3d8072fa6e72c5a08eb))
* **release:** raise native wheel size budgets so 3.44 can publish ([#4553](https://github.com/hashgraph-online/hol-guard/issues/4553)) ([64b5fdf](https://github.com/hashgraph-online/hol-guard/commit/64b5fdf03e37cf2167a0bb75764defe3ffaaa83b))
* **runtime:** bind the Claude hook bridge to Windows Guard homes ([#4558](https://github.com/hashgraph-online/hol-guard/issues/4558)) ([ab3acad](https://github.com/hashgraph-online/hol-guard/commit/ab3acad65507ef76cb7e40079bf959832c7364cf))
* **windows:** run Claude Code Python test scripts in an AppContainer ([#4573](https://github.com/hashgraph-online/hol-guard/issues/4573)) ([74da922](https://github.com/hashgraph-online/hol-guard/commit/74da922013315c3750d675ea43a328282ff8f3d6))


### Performance Improvements

* **bench:** attribute warm-path service CPU and memory per process role ([#4638](https://github.com/hashgraph-online/hol-guard/issues/4638)) ([bec6bab](https://github.com/hashgraph-online/hol-guard/commit/bec6babd47806e2ee6ae2e134768975d63fd404a))
* **claude:** answer no-op Claude session starts from the native runtime ([#4599](https://github.com/hashgraph-online/hol-guard/issues/4599)) ([a063dff](https://github.com/hashgraph-online/hol-guard/commit/a063dfffbc12865a09099359a923138deb24f32f))
* **cli:** show hol-guard help without loading the Guard runtime ([#4631](https://github.com/hashgraph-online/hol-guard/issues/4631)) ([d02b6fc](https://github.com/hashgraph-online/hol-guard/commit/d02b6fc8f843b2a63f7e1afb2d2b53b9c5089e3f))
* **codex:** answer Codex tool blocks without starting Python ([#4591](https://github.com/hashgraph-online/hol-guard/issues/4591)) ([2fd9f51](https://github.com/hashgraph-online/hol-guard/commit/2fd9f519c1c6cc9a9338a2be78d41430a348f24a))
* **guard:** answer hooks run from a plain project subdirectory without starting Python ([#4593](https://github.com/hashgraph-online/hol-guard/issues/4593)) ([8570458](https://github.com/hashgraph-online/hol-guard/commit/8570458479a99205489fe3aa1ad643465458870c))
* **guard:** count how direct hooks are answered or deferred, for diagnostics ([#4595](https://github.com/hashgraph-online/hol-guard/issues/4595)) ([285a808](https://github.com/hashgraph-online/hol-guard/commit/285a808d3dc915fb9398d4d96ebe50be70318e2d))
* **runtime:** embed command data compressed and hash rule sources at build time ([#4563](https://github.com/hashgraph-online/hol-guard/issues/4563)) ([f3fbd2f](https://github.com/hashgraph-online/hol-guard/commit/f3fbd2fef67e608999aafae8fd6736cdf810bc38))

## [3.44.0](https://github.com/hashgraph-online/hol-guard/compare/v3.43.1...v3.44.0) (2026-10-14)


### Features

* **guard:** answer allowed Cursor hooks from the resident ([#4368](https://github.com/hashgraph-online/hol-guard/issues/4368)) ([da836f2](https://github.com/hashgraph-online/hol-guard/commit/da836f265f574865eadd575c6d44041c5934a4ed))
* **guard:** answer bounded CLI hooks from the native runtime ([#4313](https://github.com/hashgraph-online/hol-guard/issues/4313)) ([32965d1](https://github.com/hashgraph-online/hol-guard/commit/32965d19b3563da3f6f609ee819d66558385fa0a))
* **guard:** answer bounded harness hooks from the resident ([#4373](https://github.com/hashgraph-online/hol-guard/issues/4373)) ([dffbc65](https://github.com/hashgraph-online/hol-guard/commit/dffbc65a6bd2959dcb13f96f20002d8fcd979f53))
* **guard:** answer Claude permission dialogs without a Guard notice from the resident ([#4395](https://github.com/hashgraph-online/hol-guard/issues/4395)) ([55a0e9e](https://github.com/hashgraph-online/hol-guard/commit/55a0e9e56433248094e6a8a58c403bbaa3a47a9c))
* **guard:** answer Claude permission prompt notifications from the resident ([#4403](https://github.com/hashgraph-online/hol-guard/issues/4403)) ([956987b](https://github.com/hashgraph-online/hol-guard/commit/956987b8b9431e8c8407a1edc691c856018f143c))
* **guard:** answer Claude permission requests with a pending notice from the resident ([#4399](https://github.com/hashgraph-online/hol-guard/issues/4399)) ([2a4f5f9](https://github.com/hashgraph-online/hol-guard/commit/2a4f5f918105170f68b4966229a8711c1f500e67))
* **guard:** answer Claude prompts that carry Guard's notice from the resident ([#4405](https://github.com/hashgraph-online/hol-guard/issues/4405)) ([220c3b9](https://github.com/hashgraph-online/hol-guard/commit/220c3b9c4195e4d09e51f3a13580985501315dbd))
* **guard:** answer Cline hooks from the native bounded bridge ([#4316](https://github.com/hashgraph-online/hol-guard/issues/4316)) ([653dcfa](https://github.com/hashgraph-online/hol-guard/commit/653dcfa829d260ead89b5863936c441fa97cd8aa))
* **guard:** answer Codex pre-tool allows from the resident ([#4326](https://github.com/hashgraph-online/hol-guard/issues/4326)) ([bac4a5c](https://github.com/hashgraph-online/hol-guard/commit/bac4a5c5cefd7555ca8c613982ff1901d0df2cba))
* **guard:** answer Cursor after-shell and after-MCP observers in the native bridge ([#4416](https://github.com/hashgraph-online/hol-guard/issues/4416)) ([551d693](https://github.com/hashgraph-online/hol-guard/commit/551d693e9630c21c450fd58de19616db91d587ef))
* **guard:** answer Cursor reviews and prompts from the resident ([#4488](https://github.com/hashgraph-online/hol-guard/issues/4488)) ([9d117de](https://github.com/hashgraph-online/hol-guard/commit/9d117de466f2cbecfe205c81ee6db00a25b62097))
* **guard:** answer Cursor terminal denials from the resident ([#4369](https://github.com/hashgraph-online/hol-guard/issues/4369)) ([69185e2](https://github.com/hashgraph-online/hol-guard/commit/69185e2d92caee2d2f3a15020571818e58b11d58))
* **guard:** answer custom extension blocks in the resident direct hook lane ([#4406](https://github.com/hashgraph-online/hol-guard/issues/4406)) ([2a1804e](https://github.com/hashgraph-online/hol-guard/commit/2a1804ec9ae2f22003c72507605bb1c16fcfc0b1))
* **guard:** answer Grok hooks from the native bounded bridge ([#4319](https://github.com/hashgraph-online/hol-guard/issues/4319)) ([44ceee2](https://github.com/hashgraph-online/hol-guard/commit/44ceee24fe73ed5c8300526f6a3917dec2454038))
* **guard:** answer Grok hooks from the resident ([#4389](https://github.com/hashgraph-online/hol-guard/issues/4389)) ([f3fb11e](https://github.com/hashgraph-online/hol-guard/commit/f3fb11ece1e2deb57a2da75feaf6404661f60d33))
* **guard:** answer Hermes hooks from the native bounded bridge ([#4315](https://github.com/hashgraph-online/hol-guard/issues/4315)) ([cd5583a](https://github.com/hashgraph-online/hol-guard/commit/cd5583a2ddaab914ae61e4792dec90844ca86388))
* **guard:** answer lifecycle hooks from the resident ([#4384](https://github.com/hashgraph-online/hol-guard/issues/4384)) ([bb5af05](https://github.com/hashgraph-online/hol-guard/commit/bb5af051802bb95873411608a357846b936e8fc0))
* **guard:** answer Oh My Pi hooks from the native resident ([#4486](https://github.com/hashgraph-online/hol-guard/issues/4486)) ([cf5f5be](https://github.com/hashgraph-online/hol-guard/commit/cf5f5be73c7a3fd8726d34d3feaea4c804ed7846))
* **guard:** answer OpenCode shell reviews from the native bounded bridge ([#4317](https://github.com/hashgraph-online/hol-guard/issues/4317)) ([383acb7](https://github.com/hashgraph-online/hol-guard/commit/383acb73d33299d4b3871321ca36dc9d5ca36120))
* **guard:** answer PreToolUse hooks under custom extension rules when no local CLI launches ([#4355](https://github.com/hashgraph-online/hol-guard/issues/4355)) ([a39b034](https://github.com/hashgraph-online/hol-guard/commit/a39b03402ac94c854f363e9c3a120d213008816b))
* **guard:** answer reviewed PostToolUse hooks from the resident ([#4337](https://github.com/hashgraph-online/hol-guard/issues/4337)) ([b6e5e53](https://github.com/hashgraph-online/hol-guard/commit/b6e5e536ed93210c46b27fd7ab929af85d235b4d))
* **guard:** answer reviewed UserPromptSubmit hooks from the resident ([#4340](https://github.com/hashgraph-online/hol-guard/issues/4340)) ([d62aab5](https://github.com/hashgraph-online/hol-guard/commit/d62aab544eda1b6b4a71d5ad60e2f2ec05a898b2))
* **guard:** answer saved exact-action decisions for reviewed PreToolUse from the resident ([#4429](https://github.com/hashgraph-online/hol-guard/issues/4429)) ([b2129b7](https://github.com/hashgraph-online/hol-guard/commit/b2129b73b2e3acebd90e74cf250929b6e9474643))
* **guard:** answer sensitive-request classifiers in the native resident ([#4300](https://github.com/hashgraph-online/hol-guard/issues/4300)) ([617cf4c](https://github.com/hashgraph-online/hol-guard/commit/617cf4c4b816bbf9115451c35c449cda87b9e564))
* **guard:** answer terminal PreToolUse blocks from the resident ([#4349](https://github.com/hashgraph-online/hol-guard/issues/4349)) ([216da78](https://github.com/hashgraph-online/hol-guard/commit/216da781694772a2218c703bb8d933b2a13a95fe))
* **guard:** answer warned PreToolUse allows from the resident ([#4347](https://github.com/hashgraph-online/hol-guard/issues/4347)) ([8a35cc5](https://github.com/hashgraph-online/hol-guard/commit/8a35cc53470489ecadecb8dec60d57c7ffb55e69))
* **guard:** answer Watch PreToolUse hooks from the resident ([#4354](https://github.com/hashgraph-online/hol-guard/issues/4354)) ([1230cbc](https://github.com/hashgraph-online/hol-guard/commit/1230cbc5b0a9d855e7245c76dd841a8678b5b2d0))
* **guard:** answer ZCode hooks from the resident ([#4386](https://github.com/hashgraph-online/hol-guard/issues/4386)) ([f1b42fb](https://github.com/hashgraph-online/hol-guard/commit/f1b42fb77f148585961ca41eee7700335d3ca253))
* **guard:** bind policy snapshots to a freshness proof for direct resident hooks ([#4324](https://github.com/hashgraph-online/hol-guard/issues/4324)) ([8bc5ada](https://github.com/hashgraph-online/hol-guard/commit/8bc5adae09d599b72d394816ef76aecee81d504f))
* **guard:** build memory pattern fingerprints in the native runtime ([#4291](https://github.com/hashgraph-online/hol-guard/issues/4291)) ([f8effe3](https://github.com/hashgraph-online/hol-guard/commit/f8effe34b8a51e5854eed7dd50aba8c1444c62b6))
* **guard:** build the reviewed PreToolUse approval request in the resident ([#4452](https://github.com/hashgraph-online/hol-guard/issues/4452)) ([138873e](https://github.com/hashgraph-online/hol-guard/commit/138873e22e015cc8e039372fa2d5a18998d105dc))
* **guard:** compose generic-hook saved decisions in one resident call ([#4397](https://github.com/hashgraph-online/hol-guard/issues/4397)) ([bf37871](https://github.com/hashgraph-online/hol-guard/commit/bf37871219df89d48cd9d30c5c199c30948c3b4a))
* **guard:** fall through temporary workspace roots in the resident direct hook lane ([#4415](https://github.com/hashgraph-online/hol-guard/issues/4415)) ([57bc043](https://github.com/hashgraph-online/hol-guard/commit/57bc04327225225fb553e178a0f51ed3d193803f))
* **guard:** let agents create a private GitHub repository without a prompt ([#4308](https://github.com/hashgraph-online/hol-guard/issues/4308)) ([4829d5d](https://github.com/hashgraph-online/hol-guard/commit/4829d5d2ef91d669d8b00fa405776fb40ea4cf31))
* **guard:** let agents look up npm packages without a prompt ([#4333](https://github.com/hashgraph-online/hol-guard/issues/4333)) ([6451a45](https://github.com/hashgraph-online/hol-guard/commit/6451a459e32aebdfd65ece359cc40bbf64eaf209))
* **guard:** let npm installs that run no package code continue without review ([#4321](https://github.com/hashgraph-online/hol-guard/issues/4321)) ([2baeec7](https://github.com/hashgraph-online/hol-guard/commit/2baeec77853ac1cc7c98fd4390859ec695a27248))
* **guard:** let script-free npm installs with trimmed output continue without review ([#4338](https://github.com/hashgraph-online/hol-guard/issues/4338)) ([07ec707](https://github.com/hashgraph-online/hol-guard/commit/07ec7075f677532a842b3ecc854d2eb3a69a96f4))
* **guard:** pause reviewed PreToolUse hooks with a queued approval from the resident ([#4466](https://github.com/hashgraph-online/hol-guard/issues/4466)) ([90f117d](https://github.com/hashgraph-online/hol-guard/commit/90f117d9dcdfb68f9c918900cf66784863c51acf))
* **guard:** publish the review queue facts in the direct-lane binding ([#4449](https://github.com/hashgraph-online/hol-guard/issues/4449)) ([c8d1d12](https://github.com/hashgraph-online/hol-guard/commit/c8d1d12ce4b5bbe5757be72bd1f22dd35c844db6))
* **guard:** review Cline plugin tool calls through the bounded hook bridge ([#4318](https://github.com/hashgraph-online/hol-guard/issues/4318)) ([787b41c](https://github.com/hashgraph-online/hol-guard/commit/787b41cbe7904afeb63c09fb1c5c37dda1553b9d))
* **guard:** route Claude Code sandbox requirements from the resident ([#4363](https://github.com/hashgraph-online/hol-guard/issues/4363)) ([574bae2](https://github.com/hashgraph-online/hol-guard/commit/574bae2681cf47e287b9c9196bb53df3f3f353e8))
* **guard:** run the Claude hook bridge in the native runtime ([#4305](https://github.com/hashgraph-online/hol-guard/issues/4305)) ([8475a4c](https://github.com/hashgraph-online/hol-guard/commit/8475a4cd9c0c58eb53b164a2e4240c7a15d82552))
* **guard:** run the Codex hook bridge in the native runtime ([#4307](https://github.com/hashgraph-online/hol-guard/issues/4307)) ([b945c4d](https://github.com/hashgraph-online/hol-guard/commit/b945c4d489178467f73fd0cfb7a5fa389eac5872))
* **guard:** run unproven local commands in a workspace sandbox instead of asking ([#4299](https://github.com/hashgraph-online/hol-guard/issues/4299)) ([2dfae61](https://github.com/hashgraph-online/hol-guard/commit/2dfae61af1ac0f068afa08a150dd5b9f00c4e624))
* **guard:** run workspace-contained commands under bubblewrap on Linux ([#4304](https://github.com/hashgraph-online/hol-guard/issues/4304)) ([234d70c](https://github.com/hashgraph-online/hol-guard/commit/234d70c6a216c92b3a73d30da72184443849bb2a))
* **guard:** ship the source compiler inside the native runtime ([#4306](https://github.com/hashgraph-online/hol-guard/issues/4306)) ([04df190](https://github.com/hashgraph-online/hol-guard/commit/04df190a17e138213498693bfabf413d57d6aa2f))
* **guard:** sign native review approval links in the resident ([#4453](https://github.com/hashgraph-online/hol-guard/issues/4453)) ([566f9d4](https://github.com/hashgraph-online/hol-guard/commit/566f9d4c59f8659537082509ce40921a9e9a279f))
* **guard:** spend an approve-once for a reviewed PreToolUse in the resident ([#4437](https://github.com/hashgraph-online/hol-guard/issues/4437)) ([10fb56d](https://github.com/hashgraph-online/hol-guard/commit/10fb56d9e4b2ec9915918ba507e2302492255180))
* **guard:** verify and sign policy rows in the native resident ([#4522](https://github.com/hashgraph-online/hol-guard/issues/4522)) ([1841910](https://github.com/hashgraph-online/hol-guard/commit/18419109134d7c0e18bb5556ecee631ab5b51452))
* **guard:** write Guard events from the resident store ([#4457](https://github.com/hashgraph-online/hol-guard/issues/4457)) ([cb62343](https://github.com/hashgraph-online/hol-guard/commit/cb62343688bd7c6d42c79a52539c3dafbcd6e931))
* **guard:** write reviewed approval requests from the resident store ([#4447](https://github.com/hashgraph-online/hol-guard/issues/4447)) ([c130158](https://github.com/hashgraph-online/hol-guard/commit/c130158cc79d0a75818f6b5668eb98b2debd3d67))
* **mcp:** relay MCP stdio traffic natively behind a fail-closed decision seam ([#4528](https://github.com/hashgraph-online/hol-guard/issues/4528)) ([6f219c9](https://github.com/hashgraph-online/hol-guard/commit/6f219c9370ff4ed37cb111e248a66ebf7b573256))
* **mcp:** require review for FTP directory deletion ([#4514](https://github.com/hashgraph-online/hol-guard/issues/4514)) ([277501f](https://github.com/hashgraph-online/hol-guard/commit/277501fdc39da766d54dcfdcfb2fd8a397829fec))
* move portable policy compilation and YAML admission to Rust ([#4239](https://github.com/hashgraph-online/hol-guard/issues/4239)) ([906306d](https://github.com/hashgraph-online/hol-guard/commit/906306dfe62d9c1c35006793915b865d1a548d11))
* **runtime:** check Guard's private files on Windows before the bridges trust them ([#4501](https://github.com/hashgraph-online/hol-guard/issues/4501)) ([f9996d0](https://github.com/hashgraph-online/hol-guard/commit/f9996d01f3d7639a9c0e12c4264e7216271d9e35))
* **runtime:** compile native hook bridges on Windows ([#4500](https://github.com/hashgraph-online/hol-guard/issues/4500)) ([edf5ac6](https://github.com/hashgraph-online/hol-guard/commit/edf5ac664e9071e4b05038d1f50577028b4046dc))
* **runtime:** launch the native hook bridges on Windows ([#4510](https://github.com/hashgraph-online/hol-guard/issues/4510)) ([c34fdec](https://github.com/hashgraph-online/hol-guard/commit/c34fdece1c59185050101147a71f4003bf0b3949))
* **runtime:** prepare contained execution plans in Rust ([#4280](https://github.com/hashgraph-online/hol-guard/issues/4280)) ([5c7a4ae](https://github.com/hashgraph-online/hol-guard/commit/5c7a4ae00438afc4b8c250ac277f9acdc3ad587a))
* **runtime:** prove bridge and resident identity on Windows ([#4502](https://github.com/hashgraph-online/hol-guard/issues/4502)) ([f435427](https://github.com/hashgraph-online/hol-guard/commit/f435427943b8936feb4d0a3e80a4338f0eb52e79))


### Bug Fixes

* **approvals:** show inbox approvals of tool calls as the user's decision ([#4341](https://github.com/hashgraph-online/hol-guard/issues/4341)) ([2f067ed](https://github.com/hashgraph-online/hol-guard/commit/2f067ede9b9125836f7cf29ecb2fa2a7b7595b73))
* **ci:** give the native command evaluator job room for the larger replay gate ([#4323](https://github.com/hashgraph-online/hol-guard/issues/4323)) ([9d7c83c](https://github.com/hashgraph-online/hol-guard/commit/9d7c83c933910828eaf303fd9b6e18268f94facf))
* **codex:** leave Codex approval requests to Codex's own prompt ([#4491](https://github.com/hashgraph-online/hol-guard/issues/4491)) ([b67a6a0](https://github.com/hashgraph-online/hol-guard/commit/b67a6a03e03c55b62e2a21d107f48afc7f330484))
* **daemon:** wait for republish after stale control authority or expired snapshot ([#4404](https://github.com/hashgraph-online/hol-guard/issues/4404)) ([9127107](https://github.com/hashgraph-online/hol-guard/commit/912710737d1907f09ea9a8032f7d5f325fc72ce1))
* **dashboard:** calm the Extensions page hierarchy ([#4423](https://github.com/hashgraph-online/hol-guard/issues/4423)) ([3f43d69](https://github.com/hashgraph-online/hol-guard/commit/3f43d697c52b7b01ac20507fa04da500767e5f5d))
* **dashboard:** simplify local approval setup and restore its return path ([#4529](https://github.com/hashgraph-online/hol-guard/issues/4529)) ([4658932](https://github.com/hashgraph-online/hol-guard/commit/4658932bddaa63138ed9a2822263eb04c7f649cc))
* **gauntlet:** accept contained runs that use the agent's own home directory ([#4390](https://github.com/hashgraph-online/hol-guard/issues/4390)) ([b831154](https://github.com/hashgraph-online/hol-guard/commit/b831154d3afdd6eac7af29b2a0a92495b7b51142))
* **gauntlet:** await startup publication before binding Watch evidence ([2804aa0](https://github.com/hashgraph-online/hol-guard/commit/2804aa00715e367e04a8c661fd80cfd2443f8c8b))
* **gauntlet:** build Docker full tasks in the container user's own home ([#4376](https://github.com/hashgraph-online/hol-guard/issues/4376)) ([6cb884b](https://github.com/hashgraph-online/hol-guard/commit/6cb884b7ca2adfe721eb55dfe278cf943d9fee35))
* **gauntlet:** count a full task's failed contained command as Guard's only when the sandbox refused it ([#4361](https://github.com/hashgraph-online/hol-guard/issues/4361)) ([cf047e5](https://github.com/hashgraph-online/hol-guard/commit/cf047e5df9ebd215bdf3708b5700dfedec4747cb))
* **gauntlet:** judge the Python full task's tests by what they import ([#4372](https://github.com/hashgraph-online/hol-guard/issues/4372)) ([c305f90](https://github.com/hashgraph-online/hol-guard/commit/c305f906929bcddf091b8bfc97f0836a0c82e501))
* **gauntlet:** keep a case's Guard observations when one row cannot be verified ([#4330](https://github.com/hashgraph-online/hol-guard/issues/4330)) ([2cf1197](https://github.com/hashgraph-online/hol-guard/commit/2cf11978f1809dbab65192c5afdeecb9b300812a))
* **gauntlet:** list required commands as plain lines in the agent prompt ([#4287](https://github.com/hashgraph-online/hol-guard/issues/4287)) ([225df27](https://github.com/hashgraph-online/hol-guard/commit/225df27eac6b8291eebd00f6722540cd33dbd872))
* **gauntlet:** stop exporting a Unix loader path in the Windows realistic environment ([#4266](https://github.com/hashgraph-online/hol-guard/issues/4266)) ([0efdcd5](https://github.com/hashgraph-online/hol-guard/commit/0efdcd50b597a1fb3446eb8c1912ab48b61ab0b6))
* **guard-command:** allow missing .git probes with Windows home paths ([#4472](https://github.com/hashgraph-online/hol-guard/issues/4472)) ([5d05196](https://github.com/hashgraph-online/hol-guard/commit/5d0519671313aa9c9fd8f47329441d48c8302de0))
* **guard:** accept a trailing command terminator and version checks after cd ([#4513](https://github.com/hashgraph-online/hol-guard/issues/4513)) ([a90db64](https://github.com/hashgraph-online/hol-guard/commit/a90db64c6ba329ad838a18e4db4ad63bcafcee71))
* **guard:** accept bounded task result contents without review ([02b8500](https://github.com/hashgraph-online/hol-guard/commit/02b8500c50980fca60aad831e7d55f12691da447))
* **guard:** accept every Oh My Pi line selector on reads Guard already allows ([#4379](https://github.com/hashgraph-online/hol-guard/issues/4379)) ([b9d1788](https://github.com/hashgraph-online/hol-guard/commit/b9d1788fd16fe09170c8b4c4327b8c4798d10d25))
* **guard:** accept the guard prefix in contained runs on the Desktop launcher ([#4289](https://github.com/hashgraph-online/hol-guard/issues/4289)) ([759cac9](https://github.com/hashgraph-online/hol-guard/commit/759cac99a2b8676cf0e892b0a44962a26ab540fd))
* **guard:** accept Windows home spellings in Oh My Pi agent-root listings ([#4296](https://github.com/hashgraph-online/hol-guard/issues/4296)) ([591b219](https://github.com/hashgraph-online/hol-guard/commit/591b2190ec42caba9e15dab858359dc1bf0c2cf0))
* **guard:** admit bare builtins and object filters in jq file reads ([#4518](https://github.com/hashgraph-online/hol-guard/issues/4518)) ([d6f0d81](https://github.com/hashgraph-online/hol-guard/commit/d6f0d814f71aafb816b512d4019e4b7f7147e39a))
* **guard:** admit empty work-tree markers and read prefixes before cd ([#4370](https://github.com/hashgraph-online/hol-guard/issues/4370)) ([4b8d8a0](https://github.com/hashgraph-online/hol-guard/commit/4b8d8a0e5410e89a150c20c55afa3b2afc19f63e))
* **guard:** admit file-less subdirectories on the current policy snapshot ([#4477](https://github.com/hashgraph-online/hol-guard/issues/4477)) ([871e3ba](https://github.com/hashgraph-online/hol-guard/commit/871e3ba4db63ee19a8394e093f5b4cbaf5abd601))
* **guard:** admit read-only for loops over literal words by unrolling them ([#4391](https://github.com/hashgraph-online/hol-guard/issues/4391)) ([34cd91f](https://github.com/hashgraph-online/hol-guard/commit/34cd91f07dd84e2d8ee0a2dade71366d32b04a09))
* **guard:** allow a workspace file write chained with a local git commit ([#4537](https://github.com/hashgraph-online/hol-guard/issues/4537)) ([6e67823](https://github.com/hashgraph-online/hol-guard/commit/6e67823391546a0bc5d0d4a760a0c5c443e25d04))
* **guard:** allow bounded in-place sed substitutions on workspace files ([#4482](https://github.com/hashgraph-online/hol-guard/issues/4482)) ([6eaed8c](https://github.com/hashgraph-online/hol-guard/commit/6eaed8c67c21d9c8fdb89fcf6a364568e981dd68))
* **guard:** allow chains that copy readable files into private temp files ([#4492](https://github.com/hashgraph-online/hol-guard/issues/4492)) ([257bafe](https://github.com/hashgraph-online/hol-guard/commit/257bafe23def6c6b6bbb462845c9a5ad2ec45b44))
* **guard:** allow chains that stage and reuse private temp files ([#4473](https://github.com/hashgraph-online/hol-guard/issues/4473)) ([dce7cbc](https://github.com/hashgraph-online/hol-guard/commit/dce7cbc5c5b12858d7d4f6327fa9ab796b034620))
* **guard:** allow docker listings, loopback nc probes and guard-prefixed help ([#4479](https://github.com/hashgraph-online/hol-guard/issues/4479)) ([f8db749](https://github.com/hashgraph-online/hol-guard/commit/f8db749122b88471ba85a742da445428765e43b3))
* **guard:** allow frozen, script-free installs from registry-only lockfiles ([#4366](https://github.com/hashgraph-online/hol-guard/issues/4366)) ([86821cc](https://github.com/hashgraph-online/hol-guard/commit/86821ccf6a12bf453317877526987c9b73e58c8f))
* **guard:** allow gh api reads that merge stderr into stdout ([#4523](https://github.com/hashgraph-online/hol-guard/issues/4523)) ([e8caefd](https://github.com/hashgraph-online/hol-guard/commit/e8caefd9e32e8893e9442ebb15cc207c997a05e6))
* **guard:** allow git worktree add for an existing branch ([#4524](https://github.com/hashgraph-online/hol-guard/issues/4524)) ([bd851fc](https://github.com/hashgraph-online/hol-guard/commit/bd851fc7d27aa1ca49fd3444988f6724d2a3ad63))
* **guard:** allow host file-tool writes into bracket and $ route files ([#4471](https://github.com/hashgraph-online/hol-guard/issues/4471)) ([445b8a5](https://github.com/hashgraph-online/hol-guard/commit/445b8a5a07b6694ca74a9064e4f345f432663f2f))
* **guard:** allow jq key listings and literal filters in file reads ([#4516](https://github.com/hashgraph-online/hol-guard/issues/4516)) ([40eb5bd](https://github.com/hashgraph-online/hol-guard/commit/40eb5bd350dcaec4143ac098bae337fa31e946c8))
* **guard:** allow local Git writes in proven sibling repositories ([#4487](https://github.com/hashgraph-online/hol-guard/issues/4487)) ([cd57bcd](https://github.com/hashgraph-online/hol-guard/commit/cd57bcd68ba569c1051cc1c819744eb2c0b067cf))
* **guard:** allow name-only listings of home dot-directories outside credential stores ([#4526](https://github.com/hashgraph-online/hol-guard/issues/4526)) ([6a00275](https://github.com/hashgraph-online/hol-guard/commit/6a002756686e8671a9c6295fa7650309cfc6bcb0))
* **guard:** allow ordinary file work outside the workspace while credential contents and tool config stay reviewed ([#4422](https://github.com/hashgraph-online/hol-guard/issues/4422)) ([450122d](https://github.com/hashgraph-online/hol-guard/commit/450122db3b68f4044e81ab68ac36975cabc42205))
* **guard:** allow plain curl reads and read-only kubectl queries ([#4421](https://github.com/hashgraph-online/hol-guard/issues/4421)) ([a53239b](https://github.com/hashgraph-online/hol-guard/commit/a53239b68b49be7b3c4e078c5a9e446ce1844d33))
* **guard:** allow plain Git config writes, grep and start-point branches in proven repositories ([#4431](https://github.com/hashgraph-online/hol-guard/issues/4431)) ([655f775](https://github.com/hashgraph-online/hol-guard/commit/655f7757df5fea96c12b649ed7088ca908112498))
* **guard:** allow proven git publish chains ([#4441](https://github.com/hashgraph-online/hol-guard/issues/4441)) ([d293896](https://github.com/hashgraph-online/hol-guard/commit/d29389624b41fd8dbe2894b6c0b58fbf74ec7cef))
* **guard:** allow sibling repository reads with print filters, globs and several directories ([#4478](https://github.com/hashgraph-online/hol-guard/issues/4478)) ([3cdbecd](https://github.com/hashgraph-online/hol-guard/commit/3cdbecd4d18789415699e299f14e913cf914d034))
* **guard:** allow sibling worktree add and linked-worktree fetch with Apple Git ([#4448](https://github.com/hashgraph-online/hol-guard/issues/4448)) ([3ce6caf](https://github.com/hashgraph-online/hol-guard/commit/3ce6cafdb96c6f752e42aaa0c55f03c43718cf77))
* **guard:** contain linked worktree runs with the shared Git directory writable ([#4367](https://github.com/hashgraph-online/hol-guard/issues/4367)) ([aac8410](https://github.com/hashgraph-online/hol-guard/commit/aac8410a562820e742534bbe0165d3800a2006b8))
* **guard:** give content sensitivity checks time to start the native resident ([#4348](https://github.com/hashgraph-online/hol-guard/issues/4348)) ([9a68040](https://github.com/hashgraph-online/hol-guard/commit/9a680409a5b70f82c3d3305354a2c635839ef25c))
* **guard:** give du of a missing sibling path the ls absent-path proof ([#4511](https://github.com/hashgraph-online/hol-guard/issues/4511)) ([58d89af](https://github.com/hashgraph-online/hol-guard/commit/58d89afdc055213749a48dd810379e7e3a8a54c9))
* **guard:** give warm content-sensitivity queries room on a loaded machine ([#4531](https://github.com/hashgraph-online/hol-guard/issues/4531)) ([cfcd6a8](https://github.com/hashgraph-online/hol-guard/commit/cfcd6a8dc9fd6bea3fc6a5617b737e8e9fd4bc67))
* **guard:** judge chained $VAR uses by their literal in-chain assignment ([#4445](https://github.com/hashgraph-online/hol-guard/issues/4445)) ([39c9b86](https://github.com/hashgraph-online/hol-guard/commit/39c9b861cfe38ee32a3618ef4d2e8cd3728cc985))
* **guard:** keep Cargo builds out of the workspace sandbox and document why ([#4483](https://github.com/hashgraph-online/hol-guard/issues/4483)) ([e47c04b](https://github.com/hashgraph-online/hol-guard/commit/e47c04bb84323004ad393fcb737d920a06c45ec8))
* **guard:** keep Git commands that write repository metadata out of the workspace sandbox ([#4345](https://github.com/hashgraph-online/hol-guard/issues/4345)) ([9e5973f](https://github.com/hashgraph-online/hol-guard/commit/9e5973fc18adf6bbc60208030af09b18caa1dc05))
* **guard:** keep git read proofs after a glob-pathspec log in the same command ([#4417](https://github.com/hashgraph-online/hol-guard/issues/4417)) ([14f3a88](https://github.com/hashgraph-online/hol-guard/commit/14f3a88aa42bc971777e36209b79b4bb07300d19))
* **guard:** keep lifecycle hooks from opening the native circuit breaker ([#4380](https://github.com/hashgraph-online/hol-guard/issues/4380)) ([4c207c3](https://github.com/hashgraph-online/hol-guard/commit/4c207c326704be1e9be23a9f2ca5de666f1bca4b))
* **guard:** keep macOS sandbox patterns within Seatbelt's string limit ([#4463](https://github.com/hashgraph-online/hol-guard/issues/4463)) ([51e0819](https://github.com/hashgraph-online/hol-guard/commit/51e08192da0a9ef255a5769b507ac406805768d2))
* **guard:** keep network clients out of containment and fix macOS containment regressions ([#4392](https://github.com/hashgraph-online/hol-guard/issues/4392)) ([08f2491](https://github.com/hashgraph-online/hol-guard/commit/08f2491b9ae31b4b36d5303b503371a9fc584ad2))
* **guard:** keep npm read and install proofs when the session trusts an extra CA ([#4359](https://github.com/hashgraph-online/hol-guard/issues/4359)) ([a67ae72](https://github.com/hashgraph-online/hol-guard/commit/a67ae72e9ac0308b07c7d215f474cb5459b2b824))
* **guard:** keep quoted regex alternation from posing as a synthesized program ([#4388](https://github.com/hashgraph-online/hol-guard/issues/4388)) ([f01d484](https://github.com/hashgraph-online/hol-guard/commit/f01d484dd69705225ad6b6d13c3dde2facbe66d0))
* **guard:** keep sync working on stores with more than 4,096 events ([#4485](https://github.com/hashgraph-online/hol-guard/issues/4485)) ([0de5281](https://github.com/hashgraph-online/hol-guard/commit/0de5281bee5f9a5656e40affedcc9bc1091f41a3))
* **guard:** keep the direct lane bound when the daemon's listen origin lands ([#4462](https://github.com/hashgraph-online/hol-guard/issues/4462)) ([404b399](https://github.com/hashgraph-online/hol-guard/commit/404b3995846ea0913049185742266af88e945028))
* **guard:** keep the evidence drain from tripping the restart circuit ([#4382](https://github.com/hashgraph-online/hol-guard/issues/4382)) ([78bf338](https://github.com/hashgraph-online/hol-guard/commit/78bf338eb4ded132e57bae6b0c65f38b29d6ffbd))
* **guard:** keep the git push proof when the session trusts a company CA bundle ([#4364](https://github.com/hashgraph-online/hol-guard/issues/4364)) ([d2f4afd](https://github.com/hashgraph-online/hol-guard/commit/d2f4afdbdfed2ec0de7895e1b1318973ab064495))
* **guard:** let --ignore-scripts installs of a git-free tree continue on npm 11.9 and later ([#4377](https://github.com/hashgraph-online/hol-guard/issues/4377)) ([cb68521](https://github.com/hashgraph-online/hol-guard/commit/cb6852166739fbaf7d3d0d889f9406f3b9098269))
* **guard:** let agent-home listings, sibling-repo grep and mktemp scratch dirs proceed ([#4255](https://github.com/hashgraph-online/hol-guard/issues/4255)) ([18786e5](https://github.com/hashgraph-online/hol-guard/commit/18786e5bfb0dba524937fb75acf43e0f3b656ead))
* **guard:** let agents create a private GitHub repository without review ([#4360](https://github.com/hashgraph-online/hol-guard/issues/4360)) ([0c560b0](https://github.com/hashgraph-online/hol-guard/commit/0c560b0e6eb7c781b498b23c8e319876a9948296))
* **guard:** let agents read a sibling checkout through a relative parent path ([#4430](https://github.com/hashgraph-online/hol-guard/issues/4430)) ([44dfe6d](https://github.com/hashgraph-online/hol-guard/commit/44dfe6d803e736e1f9c6625e9a5565a5407ae96c))
* **guard:** let agents read and write .gitignore and rename branches without review ([#4427](https://github.com/hashgraph-online/hol-guard/issues/4427)) ([b886130](https://github.com/hashgraph-online/hol-guard/commit/b886130d140d38e5ee49c3f2c50255957b0f71a7))
* **guard:** let agents read files found with find -exec or xargs -0 without review ([#4396](https://github.com/hashgraph-online/hol-guard/issues/4396)) ([0891a40](https://github.com/hashgraph-online/hol-guard/commit/0891a40cb5af02b2ba0a046dafdc2c97ea9efdb3))
* **guard:** let agents read their own plan notes and evidence ([#4295](https://github.com/hashgraph-online/hol-guard/issues/4295)) ([98065f4](https://github.com/hashgraph-online/hol-guard/commit/98065f4d39aeb37985b886d28b923925c42c435c))
* **guard:** let command lookups, Guard help, merge-base and chained Git reads proceed ([#4281](https://github.com/hashgraph-online/hol-guard/issues/4281)) ([3eb5e17](https://github.com/hashgraph-online/hol-guard/commit/3eb5e17cf1dbd6fc5656d3d682e1d79fb221057f))
* **guard:** let commits in a contained linked worktree clear AUTO_MERGE ([#4371](https://github.com/hashgraph-online/hol-guard/issues/4371)) ([4aac5d6](https://github.com/hashgraph-online/hol-guard/commit/4aac5d6d827e773b4440081434e25e5aeec4399e))
* **guard:** let constant bun -e prints run when no Bun preload can load ([#4286](https://github.com/hashgraph-online/hol-guard/issues/4286)) ([7d5b3a4](https://github.com/hashgraph-online/hol-guard/commit/7d5b3a41fac33927d663ea06f2ef6d33dcdb3c38))
* **guard:** let contained pytest on macOS load packages installed with pip --user ([#4336](https://github.com/hashgraph-online/hol-guard/issues/4336)) ([f8c953d](https://github.com/hashgraph-online/hol-guard/commit/f8c953d52367d1f12b03fd810c8f3f257ad0a4a5))
* **guard:** let contained test runs pipe output through grep ([#4534](https://github.com/hashgraph-online/hol-guard/issues/4534)) ([d842bb2](https://github.com/hashgraph-online/hol-guard/commit/d842bb2928ecf545100d67ea70c35c97f8e44cf0))
* **guard:** let frozen lockfile installs without scripts run without review ([#4444](https://github.com/hashgraph-online/hol-guard/issues/4444)) ([58b55d7](https://github.com/hashgraph-online/hol-guard/commit/58b55d7f1144b50dcda8ddd25471b575104472f1))
* **guard:** let frozen script-free installs, local package runners and plain printenv proceed ([#4436](https://github.com/hashgraph-online/hol-guard/issues/4436)) ([56c5a89](https://github.com/hashgraph-online/hol-guard/commit/56c5a89e9e7b963956427becdd94bb546f0c730d))
* **guard:** let git merge-base object names feed a Git read through xargs ([#4434](https://github.com/hashgraph-online/hol-guard/issues/4434)) ([d51a4a0](https://github.com/hashgraph-online/hol-guard/commit/d51a4a02f766788b061d3fa3190a94f3a4188ba6))
* **guard:** let names-only listings of skill directories and missing paths proceed ([#4298](https://github.com/hashgraph-online/hol-guard/issues/4298)) ([c789512](https://github.com/hashgraph-online/hol-guard/commit/c78951271d159e489d8318b73804e6b63b877a9b))
* **guard:** let ordinary variables on build commands run ([#4328](https://github.com/hashgraph-online/hol-guard/issues/4328)) ([8d6b3ba](https://github.com/hashgraph-online/hol-guard/commit/8d6b3baee8a07a5cebb1933922c445046c149ac9))
* **guard:** let pushes of the checked-out branch to a GitHub origin proceed natively ([#4285](https://github.com/hashgraph-online/hol-guard/issues/4285)) ([5f62907](https://github.com/hashgraph-online/hol-guard/commit/5f62907303a78f8f147c4f9be24791c11a865e3f))
* **guard:** let read-only brew and pg_ctl status queries run without review ([#4506](https://github.com/hashgraph-online/hol-guard/issues/4506)) ([32621ab](https://github.com/hashgraph-online/hol-guard/commit/32621abb3f21f330ee0ff68ecb32380df5ac4a7a))
* **guard:** let read-only git grep searches proceed without review ([#4439](https://github.com/hashgraph-online/hol-guard/issues/4439)) ([d345e72](https://github.com/hashgraph-online/hol-guard/commit/d345e72980390c8dae96fbc2cd5a05678f5968d9))
* **guard:** let recursive search read feature directories named after secrets ([#4378](https://github.com/hashgraph-online/hol-guard/issues/4378)) ([98b5bca](https://github.com/hashgraph-online/hol-guard/commit/98b5bca1b6047e964077d87efdd39fcdc9383133))
* **guard:** let routine agent sessions run without false stops ([#4311](https://github.com/hashgraph-online/hol-guard/issues/4311)) ([d0b1784](https://github.com/hashgraph-online/hol-guard/commit/d0b17842850881a48c34059bcab7fdd3167b9c32))
* **guard:** let script-free npm installs continue from ordinary developer shells ([#4374](https://github.com/hashgraph-online/hol-guard/issues/4374)) ([3856b99](https://github.com/hashgraph-online/hol-guard/commit/3856b994b9efc4c39c66a92ad27a9fd2b018003c))
* **guard:** let script-free npm installs continue on npm releases before 11.9 ([#4365](https://github.com/hashgraph-online/hol-guard/issues/4365)) ([3441199](https://github.com/hashgraph-online/hol-guard/commit/3441199b27934d7e3274a5d205c51e7d191b2df0))
* **guard:** let sibling worktree probes, pwd paths and cd-then-run steps proceed ([#4468](https://github.com/hashgraph-online/hol-guard/issues/4468)) ([e22f1b1](https://github.com/hashgraph-online/hol-guard/commit/e22f1b1742a48846cbd25f35584b6add461924d5))
* **guard:** let the macOS workspace sandbox run Xcode, Homebrew and python.org tools, pipelines and file deletes ([#4325](https://github.com/hashgraph-online/hol-guard/issues/4325)) ([82d643d](https://github.com/hashgraph-online/hol-guard/commit/82d643de37be6dcb762ad90941ffb1ad0cb39921))
* **guard:** mark tool input cut to an excerpt in the action envelope ([#4342](https://github.com/hashgraph-online/hol-guard/issues/4342)) ([9e347df](https://github.com/hashgraph-online/hol-guard/commit/9e347df9ee25a78244bf88d387af217ee75ade43))
* **guard:** model command, time and env prefixes on ordinary programs ([#4293](https://github.com/hashgraph-online/hol-guard/issues/4293)) ([9efd096](https://github.com/hashgraph-online/hol-guard/commit/9efd096240349e6358074a4bb960b61e8fd18fae))
* **guard:** name the home-directory bound when git worktree add leaves home ([#4375](https://github.com/hashgraph-online/hol-guard/issues/4375)) ([9da5916](https://github.com/hashgraph-online/hol-guard/commit/9da591652b5cb9e2eeb05d0e0954fe44a48c1b14))
* **guard:** point agents at a private repository when gh repo create needs review ([#4352](https://github.com/hashgraph-online/hol-guard/issues/4352)) ([0446e23](https://github.com/hashgraph-online/hol-guard/commit/0446e23199810ade74cb80b2e8696258b4cd419c))
* **guard:** point chained public repo creates to the private alternative ([#4394](https://github.com/hashgraph-online/hol-guard/issues/4394)) ([759302e](https://github.com/hashgraph-online/hol-guard/commit/759302e90a88201b262bcd6fe5202b001da8f36c))
* **guard:** point package reviews at the frozen lockfile install ([#4525](https://github.com/hashgraph-online/hol-guard/issues/4525)) ([8cbd39c](https://github.com/hashgraph-online/hol-guard/commit/8cbd39cb577e42797ed0dab70911ccce024340bc))
* **guard:** prove cd ~/ prefixes and relative node_modules entrypoints ([#4278](https://github.com/hashgraph-online/hol-guard/issues/4278)) ([11f9e30](https://github.com/hashgraph-online/hol-guard/commit/11f9e30d082df6590483b8a50274e7d19d10f9f9))
* **guard:** prove git ls-tree and plain cat-file object reads ([#4496](https://github.com/hashgraph-online/hol-guard/issues/4496)) ([8baffb4](https://github.com/hashgraph-online/hol-guard/commit/8baffb44e058fb36ad165649845389755cd75372))
* **guard:** prove git worktree add for sibling paths and ordinary Git sessions ([#4358](https://github.com/hashgraph-online/hol-guard/issues/4358)) ([e56ca0e](https://github.com/hashgraph-online/hol-guard/commit/e56ca0e9837d4fcbd5ba0ce59ef842da68341b5d))
* **guard:** prove grep and ls globs across sibling repositories ([#4512](https://github.com/hashgraph-online/hol-guard/issues/4512)) ([6c2e75d](https://github.com/hashgraph-online/hol-guard/commit/6c2e75dd286553e5259d103fe2be0f4ef06de66f))
* **guard:** prove names-only git log reads with glob pathspecs ([#4456](https://github.com/hashgraph-online/hol-guard/issues/4456)) ([773ab07](https://github.com/hashgraph-online/hol-guard/commit/773ab07a1464e103cefc0309c38f26d63a063632))
* **guard:** prove process probes natively so outside reads can chain with them ([#4509](https://github.com/hashgraph-online/hol-guard/issues/4509)) ([b75fef7](https://github.com/hashgraph-online/hol-guard/commit/b75fef7c7342c246dceb775da819a2c7f6d161a7))
* **guard:** prove reads in a new worktree, detached adds, Apple Git helpers and Git read prefixes ([#4467](https://github.com/hashgraph-online/hol-guard/issues/4467)) ([054e792](https://github.com/hashgraph-online/hol-guard/commit/054e79268326bc64e0a044b2aeb85cc102713ced))
* **guard:** prove relative cd and profile temp writes on Windows ([#4332](https://github.com/hashgraph-online/hol-guard/issues/4332)) ([b78ba5d](https://github.com/hashgraph-online/hol-guard/commit/b78ba5dbd48ef0a8cd66e26c48610ce3fa9a7d4f))
* **guard:** prove sibling glob reads and admit read-only command inspection ([#4464](https://github.com/hashgraph-online/hol-guard/issues/4464)) ([9d0113e](https://github.com/hashgraph-online/hol-guard/commit/9d0113ebbac4ce749e2467ead5494f08da4b7a61))
* **guard:** prove workspace symlinks and plain file removals natively ([#4297](https://github.com/hashgraph-online/hol-guard/issues/4297)) ([0d5d2e7](https://github.com/hashgraph-online/hol-guard/commit/0d5d2e760dc59756f84f86250e412aca8aca4f43))
* **guard:** prove worktree add with -C, global hook managers and LFS filters ([#4387](https://github.com/hashgraph-online/hol-guard/issues/4387)) ([1a6e9b5](https://github.com/hashgraph-online/hol-guard/commit/1a6e9b50d228b3a7bc8b34b07732e9482886e42e))
* **guard:** release approved Oh My Pi learn results ([b3f9716](https://github.com/hashgraph-online/hol-guard/commit/b3f971651153120f1362b5bec08aa4082221916f))
* **guard:** release Oh My Pi eval output for proved shell calls ([#4541](https://github.com/hashgraph-online/hol-guard/issues/4541)) ([cf6e39e](https://github.com/hashgraph-online/hol-guard/commit/cf6e39e2c66f421399586ef5584f8bdd878474d8))
* **guard:** release proven Oh My Pi directory listings ([6b3abc6](https://github.com/hashgraph-online/hol-guard/commit/6b3abc6331048a29a3d579583b413aa88f314f1a))
* **guard:** report a Cloudflare block of Guard Cloud as a network failure, not an expired sign-in ([#4521](https://github.com/hashgraph-online/hol-guard/issues/4521)) ([599c7f5](https://github.com/hashgraph-online/hol-guard/commit/599c7f5f210fde89093b5f5ad69020d23be3f6d0))
* **guard:** review writes to harness configuration inside the workspace ([#4446](https://github.com/hashgraph-online/hol-guard/issues/4446)) ([042a7b3](https://github.com/hashgraph-online/hol-guard/commit/042a7b36393412cae3c888a5fd81af2c3a2cbaa0))
* **guard:** run `python -m unittest` and status-echo test commands in the read-only sandbox ([#4277](https://github.com/hashgraph-online/hol-guard/issues/4277)) ([68558a5](https://github.com/hashgraph-online/hol-guard/commit/68558a59d9e8b6d4a8a86ef9de9263de41248068))
* **guard:** run a command list in a sibling worktree in that worktree's sandbox ([#4432](https://github.com/hashgraph-online/hol-guard/issues/4432)) ([9893126](https://github.com/hashgraph-online/hol-guard/commit/98931263866a93a30859a79f6b8f28b0e3ea949d))
* **guard:** run checks contained, then the proven Git steps, for check-then-publish chains ([#4470](https://github.com/hashgraph-online/hol-guard/issues/4470)) ([c521140](https://github.com/hashgraph-online/hol-guard/commit/c5211408537a0d0f7c7db2cfe0265785e30105b9))
* **guard:** run contained pytest in a project that only has source and test modules ([#4334](https://github.com/hashgraph-online/hol-guard/issues/4334)) ([08cfc87](https://github.com/hashgraph-online/hol-guard/commit/08cfc87121d4395f3a9b9efa86d72298caeef855))
* **guard:** run contained Vite builds from a package directory with their declared output, esbuild, and config bundle ([#4383](https://github.com/hashgraph-online/hol-guard/issues/4383)) ([0c317c9](https://github.com/hashgraph-online/hol-guard/commit/0c317c93f9afac0227df758fc3f2f32cab9fc15d))
* **guard:** run read-only bun eval scripts in the read-only runner ([#4460](https://github.com/hashgraph-online/hol-guard/issues/4460)) ([f0e1111](https://github.com/hashgraph-online/hol-guard/commit/f0e11119e2745d5d4f912f63dd6ee8b8b415b94b))
* **guard:** scope Protect-screen per-app protection to apps Guard manages ([#4250](https://github.com/hashgraph-online/hol-guard/issues/4250)) ([36b51d1](https://github.com/hashgraph-online/hol-guard/commit/36b51d1428a816cb2c2cc2ac6ea4a3fdea1a6abe))
* **guard:** stop asking before git init, git reads after a listing, and git status outside a repository ([#4329](https://github.com/hashgraph-online/hol-guard/issues/4329)) ([fd0ad09](https://github.com/hashgraph-online/hol-guard/commit/fd0ad0915ac0568a1ad2ee349a27e9227acd21d1))
* **guard:** stop blocking login status output that shows only a masked token ([#4343](https://github.com/hashgraph-online/hol-guard/issues/4343)) ([3a08674](https://github.com/hashgraph-online/hol-guard/commit/3a0867431bea897aeb48eaf32b3ac5538b8aaf1c))
* **guard:** stop false blocks on routine git, listing and web-fetch work in agent sessions ([#4357](https://github.com/hashgraph-online/hol-guard/issues/4357)) ([c1ca078](https://github.com/hashgraph-online/hol-guard/commit/c1ca0787ee1d4acdf4cc823a76f9666f2cb0d8a4))
* **guard:** stop flagging everyday search, process, push and env-prefixed build commands ([#4350](https://github.com/hashgraph-online/hol-guard/issues/4350)) ([890cee2](https://github.com/hashgraph-online/hol-guard/commit/890cee2d75efe98a5fae4194dee899d4a98dd991))
* **guard:** stop hard-blocking commands that set an environment variable ([#4294](https://github.com/hashgraph-online/hol-guard/issues/4294)) ([df45cbe](https://github.com/hashgraph-online/hol-guard/commit/df45cbe92295a632f3ec3287ad6a3dd8d14ec9be))
* **guard:** stop offering --ignore-scripts as the way past a package review ([#4381](https://github.com/hashgraph-online/hol-guard/issues/4381)) ([12f3dcc](https://github.com/hashgraph-online/hol-guard/commit/12f3dccb6c38154d2bbe2a735a5a28c517a5e0e7))
* **guard:** stop reviewing grep includes such as *.test.ts ([#4443](https://github.com/hashgraph-online/hol-guard/issues/4443)) ([1e8220d](https://github.com/hashgraph-online/hol-guard/commit/1e8220d9fc221ef0a58fc0dc37ebb330b9389068))
* **guard:** stop telling agents to wait for an approval that cannot unblock them ([#4461](https://github.com/hashgraph-online/hol-guard/issues/4461)) ([b455346](https://github.com/hashgraph-online/hol-guard/commit/b4553465e7434971b28c63442ddd9567ad8e91aa))
* **guard:** stop telling headless Oh My Pi agents to approve a stop that has no request ([#4339](https://github.com/hashgraph-online/hol-guard/issues/4339)) ([ec0c6fb](https://github.com/hashgraph-online/hol-guard/commit/ec0c6fbafbc4a357a58b6d92ff6b1d7709f5f51b))
* **guard:** tell agents to push separately when a private gh repo create adds the remote ([#4465](https://github.com/hashgraph-online/hol-guard/issues/4465)) ([161f594](https://github.com/hashgraph-online/hol-guard/commit/161f594c5a75632edff2574cdbc982690f5147b3))
* **guard:** tell agents to retry when the native policy is not ready ([#4393](https://github.com/hashgraph-online/hol-guard/issues/4393)) ([3c63f9d](https://github.com/hashgraph-online/hol-guard/commit/3c63f9df23ccd433e6e6fe5dc1097bef95693ba1))
* **guard:** treat git search patterns as search text, not paths ([#4520](https://github.com/hashgraph-online/hol-guard/issues/4520)) ([52a9692](https://github.com/hashgraph-online/hol-guard/commit/52a9692a4c854fff303df33914bd49b7ed1ba2b7))
* **guard:** treat package-manager directory flags like cd into that directory ([#4489](https://github.com/hashgraph-online/hol-guard/issues/4489)) ([1aa19ba](https://github.com/hashgraph-online/hol-guard/commit/1aa19baaba8359ee2ec8ef5cf9627a7c593b2320))
* **guard:** treat Unix loader search paths as inert for Windows Git proofs ([#4275](https://github.com/hashgraph-online/hol-guard/issues/4275)) ([faedd08](https://github.com/hashgraph-online/hol-guard/commit/faedd08d1c4ce0c4a791cb73ec3f2ed8625f96cb))
* **release:** optimize Windows alpha workspace code ([a82b426](https://github.com/hashgraph-online/hol-guard/commit/a82b4260dcb8c3f5c20535b0ed531a5968fc2d40))
* **runtime:** stop orphaned Windows residents once their owner and clients exit ([#4455](https://github.com/hashgraph-online/hol-guard/issues/4455)) ([5d220a2](https://github.com/hashgraph-online/hol-guard/commit/5d220a257ec7cc79c24dc87322ae62beeec3be65))
* **updates:** publish and select Linux Desktop alpha Core releases ([#4424](https://github.com/hashgraph-online/hol-guard/issues/4424)) ([6d097dd](https://github.com/hashgraph-online/hol-guard/commit/6d097dd4156fb8ce6f3fcf04075b0a99802dc6cd))


### Performance Improvements

* **ci:** parallelize Rust compilation and prioritize slow tests ([#4400](https://github.com/hashgraph-online/hol-guard/issues/4400)) ([cce5d3b](https://github.com/hashgraph-online/hol-guard/commit/cce5d3b7c2e5e79f70bdac2385d74b480bad11b9))
* **ci:** skip fallback downloads after partial Rust cache restores ([#4410](https://github.com/hashgraph-online/hol-guard/issues/4410)) ([f877332](https://github.com/hashgraph-online/hol-guard/commit/f8773323fd03086737fcb542fc9cfaf014fc1b73))
* **gauntlet:** scale qualification workers and preserve linked-write protection ([#4426](https://github.com/hashgraph-online/hol-guard/issues/4426)) ([c1c5b76](https://github.com/hashgraph-online/hol-guard/commit/c1c5b76f8ead4879bf6bb8550b767a57a762c3ec))
* **guard:** build the generic hook's approval context token in the saved-decision lookup ([#4407](https://github.com/hashgraph-online/hol-guard/issues/4407)) ([82b8421](https://github.com/hashgraph-online/hol-guard/commit/82b842170954ebfc86796b6976f3060787f45aeb))
* **guard:** compose generic-hook approval reuse in the grouped saved-decision call ([#4402](https://github.com/hashgraph-online/hol-guard/issues/4402)) ([6097977](https://github.com/hashgraph-online/hol-guard/commit/6097977d6811cebdec9b3e09b23b0079af7af72e))
* **guard:** fetch each registry document once per package review ([#4438](https://github.com/hashgraph-online/hol-guard/issues/4438)) ([bf01ab1](https://github.com/hashgraph-online/hol-guard/commit/bf01ab1cc64745f10d398c3d1a3caa756fd66db0))
* **guard:** find and record observed MCP connections in the resident store op ([#4412](https://github.com/hashgraph-online/hol-guard/issues/4412)) ([4127124](https://github.com/hashgraph-online/hol-guard/commit/4127124aadb42d91966b4d74874f191837f4490e))
* **guard:** read custom-extension grants and command choices in the resident store op ([#4414](https://github.com/hashgraph-online/hol-guard/issues/4414)) ([a8faa5d](https://github.com/hashgraph-online/hol-guard/commit/a8faa5d7c30d4610ab520a4e8c0d23eb997b5abf))
* **guard:** record and forget observed custom extensions in the resident store op ([#4409](https://github.com/hashgraph-online/hol-guard/issues/4409)) ([0229f96](https://github.com/hashgraph-online/hol-guard/commit/0229f967dece2a26aec0435a197d8f9a50d9521e))
* **guard:** reuse registry metadata between npm install reviews ([#4440](https://github.com/hashgraph-online/hol-guard/issues/4440)) ([0a5b916](https://github.com/hashgraph-online/hol-guard/commit/0a5b916d0344633628c3f4e1c101c22507393bcb))
* **guard:** share identical git probe queries within one evaluation ([#4507](https://github.com/hashgraph-online/hol-guard/issues/4507)) ([ecc226d](https://github.com/hashgraph-online/hol-guard/commit/ecc226dc6afb9e78b8166665e4eccfd5827c1d83))
* **guard:** write and read the Cloud advisory cache in the resident store op ([#4435](https://github.com/hashgraph-online/hol-guard/issues/4435)) ([1a98ae8](https://github.com/hashgraph-online/hol-guard/commit/1a98ae83105d18169055080d314739e0a1785c16))
* **hooks:** skip runtime hashing when the native bridge finds its resident ([#4530](https://github.com/hashgraph-online/hol-guard/issues/4530)) ([793fd84](https://github.com/hashgraph-online/hol-guard/commit/793fd84e9dac090ba9c81422e8ffcbcfc8e494cc))

## [3.43.1](https://github.com/hashgraph-online/hol-guard/compare/v3.43.0...v3.43.1) (2026-10-12)


### Bug Fixes

* **ci:** stage external contribution trust before native builds ([#3604](https://github.com/hashgraph-online/hol-guard/issues/3604)) ([a1215d2](https://github.com/hashgraph-online/hol-guard/commit/a1215d2766d66f3d5c3c4a1d6279b0d08fd8fdf0))
* **release:** raise native wheel size budgets so 3.43 can publish ([#4273](https://github.com/hashgraph-online/hol-guard/issues/4273)) ([91d4838](https://github.com/hashgraph-online/hol-guard/commit/91d483808db35766673c52d905a5687dcf2d6017))

## [3.43.0](https://github.com/hashgraph-online/hol-guard/compare/v3.42.0...v3.43.0) (2026-10-12)


### Features

* **cli:** resolve Copilot server identities in Rust ([#4235](https://github.com/hashgraph-online/hol-guard/issues/4235)) ([22af1c6](https://github.com/hashgraph-online/hol-guard/commit/22af1c6649e2329f4384e4a1a60b8e986d6856df))
* **guard:** acquire restricted archives in the native resident ([#4101](https://github.com/hashgraph-online/hol-guard/issues/4101)) ([4090b17](https://github.com/hashgraph-online/hol-guard/commit/4090b17d122ed938956b5c414acb83eedb3afdd3))
* **guard:** add hol-guard repair and step-up gated hook removal ([#3956](https://github.com/hashgraph-online/hol-guard/issues/3956)) ([6258ae0](https://github.com/hashgraph-online/hol-guard/commit/6258ae05284a106acd6ad813921f8449322a0634))
* **guard:** build hook approval-context tokens in the native runtime ([#4223](https://github.com/hashgraph-online/hol-guard/issues/4223)) ([da75713](https://github.com/hashgraph-online/hol-guard/commit/da757133b7093a52862b558621dd40a11a761c91))
* **guard:** build the MCP tool-call artifact and approval hash in the native resident ([#4234](https://github.com/hashgraph-online/hol-guard/issues/4234)) ([be91b4b](https://github.com/hashgraph-online/hol-guard/commit/be91b4b3c5aa55ebe82cd7f6c33e38f69ec6a684))
* **guard:** build workspace scan targets in the native resident ([#4048](https://github.com/hashgraph-online/hol-guard/issues/4048)) ([e5e66ee](https://github.com/hashgraph-online/hol-guard/commit/e5e66ee5340dd615ceab2047422ec4a10b6bc176))
* **guard:** classify sensitive file read and write requests in Rust ([#4073](https://github.com/hashgraph-online/hol-guard/issues/4073)) ([c9ab19e](https://github.com/hashgraph-online/hol-guard/commit/c9ab19ec9ab66626f71bb069e959ccd1c8f7e78a))
* **guard:** compile observed MCP tool actions in the guard store resident ([#4159](https://github.com/hashgraph-online/hol-guard/issues/4159)) ([c2a059c](https://github.com/hashgraph-online/hol-guard/commit/c2a059c3dfc28f1c65338094bbe5fefac9102b7b))
* **guard:** consume native-review approvals in the resident store ([#4194](https://github.com/hashgraph-online/hol-guard/issues/4194)) ([0320660](https://github.com/hashgraph-online/hol-guard/commit/0320660063205e4f9209187d0794c94be3d21a8c))
* **guard:** decide approval-reuse claims and miss diagnosis in the resident ([#3962](https://github.com/hashgraph-online/hol-guard/issues/3962)) ([e68d93c](https://github.com/hashgraph-online/hol-guard/commit/e68d93c2bd81c83596f1714c3f658380fda4cbf8))
* **guard:** decide bulk approve-once eligibility in the native resident ([#4020](https://github.com/hashgraph-online/hol-guard/issues/4020)) ([52eb843](https://github.com/hashgraph-online/hol-guard/commit/52eb843f873f249344d578c470a4dad9bf3b49c9))
* **guard:** decide Codex tool-output review in the native resident ([#3950](https://github.com/hashgraph-online/hol-guard/issues/3950)) ([dac48ab](https://github.com/hashgraph-online/hol-guard/commit/dac48ab1d4e21b89032f7fa1cdb1dd160ff5a0a4))
* **guard:** decide daemon lifecycle in the native resident ([#3969](https://github.com/hashgraph-online/hol-guard/issues/3969)) ([8ffeeb3](https://github.com/hashgraph-online/hol-guard/commit/8ffeeb3992afd47c0a321e1989c83e4b732793ea))
* **guard:** decide daemon route, origin and session policy in the native resident ([#3936](https://github.com/hashgraph-online/hol-guard/issues/3936)) ([3a6c5d1](https://github.com/hashgraph-online/hol-guard/commit/3a6c5d128146b3218f475f2731a8833f73f99e5e))
* **guard:** decide headless app action responses in the native resident ([#3989](https://github.com/hashgraph-online/hol-guard/issues/3989)) ([0c50011](https://github.com/hashgraph-online/hol-guard/commit/0c50011f96b1e883053788c6ad6a98566864f242))
* **guard:** derive and compose the effective native policy in Rust ([#4127](https://github.com/hashgraph-online/hol-guard/issues/4127)) ([f14d8f1](https://github.com/hashgraph-online/hol-guard/commit/f14d8f1fe604c4fd01b96c24b379b4d1128a88a5))
* **guard:** derive approval queue identity in the native resident ([#4001](https://github.com/hashgraph-online/hol-guard/issues/4001)) ([83cafc3](https://github.com/hashgraph-online/hol-guard/commit/83cafc35d37505bee4306d021786e2af22e52a3a))
* **guard:** derive approval scope contracts in the native resident ([#4015](https://github.com/hashgraph-online/hol-guard/issues/4015)) ([352803d](https://github.com/hashgraph-online/hol-guard/commit/352803d4373e8694c1372dd3255983456fe215cd))
* **guard:** derive the local supply-chain posture in the native resident ([#4007](https://github.com/hashgraph-online/hol-guard/issues/4007)) ([66a6fae](https://github.com/hashgraph-online/hol-guard/commit/66a6faec93601108c08bd8e03a666ac549df2ee9))
* **guard:** derive the workspace dependency inventory in the native resident ([#4027](https://github.com/hashgraph-online/hol-guard/issues/4027)) ([07c5f61](https://github.com/hashgraph-online/hol-guard/commit/07c5f61bce61f3a98e76f2c927dd297ae1b7ebef))
* **guard:** evaluate Cloud-connected package supply chain in the resident ([#3933](https://github.com/hashgraph-online/hol-guard/issues/3933)) ([5fea854](https://github.com/hashgraph-online/hol-guard/commit/5fea8543cbd062b9595b6094a929b0907adf9d28))
* **guard:** evaluate local package requests in the native resident ([#3987](https://github.com/hashgraph-online/hol-guard/issues/3987)) ([baab299](https://github.com/hashgraph-online/hol-guard/commit/baab2990e14ceabad0fab8f7707abf979d8fcd39))
* **guard:** fold the configured policy action into the native policy_stack query ([#4254](https://github.com/hashgraph-online/hol-guard/issues/4254)) ([90d293e](https://github.com/hashgraph-online/hol-guard/commit/90d293e0be35d2ba2616a88a47482ed1779261f3))
* **guard:** give per-app protection its own tab and Protect-screen controls ([c9cf0af](https://github.com/hashgraph-online/hol-guard/commit/c9cf0af96c3ec0df0285e9932fb2c17f3f963f42))
* **guard:** identify unlisted local CLIs in the native resident ([#4237](https://github.com/hashgraph-online/hol-guard/issues/4237)) ([33cb25c](https://github.com/hashgraph-online/hol-guard/commit/33cb25c1f5cdc0bb64b263b904e2c8f836be5ad5))
* **guard:** model Windows paths in the native shim admin ([#4232](https://github.com/hashgraph-online/hol-guard/issues/4232)) ([c339d9d](https://github.com/hashgraph-online/hol-guard/commit/c339d9db720c85664f6bbdc08167e5b750a713bc))
* **guard:** move AIBOM workspace detection to the native resident ([#4207](https://github.com/hashgraph-online/hol-guard/issues/4207)) ([6849601](https://github.com/hashgraph-online/hol-guard/commit/6849601573064a98d60cd2cfb9272f9c33487aff))
* **guard:** move artifact inventory store writes to the native resident ([#4022](https://github.com/hashgraph-online/hol-guard/issues/4022)) ([d2ecb5f](https://github.com/hashgraph-online/hol-guard/commit/d2ecb5fefdf00ec5c92941ba169e0f4d5d1f5c16))
* **guard:** move Cisco preflight authority to the native resident ([#4042](https://github.com/hashgraph-online/hol-guard/issues/4042)) ([aed675c](https://github.com/hashgraph-online/hol-guard/commit/aed675c118430b38bfd2828c0e21d9985bad28ba))
* **guard:** move command-activity store into the native resident ([#3997](https://github.com/hashgraph-online/hol-guard/issues/3997)) ([3813f32](https://github.com/hashgraph-online/hol-guard/commit/3813f321cd140c23f59cd05769573b1fec0e7a39))
* **guard:** move consumer artifact decision composition to the native runtime ([#4108](https://github.com/hashgraph-online/hol-guard/issues/4108)) ([36f5994](https://github.com/hashgraph-online/hol-guard/commit/36f5994462cf549d2d184b1be3b07a6e8fc1965b))
* **guard:** move direct-tool context authority into the native resident ([#4137](https://github.com/hashgraph-online/hol-guard/issues/4137)) ([3558b3b](https://github.com/hashgraph-online/hol-guard/commit/3558b3bb65afc722ae79e812e26ca28ef56501e6))
* **guard:** move hook payload preparation and the action envelope to the native resident ([#3940](https://github.com/hashgraph-online/hol-guard/issues/3940)) ([b3f185b](https://github.com/hashgraph-online/hol-guard/commit/b3f185b772b3412acc37101744c97197c302fc14))
* **guard:** move MCP archive binding and package signals into the resident ([#4063](https://github.com/hashgraph-online/hol-guard/issues/4063)) ([94a01c7](https://github.com/hashgraph-online/hol-guard/commit/94a01c7d3e313c00bb951d303865c44761ded957))
* **guard:** move package audit projections to the native resident ([#4083](https://github.com/hashgraph-online/hol-guard/issues/4083)) ([4144bb5](https://github.com/hashgraph-online/hol-guard/commit/4144bb556fff0f2c0b24497669b4aa3727f69972))
* **guard:** move package execution context build to the native resident ([#4231](https://github.com/hashgraph-online/hol-guard/issues/4231)) ([32cfe23](https://github.com/hashgraph-online/hol-guard/commit/32cfe23f49b697c7542e3d96d4d56d37ac5a7ba5))
* **guard:** move runner cloud-sync decisions into the native resident ([#3978](https://github.com/hashgraph-online/hol-guard/issues/3978)) ([efeb1c3](https://github.com/hashgraph-online/hol-guard/commit/efeb1c30b1197a8412cb905611f46c9f5c99f7e9))
* **guard:** move session, operation and client-lease store into the native resident ([#4012](https://github.com/hashgraph-online/hol-guard/issues/4012)) ([086110c](https://github.com/hashgraph-online/hol-guard/commit/086110cb6a69b091a7e6a20638b6d7fc7cd2d7bf))
* **guard:** move signed Claude/Cursor hook authority state to the native resident ([#4113](https://github.com/hashgraph-online/hol-guard/issues/4113)) ([d658157](https://github.com/hashgraph-online/hol-guard/commit/d65815731ad7d2928cfb89e34db861ba46a9ac53))
* **guard:** move storage maintenance into the native resident ([#4053](https://github.com/hashgraph-online/hol-guard/issues/4053)) ([00b113e](https://github.com/hashgraph-online/hol-guard/commit/00b113e33931b7b477e6d5fe26dd275a574d3974))
* **guard:** move the Codex request-resume record to the native resident ([#4147](https://github.com/hashgraph-online/hol-guard/issues/4147)) ([72aedb0](https://github.com/hashgraph-online/hol-guard/commit/72aedb0dd2bd8793f7116b327f204060cc533263))
* **guard:** move the receipt store, rollups and analytics into the resident ([#4072](https://github.com/hashgraph-online/hol-guard/issues/4072)) ([94ab442](https://github.com/hashgraph-online/hol-guard/commit/94ab442d5b2ddd2c620b4086818934d81ac24d81))
* **guard:** move workflow-capability authority to the native resident ([#4092](https://github.com/hashgraph-online/hol-guard/issues/4092)) ([c790f64](https://github.com/hashgraph-online/hol-guard/commit/c790f64bd5f1a6b3dc6fa7e42872a3897569f6af))
* **guard:** native Codex harness detection at exact Python parity ([#4264](https://github.com/hashgraph-online/hol-guard/issues/4264)) ([ffa8f4f](https://github.com/hashgraph-online/hol-guard/commit/ffa8f4f3c7492a41bf45eb601f4703d3d60e02f8))
* **guard:** native Hermes harness detection at exact Python parity ([#4233](https://github.com/hashgraph-online/hol-guard/issues/4233)) ([e5f7e37](https://github.com/hashgraph-online/hol-guard/commit/e5f7e379bd20c384b5350426cfce8093bff80c21))
* **guard:** native package-shim administration at exact Python parity ([#4205](https://github.com/hashgraph-online/hol-guard/issues/4205)) ([067a066](https://github.com/hashgraph-online/hol-guard/commit/067a066cfa586f0491220b163c3eea190f06dded))
* **guard:** offer exact-action Always for read-only git, file reads and proven compound commands ([#3961](https://github.com/hashgraph-online/hol-guard/issues/3961)) ([19b0f8a](https://github.com/hashgraph-online/hol-guard/commit/19b0f8a3e2c8a83363de4ee95142ab6c1dc47ea2))
* **guard:** offer exact-action Always for todo tools and refuse it for risk-signal reviews ([#4043](https://github.com/hashgraph-online/hol-guard/issues/4043)) ([ed0d602](https://github.com/hashgraph-online/hol-guard/commit/ed0d602f12f624df870db32989366bb5cb415e40))
* **guard:** plan approval resolutions in the native resident ([#3994](https://github.com/hashgraph-online/hol-guard/issues/3994)) ([5e15ac6](https://github.com/hashgraph-online/hol-guard/commit/5e15ac6a9d15894463edd3854ae8f45e3af7be5f))
* **guard:** port docker requests, jq filters and static shell safety to Rust ([#4081](https://github.com/hashgraph-online/hol-guard/issues/4081)) ([1f2a4c2](https://github.com/hashgraph-online/hol-guard/commit/1f2a4c260171ea62237639c1831091d68d7b42f2))
* **guard:** port GitHub shell helpers, developer graph, index inspection and source edits to Rust ([#4123](https://github.com/hashgraph-online/hol-guard/issues/4123)) ([75b8545](https://github.com/hashgraph-online/hol-guard/commit/75b85450835c9539de048609ac70a86a8f1b29ba))
* **guard:** port the benign native file read check to Rust ([#4075](https://github.com/hashgraph-online/hol-guard/issues/4075)) ([f877083](https://github.com/hashgraph-online/hol-guard/commit/f877083ec7f514a63a345a1ba34cd44312c5983a))
* **guard:** port the contained node, TypeScript and Bun script runners to the resident ([#4078](https://github.com/hashgraph-online/hol-guard/issues/4078)) ([67a358c](https://github.com/hashgraph-online/hol-guard/commit/67a358c905f33606edbde86bece22c5218e4b560))
* **guard:** port the sensitive tool-action dispatcher to Rust ([#4246](https://github.com/hashgraph-online/hol-guard/issues/4246)) ([a32ac6d](https://github.com/hashgraph-online/hol-guard/commit/a32ac6d5a2881e10e3d449d5c0e6a25fd5bbf8c2))
* **guard:** port ZCode harness detection to the native runtime ([#4218](https://github.com/hashgraph-online/hol-guard/issues/4218)) ([c50f1e4](https://github.com/hashgraph-online/hol-guard/commit/c50f1e482e335cf1d27529af9d004b5faed75d46))
* **guard:** prepare restricted test execution with native authority ([#4213](https://github.com/hashgraph-online/hol-guard/issues/4213)) ([73c7eb5](https://github.com/hashgraph-online/hol-guard/commit/73c7eb505982534733587df5942c56647b519c9d))
* **guard:** record bounded startup phase timings in the daemon diagnostics ([#4076](https://github.com/hashgraph-online/hol-guard/issues/4076)) ([f529350](https://github.com/hashgraph-online/hol-guard/commit/f529350341ba357e322b4d628af2862725c19de4))
* **guard:** render CLI hook responses and documents in the native resident ([#4172](https://github.com/hashgraph-online/hol-guard/issues/4172)) ([5b5ac3f](https://github.com/hashgraph-online/hol-guard/commit/5b5ac3f9b47ee3c3161d2661ab637570572ffbb0))
* **guard:** render hook harness responses in the native resident ([#4054](https://github.com/hashgraph-online/hol-guard/issues/4054)) ([7e1a027](https://github.com/hashgraph-online/hol-guard/commit/7e1a027d981675418cd53c13421e6de23ccc3fd5))
* **guard:** route package-shim admin through the resident shim_admin op ([#4215](https://github.com/hashgraph-online/hol-guard/issues/4215)) ([1971ab7](https://github.com/hashgraph-online/hol-guard/commit/1971ab7e62493b0f2a5d7a310c1624cfeace4768))
* **guard:** run Codex test commands in the contained runner ([#4170](https://github.com/hashgraph-online/hol-guard/issues/4170)) ([d75f7f7](https://github.com/hashgraph-online/hol-guard/commit/d75f7f7c590536b3116bd03643033e19ca4117f9))
* **guard:** run hol-guard secrets scans and hooks in the native runtime ([#4182](https://github.com/hashgraph-online/hol-guard/issues/4182)) ([78be1d8](https://github.com/hashgraph-online/hol-guard/commit/78be1d8ba27b832891e63acc29e2ff949c468fbd))
* **guard:** send Codex thread continuations from the native resident ([#4125](https://github.com/hashgraph-online/hol-guard/issues/4125)) ([3b9e855](https://github.com/hashgraph-online/hol-guard/commit/3b9e855bb1989263b492e886278998302168e312))
* **guard:** set Watch or Protected per app ([#3952](https://github.com/hashgraph-online/hol-guard/issues/3952)) ([5ff8c0d](https://github.com/hashgraph-online/hol-guard/commit/5ff8c0d93947be66ea32624bfda1d9d0f7b20191))
* **guard:** settle Copilot tool calls in the native resident ([#4209](https://github.com/hashgraph-online/hol-guard/issues/4209)) ([df9e43e](https://github.com/hashgraph-online/hol-guard/commit/df9e43e5689a72418db7eda451a075620869cf44))
* **guard:** validate daemon handler requests in the native resident ([#3979](https://github.com/hashgraph-online/hol-guard/issues/3979)) ([17c2338](https://github.com/hashgraph-online/hol-guard/commit/17c2338034d6bdbf3b11ca5198b34eaed48319e3))
* **guard:** verify Cursor after-observer proofs in the native resident ([#4006](https://github.com/hashgraph-online/hol-guard/issues/4006)) ([bf7bf79](https://github.com/hashgraph-online/hol-guard/commit/bf7bf79c95b7946c7b64e7166952b18c687a6a91))
* **protect:** parse install commands and match cached advisories in the native resident ([#4160](https://github.com/hashgraph-online/hol-guard/issues/4160)) ([4e0c1cd](https://github.com/hashgraph-online/hol-guard/commit/4e0c1cd0cd2116867ce7908c1fc00227ac6a460a))
* **release:** cut optional alpha releases from main through Release Please ([#4099](https://github.com/hashgraph-online/hol-guard/issues/4099)) ([a23f859](https://github.com/hashgraph-online/hol-guard/commit/a23f8596bf023914da8875045d60f4e0bd0ee12a))
* **release:** publish signed Desktop Core sidecars for alpha prereleases ([#4100](https://github.com/hashgraph-online/hol-guard/issues/4100)) ([2f8ffac](https://github.com/hashgraph-online/hol-guard/commit/2f8ffacec49cd8dc17e412ac1970b80ef14a43c3))
* **runtime:** add pinned native process custody and capture ([#3751](https://github.com/hashgraph-online/hol-guard/issues/3751)) ([a3a8148](https://github.com/hashgraph-online/hol-guard/commit/a3a814802a03efe250be70c54b7ad69a355596ef))
* **runtime:** native skill-directory identity on all platforms ([e3807d9](https://github.com/hashgraph-online/hol-guard/commit/e3807d944094262e706664544fa976c3c50aa1e8))
* **runtime:** run the default runtime detectors in the native resident ([#4145](https://github.com/hashgraph-online/hol-guard/issues/4145)) ([dce33e7](https://github.com/hashgraph-online/hol-guard/commit/dce33e717bbab48c288bdd6b287a51fcfc3604f3))


### Bug Fixes

* **ci:** accept the compact native PostToolUse shape in the legacy-mode probe ([#4087](https://github.com/hashgraph-online/hol-guard/issues/4087)) ([99c1ce3](https://github.com/hashgraph-online/hol-guard/commit/99c1ce3f7ad62bccfcea5f6b6aeba0af498f102a))
* **ci:** check the pre-tool command dispatch where it now lives ([#4003](https://github.com/hashgraph-online/hol-guard/issues/4003)) ([3a0b25a](https://github.com/hashgraph-online/hol-guard/commit/3a0b25a9007ef4f4a898016130c17a682de5c6ea))
* **ci:** clear Windows clippy, regression-list and format drift from the native lanes ([#4036](https://github.com/hashgraph-online/hol-guard/issues/4036)) ([139168d](https://github.com/hashgraph-online/hol-guard/commit/139168de795b09609e4c233eb19611276df29385))
* **claude:** give the hook bridge four seconds to reach the daemon ([#4068](https://github.com/hashgraph-online/hol-guard/issues/4068)) ([f584ad3](https://github.com/hashgraph-online/hol-guard/commit/f584ad3b9f7ccccc1ea2ccfd7d012dc5a0ebf8e3))
* **claude:** time the hook from its own request, not the identity challenge ([#4124](https://github.com/hashgraph-online/hol-guard/issues/4124)) ([61e958e](https://github.com/hashgraph-online/hol-guard/commit/61e958ebd019f31efbeab68b1af02c5d1c97526e))
* **cli:** drop an always-true workspace check in Copilot root resolution ([#4258](https://github.com/hashgraph-online/hol-guard/issues/4258)) ([2c3f927](https://github.com/hashgraph-online/hol-guard/commit/2c3f92798ff3cfbef44f2303450a82fc1a599942))
* **cloud-review:** recover expired sign-in without redundant approval ([#3111](https://github.com/hashgraph-online/hol-guard/issues/3111)) ([644faea](https://github.com/hashgraph-online/hol-guard/commit/644faeac5228a3a46eb4ec203dacdffba56ea3ad))
* **codex:** name the real cause when the hook bridge cannot reach the daemon ([#4155](https://github.com/hashgraph-online/hol-guard/issues/4155)) ([bae1805](https://github.com/hashgraph-online/hol-guard/commit/bae1805632ba27e63f7c9f4f6f6cdec78f500a63))
* **contained-process:** stop probing Windows Lib paths on case-insensitive macOS volumes ([#4038](https://github.com/hashgraph-online/hol-guard/issues/4038)) ([7bfb9d0](https://github.com/hashgraph-online/hol-guard/commit/7bfb9d044acec8c72444d6b9a6588e82af811d1e))
* **dashboard:** retry a failed screen once before showing the error page ([#4193](https://github.com/hashgraph-online/hol-guard/issues/4193)) ([9987159](https://github.com/hashgraph-online/hol-guard/commit/9987159fc866119d06bed1ba698dc49d06d1a6a1))
* **extensions:** invite introducing contributors to claim automatically ([#3985](https://github.com/hashgraph-online/hol-guard/issues/3985)) ([b8028fc](https://github.com/hashgraph-online/hol-guard/commit/b8028fcd1d84c16aa11898eb042a70896f20b39e))
* **gauntlet:** accept OMP contained-test runs in core cases only when fully bound ([#4267](https://github.com/hashgraph-online/hol-guard/issues/4267)) ([f189056](https://github.com/hashgraph-online/hol-guard/commit/f18905678a8e386395e53a64ebfb2b54084be7e1))
* **gauntlet:** ask for each listed command as its own Bash call ([#4270](https://github.com/hashgraph-online/hol-guard/issues/4270)) ([1210e0c](https://github.com/hashgraph-online/hol-guard/commit/1210e0c9924fdd30a53fbf6ea39f898bf0776774))
* **gauntlet:** bind OMP raw reads to their resolved source ([#4045](https://github.com/hashgraph-online/hol-guard/issues/4045)) ([1bf30fd](https://github.com/hashgraph-online/hol-guard/commit/1bf30fd5d4396c508f765f87a6bfda6360db8fb8))
* **gauntlet:** bind scratch-directory output to SDK timing metadata ([#4031](https://github.com/hashgraph-online/hol-guard/issues/4031)) ([bddeb22](https://github.com/hashgraph-online/hol-guard/commit/bddeb2244e5f43f137aaca3c6a111faf74227905))
* **gauntlet:** keep Luna inference streams alive ([45d8b4b](https://github.com/hashgraph-online/hol-guard/commit/45d8b4be5cbeb54ee6cbc1ed7824cfe9efcc5c6c))
* **gauntlet:** match the native session-tool contract ([#3995](https://github.com/hashgraph-online/hol-guard/issues/3995)) ([e23ab57](https://github.com/hashgraph-online/hol-guard/commit/e23ab5725ed2e3611010ac00ba7668411ebb141d))
* **gauntlet:** reconcile delegated model and tool evidence ([af4a627](https://github.com/hashgraph-online/hol-guard/commit/af4a627652a60343ddb1af83917bd5972d44ee10))
* **gauntlet:** stop the Guard tap from serializing parallel reviews ([#4149](https://github.com/hashgraph-online/hol-guard/issues/4149)) ([a3c6c11](https://github.com/hashgraph-online/hol-guard/commit/a3c6c11793f2be3e231882657e35d19489c8d9c7))
* **gauntlet:** verify SDK eval bridge execution ([ab2ec13](https://github.com/hashgraph-online/hol-guard/commit/ab2ec138dd24504066e319ba5fbd0657597e3fac))
* **guard:** accept constant text encodings in PowerShell file calls ([#3970](https://github.com/hashgraph-online/hol-guard/issues/3970)) ([291afeb](https://github.com/hashgraph-online/hol-guard/commit/291afebffd36dfaa0f4a585297e6a256eb679cc8))
* **guard:** accept Promise.all reads and console.log output in Oh My Pi eval ([#4139](https://github.com/hashgraph-online/hol-guard/issues/4139)) ([919b5cc](https://github.com/hashgraph-online/hol-guard/commit/919b5cc91dbfe726ad9c7acbc328ece309e92d12))
* **guard:** accept repeated separators in exact Windows drive targets ([#4033](https://github.com/hashgraph-online/hol-guard/issues/4033)) ([bce3218](https://github.com/hashgraph-online/hol-guard/commit/bce3218f9c25ef523467efa0c8a1e1d38231fd1e))
* **guard:** accept the ZCode managed-hook marker when cmd.exe passes it as arguments ([#3992](https://github.com/hashgraph-online/hol-guard/issues/3992)) ([8794a77](https://github.com/hashgraph-online/hol-guard/commit/8794a77aa7561966be4feb075754efe4f85383be))
* **guard:** admit bounded read-only shell probes in the native proof ([#3973](https://github.com/hashgraph-online/hol-guard/issues/3973)) ([d9fc01e](https://github.com/hashgraph-online/hol-guard/commit/d9fc01e9f4c33d26944dcc8844eb74ffb5d04ca1))
* **guard:** allow bounded Oh My Pi task, eval, listing, skill and artifact reads ([#3959](https://github.com/hashgraph-online/hol-guard/issues/3959)) ([180b0af](https://github.com/hashgraph-online/hol-guard/commit/180b0af9f8e2dc793fba9a93d48ea77e935156e2))
* **guard:** allow file reads of Git HEAD and ref files in workspace repositories ([#4134](https://github.com/hashgraph-online/hol-guard/issues/4134)) ([21eeb08](https://github.com/hashgraph-online/hol-guard/commit/21eeb08cc01021545d08248aeea54f10e7231069))
* **guard:** allow git reads with untracked nested repos and registered linked worktrees ([#3960](https://github.com/hashgraph-online/hol-guard/issues/3960)) ([0026040](https://github.com/hashgraph-online/hol-guard/commit/0026040967a4c6a906f101934b85cbe8f193f30f))
* **guard:** allow linked worktrees to read refs in their common git dir ([#4163](https://github.com/hashgraph-online/hol-guard/issues/4163)) ([fa2b79b](https://github.com/hashgraph-online/hol-guard/commit/fa2b79b2deb8c1c5c17ae1fff1599c92d7ec7180))
* **guard:** allow lone version queries for package tools and rustup-proxied cargo ([#4077](https://github.com/hashgraph-online/hol-guard/issues/4077)) ([ce2643e](https://github.com/hashgraph-online/hol-guard/commit/ce2643e09332d4eb7db7ece09f1c3621641f51ba))
* **guard:** allow names-only listings of the Oh My Pi agent root ([#4263](https://github.com/hashgraph-online/hol-guard/issues/4263)) ([f4b49e2](https://github.com/hashgraph-online/hol-guard/commit/f4b49e201135f5dce64f254b84e917c1ba6b2572))
* **guard:** allow read-only git branch listings and hash-object reads without approval ([#4056](https://github.com/hashgraph-online/hol-guard/issues/4056)) ([d4026a6](https://github.com/hashgraph-online/hol-guard/commit/d4026a673dfbe03de34f4e6303006f0177869f7e))
* **guard:** allow recursive copies that create a new workspace tree ([#4192](https://github.com/hashgraph-online/hol-guard/issues/4192)) ([738c6c7](https://github.com/hashgraph-online/hol-guard/commit/738c6c78a2d97b84f2aa72c6eb2f4737e3572d14))
* **guard:** allow rg searches of sibling repositories below home ([#4166](https://github.com/hashgraph-online/hol-guard/issues/4166)) ([6ea1954](https://github.com/hashgraph-online/hol-guard/commit/6ea1954a3478ac0c105cf2c31850f600e1a28189))
* **guard:** allow the contained pytest runner route Guard recommends ([#4044](https://github.com/hashgraph-online/hol-guard/issues/4044)) ([a057e07](https://github.com/hashgraph-online/hol-guard/commit/a057e07576b6bc12a44e9c64c4eabebc6eb6424b))
* **guard:** bound CLI-run hook native evaluation with a real deadline instead of 0.75s ([#4104](https://github.com/hashgraph-online/hol-guard/issues/4104)) ([d3bf08b](https://github.com/hashgraph-online/hol-guard/commit/d3bf08bbcacfcb8f1f8d5f2f8647c47ca3124e33))
* **guard:** carry a bounded reason when the resident prerequisite cannot be provisioned ([#4074](https://github.com/hashgraph-online/hol-guard/issues/4074)) ([e3f0206](https://github.com/hashgraph-online/hol-guard/commit/e3f0206722084b1c2bea18416849df4d5b1a15e1))
* **guard:** contain builds and tests run after cd into a sibling repository ([#4262](https://github.com/hashgraph-online/hol-guard/issues/4262)) ([f143996](https://github.com/hashgraph-online/hol-guard/commit/f14399633af333e520a8e7abbaa7932a58135db9))
* **guard:** contain test-named TypeScript and JavaScript scripts ([#4268](https://github.com/hashgraph-online/hol-guard/issues/4268)) ([8a621d4](https://github.com/hashgraph-online/hol-guard/commit/8a621d4fc5ce8f2606abf0ff29c338fe21bd4786))
* **guard:** daemon repair no longer fails when one lifecycle request lapses on a slow host ([#4115](https://github.com/hashgraph-online/hol-guard/issues/4115)) ([d38b591](https://github.com/hashgraph-online/hol-guard/commit/d38b591bac9396eb8f6f36201f200e10a79506e7))
* **guard:** expand named-user skill rules, widen aibom deadlines, back off MCP enrichment ([#4230](https://github.com/hashgraph-online/hol-guard/issues/4230)) ([084de22](https://github.com/hashgraph-online/hol-guard/commit/084de22a1f9f6f6566f9752ec7c77616eaf9b63c))
* **guard:** fail Codex hook health and update loudly when a Guard handler points at a deleted program ([#4089](https://github.com/hashgraph-online/hol-guard/issues/4089)) ([9ea8913](https://github.com/hashgraph-online/hol-guard/commit/9ea8913165750012d9cc44110241ed8841151c30))
* **guard:** give a cold resident spawn an allowance on daemon lifecycle verdicts ([#4023](https://github.com/hashgraph-online/hol-guard/issues/4023)) ([22d4a21](https://github.com/hashgraph-online/hol-guard/commit/22d4a2114c48e71839cf09918c3eaf844b2f7be7))
* **guard:** give Pi ls, find and grep the same bounded proofs as Oh My Pi ([#4082](https://github.com/hashgraph-online/hol-guard/issues/4082)) ([74bcb6f](https://github.com/hashgraph-online/hol-guard/commit/74bcb6fc67524a7788cb035733a786e3be1ee13e))
* **guard:** honor Extensions Allow for plain git fetch origin ([#3953](https://github.com/hashgraph-online/hol-guard/issues/3953)) ([29d2f37](https://github.com/hashgraph-online/hol-guard/commit/29d2f37b3238374ab59e1de9159c1c6e0c26392a))
* **guard:** keep a Codex hook waiting for a daemon that is still starting ([#4179](https://github.com/hashgraph-online/hol-guard/issues/4179)) ([d116a03](https://github.com/hashgraph-online/hol-guard/commit/d116a0320548eef15383223d7e4b629f9fea967d))
* **guard:** keep a slow-starting daemon alive instead of terminating it ([#4106](https://github.com/hashgraph-online/hol-guard/issues/4106)) ([4752bea](https://github.com/hashgraph-online/hol-guard/commit/4752beaf8438580ed7ed1e1980f9e05552e23148))
* **guard:** keep a slow-starting daemon alive when its start budget runs out ([#4168](https://github.com/hashgraph-online/hol-guard/issues/4168)) ([f15a541](https://github.com/hashgraph-online/hol-guard/commit/f15a54163b2c826cd190a13d74aadbd51bc9734e))
* **guard:** keep Git read proofs stable in large repositories and on busy hosts ([#4120](https://github.com/hashgraph-online/hol-guard/issues/4120)) ([00ccd7f](https://github.com/hashgraph-online/hol-guard/commit/00ccd7f9449ddcc7007ec302e3c1176cd6222dbd))
* **guard:** keep Git read proofs when loader search paths point at trusted system directories ([#4094](https://github.com/hashgraph-online/hol-guard/issues/4094)) ([cf00113](https://github.com/hashgraph-online/hol-guard/commit/cf0011371910cc63f6bc03817e2001cbaffbc9d2))
* **guard:** keep Git read proofs when the loader search path names a home toolchain directory ([#4144](https://github.com/hashgraph-online/hol-guard/issues/4144)) ([9773ed0](https://github.com/hashgraph-online/hol-guard/commit/9773ed047c491132a22d6a90d7330108ee0ab65e))
* **guard:** keep non-finite package-shim manifest fields ([#4265](https://github.com/hashgraph-online/hol-guard/issues/4265)) ([1302423](https://github.com/hashgraph-online/hol-guard/commit/1302423a2bc77e3c822f196bfb3fb8be352040e1))
* **guard:** keep read-only proofs through 2&gt;&1, allow Oh My Pi Python reads, and let the gate see real Git config ([#4035](https://github.com/hashgraph-online/hol-guard/issues/4035)) ([9562066](https://github.com/hashgraph-online/hol-guard/commit/9562066c9ef00712d7205be449a34ddd47944052))
* **guard:** keep the code from a framed resident refusal in policy bundle calls ([#4055](https://github.com/hashgraph-online/hol-guard/issues/4055)) ([00be9ff](https://github.com/hashgraph-online/hol-guard/commit/00be9ffcadb54092cfce7aebaac5e94a6da0342d))
* **guard:** keep the policy-floor warning silent on proven-safe tool output ([#4251](https://github.com/hashgraph-online/hol-guard/issues/4251)) ([c25c379](https://github.com/hashgraph-online/hol-guard/commit/c25c3794520bd4cc3b4044d94ffec5930e34849e))
* **guard:** let bounded staged diffs use the ordinary git read proof ([#4269](https://github.com/hashgraph-online/hol-guard/issues/4269)) ([7d84b0d](https://github.com/hashgraph-online/hol-guard/commit/7d84b0d1ad09822f2797500ebe97b130863986a0))
* **guard:** let du, df, diff and git config reads run without review ([#4260](https://github.com/hashgraph-online/hol-guard/issues/4260)) ([ccb9d14](https://github.com/hashgraph-online/hol-guard/commit/ccb9d149d7c9e45ae420cd5682fab265f40ecbee))
* **guard:** let enabled GitHub permissions cover GraphQL mutations and [@mentions](https://github.com/mentions) ([#4202](https://github.com/hashgraph-online/hol-guard/issues/4202)) ([6f2876a](https://github.com/hashgraph-online/hol-guard/commit/6f2876a1198d5d3c0919662a72c009f743591611))
* **guard:** let Oh My Pi search its own artifact reports ([#4165](https://github.com/hashgraph-online/hol-guard/issues/4165)) ([322fae8](https://github.com/hashgraph-online/hol-guard/commit/322fae8186ed008e47d1570cef7d960fa3cc8b1b))
* **guard:** let prompts that only name a credential stay benign ([#3955](https://github.com/hashgraph-online/hol-guard/issues/3955)) ([53cc010](https://github.com/hashgraph-online/hol-guard/commit/53cc0103e95d5fcb9d457163d3c895e46faedd9e))
* **guard:** list Next.js bracket route folders without review ([#4161](https://github.com/hashgraph-online/hol-guard/issues/4161)) ([83bf7e7](https://github.com/hashgraph-online/hol-guard/commit/83bf7e7d9d2320047251d9df1cc6091b8c1a6067))
* **guard:** make the dead-daemon fast path and hook-removal floor work end to end ([#3984](https://github.com/hashgraph-online/hol-guard/issues/3984)) ([5d09b78](https://github.com/hashgraph-online/hol-guard/commit/5d09b782e7b1c9f79e661d9ed11897b0095d1623))
* **guard:** prove benign omp/zcode reads, globs and constant evals natively ([#4052](https://github.com/hashgraph-online/hol-guard/issues/4052)) ([db12664](https://github.com/hashgraph-online/hol-guard/commit/db12664aebe2a4a4ca6da2cd5274b3f97948e528))
* **guard:** prove cd-compound and -C git history reads as read-only ([#4047](https://github.com/hashgraph-online/hol-guard/issues/4047)) ([541316a](https://github.com/hashgraph-online/hol-guard/commit/541316a3e88feb125bf925755cd0e0f7b0236c9a))
* **guard:** prove each file in a multi-file cat read ([#4050](https://github.com/hashgraph-online/hol-guard/issues/4050)) ([b1efe28](https://github.com/hashgraph-online/hol-guard/commit/b1efe285461acf879939608dd9c530e06011c980))
* **guard:** prove read-only rg, fd and git -C across repositories below home ([#4112](https://github.com/hashgraph-online/hol-guard/issues/4112)) ([02aac58](https://github.com/hashgraph-online/hol-guard/commit/02aac58e8d98e0229a546e833d2bcc6308c2988c))
* **guard:** prove rg glob operands by expanding them like the shell ([#4069](https://github.com/hashgraph-online/hol-guard/issues/4069)) ([4a73814](https://github.com/hashgraph-online/hol-guard/commit/4a738143b6dca7db58b387bc0ab20bf6d35b5c68))
* **guard:** publish the verifier key atomically on first provision ([#4096](https://github.com/hashgraph-online/hol-guard/issues/4096)) ([bf767c3](https://github.com/hashgraph-online/hol-guard/commit/bf767c3807105be3e6290b5554cc71543b3d18e2))
* **guard:** read hook stdin as UTF-8 on every platform ([#4066](https://github.com/hashgraph-online/hol-guard/issues/4066)) ([e76a3b0](https://github.com/hashgraph-online/hol-guard/commit/e76a3b054408ce2900d7c922f46429abe4ad2cc8))
* **guard:** recover the native runtime after it dies and fail hooks fast ([#4058](https://github.com/hashgraph-online/hol-guard/issues/4058)) ([0efe479](https://github.com/hashgraph-online/hol-guard/commit/0efe47992500d1d7504d2727a94e3f494b4f2a13))
* **guard:** refresh a superseded policy snapshot before failing a daemon hook ([#4131](https://github.com/hashgraph-online/hol-guard/issues/4131)) ([4bf0c32](https://github.com/hashgraph-online/hol-guard/commit/4bf0c3225ccdec4bb72186a9bbf7aa3815cae004))
* **guard:** resolve new-code Sonar findings in hook removal, state prune and Windows capture ([#4032](https://github.com/hashgraph-online/hol-guard/issues/4032)) ([ef0f876](https://github.com/hashgraph-online/hol-guard/commit/ef0f8760146aa4b9466a1d94f7d1bfa368692756))
* **guard:** retry truncated daemon GET bodies read through read1 ([#3981](https://github.com/hashgraph-online/hol-guard/issues/3981)) ([8c3b1a7](https://github.com/hashgraph-online/hol-guard/commit/8c3b1a710d4edd833988efde228f802b53d6f52e))
* **guard:** reuse the native review binding when queueing a review ([#4243](https://github.com/hashgraph-online/hol-guard/issues/4243)) ([ab46ac6](https://github.com/hashgraph-online/hol-guard/commit/ab46ac68d4c967a2a20b28a8b9c9877873796e86))
* **guard:** review PostToolUse results after a contained test supersedes the policy snapshot ([#4272](https://github.com/hashgraph-online/hol-guard/issues/4272)) ([f905512](https://github.com/hashgraph-online/hol-guard/commit/f9055129f882448f18f3784f65fbce8a1e265e05))
* **guard:** review writes that place a shared library below home ([#4154](https://github.com/hashgraph-online/hol-guard/issues/4154)) ([d38713c](https://github.com/hashgraph-online/hol-guard/commit/d38713c995886f53404aa4fa89250591f75e06dc))
* **guard:** run Claude Code test commands in the contained runner on macOS ([#4157](https://github.com/hashgraph-online/hol-guard/issues/4157)) ([3449d43](https://github.com/hashgraph-online/hol-guard/commit/3449d43cb604aed34bdd1dc9cbf6cb071906f62a))
* **guard:** run test-named Python scripts in the read-only inline-eval boundary ([#4199](https://github.com/hashgraph-online/hol-guard/issues/4199)) ([120f87b](https://github.com/hashgraph-online/hol-guard/commit/120f87bce027f823fc39c03e69bfcb09aebfa64a))
* **guard:** scale the resident client handshake window with the request budget ([#4062](https://github.com/hashgraph-online/hol-guard/issues/4062)) ([75d40b2](https://github.com/hashgraph-online/hol-guard/commit/75d40b2ae8c39c41089ae209942c8cbf5e36b502))
* **guard:** skip the unknown-publisher review for proven constant MCP evals ([#4177](https://github.com/hashgraph-online/hol-guard/issues/4177)) ([805d5d3](https://github.com/hashgraph-online/hol-guard/commit/805d5d3e96925e2192062962b8e4c29e11dd048f))
* **guard:** stop rendering the policy-floor warning on proven-safe tool calls ([#4060](https://github.com/hashgraph-online/hol-guard/issues/4060)) ([807c953](https://github.com/hashgraph-online/hol-guard/commit/807c9531daf468b4a2516c596062d45eada9cc4f))
* **guard:** stop reviewing ordinary git reads for a configured textconv driver ([#4107](https://github.com/hashgraph-online/hol-guard/issues/4107)) ([6c4e51d](https://github.com/hashgraph-online/hol-guard/commit/6c4e51d88b63cc9a89232935b7f04449185b2fbf))
* **guard:** treat a workspace in the macOS per-user temporary directory as a workspace ([#4126](https://github.com/hashgraph-online/hol-guard/issues/4126)) ([c939823](https://github.com/hashgraph-online/hol-guard/commit/c939823167621abe1e6bc6084f89847a9c63622d))
* **guard:** treat writes into user-owned temp directories as bounded file writes ([#3958](https://github.com/hashgraph-online/hol-guard/issues/3958)) ([53853e5](https://github.com/hashgraph-online/hol-guard/commit/53853e53410a17d4dc1a2f0f50d304f666ac2749))
* **omp:** admit bounded reads and scan typed reports before submission ([#3998](https://github.com/hashgraph-online/hol-guard/issues/3998)) ([08ebbe1](https://github.com/hashgraph-online/hol-guard/commit/08ebbe12fd107a50dbe0a3751966cbd948989b01))
* **omp:** let ordinary skill, artifact, scratch and raw reads complete ([#4017](https://github.com/hashgraph-online/hol-guard/issues/4017)) ([4136e0a](https://github.com/hashgraph-online/hol-guard/commit/4136e0ac62febc7a89404f2e680099949e8cdce7))
* **release:** give release jobs their own GitHub App token and retry rate-limited API calls ([#4143](https://github.com/hashgraph-online/hol-guard/issues/4143)) ([00b066d](https://github.com/hashgraph-online/hol-guard/commit/00b066dc8b5aa42a67d269042c15cde3827844c4))
* **release:** read the PyPI publish job from the first publish attempt ([#3972](https://github.com/hashgraph-online/hol-guard/issues/3972)) ([626e4f1](https://github.com/hashgraph-online/hol-guard/commit/626e4f118bf01817eeb6ba5fef62fda854ee4d1c))
* **release:** verify alpha Core sidecar wheels against the GitHub prerelease ([#4117](https://github.com/hashgraph-online/hol-guard/issues/4117)) ([d7759da](https://github.com/hashgraph-online/hol-guard/commit/d7759da490fe1b98cf1d7eb1fb1a8cae7bba4c84))
* **runtime:** gate the remaining Unix-only imports for Windows clippy ([#4051](https://github.com/hashgraph-online/hol-guard/issues/4051)) ([ec4936f](https://github.com/hashgraph-online/hol-guard/commit/ec4936f9f81c2e392dd63153b07a65a7dfe4ee67))
* **update:** install the native alpha wheel from the GitHub prerelease ([#4118](https://github.com/hashgraph-online/hol-guard/issues/4118)) ([df3fad4](https://github.com/hashgraph-online/hol-guard/commit/df3fad42e6acf3f317a21f7ea796c05f70815d52))
* **update:** only offer alpha releases whose GitHub prerelease tag is still live ([#4097](https://github.com/hashgraph-online/hol-guard/issues/4097)) ([8d96ae7](https://github.com/hashgraph-online/hol-guard/commit/8d96ae755a1d4906394d387cd3af4068c533a848))


### Performance Improvements

* **gauntlet:** build qualification wheels with a fast development profile ([#4252](https://github.com/hashgraph-online/hol-guard/issues/4252)) ([71de248](https://github.com/hashgraph-online/hol-guard/commit/71de2489aead0c75b5c31e09064d64023015eca3))
* **guard:** build the warm MCP tools/call identity in one resident call ([#4247](https://github.com/hashgraph-online/hol-guard/issues/4247)) ([c87c25c](https://github.com/hashgraph-online/hol-guard/commit/c87c25c1af0b35b3cd1dda20c2ee9341413d4552))
* **guard:** cut hook client import closure for codex and bounded bridges ([#4176](https://github.com/hashgraph-online/hol-guard/issues/4176)) ([c191daa](https://github.com/hashgraph-online/hol-guard/commit/c191daafc36d9f3f4aee87a4db54a536719229fb))
* **guard:** decide MCP extension grants in the resident, delete Python hops ([#4171](https://github.com/hashgraph-online/hol-guard/issues/4171)) ([bb3f452](https://github.com/hashgraph-online/hol-guard/commit/bb3f452bb6add4bf98d2744f4b90c6a5f8743eeb))
* **guard:** discover the native runtime once per hook request ([#4224](https://github.com/hashgraph-online/hol-guard/issues/4224)) ([9d38526](https://github.com/hashgraph-online/hol-guard/commit/9d38526b2afa543b7aca7fa371cc83e28f835775))
* **guard:** fuse the MCP tools/call quiet edge, write and response into one resident exchange ([#4206](https://github.com/hashgraph-online/hol-guard/issues/4206)) ([9559124](https://github.com/hashgraph-online/hol-guard/commit/9559124b48b254e5711c1cfc6ed46cc2117d39c1))
* **guard:** give the pi hook hot path latency headroom ([#3990](https://github.com/hashgraph-online/hol-guard/issues/3990)) ([472d54e](https://github.com/hashgraph-online/hol-guard/commit/472d54e61aa8b6b3423d6c6f611a0070af026486))
* **guard:** keep the Claude hook bridge off the daemon manager and adapter imports ([#4136](https://github.com/hashgraph-online/hol-guard/issues/4136)) ([ff5a07c](https://github.com/hashgraph-online/hol-guard/commit/ff5a07c48e3849834cfb67cd5aaed9214754f8b4))
* **guard:** move OCI bundle evidence, verdict and plan digest to the native resident ([#4013](https://github.com/hashgraph-online/hol-guard/issues/4013)) ([4708a70](https://github.com/hashgraph-online/hol-guard/commit/4708a7011bfd02ea61652ca71c206db3bfa68282))
* **guard:** move stdio sensitive-read decisions into the native resident ([#3986](https://github.com/hashgraph-online/hol-guard/issues/3986)) ([4fda2b7](https://github.com/hashgraph-online/hol-guard/commit/4fda2b7b05af968626b374962c2acf3dc41bb61a))
* **guard:** one resident store call for MCP tool-call evidence ([e9814d7](https://github.com/hashgraph-online/hol-guard/commit/e9814d78ea81b24fe0c343b03d7fa5621d9bc452))
* **guard:** read saved MCP tool policy inside the resident decide op ([#4211](https://github.com/hashgraph-online/hol-guard/issues/4211)) ([7b93e73](https://github.com/hashgraph-online/hol-guard/commit/7b93e735c8f07984fddf8954143902374a9d9142))
* **guard:** reuse the verified runtime status when a review needs approval ([#4169](https://github.com/hashgraph-online/hol-guard/issues/4169)) ([da723a4](https://github.com/hashgraph-online/hol-guard/commit/da723a48b221c135cbce3bade1bab3ddb4959044))
* **guard:** skip the unused invocation-preview round trip for command-less hook records ([#4225](https://github.com/hashgraph-online/hol-guard/issues/4225)) ([1b76783](https://github.com/hashgraph-online/hol-guard/commit/1b76783140a37e849645f943984f587acaa52cfa))
* **guard:** speed up cached path re-checks and measure daemon workloads after the client pool warms ([#4222](https://github.com/hashgraph-online/hol-guard/issues/4222)) ([d50c973](https://github.com/hashgraph-online/hol-guard/commit/d50c973ce640ab2fbfbd19c7710f87301b30248c))
* **guard:** validate the native runtime once per hook request ([3547733](https://github.com/hashgraph-online/hol-guard/commit/354773377a2476bdb1b77fba7052b4912ee6325b))
* **release:** compile alpha native binaries in parallel with fast codegen ([#4152](https://github.com/hashgraph-online/hol-guard/issues/4152)) ([f5f4d6d](https://github.com/hashgraph-online/hol-guard/commit/f5f4d6df0f81ab0fb87521e8b2aecc506af20c79))
* **release:** overlap the alpha prerelease with PyPI and compile Windows alpha crates at opt-level 0 ([#4174](https://github.com/hashgraph-online/hol-guard/issues/4174)) ([4470271](https://github.com/hashgraph-online/hol-guard/commit/4470271d2ef55bc072e8473203db6f407304a7bc))

## [3.42.0](https://github.com/hashgraph-online/hol-guard/compare/v3.41.0...v3.42.0) (2026-10-10)


### Features

* **guard:** move policy bundle authority to the native resident ([#3938](https://github.com/hashgraph-online/hol-guard/issues/3938)) ([acc0451](https://github.com/hashgraph-online/hol-guard/commit/acc0451a4e025e65d9f1799a95e83941ced18e5b))
* **guard:** move review event outbox persistence into the native resident ([#3935](https://github.com/hashgraph-online/hol-guard/issues/3935)) ([692072d](https://github.com/hashgraph-online/hol-guard/commit/692072d00ca9b05110a04a084a05677967bd7af3))
* **guard:** parse a bounded PowerShell subset for Windows command controls ([#3948](https://github.com/hashgraph-online/hol-guard/issues/3948)) ([adb624f](https://github.com/hashgraph-online/hol-guard/commit/adb624fea3378bba9e5cdda4b40c73b8a0943285))


### Bug Fixes

* **extensions:** preserve public records and isolate generated outputs ([#3882](https://github.com/hashgraph-online/hol-guard/issues/3882)) ([11f7380](https://github.com/hashgraph-online/hol-guard/commit/11f73801e1582363a3fc2e0b96f7cfde448b528c))
* **guard:** back off Guard Cloud token refresh after any rejected refresh request ([#3944](https://github.com/hashgraph-online/hol-guard/issues/3944)) ([20a475b](https://github.com/hashgraph-online/hol-guard/commit/20a475b30fd81dbd4c12ae0f078461a91fd2cd20))
* **guard:** flag prompts that request secret values, not ones that name them ([#3947](https://github.com/hashgraph-online/hol-guard/issues/3947)) ([5df7c36](https://github.com/hashgraph-online/hol-guard/commit/5df7c36cb4d1ce10544e5985988b601f86e81eaf))
* **guard:** treat a missing Windows state directory as an unprovisioned home ([#3957](https://github.com/hashgraph-online/hol-guard/issues/3957)) ([8fe5569](https://github.com/hashgraph-online/hol-guard/commit/8fe55699c4c0420677cd96ec24c0d880e42c4b4a))


### Performance Improvements

* **ci:** dedupe decision-diff corpus evals and raise eval parallelism ([#3941](https://github.com/hashgraph-online/hol-guard/issues/3941)) ([d9d76ba](https://github.com/hashgraph-online/hol-guard/commit/d9d76ba0b3928552ced5bef36ca14717ea0332ed))
* **ci:** isolate 131s capability-cleanup gate to serial lane ([#3946](https://github.com/hashgraph-online/hol-guard/issues/3946)) ([53eda59](https://github.com/hashgraph-online/hol-guard/commit/53eda59b09a8f7d640a0a94863c7666d2b6592f3))
* **guard:** reuse verified business source and exact-action token in native review ([#3954](https://github.com/hashgraph-online/hol-guard/issues/3954)) ([5d52b80](https://github.com/hashgraph-online/hol-guard/commit/5d52b800a959cc3c1a4436932b8597adfce21d12))
* **guard:** share one store connection across desktop bootstrap ([#3945](https://github.com/hashgraph-online/hol-guard/issues/3945)) ([8b8671c](https://github.com/hashgraph-online/hol-guard/commit/8b8671cc3b179b19d965ce18564230105198a0d9))

## [3.41.0](https://github.com/hashgraph-online/hol-guard/compare/v3.40.0...v3.41.0) (2026-10-10)


### Features

* **guard:** move approval gate decisions into the native resident ([#3927](https://github.com/hashgraph-online/hol-guard/issues/3927)) ([e0acddb](https://github.com/hashgraph-online/hol-guard/commit/e0acddbedc96dd7fbc886e6824476551f2452f08))


### Bug Fixes

* **release:** raise the Windows wheel size budget ([#3937](https://github.com/hashgraph-online/hol-guard/issues/3937)) ([10cd298](https://github.com/hashgraph-online/hol-guard/commit/10cd298e085e9f7b0a99cc812dea7aa2e8e473bc))

## [3.40.0](https://github.com/hashgraph-online/hol-guard/compare/v3.39.0...v3.40.0) (2026-10-10)


### Features

* **ci:** add runtime majority-share report ([#3924](https://github.com/hashgraph-online/hol-guard/issues/3924)) ([4e920f1](https://github.com/hashgraph-online/hol-guard/commit/4e920f1781984e88ee237e7110ffb5d26fdf489c))
* **guard:** build request shell context in the Rust resident ([#3909](https://github.com/hashgraph-online/hol-guard/issues/3909)) ([00a8570](https://github.com/hashgraph-online/hol-guard/commit/00a8570ec2b48775774c5d109211ca0f0b47bed8))
* **guard:** classify detector false positives in the Rust resident ([#3900](https://github.com/hashgraph-online/hol-guard/issues/3900)) ([87654ca](https://github.com/hashgraph-online/hol-guard/commit/87654cab725dcbd8c737c62a95362a2ee80ab0f6))
* **guard:** compose artifact hook decisions in the Rust resident ([#3916](https://github.com/hashgraph-online/hol-guard/issues/3916)) ([702f83a](https://github.com/hashgraph-online/hol-guard/commit/702f83a0d159a6f215c09d917d9b815a4147222d))
* **guard:** compose command effects in the Rust resident ([#3914](https://github.com/hashgraph-online/hol-guard/issues/3914)) ([641bfec](https://github.com/hashgraph-online/hol-guard/commit/641bfecb488e5a82a761799927987d2333db40b2))
* **guard:** decide contributed MCP policy in the Rust resident ([#3913](https://github.com/hashgraph-online/hol-guard/issues/3913)) ([79754cd](https://github.com/hashgraph-online/hol-guard/commit/79754cdcb04a391ffe164d0443d6384b2f90193e))
* **guard:** decide generic hook payloads in the Rust resident ([#3915](https://github.com/hashgraph-online/hol-guard/issues/3915)) ([a3b4f6b](https://github.com/hashgraph-online/hol-guard/commit/a3b4f6b52323432151bec694b510e548cc88385f))
* **guard:** decide MCP proxy routing and package composition in the resident ([#3930](https://github.com/hashgraph-online/hol-guard/issues/3930)) ([0980ca4](https://github.com/hashgraph-online/hol-guard/commit/0980ca455a5cba731df4683e272f259ec0ed25f6))
* **guard:** decide MCP tool-call policy in the Rust resident ([#3912](https://github.com/hashgraph-online/hol-guard/issues/3912)) ([43f343e](https://github.com/hashgraph-online/hol-guard/commit/43f343edee463f84ea6e4cff97971d9fab3718f4))
* **guard:** evaluate package supply-chain requests in the resident ([#3901](https://github.com/hashgraph-online/hol-guard/issues/3901)) ([2fd62a5](https://github.com/hashgraph-online/hol-guard/commit/2fd62a5e4e4bc4f20d1da2471d83aae526fb4668))
* **guard:** inspect compound git commands in the Rust resident ([#3904](https://github.com/hashgraph-online/hol-guard/issues/3904)) ([0732820](https://github.com/hashgraph-online/hol-guard/commit/0732820797c0fb64360b82ad7fbb2ac89b0cbb74))
* **guard:** move guard run authority transforms into the native resident ([#3925](https://github.com/hashgraph-online/hol-guard/issues/3925)) ([2fc5df5](https://github.com/hashgraph-online/hol-guard/commit/2fc5df5f8621c148acd306c67affe90bdd4f8dda))
* **guard:** Rust-owned catalog read model behind authenticated /v2 routes ([#3859](https://github.com/hashgraph-online/hol-guard/issues/3859)) ([8d2387a](https://github.com/hashgraph-online/hol-guard/commit/8d2387a8c57663f21eb85749636d4c9d8b63498e))


### Bug Fixes

* **archive:** bound tar metadata and bind policy passes to the archive digest ([#3905](https://github.com/hashgraph-online/hol-guard/issues/3905)) ([0a3be4d](https://github.com/hashgraph-online/hol-guard/commit/0a3be4d808487175888a2e46904b8cb943891d46))
* **ci:** bind the native source compiler in the scheduling-sensitive lane ([#3931](https://github.com/hashgraph-online/hol-guard/issues/3931)) ([0f6aecf](https://github.com/hashgraph-online/hol-guard/commit/0f6aecfb360a75f31325f97e614a52a9db020819))
* **ci:** raise coverage shard count 192 to 256 ([#3911](https://github.com/hashgraph-online/hol-guard/issues/3911)) ([50c3213](https://github.com/hashgraph-online/hol-guard/commit/50c3213b58f80671b2cba5c937534c48efc6d629))
* **ci:** reduce release API usage and repair Windows compilation ([c412d84](https://github.com/hashgraph-online/hol-guard/commit/c412d841caf0d085943fd3a8ae2cad2a82d63b32))
* **ci:** set native compiler env in serial lane for decision-diff isolation ([#3932](https://github.com/hashgraph-online/hol-guard/issues/3932)) ([c54095b](https://github.com/hashgraph-online/hol-guard/commit/c54095bc3b6a3b2a45280e9eb3b32d7af20d5075))
* **ci:** warm native resident for saved_v1; re-isolate flaky bridge daemon tests ([#3898](https://github.com/hashgraph-online/hol-guard/issues/3898)) ([47ed52c](https://github.com/hashgraph-online/hol-guard/commit/47ed52cb20050406b99aa0a5b1ac6c747b92e685))
* **guard:** evaluate PowerShell type-literal commands instead of blocking them as malformed ([#3918](https://github.com/hashgraph-online/hol-guard/issues/3918)) ([d9e3655](https://github.com/hashgraph-online/hol-guard/commit/d9e36559769d48a3912b63a92f50df635ccff3d0))
* **guard:** retain business-policy sources in the Windows vault ([#3902](https://github.com/hashgraph-online/hol-guard/issues/3902)) ([74ccf04](https://github.com/hashgraph-online/hol-guard/commit/74ccf04b88067892b3194a5efe67004301a3a258))
* **release:** publish provenance for extension snapshots ([7a71222](https://github.com/hashgraph-online/hol-guard/commit/7a712222b1a7f4708218fe1487a430ae1502fb4f))
* **release:** raise native wheel size budgets for 3.40.0 growth ([#3920](https://github.com/hashgraph-online/hol-guard/issues/3920)) ([e95e5c3](https://github.com/hashgraph-online/hol-guard/commit/e95e5c3b1006da23aa8f4539f495978c9ad870f1))
* **release:** restore the uv.lock release-please version marker ([#3929](https://github.com/hashgraph-online/hol-guard/issues/3929)) ([7968561](https://github.com/hashgraph-online/hol-guard/commit/7968561669b88a273f628f7e7fbffd2ba9f585cb))
* **runtime:** keep resident test file under the release approval-file limit ([#3907](https://github.com/hashgraph-online/hol-guard/issues/3907)) ([6615adc](https://github.com/hashgraph-online/hol-guard/commit/6615adc7743d66f971c834a565903439bfd794d9))
* **scanner:** recognize LICENSE.md and standard license filename variants ([#3903](https://github.com/hashgraph-online/hol-guard/issues/3903)) ([48844ab](https://github.com/hashgraph-online/hol-guard/commit/48844ab044558a13c5dded95fd3391fc4b26e197))
* **test:** bind native evidence reports and bound worker memory ([c70865d](https://github.com/hashgraph-online/hol-guard/commit/c70865db8b0d4af8234148cc17ae2b19ef0c65fb))


### Performance Improvements

* **ci:** widen scheduling-sensitive lane to 4 slices ([#3919](https://github.com/hashgraph-online/hol-guard/issues/3919)) ([5612941](https://github.com/hashgraph-online/hol-guard/commit/561294184f8a78bfd5097c873b95ff43e32b1524))

## [3.39.0](https://github.com/hashgraph-online/hol-guard/compare/v3.38.0...v3.39.0) (2026-10-10)


### Features

* **approvals:** recommend extension permission with one-tap always-allow ([#3862](https://github.com/hashgraph-online/hol-guard/issues/3862)) ([34f88d7](https://github.com/hashgraph-online/hol-guard/commit/34f88d7cf9c1e8bbfa11d038cc8e984a9c377d6e))
* **extensions:** add MacScope MCP write-gate protection ([#2673](https://github.com/hashgraph-online/hol-guard/issues/2673)) ([367e521](https://github.com/hashgraph-online/hol-guard/commit/367e52180728b34c49aa9e119a5399299e2f2bba))
* **guard:** add Storage Clearer command extension ([#2706](https://github.com/hashgraph-online/hol-guard/issues/2706)) ([5139b3e](https://github.com/hashgraph-online/hol-guard/commit/5139b3e151d5a1570d94f0dcc339b6d124fdd554))
* **guard:** add where-are-we command-safety extension ([#2832](https://github.com/hashgraph-online/hol-guard/issues/2832)) ([b0c0c00](https://github.com/hashgraph-online/hol-guard/commit/b0c0c004e08d7c42d77e5f45e234c28f532597dc))
* **guard:** analyze shell data flow in the Rust resident ([#3896](https://github.com/hashgraph-online/hol-guard/issues/3896)) ([0ab98bd](https://github.com/hashgraph-online/hol-guard/commit/0ab98bde68a8dc9489056eafbb2e2ff1f3425385))
* **guard:** classify GitHub CLI commands in the Rust resident ([#3893](https://github.com/hashgraph-online/hol-guard/issues/3893)) ([a4f1899](https://github.com/hashgraph-online/hol-guard/commit/a4f1899b1f7abdc3bb465931285890af07a9c26a))
* **guard:** compute skill directory identity and discovery in the Rust resident ([#3885](https://github.com/hashgraph-online/hol-guard/issues/3885)) ([11fdcfa](https://github.com/hashgraph-online/hol-guard/commit/11fdcfada2313809719df1adfbe0630156ce6ac4))
* **guard:** decide approval-proof checks in the Rust resident ([#3891](https://github.com/hashgraph-online/hol-guard/issues/3891)) ([bd31641](https://github.com/hashgraph-online/hol-guard/commit/bd3164138dc79e8a25b196e7c8164ca45e14b878))
* **guard:** derive MCP tool risk and skill firewall evidence in the Rust resident ([#3897](https://github.com/hashgraph-online/hol-guard/issues/3897)) ([af8b56e](https://github.com/hashgraph-online/hol-guard/commit/af8b56e5b2400eabdd729bd92ff9a36ae5c7531d))
* **guard:** move git execution safety checks to the Rust resident ([#3883](https://github.com/hashgraph-online/hol-guard/issues/3883)) ([51a6140](https://github.com/hashgraph-online/hol-guard/commit/51a61408c751571634797422c52f6dda6fd3e019))
* **guard:** move MCP runtime evidence into the native resident ([#3866](https://github.com/hashgraph-online/hol-guard/issues/3866)) ([77a63a4](https://github.com/hashgraph-online/hol-guard/commit/77a63a43c38de0ad8e1e622adc61bbc80361f404))
* **native:** compose package verdict rewrites in the resident ([#3872](https://github.com/hashgraph-online/hol-guard/issues/3872)) ([51a520e](https://github.com/hashgraph-online/hol-guard/commit/51a520e398e7c0b8a18588ca60e4897876101f2c))
* **native:** decide local CLI grants in the resident ([#3860](https://github.com/hashgraph-online/hol-guard/issues/3860)) ([6fece8c](https://github.com/hashgraph-online/hol-guard/commit/6fece8c171b611f31b0b8506e1a7d0b2eff5f82f))
* **native:** decide local MCP server grants in the resident ([#3886](https://github.com/hashgraph-online/hol-guard/issues/3886)) ([e3fe452](https://github.com/hashgraph-online/hol-guard/commit/e3fe4520ea71ac3fb72f7c381ab611853280f830))


### Bug Fixes

* **approvals:** stop promising retries Guard cannot match, and fix review-inbox state bugs ([#3856](https://github.com/hashgraph-online/hol-guard/issues/3856)) ([2bba669](https://github.com/hashgraph-online/hol-guard/commit/2bba6692fa7b199c7f033fa0522aeb90ae0ffd4b))
* **ci:** rebalance coverage to 192 shards ([#3863](https://github.com/hashgraph-online/hol-guard/issues/3863)) ([4b2b438](https://github.com/hashgraph-online/hol-guard/commit/4b2b438e6b7282e00fb7104b53db9930f939ba36))
* **daemon:** share one auth token across daemons for a guard home ([#3864](https://github.com/hashgraph-online/hol-guard/issues/3864)) ([3d833f1](https://github.com/hashgraph-online/hol-guard/commit/3d833f1ead3193f5604e6675eec313380c93c00c))
* **gauntlet:** read Windows workspace paths in the harness judge ([#3895](https://github.com/hashgraph-online/hol-guard/issues/3895)) ([d12a024](https://github.com/hashgraph-online/hol-guard/commit/d12a02408b72727bd59532dae367f3ab7bf60dd5))
* **gauntlet:** seed Cursor's Windows login and match the omp business setup in the harness lane ([#3873](https://github.com/hashgraph-online/hol-guard/issues/3873)) ([ccc302d](https://github.com/hashgraph-online/hol-guard/commit/ccc302d327ab8ff16062a1612a72940209a71603))
* **gauntlet:** stop the Watch case from asking the model to type generated fixture paths ([#3870](https://github.com/hashgraph-online/hol-guard/issues/3870)) ([36de3c8](https://github.com/hashgraph-online/hol-guard/commit/36de3c8b54ae6c092cad8218e19e935134ca7db8))
* **guard:** check Cursor daemon liveness without a console signal on Windows ([#3888](https://github.com/hashgraph-online/hol-guard/issues/3888)) ([c4d2218](https://github.com/hashgraph-online/hol-guard/commit/c4d221853d9a2efd6f1db5c4b42d1d2081d3f71b))
* **guard:** give business policy installs a budget that fits slow process start ([#3887](https://github.com/hashgraph-online/hol-guard/issues/3887)) ([f588ca6](https://github.com/hashgraph-online/hol-guard/commit/f588ca6feaad8995170e19f5a5ae11fc6861f2e6))
* **guard:** give business-policy native calls a Windows-sized deadline ([#3880](https://github.com/hashgraph-online/hol-guard/issues/3880)) ([67992cf](https://github.com/hashgraph-online/hol-guard/commit/67992cf71cb8202025ff4ad8af77cc7bb46001b8))
* **guard:** keep an empty GIT_PAGER in the hook environment so git reads are not paused for review ([#3869](https://github.com/hashgraph-online/hol-guard/issues/3869)) ([eee4c85](https://github.com/hashgraph-online/hol-guard/commit/eee4c852e30334b8a6f645cecdbc1c34372ef086))
* **guard:** make Cursor hooks work on Windows ([#3881](https://github.com/hashgraph-online/hol-guard/issues/3881)) ([8ad612c](https://github.com/hashgraph-online/hol-guard/commit/8ad612ca070d4550227f52009aac87f13ba7571c))
* **guard:** model plain PowerShell Get-Content reads on Windows ([#3867](https://github.com/hashgraph-online/hol-guard/issues/3867)) ([93af8ce](https://github.com/hashgraph-online/hol-guard/commit/93af8ce55da579c596f67c69458d8023e56f956c))
* **guard:** resolve npx and local bin shims on Windows so Always is offered ([#3858](https://github.com/hashgraph-online/hol-guard/issues/3858)) ([0629982](https://github.com/hashgraph-online/hol-guard/commit/0629982bb34a4e9e07ec9a8c9d6770089b19a0cd))
* **guard:** restore extension controls when guard.db is re-created ([#3868](https://github.com/hashgraph-online/hol-guard/issues/3868)) ([6e19246](https://github.com/hashgraph-online/hol-guard/commit/6e19246f6d11510d163abf48470bc32e5484b830))
* **guard:** send the Cursor agent's environment with daemon hook requests ([#3894](https://github.com/hashgraph-online/hol-guard/issues/3894)) ([490437e](https://github.com/hashgraph-online/hol-guard/commit/490437ea737e3067bc473157a9f814a7e1a32cad))
* **guard:** split catalog byte budgets per representation ([#3854](https://github.com/hashgraph-online/hol-guard/issues/3854)) ([7059236](https://github.com/hashgraph-online/hol-guard/commit/705923623491869b3f45dd906e639a6d768f09cf))
* **guard:** stop catalog flip-flop revisions and roll back abandoned control changes ([#3871](https://github.com/hashgraph-online/hol-guard/issues/3871)) ([b9b9996](https://github.com/hashgraph-online/hol-guard/commit/b9b9996ef5a729de3de9820538d811ac9671fdc3))
* **release:** republish a repaired release's exact attested wheels to PyPI ([#3877](https://github.com/hashgraph-online/hol-guard/issues/3877)) ([b608511](https://github.com/hashgraph-online/hol-guard/commit/b608511125fc8f4655d4c1cb760c6b2a4be34a23))
* **store:** record page-1 evidence for corrupt stores and refuse to swap a database under a live WAL ([#3874](https://github.com/hashgraph-online/hol-guard/issues/3874)) ([f855c02](https://github.com/hashgraph-online/hol-guard/commit/f855c0236b3b50df469c2df3569f160991b2d273))


### Performance Improvements

* **ci:** return daemon hook-bridge tests to coverage shards ([#3890](https://github.com/hashgraph-online/hol-guard/issues/3890)) ([73fb59d](https://github.com/hashgraph-online/hol-guard/commit/73fb59d77f1a38835545ba5cdc3b31d258ad6ec1))
* **gauntlet:** qualify candidates with one cached command and far fewer reruns ([#3884](https://github.com/hashgraph-online/hol-guard/issues/3884)) ([550fec7](https://github.com/hashgraph-online/hol-guard/commit/550fec72ac15682b92700d22f5d78d35caf94ee6))
* **gauntlet:** run the Luna lane on gpt-6-luna with Oh My Pi 18.4.12 ([5d0f7d6](https://github.com/hashgraph-online/hol-guard/commit/5d0f7d63d4c8aae49095f97f577502fcef2d8400))

## [3.38.0](https://github.com/hashgraph-online/hol-guard/compare/v3.37.0...v3.38.0) (2026-10-09)


### Features

* **native:** derive local CLI grant identity in the resident ([#3842](https://github.com/hashgraph-online/hol-guard/issues/3842)) ([8b5ff88](https://github.com/hashgraph-online/hol-guard/commit/8b5ff88861f4857d7738a8bacc2957646147a921))


### Bug Fixes

* **ci:** isolate Win32-descriptor test that poisons process-global os.lstat ([#3848](https://github.com/hashgraph-online/hol-guard/issues/3848)) ([5a092b6](https://github.com/hashgraph-online/hol-guard/commit/5a092b6a3ad80b5b7a4af23899dd61ecdfe0aff1))
* **ci:** let xdist restart a crashed worker and bound corpus workers higher ([#3839](https://github.com/hashgraph-online/hol-guard/issues/3839)) ([f6e71e1](https://github.com/hashgraph-online/hol-guard/commit/f6e71e1275bc9f5ca341131a65ce0b72c9cb524c))
* **ci:** queue main runs instead of cancelling in-flight ([#3852](https://github.com/hashgraph-online/hol-guard/issues/3852)) ([f4f993d](https://github.com/hashgraph-online/hol-guard/commit/f4f993dd367f64925aa9b17b08b0dfc1f525f754))
* **codex:** stop Desktop installs from blocking plain Git reads and cd ([#3847](https://github.com/hashgraph-online/hol-guard/issues/3847)) ([d4e8b69](https://github.com/hashgraph-online/hol-guard/commit/d4e8b697957cc4ff6a6f0f0ded99c486f0524b87))
* **custom-extensions:** let detected connections be forgotten and age out unused ones ([#3828](https://github.com/hashgraph-online/hol-guard/issues/3828)) ([0a18798](https://github.com/hashgraph-online/hol-guard/commit/0a187983c2a1860fa05f17836be732acb0dfbe17))
* **daemon:** keep the daemon up while a request outlives the idle window ([#3845](https://github.com/hashgraph-online/hol-guard/issues/3845)) ([985e281](https://github.com/hashgraph-online/hol-guard/commit/985e28150ba5ae43c53b2076503606c70b8ab80b))
* **doctor:** warn when Codex skips untrusted Guard hooks or OMP code mode routes tools through eval ([#3843](https://github.com/hashgraph-online/hol-guard/issues/3843)) ([b8c52ee](https://github.com/hashgraph-online/hol-guard/commit/b8c52ee19bc956cc6cc1070f83c8ed76fbd11f47))
* **gauntlet:** accept Guard's observe-only answer to harness lifecycle hooks ([#3833](https://github.com/hashgraph-online/hol-guard/issues/3833)) ([99a6a82](https://github.com/hashgraph-online/hol-guard/commit/99a6a820bc79856959a4039e32dfe23454a644ce))
* **gauntlet:** keep Codex harness cases on the fixture's Codex home ([#3831](https://github.com/hashgraph-online/hol-guard/issues/3831)) ([b81d2c2](https://github.com/hashgraph-online/hol-guard/commit/b81d2c21596a19a2d9f60eabb328c92e78399ff4))
* **guard:** launch Codex hooks on Windows ([#3846](https://github.com/hashgraph-online/hol-guard/issues/3846)) ([60c6253](https://github.com/hashgraph-online/hol-guard/commit/60c6253533264731863fc3c6cecb6dc0f57c352a))
* **runtime:** refuse resident operations for another Guard home ([#3832](https://github.com/hashgraph-online/hol-guard/issues/3832)) ([7d3390d](https://github.com/hashgraph-online/hol-guard/commit/7d3390dcdad57e4c89375c6d7ce77bf3bf05c7e1))
* **sonar:** suppress S5856 false positive on fancy_regex lookbehind ([#3857](https://github.com/hashgraph-online/hol-guard/issues/3857)) ([9ed431e](https://github.com/hashgraph-online/hol-guard/commit/9ed431e3eb855fd9c74c7d35cc80b9571a07d130))

## [3.37.0](https://github.com/hashgraph-online/hol-guard/compare/v3.36.1...v3.37.0) (2026-10-09)


### Features

* **business:** classify business operations and add Drive export ([#3798](https://github.com/hashgraph-online/hol-guard/issues/3798)) ([9cc3b01](https://github.com/hashgraph-online/hol-guard/commit/9cc3b0152a4b3b62501df5121a4070d72e619c44))
* **extension:** add Formicx agent command safety extension ([#2914](https://github.com/hashgraph-online/hol-guard/issues/2914)) ([890037b](https://github.com/hashgraph-online/hol-guard/commit/890037b32b3aa4992c210d7ad567618c1deebd26))
* **extensions:** add mcp-mail-server publisher listing ([#3805](https://github.com/hashgraph-online/hol-guard/issues/3805)) ([4736564](https://github.com/hashgraph-online/hol-guard/commit/4736564cf782ae5c70f2ac9275742a3c97655b1d))
* **extensions:** add pyrig command protection ([#3674](https://github.com/hashgraph-online/hol-guard/issues/3674)) ([2431b20](https://github.com/hashgraph-online/hol-guard/commit/2431b20d8f3887395a114a7cf795b99dc1b378d8))
* **extensions:** require review for mcp-mail-server deletion ([#3278](https://github.com/hashgraph-online/hol-guard/issues/3278)) ([526d5b7](https://github.com/hashgraph-online/hol-guard/commit/526d5b79e67c9fc0b78411da558dfb28e4054623))
* **gauntlet:** run the catalog through Claude Code, Codex and Cursor ([#3818](https://github.com/hashgraph-online/hol-guard/issues/3818)) ([dba20ac](https://github.com/hashgraph-online/hol-guard/commit/dba20acc9aa9696a59acc812fbcf878ea14aaf1e))
* **guard:** add agi-memory command safety extension ([#2921](https://github.com/hashgraph-online/hol-guard/issues/2921)) ([10b0c36](https://github.com/hashgraph-online/hol-guard/commit/10b0c36bcb614fb28a7d00c724f0c651c839c10d))
* **guard:** add rungs command classification extension ([#2818](https://github.com/hashgraph-online/hol-guard/issues/2818)) ([1493513](https://github.com/hashgraph-online/hol-guard/commit/14935137911b54033590a49fa62f0dc17d452ff1))
* **guard:** detect package-runner CLIs such as npx wrangler ([#3792](https://github.com/hashgraph-online/hol-guard/issues/3792)) ([d5b645c](https://github.com/hashgraph-online/hol-guard/commit/d5b645ca58cd93550eafe699ea089887bb2922e1))
* **guard:** list detected CLIs and add a Cloudflare Wrangler profile ([#3795](https://github.com/hashgraph-online/hol-guard/issues/3795)) ([e1627da](https://github.com/hashgraph-online/hol-guard/commit/e1627daa9711e155296ba482daab5b1b09c55f05))
* **guard:** review Dispat release starts with an opt-in extension ([#2813](https://github.com/hashgraph-online/hol-guard/issues/2813)) ([de01030](https://github.com/hashgraph-online/hol-guard/commit/de01030a831a13c6cc60fa4b7acd6f28feeb282b))


### Bug Fixes

* **codex:** read app inventory from native daemons and bound tool summaries ([9ed4ba2](https://github.com/hashgraph-online/hol-guard/commit/9ed4ba2fbb5cc65ce09e800d6d93cd9617892bbc))
* **codex:** stop holding ordinary Codex Git reads and skill reads, and explain authority repair ([#3808](https://github.com/hashgraph-online/hol-guard/issues/3808)) ([e01a885](https://github.com/hashgraph-online/hol-guard/commit/e01a885efd7fa5c2775a2f3cd8c60895726df019))
* **contracts:** raise managed-controls catalog payload cap to 8MB ([#3816](https://github.com/hashgraph-online/hol-guard/issues/3816)) ([2eba910](https://github.com/hashgraph-online/hol-guard/commit/2eba910efced8e1c4fcccfb0836c11aadfe31f73))
* **daemon:** read camelCase toolInput from ZCode, Devin and Grok hooks ([#3820](https://github.com/hashgraph-online/hol-guard/issues/3820)) ([8e071fe](https://github.com/hashgraph-online/hol-guard/commit/8e071fea40431d98b7fe5857afa6e9f63011b2fd))
* **daemon:** retire a superseded same-install daemon after a native-only upgrade ([#3815](https://github.com/hashgraph-online/hol-guard/issues/3815)) ([4b48d35](https://github.com/hashgraph-online/hol-guard/commit/4b48d35875d891773a366fb30b75ecf5ebe15946))
* **dashboard:** keep extension inventory rendering when a launch kind is unknown ([#3811](https://github.com/hashgraph-online/hol-guard/issues/3811)) ([6c227f5](https://github.com/hashgraph-online/hol-guard/commit/6c227f5e1a9389b477501b21a6f32b0cf9190afb))
* **guard:** let routine Codex apply_patch edits pass native review ([#3821](https://github.com/hashgraph-online/hol-guard/issues/3821)) ([9b23c49](https://github.com/hashgraph-online/hol-guard/commit/9b23c4980554ca7da24bde123b59076da9739872))
* **guard:** load Cursor hooks by replacing unsupported beforeWriteFile ([#3825](https://github.com/hashgraph-online/hol-guard/issues/3825)) ([e80f605](https://github.com/hashgraph-online/hol-guard/commit/e80f6051806787ea89e3fd646a185d5da471a181))
* **guard:** recognize npx wrangler as a CLI and parse yargs help rows ([#3809](https://github.com/hashgraph-online/hol-guard/issues/3809)) ([f58b83e](https://github.com/hashgraph-online/hol-guard/commit/f58b83e8250b275c64a42c8f8e334e1a07379ce1))
* **guard:** repair extension-control catalog bound and error type ([#3817](https://github.com/hashgraph-online/hol-guard/issues/3817)) ([d8c0cda](https://github.com/hashgraph-online/hol-guard/commit/d8c0cda4a33237c16cf99faffe97a09b3e42254f))
* **package-shims:** judge the dashboard intercept test by shell-profile PATH ([#3827](https://github.com/hashgraph-online/hol-guard/issues/3827)) ([01f73f8](https://github.com/hashgraph-online/hol-guard/commit/01f73f8f3f2011b27b2ad33e73b15546063c4784))
* **runtime:** name the business context floor for shell-wrapped Workspace CLIs ([#3826](https://github.com/hashgraph-online/hol-guard/issues/3826)) ([329a7ea](https://github.com/hashgraph-online/hol-guard/commit/329a7ea63fb1e9ee8e38361b176d890c1558a560))
* **runtime:** recover a stale resident-update marker and report the real native failure ([#3812](https://github.com/hashgraph-online/hol-guard/issues/3812)) ([d7bfce7](https://github.com/hashgraph-online/hol-guard/commit/d7bfce750159df25a0f1de72f5bbcb4c2fb12bea))
* **runtime:** refuse multi-record business dispatch ([#3800](https://github.com/hashgraph-online/hol-guard/issues/3800)) ([77e849e](https://github.com/hashgraph-online/hol-guard/commit/77e849eef8cb5eb236f0578097ff0849e35d271c))
* **runtime:** require business context for local, Windows and launcher Google CLIs ([#3799](https://github.com/hashgraph-online/hol-guard/issues/3799)) ([94661ea](https://github.com/hashgraph-online/hol-guard/commit/94661ead768daa952ffd018bbe3da583c4b64018))
* **runtime:** retire the managed resident when its Guard home is deleted ([#3822](https://github.com/hashgraph-online/hol-guard/issues/3822)) ([d5cec22](https://github.com/hashgraph-online/hol-guard/commit/d5cec22eeddd6014a2df8ccc40eca1789aac994c))
* **supply-chain:** restore paid first-time protection without approval loops ([#3814](https://github.com/hashgraph-online/hol-guard/issues/3814)) ([29d9e6b](https://github.com/hashgraph-online/hol-guard/commit/29d9e6b985e8ad582a03764e04796e7085e9e535))
* **sync:** scrub CLI credential arguments from synced receipt commands ([#3824](https://github.com/hashgraph-online/hol-guard/issues/3824)) ([fe371f4](https://github.com/hashgraph-online/hol-guard/commit/fe371f48c3499c9d919a1a594b5b04ffa957d0bb))
* **uninstall:** rewrite group-writable user files and run self-uninstall from the desktop core ([#3813](https://github.com/hashgraph-online/hol-guard/issues/3813)) ([253cb46](https://github.com/hashgraph-online/hol-guard/commit/253cb4603e6bfa6bc968ffb409771e60586ce46b))


### Documentation

* **guard:** list business app compatibility by command and mode ([#3803](https://github.com/hashgraph-online/hol-guard/issues/3803)) ([3f37b9f](https://github.com/hashgraph-online/hol-guard/commit/3f37b9fed54da6d19ff9ed2c96c69344f7c072f0))

## [3.36.1](https://github.com/hashgraph-online/hol-guard/compare/v3.36.0...v3.36.1) (2026-10-09)


### Bug Fixes

* **ci:** reject missing authored trust before preparation ([4ca519d](https://github.com/hashgraph-online/hol-guard/commit/4ca519d37aeb890d0834a010143db3c07d913761))
* honor verified exact approval for native OMP launch ([#3778](https://github.com/hashgraph-online/hol-guard/issues/3778)) ([8eb477e](https://github.com/hashgraph-online/hol-guard/commit/8eb477ede17aec341998c26a2ced6f248f514849))
* **release:** compare cached and cold builds under the same compiler wrapper ([#3786](https://github.com/hashgraph-online/hol-guard/issues/3786)) ([1f6bb79](https://github.com/hashgraph-online/hol-guard/commit/1f6bb79f1d47c19156ce642e7626dc6304a78ac6))
* **runtime:** keep hooks working when two Guard installs share a home ([#3791](https://github.com/hashgraph-online/hol-guard/issues/3791)) ([0eac18e](https://github.com/hashgraph-online/hol-guard/commit/0eac18eb043ebd814ca6daeeaf29880c75864b73))


### Performance Improvements

* **release:** cross-compile Intel macOS binaries on Apple silicon ([#3783](https://github.com/hashgraph-online/hol-guard/issues/3783)) ([08a84ee](https://github.com/hashgraph-online/hol-guard/commit/08a84ee34f5d004fec3babf3a39f1df224391745))

## [3.36.0](https://github.com/hashgraph-online/hol-guard/compare/v3.35.0...v3.36.0) (2026-10-08)


### Features

* **mcp:** support direct-command launcher and add run MCP contribution ([#3325](https://github.com/hashgraph-online/hol-guard/issues/3325)) ([76fe4b0](https://github.com/hashgraph-online/hol-guard/commit/76fe4b080192ac8bb5deb4a9c3fba9d633725fcb))


### Bug Fixes

* **extensions:** bind the run MCP contribution to the external trust class ([#3784](https://github.com/hashgraph-online/hol-guard/issues/3784)) ([c3d8209](https://github.com/hashgraph-online/hol-guard/commit/c3d8209a745c75466f39bc79da3c86498a63d64c))
* **gauntlet:** bind native edit grammar and preserve bounded corpus memory ([#3776](https://github.com/hashgraph-online/hol-guard/issues/3776)) ([8ae4da5](https://github.com/hashgraph-online/hol-guard/commit/8ae4da5456f968f7879bcaa1a154597a9145977a))
* **guard:** allow relative cd into the workspace, piped git reads and pipe-through cat ([#3780](https://github.com/hashgraph-online/hol-guard/issues/3780)) ([25b661b](https://github.com/hashgraph-online/hol-guard/commit/25b661b80c743cb73378a78bab4689dbbbda68a6))
* **guard:** offer and honor exact-action Always on daemon native reviews ([#3772](https://github.com/hashgraph-online/hol-guard/issues/3772)) ([429e8f8](https://github.com/hashgraph-online/hol-guard/commit/429e8f81690d84ba2b8d52657f80113e4bcb5c9d))
* **update:** refresh managed hook clients and keep settings scoped to --guard-home ([#3764](https://github.com/hashgraph-online/hol-guard/issues/3764)) ([9b71e1a](https://github.com/hashgraph-online/hol-guard/commit/9b71e1a7207cc12320bad120a1f4412a46fefd8f))
* **update:** retry native resident retirement before failing the update ([#3781](https://github.com/hashgraph-online/hol-guard/issues/3781)) ([e0d10a6](https://github.com/hashgraph-online/hol-guard/commit/e0d10a656a52c25a0209fec145c8964005c1b058))


### Performance Improvements

* **release:** content-addressed release compilation and one build graph ([#3782](https://github.com/hashgraph-online/hol-guard/issues/3782)) ([db079dd](https://github.com/hashgraph-online/hol-guard/commit/db079ddd7a823b0588fd898ea4643dd3dd76d860))

## [3.35.0](https://github.com/hashgraph-online/hol-guard/compare/v3.34.1...v3.35.0) (2026-10-08)


### Features

* **gauntlet:** run catalog cases in parallel with --jobs ([#3765](https://github.com/hashgraph-online/hol-guard/issues/3765)) ([5f1ca7c](https://github.com/hashgraph-online/hol-guard/commit/5f1ca7cdeb81d3301ee2f630757be6acd7fef5b5))
* **gauntlet:** run the native Luna route at medium effort by default ([#3767](https://github.com/hashgraph-online/hol-guard/issues/3767)) ([4e0234d](https://github.com/hashgraph-online/hol-guard/commit/4e0234d3876035d44aa7c41535c2bd0a8ddf7265))
* **guard:** prove Wrangler version, help and whoami reads benign ([#3774](https://github.com/hashgraph-online/hol-guard/issues/3774)) ([632a120](https://github.com/hashgraph-online/hol-guard/commit/632a1202dacee3bc787fbcd3779aea9cf4d5aab2))


### Bug Fixes

* **ci:** reuse native source compiler for shard wheel builds ([#3701](https://github.com/hashgraph-online/hol-guard/issues/3701)) ([fb3af28](https://github.com/hashgraph-online/hol-guard/commit/fb3af285669014676038e6e1266626a0e9f5756a))
* **gauntlet:** run the native Luna route on Windows ([#3759](https://github.com/hashgraph-online/hol-guard/issues/3759)) ([d52e029](https://github.com/hashgraph-online/hol-guard/commit/d52e0295a73a62fdce59e83d26b6c763ce2bd80b))
* **guard:** contain test runs wrapped in a workspace cd or output filter ([#3775](https://github.com/hashgraph-online/hol-guard/issues/3775)) ([44d5a31](https://github.com/hashgraph-online/hol-guard/commit/44d5a319cdeb2edf461b2319a995313a5356feca))
* **guard:** stop asking approval for bounded waits and read-only probes ([#3773](https://github.com/hashgraph-online/hol-guard/issues/3773)) ([d992303](https://github.com/hashgraph-online/hol-guard/commit/d992303ed65c36c928e0147449bc56cabbe14d6d))
* **windows:** restore the native build and parallel Gauntlet workers ([#3771](https://github.com/hashgraph-online/hol-guard/issues/3771)) ([a8c8c3c](https://github.com/hashgraph-online/hol-guard/commit/a8c8c3cdafbe0e3fd13e6a7d039baeb55ca99195))


### Performance Improvements

* **release:** compile in parallel and start Desktop signing sooner ([87a5329](https://github.com/hashgraph-online/hol-guard/commit/87a532952ab75ea87d04ebd05489c9de5c71131f))

## [3.34.1](https://github.com/hashgraph-online/hol-guard/compare/v3.34.0...v3.34.1) (2026-10-08)


### Bug Fixes

* **guard:** bind approval scope sweeps to the decided action ([#3758](https://github.com/hashgraph-online/hol-guard/issues/3758)) ([f4de331](https://github.com/hashgraph-online/hol-guard/commit/f4de331ce6ed5df4f85e421d146364a4700a6406))

## [3.34.0](https://github.com/hashgraph-online/hol-guard/compare/v3.33.0...v3.34.0) (2026-10-08)


### Features

* add external opt-in Kranz MCP coverage ([#3739](https://github.com/hashgraph-online/hol-guard/issues/3739)) ([efd99ad](https://github.com/hashgraph-online/hol-guard/commit/efd99ad5afcac604636bbad4a7f90e4f20e126c9))
* **extensions:** add a proposed Google Workspace extension pack ([#3716](https://github.com/hashgraph-online/hol-guard/issues/3716)) ([b2ee37b](https://github.com/hashgraph-online/hol-guard/commit/b2ee37b9f80d8ca11dfb309d3f301259bbc756e5))
* **extensions:** add community-maintained command.omairc coverage ([#3002](https://github.com/hashgraph-online/hol-guard/issues/3002)) ([195f204](https://github.com/hashgraph-online/hol-guard/commit/195f2042d267d1b071b7a8a4e8e5bac5ca11bae5))
* **extensions:** add opt-in Gmail MCP coverage ([#3757](https://github.com/hashgraph-online/hol-guard/issues/3757)) ([81ed0d4](https://github.com/hashgraph-online/hol-guard/commit/81ed0d4418bd2a92de950e43d06f337aec2b8f1f))
* **extensions:** add publisher listing for mcp.agenthub ([#3741](https://github.com/hashgraph-online/hol-guard/issues/3741)) ([bd063ed](https://github.com/hashgraph-online/hol-guard/commit/bd063edcea3e4d322d3148495642ef083b7ebba5))
* **extensions:** cover versioned gws services and Drive v2 routes ([#3756](https://github.com/hashgraph-online/hol-guard/issues/3756)) ([c39507c](https://github.com/hashgraph-online/hol-guard/commit/c39507c9db61bcfde22b8b81013c3d4d3ab6c6aa))
* **gauntlet:** run Luna high through an Oh My Pi ChatGPT login ([#3753](https://github.com/hashgraph-online/hol-guard/issues/3753)) ([67ad28d](https://github.com/hashgraph-online/hol-guard/commit/67ad28dd533e85897dcdf69a7001562b3a638a96))
* **mcp:** add FableCut MCP server contribution ([#3746](https://github.com/hashgraph-online/hol-guard/issues/3746)) ([cbb94dd](https://github.com/hashgraph-online/hol-guard/commit/cbb94dd571963937ad6cbf1306df5112d2a75b13))


### Bug Fixes

* **extensions:** add missing trust bindings for five merged contributions ([#3755](https://github.com/hashgraph-online/hol-guard/issues/3755)) ([a182221](https://github.com/hashgraph-online/hol-guard/commit/a1822212398caa870b2eaedf4f0afa08548cfdf2))
* **extensions:** retire the tracked aggregate trust map ([39341fa](https://github.com/hashgraph-online/hol-guard/commit/39341fa7ca5f3fd85782d7e79cff60791879170b))
* **gauntlet:** accept Windows spellings of the Watch fixture cwd ([#3743](https://github.com/hashgraph-online/hol-guard/issues/3743)) ([0bfbc1f](https://github.com/hashgraph-online/hol-guard/commit/0bfbc1f1a3ff3ed8245065c0ea36cf0e2a8d2ce9))
* **guard:** let the first prompt in a new workspace wait for policy to load ([#3752](https://github.com/hashgraph-online/hol-guard/issues/3752)) ([cf98a2f](https://github.com/hashgraph-online/hol-guard/commit/cf98a2fda9702dab94064071b4443174dc8d3270))


### Documentation

* **extensions:** add reviewed x-reader publisher listing metadata ([#3747](https://github.com/hashgraph-online/hol-guard/issues/3747)) ([e5df801](https://github.com/hashgraph-online/hol-guard/commit/e5df801303bd303840ffb6f034730ac73afda320))

## [3.33.0](https://github.com/hashgraph-online/hol-guard/compare/v3.32.0...v3.33.0) (2026-10-08)


### Features

* add Syngraphe publisher listing ([#3451](https://github.com/hashgraph-online/hol-guard/issues/3451)) ([4a44336](https://github.com/hashgraph-online/hol-guard/commit/4a4433637b1ce1de9daa69f49be5069b8c312772))
* **extensions:** add opt-in gws command risk rules ([b319f2f](https://github.com/hashgraph-online/hol-guard/commit/b319f2f71061fafcf9f8fdd442a870b2fc00bb07))
* **extensions:** add shellroute command safety extension ([#2927](https://github.com/hashgraph-online/hol-guard/issues/2927)) ([8150b24](https://github.com/hashgraph-online/hol-guard/commit/8150b24e9889b286649a4a1e9e6f5766ccfd463f))
* **guard:** RTM-032 — package_intent_parser resident-sole-authority ([#3659](https://github.com/hashgraph-online/hol-guard/issues/3659)) ([7e5d938](https://github.com/hashgraph-online/hol-guard/commit/7e5d938160ac12f2471aa72fa9634333937caad6))
* **guard:** RTM-032 — resident approval_reuse_decide as sole reuse authority ([#3658](https://github.com/hashgraph-online/hol-guard/issues/3658)) ([27ebfae](https://github.com/hashgraph-online/hol-guard/commit/27ebfaee6562cc3273f2a6be7988da0c4da17f61))


### Bug Fixes

* **ci:** restore native test setup and Gauntlet task scheduling ([63a0006](https://github.com/hashgraph-online/hol-guard/commit/63a000612de06071f372db8d362b27dd60e642b3))
* **extensions:** add the shellroute external trust binding ([#3745](https://github.com/hashgraph-online/hol-guard/issues/3745)) ([c55054d](https://github.com/hashgraph-online/hol-guard/commit/c55054dd3df66e5f2314d65e967efcfc32cdb302))
* **gauntlet:** keep Windows fixtures byte-exact and redact forward-slash drive paths ([#3731](https://github.com/hashgraph-online/hol-guard/issues/3731)) ([cb20572](https://github.com/hashgraph-online/hol-guard/commit/cb20572ef692a6e57c3ab1c669226b10c37c1e09))
* **guard:** accept exact Windows drive paths as cd and git -C targets ([#3728](https://github.com/hashgraph-online/hol-guard/issues/3728)) ([e258f28](https://github.com/hashgraph-online/hol-guard/commit/e258f28ae9bb49bae931e4f77065fa24d1f36cef))
* **guard:** compile archive containment on ARM64 musl ([daa92f0](https://github.com/hashgraph-online/hol-guard/commit/daa92f0b2bd468048047fd8c8e5b6ab8d95e9e7b))
* **guard:** drain leases of exited Windows clients so resident stop does not fail ([#3725](https://github.com/hashgraph-online/hol-guard/issues/3725)) ([553b8f7](https://github.com/hashgraph-online/hol-guard/commit/553b8f70cc9d0d5e539eb52da6267d1492de2c8d))
* **guard:** let resident-stop reach live Windows residents and retire dead ones ([#3735](https://github.com/hashgraph-online/hol-guard/issues/3735)) ([a59ab66](https://github.com/hashgraph-online/hol-guard/commit/a59ab66c59e3001066f7682398bf5b6b8531e67e))
* **guard:** publish independent managed authority posture ([#3738](https://github.com/hashgraph-online/hol-guard/issues/3738)) ([498b428](https://github.com/hashgraph-online/hol-guard/commit/498b4287287ff53c5108bc878444cea92e8583fe))
* **guard:** trust Windows git by Program Files location instead of environment variables ([#3724](https://github.com/hashgraph-online/hol-guard/issues/3724)) ([fdeb257](https://github.com/hashgraph-online/hol-guard/commit/fdeb257ed1b3997ed3e10ed5a9717fc9ba557887))
* **runtime:** hand the home over from an orphaned older resident ([#3732](https://github.com/hashgraph-online/hol-guard/issues/3732)) ([4f9b8e4](https://github.com/hashgraph-online/hol-guard/commit/4f9b8e4a4fa1934756cd5f7ac9321905cf6621cf))


### Documentation

* **runtime:** remove obsolete review and slice notes ([#3736](https://github.com/hashgraph-online/hol-guard/issues/3736)) ([7855c58](https://github.com/hashgraph-online/hol-guard/commit/7855c580359056eea9c94ec8c88e842bdbd49571))

## [3.32.0](https://github.com/hashgraph-online/hol-guard/compare/v3.31.0...v3.32.0) (2026-10-07)


### Features

* **extensions:** add command.showtime command source ([#3302](https://github.com/hashgraph-online/hol-guard/issues/3302)) ([b4f8c7f](https://github.com/hashgraph-online/hol-guard/commit/b4f8c7ff0a10ef1273098ea1cd12d8b92a7197fb))
* **gauntlet:** run the Guard Gauntlet on Windows hosts ([#3727](https://github.com/hashgraph-online/hol-guard/issues/3727)) ([454430f](https://github.com/hashgraph-online/hol-guard/commit/454430f81b4a7e0b09bf0952ff5188957a838d95))
* **review:** show saved business requests in local review ([f2f76d6](https://github.com/hashgraph-online/hol-guard/commit/f2f76d675754019ec7f7a4b77aeb3483fca00c34))


### Bug Fixes

* **guard:** keep existing workspaces admitted while a new workspace policy publishes ([#3726](https://github.com/hashgraph-online/hol-guard/issues/3726)) ([5bd1d9a](https://github.com/hashgraph-online/hol-guard/commit/5bd1d9a7be16033c66ec9fc09e982bee3d2f84c8))
* **guard:** review Windows source reads through a handle-bound path walk instead of blocking every read ([#3718](https://github.com/hashgraph-online/hol-guard/issues/3718)) ([d6302f6](https://github.com/hashgraph-online/hol-guard/commit/d6302f6681ba99ee5de19fd178584d2e47c9f473))

## [3.31.0](https://github.com/hashgraph-online/hol-guard/compare/v3.30.0...v3.31.0) (2026-10-07)


### Features

* **extensions:** add publisher listing for command.routed ([#3722](https://github.com/hashgraph-online/hol-guard/issues/3722)) ([8d66089](https://github.com/hashgraph-online/hol-guard/commit/8d66089668cfe911c8c87591532894e4628fd145))


### Bug Fixes

* **guard:** keep the Windows policy-integrity key in the local vault ([#3717](https://github.com/hashgraph-online/hol-guard/issues/3717)) ([f7e1dcb](https://github.com/hashgraph-online/hol-guard/commit/f7e1dcb31d1bf686bb1c2a4d0586a04db3f1d75f))


### Performance Improvements

* **packaging:** shrink native wheels and enforce package size budgets ([6b450a2](https://github.com/hashgraph-online/hol-guard/commit/6b450a2a93a880fb77e293fc42c27bd37b421614))

## [3.30.0](https://github.com/hashgraph-online/hol-guard/compare/v3.29.0...v3.30.0) (2026-10-07)


### Features

* **contributions:** add lattice-talk MCP server (external opt-in) ([#3049](https://github.com/hashgraph-online/hol-guard/issues/3049)) ([720adae](https://github.com/hashgraph-online/hol-guard/commit/720adaecaf979d4b5694cd24a080bb87cddd3b16))
* **extensions:** add AgentHub MCP server contribution ([#3455](https://github.com/hashgraph-online/hol-guard/issues/3455)) ([d2748c0](https://github.com/hashgraph-online/hol-guard/commit/d2748c0d7c570359d08947754679408de336705e))
* **extensions:** add ClipUGC MCP server contribution ([#3287](https://github.com/hashgraph-online/hol-guard/issues/3287)) ([314b1b5](https://github.com/hashgraph-online/hol-guard/commit/314b1b577ff1f8c8b31fffe16a7fbdac43cab57d))
* **extensions:** add enola MCP server contribution ([#3210](https://github.com/hashgraph-online/hol-guard/issues/3210)) ([1f608ca](https://github.com/hashgraph-online/hol-guard/commit/1f608ca5214ca4781119b14d9de6b645a43f71fc))
* **extensions:** add Home Assistant MCP (Vome) server contribution ([#3420](https://github.com/hashgraph-online/hol-guard/issues/3420)) ([1be8696](https://github.com/hashgraph-online/hol-guard/commit/1be869648c1494f57ecc7f8f0accb4b65e087dcf))
* **extensions:** add opt-in Salesforce sf data command rules ([#3706](https://github.com/hashgraph-online/hol-guard/issues/3706)) ([8d3a88a](https://github.com/hashgraph-online/hol-guard/commit/8d3a88a8d55d91e02fc53eee146453e32c4483b6))
* **extensions:** add publisher listing for mcp.authyouragent ([#3707](https://github.com/hashgraph-online/hol-guard/issues/3707)) ([3fed4a6](https://github.com/hashgraph-online/hol-guard/commit/3fed4a6de83766ead611477b86815bce536d4f3e))
* **extensions:** add Theourgia command protection extension ([#3320](https://github.com/hashgraph-online/hol-guard/issues/3320)) ([980c427](https://github.com/hashgraph-online/hol-guard/commit/980c42751d34296681fb0768e192d9b6b359e247))
* **extensions:** add Xahau MCP and Evernode MCP server contributions ([#3310](https://github.com/hashgraph-online/hol-guard/issues/3310)) ([099cfa7](https://github.com/hashgraph-online/hol-guard/commit/099cfa7b730af6cd02006189cf37fad667430654))
* **extensions:** add XRPL Muse Skill command source ([#3482](https://github.com/hashgraph-online/hol-guard/issues/3482)) ([1d569c9](https://github.com/hashgraph-online/hol-guard/commit/1d569c93a52497635dce82dfeca1d650f39c885a))
* **extensions:** review Kranz CLI mutations ([#3188](https://github.com/hashgraph-online/hol-guard/issues/3188)) ([1c8a492](https://github.com/hashgraph-online/hol-guard/commit/1c8a49214d965d3e666e9fcf28fe1fef94a94418))
* **gauntlet:** pin a reasoning effort for live inference ([#3687](https://github.com/hashgraph-online/hol-guard/issues/3687)) ([1f05f1b](https://github.com/hashgraph-online/hol-guard/commit/1f05f1b5007d674da1fe774039ebe1a0562a6040))
* **guard:** add kim command safety extension ([#2895](https://github.com/hashgraph-online/hol-guard/issues/2895)) ([e7b754c](https://github.com/hashgraph-online/hol-guard/commit/e7b754c5d4b2f7d927312eccb9a712ecfc09118e))
* **guard:** add Routed command safety extension ([#3084](https://github.com/hashgraph-online/hol-guard/issues/3084)) ([8d06d15](https://github.com/hashgraph-online/hol-guard/commit/8d06d1554d73a73601eff3c920941af6f644df93))
* **guard:** add tether memory MCP server contribution ([#2843](https://github.com/hashgraph-online/hol-guard/issues/2843)) ([af9ba3b](https://github.com/hashgraph-online/hol-guard/commit/af9ba3bf6f244d2f80326baeaf23c9b085f5a0dc))
* **guard:** implement command.repopy safety extension ([#2988](https://github.com/hashgraph-online/hol-guard/issues/2988)) ([6ab3a9c](https://github.com/hashgraph-online/hol-guard/commit/6ab3a9c78cc499eee6877cdb63bad99068510743))
* **identity:** retain and revoke registered Google accounts ([d67319e](https://github.com/hashgraph-online/hol-guard/commit/d67319e4c55beda724eabf4089410ba2a929bc0a))
* **mcp:** add MusicContext MCP server contribution ([#3683](https://github.com/hashgraph-online/hol-guard/issues/3683)) ([a160cf2](https://github.com/hashgraph-online/hol-guard/commit/a160cf26315d7e4044e7c0063911c6a2f8fa412c))
* **runtime:** retain cumulative business budgets in native policy ([f41963d](https://github.com/hashgraph-online/hol-guard/commit/f41963d73a3362078406da677286b429b9963901))


### Bug Fixes

* **artifacts:** publish snapshots using returned release IDs ([#3715](https://github.com/hashgraph-online/hol-guard/issues/3715)) ([635c949](https://github.com/hashgraph-online/hol-guard/commit/635c94973161b9cafd8341c442c845e13305cdc7))
* **ci:** generate extension artifacts from current sources ([639eb51](https://github.com/hashgraph-online/hol-guard/commit/639eb511df5a0b521d2f99a7109638dc4c7a0044))
* **extensions:** convert AgentBridge to a command source and stage missing trust bindings ([#3709](https://github.com/hashgraph-online/hol-guard/issues/3709)) ([51a80bc](https://github.com/hashgraph-online/hol-guard/commit/51a80bc34eba9f9a220b2b60df70a8fabe0fcd43))
* **extensions:** generate the shared trust map from reviewed bindings ([fe92b6a](https://github.com/hashgraph-online/hol-guard/commit/fe92b6a4f72d70515802cf9294ec74ec31c52115))
* **extensions:** omit ambiguous operation examples ([#3708](https://github.com/hashgraph-online/hol-guard/issues/3708)) ([74487b9](https://github.com/hashgraph-online/hol-guard/commit/74487b93b8dbeccdd378d3f70f6b510ba95720e0))
* **extensions:** publish generated artifacts after merge ([#3695](https://github.com/hashgraph-online/hol-guard/issues/3695)) ([4cbc714](https://github.com/hashgraph-online/hol-guard/commit/4cbc714b6ad6153c55d53f6a71f0a36357455307))
* **extensions:** publish snapshots when draft tags do not exist yet ([dccfce7](https://github.com/hashgraph-online/hol-guard/commit/dccfce76b71ae464fd1d1449dd4a74a972fc54c9))
* **extensions:** send claim notices for source-only command contributions ([#3703](https://github.com/hashgraph-online/hol-guard/issues/3703)) ([43b5b69](https://github.com/hashgraph-online/hol-guard/commit/43b5b693b18c62172547ee00c2eaa0f66eefb4b6))
* **gauntlet:** accept inert bash defaults in Watch fixtures ([#3711](https://github.com/hashgraph-online/hol-guard/issues/3711)) ([bd98880](https://github.com/hashgraph-online/hol-guard/commit/bd988807388a6ae33dd166dde1e2cbde3075573d))
* **gauntlet:** require fixture output and metadata proofs for tool coverage cases ([3a9450d](https://github.com/hashgraph-online/hol-guard/commit/3a9450d44e99402de1c033f8bffdd84bc85818bc))
* **grok:** remove orphaned Guard hooks during repair ([#3704](https://github.com/hashgraph-online/hol-guard/issues/3704)) ([688a1cb](https://github.com/hashgraph-online/hol-guard/commit/688a1cb1f66cc589dba6b579c902da653cd37ceb))
* **omp:** recover readiness after daemon replacement ([#3688](https://github.com/hashgraph-online/hol-guard/issues/3688)) ([fece86d](https://github.com/hashgraph-online/hol-guard/commit/fece86d699bcca986871640b7f3dbc5b0a5275ca))
* **release:** retry temporarily absent registry metadata ([bd161de](https://github.com/hashgraph-online/hol-guard/commit/bd161def907c6d08ee8d1483b4d81919619341b0))

## [3.29.0](https://github.com/hashgraph-online/hol-guard/compare/v3.28.0...v3.29.0) (2026-10-07)


### Features

* **extensions:** add answerLoops command protection extension ([#3478](https://github.com/hashgraph-online/hol-guard/issues/3478)) ([06af212](https://github.com/hashgraph-online/hol-guard/commit/06af21296255accdbf9cd7256b610acf0150a688))
* **guard:** prepare verified Google send requests for native review ([#3562](https://github.com/hashgraph-online/hol-guard/issues/3562)) ([c25b6dd](https://github.com/hashgraph-online/hol-guard/commit/c25b6dd4f206dedfa482e48aa6a696c869397fdd))


### Bug Fixes

* **ci:** sync native approval error allowlists ([924bfea](https://github.com/hashgraph-online/hol-guard/commit/924bfea7df0904aefa57e460bddbe9a6aadc9b13))
* **extensions:** stage answerloops external trust binding ([#3681](https://github.com/hashgraph-online/hol-guard/issues/3681)) ([442d364](https://github.com/hashgraph-online/hol-guard/commit/442d36498e70285859263ff6f9548c69899e5de8))
* **guard:** redact cargo local paths in resident package intents ([#3682](https://github.com/hashgraph-online/hol-guard/issues/3682)) ([36358e4](https://github.com/hashgraph-online/hol-guard/commit/36358e42455bb5ff0ac19bc105cc56a3d0579772))

## [3.28.0](https://github.com/hashgraph-online/hol-guard/compare/v3.27.1...v3.28.0) (2026-10-07)


### Features

* **guard:** install and recover native business policy documents ([48e0df3](https://github.com/hashgraph-online/hol-guard/commit/48e0df3504ab6f9ad1615837f9ff0417edf50a16))


### Bug Fixes

* **ci:** run continuation timing in its required isolated lane ([384e8dd](https://github.com/hashgraph-online/hol-guard/commit/384e8dd7df1ecc79806c2f01de6f6917e475ebcd))
* **claude:** guard Grep searches and defer permission dialogs ([48ed9a6](https://github.com/hashgraph-online/hol-guard/commit/48ed9a63d17f9ef715447e848e125ec8d8944ebb))
* **dashboard:** rank pattern search by match strength and risk severity ([#3671](https://github.com/hashgraph-online/hol-guard/issues/3671)) ([7ac9f7c](https://github.com/hashgraph-online/hol-guard/commit/7ac9f7ced50496fea40d0265a5af6b65d41dbddc))
* **guard:** exercise signed Desktop proxy during runtime qualification ([#3676](https://github.com/hashgraph-online/hol-guard/issues/3676)) ([0a27f80](https://github.com/hashgraph-online/hol-guard/commit/0a27f80067ce55705ba7ea17ce64026df05bfd58))
* **hooks:** review literal shell scripts and retain terminal native denies ([#3669](https://github.com/hashgraph-online/hol-guard/issues/3669)) ([d2af463](https://github.com/hashgraph-online/hol-guard/commit/d2af463d5d5d588693ab9f0099ee2a50a014522c))
* **updates:** detect promoted Desktop Core bundles ([#3670](https://github.com/hashgraph-online/hol-guard/issues/3670)) ([eb7d9e1](https://github.com/hashgraph-online/hol-guard/commit/eb7d9e186f4d6e2f39a170643bebaabac9f91a09))


### Performance Improvements

* **ci:** restore fast pull request critical path ([#3651](https://github.com/hashgraph-online/hol-guard/issues/3651)) ([b53ac1d](https://github.com/hashgraph-online/hol-guard/commit/b53ac1da1c360ef38d665da245f40cf990c997cf))

## [3.27.1](https://github.com/hashgraph-online/hol-guard/compare/v3.27.0...v3.27.1) (2026-10-06)


### Bug Fixes

* **omp:** resume cold prompts and ship the current Protection Center ([#3633](https://github.com/hashgraph-online/hol-guard/issues/3633)) ([111218d](https://github.com/hashgraph-online/hol-guard/commit/111218db99545f1a1f4968e7ce64ac49be129460))

## [3.27.0](https://github.com/hashgraph-online/hol-guard/compare/v3.26.0...v3.27.0) (2026-10-06)


### Features

* **ci:** add trusted change planner and shadow required aggregate ([#3610](https://github.com/hashgraph-online/hol-guard/issues/3610)) ([a200dfe](https://github.com/hashgraph-online/hol-guard/commit/a200dfef03627ea721d3f7de1968bb453f8cfdbe))
* **extensions:** add command protection for blkcp ([#3062](https://github.com/hashgraph-online/hol-guard/issues/3062)) ([82ad7e7](https://github.com/hashgraph-online/hol-guard/commit/82ad7e783ef50f274ca897d31273268ba451f2e3))
* **guard:** RTM-023 — native MCP child-I/O ownership + tools/list catalog boundary ([#3613](https://github.com/hashgraph-online/hol-guard/issues/3613)) ([e90c7af](https://github.com/hashgraph-online/hol-guard/commit/e90c7afd6df9a743d17cff4880f4ccf7116ef4e1))
* **guard:** RTM-030 — resident apply_stored_package_policy op ([#3653](https://github.com/hashgraph-online/hol-guard/issues/3653)) ([14bb586](https://github.com/hashgraph-online/hol-guard/commit/14bb58629a7c96e708900cdba7ab499650347ad3))
* **guard:** RTM-030a — resident guard-sync transport (OAuth read, DPoP, ureq HTTPS) ([#3634](https://github.com/hashgraph-online/hol-guard/issues/3634)) ([c5f9fc2](https://github.com/hashgraph-online/hol-guard/commit/c5f9fc2ed3e0c8ea86fc10ad3013da6073ec0864))
* **guard:** RTM-030b-1 — resident OAuth credential authority (scoped secret resolution + fingerprint parity) ([#3645](https://github.com/hashgraph-online/hol-guard/issues/3645)) ([59c5522](https://github.com/hashgraph-online/hol-guard/commit/59c5522707358bd2d3007b694832adad6954b8e0))
* **mcp:** add external AsDecided server contribution ([#3579](https://github.com/hashgraph-online/hol-guard/issues/3579)) ([55b126e](https://github.com/hashgraph-online/hol-guard/commit/55b126e595bd8d5eb813266b75ebad64625352b0))
* **mcp:** own persistent MCP child lifecycle in the native runtime ([#3564](https://github.com/hashgraph-online/hol-guard/issues/3564)) ([66eef10](https://github.com/hashgraph-online/hol-guard/commit/66eef10214353cee32e872b176c39abb4d592449))


### Bug Fixes

* **approval:** restore disabled gate setup and accurate review labels ([#3621](https://github.com/hashgraph-online/hol-guard/issues/3621)) ([24032f8](https://github.com/hashgraph-online/hol-guard/commit/24032f8b4f2b94c0073d83a3f6768591ac6d2096))
* **ci:** allow skipped change planner in required aggregate on push ([#3628](https://github.com/hashgraph-online/hol-guard/issues/3628)) ([98cd7b3](https://github.com/hashgraph-online/hol-guard/commit/98cd7b3bb9cfb13c5e9754bcdb89aa84da9f3d9f))
* **ci:** repair product regressions breaking main test suite ([#3641](https://github.com/hashgraph-online/hol-guard/issues/3641)) ([5895c06](https://github.com/hashgraph-online/hol-guard/commit/5895c0612e0b29b4597df6a11f48163ee87d0356))
* **ci:** treat skipped change planner as expected on push runs ([#3625](https://github.com/hashgraph-online/hol-guard/issues/3625)) ([ce487e5](https://github.com/hashgraph-online/hol-guard/commit/ce487e5238732e26d1fe85adde97edcc8716339c))
* **guard:** empty availability response is not a deny + cover exit-code mapper ([#3654](https://github.com/hashgraph-online/hol-guard/issues/3654)) ([e2cf4e2](https://github.com/hashgraph-online/hol-guard/commit/e2cf4e2fc0b1598782e7d5a569cb89b9cfcd4b9e))
* **guard:** fail closed for Hermes pre-tool worker errors ([#3661](https://github.com/hashgraph-online/hol-guard/issues/3661)) ([06493b6](https://github.com/hashgraph-online/hol-guard/commit/06493b6e3280849dd17f401eeebe372a9af98f03))
* **guard:** fail-closed rc when native hook authority unavailable + relax archive timing flake ([#3647](https://github.com/hashgraph-online/hol-guard/issues/3647)) ([2755b3c](https://github.com/hashgraph-online/hol-guard/commit/2755b3cd3cd372ec8a08a962de2cc4213d73d49a))
* **omp:** prepare Guard protection before reviewing prompts ([ab20104](https://github.com/hashgraph-online/hol-guard/commit/ab20104e095c2ff9e20ba1abdc982640dc4b2c3a))
* **zcode:** install hooks on both ZCode config surfaces ([#3605](https://github.com/hashgraph-online/hol-guard/issues/3605)) ([aac53a8](https://github.com/hashgraph-online/hol-guard/commit/aac53a8989e33a6405d174b80206231826554fa4))

## [3.25.2](https://github.com/hashgraph-online/hol-guard/compare/v3.25.1...v3.25.2) (2026-10-05)


### Bug Fixes

* **ci:** raise native source envelope budget to 8 MiB ([#3583](https://github.com/hashgraph-online/hol-guard/issues/3583)) ([7a175a9](https://github.com/hashgraph-online/hol-guard/commit/7a175a9b33d3c219b9a8bfc165d2409e72fc4525))
* **ci:** repair portable regressions and stale acceptance gates ([#3568](https://github.com/hashgraph-online/hol-guard/issues/3568)) ([bc11643](https://github.com/hashgraph-online/hol-guard/commit/bc1164301cf5b85e6b1927e9a05c27c2968381d0))
* **native:** stop hard-blocking commands Guard cannot fully attribute ([6d09164](https://github.com/hashgraph-online/hol-guard/commit/6d091642f4d428631c1901ac7016543ffe341086))

## [3.25.1](https://github.com/hashgraph-online/hol-guard/compare/v3.25.0...v3.25.1) (2026-10-05)


### Bug Fixes

* **updates:** discover stable Core releases across minor versions ([4445c90](https://github.com/hashgraph-online/hol-guard/commit/4445c906db6e1aa99a3a2d68f307dce36f34a140))

## [3.25.0](https://github.com/hashgraph-online/hol-guard/compare/v3.24.2...v3.25.0) (2026-10-05)


### Features

* **extensions:** add faf-cli command source ([#3397](https://github.com/hashgraph-online/hol-guard/issues/3397)) ([2c80356](https://github.com/hashgraph-online/hol-guard/commit/2c80356b91a2524424ef933cf285e010542aa22e))


### Bug Fixes

* **gauntlet:** attempt both cleanup steps and retain private diagnostics ([5bcdd20](https://github.com/hashgraph-online/hol-guard/commit/5bcdd201cd1b4c353cc62a498a239e8d50c73eaa))
* **grok:** keep protection settings across vendor configuration refreshes ([1aa2864](https://github.com/hashgraph-online/hol-guard/commit/1aa2864566ba9dc9a9b477e9a32a0012cd2becee))
* **guard:** record silent blocked reviews in the inbox ([7387edc](https://github.com/hashgraph-online/hol-guard/commit/7387edc4eed5e7f03b1cc046eb917521e990941e))
* **hooks:** retry transient native control admission within hook deadlines ([8d0e0dd](https://github.com/hashgraph-online/hol-guard/commit/8d0e0dd491f2f37d69fc6607d3a838738e5f562e))
## [3.24.2](https://github.com/hashgraph-online/hol-guard/compare/v3.24.1...v3.24.2) (2026-10-04)


### Bug Fixes

* **scanner:** add bounded context checks and a contributor review pathway ([#3553](https://github.com/hashgraph-online/hol-guard/issues/3553)) ([6eb834e](https://github.com/hashgraph-online/hol-guard/commit/6eb834e4f45617cddd7cae7f9db1c1e055dc440f))

## [3.24.1](https://github.com/hashgraph-online/hol-guard/compare/v3.24.0...v3.24.1) (2026-10-04)


### Bug Fixes

* **guard:** preserve native hook readiness during ordinary traffic ([f92aeef](https://github.com/hashgraph-online/hol-guard/commit/f92aeef96a212e1697d44f160565f161cf757ca5))
* **zcode:** validate saved hook preferences on reinstall ([757bdf3](https://github.com/hashgraph-online/hol-guard/commit/757bdf345b04882b381e8bde2c56188188aa4f4b))

## [3.24.0](https://github.com/hashgraph-online/hol-guard/compare/v3.23.1...v3.24.0) (2026-10-04)


### Features

* **command:** add cs (Claude Sessions) command extension ([#3511](https://github.com/hashgraph-online/hol-guard/issues/3511)) ([ecdfab1](https://github.com/hashgraph-online/hol-guard/commit/ecdfab1aebb69f382f605aefb35cc588330bf3fa))
* **guard:** add VTTForge command-safety extension ([#2876](https://github.com/hashgraph-online/hol-guard/issues/2876)) ([1e6bff8](https://github.com/hashgraph-online/hol-guard/commit/1e6bff8a553615f4a1327d85c471d90917cebe06))
* **policy:** bind native business rules to authenticated snapshots ([a4af3bd](https://github.com/hashgraph-online/hol-guard/commit/a4af3bdb8b89fa0797fa480c7699408b650667fa))
* **review:** bind private business input to native snapshots ([01ecf80](https://github.com/hashgraph-online/hol-guard/commit/01ecf808fc4c36bc306a8814ab9153b8ee13448b))


### Bug Fixes

* **ci:** initialize native proofs before concurrent warm-up ([#3538](https://github.com/hashgraph-online/hol-guard/issues/3538)) ([9283b85](https://github.com/hashgraph-online/hol-guard/commit/9283b853e0f6148bfd3aa3ae7f58eaac0484998d))
* **ci:** keep PR quality strict and move extended soaks off the critical path ([#3532](https://github.com/hashgraph-online/hol-guard/issues/3532)) ([71a4d31](https://github.com/hashgraph-online/hol-guard/commit/71a4d31857216e9796821ceb2f4723078b12e4e5))
* **policy:** require review for writes through hard-linked files ([fc16f1d](https://github.com/hashgraph-online/hol-guard/commit/fc16f1d8bd0579443c5ce979dbadfcc111de19ed))
* **zcode:** install hooks into current CLI settings ([708b323](https://github.com/hashgraph-online/hol-guard/commit/708b32307c4f75e1b121045d2718564b0ab70911))

## [3.23.1](https://github.com/hashgraph-online/hol-guard/compare/v3.23.0...v3.23.1) (2026-10-04)


### Bug Fixes

* **runtime:** align verified-home copies and resolved read evidence ([#3534](https://github.com/hashgraph-online/hol-guard/issues/3534)) ([7399202](https://github.com/hashgraph-online/hol-guard/commit/7399202ef348a022faa364d648f9a2bc95a95a87))

## [3.23.0](https://github.com/hashgraph-online/hol-guard/compare/v3.22.0...v3.23.0) (2026-10-04)


### Features

* **native:** prove bounded git worktree creation ([#3502](https://github.com/hashgraph-online/hol-guard/issues/3502)) ([7e5da94](https://github.com/hashgraph-online/hol-guard/commit/7e5da94c9c72e4bf6ac1d9b5843e5fda509dbc66))


### Bug Fixes

* **ci:** parallelize required Rust checks and correct PR fixture attribution ([#3524](https://github.com/hashgraph-online/hol-guard/issues/3524)) ([846fe97](https://github.com/hashgraph-online/hol-guard/commit/846fe97cb2445bbf6e73a05d6c540e8470fc6904))
* **gauntlet:** preserve owned cleanup proof after timeout ([#3526](https://github.com/hashgraph-online/hol-guard/issues/3526)) ([5ba252e](https://github.com/hashgraph-online/hol-guard/commit/5ba252eaea5cb1b7814beee90059beccecbc150d))
* **native:** allow bounded directory reads in agent workflows ([9dc21be](https://github.com/hashgraph-online/hol-guard/commit/9dc21be38d4266faf197a474e0f9f5dc50e1577f))

## [3.22.0](https://github.com/hashgraph-online/hol-guard/compare/v3.21.1...v3.22.0) (2026-10-04)


### Features

* **command:** decode bounded Gmail plain-text transfer bodies ([78aa871](https://github.com/hashgraph-online/hol-guard/commit/78aa8717f03c28ffb4bd785ede935296ebc8ce2e))
* **command:** decode bounded Gmail send wire input ([9084d77](https://github.com/hashgraph-online/hol-guard/commit/9084d774d0526f18498a047dc1b8988368a65428))
* **command:** extract private bounded plain Gmail inputs ([f920d9c](https://github.com/hashgraph-online/hol-guard/commit/f920d9c4388d2ab9aad39693e87c9a747628bd18))
* **command:** prepare pinned gws Gmail sends through native parser ([b082d0f](https://github.com/hashgraph-online/hol-guard/commit/b082d0f15582545622031e298d89fbb1ba399f74))
* **extensions:** add snoboard command source ([#3468](https://github.com/hashgraph-online/hol-guard/issues/3468)) ([356f15f](https://github.com/hashgraph-online/hol-guard/commit/356f15f7372d34aafdd33c5a92013fd7874f843f))


### Bug Fixes

* **ci:** format required-nullable Rust contract validation ([#3520](https://github.com/hashgraph-online/hol-guard/issues/3520)) ([72ee89a](https://github.com/hashgraph-online/hol-guard/commit/72ee89a2c455c29a7f3e01b8e08a5c4dd7087fdb))
* **ci:** prepare source-only extensions without main-sync churn ([#3517](https://github.com/hashgraph-online/hol-guard/issues/3517)) ([888316f](https://github.com/hashgraph-online/hol-guard/commit/888316f57ba1dbbd4d064852f2c2ff0ed2da9e28))
* **ci:** preserve strict identity decoding in Sonar analysis ([#3515](https://github.com/hashgraph-online/hol-guard/issues/3515)) ([d2db0e9](https://github.com/hashgraph-online/hol-guard/commit/d2db0e9d3fdc1661f3f524542b05b49a75d2a7b7))
* **dashboard:** preserve keyboard cancellation in approval dialogs ([bbad78a](https://github.com/hashgraph-online/hol-guard/commit/bbad78a40cafc40c052f881feb8cfe8f662565e1))
* **grok:** preserve prompt blocks when review is unavailable ([#3519](https://github.com/hashgraph-online/hol-guard/issues/3519)) ([078ece1](https://github.com/hashgraph-online/hol-guard/commit/078ece1c24f2dc7bf99ad51a7ca82a07dabf031c))
* **pi:** retry workspace readiness after daemon recovery ([06fea1c](https://github.com/hashgraph-online/hol-guard/commit/06fea1c0878cd45982d3aa71502fb9ac6a86c8bf))
* **runtime:** allow read-only documents in supported skill roots ([#3522](https://github.com/hashgraph-online/hol-guard/issues/3522)) ([9ba2a9e](https://github.com/hashgraph-online/hol-guard/commit/9ba2a9e20c8a9fc9d59991aeb9d817a32f060a65))
* **runtime:** contain inline Python with isolation flags ([1fb6aff](https://github.com/hashgraph-online/hol-guard/commit/1fb6aff0c268577189ee6ad94c7c68cb28ab7c58))

## [3.21.1](https://github.com/hashgraph-online/hol-guard/compare/v3.21.0...v3.21.1) (2026-10-04)


### Bug Fixes

* **pi:** recover stale daemon identity ([#3500](https://github.com/hashgraph-online/hol-guard/issues/3500)) ([3ca85b2](https://github.com/hashgraph-online/hol-guard/commit/3ca85b240b1e9c71f5263aec95e6c07738b96f02))

## [3.21.0](https://github.com/hashgraph-online/hol-guard/compare/v3.20.2...v3.21.0) (2026-10-04)


### Features

* **command:** freeze prepared business input bytes ([c6b5749](https://github.com/hashgraph-online/hol-guard/commit/c6b57497de34565a5318ae153eb7f1251bb9b6a2))
* **contracts:** define bounded business action facts ([7306881](https://github.com/hashgraph-online/hol-guard/commit/73068818f352de9d7ebf85a177434fce0322b9b2))
* **policy:** add bounded business selector predicates ([b09ff5a](https://github.com/hashgraph-online/hol-guard/commit/b09ff5a4988644c689519a181358c2f7134dee74))


### Bug Fixes

* **dashboard:** move the connector search out of the section header ([#3488](https://github.com/hashgraph-online/hol-guard/issues/3488)) ([69accc5](https://github.com/hashgraph-online/hol-guard/commit/69accc5babed58104c9e0c0f26f0dc62db224c4c))
* **desktop:** regenerate native projections before feed packaging ([#3494](https://github.com/hashgraph-online/hol-guard/issues/3494)) ([5a1f99e](https://github.com/hashgraph-online/hol-guard/commit/5a1f99e20b14ec15f3f517df8ad8acbdafeaf979))


### Performance Improvements

* **runtime:** reuse the store connection for verified control projections ([cdd69ea](https://github.com/hashgraph-online/hol-guard/commit/cdd69eaa9af0b5652172c8121d9d68a0279fd1fa))

## [3.20.2](https://github.com/hashgraph-online/hol-guard/compare/v3.20.1...v3.20.2) (2026-10-04)


### Bug Fixes

* **hooks:** avoid Grok startup delays and report Gauntlet tail latency ([#3487](https://github.com/hashgraph-online/hol-guard/issues/3487)) ([bf67da1](https://github.com/hashgraph-online/hol-guard/commit/bf67da1cdbb98362baf2d175d57effbd5f4753e2))
* **runtime:** read the runtime snapshot through one store connection ([c42bae7](https://github.com/hashgraph-online/hol-guard/commit/c42bae78771c2777bf45ed517f3c173dbd1e8844))

## [3.20.1](https://github.com/hashgraph-online/hol-guard/compare/v3.20.0...v3.20.1) (2026-10-04)


### Bug Fixes

* **ci:** make Guard Gauntlet qualification optional ([#3481](https://github.com/hashgraph-online/hol-guard/issues/3481)) ([2c8ca84](https://github.com/hashgraph-online/hol-guard/commit/2c8ca84b4a3258d93da13b4d1e34adb1dbc5f190))
* **gauntlet:** route live inference and stop interrupted agents ([b6bc490](https://github.com/hashgraph-online/hol-guard/commit/b6bc4909dbef8583ad436394bb1088c7fddfe8d5))
* **release:** make deferred PyPI publication resumable ([7e01720](https://github.com/hashgraph-online/hol-guard/commit/7e017209c63040156bdbb56b6a70cb6accd9c3e7))
* **release:** use current tooling for deferred notes ([52cfe6e](https://github.com/hashgraph-online/hol-guard/commit/52cfe6eae4fd92972cfe0668fcf89c196ec12c52))


### Performance Improvements

* **packaging:** shrink source archives and native wheels ([d61a7fe](https://github.com/hashgraph-online/hol-guard/commit/d61a7fefe4f0fc1637a2189dbc75a27c9072828a))

## [3.20.0](https://github.com/hashgraph-online/hol-guard/compare/v3.19.0...v3.20.0) (2026-10-04)


### Features

* **gauntlet:** qualify Guard with real agents and observed outcomes ([#3463](https://github.com/hashgraph-online/hol-guard/issues/3463)) ([8ace3b7](https://github.com/hashgraph-online/hol-guard/commit/8ace3b7cc2b5317f9c056517e4c197d36afbcb69))


### Bug Fixes

* **extensions:** generate command projections during package builds ([#3479](https://github.com/hashgraph-online/hol-guard/issues/3479)) ([d6649a3](https://github.com/hashgraph-online/hol-guard/commit/d6649a31c53e1d68f45904ebd7f0a15e950d4bbf))
* **mcp:** use valid package-launcher syntax in catalog examples ([513504a](https://github.com/hashgraph-online/hol-guard/commit/513504aab762567269a1994020c44bca0db70c5c))
* **runtime:** allow bounded agent workflows and contained test workers ([ca97e85](https://github.com/hashgraph-online/hol-guard/commit/ca97e85322894da6957d61a1de1f851f2c48bad0))

## [3.19.0](https://github.com/hashgraph-online/hol-guard/compare/v3.18.2...v3.19.0) (2026-10-03)


### Features

* **mcp:** add ContribOS MCP server contribution ([#3472](https://github.com/hashgraph-online/hol-guard/issues/3472)) ([e10177b](https://github.com/hashgraph-online/hol-guard/commit/e10177b7fc2533cf150327eeb893882a5f6392f4))


### Bug Fixes

* **guard:** classify auth context and batch Git filter proofs ([#3471](https://github.com/hashgraph-online/hol-guard/issues/3471)) ([7a63cf2](https://github.com/hashgraph-online/hol-guard/commit/7a63cf2a3068b52b6d869e90573d4e8aa2f688dd))
* prove exact recursive grep exclusions safely ([#3467](https://github.com/hashgraph-online/hol-guard/issues/3467)) ([536aa27](https://github.com/hashgraph-online/hol-guard/commit/536aa27b678c2c0b33bf55e7ced0d874329529e5))

## [3.18.2](https://github.com/hashgraph-online/hol-guard/compare/v3.18.1...v3.18.2) (2026-10-03)


### Bug Fixes

* **ci:** make partial reruns reuse verified successful coverage ([#3454](https://github.com/hashgraph-online/hol-guard/issues/3454)) ([797c3f3](https://github.com/hashgraph-online/hol-guard/commit/797c3f3cec45c8e201a711c9cb58c27fa1a14104))
* **ci:** skip Gitar jobs for closed pull requests ([9260647](https://github.com/hashgraph-online/hol-guard/commit/9260647758487a12381fbec31d53b65dd8106340))
* preserve safe stderr-sink workflows and qualify native readiness ([#3462](https://github.com/hashgraph-online/hol-guard/issues/3462)) ([1592681](https://github.com/hashgraph-online/hol-guard/commit/1592681038145546cb3d709129f282e36a3c3f2c))
* **skills:** keep negative fixture out of skill discovery ([#3460](https://github.com/hashgraph-online/hol-guard/issues/3460)) ([0a95303](https://github.com/hashgraph-online/hol-guard/commit/0a95303c35103a36441b9fd72491f163a0dba962))


### Performance Improvements

* **ci:** remove repeated ownership analysis without caching stale verdicts ([#3456](https://github.com/hashgraph-online/hol-guard/issues/3456)) ([946ca9e](https://github.com/hashgraph-online/hol-guard/commit/946ca9efc178c33a33d969e8129e1ee7f855cf79))

## [3.18.1](https://github.com/hashgraph-online/hol-guard/compare/v3.18.0...v3.18.1) (2026-10-03)


### Bug Fixes

* **ci:** preserve actionable causes of native capacity failures ([#3453](https://github.com/hashgraph-online/hol-guard/issues/3453)) ([ab2abaa](https://github.com/hashgraph-online/hol-guard/commit/ab2abaab062236c7500a2786bf7c25240df7276d))
* **ci:** stop migration churn and reject broken contracts before fan-out ([#3450](https://github.com/hashgraph-online/hol-guard/issues/3450)) ([39b3a1b](https://github.com/hashgraph-online/hol-guard/commit/39b3a1bdb6128351a3160424b28578e7da9a35aa))
* **commands:** compose safe segments with extension approvals ([#3434](https://github.com/hashgraph-online/hol-guard/issues/3434)) ([ae4f747](https://github.com/hashgraph-online/hol-guard/commit/ae4f7470d09c948d1b7944542d352e0225b9a4e8))
* compose routine commands and native home file writes safely ([#3437](https://github.com/hashgraph-online/hol-guard/issues/3437)) ([2874d88](https://github.com/hashgraph-online/hol-guard/commit/2874d886c1f398d6e7058b692bd863e6f7619ada))
* **runtime:** quiesce native residents during package updates ([#3438](https://github.com/hashgraph-online/hol-guard/issues/3438)) ([27faf19](https://github.com/hashgraph-online/hol-guard/commit/27faf19ff2d906f8076a6277948549c8e8fcd9a4))
* **tests:** defer extension-directory render check in PR context ([#3382](https://github.com/hashgraph-online/hol-guard/issues/3382)) ([155f175](https://github.com/hashgraph-online/hol-guard/commit/155f175fa0cf67b2441c0e3d6bd2a4be5162eadf))

## [3.18.0](https://github.com/hashgraph-online/hol-guard/compare/v3.17.1...v3.18.0) (2026-10-03)


### Features

* **guard:** add Syngraphe command extension ([#2929](https://github.com/hashgraph-online/hol-guard/issues/2929)) ([77b9d11](https://github.com/hashgraph-online/hol-guard/commit/77b9d11a9d7b10d96f9efe2bf104fad5ea0cea1e))


### Bug Fixes

* **ci:** stop fixture rebuild churn while preserving contributor extensions ([#3425](https://github.com/hashgraph-online/hol-guard/issues/3425)) ([d756e57](https://github.com/hashgraph-online/hol-guard/commit/d756e57ce8aa7c1888805f2739ceffed5c4ded18))
* **extension-builder:** exempt regen/* PRs from carried-projection rejection ([#3421](https://github.com/hashgraph-online/hol-guard/issues/3421)) ([a9f9a88](https://github.com/hashgraph-online/hol-guard/commit/a9f9a882419e4124bc22124de38e95cef5f99a51))
* format resident lease receiver call ([7da89ac](https://github.com/hashgraph-online/hol-guard/commit/7da89ac3ecc039d08b310c3830c31a5a8a807773))
* **guard:** block review requests without prompting by default ([#3428](https://github.com/hashgraph-online/hol-guard/issues/3428)) ([8ee4111](https://github.com/hashgraph-online/hol-guard/commit/8ee4111d5f41787066675e64c8f43ed7b8abd12d))
* **mcp:** honor fresh one-shot approvals through launch revalidation ([9754d13](https://github.com/hashgraph-online/hol-guard/commit/9754d139f119549fc2ab7f673a1a8a18700613fb))
* restore native hook review across frozen launches and linked worktrees ([#3411](https://github.com/hashgraph-online/hol-guard/issues/3411)) ([7d0afe6](https://github.com/hashgraph-online/hol-guard/commit/7d0afe60689bf0dd17d37995a8e156274a339eec))
* restore routine file workflows and contained Bun Vitest execution ([#3427](https://github.com/hashgraph-online/hol-guard/issues/3427)) ([7c5bb38](https://github.com/hashgraph-online/hol-guard/commit/7c5bb389e1b1858d703de008afc7e7689033c45f))
* **runtime:** remove idle accept latency and stabilize deadline verification ([912251f](https://github.com/hashgraph-online/hol-guard/commit/912251f723e9f832df46a10c011f40a62967a85d))
* **runtime:** restore the previous runtime when a transition fails ([#3422](https://github.com/hashgraph-online/hol-guard/issues/3422)) ([0c31916](https://github.com/hashgraph-online/hol-guard/commit/0c319168b4bc11e2ce02ebf203f6f35d316ddec4))
* **runtime:** wake idle Unix accepts and verify absolute lease deadlines ([c00209c](https://github.com/hashgraph-online/hol-guard/commit/c00209c3607a0f54f3af98175de6f2456b4af388))

## [3.17.1](https://github.com/hashgraph-online/hol-guard/compare/v3.17.0...v3.17.1) (2026-10-02)


### Bug Fixes

* **ci:** rebuild release projections before packaging ([29091e5](https://github.com/hashgraph-online/hol-guard/commit/29091e5a9489610ffb93c62e1a7c6432763f25aa))
* **desktop:** freeze projections from the attested Core wheel ([d6a66e8](https://github.com/hashgraph-online/hol-guard/commit/d6a66e8cb22efd1e5caec45de03d613147fe6dc4))

## [3.17.0](https://github.com/hashgraph-online/hol-guard/compare/v3.16.5...v3.17.0) (2026-10-02)


### Features

* **guard:** add recovery step to native inspection unavailable result ([#3393](https://github.com/hashgraph-online/hol-guard/issues/3393)) ([4a835fd](https://github.com/hashgraph-online/hol-guard/commit/4a835fd444350f552f34c923038e15acb6eaf448))
* **guard:** verify delegated workspace review decisions ([#3120](https://github.com/hashgraph-online/hol-guard/issues/3120)) ([a288694](https://github.com/hashgraph-online/hol-guard/commit/a28869423243e17111036d2e3e978fc0cafb2b3e))
* **native:** own approval-context digests in the resident worker ([#3346](https://github.com/hashgraph-online/hol-guard/issues/3346)) ([73d1de1](https://github.com/hashgraph-online/hol-guard/commit/73d1de17580b4477ed67dbb54aa2e91159e7bd2c))


### Bug Fixes

* **daemon:** close publishers after early startup failure ([5bf2c11](https://github.com/hashgraph-online/hol-guard/commit/5bf2c119a51f7908b7709eaeaca99b8fb44f966e))
* **guard:** emit approval_requests on store-quarantined deny path ([#3390](https://github.com/hashgraph-online/hol-guard/issues/3390)) ([97c2c1e](https://github.com/hashgraph-online/hol-guard/commit/97c2c1e7d812698bd6ba282424c2b2b99472f4a4))
* **guard:** preserve Codex rollback state and harden MCPB verification ([#3380](https://github.com/hashgraph-online/hol-guard/issues/3380)) ([8b18ef9](https://github.com/hashgraph-online/hol-guard/commit/8b18ef95f813111956deec5c50f60f01ca41b32f))
* **guard:** preserve daemon-failure category through local-queue fallback ([#3394](https://github.com/hashgraph-online/hol-guard/issues/3394)) ([8588fbe](https://github.com/hashgraph-online/hol-guard/commit/8588fbede0317786baed5015bab2da2fe0ef65a1))
* **guard:** preserve transaction participants on rollback conflict ([#3387](https://github.com/hashgraph-online/hol-guard/issues/3387)) ([d6c31d9](https://github.com/hashgraph-online/hol-guard/commit/d6c31d9ad6d024fdc31ad4c56e80b8ec3746d5cd))
* **guard:** report snapshot substitution as config_invalid, not rollback_conflict ([#3385](https://github.com/hashgraph-online/hol-guard/issues/3385)) ([078a981](https://github.com/hashgraph-online/hol-guard/commit/078a9815552fc8f8481fe0ef1a294624edf742e5))
* **guard:** restore quiet routine workflows without weakening risk checks ([37bb699](https://github.com/hashgraph-online/hol-guard/commit/37bb699e42a72e75676b684593a100d1e16a648c))
* **runtime:** retain cancelled workers through containment failures ([0944ff3](https://github.com/hashgraph-online/hol-guard/commit/0944ff3f6c8835d3c867f27523970e6aaf2c47a7))
* **security:** pin node-forge to 1.3.1 for mcpb tooling ([c61e9fc](https://github.com/hashgraph-online/hol-guard/commit/c61e9fc951bd66fc56038eeb2f6b2a72f1e8d5ec))

## [3.16.5](https://github.com/hashgraph-online/hol-guard/compare/v3.16.4...v3.16.5) (2026-10-02)


### Bug Fixes

* **evaluation:** retain partial setup recovery state ([#3373](https://github.com/hashgraph-online/hol-guard/issues/3373)) ([d26b794](https://github.com/hashgraph-online/hol-guard/commit/d26b79441ca13adbc243251d29231c75cfc95c74))

## [3.16.4](https://github.com/hashgraph-online/hol-guard/compare/v3.16.3...v3.16.4) (2026-10-02)


### Bug Fixes

* **ci:** prevent evidence drift and daemon response races ([#3368](https://github.com/hashgraph-online/hol-guard/issues/3368)) ([cf6481b](https://github.com/hashgraph-online/hol-guard/commit/cf6481b3450572694040d84a52af67d9aca715fa))
* **mcp:** keep managed servers discoverable after updates ([d6e4fd9](https://github.com/hashgraph-online/hol-guard/commit/d6e4fd9043d37f7166b229b7b255fe7c049beb20))
* **native:** allow standalone plain directory changes ([e430915](https://github.com/hashgraph-online/hol-guard/commit/e43091501fa6e55e570fba85ee1935cb7703a554))
* **review:** recover collided snapshot sequences ([#3348](https://github.com/hashgraph-online/hol-guard/issues/3348)) ([e5f9503](https://github.com/hashgraph-online/hol-guard/commit/e5f9503def74e65a8f6f08b1f4281b734a6da667))

## [3.16.3](https://github.com/hashgraph-online/hol-guard/compare/v3.16.2...v3.16.3) (2026-10-02)


### Bug Fixes

* **benchmarks:** preserve failure and route evidence ([#3357](https://github.com/hashgraph-online/hol-guard/issues/3357)) ([b4a1cab](https://github.com/hashgraph-online/hol-guard/commit/b4a1cabc48c879c4447bab75ff8a9f3fa3214c6a))
* **codex:** serialize competing configuration lifecycle writers ([e529cd0](https://github.com/hashgraph-online/hol-guard/commit/e529cd06324f4690bcf754a59689f24201b01e6b))
* **runtime:** detect closed supervisor pipes before serving requests ([#3349](https://github.com/hashgraph-online/hol-guard/issues/3349)) ([92bd8df](https://github.com/hashgraph-online/hol-guard/commit/92bd8df9d3903c903fa252c04ebeb931fafff2b8))

## [3.16.2](https://github.com/hashgraph-online/hol-guard/compare/v3.16.1...v3.16.2) (2026-10-01)

### Bug Fixes
* **adapters:** withhold structured output without a validated destination ([8fcd376](https://github.com/hashgraph-online/hol-guard/commit/8fcd376b68be5d3b57c669cedc773e39cac6091c))
* **ci:** align macOS verification and surface native build blockers ([#3356](https://github.com/hashgraph-online/hol-guard/issues/3356)) ([d9fd6aa](https://github.com/hashgraph-online/hol-guard/commit/d9fd6aa9518371bec5ad9e2016fc5b770bbf2dd6))
* **command:** evaluate bounded timeout commands through native controls ([8523d6b](https://github.com/hashgraph-online/hol-guard/commit/8523d6b67e6a73a836679d36834729c40f9bc26d))

## [3.16.1](https://github.com/hashgraph-online/hol-guard/compare/v3.16.0...v3.16.1) (2026-10-01)

### Bug Fixes
* **codex:** bound optional hook diagnostics ([fde51df](https://github.com/hashgraph-online/hol-guard/commit/fde51df1df40413397a033476e0fce75da84a3b6))
* **codex:** preserve ownership conflicts for aliased Python imports ([f94860c](https://github.com/hashgraph-online/hol-guard/commit/f94860cb3efcd93bdec752fed0ddaee8fa7eae7e))
* **native:** bound managed client cleanup by the caller deadline ([14f4f8d](https://github.com/hashgraph-online/hol-guard/commit/14f4f8ded6de5a6477702538c525765c8cf2e576))

### Performance Improvements

* **ci:** give Sonar dedicated CPU and heap budgets ([#3350](https://github.com/hashgraph-online/hol-guard/issues/3350)) ([e22c395](https://github.com/hashgraph-online/hol-guard/commit/e22c395f7f0d2ae08b784a71a1e5cbb4e4dad61c))

## [3.16.0](https://github.com/hashgraph-online/hol-guard/compare/v3.15.6...v3.16.0) (2026-10-01)

### Features

* **mcp:** show app summaries from existing Codex hosts ([7c1e9b6](https://github.com/hashgraph-online/hol-guard/commit/7c1e9b60b44d82fbfd770b8cbd19fb7cbcf90a4e))

## [3.15.6](https://github.com/hashgraph-online/hol-guard/compare/v3.15.5...v3.15.6) (2026-10-01)

### Bug Fixes

* **approvals:** consume native reviews bound to policy domains ([7b3cf82](https://github.com/hashgraph-online/hol-guard/commit/7b3cf82c8ab08728d8d2c07ae60caa62175f4756))
* **claude:** deny tool actions when native review is unavailable ([9a97d62](https://github.com/hashgraph-online/hol-guard/commit/9a97d620a66654b4a24896efdc88dfcf74c7736e))
* **codex:** reject conflicting unowned Guard hooks ([cb47a1a](https://github.com/hashgraph-online/hol-guard/commit/cb47a1adcde5552a11517133a8308c807d20d473))
* **command:** recognize benign head and tail pipeline input ([e5aada7](https://github.com/hashgraph-online/hol-guard/commit/e5aada7c1132c43b521b9e21783711cc204b919f))
* **containment:** reject executable identity races ([#3331](https://github.com/hashgraph-online/hol-guard/issues/3331)) ([4faebae](https://github.com/hashgraph-online/hol-guard/commit/4faebae7f59707c74445dbd4e7ea0f21af715a70))
* **guard:** move archive inspection lease and containment into the Rust worker ([#3330](https://github.com/hashgraph-online/hol-guard/issues/3330)) ([d79f0c4](https://github.com/hashgraph-online/hol-guard/commit/d79f0c47d7d01ebbcf6487890bd77d9419a3ae6a))
* **hooks:** emit native failure responses as JSON ([6bdbc54](https://github.com/hashgraph-online/hol-guard/commit/6bdbc542d912ce338b838e8af927334f187819ad))
* **native:** honor the caller budget during resident startup ([399f7cb](https://github.com/hashgraph-online/hol-guard/commit/399f7cbcc1322ef43f4240c17c9c18f0ef6a69ce))

## [3.15.5](https://github.com/hashgraph-online/hol-guard/compare/v3.15.4...v3.15.5) (2026-10-01)

### Bug Fixes

* **mcp:** discover up to 100 configured servers ([#3317](https://github.com/hashgraph-online/hol-guard/issues/3317)) ([02b3aad](https://github.com/hashgraph-online/hol-guard/commit/02b3aad99e1b880010019b47cf111dc61486bd0f))

## [3.15.4](https://github.com/hashgraph-online/hol-guard/compare/v3.15.3...v3.15.4) (2026-10-01)

### Bug Fixes

* **mcp:** explain discovery capability rejections ([b2bc18f](https://github.com/hashgraph-online/hol-guard/commit/b2bc18fb3abcc64e60d6f5829307d9204c3fc56c))

## [3.15.3](https://github.com/hashgraph-online/hol-guard/compare/v3.15.2...v3.15.3) (2026-10-01)

### Bug Fixes

* **ci:** dispatch Desktop Core feeds after verified publication ([8c3dc97](https://github.com/hashgraph-online/hol-guard/commit/8c3dc9750789c407ca8c78508507296cda8e7d01))
* **ci:** isolate test setup and trim worker dependencies ([766db3b](https://github.com/hashgraph-online/hol-guard/commit/766db3bdf02eb2722d42a8e169f7993befa7a5a2))
* **ci:** retain bounded receipt persistence diagnostics ([0e6fbef](https://github.com/hashgraph-online/hol-guard/commit/0e6fbefcff1b919ff7f11d5632f4609cf9eaf019))

## [3.15.2](https://github.com/hashgraph-online/hol-guard/compare/v3.15.1...v3.15.2) (2026-10-01)

### Performance Improvements

* **mcp:** reduce decision connection overhead and page connectors ([ad915da](https://github.com/hashgraph-online/hol-guard/commit/ad915da0488d4665ef8b83999d2705d919520d9d))

## [3.15.1](https://github.com/hashgraph-online/hol-guard/compare/v3.15.0...v3.15.1) (2026-10-01)

### Bug Fixes

* **ci:** preserve pending Core feed publishers ([99e2b36](https://github.com/hashgraph-online/hol-guard/commit/99e2b36f1324b2168454d148135942bc015c2167))
* **ci:** wake Core feeds after stable publication ([a9e0657](https://github.com/hashgraph-online/hol-guard/commit/a9e0657391476bf2590f8cd96e82fa74cd029812))
* **mcp:** diagnose inventory refresh failures ([a9ddedb](https://github.com/hashgraph-online/hol-guard/commit/a9ddedb5d8605d85381864943cce41a259e488db))

## [3.15.0](https://github.com/hashgraph-online/hol-guard/compare/v3.14.1...v3.15.0) (2026-10-01)

### Features

* **guard:** move offline archive inspection into the Rust runtime ([#3300](https://github.com/hashgraph-online/hol-guard/issues/3300)) ([61ef105](https://github.com/hashgraph-online/hol-guard/commit/61ef105eb7aae0aa8a8c9c4e46ec3a83a976efd0))
* **mcp:** add reviewed Undo for Codex setup ([#3289](https://github.com/hashgraph-online/hol-guard/issues/3289)) ([9e6ccb1](https://github.com/hashgraph-online/hol-guard/commit/9e6ccb1cd5ab93a0c9b2c7e0ce69bb6d1f6f1ef4))

## [3.14.1](https://github.com/hashgraph-online/hol-guard/compare/v3.14.0...v3.14.1) (2026-09-30)

### Bug Fixes

* **daemon:** load pipx shared dependencies during isolated startup ([6af80cb](https://github.com/hashgraph-online/hol-guard/commit/6af80cb3540a66732eeabae2d21ff72e6a29ffc9))
* **hooks:** deny protected requests without native decisions ([#3228](https://github.com/hashgraph-online/hol-guard/issues/3228)) ([eba5953](https://github.com/hashgraph-online/hol-guard/commit/eba59535d34f93637a8736d0b10045ea848c8d90))

Older releases are listed in the [changelog archive](docs/changelog-archive.md).

## [Unreleased]

### Fixed

- Claude marketplace scans treat `strict` as an optional boolean on each
  `plugins[]` entry (default `true`) instead of requiring a root-level field
  that Claude Code rejects.
- `HARDCODED_SECRET` no longer treats pure `${VAR}` or `{{var}}` expansions as
  embedded credentials outside docs and tests. Non-empty defaults and suffixes
  still fail.
- Native DeepSeek Harness packages can set `dsh.bundle.mode` to `"patch"` so
  patch-only bundles are not required to export Cordis `apply(ctx)`. Packages
  that declare `main` or `exports` still need that runtime.

### Changed

- Added the HOL Guard 3.0 Managed Controls user, operator, migration, recovery,
  incident, rollback, support, and release documentation set.
- Persistent menu-bar and system-tray ownership moved to the separate
  `hashgraph-online/hol-guard-desktop` application.
- HOL Guard Core remains headless and continues to own policy enforcement,
  approvals, receipts, the local daemon, browser dashboard, fallback
  notifications, updates, repair, and diagnostics.
- The canonical dashboard launcher remains available to trusted local callers.
- User-facing credential redaction moved to the platform-neutral
  `guard.secret_redaction` module.

### Removed

- Python/pystray tray runtime, platform startup adapters, tray CLI commands,
  dashboard tray controls, tray update handoff, tray assets, and tray-only
  dependencies.
