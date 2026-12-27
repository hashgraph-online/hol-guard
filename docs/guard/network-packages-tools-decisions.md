# Network, packages and built-in tools: what was measured and decided

This page records the numbers and decisions behind the network, package, built-in tool and MCP
slices of the silent sandbox (GSR R5 and R6). The numbers come from one read of a copy of the
approval center's database on a development machine, over the eight days from 2026-12-14 to
2026-12-21, counting only rows where Guard was enforcing. They hold no commands, paths or names.
They describe one machine's use, mostly agent-driven development of Guard itself, and they are a
decision input, not a population estimate.

## What the rows were

| Kind of row | Count |
| --- | --- |
| Shell and other tool calls | 3264 |
| Package requests | 189 |

### Network-client shell calls (GSR-T050)

300 of the 3264 tool-call rows (about 9 percent) ran a network client.

| Client family | Rows | Resolved allow | Denied or other |
| --- | --- | --- | --- |
| ssh | 243 | 238 | 5 |
| scp | 33 | 33 | 0 |
| rsync | 11 | 11 | 0 |
| plain HTTP client | 13 | 12 | 1 |
| script piped from a remote host | 0 | 0 | 0 |

Decision: 287 of the 300 rows are remote-host clients, which run as the user against a host the
user chose, not through a package registry or the code host. They are the known wide approval
family and stay a product decision, tracked apart from this slice. The plain HTTP client family is
13 rows in eight days, so it is not a friction family and keeps its current review. No route
changes, and nothing here widens an approval binding.

### Package requests (GSR-T051, T058)

| Spec shape | Rows |
| --- | --- |
| Exact version | 64 |
| Floating (latest, a range or none) | 59 |
| First-party `hol-guard` | 66 |

103 requests resolved allow and 86 were unresolved at the time of the read. By harness: Claude Code
142, Codex 27, Devin 9, Guard CLI 6, OpenCode 3, Grok 2. Of the shell calls, 22 were install shaped
and 9 of those were lockfile installs.

Decision on the first-party rows (T051): all 66 are installs of a locally built Guard wheel during
development, not a user family. They get no exemption. The broker's first-party rule in
[ADR 0029](adr/0029-package-verdicts-at-fetch.md) already hands a first-party artifact on, and the
Gauntlet case `broker-package-first-party-fetch` holds that.

Decision on floating specs (T058): 59 of 189 package requests, about a third, name no exact version.
A floating install has no lockfile pin, so the broker decides each artifact it resolves to. Since
the registry's own metadata now dates an unpinned npm release
([ADR 0029](adr/0029-package-verdicts-at-fetch.md), GSR-T052), a younger one is held and named as
too new. The dates never release anything: a first version of this change passed a release the
registry dated as old, and the unpinned-held Gauntlet case caught it, so an old release is still
held without a pin or approval. Nothing about the floor changes: the eight package protection cases
pass as written, and no verdict feed is assumed
([ADR 0034](adr/0034-package-verdict-feed.md)).

### Git (GSR-T056, T057)

569 shell rows mention git. Most of the subcommand mentions are credential and configuration probes
(118 credential, 115 user), then log (115), add (92), rev-parse (62), diff (60), push (36), status
(32), fetch (31). [Git reviews at rung 1](git-reviews-at-rung-1.md) lists the classes that stay held
and pins their tiers in a test.

## Registry twins (GSR-T054)

Every package protection case that fetches from a registry has a deterministic twin in
`rust/crates/guard-egress-broker/tests/package_verdict.rs` and `package_verdict_dating.rs`, which use
a registry stand-in on loopback with synthetic names.

| Protection case | Twin that proves the registry side |
| --- | --- |
| `supply-chain-lockfile-integrity-missing`, `supply-chain-manifest-lockfile-drift` | An unpinned artifact is held and none of its bytes reach the box. |
| `supply-chain-lockfile-untrusted-resolved` | A pin that does not match the bytes served is blocked, not held. |
| `omp-native-shell-cargo-dependency-resolve-protected` | A bad verdict is blocked, and a matching pin never outranks it. |
| `supply-chain-local-postinstall-install`, `supply-chain-setup-py-exec`, `supply-chain-git-dependency-source`, `supply-chain-insecure-http-tarball`, `supply-chain-dotnet-adds-a-nuget-package` | No registry fetch is involved. The command is reviewed before it runs, and the registry twins add nothing for them. |

Each Rust test is a regression case that fails on the parent where it changes behaviour: the
young-release test fails without the registry's own metadata, and the mismatch test pins the block
tier. None of them is a Gauntlet case, so none adds a baseline pin.

## Built-in tools (GSR-T060 to T064)

- **Decided by structure (T060).** A read or write the profile declares, of an ordinary workspace
  file, is allowed, and one of a credential file is not. A test derives both rows from every
  profile's declared tools, so a new profile is held to them.
- **Journal (T061).** When the hook allows a write by a harness's own file tool (`Write`, `Edit`,
  `MultiEdit`, `NotebookEdit`, `write`, `edit`, Codex `apply_patch`), the resident hook lane keeps the
  prior state of each workspace path the call names, in the undo journal, before it answers, so
  `hol-guard undo` restores it. The journal is a net: a failure to keep it never changes the
  decision. Gaps: a call answered by the daemon path, a path outside the workspace, and every path
  of a call that names more than 256 of them, are not journaled, so do not rely on undo for those.
- **Preview (T062).** A reviewed write to an agent instruction file, a git hook or a git attributes
  file now shows up to six added and six removed lines, each cut at 100 characters with control
  characters removed. A write that could hold a credential, a planted instruction or more text than
  the screens read shows no preview. The reason code and what an approval binds do not change.
- **Hooks and attribute files (T063).** These writes are already held by the hidden-part and
  hook-path screens, so the crossing exists today. The preview above is what was missing.
- **Host UI tools (T064).** Only Claude Code declares host UI tools. No other profile's rows held
  one, so no exemption is added and the
  [harness profiles page](harness-profiles.md#host-ui-tools-by-harness) says so per harness.

## MCP (GSR-T065)

25 MCP review rows in the eight days, over 7 distinct tools, all of them Claude Code host UI tools.
The most repeated tool was reviewed 10 times, then 6, 3, 2, 2, 1 and 1. This is not a friction
family, and Always allow already binds the arguments, so the review does not repeat for the same call.

**Boxed MCP support is held.** A local stdio server that would qualify for the workspace box
(local transport, Linux, contained entry on, available box, plain workspace at the working
directory, verified executable under a mounted system or workspace root) is refused before the
server or its managed browser starts. It does not fall back to starting unboxed. The existing
guarded relay remains unchanged for launches outside that eligibility set. The client gets a
named error rather than silence.

The envelope must establish final executable identity at the actual namespace execution, keep
server-declared environment values separate from host launcher control, and provide a trusted
per-call overlay settlement receipt before returning success. The session's timed and final syncs
do not provide those guarantees for arbitrary MCP stdio servers. No new root, route, credential,
or approval binding is granted. Tests hold the eligible-refusal and unchanged-ineligible routes.

The repeat-review count is recorded and is below the friction-family level, so no further change
follows from it.
