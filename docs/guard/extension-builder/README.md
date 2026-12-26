# Author a native extension contribution

Command extensions have one canonical authoring format: a bounded JSON source
document compiled by the Rust `guard-command-source` binary. The source owns
metadata and behavior. The compiler emits the contribution descriptor, catalog
projection, native matcher graph, identities, and coverage records.

The Extension Builder is the offline review and integration workflow around
that compiler. It can normalize an exported CLI inventory or MCP tool list
into a review kit, but it does not import or run the target, install packages,
connect to a server, change local protection, or generate a Python detector.
Generated command artifacts are JSON source, a portable native fixture, and a
generated descriptor. Contributions remain **External, opt-in, and off until
enabled**. Names, help descriptions, and MCP annotations do not establish
safety.

## Install the CLI

The `hol-guard extensions` commands below ship in the released package, so generating and
validating a kit needs no Rust toolchain:

```sh
pipx install hol-guard
hol-guard --version
```

Connect the agent you author with, for example `hol-guard install claude-code`, so you can compare
the current catalog with `hol-guard command explain` before you start and exercise the extension
in that agent after it ships. See
[Test with an installed Guard](../extensions/contributing.md#test-with-an-installed-guard).
Repository checks that use `uv run --no-sync` still run from a source checkout.

## Canonical files

For a command contribution, edit or review these files:

| File | Role |
| --- | --- |
| `contributions/command-sources/command.<name>.json` | Authoritative `guard.command-extension-source.v1` metadata and matcher trees |
| `tests/fixtures/command-source-<slug>.v1.json` | `guard.command-extension-fixtures.v1` cases evaluated by native policy |
| `contracts/extensions/trust/<extension-id>.v1.json` | Separately reviewed trust and activation class; builds derive the shared map |
| `contributions/extensions/command.<name>.json` | Generated `guard.extension-contribution.v2` descriptor |
| `contracts/extensions/native-command-program.v1.json` | Generated admitted matcher program |
| `contracts/extensions/command-catalog.v1.json` | Generated catalog projection |
| `src/codex_plugin_scanner/guard/contracts/data/extensions/{native-command-program,command-catalog}.v1.json` | Generated package resources mirrored from the contracts |

Start with the [source schema](../../../contracts/extensions/command-extension-source.v1.schema.json),
the [synthetic source fixture](../../../rust/crates/guard-command/tests/fixtures/command-source-example.v1.json),
and the [portable behavior cases](../../../rust/crates/guard-command/tests/fixtures/command-source-behavior.v1.json).
The source filename stem must equal `extension.extension_id`. Keep trust class,
activation, candidate indexes, and native function names out of the source.

## Prepare a complete pull request

The Builder is the source-integration write path for a contribution. Preview its plan, apply it
only with the printed plan digest, then synchronize deterministic projections before running the
handoff check:

```sh
hol-guard extensions apply <reviewed-kit> --repo .
hol-guard extensions apply <reviewed-kit> --repo . \
  --write --expected-plan <printed-plan-digest>
uv run --no-sync python scripts/prepare_extension_contribution.py \
  --source contributions/command-sources/command.<name>.json \
  --fixture tests/fixtures/command-source-<slug>.v1.json
hol-guard extensions handoff --repo . \
  --source contributions/command-sources/command.<name>.json \
  --fixture tests/fixtures/command-source-<slug>.v1.json
```

The handoff command checks the exact source/fixture binding, external trust mapping, generated
descriptor, native program, and catalog without executing a target command. It fails before a PR
opens when a deterministic projection is missing or stale.

Every rule has one owning permission. Every safe variant is a narrower native
matcher belonging to its rule. Use the existing native operation contracts;
unknown operations, callbacks, imports, and unsupported configuration fail
native validation.

## Compile source with Rust

Run checkout commands from the repository root. Install the locked development
dependencies and build the compiler with the pinned Rust toolchain:

```sh
uv sync --frozen --extra dev
cargo +1.89.0 build --locked --release --manifest-path rust/Cargo.toml -p guard-command --bin guard-command-source
```

The shell examples below use Bash and `jq`. On Windows, use Git Bash and add
`.exe` to the compiler path. No upstream CLI needs to be installed to run the
synthetic examples.

`guard-command-source` accepts a bounded
`guard.command-extension-build.v1` envelope on standard input. `schema` and
`descriptor-schema` print the native editor contracts. `validate` performs
source and native admission without emitting a release catalog. `compile`
emits deterministic descriptors and program projections. `check DIGEST`
recompiles and rejects a stale program identity. Errors are JSON with a stable
code and pointer; invalid input exits 2.

For a runnable source addition, use the checked-in synthetic source, the
separately reviewed trust map, and the compiler's packaged baseline:

```sh
rust/target/release/guard-command-source export-trust > contracts/extensions/build-trust-class-map.v1.json
rust/target/release/guard-command-source export-built > packaged-build.json
jq -n \
  --slurpfile source rust/crates/guard-command/tests/fixtures/command-source-example.v1.json \
  --slurpfile trust contracts/extensions/build-trust-class-map.v1.json \
  --slurpfile built packaged-build.json \
  '{schema:"guard.command-extension-build.v1",sources:$source,mcp_sources:[],trust:$trust[0],base:"packaged",
    validation_base:{catalog:$built[0].catalog,programs:[]}}' \
  > source-build.json

rust/target/release/guard-command-source schema > source-schema.json
rust/target/release/guard-command-source validate < source-build.json
rust/target/release/guard-command-source compile < source-build.json > source-compiled.json
```

For your own addition, replace the synthetic source path with
`contributions/command-sources/command.<name>.json` and write matching fixtures.
`base: "packaged"` cannot replace an existing extension and labels its
projection `addition-only-not-release-catalog`. To update an existing
extension or publish the complete catalog, use the full checkout build. It
reads every canonical command and MCP source and emits the committed
descriptors, program, catalog, and package resource mirrors:

```sh
uv run --no-sync python scripts/build_native_command_program.py
uv run --no-sync python scripts/build_native_command_program.py --check
```

The Python script performs bounded file I/O, canonical JSON assembly, and Rust
process orchestration. Its default command invokes Cargo, so the subsequent
`--check` rebuilds the compiler if the generated embedded program changed.
`--check` verifies both the generated files and the compiler's embedded program
identity. If you supply `--compiler`, rebuild that binary after generation
before using it with `--check`.

For the Extension Builder CLI in an editable checkout, explicitly select a
fresh compiler after generating the program:

```sh
cargo +1.89.0 build --locked --release --manifest-path rust/Cargo.toml -p guard-command --bin guard-command-source
export HOL_GUARD_NATIVE_SOURCE_COMPILER="$PWD/rust/target/release/guard-command-source"
```

Use `uv run --no-sync hol-guard` in place of `hol-guard` in the Builder examples
when working in this checkout. The environment override is only accepted when
there is no packaged compiler manifest; add `.exe` to its value on Windows.
A native wheel supplies its own platform compiler and manifest. The installed
builder verifies package, source, binary, and embedded-program identities and
does not discover Cargo or fall back to Python matcher semantics.

## Bind a hosted action

A command source or MCP server contribution stays local-only unless a sibling
`guard.cloud-action-binding-contribution.v1` document names hosted actions it
covers. Most contributions need none. [Bind a hosted action](HOSTED-ACTIONS.md)
explains when to add a binding, how to validate and compile it offline, what
reviewers check and what a merged binding changes today.

## Run portable fixtures

Portable fixtures contain command text and synthetic control layers. They use
the same native pre-tool evaluation path as Guard, but never execute a target
command, persist policy, create an authenticated receipt, or grant authority.
Include cases that distinguish inactive and enabled extensions, disabled
permissions, safe variants, unrelated commands, unknown commands, and
compound commands when those boundaries matter.

The standalone runner expects the fixture's `build` member. Attach the build
envelope to the checked-in behavior cases and run the Rust binary:

```sh
jq --slurpfile build source-build.json \
  '. + {build:$build[0]}' \
  rust/crates/guard-command/tests/fixtures/command-source-behavior.v1.json \
  > source-fixtures.json
rust/target/release/guard-command-source test < source-fixtures.json
```

The result reports `target_commands_executed: 0` and identifies itself as an
offline simulation. Exit status 1 means an expectation failed; exit status 2
means the fixture, source, or synthetic controls were invalid. Fixture JSON is
portable across supported build hosts. The shell snippets only assemble a
temporary envelope; they are not part of the fixture contract.

The focused Rust integration test exercises the checked-in source and fixture:

```sh
cargo +1.89.0 test --locked --manifest-path rust/Cargo.toml -p guard-command --test native_command_source_cli
```

## Generate a review kit from exported metadata

Use this path when a contributor has a trusted, offline export and needs a
reviewable discovery snapshot. It is an input adapter, not a second authoring
format. Exporting may execute the upstream project's own tooling before the
builder sees the file; the builder treats the supplied bytes as data and never
substitutes a live import, package install, server connection, or `--help`
execution.

The checked-in examples describe synthetic tools:

```sh
hol-guard extensions generate \
  --from cli \
  --input docs/guard/extension-builder/examples/cli-surface.json \
  --slug samplectl \
  --executable samplectl \
  --name 'Sample CLI' \
  --publisher community.example \
  --publisher-name 'Example Maintainer' \
  --homepage https://example.test/samplectl \
  --upstream-version 1.0.0 \
  --output samplectl-kit

hol-guard extensions validate samplectl-kit
```

Optional `--license` (an SPDX expression such as `MIT` or
`(MIT OR CC0-1.0)`, at most 64 characters) and `--description`
(one line, at most 512 characters) record the upstream license and a specific
summary in the discovery snapshot. CLI kits render them into the command
source; without them the source keeps `license: null` and the generic
description. They are part of the snapshot binding, so adding them to an
existing kit means a new discovery and a re-bound review.

The output directory must not exist and its parent must already exist. A CLI
kit contains `discovery.json`, `review.json`, `report.json`, a README, a file
manifest, `artifacts/contributions/command-sources/...json`,
`artifacts/tests/fixtures/command-source-...json`, and a generated descriptor.
MCP kits contain the MCP contribution and generated cases; they do not contain
a command source. Neither kind contains a runtime detector.

## Generate an MCP kit

MCP profiles retain their canonical JSON contract under
`contributions/mcp-servers/`; they describe server identity and tool policy,
not shell-command matcher trees. Generate a kit from the synthetic exported
tool inventory with explicit package-launcher identity:

```sh
hol-guard extensions generate \
  --from mcp \
  --input docs/guard/extension-builder/examples/mcp-tools.json \
  --slug sample-mcp \
  --launcher npx \
  --package @example/sample-mcp \
  --name 'Sample MCP server' \
  --publisher community.example \
  --publisher-name 'Example Maintainer' \
  --homepage https://example.test/sample-mcp \
  --upstream-version 1.0.0 \
  --output sample-mcp-kit

hol-guard extensions validate sample-mcp-kit
```

The package is an identity in the generated profile; this command does not run
`npx` or contact a server. Review annotations such as `readOnlyHint` as
untrusted claims. For stdio and remote HTTPS profiles, see the
[MCP server contribution guide](../mcp-server-contributions.md).

The input may be a complete `tools/list` result or a JSON-RPC 2.0 response
containing that result. If the result has `nextCursor`, export every page in
an object whose only field is `pages`. Each page has `requestCursor` and
`response`: the first request cursor is `null`, subsequent cursors exactly
match the previous response's `nextCursor`, and the final response has no
`nextCursor`. Missing, repeated, or out-of-order pages are rejected. Tool
schemas are validated locally; external schema references are rejected.

## Draft a browser driver profile

A browser automation MCP server needs a browser driver profile under
`contributions/browser-drivers/` as well as its MCP profile. The profile maps
each tool to one of Guard's closed browser verbs. Draft one from the server's
`tools/list` result:

```sh
hol-guard extensions generate --browser \
  --from mcp \
  --input example-pilot-tools.json \
  --slug example-pilot \
  --server example-pilot \
  --name 'Example Pilot' \
  --publisher-name 'Example Maintainer' \
  --output browser.example-pilot.json

hol-guard extensions validate --browser browser.example-pilot.json \
  --gate-rows browser.example-pilot.gate-rows.json
```

To start from a running driver instead of a file, use `--from-tools` with the
command that starts the server, in quotes and without pipes or redirects:

```sh
hol-guard extensions generate --browser \
  --from-tools 'npx -y example-pilot-mcp@1.2.3' \
  --slug example-pilot \
  --server example-pilot \
  --name 'Example Pilot' \
  --publisher-name 'Example Maintainer' \
  --output browser.example-pilot.json
```

Guard starts the server, reads its tool list and stops it again. It calls no
tool, and it does not pass your shell's credentials to the server. It then shows
each tool with the verb it proposes. Press Enter to accept a verb, or type
another one. The profile is written after you confirm the last tool. Pin the
server's version, because the command runs that package on your computer.

The input file may be a `tools/list` result, a JSON-RPC response that contains one,
or a bare array of tools. The native runtime proposes a verb from each tool
name and reads argument pointers (`url`, `element`, `text`, `script`, `file`)
from known input schema property names. The draft is strict:

- A tool whose name says nothing about what it does gets the `Other` verb, which
  Guard reviews as privileged. The summary lists these tools.
- `profileMode.default` is `unknown`. Set it, and add `profileMode.flags`, only
  when you know how the driver launches its browser.
- `publisher.verified` is `false`. Only maintainers mark a publisher verified.
- Tool names that are not lowercase slugs are skipped with a note.

The command also writes draft benign gate rows next to the profile
(`<stem>.gate-rows.json`, or `--gate-output`). Every tool gets a protect row,
whose id starts `neg-`, and its benign pair, an `allow` row for the same server
and tool:

- A routine tool (`Navigate`, `Read`, `Screenshot`, `Scroll`, `Click`, `Type`,
  `Key`, `Select`) is paused with no grant and allowed under a `site-grant`.
- Any other tool stays paused under a `site-grant`, and its benign pair is an
  exact saved approval (`saved-exact`).

The arguments are synthetic placeholders. Replace them with a realistic call on
a synthetic page before the rows go into
`tests/fixtures/benign_false_positive_gate.json`.

`validate --browser` compiles the file with the same rules Guard applies to a
contributed profile at runtime and reports the verb counts, the `Other` tools
and any shipped first-party profile that already matches the same server.
It also needs `--gate-rows`: a row array or the whole gate fixture. Validation
fails when a tool of the profile has no row, when a row names a tool the profile
does not map, or when a protect row has no benign pair. A
shipped profile wins over a contributed one for the same identity. A profile
cannot claim generic names such as `browser`, `chrome` or `playwright`.

## Review and recompile

Read `report.json` and compare each operation with upstream behavior. Copy
`review.json` outside the generated kit and edit that copy. Record a rationale
and an HTTPS evidence reference for each reviewed operation; for a CLI safe
variant, record the exact bounded invocation. Review changes are compiled
into a new kit:

```sh
cp samplectl-kit/review.json samplectl-review.json
```

For the synthetic `samplectl items list` operation, find its `id` in
`discovery.json` and replace the corresponding value under `entries` with this
complete reviewed entry:

```json
{
  "state": "review",
  "reviewed": true,
  "rationale": "Synthetic example: this exact invocation lists local inventory.",
  "evidenceUrl": "https://example.test/samplectl/items/list",
  "riskClasses": ["execution"],
  "saferAlternative": "Inspect the exact target and required permissions before running this operation.",
  "safeArgv": [["items", "list", "--json"]]
}
```

Keep `schemaVersion`, `discoveryDigest`, all operation IDs, and every other
entry intact. The example URL describes the synthetic fixture; a real review
must cite the actual upstream reference. CLI states are `review` or `block`;
safe invocations use `safeArgv` on a reviewed `review` entry, excluding the
executable. MCP states are `inherit`, `allow`, `review`, or `block` and do not use
`safeArgv`. These profile choices still operate within Guard's host policy and
authenticated controls.

After editing `samplectl-review.json`, regenerate from the unchanged discovery
snapshot:

```sh
hol-guard extensions generate \
  --from snapshot \
  --input samplectl-kit/discovery.json \
  --review samplectl-review.json \
  --output samplectl-reviewed

hol-guard extensions validate samplectl-reviewed
hol-guard extensions diff samplectl-kit samplectl-reviewed
```

Changed source bytes, identity, or metadata invalidate the old review binding.
`diff` exits 1 when valid kits differ. A safe literal removes review evidence
only from its own generated rule and from the kit's unclassified fallback rule,
which matches every invocation and therefore carries every reviewed literal
(at most 64 per kit). Each literal gets a fixture case on both rules, so a CLI
review also needs operations plus twice its literals to stay within the native
runner's 256 fixture cases. It cannot suppress another rule, a required
floor, device policy, or executable-identity checks. Unknown CLI invocations
retain review. Unknown and unreviewed MCP tools inherit existing handling.

## Review and integrate

The builder's `apply` operation first prints a relative-file plan, hashes, and
plan digest. It never creates a branch, commit, issue, PR, release, or
activation setting. Inspect the plan and use the expected digest when writing:

```sh
hol-guard extensions apply samplectl-reviewed --repo /path/to/hol-guard
hol-guard extensions apply samplectl-reviewed \
  --repo /path/to/hol-guard \
  --expected-plan PLAN_DIGEST \
  --write
```

Native integration updates the command source, fixture, external trust map,
generated contribution, wheel inclusions, frozen
artifact map, and authoring ownership records as applicable. Existing catalog
IDs, executable ownership, package identities, or unowned outputs are
conflicts. Human edits to owned files are preserved as conflicts and require
reconciliation. Repeated identical apply is idempotent; ordinary write errors
roll back files created by that operation, but the set is not a crash-atomic
multi-file transaction.

After applying a kit, run the native source checks and the generated cases in
the destination checkout. Do not execute destructive target commands merely to
satisfy a test:

```sh
uv run --no-sync python scripts/build_native_command_program.py
uv run --no-sync python scripts/build_native_command_program.py --check
cargo +1.89.0 test --locked --manifest-path rust/Cargo.toml -p guard-command --test native_command_source_cli
uv run --no-sync python scripts/release/stage_guard_cloud_review_artifacts.py
uv run --no-sync python scripts/export_extension_directory.py
uv run --no-sync python scripts/render_command_extension_directory.py
```

The kit's addition fixture must use the complete source build after its
extension becomes part of the packaged baseline. Follow
[Validate an integrated command fixture](VALIDATION.md#validate-an-integrated-command-fixture)
to assemble that temporary envelope and run it with a freshly rebuilt compiler.
The [validation reference](VALIDATION.md) also covers native runtime tests,
source-bound decision evidence, and the installed-wheel matrix.

## Legacy Python detector proposals

Historical Python detectors are not runtime or extension-authoring inputs.
The one-time Python backlog and baseline conversion tools have been retired
after the native JSON-source migration. To salvage an old proposal, inspect
its reviewed behavior without importing or executing untrusted Python.
Manually author a `guard.command-extension-source.v1` document and a portable
native fixture, then use the Rust `guard-command-source` compiler and the
normal Extension Builder review/handoff process above. An unsupported
matcher must become a reviewed Rust operation, never a Python fallback.


## Add a Rust operation only for a real semantic gap

Most contributions should compose existing native operations. A new Rust
operation is appropriate only when a concrete behavior cannot be expressed by
the admitted matcher graph. The change must include the source contract,
lowering, existing node validation, native evaluation, implementation identity,
candidate-hint ownership when applicable, and independent parity/fixture cases.
An operation is not justified for detector parity alone, contributor-selected
callbacks, or an index/optimization hint. Until its compiler support and
fixtures are reviewed, keep the contribution at the existing review floor.

## Source adapters and limits

| `--from` | Input | Result |
| --- | --- | --- |
| `cli` | `guard.cli-surface.v1` JSON | Nested paths, flags, and single-value options converted into a reviewed source proposal |
| `help` | UTF-8 help text | Partial conventional command inventory; uncertain forms retain review |
| `click` | `Context.to_info_dict()` export | Static nested command metadata |
| `oclif` | `oclif.manifest.json` | Commands, aliases, flags, and explicit topic separation |
| `mcp` | Complete exported `tools/list` response(s) | Tool names, schema fingerprints, and untrusted hints |
| `snapshot` | Existing `discovery.json` | Exact replay with an optional bound review |

Click options with unsupported arity and greedy multi-value oclif options are
rejected rather than guessed. A paginated MCP export must include every cursor
page. Schemas are validated and fingerprinted locally; external references and
`tools/call` are rejected.

Identical source bytes, metadata, review, and compiler version produce
identical kit bytes without timestamps, local paths, usernames, or random IDs.
Source hashes are integrity bindings, not publisher signatures. Raw exported
descriptions and review input are publishable author input; inspect them for
secrets before submission.

The bounded contracts reject excessive input rather than truncating it. The
current limits include 8 MiB source/compiler input (the pack lifecycle
subcommand is read by the runtime's own stdin reader instead, at 6 MiB),
4 MiB compiled program, 32 matcher depth, 16,384 matcher nodes, 512
extensions, 1,024 rules, 64 safe variants per rule, and the adapter limits in
`contracts/extensions/`.

## Exit statuses

| Status | Meaning |
| --- | --- |
| 0 | Successful operation or equal diff |
| 1 | Valid kits differ or a portable fixture expectation failed |
| 2 | Invalid input, unsupported contract, compiler error, or filesystem error |
| 3 | Output, ownership, layout, plan, or write conflict |
| 130 | Interrupted operation |

Use `--json` on an Extension Builder subcommand for deterministic structured
results. See the [CLI contribution guide](../extension-contributions.md) for
trust and activation rules.
