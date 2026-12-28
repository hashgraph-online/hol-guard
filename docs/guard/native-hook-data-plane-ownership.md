# Native hook data-plane ownership v2

Status: executable migration contract for `main`.

The machine-readable source of truth is
`docs/guard/contracts/hook-data-plane-ownership.v2.json`. The
nightly native workflow (`nightly-native.yml`) rejects protected hook/data-plane changes
that do not match a declared ownership node.

## Pinned baselines

- Audit baseline: `c886b1602cb2d4b4f84b0ee10c9f7e7022dddba0`.
- Implementation base: `8f9167ec0103d6492bcd154209cd5acb95bd7294`.
- Target: protected `main`.

The implementation base differs from the audit baseline only by an unrelated
dashboard change. No hook, native-runtime, packaging, or authority file changed
between those commits.

## Current production graph

```text
harness launcher or managed hook
  -> Python bridge: bounded stdin, daemon authentication, HTTP transport
  -> Python daemon ingress: JSON decode, path/query projection, deadline
  -> Python HookWorker: mechanical raw-envelope launch
     -> PreToolUse (complete raw envelope)
        -> Rust edge normalization and resident client/supervisor
        -> Rust bounded action extraction, command parser/floors, classifier, decision
        -> Python harness response rendering
     -> PostToolUse
        -> Rust edge normalization and resident client/supervisor
        -> Rust output traversal, source I/O, hashing, scanning, effective-policy floors, decision
        -> Python harness response rendering
     -> retired off/shadow values: resolve to the product default, select nothing
  -> Python bounded cursor transport for evidence already written by Rust
```

Native approval path (when a hook requires approval):

```text
Rust raw envelope
  -> Rust action/floor reconstruction and SHA-256 request identity
  -> Rust challenge for an external-authority artifact signed outside Python
  -> Rust resident-memory pending/claimed/consumed table
  -> Rust Ed25519 validation and final consume fence
  -> opaque challenge/receipt only to Python presentation
```

## Ownership classification

| Node | Current class | Target |
|---|---|---|
| Harness launchers | Python transport | Minimal launcher and mechanical serialization |
| Harness event/action normalization | Python semantic | Rust raw-envelope normalization |
| HTTP ingress | Python transport | Authentication and byte transport only |
| Hook request projection | Rust semantic for every supported production request | Rust raw-envelope edge |
| CLI hook evaluation | Python semantic | Presentation and orchestration only |
| Python reference oracle | Python semantic | Differential tests only; never production authority |
| Resident client and supervisor | Rust transport/lifecycle with a minimal Python process launcher | Rust native edge and launcher |
| Policy and approval control | Python control | Snapshot publication and approval presentation only; Rust owns approval challenge, validation, replay, and consume |
| Evidence persistence | Rust persistence with Python cursor transport | Rust records receipts, activity, fence windows, captures, notices, and relay evidence. Python only fetches bounded pages, observes counters, and acknowledges cursors. |
| Native command, policy, rules, runtime, scanner | Rust semantic | Complete supported hook authority |
| Native hook core and secure filesystem | Rust I/O | Complete decision-critical I/O |

### Native MCP relay and retired Python bridge

The native relay owns the MCP tool-call session, authority, decisions and
receipts. The earlier Python relay implementations and their six supporting
modules are absent from the installed package; their historical operation
drivers live only in the test checkout. The installed CLI proxy commands
remain as launchers for a verified no-Python-handoff relay. The installer
writes a direct native launcher only for the new no-handoff capability;
otherwise it retains the CLI argv. The preceding stable 3.62.0 wheel already
had the native-only relay. A differing prior runtime is eligible for selection
only through the existing `HOL_GUARD_NATIVE=force` and
`HOL_GUARD_NATIVE_BINARY` override, and only if its verified release manifest,
runtime identity, capabilities, and built-in command-program, catalog and trust
digests agree with the current installed program. A prior stable runtime may
carry a different compiled catalog; it cannot authenticate this installation’s
current command-control publication. The CLI refuses before starting the server
and directs the user to remove the stale override, run repair, and restart with
the current runtime. It does not downgrade the current policy to the previous
catalog. The installed gate exercises real calls with a matching prior program,
or the actual refusal and restored current allow/review/setup path when the
prior program differs. Auto
mode normally selects the current installation's own bundled runtime; it does
not discover a prior wheel as an automatic fallback. The current CLI refuses
to launch an unverified older v1-only relay with the repair instructions.

An already saved direct launch pointing at a different, older Guard
installation is outside the current CLI's launch gate. Updating the Python
package cannot revoke an external historical executable or a retained
older frozen Core. Before restarting a harness with such a saved launch,
rebind the managed install to the current runtime by running
`hol-guard install "<harness>" --home "<existing-user-home>" --guard-home "<existing-guard-home>" --workspace "<existing-workspace>"`
from the current installation, naming the actual existing locations and
completing its normal approval if requested. The explicit locations ensure
this command uses the managed installation transaction rather than the
healthy-hook reconciliation shortcut. A routine repair can refresh managed artifacts it identifies
as stale, but a healthy hook check alone is not proof every saved MCP
launcher was rebound. Confirm the saved command is the newly selected
native runtime or the current CLI. The installed regression exercises that
location-explicit installed CLI transaction on an already active install,
preserving unrelated configuration, and
launches the rebound command for a real allowed call and a held call.
It also tests an older saved direct launch whose historical relay hands off
to the current installed Python CLI: the CLI refuses before the synthetic
server starts. This does not claim that an arbitrary retained older
installation refuses its own historical entrypoints.

### Scoped extension-control reads (temporary exception)

The native store owns extension-control snapshot, head, recovery and
committed reads (`extension_control_snapshot_layers`,
`extension_control_snapshot_head`, `extension_control_recovery_transition`,
`extension_control_transition_committed`). The scoped copies in
`native_extension_control_snapshot.py` and
`native_extension_control_head.py` remain for callers holding a shared
store connection during authority publication or recovery. The publisher
also serializes the already-verified control layers into the supported
relay-view schema; that projection does not read authority a second time.

The retired Python MCP decision driver is no longer a production caller.
The native relay decides under its authenticated admitted snapshot and
mutation lease. Scoped authority/recovery reads must not be removed until
their live callers can compose the same read under a bounded native
transaction.

## NHD-061–070 decision-critical I/O contract

The `decision_critical_io` section of the v2 JSON contract makes this boundary
machine-checkable. In `auto` and `force`, Rust exclusively owns:

- PostToolUse source reads and bounded output extraction;
- sensitive-path, symlink, regular-file, permission, and hard-link
  classification;
- pre/post file identity, replacement detection, hashing, and content
  equivalence;
- archive/decode/package inspection whenever such content is reachable from a
  supported hook; and
- policy-snapshot admission and its fail-closed decision binding.

Python source readers, scanners, and decision cache remain differential-test
fixtures only. Python may inspect the package-bound native
executable to establish transport identity, and the policy publisher may read
configuration on its background thread; neither is a source decision or a
request-time policy read. Unknown, changed, unreadable, oversized, malformed,
or encoding-invalid input is not eligible for an allow result.

## NHD-071–078 evaluator boundary

The resident worker has no production import or lazy construction path for the
Python semantic evaluator, content scanner, or decision cache. Supported
`PreToolUse` and `PostToolUse` requests enter the Rust edge in `auto` and
`force`; native failure is fail-closed. `HOL_GUARD_NATIVE=off` and
`HOL_GUARD_NATIVE=shadow` are retired values: both resolve to the product
default and warn once, so neither disables native authority nor restores the
Python one. `HOL_GUARD_NATIVE_DIAGNOSTIC=1` on a declared non-production
surface adds bounded transport and timeout diagnostics; no flag runs a second
evaluator or compares its verdict with the native one.

`HOL_GUARD_PYTHON_ORACLE` is retired. It is listed under
`dependency_delta.removed_runtime_flags` in
`docs/guard/contracts/python-capability-ownership.v1.json`, whose
`rollback_boundary` records `retained_source: false` and no packaged Python
oracle fallback, and `scripts/ci/python_runtime_retirement.py` reddens CI if a
source file reads it again. There is no in-process semantic oracle boundary
left to select. The AST/call-graph gate
`scripts/ci/python_hook_semantic_callgraph_gate.py` rejects semantic evaluator
imports and calls reachable from production hook entrypoints; the
always-selected ownership workflow runs this gate.

NHD-091–095 adds the complementary
`scripts/ci/python_capability_cleanup_gate.py` and
`docs/guard/contracts/python-capability-ownership.v1.json`. It classifies all
82 scoped Python hook/runtime files as required control plane, named reference
oracle, or dead duplicate. Legacy evaluators load only through the explicit
oracle loader; the superseded Python resident source is retained but excluded
from wheel and sdist output pending separate deletion authorization. The gate
proves clean production imports, source import reachability, named oracle
tests, language-neutral parity fixtures, and package content.

`scripts/ci/rust_io_ownership_gate.py` builds an AST inventory of synchronous
Python filesystem, hash, decode, and archive operations and walks supported
hook entrypoints. The walk starts at the CLI hook command, so harness
resolution and payload loading are inside the gate rather than ahead of it.

The inventory covers the whole Guard package, not just the decision path, so
most of its operations are unclassified by design: they belong to the Python
control plane the native runtime never consults. The report's
`control_plane_remainder` block records that remainder with its
`reachable_count`, which is zero whenever the gate passes -- the gate refuses
to pass while any unclassified operation is reachable from a root. Read the
unclassified category totals through that block; on their own they look like a
classification backlog, and they are not one. An operation only becomes gate
work when a new root makes it reachable, which is also the point at which it
has to be classified. `scripts/ci/rust_io_privacy_gate.py` statically checks route,
metrics, journal, and enrichment serializers and dynamically probes raw source,
command, secret, and private-path payloads. Both gates emit versioned,
aggregate-only JSON evidence.

The Python cleanup gate also audits every dynamic import destination, including
direct `from importlib import import_module` aliases. Only bounded static
provenance is accepted, and the report exposes a boolean check plus aggregate
counts; unbounded destinations fail CI before production reachability is
claimed.

Route and evidence artifacts contain only bounded dimensions, reason codes,
counts, hashes, and booleans. They exclude raw payloads, source, commands,
prompts, content, secrets, tokens, and paths. The `workspace_bound` boolean may
record that a workspace was present without disclosing its name or location.

The Extensions allow hint is advisory presentation, not a decision, and the
resident owns it. The `extension_allow_hint` resident op
(`rust/crates/guard-runtime/src/extension_allow_hint_op.rs`) re-runs the same
command evaluation `command_effect_decide` uses, under the resident's own
admitted control snapshot, with hypothetical enabled permissions, then keeps
only the permissions the allow needs. It offers a hint only when the pause is
the extension review itself (`native_command_review_required`), so a fixed
PreTool floor never gets one. Python only shape-checks the answer; with no
resident there is no hint and no Python recomputation. The gate that decides
whether a paused review is worth asking about at all (not under an authority
failure, held for review, and the extension review itself rather than a fixed
floor) is the resident's `allow_hint_candidate`, and the recorded vectors in
`rust/crates/guard-runtime/testdata/hook_direct_review/` pin it. The settle
proofs and the counterfactual that verifies a hint before it is stored are
Rust-owned. A review the direct hook lane queues itself stores its hints without
a daemon round trip: `rust/crates/guard-runtime/src/hook_direct_review_hint.rs`
repeats the review with extension evidence under the admitted snapshot, inside
one command authority lease, and asks `extension_allow_hint_op` only when that
review matches the one that paused. The resident store decides hints for a
review the daemon queues. The host forwards the hook's remaining time, and
the store reserves time for persisting the review. On a pending approval with
no stored settlement, `rust/crates/guard-runtime/src/daemon_edge_recommend.rs`
recovers the command and launch directory and asks the resident for both
hints in one review. The coverage hint
(`rust/crates/guard-runtime/src/extension_coverage_hint.rs`) rides on every
queued review an extension observed; Python only validates and delivers it.

A review due only to non-recognition of a command that launches a local CLI
this device has not set up is a connector-setup review, and the direct hook lane
queues it as well (`rust/crates/guard-runtime/src/hook_direct_review_connector.rs`).
It asks the `local_cli_hook` resident op for the connector, as
`native_review_setup_connector` does, stores the row under the connector's
`queue_group_id` with the connector-setup hint in place of the extension hints,
shows the agent the `connector_setup_reason` text, and records the connector's
setup context. The resident cannot raise a desktop notice, so it hands the stored
request id and the CLI name to the evidence drain, which raises the notice from
the stored row. Any lookup the resident cannot spell exactly as the daemon would,
and any failed lookup, leaves the review to the daemon. A connector-setup review the
daemon queues asks the same `extension_review_hint` op for its connector-setup
hint, handing it the connector with the paused result, so the risk classes read
from the observed catalog rules are Rust-owned on both lanes. The predecessor connector copy and
configured connection hash builder survive only in `tests/native_connector_oracles.py`.

The recommendation shown with a pending review is that stored hint re-checked
on every read, and the resident owns it too. The
`approval_extension_recommendation` resident op
(`rust/crates/guard-runtime/src/approval_extension_recommendation_op.rs`) answers
null when the hint no longer applies: it was recorded under another catalog, a
named permission is gone or no longer configurable, a global lockdown or a
disabled control blocks it, or a permission the queue-time check relied on has
since been turned off. Otherwise it lists the permissions still to enable, marks
the ones that call for a caution, and reports `authority_unavailable` unless the
control authority is protected. Its second query names which risk classes call
for a caution, which the connector recommendation uses. The op reads the
lease-free admitted catalog and refuses a caller whose registry digest names a
different catalog. The Python module (`approval_extension_recommendation.py`)
only validates the stored hint, builds the wire view of the control layers it
already holds, and shape-checks the answer; with no resident there is no
recommendation and no Python evaluation.

Always allow on a review held only because an allowed script changed moves the
script's allow to the new version. The resident operation
(`rust/crates/guard-runtime/src/local_cli_reallow_op.rs`) reads the stored
connector hint and observation, checks that the grant is an allow for an
earlier identity, preserves the command choices, and advances the local
authority revision in one transaction. The same transaction records the local
continuity removal tombstone, active-item override state, and audit event, so
cloud continuity cannot replace the operator's command choices. Its sibling phase rechecks that
revision and returns only pending approvals carrying the same connector hint.
Python (`local_clis/local_cli_reallow.py`) presents the resident result and
keeps the approval-gate and continuation path around the sibling rows. The
hook side's idea of a changed script (`allowed_earlier_version`,
`rust/crates/guard-runtime/src/connector_setup.rs`) remains the one that names
the card.

What a local Extension control draft may change is the resident's too. Three
`extension_control` queries (`mutation_bounds`, `mutation_validate` and
`mutability_validate`,
`rust/crates/guard-runtime/src/extension_control_mutation_op.rs`) answer the
checks a draft passes before it is previewed or committed: the layer and control
counts one authority holds, the canonical id of every extension target (an alias
resolves to its extension and two controls for one extension are refused), the
catalog the draft and each of its layers is bound to, the targets the catalog
knows, and the controls a local draft may not touch (the managed layer, a
required extension and a permission the catalog fixes; a legacy control already
in place is kept and dropping one is always allowed). The catalog is consulted
before the request-local metadata overlay, by the same rules the Python lookup
used. A refusal describes the draft, so it is an `ok` reply carrying a reason
code and the daemon API maps the code to its HTTP status; only a request the
resident cannot read is an error. Python (`ExtensionControlApiService`) parses
the layers, asks, and builds the mutation from the canonical layers it gets
back; with no resident there is no mutation and no Python validation.

The values the daemon binds around a prepared Extension control commit are the
resident's too, through three more `extension_control` queries (`request_digest`,
`candidate_nonce` and `preview_event_targets`, each answered with a payload of
its own kind). `request_digest` identifies one apply request: the SHA-256 of the
canonical JSON of the six fields that make two requests the same request
(`previous_revision`, `catalog_digest`, `layers`, `actor_id`, `idempotency_key`
and `nonce`, taken as the caller sent them), so the apply must repeat exactly
the request its preview was issued for. Python sends only those six fields, never
an approval password, a TOTP code or a session nonce. `candidate_nonce` binds the
caller's nonce to the identities of the activation records staged for a prepared
candidate, so an approval cannot commit other records than the ones it was shown.
`preview_event_targets` is the audit projection of the semantic preview: each
changed target is named by a digest of its kind and id, never by the id, with
the rules it alone affects, bounded at 512 targets of 1,024 rule ids each. The
digests are byte-identical to the Python ones they replace (the canonical writer
is CPython's `json.dumps(sort_keys=True)`), pinned by vectors in the resident's
tests. A request the resident cannot encode (a non-finite number) or
cannot carry in one ask names no digest and matches no preview; a resident that
cannot answer stops the apply before it commits. Python keeps the cache-lease
and candidate LRU bookkeeping, the target-metadata overlay and its transfer IO,
and the shape checks on what the resident returns.

The public release transport used by update and activation commands is decided
in the resident (`pack-lifecycle` kind `release-transport`, in
`pack_lifecycle/release_transport.rs`). It owns the host allow-list and the
https-only, default-port rule, the 32 MiB byte bound, the redirect budget of one
request and four redirects, what an HTTP refusal means (missing release,
redirect or answer to raise), which response headers may be read, whether the
body matches the length it declared, the retry schedule for transient failures,
and the advisory selector contract with the checks that tie a fetched root back
to it. A URL is held to printable ASCII and its authority is compared whole
against the allow-list, so no URL parser reading the same string can find another
host in it; Python resolves a redirect `Location` and the resident judges the
joined URL. A request the resident cannot judge fails the download, with no
Python fallback. Python keeps opening the connection through the managed egress
transport, reading the bytes, sleeping between attempts and the cache and
container IO that surrounds a download. The dead source-ancestry fetch is
removed; the same descendant rule runs in `transition` and is covered by its
tests.

An installed command pack upgrade is judged against the managed policy its
candidate was prepared against, and the resident decides whether that policy
moved (`migrate_plan`, `extension_control_authority_op/installed_upgrade.rs`).
It re-reads the authenticated head, refuses anything but a protected view,
composes the managed layers from the same snapshot and `sync_state` rows the
authority serves, and compares that revision and those signed-cloud layers with
the evidence the migration carries. Python sends the anchor and the manifest the
head is bound to, and carries the revision and layers the candidate recorded as
evidence; it no longer recomputes the view or compares verdicts. A head the
resident cannot read, or one whose managed policy has moved, refuses the
migration with no Python fallback.

Every resident writer op ensures the extension-control authority schema itself
before it writes (`extension_control_authority_op/schema.rs`): it creates the
missing tables and epoch triggers, moves the marker forward to the pack schema a
reservation's record names, and refuses an unknown or forged marker by name. The
triggers carry the exact text the Python epoch reader digests. Python's runtime
callers only check the marker, without writing. Store initialization still runs
the Python schema function.

The inventory URL redaction now comes from the resident.
`inventory_url_redaction_op` answers a batch of tasks through
`inventory_redaction::redact_url`, `redact_headers` and
`classify_endpoint_host`, the grammar Rust already owned: which query keys and
header names are credential-bearing, how CPython's `urlsplit` treats a
half-bracketed netloc or a port it cannot read, and which hosts count as
loopback or private. Python held a second copy of all of it, which is a second
place an export could be declared safe. It now sends each endpoint string or
header name list and returns the answer the reply carries, one per task and in
order. A reply that is unbound, incomplete or shaped so the caller cannot read
it fails the redaction closed and records the resident as failing; there is no
Python fallback redaction. The retired bodies live on only as
`scripts/ci/inventory_url_reference.py`, the CPython oracle that records the
parity corpus the port is pinned against — asking the runtime for that corpus
would pin it against itself.

The same op now also redacts an exported command string and an exported path.
`redact_command_value` and `redact_known_path` in
`guard_command::inventory_path_redaction` already carried both, pinned by
`inventory_path_parity.json`: the four substitutions that take a command's
URLs, absolute paths, bearer header, `key=value` secrets and `--flag value`
secrets out of an export, and the home-then-workspace-then-file-name labelling
a path gets. A task carries the home, workspace and working directories its
answer depends on, because the resident resolves a relative path against its
own process directory and not the caller's. One consequence worth stating: a
command string is now one task rather than one task per URL inside it, so the
export's prefetch walk no longer pulls URLs out of commands — the pass caches
the whole command instead.

The contributed MCP grammar now settles in the resident. A configured
`direct-command` launcher is reduced to its portable executable basename there,
and a `remote-http` endpoint is normalized, bounded and checked against the
host, port, path and query rules that decide whether a contribution may launch
at all (`cli_runtime_support`, `contributed_mcp_url.rs`,
`contributed_mcp_decision.rs`). Endpoint identity is still the normalized URL
with its query removed, so a URL whose query the resident rejects has no launch
identity. Python asks for one answer per configured string and keeps none of
the character tables, percent-decoding or hostname rules it used to carry; a
value that is not a string is refused before the call rather than repaired.
None of this is an approval or an executable authentication; it selects
which packaged catalog entry a contribution matches.

A verified workspace read happens in the resident from end to end
(`verified-read-execute-v1`, `guard-runtime/src/verified_read_execute.rs`
behind `verified_read_execute_op.rs`). The plan comes from
`guard-command/src/verified_read_plan.rs`, which owns the whole grammar: that
the executable is a bare name inside the verified-read cohort, which operation
each name spells, the head and tail line bound and every spelling of it, the
quiet-flag and range form `sed` is held to, the thousand-line ceiling both
carry, and that a target is a static relative path with no dynamic shell
character in it. The resident then checks that the working directory is a
canonical directory inside a git checkout, refuses secret paths and symlinked
components, opens each component beneath the repository by descriptor without
following a link, reads a regular single-link UTF-8 file under its size bound,
slices the planned lines, rechecks the workspace and repository identity, binds
the proof digest over all of it and composes the silent-verified decision.
Python sends the argv and its working directory and prints the text that comes
back. Every refusal or failure ends the read and the command returns to
ordinary review; there is no Python grammar or reader to fall back on. The
executor needs descriptor-relative opens, so on Windows the op answers
`unsupported` and the read stays under review.

The AIBOM report summaries now come from the resident.
`aibom_report_summaries_op` counts an inventory report's layers, its trust
coverage and its drift through `aibom_reporting::summarize_aibom_layers`, the
grammar Rust already owned: which item kind lands in which layer, when a
source link counts and when a source of truth counts in its place, which kinds
are eligible for trust coverage and what makes a score low, and which drift
states a report totals. Python sent a second copy of all of it. It now sends
the projection the grammar reads — each item's kind, risk level, drift state
and the three metadata keys, plus the number of findings and sources and the
snapshot drift states — and returns the three summaries the reply carries. A
report whose rows exceed the request budget, or a resident that cannot answer,
fails the summary closed; there is no Python recount.

A hook's retry lineage is captured in the resident
(`retry-lineage-capture-v1`, in `retry_lineage_capture_op.rs`). Python held the
capture half of that grammar: which payload aliases name a provider session,
thread, tool call, turn, invocation, request, workspace and device; when two
aliases disagree; what counts as a clean identifier; and how the workspace,
device, action envelope and record are digested. The validating half already
lived in `guard_store_lineage`, so both halves now share one identifier rule
and one record digest. Python sends the payload's top-level strings (any other
value as `false`, which the grammar refuses exactly as it would the original),
the runtime workspace and the action envelope, and attaches the record the
reply carries. The lineage only correlates retries and never authorizes an
action, so a resident that cannot answer leaves the hook without lineage
rather than falling back to a Python capture.

An inventory snapshot's content identity is computed in the resident
(`inventory-snapshot-digest-v1`, in `inventory_snapshot_digest_op.rs`, over
`inventory_fingerprints::inventory_snapshot_content_hash`). That identity is
what decides whether an inventory changed, and reaching it is a grammar rather
than a hash: observation stamps such as `observedAt` and `scanDurationMs` are
dropped, nested lists are ordered, items, findings and sources are each sorted
by their own key, and the result is serialized exactly one way before it is
digested. Python sends only the fields the grammar reads, with an absent
description travelling as an explicit null so it stays distinct from an empty
one. The snapshot travels whole: a digest over part of an inventory is not a
digest of it, so one too large for the request bound fails rather than being
hashed in Python. A resident that cannot answer leaves the snapshot without an
identity. The per-item content hashes that feed it are still assembled in
Python; only the snapshot's own identity moved.

Reading a stored or replayed package evaluation back into the view a harness
shows is decided in the resident (`package-evaluation-view-v1`, in
`package_evaluation_view_op.rs`, over the grammar in
`supply_chain_package_eval/result_models.rs` and `package_copy.rs`). It owns
every default a written row omits, which policy actions are recognised and what
an unrecognised one costs, how the user copy reads once the local route has no
cloud inbox to send anyone to, which evidence and archive hashes survive, and
the ecosystem support a package row carries. Python sends the payload exactly as
it holds it together with the four identity fields the stored row does not
carry, and reads the answer; absent identity travels as an explicit null,
because the reply is bound by the canonical digest of the request and a key one
side omits would unbind it. Every outcome other than a well-formed,
request-bound `ok` reply raises, and both callers already fail closed on that,
so no view is composed in Python beside the one the resident decided.

Shell execution-context modeling is the resident's
(`guard-command/src/shell_execution_context_support.rs`): which segment runs a
`cd`, `pushd` or `popd`, what its operand is once assignments, wrappers and
redirects are set aside, when an operand is too dynamic to model, and which
`shell_cwd_*` reason code explains a directory it will not follow. Python kept a
second copy of that grammar after the port and no longer calls it; the copy is
removed and the retirement ledger names its symbols so they cannot return. What
stays on this side is the vocabulary the answer is read with and the filesystem
identity this process captures for it, which needs the descriptors it holds.

The skill-doc path grammar and the `fd` exec-argument reading now answer from
the resident over `cli_runtime_support`
(`guard-command/src/false_positive_rules.rs`): whether a `skill://` name or a
`~`-rooted path lands inside a known skill-doc root without a symlink escaping
it, and whether an `fd` argument asks for `--exec` either outright or buried
in a short-flag cluster that no option-value flag swallows first. Python keeps the
frozensets other modules import for their own vocabulary, but the two decisions
are gone from this side and the retirement ledger names the locals they used so
a second reading cannot grow back. The home directory is resolved here and sent
as text, so the answer never depends on the resident's own environment.

Classifying one inventory artifact is the resident's too
(`inventory-item-classification-v1`, in `inventory_item_classification_op.rs`
over `guard-command/src/inventory_item_metadata.rs`). One call carries the whole
artifact set and answers, per entry, the item kind its type maps onto, the
content hash it settles on, the capability set and risk level its metadata
earns, and the edits that bind a skill's document evidence or drop a directory
hash nothing proved. The answer is edits — the keys to remove and the pairs to
write — rather than a rebuilt map, so the caller keeps its own insertion order
and an exported snapshot does not churn. The kind rides back from
`inventory-source-evidence-v3`, the first question asked about an artifact,
because the caller needs it to enrich metadata before it can ask anything else.
That answer also names the instruction role an overlay's configured path stands
for, read from the same grammar in `aibom_paths.rs` that the discovery walk
applies, so the role a snapshot records cannot drift from the role discovery
assigned. The version marks what the answer carries, not the wire schema: a v3
resident reads the role, a v2 one derives the kind but leaves the role out, and
a v1 one refuses an entry that does not spell its own kind. The client asks for
v3 and treats anything older as unavailable rather than accepting a thinner
answer. The runtime keeps advertising v2 and v1 as well, because a client built
before either change still speaks this schema. Python computed all of this; the copies are gone, the ownership
contract names the symbols so they cannot return, and
`scripts/ci/inventory_item_metadata_reference.py` keeps the retired CPython only
to regenerate the parity corpus the port is pinned to.

Choosing what an inventory pass is allowed to open is the resident's as well
(`inventory-scan-targets-v1`, in `inventory_scan_targets_op.rs`). One call per
pass carries the detected artifacts along with the harness, the working
directory, the home directory and the workspace, and answers with the MCP
configurations worth scanning, the root each one is scanned under, the label a
finding reports it as, and the skill collections to walk. Resolving a relative
configuration path against the request's working directory, deciding which
directory a server's declared roots make the scan root, collapsing a tree of
skill directories to the collection that contains them, and ordering the answer
are all settled there. A `skill_root` a detection recorded is used only when
it stays inside the home or the workspace it was named against, because that
value comes from metadata the workspace's own files can write and an absolute
or `..`-rooted one would aim the skill scanner at any directory on the host;
a root that leaves its base is dropped and the skill's own path decides the
collection. An MCP configuration is not confined that way: the op opens the
one a detection recorded wherever it sits, and bounds the reach instead by
scanning it only under its own directory unless it is inside the workspace.
Nothing expands `~`, which the Python this replaced did not do either. Python
no longer picks targets at all: when the resident cannot answer,
the pass reports each enabled scanner as unavailable rather than reporting a
clean scan of configurations nothing opened.

A Codex hook's canonical identity is the resident's too
(`codex-hook-identity-v1`, in `codex_hook_identity_op.rs`). The digest decides
whether an approval the user already gave still covers the hook in front of us,
so a second implementation would be a second answer to that question. One call
carries a batch of entries and answers each with a handler identity, a group
identity, the conflict keys a group's handler slots must not collapse onto, or
the argv a command reduces to when its shell tokenization is provably
uncomplicated. The canonical form is CPython's: mappings sorted by key, floats
that happen to be whole written as integers, and the payload hashed as
`json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
writes it. A hook definition is read from TOML and JSON, so it holds scalars a
JSON request cannot name - datetimes, dates, times, non-finite floats and
integers wider than the resident's number type. Each travels as a token drawn
from a per-request random prefix that is verified to match no string in the
payload, with its meaning in a separate map, so a config file cannot spell a
token itself and nothing it contains can pass as a substituted scalar.
No Python copy of the identity rules remains.

Whether the authenticated Codex hook manifest still describes the live
installation is decided in the native runtime. The `verify_manifest` Codex
harness op (and `live_hook_state`, which reads the files itself) authenticates
the manifest under the hook key the runtime owns, builds the canonical
spellings, and decides the integrity state through
`codex_hook_manifest_verify_op.rs`. Python sends only the installation it
expects (`CodexHookManifestSpec.payload()`), the live hook groups it parsed and
its package roots; it never holds key bytes. A repair or inverse plan sends the
captured manifest text, and the runtime authenticates it. The baseline
(`publication_baseline`) is loaded and its untrusted refusal shaped there too.

A Codex hook source's inventory is walked there as well
(`codex-hook-identity-v2`, the `inventory` entry). Python sent one handler and
one argv question per hook and assembled the records itself; it now sends the
source's events in the order the file wrote them, with its manifest, legacy and
self-install bindings, and the resident answers with every record, its
ownership and identity, and every shape issue, from the same walk native hook
detection runs. No Python walk remains. A resident without the feature, or an answer that is
not an inventory, leaves the source with one identity issue and no records, so
install stops before it activates.

What a local CLI's `--help` means is read in the resident
(`local-cli-help-parse-v1`, in `local_cli_help.rs`). Python ran the prose
grammar: which line opens a command section and which closes it, when an
indented line is a command row rather than a wrapped description, which tokens
are commands and which are option spellings, and how a row's description is
recovered from the columns after it. That grammar decides which commands an
operator is offered a grant over, so a second copy of it would be a second
answer to the same question. Discovery as a whole is the native
`local-cli-discover` command (`local-cli-discover-v1`, in
`local_cli_discover.rs`): it reads a script's source first, runs `--help` only
as far as that source allows (`local_cli_help_probe.rs`, in a private folder
with a fixed `PATH` and its own process group), parses what each run prints and
merges the nested commands. Python matches the command to the CLI the operator
approved, sends the verified `--help` argv, and stores the commands it gets
back; setting the discovery job's cancel stops the command and every run it
started.

The options a CLI takes are read there too (`local-cli-help-variations-v1`, in
`local_cli_help_options.rs`): the option rows and usage line of a help that
names no subcommands, and, for a script whose `--help` names nothing, the
script's own source. A source is read only from its comments and heredoc text,
plus the `case` arms, parser calls and `getopts` strings that compare its own
arguments, so an option the script passes to another program never becomes
one of its own. The discover command reads the verified script file, bounded, and
never runs anything to get it. The grant answer
(`local_cli_grant_op.rs`) then decides a call by the options it passes: a
blocked option blocks the call, and a call with options and no subcommand is
allowed only when every option it passes is allowed.

A resident that advertises `local-cli-help-source-first-v1` reads an
interpreter script's source before Guard runs it at all
(`local_cli_help_script*.rs`). For `.js`, `.mjs`, `.ts`, `.py`, `.rb` and
shell scripts it names the subcommands the code compares its first argument
against (`switch`, `match`, `case`/`when`, `if` comparisons and membership
tests, followed through destructuring, slices, `shift` and the parameter of a
function given the arguments), the options it checks for, the commands a
parser library declares (Commander, yargs, argparse, Click, Typer), the
`./`-relative modules it imports, and whether anything in it handles `--help`:
`none`, `script` (the code checks for the flag itself) or `framework` (a parser
library that answers `--help` for each subcommand). The
`local_cli_script_source` kind (`local_cli_script_source.rs`) only finds and
reads the files: the verified script, and at most four imported modules that resolve, through symlinks, to script files
inside the script's own folder. On the answer it runs nothing for `none`, only
the top-level `--help` for `script`, and nested `<command> --help` probes only
for `framework`. A parser in the entry script answers only for the commands
the script does not compare by hand, so a script that dispatches its own
subcommands is `script` even when it also builds a parser. An imported module
can raise `none` to `script`, never to `framework`, and a module the resident
cannot read fails the whole discovery. Each module is opened without following
a final symlink and read only when the open file is the one its path resolves
to inside the script's folder. A script in a language the resident does not
read (Perl, PHP, Lua) has `none`, so it is never run. A resident that cannot read the source leaves the CLI with no
commands and runs nothing, and so does a runtime whose status cannot be read:
a busy or missing resident is never taken for an older one. Only a resident
whose capabilities list lacks the feature, or a compiled program that is not
a script, takes the help-first path above.

A pasted command is tried as a stdio MCP server before help discovery, and
that launch passes the script its real arguments. A resident that advertises
`local-cli-help-mcp-evidence-v1` adds `mcp_server` to the same source read:
true when a code line, outside a trailing comment, imports the server side of
an MCP library (`@modelcontextprotocol/sdk/server/*`,
`@modelcontextprotocol/server`, `fastmcp` or `mcp-framework` from JavaScript,
`mcp.server`, `fastmcp` or `FastMCP`/`Server` from `mcp` in Python, `mcp` or
`fast_mcp` from Ruby) or dispatches on `tools/list` (a comparison, `case` or
`when` label, or handler-table key). A client that imports the SDK or sends
`tools/list` does not count. The same read adds `entry_point`: the module the
script imports when every code line belongs to the console-script wrapper pip,
uv or Poetry writes for an installed package (one `from module import function`,
`sys.exit` of that function, and the `__main__` guard and `sys.argv[0]` fix-ups
around them, its module a dotted name of at most 200 characters), else null.
Python imports report `from .server import` and `from . import server` as
`./server.py`, beside the script.
Python (`local_mcp_source_evidence.py`) takes the
script from the launch identity, so `bash ship.sh` reads `ship.sh`, not the
shell, and asks the `mcp_evidence` op of `local_cli_script_source`, which
says it serves MCP only when the script or one of its followed `./`
modules (a sibling package's `__init__.py` included) has that fact. A selected
server, a stored observation recorded for this same launch, a package MCP
launcher (`npx`, `uvx` and the like), a package bin run through a runner, and
a compiled program keep the launch without a read. An entry-point wrapper whose
import is not a `./` module beside it is launched only when the installed
module it names shows the fact: the same op finds that module in the
`site-packages` of the environment holding the wrapper or its `#!` interpreter,
reads its own file, then follows the imports of its own package (relative or
by package name) up to 24 files, each opened under the package folder. Another
module of the package, such as an optional MCP server beside a CLI's commands,
does not count. A module it cannot find is not launched. A failed identity lookup, a
script whose source or answer cannot be read, a runtime whose status cannot
be read, or a resident that cannot answer the op, is not launched. A resident without the
feature keeps the launch, as before.

Two consequences are worth naming. Discovery fails closed: a resident that
cannot answer leaves the CLI with no commands found, and the grant falls back
to its "other" bucket rather than to a Python parse. And the port keeps a
Python quirk rather than quietly fixing it - a two-word section header such as
`Other things:` reads as a command row (`Other`, described as `things:`) and
leaves the section open, while a one-word `Options:` closes it. Changing that
would move which commands an existing grant covers, so
`a_two_word_header_reads_as_a_row_and_keeps_the_section_open` pins the
behaviour until it is changed deliberately.

## Harness route inventory

The v2 contract maps all harnesses in `HARNESS_CONTRACTS`, including harnesses
that currently expose only preflight detection or a partial hook surface. A
registry entry is not treated as proof that Guard installs both production
events.

Current material gaps include:

- Copilot and Cursor event aliases are normalized by the Rust raw edge.
- The Rust raw edge renders Guard's Claude Code notice on a reviewed
  `UserPromptSubmit` outside Watch; the daemon returns the edge response as is.
- The Claude Code bridge accepts the daemon's exact `harness_not_managed`
  passthrough as a valid answer instead of denying it as malformed.
- Non-command PreToolUse and native `review` remain native decisions; the
  harness bridge renders an unsupported review as a conservative deny.
- OpenCode, Grok, Hermes, OpenClaw, ZCode, Gemini, and Antigravity expose partial
  or detection-only production hook surfaces.
- The native client now owns authentication, framing, runtime-digest-keyed
  discovery, process and peer identity checks, bounded generation retirement,
  restart budget, circuit breaking, supervisor liveness, and shutdown. Unix
  uses owner-private sockets; Windows protects the token and state with an
  owner-and-SYSTEM-only DACL, verifies the exact package process, and mutually
  authenticates loopback frames. The legacy Python resident source is not
  reachable from the ordinary graph and is excluded from built distributions;
  its retained source is a separately recorded deletion candidate.
- Python compiles and publishes authenticated policy snapshots asynchronously;
  the resident validates and applies the installed effective policy from memory
  for each hook request. Workspace and managed-policy overlays are composed
  before publication; no hook request loads Python configuration.
- Rust owns the request-bound approval artifact, external Ed25519 authority,
  resident-memory replay state, and final consume fence. Python may present
  the opaque challenge and forward the external artifact, but it never signs,
  authorizes, or persists approval state.
- Rust owns the reuse of a saved approval on the artifact hook: the resident
  (`artifact_reuse_step`) answers a plan of effects (claim, revalidate,
  settled). The CLI executor that ran this plan, and its package fallback
  floor, are gone: the CLI hook answers through the daemon review path.
- Rust owns the ordered disposition of a paused native PreToolUse review through
  `hook_review_pause`. The typed plan preserves custom blocks, policy-binding
  failure, exact-command blocks, saved decisions, custom responses, reuse and
  deadline peeks, containment receipts, package settlements, and queueing in
  that order. Rust also owns the selected stateful handoff through
  `hook_review_pause_effect`, including the GuardStore transaction, approval
  claim or settle, queue response, and outbox finalization. Python transports
  the bound plan and shapes the request and response, with an unavailable plan
  remaining fail closed.
- The CLI hook answers Claude Code's permission dialog through the daemon
  review path, as the bridge does. No Python caller asks the resident's
  `claude_permission_verdict` or `hook_route` any more.
- The CLI hook reads the daemon's answer through the resident's
  `hook_render` `cli_hook_emit` kind: a bridge-rendered harness gets its wire
  output and exit status. Any other harness asks with `document: true` and
  the caller's `home_dir`, and gets the redacted document it prints (secrets
  masked, home paths shortened, the signed `guard-token=` approval link kept
  byte for byte), its exit status, and the policy action; Python no longer
  redacts or renders that document. When the resident cannot answer, the CLI
  prints the fixed fail-closed bridge payload, or the fixed
  `fail_closed_response` envelope with the harness's outage exit status. When
  the native bridge cannot run, the Python bounded bridge asks the same op with
  `bridge: true`, which renders the daemon's answer for every harness as the
  native bridge prints it, and prints the fixed fail-closed payload when the
  resident cannot answer.

## No-environment production contract

Installed native artifacts must prove all listed environment variables are absent:

- `HOL_GUARD_NATIVE`
- `HOL_GUARD_NATIVE_BINARY`
- `HOL_GUARD_HOOK_FAST_PATH`
- `HOL_GUARD_NATIVE_DIAGNOSTIC`
- `HOL_GUARD_PYTHON_ORACLE`
- `HOL_GUARD_TEST_MODE`

Unset mode selects `auto`; an invalid mode also selects `auto`. Auto mode uses
only the package-bound, manifest-attested runtime and ignores a binary override.
Unset fast-path configuration enables the resident worker. No hook or daemon path
searches `PATH` or downloads a runtime; only the explicit `update`, `install` and
`doctor --repair` commands fetch a missing GitHub-only native wheel. Native unavailability produces a
deterministic fail-safe result.

The stable native-wheel matrix exercises Linux x64, macOS x64, macOS arm64,
Windows x64, and Windows arm64. Desktop Core stages the runtime from an attested native wheel,
binds version and target, refreshes the manifest after signing changes the
binary, and verifies the frozen sidecar.

## Baseline evidence limits

The pre-v2 implementation did not emit a full installed all-harness route-share
artifact. The v2 native-wheel probe now drives every route marked installed in
the ownership contract through normalized, authenticated daemon HTTP ingress
with all listed production variables absent. The isolated worker reports its
bounded decision route over internal IPC; the probe requires resident Rust for
every normalized request and uploads aggregate receipts for every Tier 1 wheel.

This is backend-ingress evidence, not launcher evidence. It deliberately does
not claim to exercise each harness's native envelope, event aliases, installed
launcher, or bridge. The ownership route inventory records those current gaps;
later migration PRs must add launcher-native installed-artifact fixtures before
the program can claim a full installed all-harness corpus.

The receipt intentionally contains only harness identifiers, event names,
enumerated route/reason values, and counts. It does not contain payloads,
commands, output, source content, local paths, secrets, or identities.

The final program must publish aggregate-only receipts for every supported
installed route and prove:

- zero production Python semantic decisions;
- zero automatic Python fallback;
- at least 99 percent resident share in steady state;
- zero fail-safe results on the ordinary successful corpus;
- no sensitive command, output, source, path, secret, or identity data in the
  ownership, route, performance, or fault artifacts.

## NHD-079–085 reconstructed receipt contract

The exact historical wording for NHD-079–085 was not recoverable. The
implementation scope is therefore recorded explicitly in the versioned
`docs/guard/contracts/native-hook-decision-receipt-persistence.v1.md` contract;
that document is reconstructed scope, not verbatim task history.

The Rust edge now emits a bounded, identity-bound
`guard-native-hook-decision-receipt.v1` for every supported native decision.
`HookWorker` hands that redacted value to the bounded background writer only
after the Rust result is available. Queue admission, journaling, SQLite
insertion, retries, restarts, busy/locked/corrupt storage, writer crashes, and
queue saturation cannot alter the returned action or wait on the deadline.
`decision_id` provides deterministic deduplication; aggregate degraded metrics
make evidence loss visible without creating a fallback authority.
### Offline secret-provider manifest authoring

`extensions generate --secret-provider` is an offline contribution-authoring path. Python owns argument
parsing, synthetic manifest construction, create-only file output and terminal rendering because this path
does not make runtime decisions, read credentials, contact a provider or handle secret values. The native
runtime owns conformance validation once a manifest is submitted. A provider cannot gain runtime authority by
changing the generated authoring code or its output metadata.
