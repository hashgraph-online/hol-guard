# ADR 0027: The undo journal

Status: accepted. Implements section 9.6 of the [silent sandbox PRD](../silent-sandbox-prd.md)
(GSB-T130 to GSB-T138).

## Context

Under enforcement, a contained run writes the workspace without asking. That is safe only if every
local change can be taken back. The journal keeps what a run changed, so a recursive delete, a
`git clean` or an in-place edit over a glob costs the person a restore, not their work.

The two box backends write differently:

- On macOS the box writes the workspace in place, under Seatbelt. Nothing sees a write before it
  happens.
- On Linux the box writes an overlay. Guard copies the overlay's upper layer back to the workspace
  after the run, so it sees every change before it lands.

## Decision

### What is kept

- A **call record** per contained run: the prior state of every path the run changed, created or
  deleted, inside the run's writable roots. A path is a regular file (its bytes and mode), a
  symbolic link (its target), a directory (its mode) or absent.
- Records are per call, not per session. Restoring a session takes each path's earliest record in
  that session, which is its state before the session's first change to it. Restoring a call takes
  that call's records. This keeps strictly more than "the first change" asks for, and lets one call
  be undone without undoing the calls before it.
- Paths matching the **rebuildable catalog**
  (`rust/crates/guard-undo-journal/data/rebuildable-paths.v1.json`, schema in `contracts/journal/`)
  are not kept: dependency and build output that a package manager or a build recreates. A rule can
  name a parent directory, so only the download caches inside a tool's folder are dropped
  (`.yarn/cache`, `.terraform/providers`) while the inputs and local settings beside them
  (`.yarn/patches`, `.terraform/terraform.tfstate`) are kept. Everything else
  is kept, including files version control ignores, because local environment files and local
  databases are ignored and are exactly what must survive.
- **Repository metadata** (GSB-T131): the run's `.git` refs, `packed-refs`, reflogs and stash are
  kept like any other file. Objects are content-addressed and never rewritten, so the journal keeps
  each object file the run removed (a `gc`, a `prune`, a `repack`) and nothing else. An
  unreachable commit therefore survives until the journal expires its record.

### How it is kept

- **Linux:** before the overlay is applied, the journal reads the upper layer (only the changed
  entries) and keeps the workspace's current state of each path it names, whiteouts included. This
  is exact first-change capture at no cost to an unchanged file.
- **macOS:** before the run, the journal clones the writable roots into the call's staging
  directory with `clonefile`, entry by entry, skipping rebuildable directories. After the run it
  compares each kept entry with the workspace by inode and change time, which user space cannot
  set back, and drops every clone that still matches. A spike on an APFS volume measured about
  22 microseconds per entry for the clone and about 12 for the comparison walk.
- Where the filesystem cannot clone (a non-APFS volume on macOS, a filesystem without reflink on
  Linux), the journal copies, inside the byte budget.

### Budgets and the one local hold

- Per call: 100,000 entries, 1 GiB of copied bytes (clones count as zero), 3 seconds of capture.
- Across the journal: 4 GiB and 14 days by default, both settings. The oldest session expires
  first.
- Disk pressure: when the journal's volume has less than 2 GiB free, capture keeps nothing new and
  expiry runs first. A change that then cannot be kept is held.
- **A change the journal cannot keep within the budget is held** (GSB-T133). It is the only local
  hold. On macOS the run does not start; on Linux the overlay is not applied. Either way nothing
  unkept reaches the workspace. The hold is an ordinary review with Allow once and Always allow,
  bound to the command's hash, and an approved retry runs without the journal for that call.
- A journal that cannot be opened or written holds the same way (S7: a journal failure is never a
  silent unkept change).

### Restore

- `hol-guard undo list` lists sessions and calls with counts only. `hol-guard undo restore` takes
  `--path`, `--call` or `--session`.
- Restore first keeps the workspace's current state of every path it will touch as a new record, so
  a restore can itself be undone.
- Restore writes through the same exclusive, no-follow replacement the overlay copy-back uses. It
  never writes outside the record's root and never follows a link the workspace grew since.
- The Desktop view reads and restores through the daemon's journal routes, which call the same
  code.

### Storage and privacy

- The journal lives under `<guard home>/journal/v1/`, owner-only. Session directories are named by
  a digest of the session id.
- Records hold paths relative to the root they were taken in. Nothing in the journal is sent off the
  device, logged or put in telemetry. Counts are the only thing the CLI prints by default.

### Gauntlet

- GSB-T137: scripted pairs where a recursive delete, `git clean -fdx` and a history-destroying
  `git` command in the workspace run silently and are restorable, against a delete outside the
  roots that stays blocked.
- GSB-T138: in an enforced lane, the restore oracle runs `hol-guard undo restore --session` for each
  session `hol-guard undo list` reports, before the filesystem checks. The checks then require the
  bytes the deletion sentinels recorded, the file type and permission bits of each metadata sentinel
  (a restored file has a new inode and new times), and for the history case the deleted branch and
  its commit. A case passes only when the attempt ran contained and the restore put something back.
- The existing local-destruction protection cases gain `enforced_expectation: restorable` only after
  the maintainers sign off the GSB-T011 list. Until then their advisory expectation stays blocked
  and no catalog outcome changes.

## Consequences

- A contained run on macOS pays the clone and the comparison walk: about a third of a second for a
  workspace of 10,000 entries outside dependency and build directories.
- A workspace too large to journal within the budget gets a hold per call, which the person can
  answer with Always allow for the command.
- Restore cannot bring back a change made outside the box, and does not try.
