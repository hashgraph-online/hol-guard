# Undo journal

When Guard runs a command in the workspace sandbox, it first keeps the earlier state of everything
the command changes. If a sandboxed `rm -rf`, `git clean` or history-rewriting `git` command removes
something you wanted, you can put it back. The journal is part of the
[silent sandbox program](silent-sandbox-prd.md) (PR 12, GSB-T130 to GSB-T138); the design is in
[ADR 0027](adr/0027-undo-journal.md).

```bash
hol-guard undo list
hol-guard undo restore --path src/report.ts     # one path, as it was before its last change
hol-guard undo restore --call <call id>         # everything one command changed
hol-guard undo restore --session <session>      # everything a session changed
```

Add `--json` for a machine-readable result. `--guard-home` selects a Guard home other than the
default.

The dashboard's Command activity page has the same list and restore under **Undo**. It reads and
restores through the daemon's `/v1/undo` routes, which run the same code as the CLI and answer only
the local dashboard.

## What is kept

- Every file, link and directory a sandboxed command creates, changes or deletes in the workspace.
  In a linked worktree this includes the refs, reflogs, objects and worktree entry in the shared
  Git directory, under the same call as the workspace. Earlier content is kept as
  a copy-on-write clone where the filesystem supports it, and as a bounded copy otherwise.
- Repository metadata: refs, reflogs, stashes and the objects they reach, so a deleted branch or a
  cleared stash comes back with its history.
- Ignored files are kept too, unless they are on the rebuildable list (dependency and build
  directories such as `node_modules/`, `target/` and `.yarn/cache/`), which a build can recreate.
  Installation inputs beside them, such as `.yarn/patches/` or Terraform's local state, are kept.

Records are kept for 14 days and within a size budget; the oldest go first.

## When Guard holds a command instead

If the journal cannot keep a change within its budget, or cannot be opened or written, the command
does not reach the workspace: on macOS it does not start, and on Linux its changes are not applied.
Guard reports `undo_journal_held` with the limit that was reached. This is the only case where the
sandbox stops a local command to keep your work safe.

## Restoring

`undo list` prints sessions and calls with counts only: how many paths and bytes each call kept,
and when. It never prints a path or a file's contents.

A restore first keeps the current state of every path it will touch, as a new record. It prints the
id of that record, so you can undo the restore itself with `hol-guard undo restore --call <id>`.
Restore never writes outside the root the record was taken in, and never follows a link that
appeared in the workspace since.
