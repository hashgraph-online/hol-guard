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
  In a linked worktree this includes the refs, reflogs and worktree entry in the shared Git
  directory, under the same call as the workspace. On macOS its objects are sealed instead (see
  [Git objects on macOS](#git-objects-on-macos)). Earlier content is kept as
  a copy-on-write clone where the filesystem supports it, and as a bounded copy otherwise.
- Repository metadata: refs, reflogs, stashes and the objects they reach, so a deleted branch or a
  cleared stash comes back with its history.
- Ignored files are kept too, unless they are on the rebuildable list (dependency and build
  directories such as `node_modules/`, `target/` and `.yarn/cache/`), which a build can recreate.
  Installation inputs beside them, such as `.yarn/patches/` or Terraform's local state, are kept.

Records are kept for 14 days and within a size budget; the oldest go first.

Copies of files a command left unchanged are dropped when it ends. In a large project that is many
files, so Guard moves them aside (`journal/v1/dropped/` in its home) and a low-priority background
process deletes them. They still take up disk space until it has finished. When less than 2 GiB is
free, the next sandboxed command deletes them before it makes new copies.

### Git objects on macOS

A repository's object store can hold tens of thousands of files and gigabytes of packs, more than
the journal could copy before a command starts. On macOS the sandbox seals it instead: a command may
add objects, as a commit or a fetch does, but cannot remove, rewrite, rename or change the mode of
an existing loose object, pack, pack index, reverse index or bitmap, or remove the directories that
hold them. This applies to the workspace's own `.git` and to a linked worktree's shared one. Since
no object a command started with can be lost, the journal does not copy them, and a deleted branch
still comes back with its history. The seal covers the object files, not the directories around
them: a loose object directory keeps its mode in the journal, and so does any entry in it that is
not a regular file named for a hex object id. The seal names paths, so an object with a second
hard-linked name can be rewritten through that name; the journal keeps such an object like any
other file and restores it. What a run adds under `.git/objects`, including a new object directory
and any non-hex file in it, is the run's own: undo leaves it, as it leaves new objects, and Git
ignores names that are not object ids.

Two consequences:

- `git gc`, `git repack -d` and `git prune` in a sandboxed command cannot delete objects. They warn,
  or fail, and the repository keeps every object. Run them outside the sandbox.
- Remote-tracking refs (`refs/remotes/`) and their reflogs are not kept. A fetch can restore the
  current remote-tracking refs from the remote, but it cannot rebuild the reflog history behind
  them: if a command deletes those entries, undo does not bring them back and the history is lost.
  Local branches, tags, `HEAD`, `packed-refs` and their reflogs are kept as before.

## When Guard holds a command instead

If the journal cannot keep a change within its budget, or cannot be opened or written, the command
does not reach the workspace: on macOS it does not start, and on Linux its changes are not applied.
Guard reports `undo_journal_held` with the limit that was reached. This is the only case where the
sandbox stops a local command to keep your work safe. When the command did not start, run it again:
for the next hour Guard asks you about sandboxed commands in that folder instead of refusing them.
If you allow one, it runs without an undo copy.

## Restoring

`undo list` prints sessions and calls with counts only: how many paths and bytes each call kept,
and when. It never prints a path or a file's contents.

A restore first keeps the current state of every path it will touch, as a new record. It prints the
id of that record, so you can undo the restore itself with `hol-guard undo restore --call <id>`.
Restore never writes outside the root the record was taken in, and never follows a link that
appeared in the workspace since.

### On Windows

The Windows sandbox runs a command against a private copy of the workspace and copies the changes
back once, at the end ([ADR 0031](adr/0031-windows-workspace-write-box.md)). Each command that
changed something is one record, listed as its own session. Two things differ:

- Run the restore in the workspace folder the command changed. Guard restores only in the folder
  you are in, never in a folder the record names, so the dashboard cannot restore on Windows yet.
- Use `--call`. Restoring a single `--path` is not available, and records are not yet removed by age
  or size.

A file that has changed since the command ran is left as it is and counted as skipped.
