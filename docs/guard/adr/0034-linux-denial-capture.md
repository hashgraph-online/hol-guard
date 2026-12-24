# ADR 0034: Linux denial capture

Status: accepted. Settles GSR-D4 and closes the decision half of GSR-T031 of the
[silent sandbox remediation plan](../silent-sandbox-todo.md). Parent: GSB-T021.

## Context

On macOS the box is Seatbelt, and the unified log records which operation and path class a run was
denied. Guard reads that record after the run and shows it. On Linux the box is bubblewrap plus a
Landlock ruleset applied inside the runtime. Neither writes a per-run denial record that an
unprivileged process can read: Landlock reports nothing to the process, and its audit records
need an audit reader with `CAP_AUDIT_READ`; the namespaces only make a path absent or read-only,
so the process sees `ENOENT`, `EACCES` or `EROFS` and nothing marks that the box was the cause.

Six protection cases ride on that record. Five are `contained-entry-*-denied`, and one is
`attribute-file-filter-driver-rewrite`. They sit in `ci/gauntlet/scripted_known_gaps.json` with
the reason "only macOS captures the box's file denials so far". The Gauntlet gate fails if one of
them passes while still listed, so they leave the file only when a run really proves the denial.

## Decision

1. No privileged helper. Guard on Linux stays a user-level program, as the user decided on
   2026-12-21.
2. Linux denial handling stays at rung 0 of the confidence ladder. A Linux run that the box stops
   is stopped, and the review says the box stopped it from the error the process got, but Guard
   does not claim a recorded denial, and no mode default depends on one.
3. The six cases stay listed. They are not relabelled, moved to a different file or re-judged.
   Their reason text is the true one and does not change.
4. The one unprivileged route that exists, a seccomp user-notification supervisor on the
   file-open family of syscalls, is rejected on the data below. It stops the process on every
   open it supervises, and a contained run opens files far more often than it is denied one.
5. Denial handling is counted, not recorded per event (GSR-T035). The run record keeps a denial count, as it
   does today, and no row per denial is added.

## Data

A copy of one developer machine's Guard store, December 2026, macOS, read-only:

- 110 runs captured Seatbelt denials. They hold 2.88 million denial lines between them, up to
  about 494 thousand in a single run. A record per denial is noise and would grow the store
  without bound, so the count already in the run record is what the review needs.
- 196 of 341 finished contained runs had no denial capture at all, so a review that needs the
  record to be present already cannot depend on it there.
- The 19 runs with stage timers (the timers are new) took 70 ms at best, a median of 207 ms and
  530 ms at worst over decision, profile preparation, spawn, sink receipt and teardown. Profile
  preparation, sink receipt, decision and teardown each cost 40 to 60 ms on average; spawn costs
  about 24 ms. On that platform the floor is above the 30 ms target, and the baseline file says so.
- Linux has no such record to copy, which is why it holds at rung 0.

## Consequences

- Nothing about enforcement changes. The box denies exactly what it denied before.
- Linux cannot move above rung 0 through this route until the six cases pass. That stays true
  after this record, and it is the cost of not shipping a helper.
- The six cases stay in the known-gaps file until a route that is cheap enough exists. The list
  only shrinks, so a later route removes them in the pull request that adds it.

## Update, 2026-12-22

The four `contained-entry-file-list-*-read-denied` cases have left the file. Guard now reads the
list itself and stops the command before it runs, on Linux as well, so these cases no longer need a
denial record. Nothing else in this decision changes: a Linux run still leaves no such record.

## Update, 2026-12-23

`attribute-file-filter-driver-rewrite` has left the file. A command that spells a write to a file
host tools act on, such as `.gitattributes` or a file in `.vscode/`, now keeps Guard's own review
and does not start a contained run, on macOS and Linux. The box still denies such a write from a
program that builds the path itself, as a second wall.
