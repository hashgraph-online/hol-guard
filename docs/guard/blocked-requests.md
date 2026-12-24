# Blocked requests

Guard defaults to **Find a safe alternative** for every harness. An action that
needs review is denied without opening a native permission questionnaire, a
browser approval page, or an MCP approval prompt. The agent receives the reason
and guidance to use a permitted alternative. It must preserve the protection,
avoid equivalent retries, and explain the limitation if it cannot finish safely.

The denial is still recorded. The inbox keeps the pending review, and that same
write is what analytics and cloud review use for later policy. Recording does
not open a prompt and does not tell the agent to ask for approval. If the inbox
write fails, the action stays blocked.

In **Settings → Approval gate → When Guard blocks a request**, select **Ask me
for approval** to restore approval prompts. The existing ask-surface setting
then selects where prompts appear. Hard blocks and sandbox requirements remain
enforced in either mode. Previously authorized, valid approvals still follow
the existing scope, expiry, and replay checks. Watch mode keeps recording without
stopping actions, whether it is set for every app or for one app. Tool output
that Guard's scanner matches as credential-shaped, that comes from a sensitive
path, or that it could not scan in full stays hidden from the agent in Watch
too; the action has already run, so hiding the text stops nothing.

The device setting is `blocked_request_mode = "safe-alternative"` (default) or
`blocked_request_mode = "ask"` in the local Guard configuration. Workspace
configuration cannot opt the user into prompts. Existing installations with no
explicit value receive the new default.

## When a local helper loses its launcher

A helper that finishes with a valid result, or a launch that is refused before
it starts, does not create a new containment failure. If its launcher
disappears after a possible POSIX child start, however, a process-group number
does not prove ownership of the child or all its descendants. Guard keeps later
helper launches refused in that client rather than signalling a possibly
unrelated process or treating a missing group as proof of cleanup. The user
must verify that the abandoned helper and its descendants have stopped before
restarting the affected POSIX client. Normal Guard repair alone may not clear
the latch in a client that is already running.
A Windows child confirmed in its launcher's non-breakaway, kill-on-close Job
Object retains its existing recovery behavior.

## What runs contained

A command Guard cannot prove safe on its own can still run inside the
protected workspace sandbox. The contained-run reason and the note a failed
contained run prints say so, so an agent can plan around it:

- Guard runs a command it proves safe directly, outside the sandbox.
- A contained command and every program it starts, including children of an
  interpreter such as `node`, `python` or a shell script, can write only the
  workspace, `$TMPDIR` and a private scratch `$HOME` that is not your real home
  directory. They have no network, no access to your home directory, no
  pseudo-terminal and no Docker socket.
- When a contained command fails on one of those limits, the note names the
  limit that was hit (a write, a program start, the network, a read, a PTY or
  the Docker socket). The limits stay denied; use a non-interactive form of
  the command, or keep what it needs inside the workspace.

## When a contained run fails before it starts

A contained run can also fail before the command itself starts: Guard could
not authorize the remaining command, could not read its request, or refused a
setting the run inherited. No unapproved command runs outside the sandbox,
though an approved host step such as `git worktree add` may already have
finished. Guard does three things so the failure is never silent:

- the agent receives the reason code and the failure's own recovery note
  (retry the action, or only its remaining part when a host step already
  ran), and is told to run `hol-guard doctor` if it fails the same way again;
- the activity log gets a failed `PostToolUseFailure` row for the call, tagged
  with the harness, when the sandbox could read the call it was running (a
  failure before that, such as a missing workspace, records only the event
  below);
- the local event log gets a `contained_run_failed` event naming the harness,
  the execution profile (`kind`), the reason code and the exit status.

When the Guard runtime is not running, nothing can be recorded and the agent's
note says so. Failures that happen before Guard can tell which Guard home the
run belongs to (a malformed launcher invocation) are not recorded either.

Every contained run also leaves one `contained_run_finished` event: harness,
kind, exit status, an exit class (`success`, `failure`, `not_runnable` for 126
and 127, `signal` for 129 to 192) and the run's duration in milliseconds. Guard
saves a started copy of the record before the sandbox launches and replaces it
when the run exits. A run whose command started and then failed in Guard's own
handling (a refused publish step, say) is recorded as finished with the exit
status that failure returned. A run that never exits, because the resident or
the machine stopped under it, is recorded with the class `unfinished` and a null
exit status once 35 minutes have passed and the process that launched it is
gone, or after one day in any case, so a long run is not cut short and no run
can vanish without a record.

On macOS each sandbox denial is tagged with the run's id, and Guard counts the
tagged denials the system log reports for that run. The event carries
`denial_capture` (`macos_sandbox_log`, or `unavailable` when the log listener
was not running for the whole run, when the run's sandbox profile carries no
denial tag, as a read-only run's does not, and on Linux today), `denial_count`, and,
when captured, counts by operation class (such as `file-read`, `file-write`,
`network`, `process-exec`) and by path class (such as `home`, `temp`,
`system`, `device`, `git-metadata`). Guard waits three seconds after
the exit before recording, so late log entries are counted. The event holds no
command, path or output.

`hol-guard metrics` reports these counts, the duration percentiles and the
box-induced failure rate: runs that exited non-zero with at least one denial,
over the runs whose denials were captured. The Guard runtime's health details
(`/v1/healthz/details`) carry the same seven-day summary under
`contained_runs`: runs by exit class, duration p50 and p95, unfinished runs,
the box-induced failure rate, and the captured denials by operation and path
class.

For false-positive triage, group `contained_run_failed` events by reason code,
kind and harness. A reason code that recurs for one harness on ordinary work is
a defect in how Guard prepares that harness's contained runs, not a protection
working as designed.
