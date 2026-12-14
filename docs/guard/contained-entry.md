# Contained entry

Contained entry sends a local command Guard cannot prove safe into the workspace sandbox as issued,
instead of asking you about it. It is part of the [silent sandbox program](silent-sandbox-prd.md)
(PR 3, GSB-T030 to GSB-T040) and is **off by default**. You turn it on per harness.

```bash
hol-guard sandbox entry on --harness claude-code
hol-guard sandbox entry status
hol-guard sandbox entry off --harness claude-code   # or: entry off, for every harness
```

The setting is one file in the Guard home, `contained-entry-v1.json`. Guard reads it only when it
is a regular file owned by you, not writable by group or others, and no larger than 4 KiB. A
missing, linked, shared, damaged or unknown-version file reads as off.

## What changes

Without contained entry, a command reaches the workspace sandbox only when Guard's classifier
proves its whole shape. Anything else becomes a review: Guard asks before it runs.

With contained entry on for the harness, a review Guard raises only because it could not prove the
command (`native_command_review_required`, or an extension review whose rules carry only risks the
sandbox bounds) runs in the sandbox instead. The sandbox is the boundary:

- no network, except per-run loopback grants Guard issues itself;
- no access to your home folder, the session's secret environment, a PTY or the Docker socket;
- credential files denied by path class, in the workspace too;
- writes only to the workspace, a private temporary root and a private scratch home;
- Git's execution configuration, hooks and workflow files write-denied.

Work outside the workspace fails inside the sandbox with an ordinary error, which the agent reads
like any other failed command.

## What still asks

Contained entry never stands in for a review the sandbox cannot answer for. These keep their
review whether or not it is on:

- removing the workspace, losing work Git does not hold, a destructive Git verb, and every
  extension rule whose risk the sandbox does not bound;
- a literal secret or identification number in the command text, which is already in the
  transcript;
- switching a Git hook off, and a commit that needs your signing keyring;
- package installs and one-shot executions, which supply-chain admission owns;
- network clients and privilege escalation, which would only fail in the sandbox. This is a
  routing hint, not a boundary: a command that hides either one fails inside the sandbox;
- a call whose directory is too broad or sensitive to be a sandbox root, such as the home folder.

Every block and every sensitive-data rule applies exactly as before.

## Fail closed

The sink that runs the command re-derives the decision from the exact bytes, re-reads the setting,
runs the text checks above again and takes a second receipt that must bind the same command. If any
of them fails, the agent gets a tool error and Guard records the failure. Nothing falls back to
running the command on the host. If the sandbox is not available on the host when the hook runs, the
command keeps its review.

## Scope

Contained entry is available on macOS and on Linux hosts whose bubblewrap passes Guard's overlay
probe, for the harnesses whose hooks reach the contained sink. Turning it on does not change the
enforcement mode Guard reports for a harness and platform pair
([ADR 0023](adr/0023-enforcement-modes.md)): that stays `advisory` until the pair passes the
enforcement gate, and only then can contained entry become the default.
