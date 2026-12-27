# Claude Code session modes

Guard protects Claude Code through hooks that `hol-guard install claude-code`
writes to the user settings file, `~/.claude/settings.json`. A Claude Code
session is protected only when it loads those user settings. This page lists
each way of starting Claude Code and whether Guard's hooks run in it.

## Modes

| How the session starts | Guard hooks | Status |
| --- | --- | --- |
| Interactive terminal (`claude`) | Loaded from user settings | Protected |
| Headless (`claude -p`), any `--permission-mode` | Loaded from user settings | Protected, live-tested |
| Background (`claude --bg`) | Loaded from user settings | Hooks run; not qualified with Guard |
| `claude --bare` | Skipped | Not protected |
| `--setting-sources` without `user` | Skipped | Not protected |
| Agent SDK with `settingSources` that leaves out `"user"` | Skipped | Not protected |

"Protected" holds only while Claude Code runs Guard's hooks from user settings.
`disableAllHooks: true` in effective settings, or `allowManagedHooksOnly: true` in
managed settings, stops them even though user settings load. See
[Settings that turn Guard's hooks off](claude-code-settings.md#settings-that-turn-guards-hooks-off).

### Headless

The Gauntlet Claude Code lane runs Claude Code with `-p`,
`--permission-mode bypassPermissions` and `--setting-sources user`. A live run
of its secret-write cases on Claude Code 2.1.325 denied each write before it
ran and left no file behind. That lane is not part of core release
qualification, which drives Oh My Pi only, so each release does not re-prove
it.

A Guard review renders as `permissionDecision: "ask"` for Claude Code. In a
headless run nobody can answer that question, so Claude Code refuses the tool
call and lists it under `permission_denials` in the result. Claude Code 2.1.325
was checked in `bypassPermissions`, `acceptEdits` and `default` modes, with the
tool also listed in `--allowedTools`; the tool did not run in any of them. A
review in a headless run therefore stops the action, the same as a block.

### Background

`claude --bg` sessions load the same user settings, and the hooks run. A
review waits at Claude Code's confirmation prompt until someone attaches to the
session with `claude attach` and answers it; the tool does not run while it
waits. No Guard qualification lane drives background sessions yet, so the
harness claims list them as a known blind spot rather than as protected.

### Sessions that skip user settings

`--bare` skips hooks defined in settings and by plugins. `--setting-sources` and
the Agent SDK's `settingSources` option choose which settings files load; when
the list leaves out `user`, Guard's hooks are not loaded. Claude Code gives no
signal that Guard is absent in these sessions. Run them only on work you would
run without Guard, or add `user` to the setting sources.

## What happens after approval

Guard can record an approval after a Claude Code tool call has stopped.
The current continuation offer reports `unsupported` for Claude Code, even
if a session target or a future hook deadline is present. An approval
receipt alone does not show that the tool ran.

For a review with a [bound retry](approval-decision-wait.md), wait for the
decision. After an allow, retry the identical action through Guard in the
original session. Keep the same workspace, tool and arguments. Guard
[checks the binding again](approval-invariant.md). If the original session
is gone, do not transfer a one-time decision to a different session.

### Proposal for automatic continuation

This proposal would cover only an opt-in integration that controls a
persistent, noninteractive Claude Code session. It would leave interactive
and background sessions and ordinary headless runs on their existing paths.

[Claude Code's deferral protocol](https://code.claude.com/docs/en/hooks#defer-a-tool-call-for-later)
requires a single tool call in a noninteractive turn. With multiple calls
Claude Code can ignore a deferral. The integration would need an independent
way to prevent execution before approval and a guarantee of a single call
**before** requesting deferral. If either guarantee is missing, keep the
current review flow.

Before enabling this path, require an end-to-end test with a synthetic tool
that counts invocations. Verify all of the following.

- The client reports `stop_reason` as `tool_deferred`. Its session and workspace
  match the review, and the call ID, tool and arguments in
  `deferred_tool_use` match the pending call. The counter stays at zero
  until approval.
- The integration resumes only that session, without a new prompt. The
  original tool passes through Guard again under the same policy and client
  permissions. Both Allow once and Always allow retain their normal meaning.
- Stop automatic continuation on a block, cancellation, expired wait,
  missing tool, disabled hooks or mismatched binding. Do not start another
  session or issue a replacement call.
- With duplicate notifications, competing workers or a restart during
  delivery, at most one worker can resume the call. An unknown outcome
  stops automatic retries. Verify a single invocation and a matching tool
  result before reporting execution.

## Source of the claims

The harness claims in [harness-claims.md](harness-claims.md) are generated from
the harness protection contract; this page explains the Claude Code blind
spots that contract names.
