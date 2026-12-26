# Cursor Local Cloud Contract

Cursor support is split by surface so the dashboard does not imply protection the local harness cannot provide. Each surface has its own row in the [harness protection claims](harness-claims.md#cursor), so coverage on one surface never stands in for another. The CLI row claims only the launch check: actions inside a Cursor CLI agent session are not claimed until a live CLI session shows Guard answering them.

## Surfaces

| Surface | What Guard installs | What is intercepted |
| ------- | ------------------- | ----------------- |
| **Editor (IDE)** | MCP proxies in `.cursor/mcp.json` and native hooks in `.cursor/hooks.json` | Agent `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, and `preToolUse` for native file writes, edits, and deletes |
| **CLI** | `guard-cursor-agent` and `guard-cursor` shims on `PATH` | Launches routed through `hol-guard run cursor` before the real Cursor CLI agent starts |
| **Cloud agent** | Nothing; cloud agents run on Cursor's machines | Not covered: no Guard runtime answers project hooks there |
| **Built-in terminal** | Nothing; Guard installs no terminal wrapper | Not covered: commands typed outside an agent session reach no hook |

Run `hol-guard apps connect cursor --surface all` (or `hol-guard install cursor` for both surfaces) to enable editor hooks and CLI shims.

### Cursor CLI entry points

Guard supports both modern Cursor CLI installs:

| User command | Guard shim | Resolved launch |
| ------------ | ---------- | --------------- |
| `cursor-agent ...` | `guard-cursor-agent ...` | `cursor-agent ...` when available |
| `cursor agent ...` | `guard-cursor agent ...` | `cursor agent ...` when the app CLI exposes the `agent` subcommand |

CLI install prepends `$HOL_GUARD_HOME/bin` to your shell profile when needed. Restart the shell or open a new terminal, then use the Guard shims instead of the raw Cursor binaries for preflight protection.

## Native Cursor hooks

Guard installs command hooks documented by Cursor:

- `beforeShellExecution` and `beforeMCPExecution` with `failClosed: true` so hook failures block risky actions
- `beforeReadFile` for sensitive file reads before they reach the model
- `preToolUse` with `failClosed: true` and a `matcher` limited to Cursor's `Write`, `Edit`, `StrReplace`, `MultiEdit`, and `Delete` tools, so file writes, edits, and deletes are reviewed before they reach disk. Cursor only stops a `preToolUse` call on `deny`, so Guard answers a review decision for these tools with `deny`.

Cursor has no `beforeWriteFile` event, and it ignores the whole `hooks.json` when the file names an event it does not know. Earlier Guard releases wrote `beforeWriteFile`; reinstalling removes those entries while keeping hooks from other tools.

Hooks call Guard's native runtime as `cursor-hook-bridge`, followed by the attested Guard Python interpreter and a managed client script (`.cursor/hooks/hol-guard-cursor-hook.py`), so a missing execute bit cannot freeze the IDE. The runtime reads the constants the client carries, answers the hook from the local daemon and maps Guard policy results to Cursor `permission` responses (`allow`, `deny`, `ask`). Guard writes the hook only when that runtime can answer, and `hol-guard doctor cursor` reports protection as missing when none can, so the client never runs on its own. A hook that reached it directly would let an `after*` observer continue and deny every other hook.

Behind that runtime, when native review, daemon transport, or hook execution cannot complete, Guard keeps a schema-valid response on every path: `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, and `preToolUse` answer `deny` with a fixed failure message (it says the decision could not complete safely, not why), and the `after*` and `sessionStart` observers continue. Forged launchers, oversized input, unauthenticated hook payloads, and retained-byte limit failures also deny. Empty Cursor stdin with no baked event allows. A known shell event with unparseable input still denies unless Watch/observe is on.

`sessionStart` only tells Guard that a session is new, which the browser rules need. Guard answers it with an empty reply and decides nothing there. An install from before this event stays valid, and gains it the next time `hol-guard install cursor` runs.

Restart Cursor after install so hook config reloads.

Review decisions still appear in the approval inbox so the same request is visible outside Cursor. Accepting the native Cursor prompt resolves that inbox item after the attested `afterShellExecution` or `afterMCPExecution` observer runs. The native Accept is the approval; the inbox should not require a second decision.

Restart Cursor after install so hook config reloads.

## Hook events in a Cursor CLI session

Checked on Cursor CLI (`cursor-agent`) 2026.11.17 on macOS, in print mode with
a project `.cursor/hooks.json` whose stand-in hook recorded only event and tool
names:

| Event | Fired in the CLI session? |
| --- | --- |
| `preToolUse` | Yes, for the `Write` and `Shell` tools |
| `beforeShellExecution` | Yes, after `preToolUse` for `Shell` |
| `afterFileEdit` | Yes |
| `beforeSubmitPrompt` | No |
| `stop` | No |

Guard installs no prompt hook for Cursor, and the CLI did not raise
`beforeSubmitPrompt` even when one was configured, so prompt submission stays
unsupported on both surfaces. The Gauntlet Cursor lane has driven Guard's own
hooks through a CLI session on the same version (shell, read and write stops),
but no release run qualifies the CLI rows yet, so they stay `unsupported`.

## Claude-compatible hooks inside Cursor

When Cursor loads Claude Code hooks (`.claude/settings.json` daemon URLs), Guard re-labels those events as harness `cursor` when `CURSOR_*` environment markers are present. Prefer `hol-guard install cursor` for first-class Cursor hook coverage; keep `hol-guard install claude-code` refreshed so daemon URLs include `runtime-harness=cursor` when both are used.

## Unsupported state

If a Cursor surface is unavailable or unsupported, Guard must say so directly and must not offer a no-op repair.

Unsupported Cursor states should:

- Explain which surface is unavailable.
- Keep any repair action disabled when Guard cannot change the local state.
- Direct the user to a supported Cursor editor or Cursor CLI setup path.

## Known blind spots

- Commands run in Cursor's **built-in terminal** outside the agent loop are not seen by agent hooks. [Cursor built-in terminal](cursor-built-in-terminal.md) reviews the options for covering it; none is implemented.
- `beforeTabFileRead` / Tab-only operations use a separate hook surface and are not installed by Guard today.
- Cloud agents load project `.cursor/hooks.json` but not user `~/.cursor/hooks.json`; use project-level install for cloud agent repos.
