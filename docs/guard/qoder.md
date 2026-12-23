# Qoder adapter

Qoder is a terminal coding agent (`qoder`). Guard protects Qoder sessions
through Qoder's own settings hooks; no plugin publishing or trust flow is
required.

## What Guard detects

The Qoder adapter (`hol-guard install qoder`) inventories:

- `~/.qoder/settings.json` (or `$QODER_CONFIG_DIR/settings.json` when set)
  — user hooks under `hooks` and MCP servers under `mcpServers` (stdio
  `command` entries and streamable-HTTP `url` entries).
- Project `.qoder/settings.json` and `.qoder/settings.local.json` — the
  project layers Qoder merges additively with the user settings.

Detection runs in the Rust resident (`qoder_detect`); Guard-managed hook
handlers are recognized and excluded from the user hook inventory.

## What Guard installs

`hol-guard install qoder` writes three Guard-managed hook groups into the
`hooks` section of the user settings file:

| Event | Matcher | Purpose |
| --- | --- | --- |
| `PreToolUse` | none (all tools) | Policy check before tool execution |
| `UserPromptSubmit` | none (all prompts) | Prompt screening |
| `PostToolUse` | none (all tools) | Observation after tool execution |

No matcher is set on purpose: Qoder reads an omitted matcher (or `"*"`)
as every tool, so shell, file read/write, search, web, MCP (`mcp__*`),
`Agent`, and package-manager calls all reach Guard. Package-manager shell
and MCP actions carry the same package intent, evidence, and supply-chain
decision flow as the other managed harnesses.

Each entry is a `type: "command"` hook that runs Guard's bounded CLI
bridge (`hol-guard hook --harness qoder`) with a `timeout` comfortably
above the bridge's own deadline, so Qoder never kills a hook before Guard
answers. Guard's handler carries the `HOL_GUARD_MANAGED_QODER` marker as a
trailing shell comment, so a later install or uninstall recognizes only
Guard's own groups and never edits a group of the user's own.

Install preserves everything else in the settings file: `provider`,
`model`, `mcpServers`, and any pre-existing hook entries. A backup of the
original file and an `install.state.json` are stored once under
`<guard-home>/managed/qoder/`. Settings are strict JSON: Guard refuses to
rewrite a settings file that does not parse as a JSON object instead of
rewriting it lossily.

## How blocks surface in Qoder

Qoder hooks use the Claude-Code-shaped JSON contract, with one important
difference: Qoder honors `decision` values `allow` and `deny` only — it
does not read `block`. Guard therefore never emits `decision: "block"`
for Qoder.

- A `PreToolUse` block is a `hookSpecificOutput.permissionDecision:
  "deny"` envelope with the reason, on exit 0 so Qoder reads the JSON.
- A `UserPromptSubmit` block is `{"decision": "deny", "reason": ...}`;
  Qoder rejects the prompt on that envelope at exit 0.
- `PostToolUse` cannot undo or block a completed action; Guard adds
  `additionalContext` and otherwise stays silent.
- Exit 2 also blocks a deciding event (Qoder feeds stderr to the agent),
  which is the refusal the bridge writes when the native runtime itself
  cannot be asked.

Malformed hook input, a hook failure, or an unavailable Guard authority
fails closed before a protected tool runs; observation events continue
without authorizing anything.

## Approval resume

Qoder cannot ask in chat, so a review-tier `PreToolUse` verdict opens the
approval center and the hook waits for the decision inside its own deadline.
The wait is bounded three ways: it never outlasts the configured
`approval_wait_timeout_seconds`, it reserves render time below the bounded
hook's deadline, and Guard writes the host handler timeout one grace above
that deadline (both grow with the configured wait). The deny envelope
therefore always lands before Qoder could kill the hook — which matters
because Qoder treats a timed-out or crashed hook as a non-blocking error and
continues.

When the user approves in the Guard approval center (Allow once / Always
allow), the wait settles and the identical call resumes without a manual
retry; the one-time approval binding still rejects a call whose arguments
changed while it waited. A denial keeps the call blocked. If the wait runs
out first, the review stays denied as before and the saved approval answers
the identical retry under the
[approval invariant](./approval-invariant.md) until the user removes it or
the command's hash changes.

The resumed call spends the Allow once it used. The live resume and an
identical retry are two uses of one approval: whichever comes first runs the
call and the other is refused, so one Allow once never runs the call twice. A
claim that only reaches the store after the hook deadline leaves the approval
unspent for the retry instead.

## Known blind spots

Guard manages Qoder hooks in the user and project settings files; hooks
contributed by other sources run beside Guard's and are inventoried but
not rewritten. Qoder treats any hook exit other than 0 or 2 as a
non-blocking error and continues, so a crashed or timed-out hook process
fails open. Inline edits applied without a tool call, and background
shell output after a call returns, are not visible to Guard.