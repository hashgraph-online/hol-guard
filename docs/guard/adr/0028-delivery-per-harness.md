# ADR 0028: Delivery per harness

Status: accepted as the GSB-T045 spike result. Part of the
[silent sandbox program](../silent-sandbox-prd.md). It fills the delivery column of the harness
profile table ([ADR 0023](0023-enforcement-modes.md), rule 3) and fixes the shell shim contract the
rest of PR 4 builds. No pair changes mode with this record.

## Context

A contained call should run as issued, in one call, with no round trip (developer-experience
invariant D4). Guard reaches the box by one of four routes, in order of preference: a session
envelope, shell interposition, a hook rewrite, and receipt and re-issue. Only the first three count
as direct delivery (`HarnessProfileV1::has_direct_delivery`).

The question for each supported harness is how its shell is chosen, whether Guard can choose it,
and what Guard already does today.

## Method

Three sources, each named in the table:

- **Code.** What Guard ships today: the routed and bridged harnesses in
  `hook_decision_containment_route.rs`, and the Pi and Oh My Pi extension in
  `adapters/pi_extension_render.v1.json`, which rewrites a routed call into the contained sink.
- **Release.** A setting or environment variable that selects or prefixes the shell, found by name in
  the harness's installed release. A name in a release is evidence the switch exists, not evidence
  of how it behaves.
- **Open.** Not settled. Each open item names the check that settles it.

Releases read: Claude Code 2.1.347, Codex 0.177.4, Oh My Pi 19.4.9, Grok 1.0.112, OpenCode
1.18.31, Gemini CLI 0.42.0, Cursor Agent 2026.11.22, Qoder 1.1.103, Devin 3000.17.20, Kimi Code
0.22.3.

## Result

| Harness | Delivery today | Shell selection | Delivery to build |
| --- | --- | --- | --- |
| Claude Code | `hook-rewrite` (code; Windows too) | `CLAUDE_CODE_SHELL` selects the shell and `CLAUDE_CODE_SHELL_PREFIX` prefixes each command (release); both can be set through the settings file's `env` block | `shell-interposition` |
| Codex | `hook-rewrite` through the hook bridge (code; Windows too) | The user's login shell; an experimental zsh fork exists (release). No supported switch found | `hook-rewrite` |
| Oh My Pi | `hook-rewrite` in the extension (code) | None for agent calls: they run in its embedded shell; `shellPath` reaches only the person's `!` commands (settled below) | Stays `hook-rewrite` in the extension |
| Pi | `hook-rewrite` in the extension (code) | Shares the extension; the switch is open | `hook-rewrite` |
| Grok | `hook-rewrite` (code) | `GROK_SHELL` (release) | `shell-interposition` |
| Qoder | `hook-rewrite` (code) | No switch found (release) | `hook-rewrite` |
| ZCode | `hook-rewrite` (code) | Open | `hook-rewrite` |
| Cursor | `hook-rewrite` through the hook bridge and its shell-execution probe (code) | No switch found; the release carries a managed egress mode of its own (release) | `hook-rewrite` |
| OpenCode | `receipt-reissue` | The bash tool reads `SHELL` (release); a plugin's `tool.execute.before` replaces the call's command (settled below) | `hook-rewrite` |
| Devin | `hook-rewrite` for its `exec` tool (code) | No switch found (release) | `hook-rewrite` (settled below) |
| Gemini CLI | Launcher only; Guard installs no tool hook | No switch found (release) | `hook-rewrite` once Guard installs a `BeforeTool` hook: the hook can replace the tool input (settled below) |
| Kimi Code | `receipt-reissue` | Open | Stays `receipt-reissue`: its hook can deny or allow but not replace the input (release) |
| GitHub Copilot CLI, Cline, Hermes, OpenClaw, Antigravity | `receipt-reissue` | Open | Open; stays `receipt-reissue` until settled |

On Windows only Claude Code and Codex reach the contained sink today, and Windows stays advisory
under ADR 0023 until a workspace-write box ships.

## Decision

1. **Profile data.** The delivery column above is the starting `delivery` list of each harness
   profile, preferred route first. A route marked open is not listed until its check passes.
2. **Shell shim contract (GSB-T046).** Where a harness lets Guard choose its shell, the shim is a
   fixed executable Guard installs, not a script and not a `PATH` lookup. It:
   - starts the real shell by absolute path with the arguments it was given, unchanged;
   - runs the box self-check before its first call in a session and fails closed on a failed check,
     with a tool error and an outage record, never a host run;
   - runs a call on the host only on a host receipt that Guard's hook issued for that exact call,
     bound by digest, scoped to the session and used once, or when the invocation is one of the
     harness's own setup forms the profile names (an environment probe, the snapshot setup);
   - runs every other call in the box. A receipt that fails to match therefore costs a box run, never
     a host run, so a matching bug cannot widen what runs on the host;
   - while the hook still rewrites contained calls for the harness, finds the rewritten sink command
     and passes it through, so the shim and the rewrite never box a call twice;
   - writes no command text, path or value to its own records.

   As built, the shim is the runtime itself, linked at `<guard home>/shell/<harness>/<bash|zsh>`,
   and knows it is a shim from that path alone. The host receipt is bound to the harness, the
   session, the canonical working directory and the exact call text, lives two minutes and is
   removed by the first call that takes it. The hook names the session from its payload, and the
   shim reads it from the variable the harness profile names for its shell
   (`SHELL_SESSION_VARIABLE` in `harness_delivery`). A call with no session on either side gets no
   receipt and runs in the box, so a harness whose profile names no variable never runs a shim call
   on the host. A receipt is published only
   for a shell tool's call, by linking a fully written file into place, and an admission's receipt
   only after the store write that recorded it commits. The hook issues one only for a plain allow
   it answers itself, and only while the harness's shim folder exists. An approval, saved or
   answered by the daemon after the hook defers, issues one where the store records the call's
   admission, once per call id; a harness with no call id shared by both hook events records no
   admission, so no install enables a shim for it until it does (the approval invariant). A call
   with no receipt goes through the contained sink in the same process, so the sink's own authority
   check runs before it. The sink runs the box self-check before a session's first call with
   egress, and before a shim call's first call without egress too. A shim call with no egress runs
   the check offline: only the direct-address, direct-IPv6 and host-loopback probes, recorded apart
   from the brokered check so an offline pass never stands for it. For a call the shim sent, a
   failed check refuses the call with a tool error, since the call stands in for a host run; for any
   other route it removes network access, as before. Only `bash` is linked: the box runs a call as POSIX
   shell text, the way Guard reads it, so a zsh call would run under a shell it was not written for.
   A passed-through rewrite must be the hook's exact quoting of this runtime's sink, run with no
   shell. Harness setup forms other than `-c` (a probe with positional arguments, a script file) are
   refused until a profile names them.
   Install wiring (GSB-T047) reads `harness_delivery` in `guard-command`: `SHELL_SELECTION` names
   each harness's shell switch from the table above, and `SHIM_CHECKS_PASSED` names the harnesses
   whose open checks below have passed. It is empty, so no install links a shim yet. For a listed
   harness whose switch is a settings `env` variable (Claude Code), install and the post-update
   refresh link `<guard home>/shell/<harness>/bash` to the runtime that answers them and set
   the variable; uninstall, and an install for a harness that is not listed, remove a value Guard
   set and the links. A shell the person chose is never replaced, and with one in place the shim is
   not wired. On Linux the runtime reads the link it was started through from `argv[0]`, since the
   kernel resolves the link in its own executable path.
3. **Hook rewrite stays** for harnesses with no shell switch (GSB-T048), and becomes the fallback
   wherever the shim is not installed.
4. **Receipt and re-issue** is labeled a fallback wherever it remains (GSB-T049), and a pair whose
   only route is receipt and re-issue cannot be reported enforced. One table in `guard-command`
   (`harness_delivery`) names the harnesses the hook rewrites and the ones whose extension runs a
   receipt in place. The containment receipt renderer and the friction report both read it, and the
   report prints each harness's route, with every other harness shown as
   `receipt-reissue-fallback`.
5. **A harness sandbox lets Guard's box calls out** (GSB-T050, PRD H13). A box cannot start inside
   another Seatbelt profile, so a routed call fails when the harness runs it in its own sandbox.
   For Claude Code, install and the post-update refresh add one `sandbox.excludedCommands` prefix
   rule for each way Guard starts its sink, and uninstall removes them. Only Guard's box calls
   leave Claude's sandbox; every other call stays in it, and each box call still passes Guard's hook
   and the sink's own request check. Where the harness ignores the rule, the box refuses to start
   and the call fails closed. Codex keeps its deferral to its own sandbox as the harness-contained
   fallback.
6. **A box call's processes end with the call** (GSB-T051). The sink kills the run's process group
   when the command exits or times out. On macOS a process that left the group with `setsid` would
   otherwise keep running in the box and write to the workspace after the call returned. Each run's
   profile may read one marker file and may not read its sibling sentinel, both under the Guard
   home, and after the run the sink asks every process of the user's for both and kills each one
   that answers with this profile. The sink checks its own answers before and after, so a missing
   sentinel cannot make every process look boxed. On Linux the box's PID namespace already ends
   every process with the call. A harness background task keeps its call open, so a dev server
   started that way runs until the task stops.

   Two parts stay as they are. The box gets no terminal: Seatbelt cannot tell the box's own
   terminal from another session's, and opening another one would expose its keystrokes, so an
   interactive command fails with a note to use its non-interactive form. Loopback stays
   port-scoped: a box may reach the ports its own command names and, after the user allows it once,
   any port on this machine. A default listener grant would let a box take the daemon's port before
   the daemon starts.

## Open checks

Each is a local check against an installed harness, recorded in the harness profile when done.

- Claude Code: whether a shell command the person types into the session (not the agent) reaches the
  same shell without a PreToolUse event. If it does, the shim would box the person's own command,
  so the shim is not installed for Claude Code until the profile names a way to tell the two apart.
- Grok: a live session through the installed shim, where a call with a receipt runs on the host and
  one without runs in the box, and the two `-lc` environment probes complete in the box. Built: the
  shim reads the command from descriptor 5. A known wrapper runs on the host with only its opening
  read changed to take the command from the first argument; an unknown wrapper runs the command in
  the box. Until the live check passes, Grok keeps the hook rewrite.
- OpenCode: whether `SHELL` alone selects the bash tool's shell. The hook rewrite does not need it.
- Every shim harness, session: a host receipt names the session that issued it, and the shim checks
  it, so another session of the same harness in the same directory cannot take it. Built; Claude
  Code's shell carries `CLAUDE_CODE_SESSION_ID`, checked equal to the hook's `session_id` in a live
  session. Grok's bash tool exports `GROK_SESSION_ID`, checked in a live session to equal the
  session id its hooks receive. A wrong or missing variable costs only the receipt: the call runs in the box.
- Every shim harness, self-check: a call with no receipt fails closed with a tool error when the box
  self-check fails, with or without egress, instead of running with network removed. Built: a call
  without egress runs the offline check.
- Gemini CLI: a `BeforeTool` hook install, and a one-call session showing the replaced
  `run_shell_command` input is what runs.
- The harnesses listed as open in the table: shell selection and hook rewrite support.

## Settled during the spike

- Claude Code (checked with a one-call print-mode session and a logging shell). The release uses
  `CLAUDE_CODE_SHELL` only when the file's name is `zsh` or `bash`; a logging shell under another
  name was ignored without a message. The selected shell carries the harness's own work as well as
  tool calls: an environment probe (`-c env`), the login-shell snapshot setup (`-c -l`, which writes
  under the harness's state folder), and each Bash call as `-c` with the snapshot sourced ahead of the
  call. So the profile must name the environment probe and the snapshot setup as setup forms the
  shim passes to the real shell unchanged; every other call without a receipt still runs in the box.
  The shim must also find the call the hook saw inside the `-c` text rather than expect it alone.

- OpenCode 1.18.31 (checked with a one-call `opencode run` and a project plugin). A plugin that
  sets `output.args.command` in `tool.execute.before` changes the command the bash tool runs; the
  session still records the command the model sent. A module shaped like Guard's (a named server
  function and a default object with `server` and `setup`) is called through the named function.
  The same check found that OpenCode calls every function a plugin module exports as a plugin, so
  Guard's plugin, which exported its helpers, failed to load; that fix ships on its own.

- Devin 3000.17.20 (checked with a one-call print-mode session and a second `PreToolUse` hook
  beside Guard's). A hook answer of `permissionDecision: "allow"` with `updatedInput` replaced the
  `exec` tool's `command`: the replacement ran and the original did not. Guard's answer for Devin
  already has this shape, so Devin joins the harnesses the edge rewrites. `exec` counts as a shell
  tool for Devin alone.

- Gemini CLI 0.42.0 (read from the release). A `BeforeTool` hook's `hookSpecificOutput.tool_input`
  replaces the tool's parameters, which are then validated again. One of the two call paths builds
  the call from the hook's object alone, so a rewrite must return the whole input, not only the
  command. Guard installs no Gemini tool hook today, so nothing routes yet.

- Claude Code 2.1.347 sandbox (checked with one-call print-mode sessions, `sandbox.enabled` on and a
  second `PreToolUse` hook). Inside the sandbox a nested `sandbox-exec` fails. A hook `allow` whose
  `updatedInput` sets `dangerouslyDisableSandbox` does not take the call out: it needs the
  person's permission and was refused. A `sandbox.excludedCommands` entry `<prefix>:*` ran the
  rewritten call outside the sandbox with no prompt, and a bare `<prefix>` entry matched only the
  exact text.

- Oh My Pi 18.18.0 (checked with a one-call print-mode session and a logging shell, then in the
  source). The agent's bash calls run in Oh My Pi's embedded shell and start no shell executable.
  The configured shell runs once to write the environment snapshot and runs the person's own `!`
  commands, with `-i`. A shim there would box the person's commands and miss the agent's, so Oh My
  Pi gets no shim and keeps the extension's route.
- Grok 1.0.112 (checked with a one-call print-mode session and a logging shell). Two `-lc`
  environment probes run first. Each tool call then runs as `bash -O extglob -c <wrapper> --`: the
  wrapper reads the command from descriptor 5 and the snapshot from descriptor 3, so the argument
  list never names the command. Grok uses a configured shell only when its file is named `bash`. Its
  bash tool exports `GROK_SESSION_ID`, equal to the Grok session its hooks are given.
- Kimi Code 0.22.3 (read from the release). Its hook answer is read for `permissionDecision: "deny"`
  and its reason only; no field replaces the input. Its calls keep the receipt.

## Consequences

- Claude Code and Grok can drop the rewrite once the shim is installed for them, which
  removes the rewritten sink command from the transcript.
- Codex, Cursor, Qoder, ZCode and Pi keep the rewrite. It is already direct delivery.
- OpenCode moves off receipt and re-issue through its plugin's rewrite, and Devin through its own
  hook. Gemini CLI moves once Guard installs a `BeforeTool` hook for it.
- A person who turns on Claude Code's sandbox keeps it for every call Guard does not box.
- A command that starts a daemon of its own and returns loses that daemon when the call ends.
  The sink tells the agent so and points it at a background task.
- Output reaches the agent when the call ends, not as it is written.
