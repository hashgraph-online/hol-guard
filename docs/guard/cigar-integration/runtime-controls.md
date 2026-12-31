# Development runtime controls

The optional native service has configuration, the built-in engine, runtime controls and explicit workspace/source grants. The Protection panel and public CLI project those APIs. The full integration remains under implementation. See the [execution log](EXECUTION_LOG.md) for exact qualification scope and outstanding checks.

## End-user controls

Open the **CIGAR** tab in the main navigation (`/cigar`). **Overview** shows the current runtime and a three-step setup checklist. **How it works** explains source access, review briefs, app connections, execution context, storage, and runtime registration.

CIGAR stands for **Context Intelligence Graph Agentic Runtime**, displayed in the page header and learning screens. Open **Tutorials** or **Take a walkthrough** for guided lessons on a first cited brief, scoped AI app context, and supported native execution preparation. Instructions stay with the selected step across runtime and source sections, with expected outcomes, example questions, copy controls, and links to the actual settings. A lesson can be resumed within the browser session; its saved progress contains only a lesson identifier and step number. Reading or advancing a lesson never saves feature preferences, starts CIGAR, grants sources, or authorizes an app.

**How it works** includes an interactive conceptual flow: admitted sources, a scoped graph, compilation within a context budget, and delivery to Guard or authorized apps. It explains citations, source freshness, effective questions, storage choices, and the difference between context and command authorization. The execution lesson retains this candidate's external-app delivery qualification limits.

In **Runtime & preferences**, select preferences and save through Guard's existing settings/proof flow. A saved on preference displays **Not started** until you click **Start CIGAR**, prominently available at the top of every CIGAR section. Starting performs native process verification in the background; the UI reports **Ready** only after it succeeds. The primary action then becomes **Use CIGAR**, which opens **Sources & AI apps** for explicit workspace access. An idle runtime displays **Paused** and can be started again. Unsaved changes, a pending operation, missing selection, or policy restrictions prevent activation. The workspace's **Turn off CIGAR** action cancels work, closes the active capability and persists opt-out without clearing Guard approvals or other preferences.

**Sources & AI apps** contains workspace grants, selected documents, app pairing, and separately authorized sharing. **Data & privacy** provides context cleanup and diagnostics. The former Protection settings entry links to the CIGAR workspace; review and Evidence links open its relevant section directly.

Opening CIGAR reads native status and registered runtime metadata only. It never scans PATH, probes Python, installs packages, or starts a runtime. The built-in engine is always listed; it needs no download and no Python.

Home also shows a CIGAR card with the same headline and sentence as the CIGAR page, **Open CIGAR**, and **Turn off CIGAR** when an enabled preference or pending job is known. **Try again** appears only when the status read fails. Opening Home reads status only; it does not start or probe a runtime. Context status failures are separate from Guard protection and approval controls.

These CLI commands reach the same resident-owned service:

| Command | Behavior |
| --- | --- |
| `hol-guard context status --json` | Read native state; no CIGAR probe, import or installation |
| `hol-guard context runtimes --json` | Metadata-only listing of the available engine |
| `hol-guard context check --json` | Schedule selected-runtime verification; an off preference stays off |
| `hol-guard context start --json` | Verify and activate only an already saved, enabled selection |
| `hol-guard context off --json` | Cancel/stop optional work and persist opt-out |

Each accepts `--guard-home` for an explicit installation. The commands also work below the scanner's `guard` command. Human output reports native requested/effective state and any pending job. JSON preserves opaque revisions as strings. Neither entry point accepts interpreter facts, executable paths or approval fingerprints as activation authority. There is no CLI shortcut that creates user consent.

A successful start response can mean a background verification job was accepted. Read status for its result. A transport timeout is an unknown result: inspect status before another start request. The service does not automatically retry a mutation after an uncertain outcome.

### Codex summary size

Codex sums up older turns of a long session once it passes a size, set by its own `model_auto_compact_token_limit`. `hol-guard context lean on` sets that size in `~/.codex/config.toml` (or `$CODEX_HOME/config.toml` when that is set). Guard picks the size as described below. Add `--limit N` to pick your own, from 10,000 to 10,000,000. `hol-guard context lean off` removes it again, and `hol-guard context lean` (or `lean status`) reports the current state. `--json` gives the same state as JSON. Guard never turns this on by itself.

Every request sends the whole chat again, so in a long chat most of the bill is finished work being sent once more. A summary drops it. In return, Codex knows the older turns only from the summary and reads some files again. [What it does to the bill](tool-output-and-usage.md#what-hol-guard-context-lean-does-to-the-bill) has the measurements.

The size has to fit your chats. A summary keeps the instructions, the tools and your own messages, so a chat goes on from some size, and a limit near that size makes Codex sum up again and again. Guard reads the token counts in up to 20 Codex chats from the last 30 days, takes the largest size any of them went on with after a summary, and adds 40,000. The result is rounded up to the next 10,000 and stays between 60,000 and 200,000. If no chat was summed up yet, Guard uses the largest first request instead, and without any chats it takes 60,000. Only token counts are used, and nothing leaves your machine. `hol-guard context lean` shows the size Guard would pick today. A size that is already set does not change by itself: run `hol-guard context lean on` again to pick a new one.

Do not go much below that. An earlier benchmark with a 30,000-token limit halved the tokens Codex sent and barely changed the bill. Guard versions of that time wrote 30,000 on `lean on`. That value stays until you run `hol-guard context lean on` again or remove it with `hol-guard context lean off`.

Guard records the value it wrote and only ever removes that value. If your config already sets a limit, or you change Guard's value later, the command reports `yours` and leaves the file as it is. The edit keeps your comments and layout, takes the same lock as Guard's Codex hook install, and refuses to write over a config file it cannot parse. This command edits the Codex config directly and does not need the CIGAR service to be running.

The dashboard's CIGAR **Settings** tab has the same control under **Shorter Codex chats**. Turning it on writes the size Guard picks for you, turning it off removes what Guard wrote, and a limit you set yourself is shown but left alone. It asks for the approval Guard requires for settings changes when an approval gate is on.

### Claude Code summary size

`hol-guard context lean on --app claude-code` does the same for Claude Code. It writes two of Claude Code's own settings to `~/.claude/settings.json`: `autoCompactWindow` and the environment variable `CLAUDE_AUTOCOMPACT_PCT_OVERRIDE`. Together they make Claude Code sum up a session once it passes a size. `--limit N` picks your own size, from 48,000 to 500,000. `off` and `status` work as they do for Codex, always with `--app claude-code`. Start a new Claude Code session after a change.

Without `--limit`, Guard reads the token counts in your recent Claude Code sessions and takes the largest size any of them went on with after a summary. Up to 30,000 tokens it uses 48,000, the size that was measured. Above that it leaves about two thirds more room, up to 100,000. If your sessions go on with more than 85,000 tokens, it changes nothing and says so.

A summary can lose things, so while the switch is on, Guard's session start hook hands some of them back right after each summary: your most recent messages, the changes made for the current job, the last test run and the last files read. A message of more than 60 characters starts a new job; a shorter one, such as "yes, carry on", continues the current one. Of a very long session, only the last 32 MB are read. This text comes from the session's own transcript on your machine, goes only to that session, and stays under the 10,000 characters Claude Code accepts from a hook. Your messages take most of that room. When they do not all fit, the longest ones lose their middle first, so in a session with a great many messages a rule can still get lost; keep a rule that has to hold for good in `CLAUDE.md`.

`--no-workflows` also adds `Workflow` to `permissions.deny`. In Claude Code 2.1.350 that tool's description took about 6,600 of the 22,700 tokens of a first request without your own instructions, tools or skills. Claude Code then cannot run workflows, and skills or commands that need them stop working. Sub-agents started with the `Agent` tool keep working. Run `on` again without the option to get workflows back.

`--no-subagents` adds both `Agent` and `Workflow` to `permissions.deny`. Their descriptions are part of every request, so each request gets smaller. In return, Claude Code cannot start sub-agents, and skills or commands that need them stop working. Run `on` again without the option to get them back.

Guard writes only when its hooks for Claude Code, including the session start hook, are installed and not turned off with `disableAllHooks`. One Guard home keeps this switch for one Claude Code home at a time. It records what it wrote, and `off` or uninstalling Guard for Claude Code takes back exactly that. If you already set one of the two size settings, the command reports `yours` and leaves the file as it is. A tool you denied yourself stays denied. If `CLAUDE_CONFIG_DIR` points somewhere other than `~/.claude`, nothing is changed.

[What it does to the bill](tool-output-and-usage.md#what-it-does-on-claude-code) has the measurements.

Keep Guard's desktop app or daemon running for `check`, `start` and context tools. These commands control the existing service; they do not launch a persistent Guard host. If a standalone CLI invocation accepts a job but subsequent status reports `runtime_not_verified`, open Guard and explicitly start assistance again. Off-state status and runtime listing remain available.

## Runtime requirement

CIGAR runs on its built-in engine: the official `hol-cigar` Rust crate, compiled into Guard's native runtime. There is no separate CIGAR download, Python package or Python process, so the machine's Python installations do not affect it, and it runs wherever Guard's native runtime runs. The dashboard reports the Guard host's state, including when viewed from another device.

## State and privacy

`requested_enabled` preserves validated local intent. `effective_preferences`, `restriction` and `verification_permitted` separately report native policy restrictions. `effective_enabled` also requires a live verified capability for the current preference generation. `last_check` is historical metadata with `active: false`; it grants no current capability. A ready runtime alone grants no workspace documents or app access.

Status and explicit runtime listing omit private executable/package paths. They report content-free diagnostics and metadata. Source permissions are native, and local/workspace/managed restrictions can narrow consent. Invalid machine authority disables assistance. A managed lock cannot prevent immediate opt-out.

The smaller and balanced context presets select token/workspace/idle preferences. They are not RAM measurements or savings estimates. Memory is the default storage choice. Optional [saved evidence](private-persistence.md) requires a separate successful native write/restart/read check. Independent agent sharing requires its own explicit preference and broker compile check. Selecting saved evidence alone does not enable AI app access or sharing. Platform and runtime gates apply to every mode.

The advanced [native execution context](native-execution-context.md) preference is independently off. Its local adapter uses the native captured-Bash path for Pi and Oh My Pi on macOS, with explicit app/workspace grants and fixed native facts. It prewarms one additional private memory broker/client; it does not require MCP access, sharing or saved evidence. Settings distinguish the SDK check, native preparation readiness and recent private observations. SDK/context failure preserves the command's native authorization. Native owner tests, installed sink tests and the password-backed browser approval flow have separate evidence; actual external app delivery remains unqualified.

## Qualification

`npm run test:context-assistance` covers the new UI contracts and authenticated transport. Native library and resident protocol tests exercise the real installed candidate separately. `tests/test_context_assistance_cli_installed.py` is an opt-in process test requiring the exact native binary plus the recorded selection/approval. It has passed explicitly, as has the installed dashboard/source flow; historical failed attempts remain in the execution log. A default skipped run is not qualification. Those receipts qualify their recorded commits and artifacts, not later changes automatically.

The [initial installed browser receipt](evidence/receipts.json) covers opt-in, source admission, citations, stale refusal, refresh/comparison, withdrawal/revocation and opt-out. The [execution log](EXECUTION_LOG.md) records subsequent Home, review/history, scoped MCP, sharing, persistence and native executor/browser checks against their exact packages. Desktop, actual external harness delivery, remaining executor boundaries and performance qualification remain required by the [full goal](EXECUTION_GOAL.md).

## Native receipt facts

With **Sanitized receipt facts** enabled, each explicitly granted workspace may use a memory-only window of at most 16 recent native decisions. Only `PreToolUse`, `PostToolUse` and `UserPromptSubmit` decisions in that exact canonical workspace match. An app grant narrows the harness as well; the dashboard grant can inspect that workspace's native facts. App target names remain permission targets, not agent authentication.

The current feed covers receipts created by the resident native evaluator and committed through its native evidence writer. It does not import arbitrary historical database rows or claim complete hook-route/activity coverage. A native origin alone is insufficient: successful persistence must also be observed. Failed writes leave optional context unchanged. Duplicate durable receipts still acknowledge successfully. The separate notification mailbox never consumes Guard's direct-evidence queue or acknowledgement tokens.

The SDK receives only the canonical harness/event, recorded decision and policy actions, observe-mode flag, native policy generation and receipt digest, with an explicit statement that the fact is neither execution confirmation nor an approval grant. Recorded and observed policy actions stay separate so an observation cannot be presented as an enforced decision. It receives no raw command/prompt, source path, origin authenticator, execution-intent digest or review capability. Context and native evidence remain distinct from execution authority.

Pending origins and committed notifications are bounded at 128 and 64 respectively. Producers use nonblocking native memory operations; they do not call the SDK, read source files or wait for graph work. The context actor coalesces admitted notifications on its next read. A missed update clears retained receipt context and exposes a loss indicator. The durable evidence writer, its ordering/failure signal and acknowledgement behavior stay independent. Withdrawal/revocation does not drain optional updates first. Turning off closes the mailbox and discards ephemeral grants and context.

## Tool output and usage

Guard never trims tool output to save tokens. It passes output on unchanged, blocks it when it holds a secret, and keeps only a scanned first part when output is too big to scan in full. Pi, Oh My Pi and the Cline plugin show Guard's message or that first part in place of the output; in other apps Guard adds its message after the tool has returned. `hol-guard context usage` and the CIGAR **Usage** tab show what Codex and Claude Code used, read from their own records. See [Tool output and usage](tool-output-and-usage.md).
