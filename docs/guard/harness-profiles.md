# Harness profiles and the mode label

Guard ships one profile (`guard.harness-profile.v1`) for each harness it can
place in its workspace box. A profile is data: how tool calls reach Guard,
where the harness keeps its state, which provider hosts it talks to, how to
turn off its own sandbox while Guard's box is in force, and the typed
arguments of its built-in tools. The profiles live in
`rust/crates/guard-command/src/harness_profiles/` and are compiled into the
runtime. No file on disk, setting or extension adds or changes one at run
time.

| Harness | Platforms | Delivery | Own sandbox | Switch while boxed |
| --- | --- | --- | --- | --- |
| claude-code | macOS, Linux, Windows | hook rewrite | yes | config key `sandbox.enabled` = `false` |
| codex | macOS, Linux, Windows | hook rewrite | yes | config key `sandbox_mode` = `danger-full-access` |
| cursor | macOS, Linux, Windows | hook rewrite | yes | launch flag `--sandbox` = `disabled` |
| devin | macOS, Linux | hook rewrite | not declared | none |
| grok | macOS, Linux | hook rewrite | not declared | none |
| omp | macOS, Linux | hook rewrite | no | none |
| opencode | macOS, Linux | hook rewrite | not declared | none |
| qoder | macOS, Linux | hook rewrite | not declared | none |
| zcode | macOS, Linux | hook rewrite | not declared | none |

The hook-only harnesses (devin, grok, opencode, qoder and zcode) name the
shell tool their hook rewrites into the box: `exec` for Devin, `bash` for
OpenCode and `Bash` for the rest. Their profiles declare no sandbox of their
own, so Guard never switches one off for them; a sandbox such a harness runs
stays on inside Guard's box. Their Windows routes keep the single review, so
Windows is not listed.

A profile that fails to parse, fails its bounds (`effect_bounds::check`) or
names another harness is left out, and its harness falls back to the review
model. Oh My Pi's other name, `pi`, has no profile of its own; callers pass
the canonical harness name.

## The mode label

`guard_command::enforcement_mode::resolve` is the one place a harness and
platform pair gets its mode. `hol-guard sandbox mode` and the protection
health report both call it, so they cannot disagree.

- **enforced**: the profile lists the platform and a direct delivery route,
  Guard's box runs on the host, the box self-check for the harness passed,
  the harness's own sandbox has a known switch, and the pair is in
  `ENFORCED_PAIRS`.
- **harness-contained**: Guard's box cannot run, and the harness's own
  sandbox is in force and verified.
- **advisory**: anything else. The review model applies as before.

Every reason a pair is not enforced comes back as a stable code:
`no_harness_profile`, `platform_not_in_profile`, `no_direct_delivery`,
`harness_sandbox_switch_unknown`, `box_unavailable`, `box_self_check_failed`,
`box_self_check_unrun` and `pair_not_qualified`.

`ENFORCED_PAIRS` is empty. It is not contained entry's default-on list
(`DEFAULT_ON_PAIRS`): a pair on by default reads `advisory` with `pair_not_qualified`
until it is listed here as well. A pair joins it only after its conformance run
passes: the escape suite, the compatibility corpus under the box-induced
failure target, and its live Gauntlet lane in enforced mode. The live-coverage
gaps the Gauntlet README names (GSB-T176) are open for every pair today, so
every harness reports advisory, and the reasons say why.

Guard has no probe yet that observes a harness's own sandbox in force, so the
resolver is never told one is verified and never reports harness-contained.
The rule is in place for when that probe exists.

```console
$ hol-guard sandbox mode --harness codex
codex        advisory           box_self_check_unrun, pair_not_qualified
```

`--json` prints the same rows with the platform, whether the box runs on this
host and the self-check each row read. The health report adds
`enforcement_mode` and `enforcement_reasons` to each harness row; Desktop
reads the mode from there.

The Gauntlet records the mode on every case's evidence, `advisory` unless the
lane or the case's own Guard home runs it under the box, so a reader can tell
an advisory pass from an enforced one.

## Results for the unverified harness items (PRD section 17)

Each result below is recorded in the harness's profile.

- **Oh My Pi's own sandbox.** Oh My Pi has none: its command-line help and
  configuration offer no sandbox option. The profile says `present: false`,
  so a boxed Oh My Pi session has nothing of its own to turn off.
- **Codex.** Codex has its own sandbox, chosen by `sandbox_mode` (or
  `--sandbox`). With Guard's box in force the profile sets
  `danger-full-access`, so the two sandboxes do not nest. The live Gauntlet
  lane already runs Codex with its own approvals and sandbox off.
- **Cursor.** The Cursor agent CLI takes `--sandbox <mode>`. The profile turns
  it off with `--sandbox disabled`, the setting the live lane uses.
- **Claude Code's own sandbox under Guard's box.** Still unverified. The
  profile names the switch (`sandbox.enabled` = `false`), but no live run has
  shown how Claude Code behaves with its sandbox on inside Guard's box. That
  needs a live session, so it stays open with GSB-T176.
- **Shell selection for desktop-application harnesses.** Still unverified for
  the same reason: it needs each desktop application running. None of them is
  in a profile yet.

## Spike: typed built-in tool decisions (GSB-T173)

Each profile lists its built-in tools with typed argument fields: which field
holds a path, content, a URL or a command. Guard's pre-tool path today finds
those fields by name across every harness. The profile lets it read exactly
the fields a harness declares instead.

Findings:

1. Every profiled harness has one shell tool, and its command is in a field
   named `command`. A command decision keyed on the profile changes nothing
   for these four harnesses.
2. File tools differ. Claude Code's `Read`, `Write` and `Edit` carry
   `file_path`; Oh My Pi's `read`, `write` and `edit` carry `path`; Codex
   edits through `apply_patch`, whose target paths sit inside the patch text,
   not in a field. A structural decision for Codex file edits must parse the
   patch, which the effect envelope does already.
3. A no-follow snapshot read for a path through a symbolic link or outside the
   workspace needs the path field, which the profile now supplies. Building
   that read is part of the implementation step.

Implementation is left to the effect envelope work rather than this profile
change: switching the pre-tool path to profile fields would change decisions
for every harness at once, and each change needs its own Gauntlet pair.

## Built-in tool coverage (GSR-T066)

Where each declared built-in tool stands: able to be routed to Guard's box,
decided by Guard from its typed arguments, outside Guard's reach, or unverified. The tables are
generated from the profiles by `python -m ci.harness_tool_coverage --write`, and
a test fails when this section is stale.

<!-- harness-tool-coverage:begin (generated by ci/harness_tool_coverage.py; do not edit) -->

Each row is computed from the harness's built-in profile. "Can be routed to the box"
describes capability, not what runs there today: the harness has a direct delivery
route, and the platform has a workspace box (macOS and Linux; Windows has none yet).
A shell call is routed into the box only when the box is turned on for the harness
and Guard's verdict for that call is sandbox-required. A call Guard allows runs as
the agent issued it. The box is off by default, and every harness and platform pair
is advisory today (see the mode label above). Every other declared tool is decided by
Guard from its typed arguments. A host UI tool is admitted by name from the profile's
list and is otherwise held as an unreviewed MCP tool. A tool is outside Guard's reach
when its harness has no direct delivery route. A profile declares only the tools
listed for it, so any other built-in tool is unverified: Guard holds no inventory of
it.

### claude-code

Platforms: macOS, Linux, Windows. Delivery: hook-rewrite.

| Tool | Kind | Typed fields | Coverage |
| --- | --- | --- | --- |
| `Read` | file-read | path: `file_path` | Structurally decided |
| `Write` | file-write | content: `content`; path: `file_path` | Structurally decided |
| `Edit` | file-edit | path: `file_path` | Structurally decided |
| `Glob` | search | path: `path` | Structurally decided |
| `Grep` | search | path: `path` | Structurally decided |
| `WebFetch` | fetch | url: `url` | Structurally decided |
| `Bash` | shell | command: `command` | Can be routed to the box (macOS, Linux) |
| host UI tools on `ccd_turn`: `update_plan`, `wrap_up` | host UI | none | Structurally decided |
| host UI tools on `ccd_session`: `mark_chapter`, `read_widget_context`, `dismiss_task`, `list_start_targets`, `start_session`, `hand_off_to_session` | host UI | none | Structurally decided |
| host UI tools on `ccd_session_mgmt`: `list_sessions`, `get_session`, `list_events`, `get_usage`, `search_session_transcripts`, `send_message`, `set_session_title` | host UI | none | Structurally decided |
| host UI tools on `ccd_view`: `show_pane`, `close_pane`, `get_layout`, `set_transcript_view` | host UI | none | Structurally decided |
| host UI tools on `ccd_window`: `open_session_in`, `close_split`, `get_window_layout`, `set_sidebar_collapsed` | host UI | none | Structurally decided |
| host UI tools on `ccd_sidebar`: `list_groups`, `list_sections`, `create_group`, `create_section`, `rename_group`, `rename_section`, `move_sessions`, `set_pinned`, `set_unread`, `set_view`, `mark_completed` | host UI | none | Structurally decided |
| host UI tools on `ccd_pr`: `get_status`, `bind_pr`, `unbind_pr`, `set_monitor` | host UI | none | Structurally decided |
| host UI tools on `ccd_settings`: `get_settings` | host UI | none | Structurally decided |
| host UI tools on `ccd_host`: `get_storage_usage`, `reveal_path`, `request_keep_awake` | host UI | none | Structurally decided |
| host UI tools on `ccd_directory`: `request_directory` | host UI | none | Structurally decided |
| host UI tools on `ccd_connectors`: `session_connectors_status` | host UI | none | Structurally decided |
| host UI tools on `terminal`: `read_terminal`, `list_terminal_tabs` | host UI | none | Structurally decided |
| any other built-in tool | not in the profile | not declared | Unverified |

- Unverified: Claude Code's own sandbox inside Guard's box: no live run has shown how it behaves (GSB-T176).

### codex

Platforms: macOS, Linux, Windows. Delivery: hook-rewrite.

| Tool | Kind | Typed fields | Coverage |
| --- | --- | --- | --- |
| `apply_patch` | file-edit | content: `command` | Structurally decided |
| `Bash` | shell | command: `command` | Can be routed to the box (macOS, Linux) |
| any other built-in tool | not in the profile | not declared | Unverified |

### cursor

Platforms: macOS, Linux, Windows. Delivery: hook-rewrite.

| Tool | Kind | Typed fields | Coverage |
| --- | --- | --- | --- |
| `Shell` | shell | command: `command` | Can be routed to the box (macOS, Linux) |
| any other built-in tool | not in the profile | not declared | Unverified |

### devin

Platforms: macOS, Linux. Delivery: hook-rewrite.

| Tool | Kind | Typed fields | Coverage |
| --- | --- | --- | --- |
| `exec` | shell | command: `command` | Can be routed to the box (macOS, Linux) |
| any other built-in tool | not in the profile | not declared | Unverified |

### grok

Platforms: macOS, Linux. Delivery: hook-rewrite.

| Tool | Kind | Typed fields | Coverage |
| --- | --- | --- | --- |
| `Bash` | shell | command: `command` | Can be routed to the box (macOS, Linux) |
| any other built-in tool | not in the profile | not declared | Unverified |

### omp

Platforms: macOS, Linux. Delivery: hook-rewrite.

| Tool | Kind | Typed fields | Coverage |
| --- | --- | --- | --- |
| `read` | file-read | path: `path` | Structurally decided |
| `write` | file-write | content: `content`; path: `path` | Structurally decided |
| `edit` | file-edit | path: `path` | Structurally decided |
| `bash` | shell | command: `command` | Can be routed to the box (macOS, Linux) |
| any other built-in tool | not in the profile | not declared | Unverified |

### opencode

Platforms: macOS, Linux. Delivery: hook-rewrite.

| Tool | Kind | Typed fields | Coverage |
| --- | --- | --- | --- |
| `bash` | shell | command: `command` | Can be routed to the box (macOS, Linux) |
| any other built-in tool | not in the profile | not declared | Unverified |

### qoder

Platforms: macOS, Linux. Delivery: hook-rewrite.

| Tool | Kind | Typed fields | Coverage |
| --- | --- | --- | --- |
| `Bash` | shell | command: `command` | Can be routed to the box (macOS, Linux) |
| any other built-in tool | not in the profile | not declared | Unverified |

### zcode

Platforms: macOS, Linux. Delivery: hook-rewrite.

| Tool | Kind | Typed fields | Coverage |
| --- | --- | --- | --- |
| `Bash` | shell | command: `command` | Can be routed to the box (macOS, Linux) |
| any other built-in tool | not in the profile | not declared | Unverified |

### Host UI tools by harness

A host UI tool opens the harness's own window, picker or pane and touches no file,
process or network. Guard admits one by name from the profile, so the user is not asked
to approve a button the harness itself draws. Only profiles built into Guard can declare
them, and no Gauntlet protection case calls one, so the exemption removes no protection
review. A harness that declares none keeps the ordinary MCP review for any tool it sends.

| Harness | Host UI servers | Evidence |
| --- | --- | --- |
| claude-code | 12: `ccd_turn`, `ccd_session`, `ccd_session_mgmt`, `ccd_view`, `ccd_window`, `ccd_sidebar`, `ccd_pr`, `ccd_settings`, `ccd_host`, `ccd_directory`, `ccd_connectors`, `terminal` | Declared in the profile; see [Claude Code app tools](claude-code-app-tools.md). |
| codex | 0 | None declared. No host UI tool from this harness appeared in the approval center's enforcing rows since 2026-11-28, so no exemption is added. |
| cursor | 0 | None declared. No host UI tool from this harness appeared in the approval center's enforcing rows since 2026-11-28, so no exemption is added. |
| devin | 0 | None declared. No host UI tool from this harness appeared in the approval center's enforcing rows since 2026-11-28, so no exemption is added. |
| grok | 0 | None declared. No host UI tool from this harness appeared in the approval center's enforcing rows since 2026-11-28, so no exemption is added. |
| omp | 0 | None declared. No host UI tool from this harness appeared in the approval center's enforcing rows since 2026-11-28, so no exemption is added. |
| opencode | 0 | None declared. No host UI tool from this harness appeared in the approval center's enforcing rows since 2026-11-28, so no exemption is added. |
| qoder | 0 | None declared. No host UI tool from this harness appeared in the approval center's enforcing rows since 2026-11-28, so no exemption is added. |
| zcode | 0 | None declared. No host UI tool from this harness appeared in the approval center's enforcing rows since 2026-11-28, so no exemption is added. |

### Harnesses without a profile: the stated cap

A harness with no built-in profile has no delivery route to Guard's box. Every call it
makes keeps the single review the review model gives it, the route is receipt and
re-issue, which carries no enforcement claim, and its pair reads advisory with the
reason `no_harness_profile` whatever the sandbox setting. The cap holds until a profile
ships for the harness ([ADR 0028](adr/0028-delivery-per-harness.md)).

| Harness | Why delivery is capped |
| --- | --- |
| antigravity | Delivery route not settled; calls keep the single review (receipt and re-issue). |
| cline | Delivery route not settled; calls keep the single review (receipt and re-issue). |
| copilot | Delivery route not settled; calls keep the single review (receipt and re-issue). |
| gemini | Guard installs no tool hook yet, so there is nothing to rewrite; the launcher is the only route. |
| hermes | Delivery route not settled; calls keep the single review (receipt and re-issue). |
| kimi | Its hook can deny or allow a call but cannot replace its input, so a call cannot be sent to the box. |
| openclaw | Delivery route not settled; calls keep the single review (receipt and re-issue). |
| pi | Shares Oh My Pi's extension, which runs a receipt in place, and has no profile of its own; callers use the `omp` profile. |

<!-- harness-tool-coverage:end -->

## Contributing a profile

See [Contribute a harness profile](extensions/harness-profile-contributing.md).
