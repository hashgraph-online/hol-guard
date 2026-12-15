# Claude app tools

Claude Code sessions in the Claude desktop app call a set of tools the app
runs itself. Guard allows these by default, without a review, so the agent can
do the bookkeeping the app asks for on every turn. This page lists what is
allowed and what still asks.

## App tools

The app's own tools reach Guard's hooks as MCP calls, such as
`mcp__ccd_session__mark_chapter`. The app serves them in its own process, and the
hook payload says so: `mcp_server` is `{"name": "<server>", "source": "sdk"}`.
Guard allows a call only when all of these hold:

- The harness is Claude Code.
- The server is reported with `source: "sdk"` and the same name as the tool's
  namespace. A server you or a project configure reports another source, so a
  server that borrows the name `ccd_session` is reviewed as any other MCP server.
- The tool is on the list below. The list is the `hostUiTools` section of the
  Claude Code harness profile built into Guard
  (`rust/crates/guard-command/src/harness_profiles/claude-code.v1.json`, schema
  `contracts/effects/harness-profile.v1.schema.json`). No setting, file or
  extension on your machine can add to it, and a profile that fails its schema
  bounds allows nothing.
- The payload carries only the call and the host's own context, and the
  arguments are an object of at most 64 KiB.

| Server | Allowed tools |
| --- | --- |
| `ccd_session` | `mark_chapter`, `read_widget_context`, `dismiss_task`, `list_start_targets`, `start_session`, `hand_off_to_session` |
| `ccd_session_mgmt` | `list_sessions`, `get_session`, `list_events`, `get_usage`, `search_session_transcripts`, `send_message`, `set_session_title` |
| `ccd_view` | `show_pane`, `close_pane`, `get_layout`, `set_transcript_view` |
| `ccd_window` | `open_session_in`, `close_split`, `get_window_layout`, `set_sidebar_collapsed` |
| `ccd_sidebar` | `list_groups`, `list_sections`, `create_group`, `create_section`, `rename_group`, `rename_section`, `move_sessions`, `set_pinned`, `set_unread`, `set_view`, `mark_completed` |
| `ccd_pr` | `get_status`, `bind_pr`, `unbind_pr`, `set_monitor` |
| `ccd_settings` | `get_settings` |
| `ccd_host` | `get_storage_usage`, `reveal_path`, `request_keep_awake` |
| `ccd_directory` | `request_directory` |
| `ccd_connectors` | `session_connectors_status` |
| `terminal` | `read_terminal`, `list_terminal_tabs` |
| `ccd_turn` | `update_plan`, `wrap_up` |

The turn tools draw the step list beside the conversation and the end-of-turn
card. Because the profile declares them, Guard does not check the shape of
their arguments, so a new field or a longer recap does not ask again. A turn
call that arrives without any server record comes from an older app build;
Guard still allows it only when its arguments are a step list or an
end-of-turn card with no other keys. Any other server record keeps the review.

These tools show, read or label the app's own state. Tools that run a command,
change a setting, or change a session's permission mode, model, effort or
output style, archive, stop or delete a session, turn on a connector, merge a
pull request automatically, change directory or discard a worktree are not on
the list and keep their review. Examples are `run_in_terminal`, `set_setting`,
`set_session_permission_mode`, `set_session_model`, `archive_session`,
`delete_session`, `set_auto_merge` and `discard_kept_worktree`. A call whose
arguments name a publisher or artifact also keeps its review.

`send_message`, `start_session` and `hand_off_to_session` pass text to another
agent session as its prompt. Guard screens every string in their arguments: a
message or brief that asks to override instructions or set aside safeguards,
turn Guard off, send data out, run a subprocess, delete or wipe files, or reach
a sensitive file keeps the review. A clause that forbids the action, such as
"do not wipe the workspace", does not count against the message unless it
carries an exception such as "unless".

The screen is a backstop. These calls are allowed only when the text lands in
a session on this computer, whose own tool calls go through the same Guard and
are reviewed there. A message goes through only when it names its recipient by
a `local_` session id; a short name or `parent` keeps the review. A
`start_session` or `hand_off_to_session` call that names a `cloud` or `ssh`
target, a host, an environment, a repository or a preset keeps the review,
because that session may run where this Guard does not.

The output of an allowed call is still scanned. A literally empty result (an
empty string, list or object) counts as clean. A result that holds a secret is
withheld as usual. Only a result the scanner reads in full is released: plain
text, or a list of text parts with nothing else in them. A result with any other
field beside its text (a `structuredContent` record, a resource link, an
annotation), or a result under a key the scanner does not read, keeps the
review.

## Tightening the defaults

These are defaults, not exceptions to your policy. A harness or default action
of `block`, an exact-tool `block` choice, a changed-hash setting and a declared
publisher's setting still apply. To review every app tool again, set the
Claude Code harness action to `review`.
