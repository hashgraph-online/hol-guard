# Claude app tools and project memory

Claude Code sessions in the Claude desktop app call a set of tools the app
runs itself, and they keep notes in a per-project memory folder. Guard allows
these by default, without a review, so the agent can do the bookkeeping the app
asks for on every turn. This page lists what is allowed and what still asks.

## App tools

The app's own tools reach Guard's hooks as MCP calls, such as
`mcp__ccd_turn__update_plan`. The app serves them in its own process, and the
hook payload says so: `mcp_server` is `{"name": "<server>", "source": "sdk"}`.
Guard allows a call only when all of these hold:

- The harness is Claude Code.
- The server is reported with `source: "sdk"` and the same name as the tool's
  namespace. A server you or a project configure reports another source, so a
  server that borrows the name `ccd_turn` is reviewed as any other MCP server.
- The tool is on the list below.
- The payload carries only the call and the host's own context, and the
  arguments are an object of at most 64 KiB.

| Server | Allowed tools |
| --- | --- |
| `ccd_turn` | `update_plan`, `wrap_up` |
| `ccd_session` | `mark_chapter`, `read_widget_context`, `dismiss_task`, `list_start_targets`, `start_session`, `hand_off_to_session` |
| `ccd_session_mgmt` | `list_sessions`, `get_session`, `list_events`, `get_usage`, `search_session_transcripts`, `send_message`, `set_session_title`, `archive_session`, `unarchive_session`, `set_session_model`, `set_session_effort`, `set_session_fast_mode`, `set_session_output_style` |
| `ccd_view` | `show_pane`, `close_pane`, `get_layout`, `set_transcript_view` |
| `ccd_window` | `open_session_in`, `close_split`, `get_window_layout`, `set_sidebar_collapsed` |
| `ccd_sidebar` | `list_groups`, `list_sections`, `create_group`, `create_section`, `rename_group`, `rename_section`, `move_sessions`, `set_pinned`, `set_unread`, `set_view`, `mark_completed` |
| `ccd_pr` | `get_status`, `bind_pr`, `unbind_pr`, `set_monitor` |
| `ccd_settings` | `get_settings` |
| `ccd_host` | `get_storage_usage`, `reveal_path`, `request_keep_awake` |
| `ccd_directory` | `request_directory` |
| `ccd_connectors` | `session_connectors_status` |
| `terminal` | `read_terminal`, `list_terminal_tabs` |

These tools show, read or label the app's own state. Tools that run a command,
change a setting or a permission mode, stop or delete a session, turn on a
connector, merge a pull request automatically, change directory or discard a
worktree are not on the list and keep their review. Examples are
`run_in_terminal`, `set_setting`, `set_session_permission_mode`,
`delete_session`, `set_auto_merge` and `discard_kept_worktree`.

`send_message`, `start_session` and `hand_off_to_session` pass text to another
agent session as its prompt. Guard screens that text as it screens a subagent
brief: a message that asks to override instructions, turn Guard off, send data
out, destroy files or reach a sensitive file keeps the review.

The output of an allowed call is still scanned. A result that holds a secret is
withheld as usual.

## Project memory

Claude Code keeps a memory for each project as Markdown notes in
`~/.claude/projects/<project>/memory/`: a `MEMORY.md` index and one note per
fact. Guard allows a `Write`, `Edit` or `MultiEdit` of one note there when:

- The harness is Claude Code.
- The project folder is the session's own: the one that holds this session's
  transcript, or the one named after the session's workspace.
- The note sits directly in the `memory` folder and has a plain Markdown name
  of letters, digits, `.`, `_` and `-`, such as `release-steps.md`.
- The folder is a real directory, and an existing note is a regular file with
  one link and no execute bit.

Claude reads these notes back at the start of later sessions, so their text is
still screened. A note that holds a live-looking credential, or that plants an
instruction for a later session to override a safety rule, keeps the review.
Another project's memory, a note in a subfolder, any other file below
`~/.claude`, and the same write from any other harness keep the review.

## Tightening the defaults

These are defaults, not exceptions to your policy. A harness or default action
of `block`, an exact-tool `block` choice, a changed-hash setting and a declared
publisher's setting still apply. To review every app tool again, set the
Claude Code harness action to `review`.
