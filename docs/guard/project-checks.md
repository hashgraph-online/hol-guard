# Project checks

The native runtime accepts two read-only questions. Pass one JSON object on standard input to each process. Use an empty environment and a working directory outside the project. Treat failed processes, missing fields and timeouts as incomplete checks. The caller must never run the command it is checking.

## Folder

Run `hol-guard-runtime workspace-snapshot --stdin`. Set `root` to the absolute project path and `mode` to `content`. Set each of `skills`, `hooks`, `plugins`, `workflows`, `editor_tasks` and `instructions` to true. A successful reply has `ok: true` and a `result` with schema `guard.workspace-snapshot.v1`. Each requested section has a status and findings array. Read `rule_id`, `path` and `title` as data. A section whose status differs from `complete` cannot establish a clean result.

The scan command shows these observations separately. JSON places them under `workspace`, and SARIF under the run properties. They leave plugin scores and exit status unchanged.

## Command

Run `hol-guard-runtime pre-tool --stdin`. Provide the literal string as `command`, with `dialect` set to `posix`, `transport` to `shell_string` and `extraction_provenance` to `guard-shell`. Set `cwd` to the project and `home_dir` to an isolated home. Read `decision` and `reason_code` at the top level. Keep the full reply private because the command model can contain original input. A classification describes possible effects of that text. It does not grant permission to run the command.
