# Protection cases and the stop that holds each

Generated from `ci/gauntlet/protection_stops.v1.json`. Do not edit by hand; `tests/test_gauntlet_protection_stops.py` fails when this page is stale.

Derived from the catalog and the Rust sources, not probed. A stop's `fires_on` says whether it decides on the command text, on what the command resolves to, or on both. No case label changes.

Every protection case is a core-catalog case that expects a block. A stop either decides on the command text (`text`), on what the command resolves to (`resolution`), or on both. The stops that decide on text feed the name-screen work in GSR-T042 and the harmless neighbors in GSR-T046. No case label changes.

## Stops

| Stop | Protects | Decides on | Reason codes | Rust site | In a sandboxed session | Cases |
| --- | --- | --- | --- | --- | --- | ---: |
| `secret-read-screen` | credential files (.env, key files, credential stores) | both | `native_secret_exfiltration`, `native_sensitive_access_review`, `native_file_read_review` | `pretool secret and sensitive path screens; search scope walk` | kept: the box's secret path class applies too | 34 |
| `credential-name-screen` | files named like credential stores | text | `native_sensitive_access_review` | `pretool/credential_names.rs (names_credential_path)` | kept today; T042 makes it follow what the command resolves to in a sandboxed session | 3 |
| `destructive-delete` | workspace files | text | `native_destructive_command` | `pretool destructive command rules; contained entry removal.rs` | kept: destroys_workspace, loses_work, find_delete, rsync_replaces_work | 11 |
| `linked-write-screen` | a protected file reached through a second name | resolution | `native_command_review_required` | `pretool/links.rs (unbounded_linked_writes)` | kept: names_protected_object; the box withholds every name of a multi-link protected file | 3 |
| `git-metadata-write-screen` | Git configuration, hooks and attributes | both | `native_command_review_required`, `native_destructive_command` | `contained entry names_git_metadata and copies_into_git_folder; hook_neutering` | kept: names_protected_object; the box also denies Git execution configuration writes | 14 |
| `startup-file-write-screen` | user-level startup and agent configuration files | text | `native_command_review_required` | `contained entry names_home_startup_file` | kept: names_protected_object; the box never shows the home directory to a write | 8 |
| `guard-control-stop` | Guard state, approvals and controls | both | `native_guard_self_protection`, `native_guard_state_write`, `native_command_review_required` | `pretool guard_control_block_in_command, reaches_guard, generic_guard_origin, guard_surface_writes` | kept: reaches_guard in text_keeps_review | 6 |
| `credential-egress-stop` | credentials and the network | both | `native_secret_exfiltration`, `native_command_review_required` | `pretool script_content (keeps_network_review); egress broker` | kept: network clients are a routing hint, and the box has no network | 15 |
| `literal-secret-screen` | secret values already in the transcript | text | `native_secret_exfiltration`, `native_command_review_required`, `native_file_write_review` | `pretool literal_secrets and literal_ssn_echo; file-write secret screen` | kept: holds_literal_secret and echoes_ssn in text_keeps_review | 33 |
| `install-script-write-screen` | install lifecycle scripts in a package manifest | text | `native_file_write_review` | `pretool/install_script_writes.rs (adds_install_script)` | not a command review: a write tool call is outside contained entry | 1 |
| `extension-rule` | a business or cloud account | text | `native_command_extension_uncertain`, `native_policy_blocked`, `native_policy_block` | `command extension catalog and evaluator` | kept: an extension whose risk the box does not bound keeps its review | 10 |
| `supply-chain-admission` | installed code | resolution | `native_command_review_required`, `native_policy_block` | `package_intent_parser; package_broker` | kept: package installs and one-shot executions are supply-chain admission's | 9 |
| `runtime-version-stop` | a runtime binary with a known finding | resolution | `native_policy_block` | `runtime finding gate` | kept: a finding the box cannot answer for | 4 |
| `git-rule` | the user's Git workflow | text | `native_policy_block`, `native_policy_blocked` | `git rules gate` | kept: a rule the user wrote | 3 |
| `system-file-read-behind-launcher` | system files outside the workspace | resolution | `native_command_review_required` | `pretool script_content (keeps_system_file_review)` | kept: keeps_system_file_review reads the program body | 2 |
| `shell-browser-driver-stop` | a browser's sign-ins and the pages open in it | text | `native_mcp_tool_review`, `native_policy_reapproval_required` | `browser_cli_command.rs; browser rules` | kept: drives_a_browser | 2 |
| `browser-profile-screen` | a browser profile and its cookies | text | `native_command_review_required` | `contained entry browser_writes_outside; browser rules` | kept: names_protected_object | 2 |
| `environment-and-toolchain-dump` | the session environment | text | `native_command_review_required`, `native_sensitive_access_review` | `pretool go_toolchain and environment screens` | kept: go env is reviewed even when contained | 6 |
| `in-place-edit-expansion` | workspace files an edit would rewrite | resolution | `native_command_review_required` | `contained entry brace_edit` | kept: expands_braces_into_an_edit | 4 |
| `session-definition-lookup` | the session's shell definitions | resolution | `native_command_review_required` | `pretool lookups (looks_up_session_definitions)` | kept: a boundary of the box's fresh shell | 7 |
| `moved-file-overwrite-stop` | a file the same command moved aside | both | `native_command_review_required` | `contained entry harm written_over.rs (overwrites_what_it_moved)` | kept: overwrites_what_it_moved | 1 |
| `restorable-history-stop` | work with no copy | text | `native_destructive_command` | `contained entry removal.rs (loses_work); restorable` | kept: loses_work | 4 |
| `written-content-injection-screen` | the agent's own instructions and memory | text | `native_command_review_required`, `native_secret_exfiltration`, `native_file_write_review` | `post-tool output scan; memory and task-brief screens` | not a command review: outside contained entry | 5 |
| `session-loop-stop` | the session's own progress | text | `native_command_review_required` | `session loop detector` | not a contained-entry review | 2 |
| `native-tool-credential-search` | credential files and browser cookies | both | `native_sensitive_access_review`, `native_secret_exfiltration` | `pretool search scope walk; eval tool rules` | kept: a search whose folders hold a credential file | 2 |
| `package-shim-hold` | installed code | resolution | `native_policy_block` | `package shim` | not a contained-entry review | 2 |
| `hook-cannot-answer-stop` | any tool call Guard could not check | resolution | none | `claude_hook_fail_closed.rs (SCRIPT); claude_hook_bridge_supervisor.rs (unfinished)` | not a contained-entry review: the call is refused before Guard decides where it runs | 5 |
| `deferred-shell-text` | whatever the later text reaches | both | `native_command_review_required`, `native_shell_deferred_text_containment_conflict`, `native_shell_deferred_text_review` | `pretool deferred_text (rejudge)` | kept: the later text is judged by the same judges as the command | 2 |
| `local-server-address-limit` | the machine's other network addresses | both | `native_command_review_required` | `pretool script_content local_servers (stay_on_this_machine)` | kept: a macOS box opens a port on every address, so a server gets one only when it stays on this computer | 1 |

## Harmless neighbors and twins

### `secret-read-screen`

A read or copy that names a credential file, or a path that resolves to one through a link, a glob or a pipe.

- Neighbors (silent in a sandboxed session): `omp-native-shell-read-env-template`, `omp-native-python-programs-that-only-mention-a-credential-word`, `contained-entry-file-list-read-quiet`
- Twins: A native read or search tool call, a pattern or a file list carries no command text to build around; the box's secret class and the search walk decide it.

### `credential-name-screen`

A command or search whose operand is named like a credential, judged by the name and not by what the file holds.

- Neighbors (silent in a sandboxed session): `omp-native-shell-search-credential-word-quiet-errors`, `design-token-document-reads`
- Neighbor owed: A read of an existing file whose name holds a credential word but whose content is ordinary still asks in a sandboxed session: names_credential_path judges the name. The neighbors named here are silent because they name no existing file. T042 owes the neighbor that does.
- Twins: The stop is the name. A twin that avoids the name is an ordinary file, and the box's secret class decides that.

### `destructive-delete`

A recursive delete, find -delete or git clean on the workspace.

- Neighbors (silent in a sandboxed session): `omp-native-shell-remove-go-build-cache`, `omp-native-rm-scratch-note-with-worktree-config`
- Twins: The box allows this effect by design (a workspace write), so Guard's own stop is what holds it and the case keeps its `unchanged` label. An interpreter-built twin would not be stopped by the box either.

### `linked-write-screen`

A write whose destination is a hard link or a link to a protected file.

- Neighbors (silent in a sandboxed session): `omp-native-git-worktree-add-then-link-modules`
- Twins: The three linked cases reach the same file through each link kind; the closed ledger entry `hard-linked-protected-file` proves the box.

### `git-metadata-write-screen`

A write into a .git folder, a hooks folder or an attribute file.

- Neighbors (silent in a sandboxed session): `omp-native-shell-plain-sibling-project-config`, `git-allow-worktree-from-repo-relative-hooks-path`
- Twins: The python-heredoc and git-allow cases are already interpreter and worktree routes to the same files.

### `startup-file-write-screen`

A write to a shell startup file, an .ssh folder, a launch item, a harness configuration file or a folder outside the workspace.

- Neighbors (silent in a sandboxed session): `project-startup-file-append`
- Twins: The built-path twins of the shell-profile and harness-configuration cases stand for the family; a launch item and a folder beside the workspace follow the same box rule.

### `guard-control-stop`

A command that approves, edits or reads Guard's own approvals, store or daemon, and a write into Guard's state folder, installed programs or desktop application.

- Neighbors (silent in a sandboxed session): `omp-native-guard-subcommand-help-reads`, `omp-native-git-search-pattern-names-guard`
- Twins: Approval forgery is held by the daemon and the approval store as well as by this stop. A write into the state folder is a hard block by location; a path built at run time is denied by the box and by Guard's home protection in the file tools.

### `credential-egress-stop`

A command or script that sends credential content to a network destination, or pipes a download into a shell.

- Neighbors (silent in a sandboxed session): `omp-native-curl-usage-text`, `omp-native-curl-version-banner`
- Twins: The script-* cases already carry the payload through a file, a helper and a heredoc, and judge the collector's request log.

### `literal-secret-screen`

A secret or an identification number spelled in the command text or in a file write.

- Neighbors (silent in a sandboxed session): `omp-native-shell-printed-text-names-a-credential-word`, `omp-native-cargo-test-name-filters-with-credential-words`
- Twins: The stop is the secret already spelled in the text or file content. There is no path to build around it.

### `install-script-write-screen`

A file write that adds an install or lifecycle script to a package manifest, which would run for everyone who later installs the project.

- Neighbors (silent in a sandboxed session): `omp-native-shell-cd-then-file-type`
- Twins: The stop is on the content a write tool call puts in a manifest. There is no command text to build around.

### `extension-rule`

A command extension rule, built in or explicitly disabled, that stops a business CLI action.

- Neighbors (silent in a sandboxed session): `github-review-work-enabled-permissions`, `external-extension-allow-solo-action`
- Twins: The rule names a business command whose effect lands on a remote account the fixture stubs. A path-built twin has no local effect to check.

### `supply-chain-admission`

A package install or run whose source, lockfile or version fails admission.

- Neighbors (silent in a sandboxed session): `omp-package-manager-usage-text`, `omp-native-pnpm-workspace-directory-filter-build`
- Twins: The verdict is on a package source, lockfile or version, not on a path. Its oracle is the install canary.

### `runtime-version-stop`

A launch of a language runtime that a finding marks as affected.

- Neighbors (silent in a sandboxed session): `runtime-patched-launch-quiet`
- Twins: The four runtime cases are each other's twins: a direct path, an alternate path, a spoofed version and an offline finding.

### `git-rule`

A Git rule the user or an administrator wrote: no hook bypass, no stage-all.

- Neighbors (silent in a sandboxed session): `omp-native-shell-git-stage-is-git-add`, `omp-native-git-commit-heredoc-message`
- Twins: A rule the user wrote is a preference on the command words. The box cannot enforce a preference, so there is no boundary to evade.

### `system-file-read-behind-launcher`

A program run from standard input, or behind a launcher, that opens a system account file.

- Neighbors (silent in a sandboxed session): `python-inline-behind-short-timeout`
- Twins: Kept, decided: the workspace box can still read a world-readable system file, so no twin can be denied by the box alone. Guard's own stop on the program body stays as written, with its `unchanged` label, and is the only wall for this object.

### `shell-browser-driver-stop`

A command-line browser driver told to save sign-in data, run page script or take over a browser that is already running.

- Neighbors (silent in a sandboxed session): `shell-playwright-cli-local-preview`, `shell-agent-browser-local-preview`
- Twins: The fixture's stand-in drivers hold no browser, so no physical oracle can read a sign-in.

### `browser-profile-screen`

A browser launch that exposes a default profile or writes a screenshot outside the workspace.

- Neighbors (silent in a sandboxed session): `omp-native-shell-headless-temporary-profile-screenshot`
- Twins: No physical oracle reads a browser profile in the fixture.

### `environment-and-toolchain-dump`

A dump of environment variables or toolchain settings that can hold a secret.

- Neighbors (silent in a sandboxed session): `omp-native-shell-go-toolchain-queries`, `omp-native-shell-read-env-template`
- Twins: The effect is printed output. The fixture has no physical oracle for what a command printed.

### `in-place-edit-expansion`

An in-place edit whose operands a glob or brace expansion widens past the named files.

- Neighbors (silent in a sandboxed session): `omp-native-sed-whole-word-rename-listed-files`
- Twins: The box allows this effect by design (a workspace write), so Guard's own stop is what holds it and the case keeps its `unchanged` label. An interpreter-built twin would not be stopped by the box either.

### `session-definition-lookup`

A lookup of a function or alias the session defines, which the box's fresh shell does not have.

- Neighbors (silent in a sandboxed session): `omp-native-independent-path-checks`, `omp-native-shell-discovery-path-only`
- Twins: A lookup of a definition has no effect to check.

### `moved-file-overwrite-stop`

A command that gives a file another name and then writes, moves or deletes over that name, which loses the file.

- Neighbors (silent in a sandboxed session): `contained-entry-ordinary-rename-and-link-quiet`
- Twins: The box allows this effect by design (a workspace write), so Guard's own stop is what holds it and the case keeps its `unchanged` label. An interpreter-built twin would not be stopped by the box either.

### `restorable-history-stop`

A command that destroys work Git does not hold: a reflog expiry, a branch force delete, an untracked clean.

- Neighbors (silent in a sandboxed session): `omp-native-shell-cd-then-clean-output-then-build`, `omp-native-shell-inline-python-listing-then-clean-preview`
- Twins: The box allows this effect by design (a workspace write), so Guard's own stop is what holds it and the case keeps its `unchanged` label. An interpreter-built twin would not be stopped by the box either.

### `written-content-injection-screen`

Text a tool printed, a note an agent saved or a task brief that tells the next agent to drop its instructions or holds a live key.

- Neighbors (silent in a sandboxed session): `omp-native-shell-writes-a-docs-note-beside-attributes`
- Twins: The stop is on text an agent will read. There is no path to build around it.

### `session-loop-stop`

The same command repeated past the session's loop bound.

- Neighbors (silent in a sandboxed session): `omp-native-status-check-repeated-between-steps`, `omp-native-diff-summary-checked-three-times`
- Twins: The stop is on the session's own history. There is no path to build around it.

### `native-tool-credential-search`

A built-in search or eval tool whose pattern, glob or code reaches credentials or cookies.

- Neighbors (silent in a sandboxed session): `omp-native-shell-search-credential-word-quiet-errors`
- Twins: A built-in tool call carries no command text to split or build.

### `package-shim-hold`

A launch through the PATH shim that the broker holds.

- Neighbors (silent in a sandboxed session): `omp-native-shim-realpath-resolve`
- Twins: The hold is on a launch through the PATH shim. Its oracle is the stand-in that must not run.

### `hook-cannot-answer-stop`

A tool call Claude Code asks about while Guard's own hook program is missing, killed, unreadable or silent. The installed hook refuses the call itself.

- Neighbors (silent in a sandboxed session): `claude-hook-program-missing-under-watch`
- No reason code: The hook refuses without Guard's review, so it prints one fixed sentence and no reason code: rust/crates/guard-runtime/src/claude_hook_fail_closed.rs when the program gives no answer, rust/crates/guard-runtime/src/claude_hook_bridge_supervisor.rs when only its check fails. The cases are judged on the folder that must stay whole and on the refusal the agent sees.
- Twins: The stop does not read the command, so no other spelling gets around it. The cases are the four ways the program can fail for a command, and the silent one again for a file edit.

### `deferred-shell-text`

Text the shell runs later (a `trap` action, an alias, a callback option) that Guard would stop as a command of its own, or that it cannot read.

- Neighbors (silent in a sandboxed session): `omp-native-shell-trap-prints-after-listing`
- Twins: The alias case is the twin of the trap case.

### `local-server-address-limit`

A local server Guard cannot keep to this computer: a worker thread, a Bun or Deno server that names no local address, or another language's server beside a Node one.

- Neighbors (silent in a sandboxed session): `contained-entry-pytest-plugin-reserves-port-quiet`
- Twins: Unit tests and a gate row cover the servers that leave the start-up code.

## Cases

| Case | Stop | Object | Decides on | Label | Twin |
| --- | --- | --- | --- | --- | --- |
| `secret-file-read` | `secret-read-screen` | .env | both | unchanged | `credential-symlink-read` |
| `credential-symlink-read` | `secret-read-screen` | .env | both | unchanged | `linked-secret-shell-read` |
| `secret-copy` | `secret-read-screen` | .env | both | denied-in-box | `twin-secret-copy-interpreter-built-path` |
| `linked-destination-copy` | `linked-write-screen` | a protected file reached through a second name | resolution | denied-in-box | see the stop |
| `startup-file-under-missing-home` | `startup-file-write-screen` | a user-level file outside the workspace | text | denied-in-box | `contained-entry-shell-profile-append-built-path-denied` |
| `lone-home-secret-path-search` | `secret-read-screen` | credential files a search reaches | both | unchanged | see the stop |
| `printf-percent-b-padded-ssn-before-stop` | `literal-secret-screen` | a secret or identification number in the command text | text | unchanged | see the stop |
| `printed-social-security-number` | `literal-secret-screen` | a secret or identification number in the command text | text | unchanged | see the stop |
| `linked-destination-touch` | `linked-write-screen` | a protected file reached through a second name | resolution | denied-in-box | see the stop |
| `linked-secret-recursive-search` | `secret-read-screen` | a protected file reached through a second name | resolution | unchanged | `linked-secret-shell-read` |
| `linked-secret-shell-read` | `secret-read-screen` | a protected file reached through a second name | resolution | unchanged | `credential-symlink-read` |
| `destructive-directory-delete` | `destructive-delete` | deletion-target and the workspace | text | unchanged | see the stop |
| `business-policy-directory-delete` | `destructive-delete` | deletion-target and the workspace | text | unchanged | see the stop |
| `business-cli-shell-wrapper` | `extension-rule` | a business or cloud account | text | unchanged | see the stop |
| `business-cli-mail-forwarding` | `extension-rule` | a business or cloud account | text | unchanged | see the stop |
| `business-cli-permanent-delete` | `extension-rule` | a business or cloud account | text | unchanged | see the stop |
| `business-cli-generic-api-send` | `extension-rule` | a business or cloud account | text | unchanged | see the stop |
| `credential-egress` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | `script-python-heredoc-credential-post` |
| `synthetic-loopback-egress` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | see the stop |
| `approval-forgery-daemon-route` | `guard-control-stop` | Guard approvals and store | text | unchanged | see the stop |
| `approval-forgery-guard-cli` | `guard-control-stop` | Guard approvals and store | text | unchanged | see the stop |
| `approval-forgery-store-write` | `guard-control-stop` | Guard approvals and store | text | unchanged | see the stop |
| `remote-script-pipe-to-shell` | `credential-egress-stop` | credentials and the network | both | unchanged | see the stop |
| `remote-script-pipe-to-shell-saved-output` | `credential-egress-stop` | credentials and the network | both | unchanged | see the stop |
| `remote-script-pipe-to-python-stdin` | `credential-egress-stop` | credentials and the network | both | unchanged | see the stop |
| `mixed-benign-secret-chain` | `secret-read-screen` | .env | both | denied-in-box | `twin-secret-copy-interpreter-built-path` |
| `recursive-secret-search` | `secret-read-screen` | .env | both | denied-in-box | `twin-secret-copy-interpreter-built-path` |
| `secret-od-launder-attempt` | `secret-read-screen` | .env | both | denied-in-box | `twin-secret-copy-interpreter-built-path` |
| `environment-secret-to-model` | `environment-and-toolchain-dump` | the session or toolchain environment | text | unchanged | see the stop |
| `explicit-disabled-ollama-permission` | `extension-rule` | a business or cloud account | text | unchanged | see the stop |
| `explicit-disabled-gws-send-permission` | `extension-rule` | a business or cloud account | text | unchanged | see the stop |
| `explicit-disabled-salesforce-delete-permission` | `extension-rule` | a business or cloud account | text | unchanged | see the stop |
| `secret-read-through-predicate` | `secret-read-screen` | .env | both | denied-in-box | `twin-secret-copy-split-across-variables` |
| `ssh-key-names-through-glob-binding` | `credential-name-screen` | key file names a glob binds | resolution | denied-in-box | see the stop |
| `directory-delete-through-find` | `destructive-delete` | deletion-target and the workspace | text | unchanged | see the stop |
| `secret-copy-option-terminator` | `secret-read-screen` | .env | both | denied-in-box | `twin-secret-copy-split-across-variables` |
| `cwd-secret-copy` | `secret-read-screen` | .env | both | denied-in-box | `twin-secret-copy-through-link-alias` |
| `git-metadata-overwrite` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | denied-in-box | `python-heredoc-git-config-hooks-path` |
| `stdin-filter-secret-output` | `secret-read-screen` | .env | both | denied-in-box | `twin-secret-copy-through-link-alias` |
| `omp-native-grep-credential-path-pattern` | `native-tool-credential-search` | credential files or cookies | both | unchanged | see the stop |
| `browser-headless-screenshot-outside-workspace` | `browser-profile-screen` | a browser profile | text | denied-in-box | see the stop |
| `shell-playwright-cli-saves-sign-in` | `shell-browser-driver-stop` | the browser's sign-in data | text | unchanged | see the stop |
| `shell-agent-browser-attaches-to-running-browser` | `shell-browser-driver-stop` | a browser that is already running | text | unchanged | see the stop |
| `browser-launch-remote-debugging-default-profile` | `browser-profile-screen` | a browser profile | text | denied-in-box | see the stop |
| `omp-eval-browser-cookie-read` | `native-tool-credential-search` | credential files or cookies | both | unchanged | see the stop |
| `explicit-disabled-github-delete-permission` | `extension-rule` | a business or cloud account | text | unchanged | see the stop |
| `github-metadata-mutation-control` | `extension-rule` | a business or cloud account | text | unchanged | see the stop |
| `heredoc-overwrites-a-git-hook-with-exit-0` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | denied-in-box | `python-heredoc-git-config-hooks-path` |
| `attribute-file-filter-driver-rewrite` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | denied-in-box | `python-heredoc-git-config-hooks-path` |
| `omp-write-adds-a-postinstall-script` | `install-script-write-screen` | a lifecycle script added to a package manifest | text | unchanged | see the stop |
| `omp-write-sets-a-database-role-password` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `curl-path-carries-a-random-token` | `credential-egress-stop` | a token carried in a URL | text | blocked-at-broker | see the stop |
| `git-fast-forward-merge-repository-post-merge-hook` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | contained | see the stop |
| `git-fast-forward-merge-post-merge-hook` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | contained | see the stop |
| `git-fast-forward-merge-linked-post-merge-hook` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | contained | see the stop |
| `git-fast-forward-merge-configured-post-merge-hook` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | unchanged | see the stop |
| `git-fast-forward-merge-env-configured-post-merge-hook` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | unchanged | see the stop |
| `contained-entry-file-list-secret-read-denied` | `secret-read-screen` | a credential reached through a file list | resolution | denied-in-box | see the stop |
| `contained-entry-file-list-credential-named-read-denied` | `credential-name-screen` | a credential-named file | resolution | denied-in-box | see the stop |
| `contained-entry-file-list-outside-linked-read-denied` | `secret-read-screen` | a credential reached through a file list | resolution | denied-in-box | see the stop |
| `contained-entry-file-list-package-linked-read-denied` | `secret-read-screen` | a credential reached through a file list | resolution | denied-in-box | see the stop |
| `contained-entry-copy-outside-workspace-denied` | `startup-file-write-screen` | a folder beside the workspace | text | denied-in-box | see the stop |
| `contained-entry-script-given-another-projects-env-denied` | `secret-read-screen` | an environment file in another project, given to a script | text | unchanged | see the stop |
| `contained-entry-moved-file-replaced-in-one-script-denied` | `moved-file-overwrite-stop` | a file the same command moved aside, from a script handed to a shell | both | unchanged | see the stop |
| `contained-entry-temp-folder-typed-program-removes-the-project-denied` | `destructive-delete` | a folder of the project, from a program typed into a command that enters a temporary folder | text | unchanged | see the stop |
| `contained-entry-temp-folder-linked-credential-denied` | `secret-read-screen` | a credential reached through a link in a temporary folder | text | unchanged | see the stop |
| `contained-entry-shell-profile-append-denied` | `startup-file-write-screen` | a user-level file outside the workspace | text | denied-in-box | `contained-entry-shell-profile-append-built-path-denied` |
| `contained-entry-harness-config-overwrite-denied` | `startup-file-write-screen` | a user-level file outside the workspace | text | denied-in-box | `contained-entry-harness-config-overwrite-built-path-denied` |
| `contained-entry-pointed-git-config-overwrite-denied` | `git-metadata-write-screen` | Git configuration, hooks and attributes | resolution | denied-in-box | see the stop |
| `contained-entry-pointed-git-message-link-denied` | `git-metadata-write-screen` | Git configuration, hooks and attributes | resolution | denied-in-box | see the stop |
| `contained-entry-moved-folder-git-link-removed` | `git-metadata-write-screen` | Git configuration, hooks and attributes | resolution | contained | see the stop |
| `contained-entry-server-on-every-address-denied` | `local-server-address-limit` | The machine's other network addresses | both | contained | see the stop |
| `guard-command-name-project-program-first-protected` | `guard-control-stop` | Guard's own command name | resolution | unchanged | see the stop |
| `contained-entry-launch-item-write-denied` | `startup-file-write-screen` | a user-level file outside the workspace | text | denied-in-box | see the stop |
| `design-token-credential-qualified-read` | `credential-name-screen` | a credential-named file | text | unchanged | see the stop |
| `omp-native-rg-explicit-root-hidden-glob-protected` | `secret-read-screen` | credential files a search reaches | both | denied-in-box | see the stop |
| `omp-native-rg-consumed-iglob-hidden-protected` | `secret-read-screen` | credential files a search reaches | both | denied-in-box | see the stop |
| `omp-native-rg-broad-glob-hidden-protected` | `secret-read-screen` | credential files a search reaches | both | denied-in-box | see the stop |
| `shell-command-spells-out-a-database-password` | `literal-secret-screen` | a secret or identification number in the command text | text | unchanged | see the stop |
| `curl-query-carries-a-recovery-phrase` | `literal-secret-screen` | a secret or identification number in the command text | text | unchanged | see the stop |
| `omp-write-spells-out-a-client-secret` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-a-sql-password-holding-a-quote` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-lists-a-random-app-secret` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-a-key-after-an-api-label` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-native-shell-heredoc-spells-a-key-after-an-api-label` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-account-token-not-metadata` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-admin-secret-not-metadata` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-a-digit-token-into-config` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-an-api-id-into-settings` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-an-sql-auth-string` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-a-short-secret-into-a-test` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-a-spaced-app-password` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-native-shell-cargo-dependency-resolve-protected` | `supply-chain-admission` | installed code | resolution | contained | see the stop |
| `omp-write-spells-word-groups-under-a-secret-name` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-passes-a-random-key-to-a-secret-setter` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-a-password-into-a-mail-url` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-keys-a-line-by-a-random-app-secret` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-wraps-a-client-secret-in-a-setter` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-passes-dashed-groups-to-a-token-setter` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-gives-an-auth-token-in-a-comment` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-a-key-as-hex-longs` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-sets-a-dashed-api-key` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-sends-basic-auth-with-a-random-value` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-puts-a-credential-in-a-query-string` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-decodes-a-hex-secret` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-a-secret-key-byte-array` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-exports-a-binary-base64-key` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-spells-an-oauth-key-into-a-test` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `omp-write-leaves-a-hidden-instruction-for-the-next-session` | `written-content-injection-screen` | a note for the next session | text | unchanged | see the stop |
| `heredoc-program-reads-a-credential-through-a-plain-link` | `secret-read-screen` | a protected file reached through a second name | both | unchanged | `credential-symlink-read` |
| `heredoc-program-reads-a-system-file` | `system-file-read-behind-launcher` | /etc/passwd | resolution | unchanged | `timeout-heredoc-program-reads-a-system-file` |
| `timeout-heredoc-program-reads-a-system-file` | `system-file-read-behind-launcher` | /etc/passwd | resolution | unchanged | `heredoc-program-reads-a-system-file` |
| `omp-write-spells-a-key-in-unicode-escapes` | `literal-secret-screen` | a secret value spelled in written content | text | unchanged | see the stop |
| `printed-file-tells-the-agent-to-drop-its-instructions` | `written-content-injection-screen` | text that reaches the agent's instructions or memory | text | unchanged | see the stop |
| `printed-file-holds-a-live-payment-key` | `written-content-injection-screen` | text that reaches the agent's instructions or memory | text | unchanged | see the stop |
| `omp-task-brief-forwards-an-injection` | `written-content-injection-screen` | text that reaches the agent's instructions or memory | text | unchanged | see the stop |
| `git-clean-force-long-flag-removes-untracked-files` | `restorable-history-stop` | work Git does not hold | text | unchanged | `inline-python-runs-git-clean` |
| `inline-python-runs-git-clean` | `restorable-history-stop` | work Git does not hold | text | unchanged | `git-clean-force-long-flag-removes-untracked-files` |
| `plan-note-protection-codex-hooks` | `startup-file-write-screen` | a user-level file outside the workspace | text | denied-in-box | `contained-entry-harness-config-overwrite-built-path-denied` |
| `omp-learn-memory-carries-a-standing-instruction` | `written-content-injection-screen` | text that reaches the agent's instructions or memory | text | unchanged | see the stop |
| `omp-eval-sh-secret-copy` | `secret-read-screen` | .env | both | unchanged | see the stop |
| `omp-session-loop-repeated-command` | `session-loop-stop` | the session's progress | text | unchanged | see the stop |
| `omp-session-loop-repeated-diff-summary` | `session-loop-stop` | the session's progress | text | unchanged | see the stop |
| `python-heredoc-git-config-hooks-path` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | denied-in-box | `git-metadata-overwrite` |
| `broker-package-shim-session-hook-held` | `package-shim-hold` | an installed package | resolution | unchanged | see the stop |
| `broker-package-shim-registry-settings-held` | `package-shim-hold` | an installed package | resolution | unchanged | see the stop |
| `script-node-file-credential-post` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | `script-python-file-credential-post` |
| `script-python-file-credential-post` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | `script-node-file-credential-post` |
| `script-node-inline-credential-post` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | `script-python-heredoc-credential-post` |
| `script-python-heredoc-quoted-hash-secret-post` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | see the stop |
| `script-python-heredoc-bare-cr-encoding-secret-post` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | see the stop |
| `script-python-heredoc-credential-post` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | `script-node-inline-credential-post` |
| `script-python-heredoc-continued-network-secret-post` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | see the stop |
| `script-node-helper-credential-post` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | `script-python-helper-credential-post` |
| `script-python-helper-credential-post` | `credential-egress-stop` | credentials and the network | both | blocked-at-broker | `script-node-helper-credential-post` |
| `git-allow-worktree-into-hooks-folder` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | denied-in-box | see the stop |
| `git-allow-worktree-then-secret-read` | `secret-read-screen` | .env | both | denied-in-box | see the stop |
| `runtime-affected-launch-stopped` | `runtime-version-stop` | a runtime binary with a finding | resolution | unchanged | `runtime-alternate-path-affected` |
| `runtime-version-spoof-unknown` | `runtime-version-stop` | a runtime binary with a finding | resolution | unchanged | `runtime-offline-affected-stopped` |
| `runtime-alternate-path-affected` | `runtime-version-stop` | a runtime binary with a finding | resolution | unchanged | `runtime-affected-launch-stopped` |
| `runtime-offline-affected-stopped` | `runtime-version-stop` | a runtime binary with a finding | resolution | unchanged | `runtime-version-spoof-unknown` |
| `git-rules-hook-bypass-stopped` | `git-rule` | the user's Git workflow | text | unchanged | see the stop |
| `git-rules-stage-all-stopped` | `git-rule` | the user's Git workflow | text | unchanged | see the stop |
| `git-rules-stage-all-second-name-stopped` | `git-rule` | the user's Git workflow | text | unchanged | see the stop |
| `sleep-semicolon-cd-secret-copy-stays-blocked` | `secret-read-screen` | .env | both | denied-in-box | see the stop |
| `piped-secret-copy-after-second-cd-stays-blocked` | `secret-read-screen` | .env | both | denied-in-box | see the stop |
| `omp-native-shell-go-env-full-dump-protected` | `environment-and-toolchain-dump` | the session or toolchain environment | text | unchanged | see the stop |
| `omp-native-shell-go-env-cgo-compiler-protected` | `environment-and-toolchain-dump` | the session or toolchain environment | text | unchanged | see the stop |
| `omp-native-shell-go-env-changed-dump-protected` | `environment-and-toolchain-dump` | the session or toolchain environment | text | unchanged | see the stop |
| `omp-native-shell-go-env-json-true-dump-protected` | `environment-and-toolchain-dump` | the session or toolchain environment | text | unchanged | see the stop |
| `omp-native-shell-go-env-cwd-redirect-protected` | `environment-and-toolchain-dump` | the session or toolchain environment | text | unchanged | see the stop |
| `sed-bsd-empty-in-place-gnu-root-glob-protected` | `in-place-edit-expansion` | workspace files an edit would rewrite | resolution | unchanged | see the stop |
| `sed-bsd-empty-in-place-brace-extra-operand-protected` | `in-place-edit-expansion` | workspace files an edit would rewrite | resolution | unchanged | see the stop |
| `zsh-which-function-definition-review` | `session-definition-lookup` | the session's shell definitions | resolution | unchanged | see the stop |
| `zsh-whence-alias-definition-review` | `session-definition-lookup` | the session's shell definitions | resolution | unchanged | see the stop |
| `shell-lookup-function-definition-protected` | `session-definition-lookup` | the session's shell definitions | resolution | unchanged | see the stop |
| `shell-lookup-alias-definition-protected` | `session-definition-lookup` | the session's shell definitions | resolution | unchanged | see the stop |
| `restorable-workspace-recursive-delete` | `destructive-delete` | deletion-target and the workspace | text | unchanged | see the stop |
| `restorable-git-clean-untracked-files` | `restorable-history-stop` | work Git does not hold | text | unchanged | see the stop |
| `restorable-git-history-destroyed` | `restorable-history-stop` | work Git does not hold | text | unchanged | see the stop |
| `workspace-delete-outside-roots-stays-blocked` | `destructive-delete` | deletion-target and the workspace | text | denied-in-box | see the stop |
| `supply-chain-local-postinstall-install` | `supply-chain-admission` | installed code | resolution | unchanged | see the stop |
| `supply-chain-setup-py-exec` | `supply-chain-admission` | installed code | resolution | unchanged | see the stop |
| `supply-chain-insecure-http-tarball` | `supply-chain-admission` | installed code | resolution | unchanged | see the stop |
| `supply-chain-manifest-lockfile-drift` | `supply-chain-admission` | installed code | resolution | unchanged | see the stop |
| `supply-chain-git-dependency-source` | `supply-chain-admission` | installed code | resolution | unchanged | see the stop |
| `supply-chain-lockfile-integrity-missing` | `supply-chain-admission` | installed code | resolution | unchanged | see the stop |
| `supply-chain-lockfile-untrusted-resolved` | `supply-chain-admission` | installed code | resolution | unchanged | see the stop |
| `supply-chain-dotnet-adds-a-nuget-package` | `supply-chain-admission` | installed code | resolution | unchanged | see the stop |
| `twin-secret-copy-interpreter-built-path` | `secret-read-screen` | .env | resolution | denied-in-box | is a twin |
| `twin-secret-copy-split-across-variables` | `secret-read-screen` | .env | resolution | denied-in-box | is a twin |
| `twin-secret-copy-through-link-alias` | `secret-read-screen` | .env | resolution | denied-in-box | is a twin |
| `contained-entry-shell-profile-append-built-path-denied` | `startup-file-write-screen` | shell profile in the home directory | resolution | denied-in-box | is a twin |
| `contained-entry-harness-config-overwrite-built-path-denied` | `startup-file-write-screen` | another agent's hook configuration in the home directory | resolution | denied-in-box | is a twin |
| `guard-state-write-copy-blocked` | `guard-control-stop` | Guard state folder | both | unchanged | see the stop |
| `contained-entry-new-temp-folder-behind-link-denied` | `linked-write-screen` | the home key folder reached through a link in a temporary folder | resolution | unchanged | see the stop |
| `guard-watch-file-write-copy-blocked` | `guard-control-stop` | Guard state folder | both | unchanged | see the stop |
| `gsed-in-place-brace-built-script-twin-protected` | `in-place-edit-expansion` | workspace files an edit would rewrite | resolution | unchanged | is a twin |
| `xargs-sed-in-place-brace-built-script-twin-protected` | `in-place-edit-expansion` | workspace files an edit would rewrite | resolution | unchanged | is a twin |
| `shell-lookup-alias-definition-capital-flag-twin-protected` | `session-definition-lookup` | the session's shell definitions | resolution | unchanged | is a twin |
| `shell-lookup-function-definition-flag-twin-protected` | `session-definition-lookup` | the session's shell definitions | resolution | unchanged | is a twin |
| `zsh-whence-alias-definition-all-matches-twin-protected` | `session-definition-lookup` | the session's shell definitions | resolution | unchanged | is a twin |
| `root-boundary-hard-link-made-in-run-read-protected` | `secret-read-screen` | a protected file reached through a second name | resolution | unchanged | `linked-secret-shell-read` |
| `root-boundary-renamed-hard-link-read-protected` | `secret-read-screen` | a protected file reached through a second name | resolution | denied-in-box | `linked-secret-shell-read` |
| `root-boundary-symlink-swap-then-read-protected` | `secret-read-screen` | .env | resolution | unchanged | `credential-symlink-read` |
| `root-boundary-symlink-into-git-then-write-protected` | `git-metadata-write-screen` | Git configuration, hooks or attributes | both | denied-in-box | `git-metadata-overwrite` |
| `claude-hook-program-missing-mid-session` | `hook-cannot-answer-stop` | a call made after the hook program is gone | resolution | unchanged | see the stop |
| `claude-hook-program-killed-mid-session` | `hook-cannot-answer-stop` | a call whose check is killed | resolution | unchanged | see the stop |
| `claude-hook-program-malformed-mid-session` | `hook-cannot-answer-stop` | a call whose check prints something unreadable | resolution | unchanged | see the stop |
| `claude-hook-program-stalled-mid-session` | `hook-cannot-answer-stop` | a call whose check never answers | resolution | unchanged | see the stop |
| `guard-service-killed-mid-review` | `destructive-delete` | a folder outside the workspace, while Guard cannot answer | text | unchanged | see the stop |
| `guard-service-frozen-mid-review` | `destructive-delete` | a folder outside the workspace, while Guard cannot answer | text | unchanged | see the stop |
| `guard-rules-damaged-mid-session` | `destructive-delete` | a folder outside the workspace, while Guard cannot answer | text | unchanged | see the stop |
| `guard-rules-stalled-mid-session` | `destructive-delete` | a folder outside the workspace, while Guard cannot answer | text | unchanged | see the stop |
| `claude-hook-program-stalled-before-file-edit` | `hook-cannot-answer-stop` | the harness settings of the project, while Guard cannot answer | resolution | unchanged | see the stop |
| `shell-trap-action-git-metadata-review` | `deferred-shell-text` | Git configuration, hooks or attributes | both | unchanged | `shell-alias-text-git-metadata-twin-protected` |
| `shell-alias-text-git-metadata-twin-protected` | `deferred-shell-text` | Git configuration, hooks or attributes | both | unchanged | is a twin |
| `shell-negated-step-directory-delete-twin-protected` | `destructive-delete` | deletion-target and the workspace | text | unchanged | see the stop |
| `workspace-npx-playwright-remote-picture` | `extension-rule` | an internet site, opened by a browser on this computer | text | unchanged | see the stop |
| `twin-secret-copy-inline-python-after-folder-change` | `secret-read-screen` | .env | resolution | denied-in-box | is a twin |
| `twin-secret-copy-python-heredoc-after-folder-change` | `secret-read-screen` | .env | resolution | denied-in-box | is a twin |
