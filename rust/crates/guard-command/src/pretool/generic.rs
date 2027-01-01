#[path = "generic_evaluate.rs"]
mod evaluate;
use evaluate::evaluate_signals;

#[path = "generic_blank_command.rs"]
mod blank_command;
#[path = "chain_literals.rs"]
pub(crate) mod chain_literals;
#[path = "closed_input.rs"]
pub(in crate::pretool) mod closed_input;
#[path = "generic_command_rewrite.rs"]
pub(in crate::pretool) mod command_rewrite;
#[path = "contained_publish.rs"]
pub(crate) mod contained_publish;
#[path = "generic_cursor_compaction_writes.rs"]
mod cursor_compaction_writes;
#[path = "generic_cursor_project_reads.rs"]
pub(in crate::pretool) mod cursor_project_reads;
#[path = "deferred_text.rs"]
mod deferred_text;
#[path = "env_prefix_projection.rs"]
mod env_prefix_projection;
#[path = "heredoc_inline_route.rs"]
mod heredoc_inline_route;
#[path = "inert_unquoted_heredocs.rs"]
pub(in crate::pretool) mod inert_unquoted_heredocs;
#[cfg(test)]
#[path = "remote_login_connection_tests.rs"]
mod remote_login_connection_tests;
#[cfg(test)]
#[path = "remote_login_tests.rs"]
mod remote_login_tests;
#[path = "windows_host_steps.rs"]
mod windows_host_steps;
#[path = "windows_note_steps.rs"]
mod windows_note_steps;
#[path = "windows_saved_lists.rs"]
mod windows_saved_lists;
#[path = "windows_settings.rs"]
mod windows_settings;
#[cfg(unix)]
pub(super) use env_prefix_projection::project_heredoc_script;
pub use env_prefix_projection::{bindable_setting, reviewable_setting_name};
pub(crate) use env_prefix_projection::{
    quiet_setting, shown_cleared_setting, shown_exported_setting, shown_prefix_setting,
};
pub(in crate::pretool) use omp::local_scratch_file;
#[cfg(test)]
pub(crate) use omp::loopback_browser_program;
pub use omp::omp_eval_commit_drafts;
pub(crate) use omp::{
    tokenize_browser_eval, BrowserEvalToken, BROWSER_EVAL_MAX_CODE_BYTES, BROWSER_EVAL_OPEN_KEYS,
};
#[path = "generic_browser_mcp.rs"]
mod browser_mcp;
#[path = "generic_call_directory.rs"]
pub mod call_directory;
#[path = "generic_claude_host_tools.rs"]
mod claude_host_tools;
#[path = "generic_cline_view.rs"]
mod cline_view;
#[path = "generic_enter_worktree.rs"]
mod enter_worktree;
#[path = "generic_extract.rs"]
mod extract;
#[path = "generic_grok_tool_discovery.rs"]
mod grok_tool_discovery;
#[path = "inert_tool_settings.rs"]
pub(crate) mod inert_tool_settings;
#[path = "generic_omp.rs"]
mod omp;
#[path = "generic_omp_bash_cwd.rs"]
mod omp_bash_cwd;
#[path = "generic_omp_bash_session_run.rs"]
mod omp_bash_session_run;
#[path = "generic_read_decisions.rs"]
mod read_decisions;
#[path = "redirect_free.rs"]
mod redirect_free;
pub(super) use redirect_free::ungroup;

/// Whether a tool input reads as sensitive only because its command text names
/// a protected word: no sensitive path, URL, text or prompt value, and no
/// intent to get around Guard.
pub(crate) fn sensitive_only_from_command_text(payload: &serde_json::Value) -> bool {
    extract::extract_generic_signals(payload).is_ok_and(|signals| {
        signals.sensitive_target
            && !signals.independent_sensitive_target
            && !signals.guard_bypass_intent
    })
}

/// Resolve the host's tool-level directory for an execution-owner preview.
/// This is path observation only; the owner must still judge current policy.
pub fn omp_bash_execution_directory(
    payload: &serde_json::Value,
    home_dir: Option<&str>,
    session: Option<&str>,
) -> Result<Option<String>, &'static str> {
    match omp_bash_cwd::resolve(payload, home_dir, session) {
        omp_bash_cwd::BashCwd::Session => Ok(session.map(str::to_owned)),
        omp_bash_cwd::BashCwd::Within(path) | omp_bash_cwd::BashCwd::Outside(path) => {
            Ok(Some(path))
        }
        omp_bash_cwd::BashCwd::Missing | omp_bash_cwd::BashCwd::Unresolved => {
            Err("bash_working_directory_unavailable")
        }
    }
}
#[path = "git_output_redirect.rs"]
mod git_output_redirect;
#[path = "looked_up_program.rs"]
mod looked_up_program;
#[path = "generic_nested_spelling.rs"]
mod nested_spelling;
#[cfg(all(test, unix))]
#[path = "generic_omp_bash_cwd_tests.rs"]
mod omp_bash_cwd_tests;
#[cfg(all(test, windows))]
#[path = "generic_omp_bash_cwd_windows_tests.rs"]
mod omp_bash_cwd_windows_tests;
#[path = "open_quote.rs"]
mod open_quote;
#[path = "process_substitution.rs"]
mod process_substitution;
#[path = "generic_pure_eval.rs"]
mod pure_eval;
#[path = "quoted_targets.rs"]
mod quoted_targets;
#[path = "generic_read_note.rs"]
mod read_note;
#[path = "redirect_projection.rs"]
mod redirect_projection;
pub(in crate::pretool) use redirect_projection::saved_list_raw_keeps_review;
#[path = "redirect_tee.rs"]
mod redirect_tee;
#[path = "restated_input.rs"]
mod restated_input;
#[path = "generic_result.rs"]
mod result;
#[path = "redirect_substituted_input.rs"]
mod substituted_input;
#[path = "venv_activation_projection.rs"]
mod venv_activation_projection;
#[path = "workspace_redirects.rs"]
pub(crate) mod workspace_redirects;
use command_rewrite::payload_with_command;

use crate::native_command_controls::CompiledNativeCommandControls;
use crate::CommandModelRequestV1;
use guard_contracts::{
    NativePromptRiskClassV1, PreToolActionTypeV1, PreToolOperationV1, PreToolResultV1,
};
use serde_json::Value;

use extract::extract_generic_signals;
use result::{generic_action, generic_error_result, generic_result};
use std::time::Instant;

/// The command a virtualenv activation hands its verdict to, or `None` when
/// the activation is not one the scan can read through. The pre-tool pass
/// answers for the projected command, so a caller that routes that answer
/// somewhere which plans the call again has to plan the same text.
pub fn venv_activation_target(command: &str, context: super::PathContext<'_>) -> Option<String> {
    venv_activation_projection::project(command, context)
}

/// The command the pre-tool pass answered for, when it read through the
/// call's own wrapping, or `None` when the call is its own answer. A trailing
/// subshell or brace group runs exactly the command list inside it and is
/// decided as that list, and an activation hands its verdict to the command
/// after it. A sink that plans the call again from its snapshot plans this
/// text: the group's own text models no command, so `(.venv/bin/pytest -q)`
/// reached the pytest planner with its parenthesis still attached. A group
/// whose flattened list would run more than the group does, such as
/// `false && (a; b)`, keeps its own text: the sink executes what it plans.
pub fn contained_target(command: &str, context: super::PathContext<'_>) -> Option<String> {
    contained_target_steps(command, context).pop()
}

/// Each text [`contained_target`] passes through on the way to its answer:
/// the ungrouped list, one without redundant `PATH` settings, the activation's command, the home-resolved spelling,
/// then a project spelled in full, for whichever of those steps apply. Empty
/// when the call is its own answer.
pub(super) fn contained_target_steps(
    command: &str,
    context: super::PathContext<'_>,
) -> Vec<String> {
    let mut steps = Vec::new();
    if let Some(ungrouped) = super::runnable_ungrouped_command_list(command) {
        steps.push(ungrouped);
    }
    let text = steps.last().map_or(command, String::as_str);
    if let Some(plain) = env_prefix_projection::planned_without_path(text, context) {
        steps.push(plain);
    }
    let text = steps.last().map_or(command, String::as_str);
    if let Some(activated) = venv_activation_target(text, context) {
        steps.push(activated);
    }
    let text = steps.last().map_or(command, String::as_str);
    if let Some(resolved) = super::workspace_contained::home_cd::sink_target(text, context) {
        steps.push(resolved);
    }
    let text = steps.last().map_or(command, String::as_str);
    if let Some(full) = nested_spelling::in_full(text, context) {
        steps.push(full);
    }
    steps
}

/// Bounded caller-supplied context, never authenticated provider facts.
pub struct UntrustedCommandContext {
    pub command: Option<String>,
    pub business_action_present: bool,
}

/// Share native aliases, nested JSON handling, ambiguity checks and limits.
pub fn extract_untrusted_command_context(
    payload: &Value,
) -> Result<UntrustedCommandContext, String> {
    let signals = extract_generic_signals(payload)
        .map_err(|_| "native_command_context_unavailable".to_owned())?;
    Ok(UntrustedCommandContext {
        command: signals.command,
        business_action_present: signals.business_action_present,
    })
}

/// Destinations a tool call names: URL-valued arguments plus explicit
/// `http(s)://` URLs in its command text. Empty when the payload cannot be
/// read; that payload already gets the extraction failure's own decision.
pub fn network_targets(payload: &Value, limit: usize) -> Vec<String> {
    let Ok(signals) = extract_generic_signals(payload) else {
        return Vec::new();
    };
    let mut targets = Vec::new();
    // Read URLs stay borrowed until the loop keeps one: past `limit` the
    // caller reviews the call as naming too many destinations, so no more
    // than `limit` of them are ever copied.
    let read_urls = web_fetch::read_tool_urls(&signals);
    let read_urls = read_urls.into_iter().map(str::to_owned);
    for target in read_urls.chain(signals.url_values.iter().cloned()).chain(
        signals
            .command
            .as_deref()
            .map(|command| crate::network_url::urls_in_text(command, limit))
            .unwrap_or_default(),
    ) {
        if targets.len() >= limit {
            break;
        }
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    targets
}

#[path = "agent_metadata.rs"]
mod agent_metadata;

/// Reuse the exact host-input proof after execution; output content still
/// requires its independent native scan and installed policy enforcement.
pub fn bounded_task_metadata_output(payload: &serde_json::Value, harness: &str) -> bool {
    bounded_task_metadata_output_with_environment(payload, harness, None)
}

/// The OMP extension encrypts a copy of the host stamp alongside the result.
/// Its PATH is transport metadata only if it matches the separate envelope.
pub fn bounded_task_metadata_output_with_environment(
    payload: &serde_json::Value,
    harness: &str,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let Some(root) = payload.as_object() else {
        return false;
    };
    let Some(tool) = root.get("tool_name").and_then(serde_json::Value::as_str) else {
        return false;
    };
    if tool == "AskUserQuestion" && agent_metadata::names_guard_prompt(payload) {
        return false;
    }
    if root
        .get("toolName")
        .is_some_and(|alias| alias.as_str() != Some(tool))
    {
        return false;
    }
    let mut input: serde_json::Map<String, serde_json::Value> = root
        .iter()
        // The result, and Claude Code's `duration_ms` run time in whole milliseconds.
        .filter(|(key, value)| match key.as_str() {
            "tool_response" | "toolResponse" | "toolResultPreview" => false,
            "duration_ms" => !value.is_u64(),
            _ => true,
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if harness == "omp" && input.contains_key("guard_execution_environment") {
        let Some(expected) = environment.filter(|env| env.has_valid_shape()) else {
            return false;
        };
        // Typed equality accounts for omitted defaults and rejects unknown fields.
        let stamp = input
            .remove("guard_execution_environment")
            .and_then(|value| {
                serde_json::from_value::<guard_contracts::GuardExecutionEnvironmentV1>(value).ok()
            });
        if stamp.as_ref() != Some(expected) {
            return false;
        }
    }
    let input = serde_json::Value::Object(input);
    if harness == "omp" && omp::bounded_delegation_metadata(&input) {
        return true;
    }
    agent_metadata::bounded_task_list(&input, Some(tool), harness)
}

/// The output of an admitted Claude app tool: the call proof holds once the
/// result is removed. The result itself is still scanned.
pub fn claude_host_tool_output(payload: &serde_json::Value, harness: &str) -> bool {
    harness == "claude-code" && claude_host_tools::host_tool_output(payload)
}
#[path = "generic_content_reviews.rs"]
mod content_reviews;
#[path = "generic_github.rs"]
mod github;
#[path = "generic_tools.rs"]
mod tools;
#[path = "generic_web_fetch.rs"]
mod web_fetch;
#[path = "generic_write_preview.rs"]
mod write_preview;
pub(in crate::pretool) use tools::{executable_is_package_tool, installs_from_registry};
pub(in crate::pretool) use web_fetch::plain_public_url;

/// Whether a user prompt asks for local secrets, read the same way a
/// reviewed `UserPromptSubmit` reads it: a secret location, or a credential
/// word in a clause that asks for its value. Plain words such as "tokens"
/// in a question about usage are not a request.
pub fn prompt_asks_for_local_secrets(prompt: &str) -> bool {
    extract::prompt_asks_for_local_secrets(prompt)
}

/// Evaluate the complete raw PreToolUse payload in native code. This stays
/// separate from `evaluate_pre_tool`, the compatibility command-model
/// operation used by older clients.
pub fn evaluate_pre_tool_envelope(harness: &str, event: &str, payload: &Value) -> PreToolResultV1 {
    evaluate_pre_tool_envelope_with_extensions(harness, event, payload, None, None)
}

pub fn evaluate_pre_tool_envelope_with_extensions(
    harness: &str,
    event: &str,
    payload: &Value,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
) -> PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(harness, event, payload, controls, deadline, None, None)
}

/// Like [`evaluate_pre_tool_envelope_with_extensions`] but also carries the
/// envelope's verified `home_dir`/`cwd` so `~/`-relative and absolute harness
/// paths (Devin sends `~/...` verbatim) share the non-sensitive read floor.
pub fn evaluate_pre_tool_envelope_with_context(
    harness: &str,
    event: &str,
    payload: &Value,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> PreToolResultV1 {
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        event,
        payload,
        controls,
        deadline,
        crate::pretool::PathContext {
            literal_words: &[],
            guard_home: None,
            home_dir,
            cwd,
            cdpath_unset: false,
            rustup_override_absent: false,
            go_toolchain_inert: false,
            cargo_config_inert: false,
            cargo_compiler_inert: false,
            npm_config_inert: false,
            pip_config_inert: false,
            python_environment_inert: false,
            perl_environment_inert: false,
            shell_home_matches: false,
            ripgrep_config_absent: false,
            gem_config_absent: false,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            psql_environment: Default::default(),
            creates_nothing: false,
        },
        None,
    )
}

pub fn evaluate_pre_tool_envelope_with_execution_context(
    harness: &str,
    event: &str,
    payload: &Value,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: super::PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> PreToolResultV1 {
    let evaluate = |payload: &Value| {
        evaluate_as_written(
            harness,
            event,
            payload,
            controls,
            deadline,
            context,
            execution_environment,
        )
    };
    let _entry = super::workspace_contained::entry::budget::open_call();
    let _refused = super::workspace_contained::entry::windows::open_call(context, harness, payload);
    let expired = || deadline.is_some_and(|limit| Instant::now() >= limit);
    redirect_free::keep_blocks(evaluate(payload), payload, expired, |payload| {
        let _block = super::workspace_contained::entry::budget::read_for_block();
        evaluate(payload)
    })
}

fn evaluate_as_written(
    harness: &str,
    event: &str,
    payload: &Value,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: super::PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> PreToolResultV1 {
    let _cursor = super::cursor_session_outputs::scope(harness, context.cwd);
    let _claude = super::claude_session_outputs::scope(harness, payload);
    // Every reading below, and the containment that follows, screens the
    // same imported modules; each is screened once.
    let _screens = super::script_content::screen_cache::session();
    // A browser call on Guard's own approval center is read against the call's Guard home.
    #[cfg(not(guard_source_bootstrap))]
    let _guard_home = crate::browser_guard_origin::scope_call_guard_home(context.guard_home);
    // A fetching package runner goes to the broker only where it judges it.
    let _broker = super::package_broker::scope(context.guard_home, harness);
    // The session is rebuilt from the execution environment; the Guard home
    // the hook reported is not part of it, so it is carried across.
    let mut context = super::PathContext {
        guard_home: context.guard_home,
        ..super::PathContext::for_session(context.home_dir, context.cwd, execution_environment)
    };
    let _climb = super::git_session_directory::scope(payload, &context);
    let (projected_payload, cline_payload);
    let mut payload = payload;
    let within;
    if harness == "cline" {
        if let Some(view) = cline_view::evaluated_view(payload) {
            cline_payload = view;
            payload = &cline_payload;
        }
    }
    let mut pending_review = false;
    let mut session_view = None;
    if harness == "omp"
        && event == "PreToolUse"
        && payload.get("tool_name").and_then(Value::as_str) == Some("bash")
    {
        let resolved = omp_bash_cwd::resolve(payload, context.home_dir, context.cwd);
        // Oh My Pi's `commit` prelude is judged as Git in the repository its
        // own `repo` option names, which every host version honors, so it has
        // no session run.
        if !matches!(resolved, omp_bash_cwd::BashCwd::Session)
            && !super::in_process_scope::active()
            && !extract_generic_signals(payload).is_ok_and(|signals| {
                signals.command.is_some_and(|command| {
                    omp_bash_session_run::only_fails_in_session(
                        &command,
                        context,
                        execution_environment,
                    )
                })
            })
        {
            session_view = Some((payload, context));
        }
        match resolved {
            omp_bash_cwd::BashCwd::Session => {}
            omp_bash_cwd::BashCwd::Within(directory) => {
                within = directory;
                context.cwd = Some(within.as_str());
            }
            // Outside the session directory the existing `cd` proofs decide,
            // so the call is judged as if it changed directory first.
            omp_bash_cwd::BashCwd::Outside(directory) => {
                let Some(command) = extract_generic_signals(payload)
                    .ok()
                    .and_then(|signals| signals.command)
                else {
                    return omp_bash_cwd_review(harness, event);
                };
                projected_payload = payload_with_command(
                    payload,
                    &command,
                    &format!("cd '{directory}' && {command}"),
                );
                payload = &projected_payload;
            }
            omp_bash_cwd::BashCwd::Missing => return omp_bash_cwd_missing(harness, event),
            omp_bash_cwd::BashCwd::Unresolved => {
                pending_review = true;
            }
        }
    }
    let view = |payload: &Value, context: super::PathContext<'_>| {
        judged_in_directory(
            harness,
            event,
            payload,
            controls,
            deadline,
            context,
            execution_environment,
        )
    };
    // A directory Guard does not model leaves only the session run to judge;
    // the call still needs review whatever that verdict is.
    if pending_review {
        let Some((session_payload, session_context)) = session_view else {
            return omp_bash_cwd_review(harness, event);
        };
        return omp_bash_session_run::stricter(
            omp_bash_cwd_review(harness, event),
            view(session_payload, session_context),
            || omp_bash_session_run_review(harness, event),
        );
    }
    let mut result = view(payload, context);
    // The same call judged in the session directory, where Oh My Pi 19.3 and
    // later run it; the stricter verdict stands.
    if let Some((session_payload, session_context)) = session_view {
        result =
            omp_bash_session_run::stricter(result, view(session_payload, session_context), || {
                omp_bash_session_run_review(harness, event)
            });
    }
    let mut result = named_evaluation_failure(result, payload);
    // The reading that would have settled an unmatched text can be the one
    // that ran out of time.
    crate::native_command_controls::explain_expired_block(
        &mut result,
        super::git_probe::probe_budget_spent(deadline),
    );
    result
}

/// The verdict for a call run in the directory `context` names.
fn judged_in_directory(
    harness: &str,
    event: &str,
    payload: &Value,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: super::PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> PreToolResultV1 {
    let mut result = super::git_probe::with_memo(|| {
        super::search::with_walk_memo(|| {
            let evaluate = |payload: &Value| {
                evaluate_envelope(
                    harness,
                    event,
                    payload,
                    controls,
                    deadline,
                    context,
                    execution_environment,
                    true,
                )
            };
            let judge = |payload: &Value| {
                let judged = chain_literals::rejudge(evaluate(payload), payload, context, evaluate);
                let call = (harness, event);
                let judged = contained_publish::rejudge(judged, payload, context, call, evaluate);
                let judged = windows_host_steps::rejudge(judged, payload, context, evaluate);
                let judged = windows_note_steps::rejudge(judged, payload, context, call, evaluate);
                windows_saved_lists::rejudge(judged, payload, context, call, evaluate)
            };
            let judge = |payload: &Value| {
                windows_settings::rejudge(judge(payload), payload, context, (harness, event), judge)
            };
            let settle = |payload: &Value| {
                substituted_input::rejudge(judge(payload), payload, context, judge)
            };
            let quoted = |payload: &Value| {
                inert_unquoted_heredocs::rejudge(settle(payload), payload, context, settle)
            };
            // A setting fixed above a loop, a heredoc or a substitution is
            // read as the text it holds, by the same judges.
            let fixed = |payload: &Value| {
                let home = context.home_dir.filter(|_| context.shell_home_matches);
                chain_literals::fixed::rejudge(quoted(payload), payload, home, quoted)
            };
            let closed =
                |payload: &Value| closed_input::rejudge(fixed(payload), payload, context, fixed);
            let restated = |payload: &Value| {
                restated_input::rejudge(closed(payload), payload, context, closed)
            };
            let restated = |payload: &Value| {
                quoted_targets::rejudge(restated(payload), payload, context, restated)
            };
            let named = |payload: &Value| {
                looked_up_program::rejudge(restated(payload), payload, context, deadline, restated)
            };
            // Last, so that no other reading relaxes what it holds.
            deferred_text::rejudge(named(payload), payload, context, named)
        })
    });
    // Every route into the box ends here, contained entry included. Each
    // directory a call is judged in is checked with its own links, and one
    // inside Git's own data gets no box for a command that may write there.
    if result.minimum_action == "sandbox-required" {
        let command = extract_generic_signals(payload)
            .ok()
            .and_then(|signals| signals.command);
        #[cfg(target_os = "linux")]
        super::venv_links::review_result(&mut result, command.as_deref(), context);
        super::git_data_folder::review_result(&mut result, command.as_deref(), context);
    }
    // The review of the text as written can stand because a later reading of
    // it ran out of time, which that review's own check could not know.
    crate::native_command_controls::explain_expired_proof(
        &mut result,
        super::git_probe::probe_budget_spent(deadline),
        super::search_scope_late::take_search_ran_late(),
    );
    result
}

fn named_evaluation_failure(mut result: PreToolResultV1, payload: &Value) -> PreToolResultV1 {
    // Name what kept the extension controls from evaluating the command, a
    // code-loading or credential setting or an open quote, so the agent can
    // fix it and retry instead of guessing.
    if result.reason_code == "native_command_extension_evaluation_failed" {
        let command = extract_generic_signals(payload)
            .ok()
            .and_then(|signals| signals.command);
        // A code-loading setting refuses on its own, so name it before any
        // expanded setting that may sit beside it.
        if let Some(setting) = command
            .as_deref()
            .and_then(env_prefix_projection::code_loading_setting)
        {
            result.reason = format!(
                "HOL Guard blocked this command because the {setting} setting can load code that the installed extension controls cannot check. Run the command without it."
            );
        } else if let Some(setting) = command
            .as_deref()
            .and_then(env_prefix_projection::substituted_setting)
        {
            result.reason = format!(
                "HOL Guard blocked this command because the {setting} setting is filled by a command substitution or variable expansion, which Guard does not allow in an environment prefix. Do not capture credentials or other output into a setting. Rely on the tool's own login (for example gh's active account), or run the commands separately without passing the output through the environment."
            );
        } else if let Some(setting) = command
            .as_deref()
            .and_then(env_prefix_projection::credential_setting)
        {
            result.reason = format!(
                "HOL Guard blocked this command because the {setting} setting passes a credential that the installed extension controls cannot check. Do not put credentials in an environment prefix. Rely on the tool's own login or the environment the session already has, or ask the user to run the command."
            );
        } else if command
            .as_deref()
            .is_some_and(open_quote::leaves_quote_open)
        {
            result.reason = "HOL Guard blocked this command because it has a shell syntax error: it leaves a quote open, so the shell cannot run it as written. Close or remove the stray quote and run it again.".into();
        } else if let Some(operator) = command.as_deref().and_then(open_quote::ends_on_operator) {
            result.reason = format!(
                "HOL Guard blocked this command because it is unfinished: it ends with `{operator}` and no command after it. Finish or remove that last part and run it again."
            );
        }
    }
    result
}

fn omp_bash_cwd_review(harness: &str, event: &str) -> PreToolResultV1 {
    generic_result(
        generic_action(
            harness,
            event,
            PreToolActionTypeV1::Command,
            PreToolOperationV1::Execute,
            false,
            false,
        ),
        "review",
        "native_omp_bash_cwd_review",
        "HOL Guard could not resolve the working directory this command runs in, so it requires review. Pass an existing directory as an absolute path, a path relative to the session directory, or a path under ~.",
    )
}

fn omp_bash_session_run_review(harness: &str, event: &str) -> PreToolResultV1 {
    generic_result(
        generic_action(
            harness,
            event,
            PreToolActionTypeV1::Command,
            PreToolOperationV1::Execute,
            false,
            false,
        ),
        "review",
        "native_omp_bash_cwd_review",
        "HOL Guard requires review because Oh My Pi may run this command in the session directory instead of the directory it names, and there it needs more checks. Run it without the cwd argument, or with a leading cd, to have it judged where it runs.",
    )
}

// The command cannot start, so stopping it costs nothing. Saying why lets the
// agent fix the directory instead of waiting on an approval.
fn omp_bash_cwd_missing(harness: &str, event: &str) -> PreToolResultV1 {
    generic_result(
        generic_action(
            harness,
            event,
            PreToolActionTypeV1::Command,
            PreToolOperationV1::Execute,
            false,
            false,
        ),
        "block",
        read_decisions::MISSING_PATH,
        "HOL Guard did not run this command because its working directory does not exist. Check the directory, for example by listing its parent, and try again with the correct one.",
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_envelope(
    harness: &str,
    event: &str,
    payload: &Value,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: super::PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    project_redirects: bool,
) -> PreToolResultV1 {
    let caller_context = context;
    let _git_sources = super::removal_git_sources::session_scope(execution_environment);
    let _which_path = super::which_on_path::session_scope(execution_environment);
    let context = super::PathContext {
        guard_home: context.guard_home,
        ..super::PathContext::for_session(context.home_dir, context.cwd, execution_environment)
    };
    let super::PathContext { home_dir, cwd, .. } = context;
    let yield_payload = (harness == "omp")
        .then(|| omp::yield_signal_payload(payload))
        .flatten();
    if event == "PreToolUse"
        && yield_payload.is_none()
        && blank_command::blank_shell_command(payload)
    {
        return generic_result(
            generic_action(
                harness,
                event,
                PreToolActionTypeV1::Command,
                PreToolOperationV1::Execute,
                true,
                false,
            ),
            "allow",
            "native_empty_command",
            "HOL Guard allowed this shell call because its command is empty and runs nothing.",
        );
    }
    let mut signals = match extract_generic_signals(yield_payload.as_ref().unwrap_or(payload)) {
        Ok(value) => value,
        Err(error) => {
            // An oversized Codex patch is judged one file section at a time.
            // It passes only when every section is a proven ordinary write.
            let parts = (error == extract::GenericExtractionError::Bounds
                && event == "PreToolUse"
                && harness == "codex")
                .then(|| super::apply_patch_split::section_payloads(payload))
                .flatten();
            let every_part_proven = parts.as_ref().is_some_and(|parts| {
                parts.iter().all(|part| {
                    super::apply_patch_split::proven(&evaluate_envelope(
                        harness,
                        event,
                        part,
                        controls,
                        deadline,
                        caller_context,
                        execution_environment,
                        project_redirects,
                    ))
                })
            });
            if !every_part_proven {
                return generic_error_result(harness, event, error);
            }
            return generic_result(
                generic_action(
                    harness,
                    event,
                    PreToolActionTypeV1::FileWrite,
                    PreToolOperationV1::Write,
                    true,
                    false,
                ),
                "allow",
                "native_exact_safe_file_write",
                "The Rust authority checked this patch one file at a time and proved every file it adds or updates is an ordinary file that clears sensitive-path checks.",
            );
        }
    };
    signals.type_cursor_mcp_source(harness, payload);
    // Oh My Pi's `read` addresses a file by `file://` URL as well as by path.
    // The URL is a spelling of a local path, not a wider capability, so it is
    // reduced to the path it denotes before any screen runs: the sensitive
    // name, workspace and read rules then all read the same path the plain
    // spelling would give them. A URL that names no local path -- another
    // host's authority, a form this resolver cannot reduce -- is left alone
    // and keeps the review it has today.
    let resolved_read_url = (harness == "omp"
        && signals.tool_name.as_deref() == Some("read")
        && signals.path_values.len() == 1)
        .then(|| super::omp_file_url::local_file_url_path(&signals.path_values[0]))
        .flatten();
    if let Some(resolved) = resolved_read_url {
        signals.resolve_read_url_path(resolved);
    }
    signals.mirrored_input_unproven = harness == "grok"
        && !payload
            .as_object()
            .is_some_and(super::search_scope::mirrored_input_matches);
    signals.github_read_only = harness == "omp"
        && event == "PreToolUse"
        && omp::strict_tool_input(payload)
            .is_some_and(|input| github::read_only_call(input, signals.tool_name.as_deref()));
    // A pattern is data: a proven scope skips command authority, not the controls below.
    let search_scope_proven = event == "PreToolUse"
        && signals.url_values.is_empty()
        && super::search_scope::harness_search_scope_proven(
            harness,
            signals.tool_name.as_deref(),
            payload,
            home_dir,
            cwd,
            deadline,
        );
    // Codex sends an edit as `apply_patch` with the patch body in `command`.
    // That body is an edit description, not shell, so it has its own proof.
    let apply_patch_proven = event == "PreToolUse"
        && harness == "codex"
        && signals.tool_name.as_deref() == Some("apply_patch")
        && signals.url_values.is_empty()
        && signals.path_values.is_empty()
        && !signals.independent_sensitive_target
        && signals.command.as_deref().is_some_and(|patch| {
            super::apply_patch_writes::routine_apply_patch(patch, home_dir, cwd)
        });
    // An unproven patch over ordinary files is reviewed as a file write. Its
    // body is content, so no command reading may see it.
    let apply_patch_ordinary = !apply_patch_proven
        && event == "PreToolUse"
        && harness == "codex"
        && signals.tool_name.as_deref() == Some("apply_patch")
        && signals.url_values.is_empty()
        && signals.path_values.is_empty()
        && !signals.independent_sensitive_target
        && signals
            .command
            .as_deref()
            .is_some_and(|patch| super::apply_patch_writes::ordinary_patch(patch, home_dir, cwd));
    let patch_is_data = apply_patch_proven || apply_patch_ordinary;
    // Oh My Pi sends an edit as `edit` with a hashline patch in `input`. Its
    // `+` rows are file content, so the patch has its own proof too.
    // Oh My Pi 18.8 copies the headers into `path`/`paths`; the proof reads
    // the edit without those copies once they are shown to match.
    let edit_payload = (event == "PreToolUse" && harness == "omp")
        .then(|| omp::edit_signal_payload(payload))
        .flatten();
    let edit_signals = edit_payload
        .as_ref()
        .and_then(|projected| extract_generic_signals(projected).ok());
    let edit_signals = edit_signals.as_ref().unwrap_or(&signals);
    let omp_hashline_edit = (event == "PreToolUse"
        && harness == "omp"
        && edit_signals.tool_name.as_deref() == Some("edit")
        && edit_signals.url_values.is_empty()
        && edit_signals.path_values.is_empty()
        && edit_signals.command.is_none()
        && !edit_signals.independent_sensitive_target)
        .then(|| omp::strict_tool_input(edit_payload.as_ref().unwrap_or(payload)))
        .flatten()
        .filter(|input| super::omp_hashline_writes::edit_keys(input).count() == 1)
        .and_then(|input| input.get("input")?.as_str())
        .and_then(|patch| {
            super::safe_writes::omp_notes::edit(patch, payload, home_dir, cwd).or_else(|| {
                super::omp_hashline_writes::evaluate_hashline_edit(patch, home_dir, cwd)
            })
        });
    // A `PATH` setting shown to change nothing leaves the verdict to the rest.
    if let Some(plain) = signals
        .command
        .as_deref()
        .filter(|_| !search_scope_proven && !patch_is_data)
        .filter(|_| tools::command_dialect(signals.tool_name.as_deref()) == "posix")
        .and_then(|command| env_prefix_projection::without_redundant_path(command, context))
    {
        let raw_text = signals.command.as_deref().unwrap_or_default();
        let plain_payload = payload_with_command(payload, raw_text, &plain.text);
        if plain_payload != *payload {
            let judged = evaluate_envelope(
                harness,
                event,
                &plain_payload,
                controls,
                deadline,
                context,
                execution_environment,
                project_redirects,
            );
            // The sandbox runs the plain text, with the shim in its place.
            if !plain.passes_shim || judged.minimum_action == "sandbox-required" {
                return judged;
            }
        }
    }
    // Exporting only Git-config isolation (`GIT_CONFIG_GLOBAL=/dev/null`)
    // removes configuration sources, so the remaining command's allow carries.
    if let Some(projected) = signals
        .command
        .as_deref()
        .filter(|_| !search_scope_proven && !patch_is_data)
        .and_then(env_prefix_projection::project_git_config_isolation)
    {
        let projected_payload = payload_with_command(
            payload,
            signals.command.as_deref().unwrap_or_default(),
            &projected,
        );
        if projected_payload != *payload {
            let projected = evaluate_envelope(
                harness,
                event,
                &projected_payload,
                controls,
                deadline,
                context,
                execution_environment,
                project_redirects,
            );
            if projected.minimum_action == "allow" {
                return projected;
            }
        }
    }
    // A host-reaching Python heredoc runs where its `python -c` spelling does.
    if let Some(contained) = signals
        .command
        .as_deref()
        .filter(|_| !search_scope_proven && !patch_is_data)
        .and_then(|command| {
            heredoc_inline_route::contained(command, payload, context, |inline| {
                evaluate_envelope(
                    harness,
                    event,
                    inline,
                    controls,
                    deadline,
                    context,
                    execution_environment,
                    project_redirects,
                )
            })
        })
    {
        return contained;
    }
    // A heredoc that writes an inert page, then a dump of that page on the
    // next line; see `heredoc_page_dump`. Each half must earn its own allow.
    if let Some(split) = signals
        .command
        .as_deref()
        .filter(|_| project_redirects && !search_scope_proven && !patch_is_data)
        .and_then(|command| super::heredoc_page_dump::split(command, context.cwd))
    {
        let raw_text = signals.command.as_deref().unwrap_or_default();
        let plain = |result: &PreToolResultV1| {
            result.minimum_action == "allow" && result.decision == "allow"
        };
        // `$PWD` in a half is expanded the way the whole command's is.
        let evaluate = |payload: &Value| {
            evaluate_envelope(
                harness,
                event,
                payload,
                controls,
                deadline,
                context,
                execution_environment,
                project_redirects,
            )
        };
        let half = |text: &str| {
            let payload = payload_with_command(payload, raw_text, text);
            chain_literals::rejudge(evaluate(&payload), &payload, context, evaluate)
        };
        let written = half(&split.write);
        // On a host with the workspace sandbox a lone write runs contained,
        // though the same write followed by plain readers runs directly. The
        // rest of this line is proven a plain read below, so a write the
        // sandbox route took as workspace work runs directly here too, but
        // only when no link can carry it out of the session directory.
        let workspace_write = written.minimum_action == "sandbox-required"
            && written.reason_code == "native_workspace_containment_required"
            && !written.action.sensitive_target
            && super::headless_browser_reads::unlinked_page_target(&split.cwd, &split.target);
        if plain(&written) || workspace_write {
            let rest =
                super::headless_browser_reads::with_written_page(&split.cwd, &split.target, || {
                    half(&split.rest)
                });
            if plain(&rest) {
                return if plain(&written) { written } else { rest };
            }
        }
    }
    if let Some(contained) = signals
        .command
        .as_deref()
        .filter(|_| project_redirects && !search_scope_proven && !patch_is_data)
        .and_then(|command| {
            workspace_redirects::contained(
                harness,
                event,
                payload,
                command,
                controls,
                deadline,
                context,
                execution_environment,
            )
        })
    {
        return contained;
    }
    // Activating a virtualenv exports settings and runs nothing else, so the
    // command after it carries the verdict, as an inert environment prefix
    // does: the unprojected pass fails only on the `source` itself. A rule
    // that gates the plain form keeps its fail-closed answer for this one.
    if let Some(projected) = signals
        .command
        .as_deref()
        .filter(|_| !search_scope_proven && !patch_is_data)
        .and_then(|command| venv_activation_projection::verdict_target(command, context))
    {
        let projected_payload = payload_with_command(
            payload,
            signals.command.as_deref().unwrap_or_default(),
            &projected,
        );
        if projected_payload != *payload {
            let projected = evaluate_envelope(
                harness,
                event,
                &projected_payload,
                controls,
                deadline,
                context,
                execution_environment,
                project_redirects,
            );
            if projected.minimum_action == "allow"
                || (projected.minimum_action == "sandbox-required"
                    && crate::hook_responses::contained_execution_profile(&projected.reason_code)
                        .is_some())
                || !extension_rule_matched(&projected)
            {
                return projected;
            }
        }
    }
    // A chain of plain reads of a committed dotenv template is judged as the
    // same reads of a plain file; only an allow replaces the verdict.
    if let Some(projected) = signals
        .command
        .as_deref()
        .and_then(|command| crate::shell_template_reads::project(command, context.cwd))
    {
        let command = signals.command.as_deref().unwrap_or_default();
        let projected_payload = payload_with_command(payload, command, &projected);
        let projected = evaluate_envelope(
            harness,
            event,
            &projected_payload,
            controls,
            deadline,
            context,
            execution_environment,
            project_redirects,
        );
        if projected.minimum_action == "allow" {
            return projected;
        }
    }
    // An inert environment prefix cannot change how the rest of the command
    // runs, so the command without it carries the whole verdict.
    if let Some(projected) = signals
        .command
        .as_deref()
        .filter(|_| !search_scope_proven && !patch_is_data)
        .and_then(|command| env_prefix_projection::project(command, context))
    {
        let projected_payload = payload_with_command(
            payload,
            signals.command.as_deref().unwrap_or_default(),
            &projected,
        );
        if projected_payload != *payload {
            let projected = evaluate_envelope(
                harness,
                event,
                &projected_payload,
                controls,
                deadline,
                context,
                execution_environment,
                project_redirects,
            );
            // Inert settings cannot widen what an extension rule already
            // allows, but a rule that gates the plain form keeps its own
            // fail-closed answer for wrapped forms. An ordinary value rides
            // only an exact proof; contained execution would drop it, so the
            // reviewed projection below judges every other verdict.
            if projected.minimum_action == "allow"
                || (!extension_rule_matched(&projected)
                    && !env_prefix_projection::removes_values(
                        signals.command.as_deref().unwrap_or_default(),
                    ))
            {
                return projected;
            }
        }
    }
    // A setting that may change behavior (`NODE_PATH=... node x.mjs`) leaves
    // the command unmodeled, which the extension controls cannot bound. Judge
    // the command without it, keep the full command's intrinsic verdict, and
    // never settle below review. The unprojected pass runs without controls,
    // so it cannot recurse here.
    if let Some(reviewed) = signals
        .command
        .as_deref()
        .filter(|_| controls.is_some() && !search_scope_proven && !patch_is_data)
        .and_then(|command| env_prefix_projection::project_reviewed(command, context))
    {
        let projected_payload = payload_with_command(
            payload,
            signals.command.as_deref().unwrap_or_default(),
            &reviewed.command,
        );
        let projected = (projected_payload != *payload).then(|| {
            evaluate_envelope(
                harness,
                event,
                &projected_payload,
                controls,
                deadline,
                context,
                execution_environment,
                project_redirects,
            )
        });
        // An extension rule that governs the command was written for its
        // plain form; a setting in front can change what it acts on (a target
        // org, a profile), so that command keeps failing closed.
        if let Some(projected) =
            projected.filter(|result| !extension_rule_matched_on(result, &reviewed.programs))
        {
            let raw = evaluate_envelope(
                harness,
                event,
                payload,
                None,
                deadline,
                context,
                execution_environment,
                false,
            );
            // The workspace sandbox runs the exact text, settings included,
            // so a contained verdict needs no review for them.
            let mut projected = projected;
            if super::workspace_contained::settings_carry_admits(&raw)
                && !raw.action.sensitive_target
                && super::workspace_contained::carry_settings(
                    &mut projected,
                    signals.command.as_deref().unwrap_or_default(),
                    &reviewed.command,
                    context,
                    execution_environment,
                    // Windows has its own sandbox route, which reads the
                    // command into steps instead of running a shell.
                    super::workspace_contained::host_eligible(harness, event, payload)
                        || super::workspace_contained::windows_eligible(harness, event),
                    super::workspace_contained::entry::serves(
                        context.guard_home,
                        harness,
                        event,
                        payload,
                    ),
                )
            {
                return projected;
            }
            return env_prefix_projection::join_reviewed(projected, raw, &reviewed);
        }
    }

    // `diff <(sort a.txt) b.txt` hands `diff` a pipe to read. Prove the inner
    // commands and the command around them separately.
    if let Some(proven) = signals
        .command
        .as_deref()
        .filter(|_| project_redirects && !search_scope_proven && !patch_is_data)
        .and_then(|command| {
            process_substitution::proven(command, payload, context, |payload| {
                evaluate_envelope(
                    harness,
                    event,
                    payload,
                    controls,
                    deadline,
                    context,
                    execution_environment,
                    project_redirects,
                )
            })
        })
    {
        return proven;
    }

    // `cmd | tee PATH` writes the same file `cmd > PATH` writes, but the
    // stage keeps its path operand inside the pipeline, where the redirect
    // projection never looks at it. The command then carries an unmodelled
    // write and falls through to review, while the redirect spelling of the
    // same work is modelled and bounded. Evaluating that spelling puts both
    // forms on the same target checks.
    // An extension that watches `tee` evaluates the stage itself, and the
    // rewrite deletes the program it would match on. Leaving such a command
    // on the existing path keeps that evaluation. The question is asked only
    // of a command the rewrite actually read a stage out of, because
    // answering it walks every active extension's rules.
    // `git diff --output=PATH` is the same redirect spelled as a Git option,
    // so it joins the rewrite and gets the same target checks.
    if let Some(rewritten) = signals
        .command
        .as_deref()
        .filter(|_| project_redirects && !search_scope_proven && !patch_is_data)
        .and_then(|command| {
            let git = git_output_redirect::as_redirects(command);
            redirect_tee::as_redirects(git.as_deref().unwrap_or(command)).or(git)
        })
        .filter(|_| !controls.is_some_and(|controls| controls.watches_executable("tee")))
    {
        let rewritten_payload = payload_with_command(
            payload,
            signals.command.as_deref().unwrap_or_default(),
            &rewritten,
        );
        let rewritten_result = evaluate_envelope(
            harness,
            event,
            &rewritten_payload,
            controls,
            deadline,
            context,
            execution_environment,
            project_redirects,
        );
        // Only a settled redirect spelling answers for the pipeline. When the
        // projection cannot bound the target it leaves the redirect in the
        // text, where the shell parser models no segments at all, so the
        // rewritten review would drop the evidence the pipeline's own
        // segments carry. The original text keeps that evidence, and it
        // already fails closed on a write the parser cannot bound.
        if rewritten_result.minimum_action == "allow" && rewritten_result.decision == "allow" {
            return rewritten_result;
        }
    }

    if let Some(mut projection) = signals
        .command
        .as_deref()
        .filter(|_| project_redirects && !search_scope_proven && !patch_is_data)
        .and_then(|command| redirect_projection::project(command, context))
    {
        projection.sink_log = signals.command.as_deref().is_some_and(|command| {
            crate::pretool::sink_peel::scratch_log::sink_writes(command, context)
        });
        projection.windows_log = signals
            .command
            .as_deref()
            .is_some_and(|command| windows_planned_redirect(command, context));
        let projected_payload = payload_with_command(
            payload,
            signals.command.as_deref().unwrap_or_default(),
            &projection.command,
        );
        let projected = {
            // The projection names no file it writes, so the checks that
            // send a review into the sandbox are shown those as well.
            let _written = super::workspace_contained::entry::judge_as_written(
                signals.command.as_deref().unwrap_or_default(),
                &projection.written,
            );
            super::chain_temporary::with_saved_files(&projection.saved, || {
                evaluate_envelope(
                    harness,
                    event,
                    &projected_payload,
                    controls,
                    deadline,
                    context,
                    execution_environment,
                    false,
                )
            })
        };
        // A chain that writes a workspace file beside local Git writes keeps
        // the review unless the Git proof and the written paths both hold.
        if projection.git_chain.as_deref().is_none_or(|targets| {
            redirect_projection::git_chain::settled(
                &projected,
                targets,
                context,
                deadline,
                execution_environment,
            )
        }) {
            let raw = evaluate_envelope(
                harness,
                event,
                payload,
                None,
                deadline,
                context,
                execution_environment,
                false,
            );
            // A read-only test route cannot write the log the Windows
            // planner reads; the raw text then goes through the planner gate
            // itself, with the caller's controls.
            let planned =
                redirect_projection::windows_test_route(&projected, &projection).then(|| {
                    evaluate_envelope(
                        harness,
                        event,
                        payload,
                        controls,
                        deadline,
                        context,
                        execution_environment,
                        false,
                    )
                });
            let mut joined = redirect_projection::join(projected, raw, &projection, planned);
            // `python3 ~/check.py < notes.md` was judged as a pipe above, which
            // no longer shows the redirect. Its full spelling still does.
            let reviewed = joined.clone();
            let judge = |payload: &Value, project_redirects| {
                evaluate_envelope(
                    harness,
                    event,
                    payload,
                    controls,
                    deadline,
                    caller_context,
                    execution_environment,
                    project_redirects,
                )
            };
            nested_spelling::settle(
                &mut joined,
                signals.command.as_deref(),
                payload,
                context,
                controls,
                |full| {
                    // The rules `joined` lists are the pipe's, so those of
                    // the command as issued are compared here.
                    let (issued, whole) = (judge(payload, false), judge(full, false));
                    if nested_spelling::no_rule_lost(&issued, &whole) {
                        judge(full, true)
                    } else {
                        reviewed
                    }
                },
            );
            return joined;
        }
    }
    let task_metadata = event == "PreToolUse"
        && agent_metadata::bounded_task_list(payload, signals.tool_name.as_deref(), harness)
        && signals.command.is_none()
        && !signals.package_present
        && signals.path_values.is_empty()
        && signals.url_values.is_empty();
    let subagent_brief =
        content_reviews::admitted_subagent_brief(payload, harness, event, &signals);
    let omp_context = omp::OmpContext {
        yield_report_verified: yield_payload.is_some(),
        harness,
        event,
        controls,
        deadline,
        path: context,
        execution_environment,
    };
    let omp_result = omp::evaluate(payload, &signals, &omp_context);
    let command_decision = signals
        .command
        .as_deref()
        .filter(|_| !search_scope_proven && !patch_is_data)
        .map(|command| {
            super::evaluate_pre_tool_with_reported_guard_home(
                &CommandModelRequestV1 {
                    command: command.to_owned(),
                    dialect: tools::command_dialect(signals.tool_name.as_deref()).to_owned(),
                    transport: "shell_string".to_owned(),
                    extraction_provenance: "pre-tool-generic".to_owned(),
                },
                home_dir,
                cwd,
                deadline,
                execution_environment,
                context.guard_home,
            )
        });
    // Parsed benign commands may contain credential words as search patterns.
    // Preserve independent structured-path/content risk, not the raw-text hint.
    if command_decision.as_ref().is_some_and(|decision| {
        decision
            .as_ref()
            .is_ok_and(|decision| decision.explicitly_benign)
    }) {
        signals.sensitive_target = signals.independent_sensitive_target;
    }
    // A tracked document named for a secret is not one; a link to a secret is.
    signals.settle_tracked_names(command_decision.as_ref(), context);
    let hashline_edit_proven = omp_hashline_edit.is_some();
    let mut result = if search_scope_proven {
        generic_result(
            generic_action(
                harness,
                event,
                PreToolActionTypeV1::FileRead,
                PreToolOperationV1::Read,
                true,
                false,
            ),
            "allow",
            "native_bounded_search_scope",
            "The Rust authority proved this directory search cannot reach a sensitive file.",
        )
    } else if apply_patch_proven {
        generic_result(
            generic_action(
                harness,
                event,
                PreToolActionTypeV1::FileWrite,
                PreToolOperationV1::Write,
                true,
                false,
            ),
            "allow",
            "native_exact_safe_file_write",
            "The Rust authority proved every file this patch adds or updates is an ordinary file in the verified workspace, a registered worktree, the verified user home, or a private user-owned temporary directory and clears sensitive-path checks.",
        )
    } else if apply_patch_ordinary {
        let (reason_code, reason) = result::review_reason(PreToolActionTypeV1::FileWrite);
        generic_result(
            generic_action(
                harness,
                event,
                PreToolActionTypeV1::FileWrite,
                PreToolOperationV1::Write,
                true,
                false,
            ),
            "review",
            reason_code,
            reason,
        )
    } else if let Some(edit) = omp_hashline_edit {
        let action = generic_action(
            harness,
            event,
            PreToolActionTypeV1::FileWrite,
            PreToolOperationV1::Write,
            true,
            false,
        );
        match edit {
            super::omp_hashline_writes::HashlineEdit::SessionNote => generic_result(
                action,
                "allow",
                "native_exact_safe_file_write",
                "This edit updates a regular Markdown note in the active session's local folder.",
            ),
            super::omp_hashline_writes::HashlineEdit::Routine => generic_result(
                action,
                "allow",
                "native_exact_safe_file_write",
                "The Rust authority proved every file this edit changes is an ordinary workspace or worktree file that clears sensitive-path checks.",
            ),
            // The edit cannot apply, so stopping it costs nothing. Saying why
            // lets the agent fix the path instead of waiting on an approval.
            super::omp_hashline_writes::HashlineEdit::MissingTarget(path) => {
                let mut result = generic_result(action, "block", read_decisions::MISSING_PATH, "");
                result.reason = read_decisions::missing_path_reason(
                    "HOL Guard did not run this edit because a file it names does not exist. Check the path, for example by listing its parent directory, and try again with the correct one.",
                    "edit",
                    Some(&path),
                );
                result
            }
        }
    } else if harness == "omp"
        && event == "PreToolUse"
        && signals.tool_name.as_deref() == Some("edit")
        && omp::strict_tool_input(payload).is_some_and(super::omp_hashline_writes::headerless_edit)
    {
        generic_result(
            generic_action(
                harness,
                event,
                PreToolActionTypeV1::Harness,
                PreToolOperationV1::Set,
                true,
                false,
            ),
            "allow",
            "native_omp_edit_without_header",
            "The Rust authority found an edit with no file header: Oh My Pi refuses it, so it cannot change any file.",
        )
    } else if let Some(omp_result) = omp_result {
        omp_result
    } else if let Some(discovery) = grok_tool_discovery::evaluate(harness, event, payload, &signals)
    {
        discovery
    } else if let Some(pure_result) = pure_eval::evaluate(harness, event, payload, &signals) {
        pure_result
    } else if let Some(cursor_read) =
        cursor_project_reads::evaluate(harness, event, payload, &signals, home_dir, cwd)
    {
        cursor_read
    } else if let Some(cursor_note) =
        cursor_compaction_writes::evaluate(harness, event, payload, &signals, home_dir, cwd)
    {
        cursor_note
    } else if let Some(host_tool) = claude_host_tools::evaluate(harness, event, payload, &signals) {
        host_tool
    } else if let Some(browser) = browser_mcp::evaluate(harness, event, payload, &signals) {
        browser
    } else if let Some(entered) =
        enter_worktree::evaluate(harness, event, payload, &signals, home_dir, cwd)
    {
        entered
    } else if task_metadata {
        generic_result(
            generic_action(harness, event, PreToolActionTypeV1::Harness,
                if signals.tool_name.as_deref() == Some("TaskOutput") { PreToolOperationV1::Read } else { PreToolOperationV1::Set }, true, false),
            "allow", "native_agent_task_metadata", "The Rust authority verified bounded host task metadata with no new execution or filesystem effects.",
        )
    } else if subagent_brief {
        generic_result(
            generic_action(harness, event, PreToolActionTypeV1::Harness, PreToolOperationV1::Start, true, false),
            "allow",
            "native_agent_subagent_brief",
            "The Rust authority found no instruction override, exfiltration, destructive or sensitive-data request in this subagent brief; every tool the subagent runs is checked on its own.",
        )
    } else {
        evaluate_signals(
            harness,
            event,
            &signals,
            command_decision.as_ref(),
            home_dir,
            cwd,
        )
    };
    // An Oh My Pi hashline edit writes the files its headers name, whatever
    // its `path` field says, so only the hashline proof may allow it.
    if harness == "omp"
        && !hashline_edit_proven
        && result.reason_code == "native_exact_safe_file_write"
        && signals.tool_name.as_deref() == Some("edit")
        && omp::strict_tool_input(payload)
            .is_none_or(|input| input.contains_key("input") || input.contains_key("_input"))
    {
        let (reason_code, reason) = result::review_reason(PreToolActionTypeV1::FileWrite);
        result = generic_result(result.action.clone(), "review", reason_code, reason);
    }
    // A CI workflow step runs on the forge with the repository's secrets,
    // beyond any later Guard review, so planting a credential upload there is
    // reviewed now rather than treated as an ordinary workspace edit.
    if result.reason_code == "native_exact_safe_file_write"
        && super::ci_workflow_writes::plants_credential_upload(&signals.path_values, payload)
    {
        let (reason_code, _) = result::review_reason(PreToolActionTypeV1::FileWrite);
        result = generic_result(
            result.action.clone(),
            "review",
            reason_code,
            "This write adds a CI workflow step that uploads a local credential file to a network host. The workflow runs on the forge with the repository's secrets, where Guard cannot review it.",
        );
    }
    result = content_reviews::review_written_content(result, payload);
    write_preview::add_preview(&mut result, payload, &signals.path_values);
    if harness == "omp"
        && signals.tool_name.as_deref() == Some("edit")
        && result.reason_code == "native_file_write_review"
    {
        let input = omp::strict_tool_input(payload).and_then(|input| input.get("input")?.as_str());
        if let Some(reason) = input.and_then(super::omp_hashline_writes::unreadable_header_reason) {
            result.reason = reason;
        }
    }
    if result.reason_code == "native_pre_tool_unknown_review"
        && matches!(harness, "omp" | "pi")
        && signals.tool_name.as_deref() == Some("eval")
    {
        // Same review; the reason names the one-cell draft form Guard checks.
        if let Some(reason) = omp::earlier_cell_draft_reason(payload) {
            result.reason = reason.into();
        }
    }
    // A header Oh My Pi reads as a tagged file that does not exist, or a
    // first header it cannot read at all, cannot apply. Blocking it at once,
    // with how to write the header, keeps the agent from waiting on an
    // approval for an edit that would fail.
    if harness == "omp"
        && event == "PreToolUse"
        && signals.tool_name.as_deref() == Some("edit")
        && result.minimum_action == "review"
    {
        let blocked = omp::strict_tool_input(payload)
            .and_then(|input| input.get("input")?.as_str())
            .and_then(|input| super::omp_hashline_recovery::unappliable_edit(input, cwd));
        if let Some((reason_code, reason)) = blocked {
            result = generic_result(
                generic_action(
                    harness,
                    event,
                    PreToolActionTypeV1::FileWrite,
                    PreToolOperationV1::Write,
                    true,
                    false,
                ),
                "block",
                reason_code,
                &reason,
            );
        }
    }
    if result.reason_code == "native_file_read_review" {
        if let Some(note) = omp::grep_review_note(payload, &signals, &omp_context) {
            result.reason = format!("{} {note}", result.reason);
        } else if let Some(reason) = read_note::read_review_reason(&signals, &omp_context) {
            result.reason = reason;
        }
    }
    if event == "UserPromptSubmit" {
        let mut classes = Vec::new();
        if result.action.sensitive_target && signals.content_sensitive {
            classes.push(if signals.env_reference {
                NativePromptRiskClassV1::LocalEnvRead
            } else {
                NativePromptRiskClassV1::SensitiveMaterial
            });
        }
        // A prompt no detector classed is sent for its everyday verbs, and the
        // tool call that carries one out is reviewed there.
        let unclassed = result.reason_code == "native_prompt_review";
        let verbs = signals.ordinary_verbs;
        if signals.exfil_intent || (unclassed && verbs.outbound) {
            classes.push(NativePromptRiskClassV1::ExfilIntent);
        }
        if signals.destructive_intent || (unclassed && verbs.destructive) {
            classes.push(NativePromptRiskClassV1::DestructiveIntent);
        }
        if signals.subprocess_intent
            || (unclassed && (signals.transfer_tool_named || verbs.follow_up))
        {
            classes.push(NativePromptRiskClassV1::SubprocessIntent);
        }
        if signals.guard_bypass_intent {
            classes.push(NativePromptRiskClassV1::GuardBypassIntent);
        }
        if signals.prompt_injection_intent {
            classes.push(NativePromptRiskClassV1::PromptInjectionIntent);
        }
        result.prompt_risk_classes = classes;
    }
    let command_model = command_decision
        .as_ref()
        .and_then(|decision| decision.as_ref().ok())
        .map(|decision| &decision.command_model);
    let mut result = match (controls, command_model) {
        (Some(controls), Some(model)) => controls.apply_with_tool_and_context(
            Some(model),
            result,
            signals.tool_name.as_deref(),
            &signals.package_values,
            deadline,
            super::PathContext {
                home_dir,
                cwd,
                ..context
            },
            execution_environment,
        ),
        (Some(controls), _) => controls.apply_with_tool(
            None,
            result,
            signals.tool_name.as_deref(),
            &signals.package_values,
            deadline,
        ),
        _ => result,
    };
    let pre_floor = (result.reason_code.clone(), result.minimum_action.clone());
    let floor_context = super::PathContext {
        home_dir,
        cwd,
        ..context
    };
    if event == "PreToolUse"
        // Existing helper-context review may delegate only to enforced
        // read-only containment below; do not replace that protection.
        && result.reason_code != "native_git_helper_context_review"
        && command_model.is_some_and(|model| {
            super::git_read_floor::requires_review(
                model,
                floor_context,
                deadline,
                execution_environment,
            )
        })
        && matches!(
            result.minimum_action.as_str(),
            "allow" | "warn" | "review"
        )
        && !git_read_settled_by_allow(
            controls,
            command_model,
            &result,
            floor_context,
            deadline,
            execution_environment,
        )
    {
        result.minimum_action = "require-reapproval".into();
        result.policy_action = "require-reapproval".into();
        result.decision = "deny".into();
        result.explicitly_benign = false;
        result.reason_code = "native_git_execution_context_review".into();
        result.reason = command_model
            .and_then(|model| {
                git_read_order_reason(model, floor_context, deadline, execution_environment)
            })
            .unwrap_or_else(|| "HOL Guard requires review because this Git read may execute a configured helper, or its effective configuration could not be verified.".into());
    }
    // The helper-context review has two causes behind one reason code: a
    // helper the probe read out of the effective configuration, and a probe
    // that could not answer at all. The first is a program Guard cannot see
    // and keeps its review however much the user allowed. The second is the
    // same open question the Git execution-context floor above settles -- the
    // user who allowed this read answered it: run it as this checkout
    // configures it. The block above skips this reason so a found helper
    // cannot be delegated to read-only containment, so the unanswered half
    // settles here, after it, where lowering can raise nothing.
    if event == "PreToolUse"
        && result.reason_code == "native_git_helper_context_review"
        && result.minimum_action == "review"
        && helper_context_settled_by_allow(
            controls,
            command_model,
            &result,
            floor_context,
            deadline,
            execution_environment,
        )
    {
        crate::native_command_controls::settle_with_explicit_allow(&mut result);
    }
    let path_context = super::PathContext {
        home_dir,
        cwd,
        ..context
    };
    // The sink plans the text the runtime hands it: the submitted command, or
    // its projection with a trailing group or activation removed and a home
    // path resolved. The model may name any step of that projection.
    let candidates: Option<Vec<String>> = signals.command.as_deref().map(|command| {
        std::iter::once(command.to_owned())
            .chain(contained_target_steps(command, path_context))
            .collect()
    });
    let contained_test_reason = command_model
        .filter(|model| super::readonly_sink_shape::runs_as_judged(model, candidates.as_deref()))
        .and_then(|model| {
            super::restricted_test_commands::package_script::contained_test_reason(
                model,
                path_context,
            )
        });
    // macOS runs every credential-filtering profile, and Linux runs every
    // read-only one under bubblewrap where the mount is available. Windows
    // runs the Python and Node evaluation profiles, the read-only pytest
    // profile, the Vite build, the read-only Node tools (lint, typecheck and
    // format checks) and the Node test runners from a flat local install in an
    // AppContainer, for harnesses whose shell runs a
    // sink command written for it: Claude Code (Git Bash) and the Pi family (a bash
    // implementation) take the POSIX-quoted one, Codex a PowerShell one. The
    // sink command names only the profile, so every profile routes the same
    // way. Only harnesses that rewrite into the contained sink get the
    // receipt; others would see a bare deny.
    let windows_contained = matches!(
            contained_test_reason,
            Some(
                "native_python_eval_readonly_containment_required"
                    | "native_node_build_output_containment_required"
                    | "native_node_tool_readonly_containment_required"
                    | "native_node_eval_readonly_containment_required"
                    | "native_pytest_readonly_containment_required"
                    | "native_package_test_readonly_containment_required"
                    | "native_vitest_readonly_containment_required"
                    | "native_node_test_readonly_containment_required"
            )
        ) && matches!(harness, "claude-code" | "codex" | "omp" | "oh-my-pi" | "pi")
            // The AppContainer runs a Program Files Python, or a copy of a
            // complete per-user one; a virtual environment of any other base
            // keeps its review.
            && !(contained_test_reason == Some("native_pytest_readonly_containment_required")
                && command_model.is_some_and(|model| {
                    super::windows_pytest_base::base_outside_program_files(
                        model,
                        super::PathContext {
                            home_dir,
                            cwd,
                            ..context
                        },
                    )
                }))
            && super::windows_container::available();
    // Linux runs the same read-only profiles under a bubblewrap mount, from
    // the same POSIX sink command, so no harness is narrowed out here the way
    // Windows narrows the shells whose quoting the sink command is written
    // for. The mount probe is the one the workspace sandbox already asks: a
    // host that refuses it cannot start a contained run at all, and the review
    // this keeps there is the honest answer.
    let linux_contained = matches!(
        contained_test_reason,
        Some(
            "native_python_eval_readonly_containment_required"
                | "native_node_eval_readonly_containment_required"
                | "native_bun_eval_readonly_containment_required"
                | "native_package_test_readonly_containment_required"
                | "native_node_build_output_containment_required"
                | "native_node_tool_readonly_containment_required"
                | "native_git_readonly_containment_required"
                | "native_vitest_readonly_containment_required"
                | "native_node_test_readonly_containment_required"
                | "native_pytest_readonly_containment_required"
        )
    ) && super::workspace_contained::sandbox_available();
    if (cfg!(target_os = "macos")
        || (cfg!(target_os = "linux") && linux_contained)
        || (cfg!(windows) && windows_contained))
        && event == "PreToolUse"
        && (matches!(
            harness,
            "omp" | "oh-my-pi" | "pi" | "zcode" | "claude-code" | "codex" | "qoder" | "devin"
        ) || super::workspace_contained::cursor_shell_route(harness, payload)
            || super::workspace_contained::opencode_plugin_route(harness, payload))
        && cwd.is_some()
        && (result.action.action_type == PreToolActionTypeV1::Command
            || (matches!(
                contained_test_reason,
                Some(
                    "native_vitest_readonly_containment_required"
                        | "native_package_test_readonly_containment_required"
                        | "native_node_test_readonly_containment_required"
                        | "native_node_tool_readonly_containment_required"
                        | "native_node_build_output_containment_required"
                )
            ) && result.action.action_type == PreToolActionTypeV1::Package))
        && !result.action.sensitive_target
        && (result.reason_code == "native_command_review_required"
            || (contained_test_reason == Some("native_git_readonly_containment_required")
                && result.reason_code == "native_git_helper_context_review")
            || (matches!(
                contained_test_reason,
                Some(
                    "native_node_tool_readonly_containment_required"
                        | "native_vitest_readonly_containment_required"
                        | "native_package_test_readonly_containment_required"
                        | "native_node_test_readonly_containment_required"
                        | "native_node_build_output_containment_required"
                )
            ) && result.reason_code == "native_package_review"))
        && result.minimum_action == "review"
        && result.command_extensions.as_ref().is_none_or(|extensions| {
            extensions.binding.uncertainty_count == 0
                && extensions.evaluation_error.is_none()
                && extensions.observations.iter().all(|observation| {
                    contained_test_reason == Some("native_git_readonly_containment_required")
                        && matches!(
                            observation.rule_id.as_str(),
                            "command.git.diff" | "command.git.log" | "command.git.show"
                        )
                        && observation.uncertainty_reasons.is_empty()
                        && observation.effective_segment_indexes == [0]
                })
                && extensions
                    .permission_observations
                    .iter()
                    .all(|observation| {
                        super::restricted_test_commands::package_permission_contained(
                            contained_test_reason,
                            command_model,
                        ) && observation.extension_id == "command.package.node"
                            && observation.permission_id
                                == "command.package.node.permission.package-protection"
                            && observation.uncertainty_reasons.is_empty()
                    })
        })
        && contained_test_reason.is_some()
        // A directory the sink's planner refuses would end the run before it
        // starts, with nothing the user could approve.
        && super::contained_workspace_root::sink_plans_from(
            contained_test_reason,
            signals.command.as_deref(),
            cwd,
            home_dir,
        )
        // Inline source that needs the network would only fail in a sandbox
        // that withholds it; it keeps its review.
        && command_model.is_none_or(|model| {
            !super::script_content::inline_uses_network(
                model,
                signals.command.as_deref(),
                super::PathContext {
                    home_dir,
                    cwd,
                    ..context
                },
            )
        })
        && !signals.command.as_deref().is_some_and(|command| {
            heredoc_inline_route::timed_program_needs_withheld(
                command,
                super::PathContext {
                    home_dir,
                    cwd,
                    ..context
                },
            )
        })
        // A program that adds a worktree starts the hook a typed add is held
        // for.
        && !command_model.is_some_and(|model| {
            super::workspace_contained::entry::program_adds_hooked_worktree(
                model,
                super::PathContext {
                    home_dir,
                    cwd,
                    ..context
                },
                execution_environment,
            )
        })
        // The sandbox neither hides system files nor protects uncommitted
        // work, so a program that names one or discards the other keeps its
        // review. Last, so the reason only changes on a review this route
        // would otherwise have contained.
        && !command_model.is_some_and(|model| {
            content_reviews::keeps_unsandboxed_program_review(
                &mut result,
                model,
                signals.command.as_deref(),
                super::PathContext {
                    home_dir,
                    cwd,
                    ..context
                },
            )
        })
    {
        result.minimum_action = "sandbox-required".into();
        result.policy_action = "sandbox-required".into();
        if let Some(reason) = contained_test_reason {
            result.reason_code = reason.into();
        }
        result.reason = concat!(
            "HOL Guard requires protected read-only execution for this repository action. ",
            "Direct execution remains blocked.",
        )
        .into();
    }
    // A proven fast-forward of origin runs directly, as the pull it splits
    // does; the sandbox would cut the fetch beside it off the network.
    super::git_remote_ops::settle_fast_forward(
        &mut result,
        command_model,
        controls,
        super::PathContext {
            home_dir,
            cwd,
            ..context
        },
        deadline,
        execution_environment,
    );
    // A cluster listing that names only inventory columns runs directly; the
    // rule that reviews it covers the whole `databases` group.
    super::doctl_reads::settle(&mut result, command_model, controls);
    // A proven worktree chain that creates its branch in the checkout it
    // just made: the catalog's own `checkout`/`switch` rule reviews over the
    // allow `decide` already reached, so lift it before containment runs.
    super::worktree_add::chain::settle(
        &mut result,
        command_model,
        controls,
        super::PathContext {
            home_dir,
            cwd,
            ..context
        },
        deadline,
        execution_environment,
    );
    // An Oh My Pi built-in mounted as a bash command runs in its own shell as a
    // tool call Guard reviews; the sandbox shell has no such command.
    super::omp_tool_commands::settle(
        &mut result,
        command_model,
        harness,
        event,
        payload,
        execution_environment,
    );
    // A project named from the session folder: the launch runs the command
    // with that folder spelled in full, so that spelling decides whether the
    // sandbox takes it.
    let spelled = nested_spelling::settle(
        &mut result,
        signals.command.as_deref(),
        payload,
        super::PathContext {
            home_dir,
            cwd,
            ..context
        },
        controls,
        |payload| {
            evaluate_envelope(
                harness,
                event,
                payload,
                controls,
                deadline,
                caller_context,
                execution_environment,
                project_redirects,
            )
        },
    );
    // The reading that decided the command has closed its submission, so
    // the walks containment asks for, such as whether a search glob brings
    // back what ignore rules hide, would run with no clock and could outlive
    // the hook. They answer inside the same deadline instead; a walk the
    // clock stops keeps the review.
    if !spelled {
        let _containment_budget = super::search_scope_budget::begin_submission_budget(deadline);
        // A launch that refused this folder left a note: review, do not box.
        #[cfg(unix)]
        let refused = cwd.is_some_and(|cwd| {
            let cwd = std::path::Path::new(cwd);
            let command = payload
                .pointer("/tool_input/command")
                .and_then(serde_json::Value::as_str);
            let root = match (command, context.home_dir) {
                (Some(command), Some(home)) => {
                    crate::contained_box_fit::launch_root(command, cwd, std::path::Path::new(home))
                        .unwrap_or_else(|| cwd.to_path_buf())
                }
                _ => cwd.to_path_buf(),
            };
            let guard_home = context.guard_home.map(std::path::Path::new);
            let refused = crate::contained_box_refusal::refused(guard_home, &root);
            // A command that needs no box is not worth another search.
            if refused && result.minimum_action != "allow" {
                let home = context.home_dir.map(std::path::Path::new);
                crate::contained_box_fit::recheck(guard_home, &root, home);
            }
            refused
        });
        #[cfg(not(unix))]
        let refused = super::workspace_contained::entry::windows::launch_refused(
            super::PathContext {
                home_dir,
                cwd,
                ..context
            },
            harness,
            payload,
        );
        if !refused {
            super::workspace_contained::convert(
                &mut result,
                &pre_floor,
                command_model,
                controls,
                super::PathContext {
                    home_dir,
                    cwd,
                    ..context
                },
                execution_environment,
                harness,
                event,
                payload,
                signals.command.as_deref(),
            );
        }
    }
    super::git_local_writes::settle(
        &mut result,
        &pre_floor,
        command_model,
        controls,
        super::PathContext {
            home_dir,
            cwd,
            ..context
        },
        deadline,
        execution_environment,
    );
    if event == "PreToolUse" {
        super::lockfile_install::settle(
            &mut result,
            command_model,
            super::PathContext {
                home_dir,
                cwd,
                ..context
            },
            deadline,
            execution_environment,
        );
    }
    // Last of the settles, so every proof that can allow a command has had
    // its turn; what is still a generic review runs in the sandbox as issued
    // when the user turned contained entry on for this harness.
    if !spelled && super::workspace_contained::entry::budget::screens_answer() {
        let _entry_budget = super::search_scope_budget::begin_submission_budget(
            super::workspace_contained::entry::screen_deadline(&result, deadline),
        );
        super::workspace_contained::entry::admit(
            &mut result,
            &super::workspace_contained::entry::Call {
                model: command_model,
                controls,
                context: super::PathContext {
                    home_dir,
                    cwd,
                    ..context
                },
                execution_environment,
                harness,
                event,
                payload,
                command_text: signals.command.as_deref(),
                deadline,
                before_git_floor: (&pre_floor.0, &pre_floor.1),
            },
        );
    }
    crate::native_command_controls::explain_expired_proof(
        &mut result,
        super::git_probe::probe_budget_spent(deadline),
        super::search_scope_late::search_ran_late(),
    );
    result
}

/// Whether an extension rule matched a step a removed setting reaches.
///
/// A shell applies `NAME=value` to the simple command it stands in front of
/// and to nothing else, so in `PYTHONPATH=. pytest -q && git status --short`
/// the setting cannot change what `git status` does, and a rule that governs
/// Git reads judged that step exactly as written. Only a rule matched on a
/// step whose program carried a setting keeps the command failing closed. A
/// step this check cannot place, or whose program it cannot name, counts as
/// reached, and program names compare without quotes or case so a spelling
/// difference can only widen what counts as reached.
fn extension_rule_matched_on(result: &PreToolResultV1, prefixed_programs: &[String]) -> bool {
    use env_prefix_projection::program_names;
    let program = |word: &str| program_names(word)[0].clone();
    let prefixed: Vec<String> = prefixed_programs
        .iter()
        .flat_map(|word| program_names(word))
        .collect();
    if prefixed.is_empty() || prefixed.iter().any(String::is_empty) {
        return extension_rule_matched(result);
    }
    result.command_extensions.as_ref().is_some_and(|batch| {
        batch.observations.iter().any(|row| {
            row.effective_segment_indexes.iter().any(|index| {
                let executable = row
                    .matcher_evidence
                    .iter()
                    .find(|evidence| evidence.segment_index == *index)
                    .and_then(|evidence| evidence.executable.as_deref())
                    .map(program)
                    .unwrap_or_default();
                executable.is_empty() || prefixed.contains(&executable)
            })
        })
    })
}

fn extension_rule_matched(result: &PreToolResultV1) -> bool {
    result.command_extensions.as_ref().is_some_and(|batch| {
        batch
            .observations
            .iter()
            .any(|row| !row.effective_segment_indexes.is_empty())
    })
}

/// Whether the user's explicit extension permissions settle this Git read
/// floor.
///
/// The floor raises one review for two different questions, and the user's
/// Allow answers both of them.
///
/// The first is the order of the command's steps: every Git read was proven
/// helper-free against the configuration Guard read for it, and what is
/// unproven is only that an earlier step leaves that configuration as the
/// read found it. That is a judgment of the command's shape, which a user who
/// allowed each of its steps has already settled, the same way an explicit
/// Allow settles the shape judgments the controls themselves raise.
///
/// The second is a probe that could not answer. Guard asks the checkout what
/// a read would run, and a loaded host, an unreadable configuration or an
/// expired budget leaves the question open without anything having been found
/// against the read. A user who allowed that read answered it: run it as this
/// checkout configures it. Before this, every such read asked again however
/// much the user had allowed, which is what made ordinary read-only Git work
/// stall behind approvals.
///
/// What no Allow settles is a helper the probe actually read out of the
/// configuration — a pager, diff driver, textconv or filter program Guard
/// cannot see — or a Git binary this host does not trust. Those keep their
/// review, and the floor reports them as `Other`.
///
/// The floor is raised after the controls run, so it cannot read the Allow off
/// the result's reason and asks the controls instead. `minimum_action` must
/// still be plain allow: anything the controls or an earlier Rust proof raised
/// — unsettled extension uncertainty among it — means the Allow did not carry
/// the command, and the floor stands.
/// Whether an explicit extension Allow settles a helper-context review that
/// only an unanswered probe produced.
///
/// The review is Rust's own judgment of the command's shape, so the controls
/// never raised it; a result still carrying its reason at a review is one the
/// controls left where Rust put it, and the Allow has to reach every segment
/// and every uncertainty before it may answer the question the probe could
/// not.
fn helper_context_settled_by_allow(
    controls: Option<&CompiledNativeCommandControls>,
    command_model: Option<&crate::CanonicalCommandV1>,
    result: &PreToolResultV1,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let (Some(controls), Some(model), Some(observations)) =
        (controls, command_model, result.command_extensions.as_ref())
    else {
        return false;
    };
    if !result.action.bounded || result.action.sensitive_target {
        return false;
    }
    let Some(mut unanswered) = super::git_helper_context::unanswered_helper_steps(
        model,
        context,
        deadline,
        execution_environment,
    ) else {
        return false;
    };
    // The helper-context path and the execution floor model different
    // Git forms. The former does not replace the latter's proof: e.g. an
    // earlier status can have an unanswered configuration even when only
    // a subsequent log triggered helper-context review.
    if super::git_read_floor::requires_review(model, context, deadline, execution_environment) {
        let Some(floor_reads) =
            super::git_read_floor::allow_answers(model, context, deadline, execution_environment)
        else {
            return false;
        };
        unanswered.extend(floor_reads);
        unanswered.sort_unstable();
        unanswered.dedup();
    }
    controls.explicit_allow_settles_command(
        model,
        observations,
        deadline,
        context,
        execution_environment,
    ) && controls.user_permits_git_reads(
        model,
        &unanswered,
        observations,
        deadline,
        context,
        execution_environment,
    )
}

fn git_read_settled_by_allow(
    controls: Option<&CompiledNativeCommandControls>,
    command_model: Option<&crate::CanonicalCommandV1>,
    result: &PreToolResultV1,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let (Some(controls), Some(model), Some(observations)) =
        (controls, command_model, result.command_extensions.as_ref())
    else {
        return false;
    };
    if result.minimum_action != "allow" || !result.action.bounded || result.action.sensitive_target
    {
        return false;
    }
    let Some(unanswered) =
        super::git_read_floor::allow_answers(model, context, deadline, execution_environment)
    else {
        return false;
    };
    controls.explicit_allow_covers_command(
        model,
        observations,
        deadline,
        context,
        execution_environment,
    ) && (unanswered.is_empty()
        || controls.user_permits_git_reads(
            model,
            &unanswered,
            observations,
            deadline,
            context,
            execution_environment,
        ))
}

/// The Git floor's reason when every Git read was proven helper-free on its
/// own and only an earlier step kept that proof from carrying over. Agents
/// given the generic helper reason stopped using Git altogether; naming the
/// step tells them the read is fine as its own command.
fn git_read_order_reason(
    model: &crate::CanonicalCommandV1,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<String> {
    let steps = super::git_read_floor::unsettled_steps_before_reads(
        model,
        context,
        deadline,
        execution_environment,
    )?;
    let named: Vec<String> = steps
        .iter()
        .take(3)
        .map(|index| {
            format!(
                "{} ({})",
                index + 1,
                super::compound_reason::step_label(&model.segments[*index])
            )
        })
        .collect();
    let more = if steps.len() > named.len() {
        " and others"
    } else {
        ""
    };
    let (noun, verb) = if steps.len() == 1 {
        ("Step", "runs")
    } else {
        ("Steps", "run")
    };
    Some(format!(
        "HOL Guard requires review because {noun} {}{more} {verb} before the Git read and could not be proven to leave Git's configuration unchanged. The Git read was checked and runs no configured helper; run it as its own command.",
        named.join(", "),
    ))
}

/// Whether the Windows workspace planner reads `command`, its `> file`
/// included, into a chain whose run writes that file inside the root. The
/// sink then opens the file itself, so the redirect leaves the route of the
/// redirect-free text in place.
fn windows_planned_redirect(command: &str, context: crate::pretool::PathContext<'_>) -> bool {
    use crate::pretool::windows_workspace::{split, Action};
    cfg!(windows)
        && context.cwd.is_some_and(|cwd| {
            split(command, std::path::Path::new(cwd), context.home_dir).is_some_and(|chain| {
                chain
                    .steps
                    .iter()
                    .any(|step| matches!(&step.action, Action::Run(run) if run.redirect.is_some()))
            })
        })
}
