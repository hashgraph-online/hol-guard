use crate::{parse_command, powershell_floors as ps, CanonicalCommandV1, CommandModelRequestV1};
use guard_secure_fs::sensitive_path_family;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Caller roots have explicit names; individual proofs still verify them on disk.
#[derive(Clone, Copy, Debug, Default)]
pub struct PathContext<'a> {
    pub home_dir: Option<&'a str>,
    /// The Guard home the hook reported: the store this decision is made
    /// against. Guard's own read-only commands may name it with `--home`,
    /// because that reads the store the hook already uses. Literal contexts
    /// leave this unset.
    pub guard_home: Option<&'a str>,
    pub cwd: Option<&'a str>,
    pub cdpath_unset: bool,
    /// No inherited `RUSTUP_TOOLCHAIN` or `RUSTUP_HOME` can change which
    /// toolchain the rustup proxy runs. Literal contexts leave this false.
    pub rustup_override_absent: bool,
    /// No inherited `GOTOOLCHAIN`, `GOROOT`, proxy, checksum-database or
    /// module-cache variable can choose which Go toolchain answers a query,
    /// where it is fetched from or whether it is verified. Literal contexts
    /// leave this false.
    pub go_toolchain_inert: bool,
    /// No inherited Cargo registry, transport, credential or alias variable
    /// can move the registry a Cargo query contacts, the index it reads or
    /// the credential provider it starts. Literal contexts leave this false.
    pub cargo_config_inert: bool,
    /// No inherited variable names the program Cargo starts for the compiler
    /// side of a manifest query: the `rustc` it runs to learn the host
    /// target, a wrapper around it, or a per-target runner or linker. Literal
    /// contexts leave this false.
    pub cargo_compiler_inert: bool,
    /// No inherited npm or Node variable can move npm's registry, config
    /// files or loaded code. Literal contexts leave this false.
    pub npm_config_inert: bool,
    /// No inherited `PIP_*` variable and no redirected user configuration
    /// directory can add an index query, a log file or another option to a
    /// pip command that names none. Literal contexts leave this false.
    pub pip_config_inert: bool,
    /// No inherited `PYTHON*` variable other than a fixed list of output
    /// and diagnostics switches can add a module path, a startup file or
    /// another interpreter option to a `python3 -c` filter. Literal contexts
    /// leave this false.
    pub python_environment_inert: bool,
    /// No inherited `PERL5OPT`, `PERL5LIB`, `PERLLIB` or `PERL5DB` can load
    /// code before a Perl script runs. Literal contexts leave this false.
    pub perl_environment_inert: bool,
    /// The shell expands `~` to `home_dir`: its HOME names the same
    /// directory. Literal contexts leave this false.
    pub shell_home_matches: bool,
    /// No inherited `RIPGREP_CONFIG_PATH` can prepend options such as
    /// `--pre`, `--hidden` or extra search paths to an `rg` command that
    /// omits `--no-config`. Literal contexts leave this false.
    pub ripgrep_config_absent: bool,
    /// No inherited `GEMRC`, `RUBYOPT`, `RUBYLIB` or `RUBYGEMS_GEMDEPS` can
    /// hand a RubyGems query a second configuration file, a load path or code
    /// to require before it starts, and no redirected `XDG_CONFIG_HOME`
    /// moves the user `gemrc` out of the directory the proof reads. Literal
    /// contexts leave this false.
    pub gem_config_absent: bool,
    /// No inherited `HTTPIE_CONFIG_DIR` or `XH_CONFIG_DIR` can move the
    /// `config.json` whose `default_options` HTTPie and `xh` prepend to
    /// every request. Literal contexts leave this false.
    pub http_config_absent: bool,
    /// No inherited `OPENSSL_CONF`, `OPENSSL_CONF_INCLUDE`, `OPENSSL_MODULES`
    /// or `OPENSSL_ENGINES` can point the `openssl` command at a
    /// configuration that loads a provider or engine library before it
    /// hashes a file. Literal contexts leave this false.
    pub openssl_config_absent: bool,
    /// No inherited `FFREPORT` makes `ffprobe` write a report file as
    /// `-report` does. Literal contexts leave this false.
    pub ffreport_absent: bool,
    /// No step of this command creates a filesystem entry, so a path with
    /// nothing at it now still has nothing at it when a read runs and cannot
    /// be a link a peer step planted. Literal contexts leave this false.
    pub creates_nothing: bool,
    /// What a `psql` read inherits from the session: startup files only a
    /// read without `-X` runs, and the server libpq picks. Literal contexts
    /// leave both false.
    pub psql_environment: PsqlEnvironment,
    /// Words of the segment being proven whose glob characters all sit
    /// inside quotes, so the shell passes them through as written. Empty
    /// when the segment text is beyond the simple quoting the lexer reads.
    pub literal_words: &'a [String],
}

mod brace_group;
mod contained_workspace_root;
mod contained_wrapper;
mod contained_wrapper_plan;
mod dotted_env_member;
mod git_format_value;
mod glob_brace_alternatives;
mod nested_project;
mod nested_spelling;
mod readonly_sink_shape;
// Retain the package-link detection characterization without granting authority.
#[cfg(all(test, target_os = "linux"))]
mod shared_packages;
#[cfg(target_os = "linux")]
mod venv_links;
#[doc(hidden)]
pub mod windows_container;
#[doc(hidden)]
pub mod windows_user_python;
pub mod windows_workspace;
#[cfg(unix)]
pub(crate) use contained_wrapper_plan::leading_cd_target;
pub use contained_wrapper_plan::{
    contained_wrapper_plan, contained_written_script, ContainedOutput, ContainedWorktreeAdd,
    ContainedWrapperCore, ContainedWrapperPlan, ContainedWrittenScript, CONTAINED_PUBLISH_REASON,
    CONTAINED_WORKTREE_ADD_REASON, CONTAINED_WRAPPER_PLAN_UNSUPPORTED,
    CONTAINED_WRITTEN_SCRIPT_REASON,
};

/// Whether `program <arguments>` is a matcher stage the contained sink may
/// run: it reads only standard input and names no file, pattern file or
/// other output.
pub fn contained_matcher_stage(program: &str, arguments: &[String]) -> bool {
    contained_wrapper::output_filters::matcher_stage(program, arguments)
}
#[cfg(windows)]
pub use workspace_contained::entry::replaceable_saves;
#[cfg(windows)]
pub use workspace_contained::entry::windows::{fits_command_line, reads_past_the_copy};
pub(crate) use workspace_contained::entry::ENTRY_REASON_TEXT;
mod claude_session_outputs;
pub(crate) mod curl_reads;
mod cursor_session_outputs;
mod in_process_scope;
pub mod package_broker;
pub use curl_reads::bound_curl_read_destinations;
pub use printf_words::printf_assigns;

/// Whether this host runs Guard's contained execution sink for a read-only
/// profile. macOS always does; a Linux host only where the bubblewrap probe
/// answers, so a host with no usable sandbox keeps the review it had.
pub fn workspace_sandbox_available() -> bool {
    workspace_contained::sandbox_available()
}
#[cfg(unix)]
mod contained_exact_shape;
pub(crate) mod dd_reads;
mod digest_check_list;
mod digest_reads;
pub(crate) mod docker_reads;
mod docker_start;
mod doctl_reads;
mod http_reads;
mod inert_environment;
pub(crate) mod kubectl_reads;
mod loopback_ports;
pub use loopback_ports::guard_daemon_ports;
pub(crate) use loopback_ports::{
    conventional_dev_port, daemon_env_port, daemon_state_port, GUARD_DAEMON_DEFAULT_PORT,
};
mod omp_tool_commands;
pub(crate) mod port_probes;
pub(crate) mod rsync_local;
mod which_on_path;
mod windows_escaped_paths;
pub(crate) mod workspace_contained;
#[cfg(unix)]
pub(crate) use contained_exact_shape::{
    exact_shape as workspace_exact_shape, runs_whole as workspace_runs_whole,
};
#[cfg(unix)]
pub use contained_exact_shape::{runs_only_with_contained_entry, sink_follows_folder_changes};
#[cfg(unix)]
pub(crate) use workspace_contained::entry::raw_shape as workspace_entry_shape;
pub(crate) use workspace_contained::scratch::{
    granted as workspace_scratch_granted, root as workspace_scratch_root,
};
pub(crate) use workspace_contained::with_session_home as workspace_session_home;
#[cfg(unix)]
pub(crate) use workspace_contained::Shape;
#[cfg(unix)]
pub(crate) use workspace_contained::PROFILE as WORKSPACE_PROFILE;
pub(crate) use workspace_contained::{command_shape, init_arguments};
pub(crate) mod directory_targets;
pub(crate) mod post_merge_hook;
pub(crate) mod workspace_git_config;
pub(crate) mod workspace_git_environment;
pub(crate) use directory_targets::safe_directory_target;
mod archive_listing;
mod awk_reads;
mod base64_reads;
mod brace_operands;
mod brace_words;
mod brew_reads;
mod bun_eval;
mod chain_temporary;
mod chain_temporary_cd;
mod clone_siblings;
mod compound_reason;
mod config_memo;
mod control_flow_chain;
mod control_flow_flatten;
#[cfg(unix)]
mod entered_scratch;
mod environment_names;
mod fanout_metadata;
mod fanout_reads;
pub(crate) use fanout_reads::git_xargs_compatibility_child;
mod filter_pattern_text;
mod find_reads;
mod for_loop_find_words;
mod for_loop_glob_words;
mod for_loop_unroll;
mod gem_reads;
pub(crate) mod git_apply_check;
mod git_bash_programs;
pub(crate) mod git_branch_listing;
pub(crate) mod git_clean_preview;
pub(crate) mod git_clone_local;
pub(crate) mod git_conditional_include;
mod git_config;
pub(crate) mod git_config_reads;
mod git_config_trust;
mod git_data_folder;
mod git_data_moves;
mod git_excludes_file;
pub(crate) mod git_grep;
pub(crate) mod git_hash_object;
mod git_init_chain;
pub(crate) mod git_init_target;
mod git_merge_driver;
pub(crate) mod git_merge_file_read;
pub(crate) mod git_merge_tree_read;
mod git_message_text;
pub(crate) mod git_object_reads;
mod git_read_floor;
mod git_reads;
mod git_ref_listings;
mod git_rev_list;
mod git_search_text;
pub(crate) mod git_side_record_reads;
mod git_signature_helper;
pub(crate) mod git_stash_reads;
pub(crate) mod git_submodule_reads;
pub(crate) mod git_tag_listing;
mod inplace_edit_reason;
pub(crate) mod recoverable_removal;
mod repo_create_reason;
mod root_removal;
mod write_free_steps;
use git_reads::safe_git_arguments;
mod git_helper_context;
pub(crate) mod git_history_reads;
mod git_hook_files;
pub(crate) mod git_listing_reads;
mod git_local_writes;
pub const GIT_MESSAGE_FILE: &str = "Git reads the commit message from a file. ";
pub const GIT_COMMIT_HOOKS: &str = "Guard could not rule out Git commit hooks. Changing the message or signer does not prevent hooks from running.";
mod git_ls_remote;
mod git_output_target;
mod git_probe;
mod git_push;
mod git_push_helper;
pub(crate) use git_push_helper::inline_setting as git_push_inline_setting;
mod git_read_after_allow;
mod git_remote_config;
mod git_remote_ops;
mod git_routes;
mod git_session_checkouts;
pub mod git_session_directory;
mod git_session_probe;
pub(crate) mod git_shortlog_reads;
mod git_step_preserves;
mod git_worktree;
pub(crate) mod github_conversation;
mod glob_words;
mod go_toolchain;
mod guard_catalog_names;
mod guard_diagnostics;
mod guard_home_option;
mod guard_launcher_name;
pub use guard_home_option::{guard_approval_inspection_command, guard_safety_guide_read_command};
mod guard_names;
mod guard_surface_writes;
mod headless_browser_captures;
mod headless_browser_peers;
mod headless_browser_reads;
mod helm_usage;
pub(crate) mod help_probes;
mod heredoc_page_dump;
mod home_program_metadata;
mod home_script_spelling;
mod hook_neutering;
mod host_facts;
mod installed_program_path;
mod list_wrapper;
mod listed_commits;
mod listing_reads;
mod listing_temporary;
mod liveness_probes;
pub(crate) mod local_page_picture;
mod lookup_reads;
mod manager_usage;
mod media_reads;
mod metadata_globs;
mod metadata_reads;
mod network_facts;
mod npm_environment;
mod npm_git_neighbors;
mod npm_reads;
mod npmrc_keys;
mod path_lookup_program;
mod path_word_reads;
mod pip_reads;
mod piped_group;
mod pnpm_reads;
mod postgres_reads;
mod preference_reads;
mod printf_words;
mod process_stops;
mod property_list_reads;
mod pytest_contained;
mod shell_limits;
pub(crate) use shell_limits::private_mask;
mod sqlite_dot_reads;
mod sqlite_reads;
mod status_facts;
mod subshell_list;
mod tool_bin_listing;
mod trailing_group;
mod trusted_location;
mod venv_program_path;
mod windows_pytest_base;
pub(crate) use git_routes::{
    git_dir_route_within_scope, git_route_within_workspace, git_route_without_repository,
    reads_without_repository,
};
mod apply_patch_split;
mod apply_patch_writes;
mod ci_workflow_writes;
mod data_heredocs;
mod install_script_writes;
mod literal_secrets;
mod literal_ssn_echo;
mod literal_text_args;
pub(crate) use literal_text_args::names_sensitive_path;
mod lockfile_install;
mod omp_file_url;
mod omp_hashline_recovery;
mod omp_hashline_writes;
mod option_patterns;
pub(crate) mod pipe_attacks;
mod planted_instructions;
mod pure_expression;
mod python_filter;
mod quoted_brackets;
mod read_paths;
mod source_file_words;
mod source_reads;
use source_reads::{plain_source_code_path, sensitive_command_input};
mod recursive_copy;
mod ref_name_words;
mod restricted_test_commands;
pub(crate) use restricted_test_commands::{manager_local_bin_arguments, manager_script_task};
mod removal_git_sources;
mod removal_git_state;
mod rust_toolchain;
mod rustfmt_check_children;
mod rustfmt_writes;
mod safe_links;
pub(crate) use safe_links::{every_removal_temporary, temporary_removal_segments};
pub(crate) mod safe_reads;
mod safe_scalar;
mod safe_writes;
pub(crate) use safe_writes::protected_checkout_destination;
mod script_content;
pub(crate) use script_content::{argv_script, ArgvScript};
pub use script_content::{register_network_broker_probe, NetworkBrokerProbe};
mod decompress_reads;
mod dump_filter_options;
mod name_pattern_text;
pub(crate) use name_pattern_text::pytest_keyword_expressions;
pub(crate) mod regular_file;
mod search;
pub(crate) use search::search_patterns;
mod search_pattern_clearance;
mod search_pattern_text;
mod search_scope;
mod search_scope_budget;
mod search_scope_cache_tag;
mod search_scope_filter;
mod search_scope_glob;
mod search_scope_ignore;
mod search_scope_late;
mod search_scope_listing;
mod search_scope_plain_skips;
pub(crate) mod search_scope_tracked;

pub use literal_secret_document::document_holds_literal_secret;
mod literal_secret_document;

/// Whether `value`, a path as a hook payload spelled it, resolves to a
/// committed dotenv template: the repository's index lists it and the secret
/// scan a tracked document already passes finds no live value in it. The
/// policy floor reads this where its own name-only screen has no working
/// directory to resolve against.
pub fn proven_tracked_dotenv_template(value: &str, cwd: Option<&str>) -> bool {
    search_scope_tracked::names::resolves_to_tracked_dotenv_template(value, cwd)
}

/// Whether `value`, a path as a hook payload spelled it, resolves to a
/// committed document named for the key it describes, such as
/// `private-key-jwt-client-auth.md`: the name the request wrote and the file
/// it lands on clear every sensitive family but the key-name rule, and the
/// repository's index lists the file with no secret in it. The policy floor
/// reads this where its own name-only screen has no working directory to
/// resolve against.
pub fn proven_tracked_key_named_document(value: &str, cwd: Option<&str>) -> bool {
    search_scope_tracked::names::resolves_to_tracked_key_named_document(value, cwd)
}
#[cfg(test)]
#[path = "credential_keyword_scan_list_tests.rs"]
mod credential_keyword_scan_list_tests;
mod mid_chain_cd;
mod search_scope_walk;
mod search_scope_walk_git;
pub(crate) mod secret_aliases;
pub(crate) mod sed_edits;
mod segment_proof;
mod shell_arithmetic;
mod shell_flow;
pub(crate) mod shell_literal;
mod shell_names;
mod shell_script;
mod shell_syntax_check;
mod simple_commands;
mod sink_peel;
mod stderr_merge;
mod stdin_filter_options;
mod stdin_filter_sort;
mod stdin_filters;
mod symlink_writes;
mod tool_inventory_reads;
mod tree_reads;
mod tree_writers;
pub(crate) mod version_probes;
pub(crate) mod wget_reads;
#[cfg(test)]
#[path = "workspace_contained_credential_names_tests.rs"]
mod workspace_contained_credential_names_tests;
#[cfg(test)]
#[path = "workspace_contained_effects_tests.rs"]
mod workspace_contained_effects_tests;
#[cfg(test)]
#[path = "workspace_contained_find_sed_group_tests.rs"]
mod workspace_contained_find_sed_group_tests;
#[cfg(test)]
#[path = "workspace_contained_git_tests.rs"]
mod workspace_contained_git_tests;
#[cfg(test)]
#[path = "workspace_contained_lookups_tests.rs"]
mod workspace_contained_lookups_tests;
#[cfg(test)]
#[path = "workspace_contained_name_pattern_tests.rs"]
mod workspace_contained_name_pattern_tests;
#[cfg(test)]
#[path = "workspace_contained_package_tests.rs"]
mod workspace_contained_package_tests;
#[cfg(test)]
#[path = "workspace_contained_qoder_tests.rs"]
mod workspace_contained_qoder_tests;
#[cfg(test)]
#[path = "workspace_contained_runner_broker_tests.rs"]
mod workspace_contained_runner_broker_tests;
#[cfg(test)]
#[path = "workspace_contained_runner_tests.rs"]
mod workspace_contained_runner_tests;
#[cfg(test)]
#[path = "workspace_contained_search_widening_tests.rs"]
mod workspace_contained_search_widening_tests;
#[cfg(test)]
#[path = "workspace_contained_sibling_tests.rs"]
mod workspace_contained_sibling_tests;
#[cfg(test)]
#[path = "workspace_contained_tests.rs"]
mod workspace_contained_tests;
#[cfg(test)]
#[path = "workspace_contained_xargs_sed_tests.rs"]
mod workspace_contained_xargs_sed_tests;
mod worktree_add;
mod worktree_maintenance;
mod worktree_writes;
pub(crate) use worktree_writes::linked_worktree_dirs;
mod wrangler_reads;
mod yaml_query_reads;

pub mod generic;
mod package_scripts_disabled;
pub use package_scripts_disabled::{held_command_installs, no_script_install_command};

pub use directory_targets::inherited_session;
pub use generic::evaluate_pre_tool_envelope_with_context;
pub use generic::evaluate_pre_tool_envelope_with_execution_context;
pub use generic::evaluate_pre_tool_envelope_with_extensions;
pub use generic::prompt_asks_for_local_secrets;
pub use generic::{bindable_setting, reviewable_setting_name};
pub use generic::{
    bounded_task_metadata_output, claude_host_tool_output, evaluate_pre_tool_envelope,
};
pub(crate) use generic::{
    quiet_setting, shown_cleared_setting, shown_exported_setting, shown_prefix_setting,
};
pub use git_push::{
    install_git_push_verdict, push_environment_git, GitPushRequest, GitPushVerdict,
};
pub(crate) use git_read_after_allow::git_reads_after_allowed_steps;
pub(crate) use git_step_preserves::{
    git_step_overwrites_what_runs_next, step_preserves_later_programs,
};
pub(crate) use mid_chain_cd::entered_mid_chain;
pub use omp_hashline_writes::edit_file_paths;
pub use read_paths::allowances::agent_notes::proven_agent_notes_document;
pub use read_paths::{proven_repository_hidden_document, repository_git_config_text_free};
pub use safe_scalar::PsqlEnvironment;
pub(crate) use script_content::{
    activation_script_text, backgrounded_launch, deno_eval_takes_value,
    interpreter_option_takes_value, models_exactly, prefixed_launch, sequential_jobs,
    sole_launch_sources, sole_program_sources, sole_shell_script_source, sourced_program_sources,
    sourcing_bounded_sources,
};
#[cfg_attr(not(unix), allow(unused_imports))]
pub(crate) use script_content::{launch_loopback_ports, node_options};
pub use search_scope_tracked::proven_project_document;
pub(crate) use segment_proof::{
    benign_command_segments, git_read_cwd_compound_context, leading_cd_segment,
    reads_safe_after_leading_cd, segments_safe_alone, verified_leading_cd_target,
    without_stderr_merge,
};
pub(crate) use worktree_add::{entered_checkouts, new_checkout_route, verified_leading_cd};

/// Whether this evaluation already proved `segment` as a safe `origin`
/// refresh or feature push.
pub(crate) fn verified_origin_operation(
    segment: &crate::CommandSegmentV1,
    context: PathContext<'_>,
) -> bool {
    git_remote_ops::verified(segment, context)
}

fn executable_basename(executable: &str) -> &str {
    executable.rsplit(['/', '\\']).next().unwrap_or(executable)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreToolDecisionV1 {
    pub decision: String,
    pub minimum_action: String,
    pub reason_code: String,
    pub reason: String,
    pub explicitly_benign: bool,
    pub command_model: CanonicalCommandV1,
}

fn pretool_decision(
    command_model: CanonicalCommandV1,
    minimum_action: &str,
    reason_code: &str,
    reason: &str,
) -> PreToolDecisionV1 {
    let explicitly_benign = minimum_action == "allow";
    PreToolDecisionV1 {
        decision: if explicitly_benign {
            "allow".to_owned()
        } else {
            "deny".to_owned()
        },
        minimum_action: minimum_action.to_owned(),
        reason_code: reason_code.to_owned(),
        reason: reason.to_owned(),
        explicitly_benign,
        command_model,
    }
}

pub(super) fn normalized_haystack(value: &str) -> String {
    value.to_ascii_lowercase().replace('\\', "/")
}

/// Whether `command` runs `rm -rf` on the filesystem root, a system
/// directory, a home or a direct child of one.
pub(crate) fn removes_a_root(command: &str) -> bool {
    root_removal::removes_a_root(&normalized_haystack(
        &root_removal::without_find_terminator(command),
    ))
}

/// Floors no extension permission can settle: Guard self-protection, secret
/// exfiltration, a spelled-out key, token or password, a glob that could name
/// a secret file, a printed Social Security number, and Git configuration
/// that runs a program Guard cannot read. An unproven model has no segments to screen, so it is a floor itself
/// rather than passing every screen.
pub(crate) fn fixed_command_floor(model: &CanonicalCommandV1) -> bool {
    model.confidence != "exact"
        || model.segments.is_empty()
        || model
            .segments
            .iter()
            .any(crate::command_compatibility::git_runs_configured_program)
        || rustfmt_writes::has_toolchain_selector(model)
        || rustfmt_writes::has_mixed_rewrite(model)
        || reaches_guard(model)
        || ps::sensitive_exfiltration(model, sensitive_command, exfiltration_command)
        || model.segments.iter().any(selects_secret_outside_message)
        // A spelled-out key, token or password is in the transcript and the
        // shell history the moment the command runs, whatever the program.
        || literal_secrets::holds_literal_secret(&model.normalized_text)
        // So is a printed Social Security number.
        || literal_ssn_echo::echoes_ssn(&model.normalized_text)
}

/// Guard self-protection: the command drives Guard's own controls or names
/// its state, programs or installation outside a message. The sandbox is no
/// answer for these, so contained entry keeps their review too.
pub(crate) fn reaches_guard(model: &CanonicalCommandV1) -> bool {
    crate::command_critical_floors::guard_control_block_in_launcher_text(&model.normalized_text)
        || crate::command_critical_floors::guard_control_block_in_command(
            &crate::canonical_command::CanonicalCommand::from_v1(model),
        )
        || model.segments.iter().enumerate().any(|(index, segment)| {
            names_guard_outside_message(segment, &guard_names::moved_by(&model.segments[..index]))
        })
}

/// A Git alias, hook or config value can carry a program the parser never
/// models; any argument naming Guard, other than a commit message, keeps the
/// native decision.
///
/// The repository `gh` selects with `--repo` or `-R` is not such an argument:
/// `owner/name` names a repository on the GitHub host, never a local file,
/// program or process, so a repository called `hol-guard` keeps the Allow.
/// The same holds for the owner and name in a `gh api repos/{owner}/{name}/...`
/// endpoint; the rest of that path is still checked. A raw `-f` field of that
/// call is a string in the request body, so only Guard's state counts there.
/// So is the search pattern of a Git diff or log read (`-G`, `-S`, `--grep`).
///
/// Git and directory changes take checkout paths, pathspecs and remote URLs.
/// Those name Guard only when they reach its state, an installed Guard
/// program or shell text an alias could run; see [`guard_names`].
fn names_guard_outside_message(
    segment: &crate::CommandSegmentV1,
    moved: &guard_names::Moved,
) -> bool {
    let selectors = github_repository_values(segment);
    let endpoint = github_api_endpoint(segment);
    let mut raw_fields =
        endpoint.map_or_else(Vec::new, |_| guard_names::github_api_raw_fields(segment));
    raw_fields.extend(guard_names::git_search_patterns(segment));
    let by_location = guard_names::judged_by_location(segment);
    // `gh` hands its own operands (a title, a label, a body file) to the API,
    // never to a shell, so whitespace there is not shell text. Arguments
    // after `--` go to Git (`gh repo clone ... -- --config ...`) and keep it.
    let literal: Vec<&String> = if crate::command_compatibility::basename(segment) == "gh" {
        segment
            .arguments
            .iter()
            .take_while(|argument| *argument != "--")
            .collect()
    } else {
        Vec::new()
    };
    arguments_outside_message(segment).any(|argument| {
        if selectors
            .iter()
            .any(|selector| std::ptr::eq(*selector, argument))
        {
            return false;
        }
        if endpoint.is_some_and(|endpoint| std::ptr::eq(endpoint, argument)) {
            return names_guard(github_api_path_after_repository(argument).unwrap_or(argument));
        }
        if raw_fields
            .iter()
            .any(|field| std::ptr::eq(*field, argument))
        {
            return guard_names::names_guard_state(argument);
        }
        if by_location && literal.iter().any(|value| std::ptr::eq(*value, argument)) {
            return guard_names::names_guard_literal(argument, moved);
        }
        if by_location {
            return guard_names::names_guard_location(argument, moved);
        }
        names_guard(argument)
    })
}

/// Whether a Git, `gh` or directory-change argument relative to the
/// directory the command started in reaches Guard there. A repository
/// selector, an API endpoint or a request-body field names no local file, so
/// none of them is resolved. See [`guard_names::names_guard_from_start`].
pub(crate) fn names_guard_from_start(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    model.segments.iter().any(|segment| {
        if !guard_names::judged_by_location(segment) {
            return false;
        }
        let mut remote = github_repository_values(segment);
        let endpoint = github_api_endpoint(segment);
        remote.extend(endpoint);
        if endpoint.is_some() {
            remote.extend(guard_names::github_api_raw_fields(segment));
        }
        // A Git search pattern is text to match, not a path.
        remote.extend(guard_names::git_search_patterns(segment));
        arguments_outside_message(segment)
            .filter(|argument| !remote.iter().any(|value| std::ptr::eq(*value, *argument)))
            .any(|argument| guard_names::names_guard_from_start(argument, context.cwd))
    })
}

fn names_guard(argument: &str) -> bool {
    let lowered = argument.to_ascii_lowercase();
    ["hol-guard", "plugin-guard", ".hol-guard"]
        .iter()
        .any(|needle| lowered.contains(needle))
}

/// The endpoint operand of `gh api`, found by the same parser that
/// classifies the call. An argument list it cannot parse has no endpoint.
fn github_api_endpoint(segment: &crate::CommandSegmentV1) -> Option<&String> {
    if crate::command_compatibility::basename(segment) != "gh" {
        return None;
    }
    let start = crate::github_command_capabilities::global_options_end(&segment.arguments)?;
    let (first, rest) = segment.arguments[start..].split_first()?;
    if first != "api" {
        return None;
    }
    let index = crate::github_command_capabilities::api_endpoint_index(rest)?;
    rest.get(index)
}

/// The part of a `repos/{owner}/{name}/...` endpoint after the repository,
/// or `None` when the endpoint does not start with a valid `owner/name`.
fn github_api_path_after_repository(endpoint: &str) -> Option<&str> {
    let path = endpoint.strip_prefix('/').unwrap_or(endpoint);
    let path = path.strip_prefix("repos/")?;
    let mut parts = path.splitn(3, '/');
    let owner = parts.next()?;
    let name = parts.next()?;
    let name = name.split(['?', '#']).next()?;
    if [owner, name]
        .iter()
        .any(|part| part.trim_matches('.').is_empty())
    {
        return None;
    }
    let repository = format!("{owner}/{name}");
    if !crate::command_compatibility::github_repository_selector(&repository) {
        return None;
    }
    Some(&path[repository.len()..])
}

/// The `owner/name` values `gh` provably reads as its `--repo` selector.
///
/// A `--repo` that follows a flag taking a value is that flag's value, so
/// `gh gist create --desc --repo .hol-guard/receipts.json` uploads the Guard
/// path. A selector only counts when the token before it cannot take it as a
/// value, and never after `--`, where every argument is positional.
fn github_repository_values(segment: &crate::CommandSegmentV1) -> Vec<&String> {
    if crate::command_compatibility::basename(segment) != "gh" {
        return Vec::new();
    }
    let arguments = &segment.arguments;
    let merge = arguments.len() > 1 && arguments[0] == "pr" && arguments[1] == "merge";
    let free = |flag: usize| flag == 0 || !takes_next_value(&arguments[flag - 1], merge);
    let mut values = Vec::new();
    for (index, argument) in arguments.iter().enumerate() {
        if argument == "--" {
            break;
        }
        let value = match argument.strip_prefix("--repo=") {
            Some(value) => free(index).then_some(value),
            None if index > 0 && matches!(arguments[index - 1].as_str(), "--repo" | "-R") => {
                free(index - 1).then_some(argument.as_str())
            }
            None => None,
        };
        if value.is_some_and(crate::command_compatibility::github_repository_selector) {
            values.push(argument);
        }
    }
    values
}

/// Whether `gh` could read the argument after `token` as `token`'s value.
/// Only `gh pr merge`'s boolean flags are known not to.
fn takes_next_value(token: &str, merge: bool) -> bool {
    const MERGE_BOOLEANS: [&str; 11] = [
        "--squash",
        "-s",
        "--merge",
        "-m",
        "--rebase",
        "-r",
        "--auto",
        "--admin",
        "--disable-auto",
        "--delete-branch",
        "-d",
    ];
    token.len() > 1
        && token.starts_with('-')
        && !(token.starts_with("--") && token.contains('='))
        && !(merge && MERGE_BOOLEANS.contains(&token))
}

/// A glob or brace pattern, other than a commit message, that the shell or a
/// Git pathspec could expand to a secret file name. Rust reviews such a read
/// as an unproven shape rather than as secret access, so without this floor
/// an explicit Allow would settle `git diff --no-index .en? README.md`.
///
/// Two kinds of text are not screened as a pattern:
/// - Text whose last path component has whitespace outside any `[...]` or
///   `{...}`, such as a comment body or a query. A match would have to hold
///   that whitespace literally. Whitespace inside a class (`'[ .]env'`) can
///   still match `.env`, so it is screened.
/// - A `name=value` field whose name is a plain word, that is not an
///   option and that has no `/`. A `*` or `?` there matches only names that start with `if=`, so
///   the field is screened only for the words its braces expand to, each as
///   a literal path: `if=.e{n,m}v` makes `if=.env`, and
///   `if={safe:dummy,.env}` makes `if=.env`. A `{v..v}` sequence is not
///   followed and keeps the floor. With a `/`, Git can read the word as a
///   path whose first component holds the `=`: `x=y/../.en*` is `.en*`. An
///   `=` inside a pattern (`[=.]env`,
///   `{=,.}env`) is not a field, so the whole word is screened.
///
/// A class the glob check reads differently from the shell and Git is
/// screened as `?`; see [`readable_pattern`].
fn selects_secret_outside_message(segment: &crate::CommandSegmentV1) -> bool {
    // A `git config --get-regexp` operand names configuration keys, so the
    // wider path questions -- which refuse every pattern holding a `.*` --
    // would floor an ordinary `remote.*url` read. The pattern still faces the
    // markers the glob's own text names, the screen a search pattern faces.
    let patterns = git_config_reads::configuration_patterns(segment);
    // A word after the standalone `--` delimiter is positional, even if it
    // looks like `--name=value`. Git treats it as a pathspec, so discarding
    // its prefix before screening could conceal credential-named files.
    let mut positional = false;
    // For grep/rg, -e/-f (or --regexp/--file) consume their next word as
    // a pattern or pattern-file operand, even when that word is "--".
    let program = crate::command_compatibility::basename(segment);
    let git = program == "git";
    let git_subcommand = crate::command_compatibility::git_command_index(&segment.arguments)
        .and_then(|index| segment.arguments.get(index))
        .filter(|_| git);
    let pattern_options = matches!(program.as_str(), "grep" | "rg")
        || git_subcommand.is_some_and(|command| command == "grep");
    // `--no-index` reads its operands as plain files, not pathspecs.
    let pathspecs = git
        && !segment
            .arguments
            .iter()
            .any(|argument| argument == "--no-index");
    let mut pattern_value = false;
    arguments_outside_message(segment).any(|argument| {
        let is_pattern_value = std::mem::take(&mut pattern_value);
        if argument == "--" && !is_pattern_value {
            positional = true;
            return false;
        }
        // An exclusion pathspec after `--` only removes paths from what Git
        // reads, so a glob in it selects nothing: `git grep x -- src
        // ':!*.md'` searches less than `git grep x -- src`. The glob would
        // otherwise read as one that could pick a key-named document.
        if positional && pathspecs && git_reads::exclusion_magic(argument) {
            return false;
        }
        if pattern_options
            && !positional
            && !is_pattern_value
            && matches!(argument.as_str(), "-e" | "--regexp" | "-f" | "--file")
        {
            pattern_value = true;
        }
        if !positional && git_format_value::pretty_format_value(git_subcommand, argument) {
            return false;
        }
        let last_component = argument.rsplit('/').next().unwrap_or(argument);
        if !argument.contains(['*', '?', '[', '{']) || readable_pattern(last_component).1 {
            return false;
        }
        if patterns.contains(&argument.as_str()) {
            return search::literal_glob_names_sensitive_path(&readable_pattern(argument).0);
        }
        match argument.split_once('=') {
            // A long option's name is not a path. `grep --include=*.tsx`
            // selects files called `*.tsx`; the `--include=` in front of the
            // glob is the option. Reading the whole token as one glob makes
            // it match `--include=private-key.tsx`, so an ordinary filtered
            // search picks up a fixed floor no Allow can settle. The value
            // after the `=` still faces every screen a bare operand faces.
            Some((name, value)) if !positional && option_name(name) => {
                sensitive_read_path_argument(&readable_pattern(value).0)
            }
            Some((name, _))
                if !argument.starts_with('-')
                    && !argument.contains('/')
                    && plain_field_name(name) =>
            {
                brace_words::shell_brace_words(argument).is_none_or(|words| {
                    words.len() > 1
                        && words.iter().any(|word| {
                            word.split_once('=')
                                .is_some_and(|(_, value)| sensitive_literal_path(value))
                        })
                })
            }
            _ => sensitive_read_path_argument(&readable_pattern(argument).0),
        }
    })
}

/// A path that names a secret or credential file as written, with no glob:
/// `.env`, `id_rsa`, or `host:.env`.
fn sensitive_literal_path(value: &str) -> bool {
    let normalized = normalized_haystack(value);
    [
        normalized.as_str(),
        normalized.rsplit_once(':').map_or("", |(_, tail)| tail),
    ]
    .iter()
    .any(|candidate| {
        let relative = Path::new(candidate.strip_prefix("./").unwrap_or(candidate));
        guard_secure_fs::sensitive_path_family_beside_name_proof(relative).is_some()
            || guard_secure_fs::credential_named_path(relative)
    })
}

/// Whether `name` is an option's name -- `--include`, `-I` -- rather than a
/// path or a field name. A leading-dash word spelled with ordinary option
/// characters qualifies; `--a/b` and `-./x` keep their path reading.
fn option_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('-') else {
        return false;
    };
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// A field name such as `if`, `query` or `user.name`: no glob or brace
/// character, so the `=` after it cannot be part of a pattern.
fn plain_field_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// `text` with each `[...]` class that the glob check cannot read replaced
/// by `?`, and whether `text` has whitespace outside every class and brace.
///
/// The shell and Git take a `]` right after `[`, `[!` or `[^` as a member,
/// let a backslash escape the next character, and read `[:space:]`-style
/// names inside a class. So `'[] .]env'`, `'[\] .]env'` and
/// `'[[:space:].]env'` are each one class that can match `.env`. The glob
/// check closes a class at its first `]`, so it would read them as a short
/// class and literal text. Such a class becomes `?`, which matches any one
/// character. A `[` with no closing `]` is literal.
fn readable_pattern(text: &str) -> (String, bool) {
    let chars: Vec<char> = text.chars().collect();
    let (mut read, mut spaced, mut brace, mut index) = (String::new(), false, 0usize, 0);
    while let Some(&c) = chars.get(index) {
        if c == '[' {
            if let Some((end, readable)) = class_end(&chars, index) {
                if readable {
                    read.extend(&chars[index..=end]);
                } else {
                    read.push('?');
                }
                index = end + 1;
                continue;
            }
        }
        match c {
            '\\' if index + 1 < chars.len() => {
                read.extend(&chars[index..index + 2]);
                index += 2;
                continue;
            }
            '{' => brace += 1,
            '}' if brace > 0 => brace -= 1,
            _ => spaced |= c.is_whitespace() && brace == 0,
        }
        read.push(c);
        index += 1;
    }
    (read, spaced)
}

/// The index of the `]` that closes the class opened at `start`, and whether
/// the glob check reads the class the same way: no leading `]`, no backslash
/// and no `[:name:]`, `[=c=]` or `[.c.]` inside it.
fn class_end(chars: &[char], start: usize) -> Option<(usize, bool)> {
    let mut index = start + 1;
    if matches!(chars.get(index), Some('!' | '^')) {
        index += 1;
    }
    let mut readable = chars.get(index) != Some(&']');
    if !readable {
        index += 1;
    }
    while let Some(&c) = chars.get(index) {
        match (c, chars.get(index + 1)) {
            (']', _) => return Some((index, readable)),
            ('\\', _) => {
                readable = false;
                index += 1;
            }
            ('[', Some(&kind @ (':' | '=' | '.'))) => {
                readable = false;
                if let Some(close) = (index + 2..chars.len().saturating_sub(1))
                    .find(|&at| chars[at] == kind && chars[at + 1] == ']')
                {
                    index = close + 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// A segment's arguments other than a `-m`/`--message` commit message.
fn arguments_outside_message(
    segment: &crate::CommandSegmentV1,
) -> impl Iterator<Item = &String> + '_ {
    // Git diff/log/show/checkout/restore use -m for merge handling, not
    // for a message. Hiding the following "--" would hide a pathspec.
    let merge_flag = crate::command_compatibility::basename(segment) == "git"
        && crate::command_compatibility::git_command_index(&segment.arguments)
            .and_then(|index| segment.arguments.get(index))
            .is_some_and(|command| {
                matches!(
                    command.as_str(),
                    "diff"
                        | "diff-files"
                        | "diff-index"
                        | "diff-tree"
                        | "log"
                        | "show"
                        | "whatchanged"
                        | "checkout"
                        | "restore"
                )
            });
    let mut message_value = false;
    segment.arguments.iter().filter(move |argument| {
        let is_message = std::mem::take(&mut message_value);
        message_value = !merge_flag && matches!(argument.as_str(), "-m" | "--message");
        let lowered = argument.to_ascii_lowercase();
        let attached_message = !merge_flag
            && (lowered.starts_with("--message=")
                || (lowered.starts_with("-m") && !lowered.starts_with("--")));
        !(is_message || attached_message)
    })
}

pub(super) fn sensitive_command(value: &str) -> bool {
    credential_keyword_text(value) || sensitive_location_text(value)
}

/// Credential words such as `password` or `api_key`, anywhere in `value`
/// except a plain source-file path.
pub(super) fn credential_keyword_text(value: &str) -> bool {
    let lowered = normalized_haystack(value);
    // A secret scanner's ignore list (`docs/security/secret-scan-ignore.txt`)
    // names reviewed findings and holds no value, so its own name does not
    // count; the directories before it and any other word still do.
    let lowered = match lowered.rsplit_once('/') {
        Some((parent, name)) if guard_secure_fs::secret_scan_ignore_list_name(name) => {
            format!("{parent}/")
        }
        None if guard_secure_fs::secret_scan_ignore_list_name(&lowered) => String::new(),
        _ => lowered,
    };
    !plain_source_code_path(value) && holds_credential_keyword(&lowered)
}

/// Whether lowered `text` holds one of the credential words, wherever it
/// stands.
fn holds_credential_keyword(lowered: &str) -> bool {
    [
        "aws_secret_access_key",
        "private_key",
        "api key",
        "api_key",
        "api-key",
        "password",
        "secret",
    ]
    .iter()
    .any(|needle| lowered.contains(needle))
}

/// Credential locations and environment reads: `.env`, `~/.ssh`,
/// `process.env` and the like. A dotted read of a port variable such as
/// `process.env.PORT` reads no secret, and a called member such as
/// `jinja2.Environment()` names no `.env` file.
fn sensitive_location_text(value: &str) -> bool {
    let lowered = normalized_haystack(value);
    let lowered = crate::environment_secret_dump::without_node_port_reads(&lowered);
    let needles = [
        "/.ssh/",
        "~/.ssh",
        // A `.secrets` directory is a credential store (see guard-secure-fs).
        "/.secrets/",
        "/.aws/credentials",
        "~/.aws/credentials",
        "/.docker/config.json",
        "~/.docker/config.json",
        "/.kube/config",
        "~/.kube/config",
        "/.git-credentials",
        "~/.git-credentials",
        "/.npmrc",
        "~/.npmrc",
        "/.pypirc",
        "~/.pypirc",
        "/.netrc",
        "~/.netrc",
        ".authrc",
        ".envrc",
        "/.env",
        "~/.env",
        "id_rsa",
        "id_ed25519",
    ];
    needles.iter().any(|needle| lowered.contains(needle))
        || dotted_env_member::env_file_mention(&lowered)
        || crate::environment_secret_dump::printenv_may_print_secret(&lowered)
        || lowered.contains("os.environ")
        || lowered.contains("process.env")
}

fn sensitive_path_argument(value: &str) -> bool {
    sensitive_path_argument_with_credentials(value, false)
}

pub(crate) fn sensitive_read_path_argument(value: &str) -> bool {
    sensitive_path_argument_with_credentials(value, true)
}

fn sensitive_path_argument_with_credentials(value: &str, include_credential_names: bool) -> bool {
    let normalized = normalized_haystack(value);
    let candidates = [
        normalized.as_str(),
        normalized.split_once('=').map_or("", |(_, tail)| tail),
        normalized.rsplit_once(':').map_or("", |(_, tail)| tail),
        pathspec_magic_path(&normalized),
    ];
    candidates.iter().any(|candidate| {
        let relative = candidate.strip_prefix("./").unwrap_or(candidate);
        let family = if include_credential_names {
            guard_secure_fs::sensitive_path_family_beside_name_proof
        } else {
            sensitive_path_family
        };
        family(Path::new(relative)).is_some()
            || (include_credential_names
                && (guard_secure_fs::credential_named_path(Path::new(relative))
                    || search::glob_can_select_sensitive_path(relative)))
            || relative == ".git/config"
            || relative.ends_with("/.git/config")
    })
}

/// The path a Git magic pathspec names, or `""`: `:(top).env` and
/// `:/!.env` both name `.env`.
fn pathspec_magic_path(value: &str) -> &str {
    let Some(rest) = value.strip_prefix(':') else {
        return "";
    };
    if let Some(long) = rest.strip_prefix('(') {
        return long.split_once(')').map_or("", |(_, path)| path);
    }
    let path = rest.trim_start_matches(['/', '!', '^']);
    path.strip_prefix(':').unwrap_or(path)
}

pub(crate) fn destructive_command(value: &str) -> bool {
    let lowered = normalized_haystack(value);
    if removes_a_root(value) {
        return true;
    }
    let basename_tokens: Vec<&str> = lowered
        .split(|character: char| character.is_ascii_whitespace() || character == '=')
        .filter(|token| !token.is_empty())
        .collect();
    basename_tokens.iter().any(|token| {
        matches!(
            executable_basename(token),
            "shred" | "mkfs" | "mkfs.ext4" | "shutdown" | "reboot" | "wipefs"
        )
    }) || lowered.contains(" of=/dev/")
        || lowered.contains("of=/dev/")
}

fn exfiltration_command(value: &str) -> bool {
    let lowered = normalized_haystack(value);
    let network = ["curl", "wget", "nc ", "netcat", "scp ", "rsync "];
    let upload = [
        " -d ",
        " --data",
        " --upload-file",
        " -t ",
        "@-",
        "@~",
        "@/",
    ];
    network.iter().any(|needle| lowered.contains(needle))
        && upload.iter().any(|needle| lowered.contains(needle))
}

fn safe_gh_arguments(arguments: &[String], text: &str) -> bool {
    matches!(arguments, [auth, status, flag]
        if auth == "auth" && status == "status" && matches!(flag.as_str(), "--help" | "-h"))
        || repo_create_reason::private_create(arguments)
        || crate::command_compatibility::github_arguments_are_read_only(arguments, text)
}

fn exact_safe_command(model: &CanonicalCommandV1, allow_git_helper_context: bool) -> bool {
    exact_safe_command_with_context(
        model,
        allow_git_helper_context,
        crate::pretool::PathContext::default(),
    )
}

fn exact_safe_command_with_context(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    if model.confidence != "exact"
        || model.path_overridden
        || model.segments.is_empty()
        || !model.wrapper_chain.is_empty()
    {
        return false;
    }
    if !safe_scalar::bounded_total_sleep(model)
        || !chain_temporary::absent_reads_bounded(model, context)
    {
        return false;
    }
    if crate::shell_secret_read_stdin_search::lone_home_dotpath_search(model, context.home_dir) {
        return false;
    }
    // A hard link gives a credential an ordinary name, and a read proof that
    // trusts the work tree's ordinary files would pass it by that name.
    if secret_aliases::names_hard_linked_secret(model, context) {
        return false;
    }
    // `$((PATH=10))` assigns as it expands, so a later step could run a
    // program the proof never looked at.
    if model.segments[..model.segments.len() - 1]
        .iter()
        .any(|segment| shell_arithmetic::arithmetic_assigns(&segment.text))
    {
        return false;
    }
    // A read may name a path that is missing now. It stays missing only when
    // no step of the whole command can create an entry.
    let context = PathContext {
        creates_nothing: search::command_creates_nothing(model),
        ..context
    };
    // A mixed formatter rewrite may only use the original two-segment cwd
    // proof. Never strip a read prefix (or use a broader read-chain proof)
    // to turn a longer command into an independently proven mutation.
    if rustfmt_writes::has_mixed_rewrite(model) {
        return rustfmt_writes::is_direct_cwd_rewrite(model)
            && segment_proof::exact_safe_cwd_compound(model, allow_git_helper_context, context);
    }
    let cd_proof = |model: &CanonicalCommandV1| {
        segment_proof::exact_safe_cwd_compound(model, allow_git_helper_context, context)
            || segment_proof::exact_safe_absolute_cd_chain(model, allow_git_helper_context, context)
            || safe_reads::exact_safe_sequence(model, allow_git_helper_context, context)
            || safe_reads::nested_cd_proof(model, allow_git_helper_context, context)
    };
    if cd_proof(model) {
        return true;
    }
    // The rest runs once, from its `cd`, whatever the proven prefix returned.
    if let Some(rest) = segment_proof::after_read_prefix(model, context) {
        return cd_proof(&rest);
    }
    if let Some(rest) =
        git_read_floor::after_safe_git_read_prefix(model, allow_git_helper_context, context)
    {
        return segment_proof::exact_safe_cwd_compound(&rest, allow_git_helper_context, context);
    }
    model.segments.iter().all(|segment| {
        segment_proof::exact_safe_segment_with_context(
            model,
            segment,
            allow_git_helper_context,
            context,
        )
    })
}

fn exact_destructive_tool_introspection(model: &CanonicalCommandV1) -> bool {
    if model.confidence != "exact"
        || model.path_overridden
        || model.segments.is_empty()
        || !model.wrapper_chain.is_empty()
    {
        return false;
    }
    model.segments.iter().all(|segment| {
        let Some(executable) = segment.executable.as_deref() else {
            return false;
        };
        matches!(
            executable_basename(executable),
            "shred" | "mkfs" | "mkfs.ext4" | "shutdown" | "reboot" | "wipefs"
        ) && matches!(segment.arguments.as_slice(), [argument] if matches!(argument.as_str(), "--help" | "--version"))
    })
}

pub fn evaluate_pre_tool(request: &CommandModelRequestV1) -> Result<PreToolDecisionV1, String> {
    evaluate_pre_tool_with_context(request, None, None)
}

/// The same evaluation, told where the command runs.
///
/// Every rule that reads a path needs the working directory and the home
/// directory to resolve `../sibling` and `~/Code`, and refuses the command
/// when it has neither. A caller that knows them — the hook that received
/// them from the harness, `guard inspect`, the dashboard's console — passes
/// them here, and gets the decision the enforced hook lane gives the same
/// command rather than the one a context-free screen is left with.
pub fn evaluate_pre_tool_in(
    request: &CommandModelRequestV1,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Result<PreToolDecisionV1, String> {
    // Several proofs answer for what the command inherits: whether a
    // `RIPGREP_CONFIG_PATH` can prepend options to `rg`, whether an npm or
    // rustup variable can move what a tool loads, which HOME a `~` expands
    // from. A caller that answers for another process's shell — a resident
    // runtime started with its own sanitized environment, a one-shot
    // evaluation of a request — knows none of that from its own variables,
    // so an unstamped request is told so rather than being answered from
    // this process. An environment with no valid shape is how the contract
    // spells that, and every rule that needs one of those proofs keeps its
    // review.
    let unknown = guard_contracts::GuardExecutionEnvironmentV1::unavailable();
    let decision = evaluate_pre_tool_with_execution_context(
        request,
        home_dir,
        cwd,
        None,
        Some(execution_environment.unwrap_or(&unknown)),
    )?;
    #[cfg(target_os = "linux")]
    let decision = venv_links::reviewed_if_unreadable(
        decision,
        &request.command,
        PathContext {
            home_dir,
            cwd,
            ..PathContext::default()
        },
    );
    Ok(git_data_folder::reviewed_if_inside(
        decision,
        &request.command,
        PathContext {
            home_dir,
            cwd,
            ..PathContext::default()
        },
    ))
}

pub(super) fn evaluate_pre_tool_with_context(
    request: &CommandModelRequestV1,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> Result<PreToolDecisionV1, String> {
    evaluate_pre_tool_with_execution_context(request, home_dir, cwd, None, None)
}

pub(super) fn evaluate_pre_tool_with_execution_context(
    request: &CommandModelRequestV1,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    deadline: Option<std::time::Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Result<PreToolDecisionV1, String> {
    // Literal and offline callers cannot claim a hook-reported Guard home.
    evaluate_pre_tool_with_reported_guard_home(
        request,
        home_dir,
        cwd,
        deadline,
        execution_environment,
        None,
    )
}

/// Preserve the active Guard store supplied by the hook through every bounded
/// command rewrite. Other command-model callers continue without that proof.
pub(super) fn evaluate_pre_tool_with_reported_guard_home(
    request: &CommandModelRequestV1,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    deadline: Option<std::time::Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    guard_home: Option<&str>,
) -> Result<PreToolDecisionV1, String> {
    // One submission is read again for every spelling a rewrite reaches, and
    // each reading may ask the include walk about a recursive root. The walk
    // is the one proof here that spends its own wall clock, so the clock is
    // started here, where the submission starts, and shared by every walk
    // below rather than handed out afresh to each one.
    //
    // This function is also where each of those readings arrives: an envelope
    // evaluates its projections by calling back in. The guard counts that
    // nesting, so a projection joins the submission already open instead of
    // starting one of its own, and the budget ends when the outermost
    // reading returns.
    let _budget = search_scope_budget::begin_submission_budget(deadline);
    let _screens = script_content::screen_cache::session();
    // The removal proof reads the user configuration directory the Git
    // probe reads: the stamped one when the request carries a stamp.
    let _git_sources = removal_git_sources::session_scope(execution_environment);
    let _which_path = which_on_path::session_scope(execution_environment);
    let decision = evaluate_rewritten(
        request,
        home_dir,
        cwd,
        deadline,
        execution_environment,
        guard_home,
        0,
    )?;
    Ok(literal_secrets::review_command(request, decision))
}

/// How many rewrites one submission may go through. A wrapper around a loop
/// needs two (the wrapper comes off, then the loop unrolls); the bound ends it.
const MAX_REWRITE_ROUNDS: usize = 3;

/// The command list a rewrite reads this text as, in recognizer order.
fn rewritten_command_list(command: &str) -> Option<String> {
    rewritten_command_list_at(command, None)
}

/// [`rewritten_command_list`] with a known home, so a `~/` loop word unrolls,
/// read without its comments, as the parser reads every step.
fn rewritten_command_list_at(command: &str, home_dir: Option<&str>) -> Option<String> {
    let command = &crate::shell_comment_lines::mask_comments(command);
    let steps = |command: &str| {
        for_loop_unroll::unroll_at(command, home_dir)
            .or_else(|| control_flow_flatten::flatten(command))
            .or_else(|| control_flow_chain::spliced(command, home_dir))
    };
    listed_commits::rewritten(command, home_dir)
        .or_else(|| steps(command))
        .or_else(|| quoted_brackets::reread(command, steps))
        .or_else(|| list_wrapper::as_list(command))
        .or_else(|| brace_operands::expanded(command))
}

fn evaluate_rewritten(
    request: &CommandModelRequestV1,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    deadline: Option<std::time::Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    guard_home: Option<&str>,
    round: usize,
) -> Result<PreToolDecisionV1, String> {
    let decision = evaluate_single_command(
        request,
        home_dir,
        cwd,
        deadline,
        execution_environment,
        guard_home,
    )?;
    if request.dialect != "posix" || decision.minimum_action != "review" {
        return Ok(decision);
    }
    // A loop over literal words is its unrolled command list, a conditional
    // or a `while` loop is the lists written inside it, and a `!`-negated or
    // `&`-backgrounded list is that list on its own. Each rewrite goes
    // through the same proofs and replaces the construct's decision: an allow
    // there admits the construct, a block is never softened, and a review
    // carries the rewritten model so later layers judge modeled commands.
    if let Some(allowed) = piped_group::decision(
        request,
        home_dir,
        cwd,
        deadline,
        execution_environment,
        guard_home,
        round,
    ) {
        return Ok(allowed);
    }
    // `(cd web && ls); (cd api && ls)`: no element of a list of subshells
    // and tests changes where a later one runs, so each is read alone.
    if let Some(allowed) = subshell_list::decision(
        request,
        home_dir,
        cwd,
        deadline,
        execution_environment,
        guard_home,
        round,
    ) {
        return Ok(allowed);
    }
    // A loop word spelled `~/` names the home the shell expands, so it is
    // written out only when that is shown to be the declared home.
    let loop_home =
        home_dir.filter(|_| PathContext::shell_home_matches_for(home_dir, execution_environment));
    // A loop over `$(find DIR -type f)` is first the same loop written over
    // the plain paths `find` prints, which the unroller then reads.
    let Some(rewritten) = for_loop_find_words::expand(&request.command, cwd)
        .or_else(|| rewritten_command_list_at(&request.command, loop_home))
    else {
        return Ok(ungrouped_decision(
            request,
            decision,
            home_dir,
            cwd,
            deadline,
            execution_environment,
            guard_home,
            round,
        ));
    };
    // cmd runs the submitted line, not the rewrite, so a comparison proven
    // inert there stays a word wherever the rewrite moves it.
    let rewritten = if cfg!(windows) {
        crate::shell_conditional_windows::rewrite_with_quoted_comparisons(
            &request.command,
            &rewritten,
        )
        .unwrap_or(rewritten)
    } else {
        rewritten
    };
    let rewritten_request = CommandModelRequestV1 {
        command: rewritten,
        ..request.clone()
    };
    // What a rewrite leaves behind can be a construct of its own:
    // `for f in a b; do echo "$f"; done &` is the loop once the wrapper is
    // gone, and `! (cat Cargo.toml)` is a group. Reading the rewritten text
    // through this same pass gives it every proof its bare spelling has,
    // rather than only the proofs that read one plain command list.
    let rewritten = if round + 1 < MAX_REWRITE_ROUNDS {
        evaluate_rewritten(
            &rewritten_request,
            home_dir,
            cwd,
            deadline,
            execution_environment,
            guard_home,
            round + 1,
        )
    } else {
        evaluate_single_command(
            &rewritten_request,
            home_dir,
            cwd,
            deadline,
            execution_environment,
            guard_home,
        )
    };
    match rewritten {
        Ok(rewritten)
            if matches!(
                rewritten.minimum_action.as_str(),
                "allow" | "review" | "block"
            ) =>
        {
            Ok(rewritten)
        }
        _ => Ok(decision),
    }
}

/// The command list a trailing group runs, for the grouping forms whose
/// list is the same as the command: a subshell `( ... )` and a brace group
/// `{ ...; }`. `None` leaves the command exactly as it was submitted.
pub(crate) fn ungrouped_command_list(command: &str) -> Option<String> {
    trailing_group::unwrap(command).or_else(|| brace_group::unwrap_for_decision(command))
}

/// The command list a trailing group runs, when that list run in the group's
/// place executes exactly the same commands. `ungrouped_command_list` may
/// flatten a conditional subshell into a list that runs more than the group
/// does, which a decision can read but a sink cannot execute.
pub(crate) fn runnable_ungrouped_command_list(command: &str) -> Option<String> {
    trailing_group::unwrap_for_execution(command).or_else(|| brace_group::unwrap(command))
}

/// A trailing subshell or brace group is its command list, so that list's
/// decision is the group's. A review for the list replaces the grouped review
/// too: the group's own text models no command at all, and a decision with no
/// modeled command cannot be contained or settled by an extension permission,
/// so `(cd web && npm run build)` and `{ npm run build; npm test; }` went to
/// the user while `cd web && npm run build` ran in the workspace sandbox. The
/// ungrouped model carries the same commands, and later layers judge those
/// rather than an unmodeled string.
///
/// An approval taken on the reviewed group therefore binds the command list
/// the group runs, not the grouped spelling. That is the same identity
/// an allow or a block for the list already carried, and the group runs
/// exactly that list, so the two spellings settle together on purpose.
///
/// The list goes back through the rewrites, so a loop or conditional inside
/// the group, as in `(until test -f out; do sleep 5; done)`, is read the way
/// its bare spelling is.
#[allow(clippy::too_many_arguments)]
fn ungrouped_decision(
    request: &CommandModelRequestV1,
    decision: PreToolDecisionV1,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    deadline: Option<std::time::Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    guard_home: Option<&str>,
    round: usize,
) -> PreToolDecisionV1 {
    let Some(command) = ungrouped_command_list(&request.command) else {
        return decision;
    };
    let ungrouped = CommandModelRequestV1 {
        command,
        ..request.clone()
    };
    let plain = if round + 1 < MAX_REWRITE_ROUNDS {
        evaluate_rewritten(
            &ungrouped,
            home_dir,
            cwd,
            deadline,
            execution_environment,
            guard_home,
            round + 1,
        )
    } else {
        evaluate_single_command(
            &ungrouped,
            home_dir,
            cwd,
            deadline,
            execution_environment,
            guard_home,
        )
    };
    match plain {
        Ok(plain) if matches!(plain.minimum_action.as_str(), "allow" | "review" | "block") => plain,
        _ => decision,
    }
}

/// A redirect glued to a separator, as in `;2>&1`, `;&>/dev/null`, or `;</dev/null`.
/// `cmd 2>&1` keeps its space, so an ordinary stderr copy is not this shape.
fn separator_glued_redirect(command: &str) -> bool {
    let chars: Vec<char> = command.chars().collect();
    for index in 0..chars.len().saturating_sub(1) {
        if !matches!(chars[index], ';' | '|' | '&' | '\n' | '(') {
            continue;
        }
        // `&>`, `>&` and `<&` are one redirect. The `&` is not a separator,
        // so `python3 app.py &>log` stays the ordinary command it was.
        if chars[index] == '&'
            && (chars[index + 1] == '>' || (index > 0 && matches!(chars[index - 1], '>' | '<')))
        {
            continue;
        }
        let next = chars[index + 1];
        if matches!(next, '<' | '>') || (next == '&' && chars.get(index + 2) == Some(&'>')) {
            return true;
        }
        if !next.is_ascii_digit() {
            continue;
        }
        let rest = &chars[index + 1..];
        let end = rest
            .iter()
            .position(|value| value.is_whitespace())
            .unwrap_or(rest.len());
        if rest[..end].contains(&'>') || rest[..end].contains(&'<') {
            return true;
        }
    }
    false
}

fn interpreter_runs_unread_file(model: &CanonicalCommandV1) -> bool {
    model.segments.iter().any(|segment| {
        let Some(executable) = segment.executable.as_deref() else {
            return false;
        };
        let base = executable.rsplit(['/', '\\']).next().unwrap_or(executable);
        let base = base
            .strip_suffix(".exe")
            .unwrap_or(base)
            .to_ascii_lowercase();
        if !matches!(
            base.as_str(),
            "sh" | "bash"
                | "dash"
                | "zsh"
                | "python"
                | "python2"
                | "python3"
                | "node"
                | "ruby"
                | "perl"
                | "php"
        ) {
            return false;
        }
        for argument in &segment.arguments {
            if matches!(argument.as_str(), "-c" | "-m" | "-e") {
                return false;
            }
            if argument.starts_with('-') {
                continue;
            }
            return true;
        }
        false
    })
}

/// Whether Guard stops this command outright before any extension is asked:
/// a destructive command, a secret sent out, or a change to Guard itself.
pub(crate) fn is_stopped_outright(
    request: &CommandModelRequestV1,
    context: PathContext<'_>,
    deadline: Option<std::time::Instant>,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    evaluate_rewritten(
        request,
        context.home_dir,
        context.cwd,
        deadline,
        environment,
        context.guard_home,
        0,
    )
    .map_or(true, |decision| decision.minimum_action == "block")
}

fn evaluate_single_command(
    request: &CommandModelRequestV1,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    deadline: Option<std::time::Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    guard_home: Option<&str>,
) -> Result<PreToolDecisionV1, String> {
    let model = parse_command(request)?;
    let normalized = model.normalized_text.as_str();
    let context = PathContext {
        guard_home,
        ..PathContext::for_session(home_dir, cwd, execution_environment)
    };
    let launched = script_content::launched_jobs::behind_launchers(&model, context);
    let runs = |stops: fn(&CanonicalCommandV1, PathContext<'_>) -> bool| {
        stops(&model, context)
            || launched
                .iter()
                .any(|run| stops(&run.command, run.context(context)))
    };
    if runs(shell_script::contains_credential_post) {
        return Ok(pretool_decision(
            model,
            "block",
            "native_secret_exfiltration",
            "HOL Guard blocked a local script that combines credential access with outbound posting.",
        ));
    }
    if runs(script_content::exfiltrates) {
        return Ok(pretool_decision(
            model,
            "block",
            "native_secret_exfiltration",
            "HOL Guard blocked a script that reads a credential store and uses the network.",
        ));
    }
    if exact_safe_command_with_context(&model, false, context)
        && model.segments.iter().all(|segment| {
            segment
                .executable
                .as_deref()
                .is_some_and(|executable| matches!(executable_basename(executable), "rg" | "grep"))
        })
    {
        return Ok(pretool_decision(
            model,
            "allow",
            "native_exact_safe_command",
            "The Rust command authority proved this bounded source search explicitly benign.",
        ));
    }
    if exact_destructive_tool_introspection(&model) {
        return Ok(pretool_decision(
            model,
            "allow",
            "native_exact_introspection_command",
            "The Rust command authority proved this command only inspects tool metadata.",
        ));
    }
    let destructive_remote_sync = model.segments.iter().any(|segment| {
        segment.executable.as_deref().is_some_and(|executable| {
            matches!(executable_basename(executable), "gh" | "gh.exe")
        }) && matches!(segment.arguments.as_slice(), [repo, sync, ..] if repo == "repo" && sync == "sync")
            && segment.arguments.iter().take_while(|arg| arg.as_str() != "--")
                .any(|arg| arg == "--force")
            && !segment.arguments.iter().any(|arg| matches!(arg.as_str(), "--help" | "-h"))
    });
    if destructive_remote_sync || ps::destructive(&model, destructive_command) {
        return Ok(pretool_decision(
            model,
            "block",
            "native_destructive_command",
            "HOL Guard blocked a destructive command before execution.",
        ));
    }
    if crate::command_critical_floors::guard_control_block_in_launcher_text(normalized)
        || crate::command_critical_floors::guard_control_block_in_command(
            &crate::canonical_command::CanonicalCommand::from_v1(&model),
        )
    {
        return Ok(pretool_decision(
            model,
            "block",
            "native_guard_self_protection",
            "HOL Guard blocked a command that would remove or weaken Guard protection. Run it yourself in a terminal.",
        ));
    }
    if guard_surface_writes::writes_guard_surface(
        &model,
        guard_surface_writes::Place {
            guard_home,
            home_dir,
            cwd,
        },
    ) {
        return Ok(pretool_decision(
            model,
            "block",
            guard_surface_writes::REASON_CODE,
            guard_surface_writes::REASON,
        ));
    }
    if ps::sensitive_exfiltration(&model, sensitive_command, exfiltration_command) {
        return Ok(pretool_decision(
            model,
            "block",
            "native_secret_exfiltration",
            "HOL Guard blocked a command that combines sensitive data access with network transfer.",
        ));
    }
    if let Some((reason_code, reason)) = pipe_attacks::pipe_attack(&model) {
        return Ok(pretool_decision(model, "block", reason_code, reason));
    }
    if !model.wrapper_chain.is_empty() {
        return Ok(pretool_decision(
            model,
            "require-reapproval",
            "native_privileged_wrapper_reapproval",
            "HOL Guard requires fresh approval for the privileged execution context.",
        ));
    }
    // An explicit toolchain selector is not merely an unrecognised CLI.
    // Even a read-only formatter may fetch and install a missing toolchain.
    // Keep the review outside the generic reason that connector recognition,
    // extension permissions and exact Cloud rules can automatically lift.
    if rustfmt_writes::has_toolchain_selector(&model) {
        return Ok(pretool_decision(
            model,
            "review",
            rustfmt_writes::TOOLCHAIN_SELECTOR_REVIEW,
            "HOL Guard requires review because rustfmt requests an explicit toolchain whose installed formatter has not been verified.",
        ));
    }
    // Settle the intrinsic mixed-rewrite floor before any broader exact
    // proof. The original model must be just a successful, verified cwd
    // change and its standalone rewrite. The path-lookup projection keeps
    // the original segment count and validates the executable identity.
    if rustfmt_writes::has_mixed_rewrite(&model) {
        if rustfmt_writes::is_direct_cwd_rewrite(&model)
            && (exact_safe_command_with_context(&model, false, context)
                || path_lookup_program::bare_name_model(&model, execution_environment)
                    .is_some_and(|bare| exact_safe_command_with_context(&bare, false, context)))
            && !bun_eval::inherited_preload_configured(&model, execution_environment)
        {
            return Ok(pretool_decision(
                model,
                "allow",
                "native_exact_safe_command",
                "The Rust command authority proved this bounded command explicitly benign.",
            ));
        }
        return Ok(pretool_decision(
            model,
            "review",
            rustfmt_writes::MIXED_REWRITE_REVIEW,
            "HOL Guard requires review because this command chains an in-place rustfmt rewrite with other steps. A bounded rewrite must be checked as its own command.",
        ));
    }
    if bun_eval::exact_safe_command(&model, context, execution_environment) {
        return Ok(pretool_decision(
            model,
            "allow",
            "native_exact_safe_command",
            "The Rust command authority proved this Bun program only prints constants and no preload can run first.",
        ));
    }
    if environment_names::exact_safe_command(&model) {
        return Ok(pretool_decision(
            model,
            "allow",
            "native_exact_safe_command",
            "The Rust command authority proved this awk program prints environment variable names and never reads their values.",
        ));
    }
    if worktree_add::exact_safe_command(&model, context, deadline, execution_environment) {
        return Ok(pretool_decision(
            model,
            "allow",
            "native_exact_safe_worktree_add",
            "The Rust command authority proved this bounded worktree creation has a fresh contained destination, a local ref, and no executable Git routes.",
        ));
    }
    if let Some((reason_code, reason)) =
        git_remote_ops::exact_safe_command(&model, context, deadline, execution_environment)
            .or_else(|| {
                let environment = execution_environment;
                git_config_reads::writes::exact_safe_command(&model, context, deadline, environment)
            })
            .or_else(|| {
                let environment = execution_environment;
                git_init_target::exact_safe_command(&model, context, deadline, environment)
            })
            .or_else(|| {
                let environment = execution_environment;
                git_init_target::exact_safe_entered_chain(&model, context, deadline, environment)
            })
            .or_else(|| {
                let environment = execution_environment;
                git_clone_local::exact_safe_command(&model, context, deadline, environment)
            })
    {
        return Ok(pretool_decision(model, "allow", reason_code, reason));
    }
    if recoverable_removal::exact_safe_command(&model, context, deadline, execution_environment) {
        return Ok(pretool_decision(
            model,
            "allow",
            "native_exact_safe_recoverable_removal",
            "The Rust command authority proved every target of this recursive removal holds only committed, unmodified files in the session's Git work tree, so Git can restore it.",
        ));
    }
    if worktree_maintenance::exact_safe_command(&model, context, deadline, execution_environment) {
        return Ok(pretool_decision(
            model,
            "allow",
            "native_exact_safe_worktree_maintenance",
            "The Rust command authority proved this worktree maintenance targets an unlocked linked worktree of the routed checkout without force or executable Git routes.",
        ));
    }
    if git_push::exact_safe_command(&model, context, deadline, execution_environment) {
        return Ok(pretool_decision(
            model,
            "allow",
            "native_exact_safe_git_push",
            "The Rust command authority proved this push sends the checked-out branch to a credential-free GitHub HTTPS origin through trusted Git, credential helpers and hooks.",
        ));
    }
    // A full path to the file the bare name finds on `PATH` is proven as that bare name.
    if (exact_safe_command_with_context(&model, false, context)
        || path_lookup_program::bare_name_model(&model, execution_environment)
            .is_some_and(|bare| exact_safe_command_with_context(&bare, false, context)))
        && !bun_eval::inherited_preload_configured(&model, execution_environment)
    {
        let reason_code = docker_start::proven_reason_code(&model)
            .unwrap_or_else(|| curl_reads::proven_reason_code(&model));
        return Ok(pretool_decision(
            model,
            "allow",
            reason_code,
            "The Rust command authority proved this bounded command explicitly benign.",
        ));
    }
    if search_pattern_text::command_sensitive(&model, normalized, context.cwd)
        || secret_aliases::names_secret_alias(&model, context)
        || glob_words::names_hidden_glob(&model, context)
    {
        return Ok(pretool_decision(
            model,
            "review",
            "native_sensitive_access_review",
            "HOL Guard requires review before this command can access sensitive local data.",
        ));
    }
    if model.path_overridden {
        return Ok(pretool_decision(
            model,
            "review",
            "native_path_override_review",
            "HOL Guard requires review because this command overrides executable resolution.",
        ));
    }
    if git_helper_context::git_helper_context_required(&model, context) {
        if git_helper_context::git_helpers_proven_inert(
            &model,
            context,
            deadline,
            execution_environment,
        ) {
            return Ok(pretool_decision(
                model,
                "allow",
                "native_exact_safe_command",
                "The Rust command authority verified that the effective Git configuration defines no diff, textconv, pager, or filter helper for this read.",
            ));
        }
        return Ok(pretool_decision(
            model,
            "review",
            "native_git_helper_context_review",
            "HOL Guard is checking repository Git-helper configuration before allowing this read-only command.",
        ));
    }
    let reason = repo_create_reason::private_alternative_reason(&model)
        .or_else(|| repo_create_reason::created_remote_push_reason(&model))
        .or_else(|| fanout_reads::whitespace_split_reason(&model))
        .or_else(|| search::rg_hidden_whitelist_reason(&model, context))
        .or_else(|| search::grep::sensitive_reach_reason(&model, context))
        .or_else(|| search::rg_sensitive_reach_reason(&model, context))
        .or_else(|| inplace_edit_reason::inplace_edit_reason(&model))
        .or_else(|| compound_reason::unproven_steps_reason(&model, context))
        .or_else(|| worktree_add::outside_home_reason(&model, context));
    // `;2>&1 python3 evil.py` is an unread script. A glued redirect keeps the
    // simple parser from naming that interpreter, and reviewing the redirect
    // would hide the launch. Only that glued form.
    if cwd.is_none()
        && separator_glued_redirect(&request.command)
        && (interpreter_runs_unread_file(&model)
            || crate::native_command_controls::unread_file_interpreter(&request.command))
    {
        return Ok(pretool_decision(
            model,
            "block",
            "native_command_extension_evaluation_failed",
            "HOL Guard could not match this command to the installed extension controls, so it stays blocked. A command that runs a script or another program (such as `bash script.sh`, `env`, `xargs`, `node -e` or a `$(...)` that runs one) cannot be matched. Run the program directly, or use a built-in tool. If an ordinary command keeps getting this, ask the user to run `hol-guard doctor`.",
        ));
    }
    // Advice to split the command only helps a command with steps to split. A
    // construct the parser could not flatten has no segments at all, and may
    // still hold several commands, so only a single modeled step drops it.
    let generic = if model.segments.len() != 1 {
        "HOL Guard requires review because this command could not be confirmed read-only. Splitting it into simpler commands can let the read-only parts run without review."
    } else {
        "HOL Guard requires review because this command could not be confirmed read-only."
    };
    Ok(pretool_decision(
        model,
        "review",
        "native_command_review_required",
        reason.as_deref().unwrap_or(generic),
    ))
}

#[cfg(test)]
#[path = "control_flow_tests.rs"]
mod control_flow_tests;
#[cfg(test)]
mod fixed_glob_option_boundary_tests;
#[cfg(test)]
#[path = "for_loop_bracket_word_tests.rs"]
mod for_loop_bracket_word_tests;
#[cfg(test)]
#[path = "for_loop_counted_label_tests.rs"]
mod for_loop_counted_label_tests;
#[cfg(test)]
#[path = "for_loop_parameter_tests.rs"]
mod for_loop_parameter_tests;
#[cfg(test)]
#[path = "for_loop_sequence_tests.rs"]
mod for_loop_sequence_tests;
#[cfg(test)]
#[path = "for_loop_substitution_tests.rs"]
mod for_loop_substitution_tests;
#[cfg(test)]
#[path = "for_loop_tests.rs"]
mod for_loop_tests;
#[cfg(test)]
#[path = "for_loop_wait_tests.rs"]
mod for_loop_wait_tests;
#[cfg(test)]
#[path = "grouped_loop_tests.rs"]
mod grouped_loop_tests;
#[cfg(test)]
#[path = "guard_named_repository_tests.rs"]
mod guard_named_repository_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_benign_probes;
#[cfg(test)]
mod tests_fanout_reads;
#[cfg(test)]
mod tests_filter_file_reads;
#[cfg(test)]
mod tests_listing_find_probes;
#[cfg(test)]
mod tests_listing_find_toolchain;
#[cfg(test)]
mod tests_path_word_reads;
