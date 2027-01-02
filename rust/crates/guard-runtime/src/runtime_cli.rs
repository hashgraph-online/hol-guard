use super::*;
use crate::policy_integrity_resolver::key_mint;

#[path = "claude_question_save_command.rs"]
pub(crate) mod claude_question_save_command;
#[path = "runtime_cli_hook_commands.rs"]
mod hook_commands;
#[path = "plugin_release_evidence.rs"]
pub(crate) mod plugin_release_evidence;
#[path = "runtime_cli_release_commands.rs"]
mod release_commands;

pub(super) fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Some(result) = hook_commands::route(&args)
        .or_else(|| claude_question_save_command::route(&args))
        .or_else(|| release_commands::route(&args))
        .or_else(|| managed_resident::client_stream_route(&args))
    {
        return result;
    }
    match args.as_slice() {
        #[cfg(unix)]
        [command, flag] if command == "sqlite-store-fresh-init" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&sqlite_store_probe::recovery_schema::fresh_command(&bytes)?)
        }
        #[cfg(feature = "agent_network_mls")]
        [command, flag, home, input]
            if command == "cluster-inbox" && flag == "--guard-home"
                && matches!(input.as_str(), "--stdin" | "--hosted-stdin") =>
        {
            let result = agent_network_local::inbox_setup::run(
                std::path::Path::new(home),
                &read_stdin_bounded()?,
                input == "--hosted-stdin",
            );
            write_json(&result)?;
            if result.get("error").is_some() {
                std::process::exit(1);
            }
            Ok(())
        }
        [command, flag] if command == guard_cli_grammar::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&guard_cli_grammar::project(&bytes)?)
        }
        [command, flag] if command == abom_export::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_bytes_response(&abom_export::run(&bytes)?)
        }
        [command, flag] if command == browser_driver_builder_command::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&browser_driver_builder_command::run_command(&bytes))
        }
        [command, flag] if command == browser_explain_command::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&browser_explain_command::run_command(&bytes))
        }
        [command, flag] if command == provider_conformance_command::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&provider_conformance_command::run_command(&bytes))
        }
        [command, flag] if command == provider_draft_command::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&provider_draft_command::run_command(&bytes))
        }
        [command, flag] if command == secret_command::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&secret_command::run_command(&bytes))
        }
        [command, flag, reference]
            if command == secret_command::COMMAND && flag == "--prompt" =>
        {
            write_json(&secret_command::run_prompt(reference))
        }
        [command, flag, reference]
            if command == secret_command::COMMAND && flag == "--stdin-value" =>
        {
            write_json(&secret_command::run_stdin_value(reference))
        }
        [command, flag] if command == secret_exec::COMMAND && flag == "--stdin" => {
            write_json(&secret_exec::unavailable())
        }
        [command, flag]
            if command == secret_provider_conformance::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&secret_provider_conformance::run_command(&bytes))
        }
        [command, flag] if command == browser_report_prompt_command::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&browser_report_prompt_command::run_command(&bytes))
        }
        [command, flag] if command == browser_why_command::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&browser_why_command::run_command(&bytes))
        }
        [command, flag] if command == cloud_bundle_command::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&cloud_bundle_command::run_command(&bytes))
        }
        [command, flag] if command == cloud_event_command::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&cloud_event_command::run_command(&bytes))
        }
        [command, flag] if command == "pack-lifecycle" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&pack_lifecycle::run(&bytes)?)
        }
        [command, flag] if command == restricted_backend::COMMAND && flag == "--stdin" => {
            write_json(&restricted_backend::run())
        }
        [command, ..] if command == "restricted-linux-launch" => {
            let digest = if args.len() == 2 { args[1].as_str() } else { "" };
            std::process::exit(restricted_linux_launch::launch(digest))
        }
        #[cfg(target_os = "macos")]
        [command, rest @ ..] if command == contained_denial_collector_relay::COMMAND => {
            std::process::exit(contained_denial_collector_relay::run(rest))
        }
        #[cfg(any(unix, windows))]
        [command, rest @ ..] if command == contained_workspace_sink::SINK_COMMAND => {
            std::process::exit(contained_workspace_sink::run(rest))
        }
        #[cfg(unix)]
        [command, rest @ ..] if command == contained_workspace_sink::LAUNCH_COMMAND => {
            std::process::exit(contained_workspace_sink::launch(rest))
        }
        [command, op, rest @ ..]
            if command == browser_driver_builder_command::COMMAND
                && op == browser_driver_live_draft::DRAFT =>
        {
            std::process::exit(browser_driver_live_draft::run(rest))
        }
        [command, rest @ ..] if command == browser_cli::COMMAND => {
            std::process::exit(browser_cli::run(rest))
        }
        [command, rest @ ..] if command == secrets_reference_cli::COMMAND => {
            std::process::exit(secrets_reference_cli::run(rest))
        }
        [command, rest @ ..] if command == browser_state_cli::COMMAND => {
            std::process::exit(browser_state_cli::run(rest))
        }
        [command, rest @ ..] if command == integrations_providers_cli::COMMAND => {
            std::process::exit(integrations_providers_cli::run(rest))
        }
        [command, rest @ ..] if command == context_cli::COMMAND => {
            std::process::exit(context_cli::run(rest))
        }
        [command, rest @ ..] if command == friction_metrics_cli::COMMAND => {
            std::process::exit(friction_metrics_cli::run(rest))
        }
        [command, rest @ ..] if command == undo_journal_cli::COMMAND => {
            std::process::exit(undo_journal_cli::run(rest))
        }
        [command, rest @ ..] if command == effects_cli::COMMAND => {
            std::process::exit(effects_cli::run(rest))
        }
        [command, rest @ ..] if command == contained_entry_cli::COMMAND => {
            std::process::exit(contained_entry_cli::run(rest))
        }
        #[cfg(unix)]
        [command, guard_home, home]
            if command == guard_command::contained_cache_spare::COMMAND =>
        {
            std::process::exit(contained_cache_refill(guard_home.as_ref(), home.as_ref()))
        }
        #[cfg(unix)]
        [command, guard_home] if command == contained_background::COMMAND => {
            std::process::exit(contained_background::run(guard_home.as_ref()))
        }
        [command, rest @ ..] if command == context_mcp::COMMAND => {
            std::process::exit(context_mcp::run(rest))
        }
        [command, rest @ ..] if command == codex_sandbox_check::CHECK_COMMAND => {
            std::process::exit(codex_sandbox_check::run(rest))
        }
        #[cfg(unix)]
        [command, rest @ ..] if command == binding_capture_op::CLI_COMMAND => {
            binding_capture_op::run_cli(rest)
        }
        // Guard Cloud's hosted action evaluator; the same JSON-lines loop as
        // `guard-cloud-action`, so a host with the wheel needs no other binary.
        [command, rest @ ..] if command == "cloud-action" => std::process::exit(
            guard_command::cloud_action_serve::serve("hol-guard-runtime cloud-action", rest),
        ),
        [command] if command == "capabilities" => write_json(&capabilities()),
        [command, flag] if command == "capabilities" && flag == "--json" => {
            write_json(&capabilities())
        }
        [command] if command == "rule-contract" => write_json(&guard_rule_contract::rule_contract()),
        [command, flag] if command == "rule-contract" && flag == "--json" => {
            write_json(&guard_rule_contract::rule_contract())
        }
        [command] if command == "self-test" => {
            write_json(&serde_json::json!({"ok": true, "capabilities": capabilities()}))
        }
        [command, flag] if command == "self-test" && flag == "--json" => {
            write_json(&serde_json::json!({"ok": true, "capabilities": capabilities()}))
        }
        // The hook carries its config as the last argument. Installs made
        // before the Python bridge became a launcher pass the whole Python
        // argv ahead of it, so both shapes reach the same bridge.
        [command, python_argv @ ..]
            if command == codex_hook_bridge::BRIDGE_COMMAND && !python_argv.is_empty() =>
        {
            std::process::exit(codex_hook_bridge::run(python_argv))
        }
        [command, python_argv @ ..]
            if command == bounded_hook_bridge::BRIDGE_COMMAND && !python_argv.is_empty() =>
        {
            std::process::exit(bounded_hook_bridge::run(python_argv))
        }
        [command, python_argv @ ..]
            if command == cursor_hook_bridge::BRIDGE_COMMAND && python_argv.len() >= 2 =>
        {
            std::process::exit(cursor_hook_bridge::run(python_argv))
        }
        [command, python_argv @ ..]
            if command == cursor_hook_bridge::FROZEN_BRIDGE_COMMAND
                || command == cursor_hook_bridge::FROZEN_MANAGED_COMMAND =>
        {
            std::process::exit(cursor_hook_bridge::run_frozen(python_argv))
        }
        [command, config] if command == cline_hook_worker::WORKER_COMMAND => {
            std::process::exit(cline_hook_worker::run(config))
        }
        [command, rest @ ..] if command == daemon_edge::standalone::SERVE_COMMAND => {
            std::process::exit(daemon_edge::standalone::run(rest))
        }
        [command, config] if command == pi_hook_bridge::BRIDGE_COMMAND => {
            std::process::exit(pi_hook_bridge::run(config))
        }
        [command, python_argv @ ..]
            if command == mcp_relay::RELAY_COMMAND && python_argv.len() >= 2 =>
        {
            std::process::exit(mcp_relay::run(python_argv))
        }
        [command, flag] if command == "hook" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            let response = oneshot::evaluate_hook_bytes(&bytes)?;
            write_bytes_response(&response)
        }
        [command, flag] if native_error_code::is_command(command) && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_bytes_response(&native_error_code::run(&bytes)?)
        }
        [command, flag] if command == "native-bash-host-context" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_bytes_response(&native_exact_action_op::observe_bash_host_bytes(&bytes)?)
        }
        [command, flag] if policy_snapshot_publish::is_command(command) && flag == "--stdin" => {
            policy_snapshot_publish::run(io::stdin().lock(), io::stdout().lock())
        }
        [command, flag] if command == policy_snapshot_publish::renewal::RETRY_COMMAND && flag == "--stdin" => {
            write_json(&policy_snapshot_publish::renewal::plan_retry(io::stdin().lock())?)
        }
        [command, flag] if command == policy_snapshot_publish::transitions::COMMAND && flag == "--stdin" => {
            write_json(&policy_snapshot_publish::transitions::compile(&read_stdin_bounded()?)?)
        }
        [command, flag] if command == policy_snapshot_publish::renewal::RENEWAL_COMMAND && flag == "--stdin" => {
            write_json(&policy_snapshot_publish::renewal::plan_renewal(io::stdin().lock())?)
        }
        [command, flag] if command == crate::hook_watch_posture::ACKED_BINDING_COMMAND && flag == "--stdin" => {
            write_json(&crate::hook_watch_posture::acked_binding_command(read_stdin_bounded()?)?)
        }
        [command, flag] if command == crate::hook_watch_posture::VAULT_ACKED_BINDING_COMMAND && flag == "--stdin" => {
            write_json(&crate::hook_watch_posture::vault_acked_binding_command(&read_stdin_bounded()?)?)
        }
        [command, flag] if command == crate::hook_watch_posture::POSTURE_COMMIT_COMMAND && flag == "--stdin" => {
            write_json(&crate::hook_watch_posture::commit_posture_command(&read_stdin_bounded()?)?)
        }
        [command, flag] if command == crate::hook_watch_posture::POSTURE_RETIREMENT_PLAN_COMMAND && flag == "--stdin" => {
            write_json(&crate::hook_watch_posture::plan_posture_retirement(&read_stdin_bounded()?)?)
        }
        [command, flag] if policy_snapshot_build::is_command(command) && flag == "--stdin" => {
            let response = policy_snapshot_build::run_command(command, io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if contained_output_match::is_command(command) && flag == "--stdin" => {
            let response = contained_output_match::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if command == crate::release_sbom_admission::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::release_sbom_admission::project(&bytes)?)
        }
        [command, flag] if verified_github_read::is_command(command) && flag == "--stdin" => {
            let response = verified_github_read::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if command == crate::contributor_review_projection::COMMAND && flag == "--stdin" =>
        {
            let response = crate::contributor_review_projection::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if desktop_core_onedir::is_command(command) && flag == "--stdin" => {
            let response = desktop_core_onedir::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if exact_cloud_review::is_command(command) && flag == "--stdin" => {
            let response = exact_cloud_review::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if key_mint::is_command(command) && flag == "--stdin" => {
            let response = key_mint::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if trust_attestation_key::is_command(command) && flag == "--stdin" => {
            let response = trust_attestation_key::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if desktop_notification::is_command(command) && flag == "--stdin" => {
            let response = desktop_notification::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if harness_version_compat::is_command(command) && flag == "--stdin" => {
            let response = harness_version_compat::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if harness_version_compat::discovery::is_command(command) && flag == "--stdin" =>
        {
            let response = harness_version_compat::discovery::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if command == hook_removal_presence::COMMAND && flag == hook_removal_presence::SCOPE_FLAG =>
        {
            let scope = hook_removal_presence::read_scope(io::stdin().lock())?;
            io::stdout()
                .write_all(scope.as_bytes())
                .map_err(|error| hardening::write_error(&error, "native_response_write_failed"))
        }
        [command, affected] if command == hook_removal_presence::COMMAND => {
            std::process::exit(hook_removal_presence::run(affected))
        }
        [command, flag, payload]
            if command == hook_removal_presence::COMMAND && flag == hook_removal_presence::PLAN_FLAG =>
        {
            std::process::exit(hook_removal_presence::run_planned(payload))
        }
        [command, flag] if hook_removal_sweep::is_command(command) && flag == "--stdin" => {
            let response = hook_removal_sweep::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if macos_code_signing::is_command(command) && flag == "--stdin" => {
            let response = macos_code_signing::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if policy_file_io::is_command(command) && flag == "--stdin" => {
            let response = policy_file_io::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if removal_evidence::is_command(command) && flag == "--stdin" => {
            let response = removal_evidence::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if guard_shim_profile::is_command(command) && flag == "--stdin" => {
            let response = guard_shim_profile::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if agent_safety_guidance::is_command(command) && flag == "--stdin" => {
            let response = agent_safety_guidance::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if grok_executable::is_command(command) && flag == "--stdin" => {
            let response = grok_executable::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if harness_coverage_command::is_command(command) && flag == "--stdin" => {
            let response = harness_coverage_command::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if health_lease_contract::is_command(command) && flag == "--stdin" => {
            let response = health_lease_contract::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if health_snapshot_binding::is_command(command) && flag == "--stdin" => {
            let response = health_snapshot_binding::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if supervisor_verdict::is_command(command) && flag == "--stdin" => {
            let response = supervisor_verdict::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if guard_config_load::is_command(command) && flag == "--stdin" => {
            let response = guard_config_load::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if command_state::is_command(command) && flag == "--stdin" => {
            let response = command_state::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if command_result::is_command(command) && flag == "--stdin" => {
            let response = command_result::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if auto_update_state::is_command(command) && flag == "--stdin" => {
            let response = auto_update_state::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if upgrade_nudge_state::is_command(command) && flag == "--stdin" => {
            let response = upgrade_nudge_state::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if guard_config_update::is_command(command) && flag == "--stdin" => {
            let response = guard_config_update::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if guard_config_resolve::is_command(command) && flag == "--stdin" => {
            let response = guard_config_resolve::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if installation_continuity::is_command(command) && flag == "--stdin" => {
            let response = installation_continuity::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if managed_policy_load_command::is_command(command) && flag == "--stdin" => {
            let response = managed_policy_load_command::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if health_lease_state::is_command(command) && flag == "--stdin" => {
            let response = health_lease_state::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if user_health_state::is_command(command) && flag == "--stdin" => {
            let response = user_health_state::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if command == cloud_actions_connect::offline::COMMAND && flag == "--stdin" =>
        {
            let response = cloud_actions_connect::offline::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if cloud_actions_connect::is_command(command) && flag == "--stdin" => {
            let response = cloud_actions_connect::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if command == crate::dependency_declarations::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::dependency_declarations::project(&bytes)?)
        }
        [command, flag] if registry_trust::is_command(command) && flag == "--stdin" => {
            let response = registry_trust::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if cloud_actions_health::is_command(command) && flag == "--stdin" => {
            let response = cloud_actions_health::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if hermes_file_inspect::is_command(command) && flag == "--stdin" => {
            let response = hermes_file_inspect::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if runtime_transition_record::is_command(command) && flag == "--stdin" => {
            let response = runtime_transition_record::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if codex_hook_authority_record::is_command(command) && flag == "--stdin" => {
            let response = codex_hook_authority_record::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if local_authority_integrity_op::is_command(command) && flag == "--stdin" => {
            let response = local_authority_integrity_op::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if store_quarantine_forensics::is_command(command) && flag == "--stdin" => {
            let response = store_quarantine_forensics::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if network_status_validation::is_command(command) && flag == "--stdin" => {
            let response = network_status_validation::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if cloud_actions_host_config::is_command(command) && flag == "--stdin" => {
            let response = cloud_actions_host_config::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if command == continuation_worker_client::COMMAND && flag == "--stdin" => {
            let response = continuation_worker_client::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if codex_app_server_target_op::is_command(command) && flag == "--stdin" => {
            let response = codex_app_server_target_op::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if codex_hook_paths_op::is_command(command) && flag == "--stdin" => {
            let response = codex_hook_paths_op::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if workspace_skills_scan_op::is_command(command) && flag == "--stdin" => {
            let response = workspace_skills_scan_op::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if hook_exit_code_op::is_command(command) && flag == "--stdin" => {
            let response = hook_exit_code_op::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if command == crate::hook_policy_fence_window_op::REVIEW_LEASE_COMMAND
                && flag == "--stdio" =>
        {
            crate::hook_policy_fence_window_op::run_review_lease(io::stdin().lock(), io::stdout().lock())
        }
        [command, flag]
            if command == crate::hook_policy_fence_window_op::REVIEW_REFRESH_COMMAND
                && flag == "--stdin" =>
        {
            let response = crate::hook_policy_fence_window_op::run_refresh_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if command == crate::hook_evidence_writer_op::contained_failure::RECORD_COMMAND
                && flag == "--stdin" =>
        {
            let response =
                crate::hook_evidence_writer_op::contained_failure::run_record_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if codex_mcp_setup::is_command(command) && flag == "--stdin" => {
            let response = codex_mcp_setup::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if local_skill_index::is_command(command) && flag == "--stdin" => {
            let response = local_skill_index::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if windows_private_state::is_command(command) && flag == "--stdin" => {
            let response = windows_private_state::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        #[cfg(windows)]
        [command, flag]
            if command == windows_private_state::resident::LEGACY_ACK_DRIVER_COMMAND
                && flag == "--stdio" =>
        {
            windows_private_state::resident::run_legacy_ack_driver(
                io::stdin().lock(),
                io::stdout().lock(),
            )
        }
        [command, flag] if onefile_extraction_reclaim::is_command(command) && flag == "--stdin" => {
            let response = onefile_extraction_reclaim::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if resident_state_prune::is_command(command) && flag == "--stdin" => {
            let response = resident_state_prune::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        #[cfg(unix)]
        [command, flag] if command == posix_hook_ack::COMMAND && flag == "--stdin" => {
            let response = posix_hook_ack::run(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        #[cfg(unix)]
        [command, flag] if command == posix_hook_lease::COMMAND && flag == "--stdio-socket" => {
            use std::os::fd::AsRawFd;

            posix_hook_lease::run(io::stdin().lock(), io::stdout().as_raw_fd())
        }
        [command, flag] if device_key_helper::is_command(command) && flag == "--stdin" => {
            let response = device_key_helper::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if command == crate::desktop_bootstrap_projection::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::desktop_bootstrap_projection::project(&bytes)?)
        }
        [command, flag] if desktop_foreign_installs::is_command(command) && flag == "--stdin" => {
            let response = desktop_foreign_installs::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if desktop_foreign_remove::is_command(command) && flag == "--stdin" => {
            let response = desktop_foreign_remove::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if daemon_client::is_command(command) && flag == "--stdin" => {
            let response = daemon_client::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if daemon_recovery::is_command(command) && flag == "--stdin" => {
            daemon_recovery::run_session(io::stdin().lock(), io::stdout().lock())
        }
        [command, flag] if daemon_manage::is_command(command) && flag == "--stdin" => {
            let response = daemon_manage::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if hook_launch_cli::is_command(command) && flag == "--stdin" => {
            let response = hook_launch_cli::run_command(io::stdin())?;
            write_bytes_response(&response)
        }
        [command, flag] if posix_processes::is_command(command) && flag == "--stdin" => {
            let response = posix_processes::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if windows_process_command_lines::is_command(command) && flag == "--stdin" =>
        {
            let response = windows_process_command_lines::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if policy_effective::is_command(command) && flag == "--stdin" => {
            let response = policy_effective::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if windows_process_lifecycle::is_command(command) && flag == "--stdin" => {
            let response = windows_process_lifecycle::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if windows_trusted_directories::is_command(command) && flag == "--stdin" =>
        {
            let response = windows_trusted_directories::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if release_manifest_verify_command::is_command(command) && flag == "--stdin" =>
        {
            let response = release_manifest_verify_command::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if system_proxies::is_command(command) && flag == "--stdin" => {
            let response = system_proxies::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if proxy_credentials::is_command(command) && flag == "--stdin" => {
            let response = proxy_credentials::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if background_loop_gate::is_command(command) && flag == "--stdin" => {
            let response = background_loop_gate::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if native_install_verdict::is_command(command) && flag == "--stdin" => {
            let response = native_install_verdict::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if ownership_acl_verdict::is_command(command) && flag == "--stdin" => {
            let response = ownership_acl_verdict::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if business_source_codec::is_command(command) && flag == "--stdin" => {
            let response = business_source_codec::run_command(command, io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if mdm_integrity_snapshot::is_command(command) && flag == "--stdin" => {
            let response = mdm_integrity_snapshot::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if orphaned_worker_reap::is_command(command) && flag == "--stdin" => {
            let response = orphaned_worker_reap::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if runtime_fingerprint::is_command(command) && flag == "--stdin" => {
            let response = runtime_fingerprint::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if process_identity::is_command(command) && flag == "--stdin" => {
            let response = process_identity::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if command == crate::scanner_release_diff::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_bytes_response(&crate::scanner_release_diff::compare(&bytes)?)
        }
        [command, flag]
            if command == update_release_candidate_plan::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_bytes_response(&update_release_candidate_plan::run(&bytes)?)
        }
        [command, flag] if command == crate::scanner_integration_summary::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::scanner_integration_summary::project(&bytes)?)
        }
        [command, flag] if command == crate::scanner_cisco_security::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::scanner_cisco_security::project(&bytes)?)
        }
        [command, flag] if command == scanner_artifact_graph::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&scanner_artifact_graph::run(&bytes)?)
        }
        [command, flag] if local_risk_report::is_command(command) && flag == "--stdin" => {
            let response = local_risk_report::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag]
            if command == crate::scanner_dsh_validation::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::scanner_dsh_validation::project(&bytes)?)
        }
        [command, flag]
            if command == crate::scanner_mcp_manifest_trust::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::scanner_mcp_manifest_trust::project(&bytes)?)
        }
        [command, flag]
            if command == crate::scanner_skill_trust_rubric::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::scanner_skill_trust_rubric::project(&bytes)?)
        }
        [command, flag] if command == scanner_category_validation::COMMAND && flag == "--stdin" => {
            let response = scanner_category_validation::run(io::stdin().lock())
                .map_err(|error| error.to_string())?;
            write_bytes_response(&response)
        }
        [command, flag] if command == scanner_manifest_validation::COMMAND && flag == "--stdin" => {
            let response = scanner_manifest_validation::run(io::stdin().lock())
                .map_err(|error| error.to_string())?;
            write_bytes_response(&response)
        }
        [command, flag] if command == scanner_rule_guidance::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&scanner_rule_guidance::run(&bytes)?)
        }
        [command, flag] if command == scanner_sarif_projection::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&scanner_sarif_projection::run(&bytes)?)
        }
        [command, flag]
            if command == scanner_pr_comment_projection::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&scanner_pr_comment_projection::run(&bytes)?)
        }
        [command, flag] if command == scanner_action_report::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_bytes_response(&scanner_action_report::run(&bytes)?)
        }
        [command, flag] if storage_retention::is_command(command) && flag == "--stdin" => {
            let response = storage_retention::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if sqlite_store_salvage::is_command(command) && flag == "--stdin" => {
            let response = sqlite_store_salvage::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if sqlite_store_probe::is_command(command) && flag == "--stdin" => {
            let response = sqlite_store_probe::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if guard_home_resolve::is_command(command) && flag == "--stdin" => {
            let response = guard_home_resolve::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if guard_repair_report::is_command(command) && flag == "--stdin" => {
            let response = guard_repair_report::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if command == "durable-runtime-publish" && flag == "--stdin" => {
            let response = crate::harness_adapter::durable_runtime::publish_self(io::stdin().lock())?;
            write_json(&response)
        }
        [command, flag] if durable_runtime_collapse::is_command(command) && flag == "--stdin" => {
            let response = durable_runtime_collapse::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if copilot_hook_commands::is_command(command) && flag == "--stdin" => {
            let response = copilot_hook_commands::run_command(io::stdin().lock())?;
            write_bytes_response(&response)
        }
        [command, flag] if command == "compile-business-policy" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&business_document_compile::compile_bytes(&bytes)?)
        }
        [command, state_flag, state_dir]
            if command == "migrate-policy"
                && state_flag == "--state-dir" =>
        {
            let runtime_identity = resident_state::runtime_digest()?;
            policy_store::PolicySnapshotStore::migrate_legacy_state(
                std::path::Path::new(state_dir),
                &runtime_identity,
            )
        }
        [command, state_flag, state_dir, record_flag, record_path]
            if command == "enroll-approval-authority"
                && state_flag == "--state-dir"
                && record_flag == "--record" =>
        {
            policy_store::approval_authority::install_record(
                std::path::Path::new(state_dir),
                std::path::Path::new(record_path),
            )
        }
        [command, state_flag, state_dir, record_flag, record_path]
            if command == "enroll-approval-v4-authority"
                && state_flag == "--state-dir"
                && record_flag == "--record" =>
        {
            policy_store::approval_v4_authority::install_record(
                std::path::Path::new(state_dir),
                std::path::Path::new(record_path),
            )
        }
        [command, state_flag, state_dir, record_flag, record_path]
            if command == "enroll-workspace-review-authority"
                && state_flag == "--state-dir"
                && record_flag == "--record" =>
        {
            policy_store::workspace_review_authority::install_record(
                std::path::Path::new(state_dir),
                std::path::Path::new(record_path),
            )
        }
        [command, state_flag, state_dir, rp_flag, rp_id, origin_flag, origin]
            if command == "prepare-approval-v4-enrollment"
                && state_flag == "--state-dir"
                && rp_flag == "--rp-id"
                && origin_flag == "--origin" =>
        {
            let request = policy_store::approval_v4_authority::prepare_enrollment(
                std::path::Path::new(state_dir),
                rp_id,
                origin,
            )?;
            write_bytes_response(&request)
        }
        [command, state_flag, state_dir]
            if command == "prepare-approval-enrollment" && state_flag == "--state-dir" =>
        {
            let request = policy_store::approval_authority::prepare_enrollment(
                std::path::Path::new(state_dir),
            )?;
            write_bytes_response(&request)
        }
        #[cfg(target_os = "macos")]
        [command, flag, state_dir, owner_flag, owner_pid]
            if command == "native-bash-execute-client" && flag == "--stdin" && owner_flag == "--host-owner-pid" => {
            let pid = owner_pid.parse::<u32>().map_err(|_| "native_bash_host_owner_unavailable")?;
            let response = native_bash_client::run(std::path::Path::new(state_dir), read_stdin_bounded()?, Some(pid))?;
            write_bytes_response(&response)
        }
        #[cfg(target_os = "macos")]
        [command, flag, state_dir] if command == "native-bash-execute-client" && flag == "--stdin" => {
            let response = native_bash_client::run(std::path::Path::new(state_dir), read_stdin_bounded()?, None)?;
            write_bytes_response(&response)
        }
        [command, flag, state_dir]
            if matches!(command.as_str(), "hook-client" | "resident-client")
                && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            if let Err(error) = strict_json_value(&bytes) {
                return write_bytes_response(&resident_protocol::safe_error_response(&error, false));
            }
            let timeout = managed_resident::client_timeout(&bytes);
            let response = managed_resident::client_request(
                std::path::Path::new(state_dir),
                &bytes,
                timeout,
            )?;
            write_bytes_response(&response)
        }
        [command, flag, state_dir, retire_flag, hold_flag, guard_home]
            if command == "resident-stop"
                && flag == "--state-dir"
                && retire_flag == "--retire-clients"
                && hold_flag == "--hold-install-lock" =>
        {
            // Held until the stop returns: an install that holds its lease
            // finishes first, and none can take one while the resident goes.
            let _install = crate::transition_files::hold_install_lock(
                std::path::Path::new(guard_home),
                std::time::Duration::from_secs(1),
            )?;
            managed_resident::stop_managed(std::path::Path::new(state_dir), true)
        }
        [command, flag, state_dir, retire_flag]
            if command == "resident-stop"
                && flag == "--state-dir"
                && retire_flag == "--retire-clients" =>
        {
            managed_resident::stop_managed(std::path::Path::new(state_dir), true)
        }
        [command, flag, state_dir] if command == "resident-stop" && flag == "--state-dir" => {
            managed_resident::stop_managed(std::path::Path::new(state_dir), false)
        }
        [command, flag, state_dir] if command == "resident-recover" && flag == "--state-dir" => {
            write_json(&managed_resident_recover::recover(
                std::path::Path::new(state_dir),
                managed_resident_recover::Action::Repair,
            )?)
        }
        [command, flag, state_dir, dry_run]
            if command == "resident-recover" && flag == "--state-dir" && dry_run == "--dry-run" =>
        {
            write_json(&managed_resident_recover::recover(
                std::path::Path::new(state_dir),
                managed_resident_recover::Action::Report,
            )?)
        }
        [command, flag, state_dir] if command == "resident-prewarm" && flag == "--state-dir" => {
            managed_resident::prewarm(std::path::Path::new(state_dir), None)
        }
        [command, flag, state_dir, session_flag, session]
            if command == "resident-prewarm"
                && flag == "--state-dir"
                && claude_session_start::warm_key(session_flag).is_some() =>
        {
            managed_resident::prewarm(
                std::path::Path::new(state_dir),
                claude_session_start::warm_key(session_flag).map(|key| (key, session.as_str())),
            )
        }
        [command, flag, state_dir]
            if command == "resident-reset-restart-budget" && flag == "--state-dir" =>
        {
            managed_resident::reset_restart_budget(std::path::Path::new(state_dir))
        }
        [command, flag, state_dir] if command == "resident-health" && flag == "--state-dir" => {
            let health = managed_resident::lifecycle_health(std::path::Path::new(state_dir))?;
            let doctor_note = health.as_ref().and_then(|health| health.doctor_note());
            write_json(&serde_json::json!({"health": health, "doctor_note": doctor_note}))
        }
        [command, flag, guard_home]
            if command == "forget-provider-integrations" && flag == "--guard-home" =>
        {
            // Uninstall runs this before removing the Guard home, so no provider key outlives it.
            let purge = crate::provider_integration_purge::purge_provider_integrations(
                std::path::Path::new(guard_home),
            )
            .map_err(|error| error.code().to_owned())?;
            write_json(&purge)
        }
        [command, flag, rounds] if command == "provider-decide-bench" && flag == "--iterations" => {
            write_json(&crate::provider_integration_decide_bench::run(rounds)?)
        }
        [command, flag]
            if command == crate::harness_scanner_coverage::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::harness_scanner_coverage::project(&bytes)?)
        }
        [command, flag]
            if command == crate::aibom_scanner_attribution::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::aibom_scanner_attribution::project_batch(&bytes)?)
        }
        [command, flag]
            if command == crate::harness_scanner_coverage::REPORT_COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::harness_scanner_coverage::project_report(&bytes)?)
        }
        [command, flag]
            if command == crate::scanner_plugin_trust_rubric::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::scanner_plugin_trust_rubric::project(&bytes)?)
        }
        [command, flag] if command == "command-model" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            let response = oneshot::evaluate_command_model_bytes(&bytes)?;
            write_bytes_response(&response)
        }
        [command, flag] if command == "pre-tool" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            let response = oneshot::evaluate_pre_tool_bytes(&bytes)?;
            write_bytes_response(&response)
        }
        // Provisioning the policy verifier key cannot be a resident call: the
        // resident refuses to serve until that key exists. This one-shot arm
        // is the bootstrap, so the master arrives on stdin and never on argv,
        // where another local process could read it.
        [command, flag, state_dir]
            if command == "provision-verifier-key" && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            let request = strict_json_value(&bytes)?;
            let encoded = request
                .get("policy_integrity_key")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "native_policy_verifier_master_invalid".to_owned())?;
            let master = zeroize::Zeroizing::new(
                hex::decode(encoded)
                    .map_err(|_| "native_policy_verifier_master_invalid".to_owned())?,
            );
            let outcome = policy_verifier_key_provision::provision_verifier_key(
                std::path::Path::new(state_dir),
                &master,
            )?;
            write_json(&serde_json::json!({
                "schema": "hol-guard-native-verifier-key.v1",
                "status": outcome.as_str(),
            }))
        }
        [command, flag, state_dir, request_flag, request_id]
            if command == "workspace-review-decision"
                && flag == "--stdin"
                && request_flag == "--request-id" =>
        {
            let bytes = read_stdin_bounded()?;
            let decision = strict_json_value(&bytes)?;
            let canonical = guard_policy_snapshot::canonical_json_bytes(&decision)
                .map_err(|_| "native_workspace_review_decision_invalid".to_owned())?;
            if canonical != bytes {
                return Err("native_workspace_review_decision_noncanonical".to_owned());
            }
            let state_base = std::path::Path::new(state_dir);
            let runtime_identity = resident_state::runtime_digest()?;
            let policy_store = policy_store::PolicySnapshotStore::new_with_resident_generation(
                state_base,
                &runtime_identity,
                0,
            )?;
            let verified = policy_store::workspace_review_decision::verify_and_claim_request(
                &policy_store,
                request_id,
                &decision,
            )?;
            write_json(&serde_json::json!({
                "status": if verified.replayed { "replayed" } else { "verified" },
                "replayed": verified.replayed,
                "request_id": request_id,
                "decision": verified.decision,
                "claim_id": verified.claim_id,
                "authority_record_digest": verified.authority_record_digest,
                "request_binding": verified.request_binding,
                "action_binding": verified.action_binding,
                "intent_binding": verified.intent_binding,
                "revision_binding": verified.revision_binding,
                "policy_binding": verified.policy_binding,
                "retry_scope_binding": verified.retry_scope_binding,
                "request_snapshot_digest": verified.request_snapshot_digest,
                "envelope_digest": verified.envelope_digest,
            }))
        }
        [command, flag] if command == "archive-inspect" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            let response = archive_inspect::evaluate_archive_inspection_bytes(&bytes)?;
            write_bytes_response(&response)
        }
        [command, flag] if command == "content-decode" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            let response = content_decode::evaluate_content_decode_bytes(&bytes)?;
            write_bytes_response(&response)
        }
        [command, flag] if command == runtime_identity::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&runtime_identity::run_command(&bytes)?)
        }
        [command, flag] if command == runtime_identity_probe::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&runtime_identity_probe::run_command(&bytes)?)
        }
        [command, flag] if command == secrets_cli::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&secrets_cli::run_command(&bytes)?)
        }
        [command, flag]
            if command == crate::aibom_stored_export_wire::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::aibom_stored_export_wire::answer(&bytes))
        }
        [command, flag] if command == guard_plugin_kit::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&guard_plugin_kit::run_request(&bytes))
        }
        [command, flag]
            if command == crate::plugin_stats_report_request::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::plugin_stats_report_request::run_request(&bytes))
        }
        [command, flag] if command == crate::submit_quality_verification::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::submit_quality_verification::project(&bytes)?)
        }
        [command, flag] if command == crate::run_presentation::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::run_presentation::project(&bytes)?)
        }
        [command, flag] if command == crate::scanner_ci_report::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::scanner_ci_report::project(&bytes)?)
        }
        [command, flag] if command == crate::local_cli_discover::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&crate::local_cli_discover::run_command(&bytes))
        }
        [command, flag] if command == plugin_telemetry_host::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&plugin_telemetry_host::run_command(&bytes))
        }
        [command, flag] if command == guard_plugin_telemetry::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&guard_plugin_telemetry::run_request(&bytes))
        }
        [command, flag] if command == workspace_snapshot::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&workspace_snapshot::run_command(&bytes)?)
        }
        [command, flag]
            if command == workspace_snapshot::export_preview::COMMAND && flag == "--stdin" =>
        {
            let bytes = read_stdin_bounded()?;
            write_json(&workspace_snapshot::export_preview::run_command(&bytes)?)
        }
        [command, flag] if command == workspace_mcp_config::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&workspace_mcp_config::run_command(&bytes)?)
        }
        [command, flag] if command == workspace_fix::COMMAND && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            write_json(&workspace_fix::run_command(&bytes)?)
        }
        [command, flag] if command == "context-digest" && flag == "--stdin" => {
            let bytes = read_stdin_bounded()?;
            let response = context_digest::evaluate_context_digest_bytes(&bytes)?;
            write_bytes_response(&response)
        }
        [command, flag, path] if command == "serve" && flag == "--socket" => serve(path),
        [command, flag, address] if command == "serve" && flag == "--tcp-loopback" => {
            serve_loopback(address)
        }
        [
            command,
            state_flag,
            state_dir,
            generation_flag,
            generation,
            owner_flag,
            owner_process_id,
            digest_flag,
            digest,
        ]
            if command == "serve-managed"
                && state_flag == "--state-dir"
                && generation_flag == "--generation"
                && owner_flag == "--owner-process-id"
                && digest_flag == "--runtime-sha256" =>
        {
            let result = managed_resident::serve_managed(
                std::path::Path::new(state_dir),
                managed_resident::parse_generation(generation)?,
                managed_resident::parse_process_id(owner_process_id)?,
                digest,
            );
            contained_denial_collector::stop();
            mcp_stdio_session_op::close_all_sessions();
            result
        }
        [command, state_flag, state_dir, generation_flag, generation, digest_flag, digest]
            if command == "supervise-managed"
                && state_flag == "--state-dir"
                && generation_flag == "--generation"
                && digest_flag == "--runtime-sha256" =>
        {
            managed_resident::supervise_managed(
                std::path::Path::new(state_dir),
                managed_resident::parse_generation(generation)?,
                digest,
            )
        }
        [
            command,
            state_flag,
            state_dir,
            generation_flag,
            generation,
            owner_flag,
            owner_process_id,
            digest_flag,
            digest,
        ]
            if command == "supervise-managed"
                && state_flag == "--state-dir"
                && generation_flag == "--generation"
                && owner_flag == "--owner-process-id"
                && digest_flag == "--runtime-sha256" =>
        {
            managed_resident::supervise_managed_for_owner(
                std::path::Path::new(state_dir),
                managed_resident::parse_generation(generation)?,
                digest,
                managed_resident::parse_process_id(owner_process_id)?,
            )
        }
        _ => Err(
            "usage: hol-guard-runtime compile-business-policy --stdin | capabilities --json | rule-contract --json | self-test --json | hook --stdin | migrate-policy --state-dir STATE_DIR | prepare-approval-enrollment --state-dir STATE_DIR | enroll-approval-authority --state-dir STATE_DIR --record RECORD | prepare-approval-v4-enrollment --state-dir STATE_DIR --rp-id RP_ID --origin ORIGIN | enroll-approval-v4-authority --state-dir STATE_DIR --record RECORD | enroll-workspace-review-authority --state-dir STATE_DIR --record RECORD | workspace-review-decision --stdin STATE_DIR --request-id REQUEST_ID | hook-client --stdin STATE_DIR | resident-client --stdin STATE_DIR | resident-client-stream --stdin STATE_DIR | command-model --stdin | pre-tool --stdin | archive-inspect --stdin | content-decode --stdin | secrets-cli --stdin | context-digest --stdin | serve --socket PATH | serve --tcp-loopback 127.0.0.1:PORT | resident-stop --state-dir STATE_DIR [--retire-clients] | resident-recover --state-dir STATE_DIR [--dry-run] | resident-prewarm --state-dir STATE_DIR [--restarted-session ID | --started-session ID] | resident-reset-restart-budget --state-dir STATE_DIR | resident-health --state-dir STATE_DIR | serve-managed --state-dir STATE_DIR --generation N --owner-process-id PID --runtime-sha256 SHA | supervise-managed --state-dir STATE_DIR --generation N --owner-process-id PID --runtime-sha256 SHA"
                .into(),
        ),
    }
}

/// Refill the spare package caches, giving up after the refill's time limit so
/// a stuck filesystem cannot leave the process running.
#[cfg(unix)]
fn contained_cache_refill(guard_home: &std::path::Path, home: &std::path::Path) -> i32 {
    std::thread::spawn(|| {
        std::thread::sleep(guard_command::contained_cache_spare::REFILL_LIMIT);
        std::process::exit(1);
    });
    guard_command::contained_cache_spare::refill(guard_home, home);
    0
}
