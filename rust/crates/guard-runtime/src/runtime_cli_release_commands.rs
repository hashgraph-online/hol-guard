//! Standalone scanner projections and public release evidence.
use super::plugin_release_evidence;
use crate::{read_stdin_bounded, write_json};

pub(super) fn route(args: &[String]) -> Option<Result<(), String>> {
    if args
        .first()
        .is_some_and(|command| command == plugin_release_evidence::COMMAND)
    {
        let result = match args {
            [_, flag] if flag == "--stdin" => read_stdin_bounded()
                .and_then(|bytes| write_json(&plugin_release_evidence::compose(&bytes)?)),
            _ => Err("plugin_release_public_facts_invalid".into()),
        };
        if let Err(code) = result {
            // A standalone projection must not create Guard state on refusal.
            crate::runtime_output::stderr_line(format_args!("{code}"));
            std::process::exit(2);
        }
        return Some(Ok(()));
    }
    let project: fn(&[u8]) -> Result<serde_json::Value, String> = match args {
        [command, flag]
            if command == crate::scanner_security_category::wire::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_security_category::wire::project
        }
        [command, flag]
            if command == crate::scanner_static_verification::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_static_verification::project
        }
        [command, flag]
            if command == crate::scanner_release_scans::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_release_scans::project
        }
        [command, flag]
            if command == crate::scanner_release_history::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_release_history::project
        }
        [command, flag]
            if command == crate::scanner_release_binding::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_release_binding::project
        }
        [command, flag]
            if command == crate::scanner_release_declarations::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_release_declarations::project
        }
        [command, flag]
            if command == crate::scanner_runtime_comparison::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_runtime_comparison::project
        }
        [command, flag]
            if command == crate::scanner_analyzer_availability::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_analyzer_availability::project
        }
        [command, flag]
            if command == crate::scanner_score_dimensions::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_score_dimensions::project
        }
        [command, flag]
            if command == crate::scanner_packaged_binary_op::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_packaged_binary_op::project
        }
        [command, flag]
            if command == crate::scanner_mcp_discovery_op::COMMAND && flag == "--stdin" =>
        {
            crate::scanner_mcp_discovery_op::project
        }
        [command, flag]
            if command == crate::aibom_report_summaries_op::DISPLAY_COMMAND
                && flag == "--stdin" =>
        {
            crate::aibom_report_summaries_op::project_display
        }
        [command, flag]
            if command == crate::policy_delivery_status::COMMAND && flag == "--stdin" =>
        {
            crate::policy_delivery_status::project
        }
        _ => return None,
    };
    Some(read_stdin_bounded().and_then(|bytes| write_json(&project(&bytes)?)))
}
