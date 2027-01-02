//! Standalone scanner projections and public release evidence.
use super::plugin_release_evidence;
use crate::{read_stdin_bounded, write_json};

type Projection = fn(&[u8]) -> Result<serde_json::Value, String>;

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
    // Passive display must not create Guard state, even on malformed input
    // or a broken output pipe. The normal launch error path writes a log.
    let display: Option<Projection> = match args.first().map(String::as_str) {
        Some(crate::aibom_report_summaries_op::DISPLAY_COMMAND) => {
            Some(crate::aibom_report_summaries_op::project_display)
        }
        Some(crate::policy_delivery_status::COMMAND) => {
            Some(crate::policy_delivery_status::project)
        }
        _ => None,
    };
    if let Some(project_display) = display {
        let result = match args {
            [_, flag] if flag == "--stdin" => {
                read_stdin_bounded().and_then(|bytes| write_json(&project_display(&bytes)?))
            }
            _ => Err("native_passive_display_invalid".into()),
        };
        if result.is_err() {
            crate::runtime_output::stderr_line(format_args!("native_passive_display_unavailable"));
            std::process::exit(2);
        }
        return Some(Ok(()));
    }
    if args
        .first()
        .is_some_and(|command| command == crate::scanner_security_category::wire::LARGE_COMMAND)
    {
        use std::io::Read;
        let result = match args {
            [_, flag] if flag == "--stdin" => {
                let mut bytes = Vec::new();
                std::io::stdin()
                    .take(crate::scanner_security_category::wire::MAX_SINGLE_WIRE as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| "scanner_security_file_unreadable".to_owned())
                    .and_then(|_| {
                        write_json(&crate::scanner_security_category::wire::project_large_file(
                            &bytes,
                        )?)
                    })
            }
            _ => Err("scanner_security_file_invalid".into()),
        };
        if let Err(code) = result {
            crate::runtime_output::stderr_line(format_args!("{code}"));
            std::process::exit(2);
        }
        return Some(Ok(()));
    }
    let project: Projection = match args {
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
            if command == crate::scanner_release_diff::TASK_ABSENCE_COMMAND
                && flag == "--stdin" =>
        {
            crate::scanner_release_diff::task_absence_project
        }
        _ => return None,
    };
    Some(read_stdin_bounded().and_then(|bytes| write_json(&project(&bytes)?)))
}
