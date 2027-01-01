//! One-shot hook commands that do not need an existing resident.

use std::io;

use crate::hook_render_op::unavailable_event;
use crate::{
    codex_hook_trust, hook_cli_input, hook_launch_scan, hook_payload_facts_op,
    hook_policy_admission_op, hook_workspace_convergence, read_stdin_bounded, write_bytes_response,
    write_json,
};

pub(super) fn route(args: &[String]) -> Option<Result<(), String>> {
    use crate::daemon_edge::legacy_library_evidence as relay;
    use crate::hook_watch_posture::resident_confirmation;
    use crate::policy_store::policy_store_direct_lane::subdirectory as workspace_overlay;
    if let [command, flag, guard_home, separator, argv @ ..] = args {
        if command == relay::COMMAND && flag == "--guard-home" && separator == "--" {
            return Some(relay::run(guard_home, argv));
        }
    }
    if let [command, flag, timeout_millis] = args {
        #[cfg(windows)]
        if command == crate::windows_hook_readiness_lease::COMMAND
            && flag == crate::windows_hook_readiness_lease::HOME_FLAG
        {
            return Some(crate::windows_hook_readiness_lease::run(
                std::path::Path::new(timeout_millis),
                io::stdin().lock(),
                io::stdout().lock(),
            ));
        }
        if command == hook_cli_input::STDIN_ADMISSION_COMMAND && flag == "--stdin" {
            return Some(
                hook_cli_input::run_stdin_admission(timeout_millis)
                    .and_then(|answer| write_json(&answer)),
            );
        }
        if command == hook_cli_input::STDIN_COMMAND && flag == "--stdin" {
            return Some(
                hook_cli_input::run_stdin(timeout_millis)
                    .and_then(|text| write_bytes_response(text.as_bytes())),
            );
        }
    }
    let [command, flag] = args else {
        return None;
    };
    if command == crate::hook_launch_session::COMMAND && flag == "--stdio" {
        return Some(crate::hook_launch_session::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == crate::repair_control::COMMAND && flag == "--stdio" {
        return Some(crate::repair_control::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == crate::codex_hook_authority_record::review_session::COMMAND && flag == "--stdio" {
        return Some(crate::codex_hook_authority_record::review_session::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == crate::repair_driver::COMMAND && flag == "--stdio" {
        return Some(crate::repair_driver::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == crate::daemon_edge::live_session::COMMAND && flag == "--stdio" {
        return Some(crate::daemon_edge::live_session::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == crate::worker_delivery::COMMAND && flag == "--stdio" {
        return Some(crate::worker_delivery::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == crate::hook_adapter_op::client::COMMAND && flag == "--stdio" {
        return Some(crate::hook_adapter_op::client::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == crate::resident_query_driver::COMMAND && flag == "--stdio" {
        return Some(crate::resident_query_driver::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == crate::local_cli_grant_driver::COMMAND && flag == "--stdio" {
        return Some(crate::local_cli_grant_driver::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == crate::hook_removal_sweep::driver::COMMAND && flag == "--stdio" {
        return Some(crate::hook_removal_sweep::driver::run(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if command == hook_workspace_convergence::DRIVER_COMMAND && flag == "--stdio" {
        return Some(hook_workspace_convergence::run_driver(
            io::stdin().lock(),
            io::stdout().lock(),
        ));
    }
    if flag != "--stdin" {
        return None;
    }
    #[cfg(windows)]
    if command == "windows-prepare-direct-lane-ack" {
        return Some(read_stdin_bounded().and_then(|bytes| {
            write_json(&crate::windows_private_state::prepare_direct_lane_ack(
                &bytes,
            )?)
        }));
    }
    if command == hook_cli_input::COMMAND {
        return Some(
            hook_cli_input::run(io::stdin().lock()).and_then(|answer| write_json(&answer)),
        );
    }
    if command == crate::hook_cli_emit::CLI_COMMAND {
        return Some(
            crate::hook_cli_emit::run_cli(io::stdin().lock())
                .and_then(|answer| write_json(&answer)),
        );
    }
    if command == hook_payload_facts_op::CLI_ADMISSION_COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&hook_payload_facts_op::cli_admission(&bytes)?)),
        );
    }
    if command == crate::workspace_command_binding::COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&crate::workspace_command_binding::answer(&bytes)?)),
        );
    }
    if command == "contained-consume-request" {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&crate::contained_test_request::consume(&bytes)?)),
        );
    }
    if command == "contained-verification" {
        return Some(
            read_stdin_bounded().and_then(|bytes| {
                write_json(&crate::contained_authorization_plan::verify(&bytes)?)
            }),
        );
    }
    if command == "contained-authorization-plan" {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&crate::contained_authorization_plan::plan(&bytes)?)),
        );
    }
    if command == crate::daemon_edge::live_verify::COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&crate::daemon_edge::live_verify::verify(&bytes))),
        );
    }
    if command == crate::local_cli_hook_grant_plan::COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&crate::local_cli_hook_grant_plan::plan(&bytes)?)),
        );
    }
    if command == crate::hook_launch_approval::WAIT_COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&crate::hook_launch_approval::wait(&bytes)?)),
        );
    }
    if command == hook_payload_facts_op::CLI_AVAILABILITY_COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&hook_payload_facts_op::cli_availability(&bytes)?)),
        );
    }
    if command == hook_policy_admission_op::CLI_COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&hook_policy_admission_op::cli(&bytes)?)),
        );
    }
    if command == crate::hook_review_pause_op::CLI_COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| crate::hook_review_pause_op::cli(&bytes))
                .and_then(|bytes| write_bytes_response(&bytes)),
        );
    }
    if command == crate::hook_render_op::CONTAINMENT_CLI_COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| crate::hook_render_op::containment_cli(&bytes))
                .and_then(|bytes| write_bytes_response(&bytes)),
        );
    }
    if command == resident_confirmation::PROBE_COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&resident_confirmation::probe(&bytes)?)),
        );
    }
    if command == crate::hook_review_admission_plan::COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&crate::hook_review_admission_plan::plan(&bytes)?)),
        );
    }
    if command == crate::resident_hook_handoff::COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&crate::resident_hook_handoff::legacy(&bytes)?)),
        );
    }
    if command == crate::resident_hook_edge_envelope::BASH_COMMAND {
        return Some(read_stdin_bounded().and_then(|bytes| {
            write_json(&crate::resident_hook_edge_envelope::bash_envelope(&bytes)?)
        }));
    }
    if command == workspace_overlay::LEGACY_OVERLAY_PLAN_COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&workspace_overlay::legacy_overlay_plan(&bytes)?)),
        );
    }
    if command == crate::continuation_claim_wait::COMMAND {
        return Some(
            read_stdin_bounded()
                .and_then(|bytes| write_json(&crate::continuation_claim_wait::run(&bytes)?)),
        );
    }
    if command == unavailable_event::CLI_COMMAND {
        return Some(
            read_stdin_bounded().and_then(|bytes| write_json(&unavailable_event::cli(&bytes)?)),
        );
    }
    let response = if codex_hook_trust::is_command(command) {
        codex_hook_trust::run_command(io::stdin().lock())
    } else if hook_launch_scan::is_command(command) {
        hook_launch_scan::run_command(io::stdin().lock())
    } else {
        return None;
    };
    Some(response.and_then(|bytes| write_bytes_response(&bytes)))
}
