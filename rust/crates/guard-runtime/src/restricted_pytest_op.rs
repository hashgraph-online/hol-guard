use serde_json::Value;

pub(crate) fn evaluate(
    operation: &str,
    input: &Value,
    budget: &crate::request_context_op::Budget,
) -> Result<Value, &'static str> {
    budget.check()?;
    // New clients must not receive a legacy inline plan with pytest's shell grants.
    // Keep the old spelling for clients upgrading their resident first.
    let operation = match operation {
        "prepare_inline_scoped" => "prepare_inline",
        other => other,
    };
    let bytes = serde_json::to_vec(input).map_err(|_| "native_restricted_pytest_input_invalid")?;
    if bytes.len() > 2 * 1024 * 1024 || operation.len() > 64 {
        return Err("native_restricted_pytest_input_invalid");
    }
    if matches!(
        operation,
        "linux_readonly_argv"
            | "linux_read_grants"
            | "linux_elf_loader"
            | "linux_socket_filter"
            | "linux_mount_targets"
            | "linux_node_option"
            | "linux_validate_records"
    ) {
        let result = crate::restricted_linux_launch::evaluate(operation, input, budget.deadline());
        if let Err(spent) = budget.check() {
            // Only the preparation walks the host's folders; it names the step it was in.
            return Err(if operation == "linux_readonly_argv" {
                crate::restricted_linux_launch::budget_spent_code()
            } else {
                spent
            });
        }
        return Ok(result);
    }
    if operation == "contained_wrapper_scope" {
        let result = crate::contained_run_directory::wrapper_scope(input);
        budget.check()?;
        return Ok(result);
    }
    if operation == "contained_plan_matches_steps" {
        let result = crate::contained_authorization_plan::bound_steps(input);
        budget.check()?;
        return Ok(result);
    }
    if operation == "contained_plan_matches" {
        let result = crate::contained_authorization_plan::matches_plan(input);
        budget.check()?;
        return Ok(result);
    }
    if operation == "contained_test_request" {
        let result = crate::contained_test_request::evaluate(input);
        budget.check()?;
        return Ok(result);
    }
    if operation == "contained_anchor_argv" {
        let result = crate::contained_run_directory::anchor_request(input);
        budget.check()?;
        return Ok(result);
    }
    if operation == "contained_run_directory" {
        let result = crate::contained_run_directory::directory_request(input);
        budget.check()?;
        return Ok(result);
    }
    // The grant reading lives with the workspace sink, which is contained on
    // Unix only. Where there is no sink the operation falls through to the
    // platform's own answer below, which reports no enforceable backend
    // rather than a grant nothing can hold.
    // The check of Git's data after a run, for the launcher outside this runtime.
    #[cfg(unix)]
    if let Some(result) = crate::git_data_links::evaluate(operation, input) {
        return Ok(result);
    }
    #[cfg(unix)]
    if operation == "workspace_grant_script_roots" {
        let result = crate::contained_workspace_grant_plan::evaluate(input);
        budget.check()?;
        return Ok(result);
    }
    if operation == "process_ceiling" {
        let result = crate::restricted_process_ceiling::evaluate(budget.deadline());
        budget.check()?;
        return Ok(result);
    }
    // Protected Git proves its executable with the execution-safety check,
    // which lives here, so the planner is handed it rather than a copy.
    #[cfg(unix)]
    if operation == "prepare_git" {
        let result = guard_command::restricted_pytest::prepare_git(
            input,
            crate::git_execution_safety_binary::binary_path_is_trusted,
        );
        budget.check()?;
        return Ok(result);
    }
    #[cfg(unix)]
    let result = guard_command::restricted_pytest::evaluate_with_deadline(
        operation,
        input,
        budget.deadline(),
    );
    #[cfg(not(unix))]
    let result = if let Some(result) = guard_command::contained_argv::evaluate(operation, input)
        .or_else(|| guard_command::vite_output::evaluate(operation, input))
        .or_else(|| guard_command::node_build_output::evaluate(operation, input))
        .or_else(|| guard_command::windows_script_ops::evaluate(operation, input))
    {
        result
    } else if operation == "prepare_git" {
        serde_json::json!({
            "reason_code": "git_restricted_sandbox_unavailable",
            "message": "Protected Git filtering is unavailable."
        })
    } else if operation == "normalized_command" {
        guard_command::restricted_command::evaluate_normalized(input)
    } else if cfg!(windows) && operation == "prepare_inline" {
        #[cfg(windows)]
        let result = crate::windows_readonly::prepare_inline(input);
        #[cfg(not(windows))]
        let result = Value::Null;
        result
    } else if cfg!(windows) && operation == "prepare" {
        #[cfg(windows)]
        let result = crate::windows_pytest::prepare(input);
        #[cfg(not(windows))]
        let result = Value::Null;
        result
    } else if cfg!(windows) && operation == "prepare_vitest" {
        #[cfg(windows)]
        let result = crate::windows_node_test::prepare_vitest(input);
        #[cfg(not(windows))]
        let result = Value::Null;
        result
    } else if cfg!(windows) && operation == "prepare_node" {
        #[cfg(windows)]
        let result = crate::windows_node_test::prepare_node(input);
        #[cfg(not(windows))]
        let result = Value::Null;
        result
    } else if cfg!(windows) && operation == "prepare_workspace_contained" {
        #[cfg(windows)]
        let result = crate::windows_workspace::prepare(input);
        #[cfg(not(windows))]
        let result = Value::Null;
        result
    } else if cfg!(windows) && operation == "read_workspace" {
        #[cfg(windows)]
        let result = crate::windows_workspace_read::read(input);
        #[cfg(not(windows))]
        let result = Value::Null;
        result
    } else if cfg!(windows) && operation == "prepare_node_build" {
        #[cfg(windows)]
        let result = crate::windows_node_build::prepare_node_build(input);
        #[cfg(not(windows))]
        let result = Value::Null;
        result
    } else {
        serde_json::json!({
            "reason_code": "pytest_restricted_sandbox_unavailable",
            "message": "No enforceable restricted pytest backend is available for this platform; execution was not started."
        })
    };
    budget.check()?;
    Ok(result)
}
