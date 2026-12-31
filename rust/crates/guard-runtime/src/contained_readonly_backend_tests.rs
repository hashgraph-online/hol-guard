use super::*;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn denial(route: Route) -> Value {
    json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": route.0,
        "required_execution_profile": route.1,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn call(command: &str) -> Map<String, Value> {
    let Value::Object(call) = json!({ "command": command }) else {
        unreachable!()
    };
    call
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn every_read_only_route_takes_the_native_sink_on_a_sandboxed_host() {
    assert!(readonly_shape(
        &denial(ROUTES[0]),
        &call("python3 -c 0"),
        "/w",
        "/h"
    ));
    assert!(readonly_shape(
        &denial(ROUTES[5]),
        &call("git log -1"),
        "/w",
        "/h"
    ));
    assert!(readonly_shape(
        &denial(ROUTES[1]),
        &call("node -e 0"),
        "/w",
        "/h"
    ));
    assert!(readonly_shape(
        &denial(ROUTES[4]),
        &call("node --test"),
        "/w",
        "/h"
    ));
    assert!(readonly_shape(
        &denial(VITEST_ROUTE),
        &call("vitest run"),
        "/w",
        "/h"
    ));
}

/// A heredoc's body is the program's source, not shell. An apostrophe in a
/// comment once made the wrapper plan refuse the call, so a read-only Python
/// run went to Guard's Python sink, which refused it with exit 126.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_python_heredoc_with_a_quote_in_a_comment_takes_the_native_sink() {
    for command in [
        "python3 - <<'EOF'\nfrom importlib import import_module\n# it's only known at run time\nprint(import_module('json').__name__)\nEOF",
        "python3 - <<'EOF'\nprint(1)  # say \"hi\nEOF",
    ] {
        assert!(
            readonly_shape(&denial(ROUTES[0]), &call(command), "/w", "/h"),
            "{command}"
        );
    }
}

fn plan(backend: &str, profile: &str) -> ReadonlyPlan {
    serde_json::from_value(json!({
        "profile_version": profile,
        "backend": backend,
        "backend_executable": "/usr/bin/bwrap",
        "workspace": "/work",
        "cwd": "/work",
        "executable": "/usr/bin/node",
        "command": ["/usr/bin/node", "-e", "0"],
        "allowed_executables": ["/usr/bin/node"],
        "denied_capabilities": [],
    }))
    .unwrap()
}

#[test]
fn only_a_node_run_under_bubblewrap_takes_nodes_memory_bounds() {
    for profile in [
        NODE_EVAL_PROFILE,
        VITEST_PROFILE,
        NODE_TEST_PROFILE,
        NODE_TOOL_PROFILE,
        NODE_BUILD_PROFILE,
    ] {
        assert!(node_memory(&plan(BUBBLEWRAP, profile)), "{profile}");
        assert!(!node_memory(&plan(SEATBELT, profile)), "{profile}");
    }
    for profile in [PYTHON_EVAL_PROFILE, GIT_PROFILE, PYTEST_PROFILE] {
        assert!(!node_memory(&plan(BUBBLEWRAP, profile)), "{profile}");
    }
}

#[test]
fn a_plan_that_makes_a_folder_to_write_is_prepared_only_once() {
    assert!(tried_again(&plan(BUBBLEWRAP, NODE_TEST_PROFILE)));
    let mut build = plan(BUBBLEWRAP, NODE_BUILD_PROFILE);
    build.output_roots = vec!["/work/dist".to_owned()];
    assert!(!tried_again(&build));
}

/// How often the launch was prepared when each attempt failed with `code`.
#[cfg(target_os = "linux")]
fn attempts_failing_with(code: &str) -> usize {
    let mut attempts = 0;
    let answer = twice_when_slow(|| {
        attempts += 1;
        Err(unavailable(code))
    });
    assert!(answer.is_err_and(|failure| failure.message.contains(code)));
    attempts
}

#[cfg(target_os = "linux")]
#[test]
fn a_launch_that_ran_out_of_time_reading_folders_is_prepared_once_more() {
    let mut attempts = 0;
    let answer = twice_when_slow(|| {
        attempts += 1;
        if attempts == 1 {
            Err(unavailable("native_budget_spent_after_workspace_index"))
        } else {
            Ok(json!(["bwrap"]))
        }
    });
    assert!(answer.is_ok_and(|words| words == json!(["bwrap"])));
    assert_eq!(attempts, 2);
    for code in [
        "native_budget_spent_after_images",
        "native_budget_spent_after_runtime_roots",
        "native_budget_spent_after_workspace_index",
        "native_budget_spent_after_system_index",
        "native_budget_spent_after_aliases",
    ] {
        assert_eq!(attempts_failing_with(code), 2, "{code}");
    }
}

/// A plan may already be on disk after the last reading step, and any other refusal is an
/// answer about the run, not about the disk.
#[cfg(target_os = "linux")]
#[test]
fn no_other_refusal_is_tried_again() {
    for code in [
        "native_budget_spent_before_images",
        "native_budget_spent_after_mapping_evidence",
        "native_budget_spent_after_plan_write",
        "native_request_context_budget_exceeded",
        "invalid_reply",
    ] {
        assert_eq!(attempts_failing_with(code), 1, "{code}");
    }
}
