use super::*;

const FAILED: &str = "native_command_extension_evaluation_failed";

/// A project holding the scripts the commands below run.
fn scripted_context() -> (tempfile::TempDir, std::path::PathBuf) {
    let (home, project) = verified_context();
    for script in [
        "scripts/show-revision.sh",
        "tools/check.sh",
        "tools/notify.sh",
        "tools/run.sh",
    ] {
        let path = project.join(script);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "#!/bin/sh\nprintf '%s\\n' \"$1\"\n").unwrap();
    }
    std::fs::write(
        project.join("tools/report.py"),
        "import sys\nprint(sys.argv)\n",
    )
    .unwrap();
    (home, project)
}

/// Each of these blocked with no approval left to give, while the same
/// launch with the argument typed out reached review.
#[test]
fn a_script_launch_with_a_substituted_argument_reaches_review() {
    let (home, project) = scripted_context();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        "bash scripts/show-revision.sh $(git rev-parse HEAD | cut -c1-12)",
        "bash scripts/show-revision.sh $(git rev-parse HEAD)",
        r#"bash ./tools/check.sh 42 "$(cat VERSION)""#,
        "sh tools/notify.sh $(date +%s)",
        "python3 tools/report.py --since $(git log -1 --format=%cs)",
        "bash tools/run.sh $(git rev-parse --short HEAD) > /tmp/run.log 2>&1",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_ne!(result.reason_code, FAILED, "{command}");
        assert!(
            matches!(
                result.minimum_action.as_str(),
                "review" | "sandbox-required"
            ),
            "{command} {} {}",
            result.minimum_action,
            result.reason_code
        );
    }
}

/// The same launches keep their failure when the substitution could become
/// the program, the script, an option or inline code, or when a redirect
/// writes the script the launch then runs.
#[test]
fn a_substituted_launch_that_could_run_other_text_keeps_the_failure() {
    let (home, project) = scripted_context();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        "bash $(cat notes.txt) 42",
        "bash -c $(cat notes.txt) scripts/show-revision.sh",
        "bash -x scripts/show-revision.sh $(cat notes.txt)",
        "python3 -m $(cat notes.txt)",
        "$(cat notes.txt) scripts/show-revision.sh",
        // A quote or an escape the shell drops still spells the option.
        "bash ''-c $(cat notes.txt)",
        "bash \"-c\" $(cat notes.txt)",
        "bash \\-c $(cat notes.txt)",
        "bash ''-x scripts/show-revision.sh $(cat notes.txt)",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_ne!(result.minimum_action, "allow", "{command}");
        assert_eq!(result.reason_code, FAILED, "{command}");
    }
    // A redirect that rewrites the script is caught by the write review that
    // follows, so it reaches review rather than the failure, never allow.
    let command = "bash scripts/show-revision.sh $(date +%s) > scripts/show-revision.sh";
    let result = evaluate_in(&binding, command, home.path(), &project);
    assert_ne!(result.minimum_action, "allow", "{command}");
    assert_eq!(
        result.reason_code, "native_command_review_required",
        "{command}"
    );
}

/// The programs the launched script runs count toward the owners, so turning
/// off the permission that owns one reaches the substituted launch exactly as
/// it reaches the same launch with the argument typed out.
#[test]
fn a_substituted_launch_counts_the_programs_its_script_runs() {
    let (home, project) = scripted_context();
    std::fs::write(
        project.join("tools/merge.sh"),
        "#!/bin/sh\ngh pr merge \"$1\" --squash\n",
    )
    .unwrap();
    let program = packaged_command_program().unwrap();
    let binding = binding_with_layers(serde_json::json!([{
        "schema_version": "1.0.0", "kind": "local-admin", "catalog_digest": program.catalog_digest,
        "global_lockdown": false, "controls": [{
            "target_kind": "permission",
            "target_id": "command.github.permission.merge-remote",
            "state": "disabled"
        }]
    }]));
    let typed = evaluate_in(&binding, "bash tools/merge.sh 42", home.path(), &project);
    assert_ne!(typed.minimum_action, "review", "{}", typed.reason_code);
    for command in [
        "bash tools/merge.sh $(date +%s)",
        "bash tools/merge.sh $(git rev-parse --short HEAD) > /tmp/merge.log 2>&1",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            (typed.minimum_action.as_str(), typed.reason_code.as_str()),
            "{command}"
        );
    }
}
