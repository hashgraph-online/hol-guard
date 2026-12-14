#![cfg(unix)]

//! `cd <sibling> && ~/.local/bin/<launcher> -- <run>` is the same run the
//! session's own repository contains when it writes `cd rust && <launcher>`.
//! The home projection expands the launcher to its absolute path before the
//! sibling route reads the list, and that route refused every existing path
//! outside the sibling's trees, the program word included, so the run was
//! reviewed whether the `cd` was spelled `../<sibling>` or absolute. The
//! program is now held to the sandbox's executable roots, as it is from the
//! session's own repository, and a launcher the sandbox cannot run keeps its
//! review.

use crate::git_helper_fixture::git_github_controls;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const CONTAINED: &str = "native_workspace_containment_required";

/// A home holding the session's checkout, a sibling checkout beside it and a
/// launcher in `~/.local/bin` and in `~/tools`.
fn fixture() -> PathBuf {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/sibling-home-launcher-fixtures")
        .join(format!("fixture-{}-{nonce}", std::process::id()));
    for checkout in ["Code/app-portal", "Code/service-api"] {
        std::fs::create_dir_all(root.join(checkout).join(".git")).unwrap();
        std::fs::create_dir_all(root.join(checkout).join("rust")).unwrap();
        std::fs::write(
            root.join(checkout).join("rust/Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(root.join(checkout).join("rust/Cargo.lock"), "version = 3\n").unwrap();
        std::fs::write(root.join(checkout).join("Makefile"), "test:\n\ttrue\n").unwrap();
    }
    let script = root.join("Code/app-portal/run.sh");
    std::fs::write(&script, "#!/bin/sh\nmake test\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    for directory in [".local/bin", "tools"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
        let launcher = root.join(directory).join("run-queued");
        std::fs::write(&launcher, "#!/bin/sh\nexec \"$@\"\n").unwrap();
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::canonicalize(root).unwrap()
}

fn decide(root: &Path, command: &str) -> guard_contracts::PreToolResultV1 {
    let project = root.join("Code/app-portal");
    let search_path = format!(
        "{}:{}:/usr/bin:/bin",
        root.join(".local/bin").display(),
        root.join("tools").display()
    );
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: search_path,
        environment_names: Vec::new(),
        environment_digest: "0".repeat(64),
        home: root.to_str().map(str::to_owned),
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: false,
        ..Default::default()
    };
    let controls = git_github_controls("default", "default");
    guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "codex",
        "PreToolUse",
        &json!({"tool_name":"bash","tool_input":{"command":command}}),
        Some(&controls),
        None,
        guard_command::pretool::PathContext {
            home_dir: root.to_str(),
            cwd: project.to_str(),
            cdpath_unset: true,
            shell_home_matches: true,
            ..guard_command::pretool::PathContext::default()
        },
        Some(&environment),
    )
}

#[test]
fn a_home_launcher_after_a_sibling_cd_runs_where_it_runs_in_the_session_repository() {
    // Containment needs the workspace sandbox; without it every run keeps its
    // review and there is nothing to compare.
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let root = fixture();
    let sibling = root.join("Code/service-api");
    let absolute = sibling.display().to_string();
    let contained = [
        "cd rust && ~/.local/bin/run-queued -- make test".to_owned(),
        "cd ../service-api && ~/.local/bin/run-queued -- make test".to_owned(),
        "cd ../service-api && ~/.local/bin/run-queued --focused -- make test".to_owned(),
        "cd ../service-api/rust && ~/.local/bin/run-queued --focused -- cargo test -q".to_owned(),
        format!("cd {absolute}/rust && ~/.local/bin/run-queued -- cargo test -q --lib"),
        format!("cd {absolute} && ~/.local/bin/run-queued -- make test"),
        format!(
            "cd {absolute} && {} -- make test",
            root.join(".local/bin/run-queued").display()
        ),
    ];
    let mut failures: Vec<String> = contained
        .iter()
        .filter_map(|command| {
            let result = decide(&root, command);
            (result.reason_code != CONTAINED).then(|| {
                format!(
                    "{command}: {} {} {}",
                    result.decision, result.reason_code, result.minimum_action
                )
            })
        })
        .collect();

    // The sink expands the launcher the way the pass did, then runs the
    // absolute path from the sibling: either as a peeled core, or, when the
    // peel leaves the text whole, as the whole list rooted at the sibling.
    let project = root.join("Code/app-portal");
    let cwd = project.to_str().unwrap();
    for command in [&contained[1], &contained[3], &contained[5]] {
        let context = guard_command::pretool::PathContext {
            home_dir: root.to_str(),
            cwd: Some(cwd),
            ..Default::default()
        };
        let Some(target) = guard_command::pretool::generic::contained_target(command, context)
        else {
            failures.push(format!("{command}: the sink kept the home spelling"));
            continue;
        };
        let answer =
            guard_command::pretool::contained_wrapper_plan(&target, cwd, None, root.to_str(), None);
        let peeled = answer.plan.as_ref().is_some_and(|plan| {
            Path::new(&plan.directory).starts_with(&sibling)
                && plan.core.starts_with(root.to_str().unwrap())
        });
        let rooted = answer.plan.is_none()
            && answer.anchored_sibling_root.as_deref() == Some(sibling.as_path());
        if !(peeled || rooted) {
            failures.push(format!(
                "{target}: {:?} {:?} {:?}",
                answer.plan, answer.refusal, answer.anchored_sibling_root
            ));
        }
    }

    // A launcher the sandbox cannot run, a program in another checkout, and a
    // run that also reaches outside the sibling keep their review.
    let held = [
        "cd ../service-api && ~/tools/run-queued -- make test".to_owned(),
        format!("cd {absolute} && ~/tools/run-queued -- make test"),
        format!(
            "cd {absolute} && {}",
            root.join("Code/app-portal/run.sh").display()
        ),
        "cd ../service-api && ~/.local/bin/run-queued -- make test && rm -rf ~/notes".to_owned(),
    ];
    for command in held {
        let result = decide(&root, &command);
        if result.decision == "allow" || result.reason_code == CONTAINED {
            failures.push(format!("{command}: ran"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
