#![cfg(windows)]

//! Windows routes the read-only Node tools — lint, typecheck and format
//! checks — into the same staged AppContainer run the Vite build takes. The
//! classifier admitted them on every platform long before the runner could
//! stage them there, so each one arrived as an ordinary review prompt: a
//! false positive, since nothing ran unprotected either way.
//!
//! The route is only as good as the install behind it. A staged run copies a
//! flat npm or Yarn classic `node_modules`, so a pnpm store, a Plug'n'Play
//! install or a missing entrypoint keeps the review prompt, as does a package
//! script that names a tool the sink does not stage.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::path::{Path, PathBuf};

const NODE_TOOL: &str = "native_node_tool_readonly_containment_required";
const REVIEW: &str = "native_command_review_required";
const PACKAGE_REVIEW: &str = "native_package_review";
const PACKAGE_TEST: &str = "native_package_test_readonly_containment_required";
/// The read-only tool runs the direct sink stages, in every spelling the
/// classifier admits.
const REPORTING: [&str; 11] = [
    "npx eslint src",
    "bunx eslint src",
    "eslint src",
    "npx tsc --noEmit",
    "pnpm exec tsc --noEmit",
    "npm exec tsc --noEmit",
    "npm x tsc --noEmit",
    "npm exec -- tsc --noEmit",
    "yarn exec eslint src",
    "npx prettier --check src",
    "node node_modules/eslint/bin/eslint.js src",
];

/// A repository with a flat install of each read-only tool, and the declared
/// home beside it.
fn project(marker: Option<&str>) -> (PathBuf, PathBuf) {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().join(format!("guard-win-tool-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let project = root.join("app");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::write(project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::write(
        project.join("package.json"),
        json!({"name": "app", "scripts": {"lint": "eslint src"}}).to_string(),
    )
    .unwrap();
    for entry in [
        "eslint/bin/eslint.js",
        "typescript/bin/tsc",
        "prettier/bin/prettier.cjs",
    ] {
        let path = project.join("node_modules").join(entry);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "").unwrap();
    }
    if let Some(marker) = marker {
        let path = project.join("node_modules").join(marker);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "").unwrap();
    }
    (project, home)
}

/// The review a run keeps when nothing contains it. A spelling that runs
/// through a package manager's own subcommand (`npm exec`, `yarn exec`,
/// `pnpm exec`, `bun`) keeps that manager's review rather than the generic
/// one, since the manager may fetch what the install lacks, exactly as it does
/// on the other platforms.
fn review(command: &str) -> &'static str {
    let package_manager = ["npm ", "yarn ", "pnpm ", "bun "];
    if package_manager
        .iter()
        .any(|prefix| command.starts_with(prefix))
    {
        PACKAGE_REVIEW
    } else {
        REVIEW
    }
}

fn weighed(cwd: &Path, home: &Path, harness: &str, command: &str) -> (String, String) {
    let result = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_reporting_tool_run_is_contained_instead_of_reviewed() {
    let (project, home) = project(None);
    for command in REPORTING {
        for harness in ["omp", "claude-code", "codex"] {
            assert_eq!(
                weighed(&project, &home, harness, command),
                ("sandbox-required".to_string(), NODE_TOOL.to_string()),
                "{harness}: {command}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(project.parent().unwrap());
}

#[test]
fn a_run_that_rewrites_its_input_keeps_the_review_prompt() {
    let (project, home) = project(None);
    for command in [
        "npx eslint --fix src",
        "npx prettier --write src",
        "npx tsc",
        "npx tsc --noEmit --emitDeclarationOnly",
        "npx eslint --output-file=report.json src",
    ] {
        let (action, reason) = weighed(&project, &home, "claude-code", command);
        assert_ne!(reason, NODE_TOOL, "{command}");
        assert_ne!(action, "allow", "{command}");
    }
    let _ = std::fs::remove_dir_all(project.parent().unwrap());
}

#[test]
fn a_package_script_that_names_a_reporting_tool_is_contained() {
    // The Windows sink reads the script from the nearest manifest and stages
    // the tool it names, so each spelling of the script run takes the same
    // route the direct tool call takes.
    let (project, home) = project(None);
    for command in [
        "npm run lint",
        "npm run-script lint",
        "npm run lint -- --max-warnings=0",
        "npm.exe run lint",
        "pnpm run lint",
    ] {
        for harness in ["omp", "claude-code", "codex"] {
            assert_eq!(
                weighed(&project, &home, harness, command),
                ("sandbox-required".to_string(), NODE_TOOL.to_string()),
                "{harness}: {command}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(project.parent().unwrap());
}

#[test]
fn a_package_script_that_rewrites_its_input_keeps_the_review_prompt() {
    let (project, home) = project(None);
    std::fs::write(
        project.join("package.json"),
        json!({"name": "app", "scripts": {
            "lint": "eslint --fix src",
            "chained": "eslint src && rm -rf dist",
            "other": "node build.js",
        }})
        .to_string(),
    )
    .unwrap();
    for command in [
        "npm run lint",
        "npm run chained",
        "npm run other",
        "npm run missing",
    ] {
        let (action, reason) = weighed(&project, &home, "claude-code", command);
        assert_ne!(reason, NODE_TOOL, "{command}");
        assert_ne!(action, "allow", "{command}");
    }
    let _ = std::fs::remove_dir_all(project.parent().unwrap());
}

#[test]
fn a_package_script_on_an_install_the_runner_cannot_stage_keeps_the_review_prompt() {
    for marker in [".pnpm/lock.yaml", ".modules.yaml"] {
        let (project, home) = project(Some(marker));
        for command in ["npm run lint", "npm run-script lint"] {
            let (action, reason) = weighed(&project, &home, "claude-code", command);
            assert_ne!(reason, NODE_TOOL, "{marker}: {command}");
            assert_ne!(action, "allow", "{marker}: {command}");
        }
        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }
}

#[test]
fn a_quiet_package_test_is_contained_when_the_script_names_a_staged_runner() {
    let (project, home) = project(None);
    for (script, entry) in [
        ("jest --ci", Some("jest/bin/jest.js")),
        ("node --test", None),
    ] {
        if let Some(entry) = entry {
            let path = project.join("node_modules").join(entry);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
        std::fs::write(
            project.join("package.json"),
            json!({"name": "app", "scripts": {"test": script}}).to_string(),
        )
        .unwrap();
        for command in ["npm test --silent", "npm test", "npm run test"] {
            assert_eq!(
                weighed(&project, &home, "omp", command),
                ("sandbox-required".to_string(), PACKAGE_TEST.to_string()),
                "{script}: {command}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(project.parent().unwrap());
}

#[test]
fn a_package_test_that_names_a_runner_the_install_lacks_keeps_the_review_prompt() {
    let (project, home) = project(None);
    std::fs::write(
        project.join("package.json"),
        json!({"name": "app", "scripts": {"test": "jest --ci"}}).to_string(),
    )
    .unwrap();
    let (action, reason) = weighed(&project, &home, "omp", "npm test --silent");
    assert_ne!(reason, PACKAGE_TEST);
    assert_ne!(action, "allow");
    let _ = std::fs::remove_dir_all(project.parent().unwrap());
}

#[test]
fn an_install_the_runner_cannot_stage_keeps_the_review_prompt() {
    for marker in [".pnpm/lock.yaml", ".modules.yaml"] {
        let (project, home) = project(Some(marker));
        for command in REPORTING {
            assert_eq!(
                weighed(&project, &home, "claude-code", command).1,
                review(command),
                "{marker}: {command}"
            );
        }
        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }
}

#[test]
fn a_tool_that_is_not_installed_locally_keeps_the_review_prompt() {
    let (project, home) = project(None);
    std::fs::remove_dir_all(project.join("node_modules/typescript")).unwrap();
    for command in [
        "npx tsc --noEmit",
        "pnpm exec tsc --noEmit",
        "npm exec tsc --noEmit",
        "yarn exec tsc --noEmit",
    ] {
        assert_eq!(
            weighed(&project, &home, "claude-code", command).1,
            review(command),
            "{command}"
        );
    }
    // The tools that are still installed keep their contained route.
    assert_eq!(
        weighed(&project, &home, "claude-code", "npx eslint src").1,
        NODE_TOOL
    );
    let _ = std::fs::remove_dir_all(project.parent().unwrap());
}

#[test]
fn a_node_test_script_on_a_pnpm_layout_keeps_the_review_prompt() {
    // The test files load the project's modules, which the runner cannot
    // stage from pnpm's linked layout.
    for marker in [".pnpm/lock.yaml", ".modules.yaml"] {
        let (project, home) = project(Some(marker));
        std::fs::write(
            project.join("package.json"),
            json!({"name": "app", "scripts": {"test": "node --test"}}).to_string(),
        )
        .unwrap();
        let (action, reason) = weighed(&project, &home, "omp", "npm test --silent");
        assert_ne!(reason, PACKAGE_TEST, "{marker}");
        assert_ne!(action, "allow", "{marker}");
        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }
}

#[test]
fn a_layout_the_runner_cannot_stage_keeps_the_review_prompt() {
    // The sink refuses a Plug'n'Play install and a linked package when it
    // prepares the run, so neither layout is sent to it.
    for layout in ["pnp", "linked"] {
        for (script, command, contained) in [
            ("node --test", "npm test --silent", PACKAGE_TEST),
            ("eslint src", "npm run lint", NODE_TOOL),
        ] {
            let (project, home) = project(None);
            std::fs::write(
                project.join("package.json"),
                json!({"name": "app", "scripts": {"test": script, "lint": script}}).to_string(),
            )
            .unwrap();
            if layout == "pnp" {
                std::fs::write(project.join(".pnp.cjs"), "").unwrap();
            } else {
                let target = project.parent().unwrap().join("shared");
                std::fs::create_dir_all(&target).unwrap();
                let status = std::process::Command::new("cmd")
                    .args(["/c", "mklink", "/J"])
                    .arg(project.join("node_modules").join("shared"))
                    .arg(&target)
                    .output()
                    .unwrap()
                    .status;
                assert!(status.success(), "junction");
            }
            let (action, reason) = weighed(&project, &home, "omp", command);
            assert_ne!(reason, contained, "{layout}: {command}");
            assert_ne!(action, "allow", "{layout}: {command}");
            let _ = std::fs::remove_dir_all(project.parent().unwrap());
        }
    }
}

#[test]
fn a_test_script_with_cmd_expansion_keeps_the_review_prompt() {
    // cmd.exe expands `%TEST_FILE%` and keeps apostrophes literally, so the
    // words the runner would get differ from the words the script shows.
    for script in [
        "node --test \"%TEST_FILE%\"",
        "node --test test/a'b'.test.js",
        "node --test test/unit.test.js^&echo",
    ] {
        let (project, home) = project(None);
        std::fs::write(
            project.join("package.json"),
            json!({"name": "app", "scripts": {"test": script}}).to_string(),
        )
        .unwrap();
        let (action, reason) = weighed(&project, &home, "omp", "npm test --silent");
        assert_ne!(reason, PACKAGE_TEST, "{script}");
        assert_ne!(action, "allow", "{script}");
        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }
}

#[test]
fn a_tool_entry_that_resolves_outside_the_install_keeps_the_review_prompt() {
    // The sink canonicalizes the tool entry and refuses one outside the
    // install, so a package folder linked elsewhere is not sent to it.
    let (project, home) = project(None);
    let bin = project.join("node_modules").join("eslint").join("bin");
    std::fs::remove_dir_all(&bin).unwrap();
    let target = project.parent().unwrap().join("elsewhere");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("eslint.js"), "").unwrap();
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&bin)
        .arg(&target)
        .output()
        .unwrap()
        .status;
    assert!(status.success(), "junction");
    let (action, reason) = weighed(&project, &home, "omp", "npm run lint");
    assert_ne!(reason, NODE_TOOL);
    assert_ne!(action, "allow");
    let _ = std::fs::remove_dir_all(project.parent().unwrap());
}

#[test]
fn a_script_with_an_attached_shell_operator_keeps_the_review_prompt() {
    // npm runs `eslint src&&echo done` through a shell as a chain, while a
    // plain word split would hand `src&&echo` to ESLint as one argument.
    for script in [
        "eslint src&&echo done",
        "eslint src|more",
        "eslint src>out.txt",
        "eslint \"%LINT_TARGET%\"",
        "eslint src^&echo",
        "eslint src/a'b'c.js",
    ] {
        let (project, home) = project(None);
        std::fs::write(
            project.join("package.json"),
            json!({"name": "app", "scripts": {"lint": script}}).to_string(),
        )
        .unwrap();
        let (action, reason) = weighed(&project, &home, "omp", "npm run lint");
        assert_ne!(reason, NODE_TOOL, "{script}");
        assert_ne!(action, "allow", "{script}");
        let reply = guard_command::windows_script_ops::evaluate(
            "node_tool_route_resolved",
            &json!({
                "command": ["npm", "run", "lint"],
                "workspace": project.to_str().unwrap(),
                "cwd": project.to_str().unwrap(),
            }),
        )
        .unwrap();
        assert!(reply.get("value").is_none(), "{script}: {reply}");
        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }
}

#[test]
fn a_script_is_read_only_from_the_directory_the_run_starts_in() {
    // A package manager starts a script in its package's directory, but the
    // sink starts the run where it was asked to. A run from a folder below
    // the package gets no script words, so it never runs them elsewhere.
    let (project, _home) = project(None);
    let source = project.join("src");
    std::fs::create_dir_all(&source).unwrap();
    let reply = |cwd: &Path| {
        guard_command::windows_script_ops::evaluate(
            "node_tool_route_resolved",
            &json!({
                "command": ["npm", "run", "lint"],
                "workspace": project.to_str().unwrap(),
                "cwd": cwd.to_str().unwrap(),
            }),
        )
        .unwrap()
    };
    assert!(
        reply(&project).get("value").is_some(),
        "{}",
        reply(&project)
    );
    assert!(reply(&source).get("value").is_none(), "{}", reply(&source));
    let _ = std::fs::remove_dir_all(project.parent().unwrap());
}
