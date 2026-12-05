#![cfg(windows)]

//! Compound shapes on Windows: a `cd` into a sibling repository before a
//! runner, an output filter after it, and Bun's own test runner. Each takes
//! the read-only test route the same call takes when the session starts in
//! that repository, rather than a review prompt.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::path::{Path, PathBuf};

const VITEST: &str = "native_vitest_readonly_containment_required";
const NODE_TEST: &str = "native_node_test_readonly_containment_required";
const HARNESSES: [&str; 3] = ["omp", "claude-code", "codex"];

/// A session workspace and a sibling repository, both under one home. The
/// sibling carries a flat install of Jest; the workspace carries a Bun test.
fn layout(sibling_install: bool) -> (PathBuf, PathBuf, PathBuf) {
    let nonce = crate::unique_nanos::unique_nanos();
    let root =
        std::env::temp_dir().join(format!("guard-win-compound-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let home = root.join("home");
    let workspace = home.join("project");
    let sibling = home.join("other-project");
    for base in [&workspace, &sibling] {
        std::fs::create_dir_all(base.join(".git")).unwrap();
        std::fs::write(base.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::write(base.join("package.json"), json!({"name": "p"}).to_string()).unwrap();
    }
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::write(workspace.join("src/app.test.ts"), "").unwrap();
    if sibling_install {
        let entry = sibling.join("node_modules/jest/bin/jest.js");
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        std::fs::write(&entry, "").unwrap();
        std::fs::write(
            sibling.join("node_modules/jest/package.json"),
            "{\"name\":\"jest\"}",
        )
        .unwrap();
    }
    (home, workspace, sibling)
}

/// The path as a drive-letter spelling with forward slashes, as a shell
/// command names it.
fn spelled(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .replace('\\', "/")
}

fn reason(home: &Path, cwd: &Path, harness: &str, command: &str) -> (String, String) {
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
fn a_sibling_repository_run_keeps_its_read_only_route_through_an_output_filter() {
    let (home, workspace, sibling) = layout(true);
    let sibling = spelled(&sibling);
    for harness in HARNESSES {
        for filter in [
            "2>&1 | cut -c1-120",
            "--ci 2>&1 | cat -A | head -30",
            "--ci 2>&1 | cat -v",
        ] {
            let command = format!("cd {sibling} && node node_modules/jest/bin/jest.js {filter}");
            assert_eq!(
                reason(&home, &workspace, harness, &command),
                ("sandbox-required".to_owned(), VITEST.to_owned()),
                "{harness}: {command}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn a_sibling_without_the_installed_runner_keeps_its_review() {
    let (home, workspace, sibling) = layout(false);
    let command = format!(
        "cd {} && node node_modules/jest/bin/jest.js 2>&1 | cut -c1-120",
        spelled(&sibling)
    );
    for harness in HARNESSES {
        let (action, code) = reason(&home, &workspace, harness, &command);
        assert_ne!(action, "sandbox-required", "{harness}: {code}");
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

#[test]
fn bun_test_takes_the_node_test_route_under_either_spelling() {
    let (home, workspace, _) = layout(false);
    for harness in HARNESSES {
        for command in [
            "bun test",
            "bun.exe test",
            "bun test --bail",
            "bun src/app.test.ts",
        ] {
            assert_eq!(
                reason(&home, &workspace, harness, command),
                ("sandbox-required".to_owned(), NODE_TEST.to_owned()),
                "{harness}: {command}"
            );
        }
        for command in [
            "bun test --watch",
            "bun test --preload ./setup.ts",
            "bun run build",
        ] {
            let (action, code) = reason(&home, &workspace, harness, command);
            assert_ne!(code, NODE_TEST, "{harness}: {command} {action}");
        }
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// A workspace with tsx installed, a test file, and a copy of tsx outside it.
fn tsx_layout() -> (PathBuf, PathBuf, PathBuf) {
    let (home, workspace, sibling) = layout(false);
    for base in [&workspace, &sibling] {
        let dist = base.join("node_modules/tsx/dist");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(dist.join("cli.mjs"), "").unwrap();
        std::fs::write(dist.join("loader.mjs"), "").unwrap();
        std::fs::write(
            base.join("node_modules/tsx/package.json"),
            "{\"name\":\"tsx\"}",
        )
        .unwrap();
    }
    let other = workspace.join("node_modules/other/dist");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("loader.mjs"), "").unwrap();
    std::fs::create_dir_all(workspace.join("__tests__")).unwrap();
    std::fs::write(workspace.join("__tests__/media.test.ts"), "").unwrap();
    let node = home.join("AppData/Roaming/nvm/v22.22.2/node.exe");
    std::fs::create_dir_all(node.parent().unwrap()).unwrap();
    std::fs::write(&node, "").unwrap();
    (home, workspace, sibling)
}

#[test]
fn the_sinks_own_tsx_launch_keeps_the_route_it_was_planned_on() {
    // The sink plans `npx tsx --test <spec>` as Node importing tsx's loader by
    // `file:` URL and asks for that launch again before it runs; reviewing it
    // there fails the run the route already admitted.
    let (home, workspace, sibling) = tsx_layout();
    let url = |path: &Path| format!("file:///{}", spelled(path));
    let loader = url(&workspace.join("node_modules/tsx/dist/loader.mjs"));
    let node = home
        .join("AppData/Roaming/nvm/v22.22.2/node.exe")
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned();
    for harness in HARNESSES {
        for command in [
            format!("'{node}' --import {loader} --test __tests__/media.test.ts"),
            format!("node --import {loader} --test __tests__/media.test.ts"),
            "npx tsx --test __tests__/media.test.ts".to_owned(),
        ] {
            assert_eq!(
                reason(&home, &workspace, harness, &command),
                ("sandbox-required".to_owned(), VITEST.to_owned()),
                "{harness}: {command}"
            );
        }
        // Any other import is code the run loads ahead of the tests: a loader
        // outside the session, another package's file, or a relative path.
        for command in [
            format!(
                "node --import {} --test __tests__/media.test.ts",
                url(&sibling.join("node_modules/tsx/dist/loader.mjs"))
            ),
            format!(
                "node --import {} --test __tests__/media.test.ts",
                url(&workspace.join("node_modules/other/dist/loader.mjs"))
            ),
            "node --import ./node_modules/tsx/dist/loader.mjs --test __tests__/media.test.ts"
                .to_owned(),
            format!("node --import {loader} --test ../other-project/x.test.ts"),
        ] {
            let (action, code) = reason(&home, &workspace, harness, &command);
            assert_ne!(code, VITEST, "{harness}: {command} {action}");
        }
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}
