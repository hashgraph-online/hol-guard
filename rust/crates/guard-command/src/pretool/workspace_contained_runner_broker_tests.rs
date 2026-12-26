//! A runner that fetches its tool goes to the workspace sandbox, where the
//! egress broker judges the download, only while the broker judges package
//! downloads for the harness (GSB-T183).
use super::workspace_contained_tests::{controls, workspace, CONTAINED};
use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::Path;

/// The Guard home the test reader says the broker judges packages under.
const JUDGED: &str = "broker-judges-packages";

fn judged(guard_home: &Path, _harness: &str) -> bool {
    guard_home.ends_with(JUDGED)
}

fn reason(command: &str, cwd: &Path, guard_home: &Path) -> String {
    super::package_broker::register(judged);
    let env = GuardExecutionEnvironmentV1 {
        home: Some("/Users/nobody".to_owned()),
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
        ..Default::default()
    };
    let controls = controls();
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        crate::pretool::PathContext {
            home_dir: Some("/Users/nobody"),
            guard_home: guard_home.to_str(),
            cwd: cwd.to_str(),
            ..Default::default()
        },
        Some(&env),
    )
    .reason_code
}

#[test]
fn a_fetching_runner_meets_the_broker_only_where_it_judges_packages() {
    let ws = workspace("runner-broker", true);
    let on = ws.join(JUDGED);
    let off = ws.join("broker-off");
    for command in [
        "npx cowsay hi",
        "npx --yes cowsay hi",
        "npx -y serve .",
        "npx cowsay@1.6.0 hi",
        "npx @example-scope/lint-tool check",
        "bunx serve .",
        "bun x serve .",
    ] {
        if super::workspace_contained::sandbox_available() {
            assert_eq!(reason(command, &ws, &on), CONTAINED, "{command}");
        }
        assert_ne!(reason(command, &ws, &off), CONTAINED, "{command}");
    }
}

#[test]
fn a_runner_naming_anything_but_a_registry_package_keeps_its_review() {
    let ws = workspace("runner-broker-source", true);
    let on = ws.join(JUDGED);
    for command in [
        "npx github:example-org/tool",
        "npx https://example.invalid/tool.tgz",
        "npx ./local-tool",
        "npx --package=left-pad cowsay hi",
        "npx -c \"cowsay hi\"",
        "npx cowsay@latest%20x hi",
        "npm exec cowsay hi",
        "pnpm dlx cowsay hi",
        "npm_config_registry=https://example.invalid npx cowsay hi",
        "npm install left-pad && npx cowsay hi",
    ] {
        assert_ne!(reason(command, &ws, &on), CONTAINED, "{command}");
    }
}

#[test]
fn a_registry_settings_file_in_the_workspace_keeps_the_fetch_reviewed() {
    for name in [".npmrc", "bunfig.toml"] {
        let ws = workspace(
            &format!("runner-broker-config-{}", name.trim_start_matches('.')),
            true,
        );
        let on = ws.join(JUDGED);
        std::fs::write(
            ws.join(name),
            "registry=https://registry.example.invalid/\n",
        )
        .unwrap();
        let nested = ws.join("packages").join("app");
        std::fs::create_dir_all(&nested).unwrap();
        for (command, cwd) in [
            ("npx cowsay hi", &ws),
            ("bunx serve .", &ws),
            ("npx cowsay hi", &nested),
        ] {
            assert_ne!(reason(command, cwd, &on), CONTAINED, "{name}: {command}");
        }
    }
}

#[test]
fn a_user_registry_settings_file_keeps_the_fetch_reviewed() {
    let home = tempfile::tempdir().unwrap();
    assert!(super::workspace_contained::runner::user_registry_config_absent(home.path().to_str()));
    std::fs::write(
        home.path().join(".npmrc"),
        "registry=https://registry.example.invalid/\n",
    )
    .unwrap();
    assert!(!super::workspace_contained::runner::user_registry_config_absent(home.path().to_str()));
    assert!(!super::workspace_contained::runner::user_registry_config_absent(None));
}
