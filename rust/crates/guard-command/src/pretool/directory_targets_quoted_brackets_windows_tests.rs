//! On a real Windows host a quoted bracketed folder name is entered literally
//! unless PowerShell could read the class as a wildcard that names a sibling.

use serde_json::json;

fn spelled(path: &std::path::Path) -> String {
    std::fs::canonicalize(path)
        .unwrap()
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned()
}

/// The action and reason for a Bash call, with the execution environment a
/// real hook hands over, as the Unix proof of the same shape builds it.
fn minimum_action(command: &str, home: &str, cwd: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".to_owned()],
        environment_digest: "0".repeat(64),
        home: Some(home.to_owned()),
        git_config_no_system: true,
        ..Default::default()
    };
    let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        crate::pretool::PathContext {
            home_dir: Some(home),
            cwd: Some(cwd),
            ..crate::pretool::PathContext::default()
        },
        Some(&environment),
    );
    format!("{} {}", result.minimum_action, result.reason_code)
}

#[test]
fn a_quoted_route_folder_is_entered_when_no_sibling_matches_its_class() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-cd-quoted-bracket-windows")
        .join(format!("home-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let route = root.join("home/site/app/items/[slug]");
    std::fs::create_dir_all(&route).unwrap();
    std::fs::create_dir_all(root.join("home/site/.git")).unwrap();
    std::fs::write(route.join("page.tsx"), "export default 1;\n").unwrap();
    let (home, site) = (
        spelled(&root.join("home")),
        spelled(&root.join("home/site")),
    );
    let command = r#"cd "app/items/[slug]" && grep -n "export" page.tsx"#;
    let without_sibling = minimum_action(command, &home, &site);
    // `Set-Location` reads `[slug]` as a class: a folder named `s` matches it.
    std::fs::create_dir_all(root.join("home/site/app/items/s")).unwrap();
    let with_sibling = minimum_action(command, &home, &site);
    let _ = std::fs::remove_dir_all(&root);
    assert!(without_sibling.starts_with("allow "), "{without_sibling}");
    assert!(!with_sibling.starts_with("allow "), "{with_sibling}");
}
