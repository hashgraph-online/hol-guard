//! A `tsx --test` run on Windows takes the same read-only sandbox route a
//! plain `npx jest --ci` takes.
use super::*;

/// A project with the runners installed flat, the way npm lays them out.
fn install(root: &std::path::Path) {
    let modules = root.join("node_modules");
    std::fs::create_dir_all(modules.join(".bin")).unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"scripts":{},"devDependencies":{"jest":"29.7.0","tsx":"4.19.0"}}"#,
    )
    .unwrap();
    for tool in ["jest", "vitest", "tsx"] {
        let (manifest, entries) = crate::contained_argv::runner_package_entries(tool);
        for file in std::iter::once(manifest).chain(entries.iter().copied()) {
            let path = modules.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, r#"{"name":"x","version":"1.0.0"}"#).unwrap();
        }
        std::fs::write(modules.join(".bin").join(tool), "").unwrap();
    }
}

fn route(harness: &str, command: &str, cwd: &str) -> guard_contracts::PreToolResultV1 {
    let controls = authored_controls(&binding(&[], false)).unwrap();
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_names: vec!["PATH".to_owned()],
        environment_digest: "0".repeat(64),
        ..Default::default()
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name":"bash","tool_input":{"command":command}}),
        Some(&controls),
        None,
        crate::pretool::PathContext {
            literal_words: &[],
            guard_home: None,
            home_dir: None,
            cwd: Some(cwd),
            cdpath_unset: true,
            rustup_override_absent: false,
            go_toolchain_inert: false,
            cargo_config_inert: false,
            cargo_compiler_inert: false,
            npm_config_inert: false,
            pip_config_inert: false,
            python_environment_inert: false,
            perl_environment_inert: false,
            shell_home_matches: false,
            ripgrep_config_absent: false,
            gem_config_absent: false,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            psql_environment: Default::default(),
            creates_nothing: false,
        },
        Some(&environment),
    )
}

/// What the verdict read, so a command that lands in review names why.
fn evidence(result: &guard_contracts::PreToolResultV1) -> String {
    let Some(extensions) = result.command_extensions.as_ref() else {
        return format!("{} without extension evidence", result.reason_code);
    };
    let rules: Vec<String> = extensions
        .observations
        .iter()
        .map(|item| format!("{} {:?}", item.rule_id, item.uncertainty_reasons))
        .collect();
    let permissions: Vec<String> = extensions
        .permission_observations
        .iter()
        .map(|item| format!("{} {:?}", item.permission_id, item.uncertainty_reasons))
        .collect();
    format!(
        "{} action={:?} uncertain={} error={:?} rules={rules:?} permissions={permissions:?}",
        result.reason_code,
        result.action.action_type,
        extensions.binding.uncertainty_count,
        extensions.evaluation_error,
    )
}

/// Each test names its own folder, so tests running at the same time in this
/// process never share or delete one another's fixtures.
fn project(test: &str) -> (std::path::PathBuf, String) {
    let root = std::env::temp_dir().join(format!("hg-runner-win-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let canonical = std::fs::canonicalize(&root).unwrap();
    let text = canonical.to_str().unwrap();
    let root = std::path::PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text));
    install(&root);
    let cwd = root.to_str().unwrap().to_owned();
    (root, cwd)
}

#[test]
fn a_tsx_test_run_takes_the_read_only_route_like_the_other_runners() {
    let (root, cwd) = project("read-only-route");
    let mut missed = Vec::new();
    for command in [
        "npx jest --ci",
        "npx tsx --test __tests__/media.test.ts",
        "npx tsx --test",
    ] {
        let result = route("omp", command, &cwd);
        if result.reason_code != "native_vitest_readonly_containment_required" {
            missed.push(format!("{command}: {}", evidence(&result)));
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(missed.is_empty(), "{missed:?}");
}

#[test]
fn a_setting_the_sink_forwards_or_a_credential_route_keeps_its_review() {
    let (root, cwd) = project("kept-review");
    for command in [
        "NODE_PATH=/tmp/x npx jest --ci",
        "NPM_CONFIG_REGISTRY=https://example.test npx jest --ci",
        "DEBUG=$(id) npx jest --ci",
    ] {
        let result = route("omp", command, &cwd);
        assert_ne!(
            result.reason_code, "native_vitest_readonly_containment_required",
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}
