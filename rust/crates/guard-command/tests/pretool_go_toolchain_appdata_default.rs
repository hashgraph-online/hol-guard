//! `go version` and named `go env` reads on Windows, where every process
//! carries `APPDATA`.
//!
//! The go command keeps its stored settings below `APPDATA`, so a value that
//! moves the folder hides the file the toolchain proof reads. Windows sets the
//! variable in every process at `<home>\AppData\Roaming`, though, which is
//! the folder the proof reads anyway: at that spelling the query stays quiet.
//! Any other folder, or a name whose value the hook did not judge, keeps the
//! review.

use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::json;

struct FixtureCleanup(std::path::PathBuf);

impl Drop for FixtureCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn go_queries_stay_quiet_under_the_default_appdata_only() {
    // Under the build tree rather than the system temp folder: a profile
    // path with a space would make the fixture HOME a spelling the shell
    // proof refuses, whatever APPDATA says.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-go-toolchain-appdata-default")
        .join(std::process::id().to_string());
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();
    // A shell never spells HOME with the verbatim `\\?\` prefix that
    // canonicalize gives on Windows.
    let plain = |path: &std::path::Path| {
        let text = std::fs::canonicalize(path).unwrap().display().to_string();
        std::path::PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
    };
    let home = plain(&home);
    let workspace = plain(&workspace);
    let home_text = home.to_str().unwrap().to_owned();
    let roaming = home.join("AppData").join("Roaming");
    let default_appdata = guard_contracts::appdata_default(Some(&home_text), roaming.to_str());
    assert!(default_appdata, "{home_text} {roaming:?}");
    let elsewhere = root.join("elsewhere");
    assert!(!guard_contracts::appdata_default(
        Some(&home_text),
        elsewhere.to_str()
    ));
    assert!(!guard_contracts::appdata_default(Some(&home_text), None));

    let stamp = |names: &[&str], appdata_default: bool| GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        environment_digest: "0".repeat(64),
        home: Some(home_text.clone()),
        appdata_default,
        ..Default::default()
    };
    let decide = |command: &str, environment: &GuardExecutionEnvironmentV1| {
        evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "bash", "tool_input": {"command": command}}),
            None,
            None,
            PathContext {
                literal_words: &[],
                guard_home: None,
                home_dir: Some(&home_text),
                cwd: workspace.to_str(),
                cdpath_unset: false,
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
            Some(environment),
        )
        .decision
    };

    for command in ["go version", "go env GOPATH"] {
        assert_eq!(
            decide(command, &stamp(&["APPDATA"], true)),
            "allow",
            "{command} with APPDATA naming the profile's Roaming folder"
        );
        assert_ne!(
            decide(command, &stamp(&["APPDATA", "GOTOOLCHAIN"], true)),
            "allow",
            "{command} with the default APPDATA beside GOTOOLCHAIN"
        );
        if cfg!(windows) {
            // Only Windows reads the go settings below APPDATA.
            assert_ne!(
                decide(command, &stamp(&["APPDATA"], false)),
                "allow",
                "{command} with APPDATA naming another folder"
            );
        }
    }

    // A setting written in front of the command moves the folder for that
    // run alone, whatever the stamp says about the inherited value.
    let moved = elsewhere.display().to_string().replace('\\', "/");
    let mut inline = vec![format!("GOENV={moved}/env go version")];
    if cfg!(windows) {
        inline.push(format!("APPDATA={moved} go version"));
        inline.push(format!("APPDATA={moved} go env GOPATH"));
    }
    for command in &inline {
        assert_ne!(
            decide(command, &stamp(&["APPDATA"], true)),
            "allow",
            "{command}"
        );
    }

    if cfg!(windows) {
        // The file below the default folder is still read: one that picks a
        // toolchain keeps the review.
        let go_config = roaming.join("go");
        std::fs::create_dir_all(&go_config).unwrap();
        std::fs::write(go_config.join("env"), "GOTOOLCHAIN=go1.99.0\n").unwrap();
        assert_ne!(
            decide("go version", &stamp(&["APPDATA"], true)),
            "allow",
            "go version with a stored GOTOOLCHAIN under APPDATA"
        );
    }
}
