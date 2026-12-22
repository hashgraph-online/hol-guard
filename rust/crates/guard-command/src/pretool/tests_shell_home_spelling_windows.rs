//! Windows spells the shell's HOME with backslash separators. That spelling
//! is still the declared home, while one the shell would split stays refused.

use super::super::PathContext;
use guard_contracts::GuardExecutionEnvironmentV1;

fn environment(home: &str) -> GuardExecutionEnvironmentV1 {
    GuardExecutionEnvironmentV1 {
        home: Some(home.to_owned()),
        path: r"C:\Windows\System32".to_owned(),
        environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
        environment_digest: "0".repeat(64),
        ..Default::default()
    }
}

/// The plain `C:\...` spelling, without the `\\?\` prefix `canonicalize` adds.
fn spelled(path: &std::path::Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap();
    canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned()
}

#[test]
fn a_backslash_shell_home_is_the_declared_home() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/tests-shell-home-spelling-windows")
        .join(std::process::id().to_string());
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home")).unwrap();
    std::fs::create_dir_all(root.join("home extra")).unwrap();
    let declared = spelled(&root.join("home"));
    let spaced = spelled(&root.join("home extra"));
    let matches = |declared: &str, shell: &str| {
        PathContext::shell_home_matches_for(Some(declared), Some(&environment(shell)))
    };
    let results = (
        matches(&declared, &declared),
        matches(&declared, &declared.replace('\\', "/")),
        matches(&spaced, &spaced),
    );
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(results, (true, true, false));
}

#[test]
fn a_shell_started_without_home_expands_the_tilde_to_the_user_profile() {
    let lookup = |home: Option<&'static str>| {
        move |name: &str| match name {
            "HOME" => home.map(str::to_owned),
            "USERPROFILE" => Some(r"C:\Users\dev".to_owned()),
            _ => None,
        }
    };
    assert_eq!(
        super::home_variable::shell_home_from(lookup(None)).as_deref(),
        Some(r"C:\Users\dev")
    );
    assert_eq!(
        super::home_variable::shell_home_from(lookup(Some(r"D:\home"))).as_deref(),
        Some(r"D:\home")
    );
}
