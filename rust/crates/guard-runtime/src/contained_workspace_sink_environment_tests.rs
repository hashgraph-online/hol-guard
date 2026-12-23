use std::collections::BTreeMap;
use std::path::Path;

use super::{restricted_environment, session_environment};

fn session(name: &str) -> std::path::PathBuf {
    let session = format!("sink-environment-{name}-{}", std::process::id());
    guard_command::contained_session_tmp::create("claude-code", &session).unwrap()
}

#[test]
fn a_session_run_moves_its_temp_and_box_caches_to_the_session() {
    let tmp = session("moves");
    let home = tempfile::tempdir().unwrap();
    let mut environment = BTreeMap::from([
        ("TMPDIR".to_owned(), "/private-run/tmp".to_owned()),
        (
            "npm_config_cache".to_owned(),
            "/private-run/tmp/cache/npm".to_owned(),
        ),
        (
            "PIP_CACHE_DIR".to_owned(),
            "/private-run/tmp/cache/pip".to_owned(),
        ),
        ("LANG".to_owned(), "C".to_owned()),
    ]);
    let workspace = home.path();
    session_environment(
        &tmp,
        home.path(),
        home.path(),
        &[],
        workspace,
        &mut environment,
    );
    let text = |path: &Path| path.to_string_lossy().into_owned();
    for name in ["TMPDIR", "TMP", "TEMP"] {
        assert_eq!(environment[name], text(&tmp), "{name}");
    }
    assert_eq!(
        environment["npm_config_cache"],
        text(&tmp.join("cache/npm"))
    );
    assert_eq!(environment["PIP_CACHE_DIR"], text(&tmp.join("cache/pip")));
    assert_eq!(environment["LANG"], "C");
    // A cache the run did not keep in the box is not added.
    assert!(!environment.contains_key("DENO_DIR"));
    std::fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn a_run_with_no_box_cache_gets_only_the_session_temp() {
    let tmp = session("temp-only");
    let home = tempfile::tempdir().unwrap();
    let mut environment = BTreeMap::new();
    let workspace = home.path();
    session_environment(
        &tmp,
        home.path(),
        home.path(),
        &[],
        workspace,
        &mut environment,
    );
    assert_eq!(environment.len(), 3);
    assert!(!tmp.join("cache").exists());
    std::fs::remove_dir_all(tmp).unwrap();
}

/// Variables that point the dynamic loader or Bash at other code.
const LOADER_VARIABLES: [&str; 6] = [
    "DYLD_LIBRARY_PATH",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "LD_PRELOAD",
    "LD_AUDIT",
    "BASH_ENV",
];

#[test]
#[ignore = "started by a_run_never_inherits_a_loader_variable"]
fn loader_variable_child() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let root = root.to_str().unwrap();
    assert_eq!(std::env::var("LC_SINK_FIXTURE").as_deref(), Ok("kept"));
    for name in LOADER_VARIABLES {
        assert!(std::env::var_os(name).is_some(), "{name} reached the sink");
    }
    let environment = restricted_environment(root, root, root, &[], None, &[]).unwrap();
    assert_eq!(environment["LC_SINK_FIXTURE"], "kept");
    for name in LOADER_VARIABLES {
        assert!(!environment.contains_key(name), "{name}");
    }
}

/// The Bash route leaves a script in the sandbox when the shell sets a loader
/// search path. That is safe only because the script starts without it.
#[cfg(unix)]
#[test]
fn a_run_never_inherits_a_loader_variable() {
    // The process environment is shared by every test here, so a child holds
    // the variables. Its empty directory and library list load nothing.
    let empty = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["loader_variable_child", "--ignored", "--nocapture"])
        .env("LC_SINK_FIXTURE", "kept");
    for name in LOADER_VARIABLES {
        let value = if name.ends_with("LIBRARY_PATH") {
            empty.path().as_os_str()
        } else {
            std::ffi::OsStr::new("")
        };
        child.env(name, value);
    }
    let output = child.output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && text.contains("1 passed"),
        "{text}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
