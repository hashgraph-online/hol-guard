use std::collections::BTreeMap;
use std::path::Path;

use super::session_environment;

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
