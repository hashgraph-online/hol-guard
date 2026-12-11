use super::*;

const REGISTRY: &str = "/Users/example/.cargo/registry";

fn input(exec_roots: Vec<PathBuf>) -> Input {
    Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: PathBuf::from("/w/proj"),
        cwd: PathBuf::from("/w/proj"),
        private_root: PathBuf::from("/private/tmp/guard-private"),
        command: vec!["/usr/bin/true".into()],
        exec_roots,
        ..Input::default()
    }
}

fn compose(exec_roots: Vec<PathBuf>) -> String {
    super::super::cargo_sources::with_caches(vec![("registry", PathBuf::from(REGISTRY))], || {
        workspace_profile::compose(&input(exec_roots), &[], &[]).unwrap()
    })
}

/// A crate that names a module `private_key_info`, as `pkcs8` does, must
/// compile in a contained `cargo test`: the profile reopens the granted
/// caches' Rust sources for reading after the credential denials that hide
/// key-named files, and never for writing.
#[test]
fn granted_cargo_caches_reopen_their_rust_sources_after_the_credential_denials() {
    let profile = compose(vec![PathBuf::from(REGISTRY)]);
    let lines: Vec<&str> = profile.lines().collect();
    let escaped = regex::escape(&format!("{REGISTRY}/src")).replace('\\', "\\\\");
    let reopen = lines
        .iter()
        .position(|line| line.starts_with("(allow file-read* (regex ") && line.contains(&escaped))
        .expect("the registry sources are reopened");
    let denial = lines
        .iter()
        .rposition(|line| line.contains("private_key") || line.contains("[pP][rR][iI]"))
        .expect("the key-name credential denial");
    assert!(denial < reopen);
    assert!(!lines[reopen].contains("file-write"));
}

#[test]
fn a_run_without_the_cache_gets_no_reopen() {
    assert!(!compose(Vec::new()).contains("/src/.+"));
}
