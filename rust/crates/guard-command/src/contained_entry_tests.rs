use super::*;
use std::collections::BTreeSet;

fn names(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn the_gate_is_off_until_written_and_names_only_its_harnesses() {
    let home = tempfile::tempdir().unwrap();
    assert!(!enabled(Some(home.path()), "claude-code"));
    write(home.path(), &Gate::new(names(&["claude-code"])).unwrap()).unwrap();
    assert!(enabled(Some(home.path()), "claude-code"));
    assert!(!enabled(Some(home.path()), "codex"));
    assert!(!enabled(None, "claude-code"));
    clear(home.path()).unwrap();
    assert!(!enabled(Some(home.path()), "claude-code"));
    clear(home.path()).unwrap();
}

#[test]
fn only_routed_harnesses_can_be_named() {
    assert!(Gate::new(names(&["claude-code", "codex"])).is_some());
    assert!(Gate::new(names(&["example-harness"])).is_none());
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        gate_path(home.path()),
        r#"{"schema":"guard.contained-entry.v1","harnesses":["example-harness"]}"#,
    )
    .unwrap();
    restrict(&gate_path(home.path()));
    assert!(read(home.path()).is_none());
}

#[test]
fn a_damaged_gate_reads_as_off() {
    let home = tempfile::tempdir().unwrap();
    let path = gate_path(home.path());
    for text in [
        "not json",
        r#"{"schema":"guard.contained-entry.v0","harnesses":["claude-code"]}"#,
        r#"{"schema":"guard.contained-entry.v1","harnesses":["claude-code"],"extra":1}"#,
    ] {
        std::fs::write(&path, text).unwrap();
        restrict(&path);
        assert!(!enabled(Some(home.path()), "claude-code"), "{text}");
    }
    let oversized = format!(
        r#"{{"schema":"guard.contained-entry.v1","harnesses":["claude-code"],"pad":"{}"}}"#,
        "x".repeat(5000)
    );
    std::fs::write(&path, oversized).unwrap();
    restrict(&path);
    assert!(!enabled(Some(home.path()), "claude-code"));
}

#[cfg(unix)]
#[test]
fn a_linked_or_shared_gate_reads_as_off() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    write(
        elsewhere.path(),
        &Gate::new(names(&["claude-code"])).unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink(gate_path(elsewhere.path()), gate_path(home.path())).unwrap();
    assert!(!enabled(Some(home.path()), "claude-code"));
    assert!(enabled(Some(elsewhere.path()), "claude-code"));
    let path = gate_path(elsewhere.path());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(!enabled(Some(elsewhere.path()), "claude-code"));
}

#[cfg(unix)]
#[test]
fn the_written_gate_is_private_to_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    write(home.path(), &Gate::new(names(&["codex"])).unwrap()).unwrap();
    let mode = std::fs::metadata(gate_path(home.path()))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}
