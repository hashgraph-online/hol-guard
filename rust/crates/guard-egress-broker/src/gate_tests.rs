use super::*;
use std::collections::BTreeSet;

fn harnesses(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn a_missing_gate_is_off() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(read(home.path()), None);
    assert_eq!(enabled(home.path(), "codex"), None);
}

#[test]
fn a_written_gate_is_on_only_for_its_harnesses() {
    let home = tempfile::tempdir().unwrap();
    let gate = Gate::new(
        harnesses(&["codex"]),
        Profile::Strict,
        [5173].into_iter().collect(),
    )
    .unwrap();
    write(home.path(), &gate).unwrap();
    assert_eq!(
        enabled(home.path(), "codex"),
        Some((Profile::Strict, vec![5173]))
    );
    assert_eq!(enabled(home.path(), "cursor"), None);
    clear(home.path()).unwrap();
    assert_eq!(enabled(home.path(), "codex"), None);
    clear(home.path()).unwrap();
}

#[test]
fn the_profile_defaults_to_standard() {
    let home = tempfile::tempdir().unwrap();
    let text = r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"]}"#;
    write_raw(home.path(), text, 0o600);
    assert_eq!(
        enabled(home.path(), "omp"),
        Some((Profile::Standard, vec![]))
    );
}

#[test]
fn a_damaged_gate_reads_as_off() {
    for text in [
        "not json",
        r#"{"schema":"guard.egress-broker.v2","harnesses":["omp"]}"#,
        r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"],"extra":1}"#,
        r#"{"schema":"guard.egress-broker.v1","harnesses":["bad key"]}"#,
        r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"],"development_ports":[0]}"#,
        r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"],"profile":"open"}"#,
        r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"],"credentials":["git-ssh"]}"#,
    ] {
        let home = tempfile::tempdir().unwrap();
        write_raw(home.path(), text, 0o600);
        assert_eq!(enabled(home.path(), "omp"), None, "{text}");
    }
}

#[test]
fn too_many_development_ports_are_refused() {
    let ports: BTreeSet<u16> = (1..=(MAX_DEVELOPMENT_PORTS as u16 + 1)).collect();
    assert!(Gate::new(harnesses(&["omp"]), Profile::Standard, ports).is_none());
}

#[cfg(unix)]
#[test]
fn a_gate_others_can_write_or_a_link_reads_as_off() {
    let home = tempfile::tempdir().unwrap();
    let text = r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"]}"#;
    write_raw(home.path(), text, 0o666);
    assert_eq!(enabled(home.path(), "omp"), None);

    let other = tempfile::tempdir().unwrap();
    let target = other.path().join("target.json");
    std::fs::write(&target, text).unwrap();
    let linked = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(&target, gate_path(linked.path())).unwrap();
    assert_eq!(enabled(linked.path(), "omp"), None);
}

fn write_raw(home: &Path, text: &str, mode: u32) {
    let path = gate_path(home);
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
}

#[test]
fn credentials_are_off_unless_the_gate_names_them() {
    let home = tempfile::tempdir().unwrap();
    let gate = Gate::new(harnesses(&["codex"]), Profile::Standard, BTreeSet::new()).unwrap();
    write(home.path(), &gate).unwrap();
    let text = std::fs::read_to_string(gate_path(home.path())).unwrap();
    // Without credentials the file is what an older build reads.
    assert!(!text.contains("credentials"));
    assert!(read(home.path()).unwrap().credentials.is_empty());
    let lending = gate.with_credentials([CredentialFamilyV1::GitHttps].into_iter().collect());
    write(home.path(), &lending).unwrap();
    let text = std::fs::read_to_string(gate_path(home.path())).unwrap();
    assert!(text.contains(r#""credentials":["git-https"]"#));
    assert_eq!(read(home.path()), Some(lending));
}

#[test]
fn protected_branch_patterns_round_trip_and_bad_ones_turn_the_gate_off() {
    let home = tempfile::tempdir().unwrap();
    let patterns: BTreeSet<String> = ["main", "release/*"]
        .iter()
        .map(|p| (*p).to_owned())
        .collect();
    let gate = Gate::new(harnesses(&["codex"]), Profile::Standard, BTreeSet::new())
        .unwrap()
        .with_protected_refs(patterns.clone())
        .unwrap();
    write(home.path(), &gate).unwrap();
    assert_eq!(read(home.path()).unwrap().protected_refs, patterns);
    for bad in ["", "/main", "main/", "a..b", "has space", "back\\slash"] {
        let one: BTreeSet<String> = [bad.to_owned()].into_iter().collect();
        assert!(gate.clone().with_protected_refs(one).is_none(), "{bad}");
    }
    let text =
        r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"],"protected_refs":["a..b"]}"#;
    write_raw(home.path(), text, 0o600);
    assert_eq!(read(home.path()), None);
}

#[test]
fn an_unattended_host_is_off_unless_the_gate_says_so() {
    let home = tempfile::tempdir().unwrap();
    let gate = Gate::new(harnesses(&["codex"]), Profile::Standard, BTreeSet::new()).unwrap();
    write(home.path(), &gate).unwrap();
    let text = std::fs::read_to_string(gate_path(home.path())).unwrap();
    // Off, the file is what an older build reads.
    assert!(!text.contains("unattended"));
    assert!(!read(home.path()).unwrap().unattended);
    let unattended = gate.with_unattended(true);
    write(home.path(), &unattended).unwrap();
    let text = std::fs::read_to_string(gate_path(home.path())).unwrap();
    assert!(text.contains(r#""unattended":true"#));
    assert_eq!(read(home.path()), Some(unattended));
    // Anything but a boolean turns the gate off.
    let text = r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"],"unattended":"yes"}"#;
    write_raw(home.path(), text, 0o600);
    assert_eq!(read(home.path()), None);
}
