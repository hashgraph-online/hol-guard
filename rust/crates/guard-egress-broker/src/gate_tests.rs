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
fn a_gate_read_would_reject_is_refused_and_the_stored_gate_kept() {
    let home = tempfile::tempdir().unwrap();
    let good = Gate::new(harnesses(&["codex"]), Profile::Standard, BTreeSet::new()).unwrap();
    write(home.path(), &good).unwrap();
    let mut port_zero = good.clone();
    port_zero.development_ports.insert(0);
    let mut bad_key = good.clone();
    bad_key.harnesses.insert("not a key".to_owned());
    let mut other_schema = good.clone();
    other_schema.schema = "guard.egress-broker.v0".to_owned();
    for bad in [port_zero, bad_key, other_schema] {
        let error = write(home.path(), &bad).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(read(home.path()), Some(good.clone()));
    }
}

#[test]
fn concurrent_writers_each_publish_a_whole_gate_and_leave_no_staging() {
    let home = tempfile::tempdir().unwrap();
    let gates: Vec<Gate> = (0..8)
        .map(|i| {
            Gate::new(
                harnesses(&[&format!("h{i}")]),
                Profile::Standard,
                BTreeSet::new(),
            )
            .unwrap()
        })
        .collect();
    std::thread::scope(|scope| {
        for gate in &gates {
            let path = home.path();
            scope.spawn(move || {
                for _ in 0..16 {
                    write(path, gate).unwrap();
                }
            });
        }
    });
    let stored = read(home.path()).expect("a whole gate");
    assert!(gates.contains(&stored));
    let names: Vec<_> = std::fs::read_dir(home.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from(GATE_FILE)]);
}

#[test]
fn a_gate_too_large_to_read_back_is_refused_and_the_stored_gate_kept() {
    let home = tempfile::tempdir().unwrap();
    let small = Gate::new(harnesses(&["codex"]), Profile::Standard, BTreeSet::new()).unwrap();
    write(home.path(), &small).unwrap();
    let mut many = harnesses(&["codex"]);
    many.extend((0..64).map(|i| format!("h{i:063}")));
    let large = Gate::new(many, Profile::Standard, BTreeSet::new()).unwrap();
    assert!(write(home.path(), &large).is_err());
    assert_eq!(
        enabled(home.path(), "codex"),
        Some((Profile::Standard, vec![]))
    );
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
    assert!(text.contains(r#""credentials":[]"#));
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
fn secret_destinations_round_trip_and_bad_ones_turn_the_gate_off() {
    let home = tempfile::tempdir().unwrap();
    let bound: std::collections::BTreeMap<String, String> =
        [("EXAMPLE_API_KEY".to_owned(), "api.example.test".to_owned())]
            .into_iter()
            .collect();
    let gate = Gate::new(harnesses(&["codex"]), Profile::Standard, BTreeSet::new())
        .unwrap()
        .with_secret_destinations(bound.clone())
        .unwrap();
    write(home.path(), &gate).unwrap();
    assert_eq!(read(home.path()).unwrap().secret_destinations, bound);
    let plain = Gate::new(harnesses(&["codex"]), Profile::Standard, BTreeSet::new()).unwrap();
    write(home.path(), &plain).unwrap();
    let text = std::fs::read_to_string(gate_path(home.path())).unwrap();
    assert!(!text.contains("secret_destinations"));
    for (name, host) in [
        ("1BAD", "api.example.test"),
        ("BAD-NAME", "api.example.test"),
        ("GOOD", "localhost"),
        ("GOOD", "127.0.0.1"),
        ("GOOD", "API.Example.Test"),
        ("GOOD", "api.example.test:8443"),
        ("GOOD", ""),
    ] {
        let one = [(name.to_owned(), host.to_owned())].into_iter().collect();
        assert!(
            plain.clone().with_secret_destinations(one).is_none(),
            "{name} {host}"
        );
    }
    let text = r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"],"secret_destinations":{"KEY":"localhost"}}"#;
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

#[test]
fn package_verdicts_are_off_unless_the_gate_turns_them_on() {
    let home = tempfile::tempdir().unwrap();
    let off = r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"]}"#;
    write_raw(home.path(), off, 0o600);
    assert!(!read(home.path()).unwrap().package_verdicts);
    let on = r#"{"schema":"guard.egress-broker.v1","harnesses":["omp"],"package_verdicts":true}"#;
    write_raw(home.path(), on, 0o600);
    assert!(read(home.path()).unwrap().package_verdicts);
    let gate = Gate::new(harnesses(&["omp"]), Profile::Standard, BTreeSet::new()).unwrap();
    let text = serde_json::to_string(&gate).unwrap();
    assert!(!text.contains("package_verdicts"));
}
