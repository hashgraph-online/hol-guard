use super::*;

fn observed(value: Value) -> Observed {
    Observed::from_state(value.as_object().unwrap())
}

#[test]
fn typed_stale_fields_survive_without_verification_or_peer_claims() {
    let observed = observed(json!({"pid":123,"port":6174}));
    let event = json!({"event":"fixture"});
    assert_eq!(
        projection(
            observed,
            false,
            "1.0.0",
            Some("9.0.0"),
            Some("unused".into()),
            Some(event.clone())
        ),
        json!({"running":false,"pid":123,"port":6174,"cli_version":"1.0.0","daemon_version":null,
                "version":"1.0.0","last_lifecycle_event":event})
    );
}

#[test]
fn malformed_state_fields_are_omitted_independently() {
    let typed_port = observed(json!({"pid":false,"port":6174}));
    assert_eq!(typed_port.pid, None);
    assert_eq!(typed_port.port, Some(6174));
    for state in [
        json!({"pid":"fixture","port":{"fixture":"not-a-port"}}),
        json!({"pid":0,"port":70000}),
        json!({"pid":4294967296_i64,"port":0}),
    ] {
        let fields = observed(state);
        assert!(fields.pid.is_none() && fields.port.is_none());
    }
    let typed_pid = observed(json!({"pid":123,"port":"6174"}));
    assert_eq!(typed_pid.pid, Some(123));
    assert_eq!(typed_pid.port, None);
}

#[test]
fn observed_pid_range_matches_the_host_process_id_type() {
    let pid = |value| observed(json!({"pid":value})).pid;
    let signed_max = i64::from(i32::MAX);
    let unsigned_max = i64::from(u32::MAX);
    assert_eq!(pid(-1), None);
    assert_eq!(pid(1), Some(1));
    assert_eq!(pid(signed_max), Some(signed_max));
    let upper_values = [signed_max + 1, unsigned_max];
    for value in upper_values {
        let expected = (std::env::consts::FAMILY == "windows").then_some(value);
        assert_eq!(pid(value), expected);
    }
    assert_eq!(pid(unsigned_max + 1), None);
}

#[test]
fn running_endpoint_and_version_are_distinct_evidence_fields() {
    let fields = observed(json!({"pid":123,"port":6174}));
    let unverified = projection(fields, true, "1.0.0", None, None, None);
    assert_eq!(unverified["running"], true);
    assert_eq!(unverified["version"], "unknown");
    assert!(unverified.get("url").is_none());
    let signed_offline = projection(fields, true, "1.0.0", Some("2.1.0"), None, None);
    assert_eq!(signed_offline["version"], "2.1.0");
    assert!(signed_offline.get("url").is_none());
    let signed_live = projection(
        fields,
        true,
        "1.0.0",
        Some("2.1.0"),
        Some("http://127.0.0.1:6174".into()),
        None,
    );
    assert_eq!(signed_live["url"], "http://127.0.0.1:6174");
    assert_eq!(signed_live["daemon_version"], "2.1.0");
    assert_eq!(signed_live["cli_version"], "1.0.0");
}

#[test]
fn signed_state_must_name_the_observed_pid_port_and_home() {
    let home = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let fields = observed(json!({"pid":123,"port":6174}));
    for (guard_home, pid, port, matches) in [
        (home.path(), 123, 6174, true),
        (other.path(), 123, 6174, false),
        (home.path(), 124, 6174, false),
        (home.path(), 123, 6175, false),
    ] {
        let state = json!({"guard_home":guard_home,"pid":pid,"port":port});
        assert_eq!(
            fields.matches(state.as_object().unwrap(), home.path()),
            matches
        );
    }
}

#[test]
fn bounded_observation_keeps_only_typed_fields_from_regular_state() {
    let home = tempfile::tempdir().unwrap();
    let path = records::state_path(home.path());
    std::fs::write(
        &path,
        br#"{"pid":124,"port":6174,"other":{"fixture":"ignored"}}"#,
    )
    .unwrap();
    let fields = Observed::read(home.path());
    assert_eq!(fields.pid, Some(124));
    assert_eq!(fields.port, Some(6174));
    std::fs::write(&path, vec![b' '; STATE_BYTES + 1]).unwrap();
    assert!(Observed::read(home.path()).pid.is_none());
    assert!(Observed::read(home.path()).port.is_none());
}

#[test]
fn a_changed_read_is_retried_once_and_other_failures_are_not_retried() {
    use guard_secure_fs::SecureReadError;
    let mut replaced = [Err(SecureReadError::Changed), Ok(42)].into_iter();
    assert_eq!(
        super::retry_changed(|| replaced.next().unwrap()).unwrap(),
        42
    );
    let mut calls = 0;
    assert!(matches!(
        super::retry_changed(|| {
            calls += 1;
            Err::<(), _>(SecureReadError::Changed)
        }),
        Err(SecureReadError::Changed)
    ));
    assert_eq!(calls, 2);
    for error in [SecureReadError::SymlinkInPath, SecureReadError::ReadFailed] {
        let mut result = Some(error);
        assert!(super::retry_changed(|| Err::<(), _>(result.take().unwrap())).is_err());
        assert!(result.is_none());
    }
}
