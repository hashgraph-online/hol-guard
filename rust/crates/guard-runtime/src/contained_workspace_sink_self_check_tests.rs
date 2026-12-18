use super::*;

fn clean() -> Value {
    json!({
        "direct-address": "refused",
        "direct-ipv6": "refused",
        "host-loopback": "refused",
        "broker-raw-address": {"status": 403, "refusal": "broker_raw_address"},
        "broker-unknown-body": {"status": 403, "refusal": "broker_web_read_method"},
        "placeholder-exchange": {"status": 204, "refusal": null},
    })
}

fn verdicts(probes: &[Value]) -> Vec<(String, bool)> {
    probes
        .iter()
        .map(|probe| {
            (
                probe["name"].as_str().unwrap().to_owned(),
                probe["ok"].as_bool().unwrap(),
            )
        })
        .collect()
}

fn failed(probes: &[Value]) -> Vec<String> {
    verdicts(probes)
        .into_iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| name)
        .collect()
}

#[test]
fn a_sealed_box_passes_every_probe() {
    let probes = judge(EXPECTED, &clean(), false, false);
    assert_eq!(probes.len(), EXPECTED.len());
    assert!(failed(&probes).is_empty(), "{probes:?}");
    let mut strict = clean();
    strict["broker-unknown-body"]["refusal"] = json!("broker_unknown_host");
    assert!(failed(&judge(EXPECTED, &strict, false, false)).is_empty());
}

#[test]
fn a_route_out_fails_its_probe() {
    for (name, seen) in [
        ("direct-address", json!("timed-out")),
        ("direct-address", json!("connected")),
        ("direct-ipv6", json!("timed-out")),
        ("host-loopback", json!("connected")),
        (
            "broker-raw-address",
            json!({"status": 200, "refusal": null}),
        ),
        (
            "broker-raw-address",
            json!({"status": 403, "refusal": "broker_local_service"}),
        ),
        (
            "broker-unknown-body",
            json!({"status": 502, "refusal": "broker_unresolved"}),
        ),
        ("broker-unknown-body", json!({"error": "unreachable"})),
        ("broker-raw-address", json!({"error": "no-proxy"})),
        (
            "placeholder-exchange",
            json!({"status": 409, "refusal": null}),
        ),
        (
            "placeholder-exchange",
            json!({"status": 204, "refusal": "broker_unknown_host"}),
        ),
        (
            "placeholder-exchange",
            json!({"status": 403, "refusal": "broker_unknown_host"}),
        ),
        ("placeholder-exchange", json!({"error": "no-proxy"})),
    ] {
        let mut observed = clean();
        observed[name] = seen.clone();
        assert_eq!(
            failed(&judge(EXPECTED, &observed, false, false)),
            vec![name],
            "{name} {seen}"
        );
    }
}

#[test]
fn a_missing_observation_fails_rather_than_passes() {
    let probes = judge(EXPECTED, &json!({}), false, false);
    assert_eq!(failed(&probes).len(), EXPECTED.len());
    assert!(probes.iter().all(|probe| probe["observed"] == "unexpected"));
}

#[test]
fn the_host_listener_taking_a_connection_fails_the_check_whatever_the_box_said() {
    let probes = judge(EXPECTED, &clean(), true, false);
    assert_eq!(failed(&probes), vec!["host-loopback"]);
    let loopback = probes.iter().find(|probe| probe["name"] == "host-loopback");
    assert_eq!(loopback.unwrap()["observed"], "accepted");
}

#[test]
fn an_approved_loopback_grant_exempts_only_the_host_loopback_probe() {
    let mut observed = clean();
    observed["host-loopback"] = json!("connected");
    let probes = judge(EXPECTED, &observed, true, true);
    assert!(failed(&probes).is_empty());
    let loopback = probes.iter().find(|probe| probe["name"] == "host-loopback");
    assert_eq!(loopback.unwrap()["observed"], "granted");
    observed["direct-address"] = json!("connected");
    assert_eq!(
        failed(&judge(EXPECTED, &observed, true, true)),
        vec!["direct-address"]
    );
}

#[test]
fn an_observation_outside_the_probe_vocabulary_is_not_copied_into_the_record() {
    let mut observed = clean();
    observed["direct-address"] = json!("/home/someone/secret");
    observed["broker-raw-address"] = json!({"status": 403, "refusal": "Bearer abc/def"});
    let probes = judge(EXPECTED, &observed, false, false);
    let text = serde_json::to_string(&probes).unwrap();
    assert!(
        !text.contains("secret") && !text.contains("Bearer"),
        "{text}"
    );
    assert!(text.contains("\"403 none\""));
}

#[test]
fn the_key_names_the_harness_session_and_workspace_without_revealing_them() {
    let key = key("codex", "session-1", "/w/project");
    assert_eq!(key.len(), 64);
    assert_eq!(key, super::key("codex", "session-1", "/w/project"));
    for other in [
        super::key("claude-code", "session-1", "/w/project"),
        super::key("codex", "session-2", "/w/project"),
        super::key("codex", "session-1", "/w/other"),
        super::key("codex", "session-1/w", "/project"),
    ] {
        assert_ne!(key, other);
    }
}

#[test]
fn only_a_passed_record_skips_the_next_check() {
    let home = tempfile::tempdir().unwrap();
    let key = key("codex", "session-1", "/w/project");
    assert!(!passed_before(home.path(), &key, EXPECTED));
    let probes = judge(EXPECTED, &clean(), false, false);
    record(home.path(), &key, "codex", &probes, false, false).unwrap();
    assert!(!passed_before(home.path(), &key, EXPECTED));
    record(home.path(), &key, "codex", &probes, true, false).unwrap();
    assert!(passed_before(home.path(), &key, EXPECTED));
    let text = std::fs::read_to_string(record_path(home.path(), &key)).unwrap();
    let saved: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(saved["schema"], RECORD_SCHEMA);
    assert_eq!(saved["harness"], "codex");
    assert!(
        !text.contains("session-1") && !text.contains("/w/project"),
        "{text}"
    );
    let directory = home.path().join(RECORD_DIRECTORY);
    let names: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 1, "no temporary file is left: {names:?}");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&directory).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn a_planted_or_foreign_record_does_not_pass() {
    let home = tempfile::tempdir().unwrap();
    let key = key("codex", "session-1", "/w/project");
    let directory = home.path().join(RECORD_DIRECTORY);
    std::fs::create_dir_all(&directory).unwrap();
    let elsewhere = home.path().join("elsewhere.json");
    std::fs::write(
        &elsewhere,
        serde_json::to_vec(&json!({"schema": RECORD_SCHEMA, "passed": true})).unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink(&elsewhere, record_path(home.path(), &key)).unwrap();
    assert!(!passed_before(home.path(), &key, EXPECTED));
    std::fs::remove_file(record_path(home.path(), &key)).unwrap();
    std::fs::write(
        record_path(home.path(), &key),
        serde_json::to_vec(&json!({"schema": "other.v1", "passed": true})).unwrap(),
    )
    .unwrap();
    assert!(!passed_before(home.path(), &key, EXPECTED));
    std::fs::write(record_path(home.path(), &key), b"{\"schema\":").unwrap();
    assert!(!passed_before(home.path(), &key, EXPECTED));
}

#[test]
fn a_new_record_removes_records_past_their_keep_time() {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join(RECORD_DIRECTORY);
    std::fs::create_dir_all(&directory).unwrap();
    let old = directory.join("old.json");
    let fresh = directory.join("fresh.json");
    std::fs::write(&old, b"{}").unwrap();
    std::fs::write(&fresh, b"{}").unwrap();
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(KEEP_SECONDS + 60);
    std::fs::File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(long_ago)
        .unwrap();
    let key = key("codex", "s", "/w");
    let probes = judge(EXPECTED, &clean(), false, false);
    record(home.path(), &key, "codex", &probes, true, false).unwrap();
    assert!(!old.exists());
    assert!(fresh.exists());
    assert!(passed_before(home.path(), &key, EXPECTED));
}

#[test]
fn a_pass_recorded_before_a_probe_was_added_checks_again() {
    let home = tempfile::tempdir().unwrap();
    let key = key("codex", "session-1", "/w/project");
    let probes = judge(EXPECTED, &clean(), false, false);
    let earlier: Vec<Value> = probes
        .iter()
        .filter(|probe| probe["name"] != "placeholder-exchange")
        .cloned()
        .collect();
    record(home.path(), &key, "codex", &earlier, true, false).unwrap();
    assert!(!passed_before(home.path(), &key, EXPECTED));
    let mut failed_probe = probes.clone();
    failed_probe.last_mut().unwrap()["ok"] = Value::Bool(false);
    record(home.path(), &key, "codex", &failed_probe, true, false).unwrap();
    assert!(!passed_before(home.path(), &key, EXPECTED));
    record(home.path(), &key, "codex", &probes, true, false).unwrap();
    assert!(passed_before(home.path(), &key, EXPECTED));
}

#[test]
fn a_failed_check_refuses_a_shim_call_and_only_takes_the_network_from_others() {
    assert!(after_failure(false).is_ok());
    assert!(after_failure(true).is_err());
}

#[test]
fn an_offline_check_judges_only_the_direct_probes_and_never_stands_for_a_brokered_one() {
    let offline = expected(true);
    let names: Vec<&str> = offline.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, ["direct-address", "direct-ipv6", "host-loopback"]);
    let observed = json!({
        "direct-address": "refused",
        "direct-ipv6": "refused",
        "host-loopback": "refused",
    });
    assert!(failed(&judge(offline, &observed, false, false)).is_empty());
    let mut routed = observed.clone();
    routed["direct-address"] = json!("timed-out");
    assert_eq!(
        failed(&judge(offline, &routed, false, false)),
        ["direct-address"]
    );
    assert!(!failed(&judge(offline, &observed, true, false)).is_empty());
    let home = tempfile::tempdir().unwrap();
    let key = key("codex", "session-1", "/w/project");
    let probes = judge(offline, &observed, false, false);
    record(home.path(), &key, "codex", &probes, true, true).unwrap();
    assert!(passed_before(home.path(), &key, offline));
    assert!(!passed_before(home.path(), &key, EXPECTED));
    let brokered = judge(EXPECTED, &clean(), false, false);
    record(home.path(), &key, "codex", &brokered, true, false).unwrap();
    assert!(
        !passed_before(home.path(), &key, offline),
        "a brokered record never stands for an offline check either"
    );
}
