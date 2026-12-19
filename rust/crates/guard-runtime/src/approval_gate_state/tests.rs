use super::*;

// Python reference verifier for "correct horse battery" with salt bytes
// 0x01..0x10 and 310000 iterations.
const VERIFIER: &str = r#"{"salt":"AQIDBAUGBwgJCgsMDQ4PEA==","hash":"LnzsqzF1RwckQbo6EfZW6OXVxlmuKxwnvvTcPI0jdNw=","iterations":310000,"algorithm":"pbkdf2_sha256"}"#;

fn verifier_obj() -> Map<String, Value> {
    serde_json::from_str::<Value>(VERIFIER)
        .unwrap()
        .as_object()
        .unwrap()
        .clone()
}

#[test]
fn verify_password_oracle() {
    let v = verifier_obj();
    assert!(verify_password("correct horse battery", Some(&v)));
    assert!(!verify_password("nope", Some(&v)));
    assert!(!verify_password("correct horse battery", None));
    // Wrong iterations → mismatch.
    let mut bad = verifier_obj();
    bad.insert("iterations".into(), json!(1));
    assert!(!verify_password("correct horse battery", Some(&bad)));
    // Malformed b64 → fail closed.
    let mut badb64 = verifier_obj();
    badb64.insert("hash".into(), json!("!!!notb64"));
    assert!(!verify_password("correct horse battery", Some(&badb64)));
}

#[test]
fn iso_epoch_round_trip_and_python_oracle() {
    assert_eq!(iso_from_epoch(0.0), "1970-01-01T00:00:00+00:00");
    assert_eq!(iso_from_epoch(1690000000.0), "2023-07-22T04:26:40+00:00");
    assert_eq!(
        iso_from_epoch(1690000000.123456),
        "2023-07-22T04:26:40.123456+00:00"
    );
    // `...Z` normalizes; `fromisoformat` seconds.
    assert_eq!(epoch(Some("2023-07-22T02:40:00Z")), 1689993600.0);
    // Parse failure → 0.0.
    assert_eq!(epoch(Some("not-a-date")), 0.0);
}

#[test]
fn is_future_and_cooldown() {
    assert!(is_future(Some("2999-01-01T00:00:00+00:00"), 1690000000.0));
    assert!(!is_future(Some("2000-01-01T00:00:00+00:00"), 1690000000.0));
    assert!(!is_future(None, 0.0));
    let active = json!({"cooldown_expires_at": "2999-01-01T00:00:00+00:00"});
    assert!(cooldown_active(&active, 1690000000.0));
    let expired = json!({"cooldown_expires_at": "2000-01-01T00:00:00+00:00"});
    assert!(!cooldown_active(&expired, 1690000000.0));
}

#[test]
fn optional_coercions_match_python() {
    assert_eq!(optional_int(Some(&json!(true))), Some(1));
    assert_eq!(optional_int(Some(&json!(7))), Some(7));
    assert_eq!(optional_int(Some(&json!("42"))), Some(42));
    assert_eq!(optional_int(Some(&json!("x"))), None);
    assert_eq!(optional_int(Some(&json!(3.5))), None); // float is not int
    assert_eq!(optional_int(None), None);

    assert_eq!(optional_string(Some(&json!("a"))).as_deref(), Some("a"));
    assert_eq!(optional_string(Some(&json!(""))), None);
    assert_eq!(optional_string(None), None);

    assert_eq!(optional_float(Some(&json!(true))), Some(1.0));
    assert_eq!(optional_float(Some(&json!(2))), Some(2.0));
    assert_eq!(optional_float(Some(&json!("1.5"))), Some(1.5));
    assert_eq!(optional_float(Some(&json!("x"))), None);
}

#[test]
fn default_and_enabled_and_fail_closed() {
    let d = default_state();
    assert_eq!(d["enabled"], json!(false));
    assert_eq!(d["factor_generation"], json!(0));
    assert!(!enabled(&d));
    let fc = fail_closed_state();
    assert_eq!(fc["enabled"], json!(true));
    assert_eq!(fc["fail_closed"], json!(true));
    assert!(enabled(&fc));
    // enabled via fail_closed even when enabled=false
    let fc_only = json!({"enabled": false, "fail_closed": true});
    assert!(enabled(&fc_only));
}

#[test]
fn load_state_merges_and_fails_closed() {
    let home = std::env::temp_dir().join(format!("gate-state-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();
    // Absent → default.
    let absent = load_state(&home);
    assert_eq!(absent["cooldown_seconds"], json!(0));
    assert!(!enabled(&absent));
    // Corrupt → fail_closed.
    fs::write(home.join(APPROVAL_GATE_STATE_FILE), "not json{{").unwrap();
    let corrupt = load_state(&home);
    assert!(enabled(&corrupt));
    assert_eq!(corrupt["fail_closed"], json!(true));
    // Valid merge: enabled + bad cooldown coerced to 0.
    fs::write(
        home.join(APPROVAL_GATE_STATE_FILE),
        r#"{"enabled": true, "cooldown_seconds": 12345, "custom_key": "x"}"#,
    )
    .unwrap();
    let merged = load_state(&home);
    assert_eq!(merged["enabled"], json!(true));
    assert_eq!(merged["cooldown_seconds"], json!(0)); // 12345 not allowed → 0
    assert_eq!(merged["custom_key"], json!("x"));
    assert_eq!(merged["factor_generation"], json!(0)); // default preserved
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn overlapping_writes_leave_other_staged_state_untouched() {
    let home = tempfile::tempdir().unwrap();
    let path = state_path(home.path());
    let staged = path.with_extension("json.tmp");
    fs::write(&staged, b"another writer").unwrap();
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for writer in ["first", "second"] {
            let home = home.path();
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                write_state(home, &json!({"writer": writer}), Some(writer)).unwrap();
            });
        }
    });
    let saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(matches!(saved["writer"].as_str(), Some("first" | "second")));
    assert_eq!(saved["updated_at"], saved["writer"]);
    assert_eq!(fs::read(staged).unwrap(), b"another writer");
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn failed_state_replacement_removes_only_its_own_staging_file() {
    let home = tempfile::tempdir().unwrap();
    let path = state_path(home.path());
    // A directory at the destination forces the final rename to fail.
    fs::create_dir(&path).unwrap();
    let staged = path.with_extension("json.tmp");
    fs::write(&staged, b"another writer").unwrap();

    assert!(write_state(home.path(), &default_state(), Some("now")).is_err());
    assert!(path.is_dir());
    assert_eq!(fs::read(staged).unwrap(), b"another writer");
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 2);
}

#[test]
fn write_state_sorts_and_stamps_updated_at() {
    let home = std::env::temp_dir().join(format!("gate-wr-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    let mut st = default_state();
    st.as_object_mut().unwrap().insert("zeta".into(), json!(1));
    st.as_object_mut().unwrap().insert("alpha".into(), json!(2));
    write_state(&home, &st, Some("2026-01-01T00:00:00+00:00")).unwrap();
    let text = fs::read_to_string(home.join(APPROVAL_GATE_STATE_FILE)).unwrap();
    // Sorted keys + 2-space indent + trailing newline.
    assert!(text.ends_with('\n'));
    assert!(text.contains("\n  \"alpha\": 2,"));
    assert!(text.contains("\n  \"zeta\": 1\n}"));
    assert!(text.contains("\"updated_at\": \"2026-01-01T00:00:00+00:00\""));
    // alpha before enabled before zeta (sorted).
    let a = text.find("\"alpha\"").unwrap();
    let z = text.find("\"zeta\"").unwrap();
    assert!(a < z);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn record_and_reset_failed_attempts_lockout() {
    let home = std::env::temp_dir().join(format!("gate-lk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    let now = "2026-01-01T00:00:00+00:00";
    let mut st = default_state();
    // Below threshold: counters accumulate, no lock.
    for _ in 0..(APPROVAL_GATE_LOCKOUT_FAILURES - 1) {
        record_failed_attempt(&home, &mut st, ApprovalGateFactor::Password, Some(now));
    }
    assert_eq!(st["password_failed_attempts"], json!(4));
    assert!(st.get("locked_until").is_none());
    // 5th → lockout: locked_until set, counters reset.
    record_failed_attempt(&home, &mut st, ApprovalGateFactor::Password, Some(now));
    assert_eq!(st["password_failed_attempts"], json!(0));
    assert_eq!(st["failed_attempts"], json!(0));
    let locked = st["locked_until"].as_str().unwrap();
    // now + 300s
    assert_eq!(locked, "2026-01-01T00:05:00+00:00");
    // reset clears everything including locked_until.
    reset_failed_attempts(&mut st);
    assert_eq!(st["failed_attempts"], json!(0));
    assert!(st.get("locked_until").is_none());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn public_config_to_dict_keys() {
    let cfg = ApprovalGatePublicConfig {
        enabled: true,
        configured: true,
        cooldown_seconds: 900,
        cooldown_active: true,
        cooldown_expires_at: Some("2026-01-01T00:15:00+00:00".into()),
        locked_until: None,
        fail_closed: false,
        strict_all_decisions: false,
        totp_enabled: true,
        totp_pending: false,
        totp_recent_satisfied: true,
        pulse_enabled: false,
        pulse_cooldown_seconds: 0,
        pulse_show_command: false,
    };
    let d = cfg.to_dict();
    assert_eq!(d["cooldown_seconds"], json!(900));
    assert_eq!(d["totp_enabled"], json!(true));
    assert_eq!(d["locked_until"], Value::Null);
    assert_eq!(d["pulse_show_command"], json!(false));
    assert_eq!(d.as_object().unwrap().len(), 14);
}
