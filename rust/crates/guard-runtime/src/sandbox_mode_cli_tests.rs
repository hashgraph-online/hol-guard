use super::*;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn write_record(home: &Path, name: &str, harness: &str, checked_at: u64, passed: bool) {
    let directory = home.join(RECORD_DIRECTORY);
    std::fs::create_dir_all(&directory).expect("record directory");
    let body = json!({
        "schema": RECORD_SCHEMA,
        "checked_at": checked_at,
        "harness": harness,
        "passed": passed,
        "probes": [],
    });
    std::fs::write(directory.join(name), body.to_string()).expect("record");
}

fn run_json(home: &Path, extra: &[&str], box_available: bool) -> Value {
    let mut argv = args(&["--guard-home", home.to_str().expect("home"), "--json"]);
    argv.extend(args(extra));
    let options = parse(&argv).expect("options");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(execute(&options, box_available, &mut out, &mut err), 0);
    serde_json::from_slice(&out).expect("json")
}

#[test]
fn no_record_is_an_unrun_check() {
    let home = tempfile::tempdir().expect("home");
    assert_eq!(latest_self_check(home.path(), "codex"), SelfCheck::Unrun);
}

#[test]
fn the_newest_record_for_the_harness_decides() {
    let home = tempfile::tempdir().expect("home");
    write_record(home.path(), "a.json", "codex", 10, true);
    write_record(home.path(), "b.json", "codex", 20, false);
    write_record(home.path(), "c.json", "cursor", 30, true);
    assert_eq!(latest_self_check(home.path(), "codex"), SelfCheck::Failed);
    write_record(home.path(), "d.json", "codex", 40, true);
    assert_eq!(latest_self_check(home.path(), "codex"), SelfCheck::Passed);
    assert_eq!(latest_self_check(home.path(), "omp"), SelfCheck::Unrun);
}

#[test]
fn a_malformed_or_foreign_record_counts_as_no_check() {
    let home = tempfile::tempdir().expect("home");
    let directory = home.path().join(RECORD_DIRECTORY);
    std::fs::create_dir_all(&directory).expect("record directory");
    std::fs::write(directory.join("bad.json"), "{").expect("record");
    let other = json!({"schema": "other.v1", "checked_at": 5, "harness": "codex", "passed": true});
    std::fs::write(directory.join("other.json"), other.to_string()).expect("record");
    let big = "x".repeat(usize::try_from(MAX_RECORD_BYTES).expect("size") + 1);
    std::fs::write(directory.join("big.json"), big).expect("record");
    assert_eq!(latest_self_check(home.path(), "codex"), SelfCheck::Unrun);
}

#[cfg(unix)]
#[test]
fn a_linked_record_is_not_read() {
    let home = tempfile::tempdir().expect("home");
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    write_record(elsewhere.path(), "real.json", "codex", 10, true);
    let directory = home.path().join(RECORD_DIRECTORY);
    std::fs::create_dir_all(&directory).expect("record directory");
    std::os::unix::fs::symlink(
        elsewhere.path().join(RECORD_DIRECTORY).join("real.json"),
        directory.join("link.json"),
    )
    .expect("link");
    assert_eq!(latest_self_check(home.path(), "codex"), SelfCheck::Unrun);
}

#[test]
fn every_harness_is_advisory_until_a_pair_qualifies() {
    let home = tempfile::tempdir().expect("home");
    write_record(home.path(), "a.json", "claude-code", 10, true);
    let report = run_json(home.path(), &[], true);
    assert_eq!(report["schema"], SCHEMA);
    let rows = report["harnesses"].as_array().expect("rows");
    assert_eq!(rows.len(), HARNESSES.len());
    for row in rows {
        assert_eq!(row["mode"], "advisory");
        let reasons = row["reasons"].as_array().expect("reasons");
        assert!(reasons.contains(&json!("pair_not_qualified")));
    }
    let claude = rows
        .iter()
        .find(|row| row["harness"] == "claude-code")
        .expect("claude-code");
    assert_eq!(claude["self_check"], "passed");
    assert!(!claude["reasons"]
        .as_array()
        .expect("reasons")
        .contains(&json!("box_self_check_unrun")));
}

#[test]
fn a_named_harness_is_shown_alone_and_the_box_state_is_a_reason() {
    let home = tempfile::tempdir().expect("home");
    let report = run_json(home.path(), &["--harness", "omp"], false);
    let rows = report["harnesses"].as_array().expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["harness"], "omp");
    let reasons = rows[0]["reasons"].as_array().expect("reasons");
    assert!(reasons.contains(&json!("box_unavailable")));
    assert!(reasons.contains(&json!("box_self_check_unrun")));
}

#[test]
fn text_output_names_each_mode_and_its_reasons() {
    let home = tempfile::tempdir().expect("home");
    let argv = args(&[
        "--guard-home",
        home.path().to_str().expect("home"),
        "--harness",
        "codex",
    ]);
    let options = parse(&argv).expect("options");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(execute(&options, true, &mut out, &mut err), 0);
    let text = String::from_utf8(out).expect("text");
    assert!(text.starts_with("codex"));
    assert!(text.contains("advisory"));
    assert!(text.contains("pair_not_qualified"));
}

#[test]
fn a_fail_open_harness_reports_its_rung_cap_in_one_line() {
    let home = tempfile::tempdir().expect("home");
    let report = run_json(home.path(), &["--harness", "claude-code"], true);
    let row = &report["harnesses"][0];
    assert!(row["reasons"]
        .as_array()
        .expect("reasons")
        .contains(&json!("hook_fails_open_without_shim_or_envelope")));
    let cap = row["rung_cap"].as_str().expect("cap line");
    assert!(cap.starts_with("claude-code: held below the Offered rung"));
    assert!(!cap.contains('\n'));

    let argv = args(&[
        "--guard-home",
        home.path().to_str().expect("home"),
        "--harness",
        "claude-code",
    ]);
    let options = parse(&argv).expect("options");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(execute(&options, true, &mut out, &mut err), 0);
    let text = String::from_utf8(out).expect("text");
    assert_eq!(text.lines().filter(|line| line.contains(cap)).count(), 1);
}

#[test]
fn bad_arguments_are_refused() {
    assert!(parse(&args(&["--harness", "nobody", "--guard-home", "x"])).is_err());
    assert!(parse(&args(&["--json"])).is_err());
    assert!(parse(&args(&["--guard-home"])).is_err());
    assert!(parse(&args(&["--guard-home", "x", "extra"])).is_err());
    assert!(parse(&args(&["-h"])).expect("help").help);
}

#[test]
fn a_directory_past_the_scan_bound_counts_as_no_check() {
    let home = tempfile::tempdir().expect("home");
    write_record(home.path(), "newest.json", "codex", 1_000_000, false);
    for index in 0..MAX_RECORDS_SCANNED {
        write_record(home.path(), &format!("old-{index}.json"), "codex", 1, true);
    }
    // The newest record may sit past the cut, so no older pass is reported.
    assert_eq!(latest_self_check(home.path(), "codex"), SelfCheck::Unrun);
}

#[test]
fn an_offline_pass_never_hides_a_failed_brokered_check() {
    let home = tempfile::tempdir().expect("home");
    write_record(home.path(), "brokered.json", "codex", 10, false);
    let directory = home.path().join(RECORD_DIRECTORY);
    let offline = |name: &str, checked_at: u64, passed: bool| {
        let body = json!({
            "schema": RECORD_SCHEMA,
            "checked_at": checked_at,
            "harness": "codex",
            "passed": passed,
            "offline": true,
            "probes": [],
        });
        std::fs::write(directory.join(name), body.to_string()).expect("record");
    };
    offline("offline-pass.json", 20, true);
    assert_eq!(latest_self_check(home.path(), "codex"), SelfCheck::Failed);
    offline("offline-fail.json", 30, false);
    write_record(home.path(), "brokered-pass.json", "codex", 25, true);
    assert_eq!(latest_self_check(home.path(), "codex"), SelfCheck::Failed);
}
