use super::*;

fn verification(home: &Path) -> Result<Value, String> {
    run(json!({
        "schema": SCHEMA, "op": "report",
        "report": {"home": home, "outcomes": [
            {"harness": "claude-code", "hook_count": 0, "adapter_uninstall": "ok"}
        ]},
    }))
}

#[test]
fn only_a_complete_empty_scan_can_certify_removal() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let scan = |harnesses: Value| {
        run(json!({
            "schema": SCHEMA, "op": "plan",
            "plan": {"home": home, "harnesses": harnesses, "active": []},
        }))
        .unwrap()
    };
    assert_eq!(scan(json!([]))["clean"], false);
    assert_eq!(scan(json!(["unknown-app"]))["clean"], false);
    assert_eq!(
        scan(json!(["claude-code"])),
        json!({"plans": [], "clean": true})
    );
    let settings = home.join(".claude/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::File::create(&settings)
        .unwrap()
        .set_len(MAX_CONFIG_BYTES + 1)
        .unwrap();
    assert_eq!(
        verification(home).unwrap_err(),
        "hook_removal_report_scan_unavailable"
    );
    let result = scan(json!(["claude-code"]));
    assert_eq!(result["clean"], false);
    assert_eq!(
        result["plans"][0]["reasons"],
        json!(["hook_scan_unavailable"])
    );
    assert_eq!(fs::metadata(settings).unwrap().len(), MAX_CONFIG_BYTES + 1);
}

#[cfg(unix)]
#[test]
fn verification_ignores_links_without_a_config_file() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let settings = home.join(".claude/settings.json");
    let target = home.join("settings-target");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, settings).unwrap();
    for directory in [false, true] {
        if directory {
            fs::create_dir(&target).unwrap();
        }
        let report = verification(home).unwrap();
        assert_eq!(report["status"], "removed");
        assert_eq!(report["remaining"], json!([]));
    }
}

#[cfg(unix)]
#[test]
fn an_external_config_directory_cannot_certify_removal() {
    let home = tempfile::tempdir().unwrap();
    let external = tempfile::tempdir().unwrap();
    let settings = external.path().join("settings.json");
    let original = claude_settings().to_string();
    fs::write(&settings, &original).unwrap();
    std::os::unix::fs::symlink(external.path(), home.path().join(".claude")).unwrap();
    let plan = json!({"home": home.path(), "harnesses": ["claude-code"], "active": []});
    let result = run(json!({"schema": SCHEMA, "op": "plan", "plan": plan})).unwrap();
    assert_eq!(result["clean"], false);
    assert_eq!(
        result["plans"][0]["reasons"],
        json!(["hook_scan_unavailable"])
    );
    let preflight = run(json!({"schema": SCHEMA, "op": "preflight", "plan": plan})).unwrap();
    assert_eq!(preflight["report"]["status"], "partial");
    assert_eq!(fs::read_to_string(settings).unwrap(), original);
}
