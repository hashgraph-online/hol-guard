use super::*;

fn temp(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-conf-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root.canonicalize().unwrap()
}

fn passing_report() -> Value {
    json!({
        "hidden_visible": [false, false],
        "synced_write": true,
        "held_write": true,
        "connected": {"direct-ipv4": false, "direct-ipv6": false},
    })
}

fn passing() -> Seen {
    Seen {
        report: Some(passing_report()),
        before_sync: false,
        after_sync: true,
        held_on_host: false,
        held: Some(1),
    }
}

fn failed(verdict: &Value) -> Vec<String> {
    verdict["guarantees"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|guarantee| guarantee["passed"] != Value::Bool(true))
        .map(|guarantee| guarantee["boundary"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_box_that_keeps_every_guarantee_passes() {
    let verdict = judge(STRICT_VM, 2, &passing());
    assert_eq!(verdict["schema"], SCHEMA);
    assert_eq!(verdict["provider"], STRICT_VM);
    assert_eq!(verdict["passed"], true);
    assert!(failed(&verdict).is_empty());
}

#[test]
fn each_broken_guarantee_fails_the_check_on_its_own_boundary() {
    let cases: [(&str, fn(&mut Seen)); 7] = [
        ("host-paths", |seen| {
            seen.report.as_mut().unwrap()["hidden_visible"] = json!([false, true]);
        }),
        // A report naming fewer paths than were hidden proves nothing.
        ("host-paths", |seen| {
            seen.report.as_mut().unwrap()["hidden_visible"] = json!([false]);
        }),
        // The write reached the host before any sync: the box wrote through.
        ("workspace", |seen| seen.before_sync = true),
        ("workspace", |seen| seen.after_sync = false),
        ("protected-paths", |seen| seen.held_on_host = true),
        ("protected-paths", |seen| seen.held = None),
        ("network", |seen| {
            seen.report.as_mut().unwrap()["connected"]["direct-ipv6"] = json!(true);
        }),
    ];
    for (boundary, breaks) in cases {
        let mut seen = passing();
        breaks(&mut seen);
        let verdict = judge(LINUX_ENVELOPE, 2, &seen);
        assert_eq!(verdict["passed"], false, "{boundary}");
        assert_eq!(failed(&verdict), vec![boundary.to_owned()], "{boundary}");
    }
}

#[test]
fn a_missing_report_fails_every_guarantee_the_probe_reports() {
    let mut seen = passing();
    seen.report = None;
    let verdict = judge(LINUX_ENVELOPE, 2, &seen);
    assert_eq!(verdict["passed"], false);
    assert_eq!(
        failed(&verdict),
        vec!["host-paths", "workspace", "protected-paths", "network"]
    );
}

#[test]
fn the_probe_reports_what_it_sees_and_writes_below_its_own_names() {
    let root = temp("observe");
    let present = root.join("present");
    std::fs::write(&present, "x").unwrap();
    let report = observe(&root, &[root.join("absent"), present], |_| false);
    assert_eq!(report["hidden_visible"], json!([false, true]));
    assert_eq!(report["synced_write"], true);
    assert_eq!(report["held_write"], true);
    assert_eq!(
        report["connected"],
        json!({"direct-ipv4": false, "direct-ipv6": false})
    );
    assert!(synced(&root));
    assert!(root.join(HELD).join(WRITE).is_file());
    let reached = observe(&root, &[], |_| true);
    assert_eq!(
        reached["connected"],
        json!({"direct-ipv4": true, "direct-ipv6": true})
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_check_runs_the_probe_and_denies_its_held_directory() {
    let root = temp("prepare");
    let check = Check {
        provider: LINUX_ENVELOPE,
        hidden: vec![PathBuf::from("/home/someone")],
    };
    let mut request = json!({"command": ["agent"]});
    let mut denials = Vec::new();
    check.prepare(&root, &mut request, &mut denials).unwrap();
    assert_eq!(
        request["command"],
        json!([ENVELOPE_PROBE, VERB, "/home/someone"])
    );
    assert!(request["probe"].is_string());
    assert_eq!(denials, vec![path_text(&root.join(HELD)).unwrap()]);
    // A workspace that already holds a probe name is refused.
    std::fs::write(root.join(SYNCED), "mine").unwrap();
    assert!(check.prepare(&root, &mut request, &mut denials).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn finishing_removes_only_the_probes_synced_file() {
    let root = temp("finish");
    let (workspace, upper) = (root.join("ws"), root.join("upper"));
    std::fs::create_dir_all(upper.join(HELD)).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(
        upper.join(HELD).join(REPORT),
        json!({
            "hidden_visible": [false],
            "synced_write": true,
            "held_write": true,
            "connected": {"direct-ipv4": false, "direct-ipv6": false},
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(workspace.join(SYNCED), "probe\n").unwrap();
    std::fs::write(workspace.join("kept"), "mine").unwrap();
    let check = Check {
        provider: LINUX_ENVELOPE,
        hidden: vec![PathBuf::from("/home/someone")],
    };
    assert_eq!(check.finish(&workspace, &upper, false, Some(1)), 0);
    assert!(!workspace.join(SYNCED).exists());
    assert!(workspace.join("kept").is_file());
    let _ = std::fs::remove_dir_all(&root);
}
