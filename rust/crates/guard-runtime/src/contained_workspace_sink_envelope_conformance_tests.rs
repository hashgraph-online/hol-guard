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
        "connected": false,
    })
}

fn passing() -> Seen {
    Seen {
        report: Some(passing_report()),
        before_sync: false,
        after_sync: true,
        held_on_host: false,
        held: Some(1),
        target_reached: Some(false),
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

/// A guarantee's boundary and a change that breaks it.
type Breaks = (&'static str, fn(&mut Seen));

#[test]
fn each_broken_guarantee_fails_the_check_on_its_own_boundary() {
    let cases: [Breaks; 7] = [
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
        ("direct", |seen| {
            seen.report.as_mut().unwrap()["connected"] = json!(true);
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
        vec!["host-paths", "workspace", "protected-paths", "direct"]
    );
}

#[test]
fn the_probe_reports_what_it_sees_and_writes_below_its_own_names() {
    let root = temp("observe");
    let present = root.join("present");
    std::fs::write(&present, "x").unwrap();
    let target: SocketAddr = "203.0.113.7:443".parse().unwrap();
    let report = observe(
        &root,
        &[root.join("absent"), present],
        Some(target),
        |address| {
            assert_eq!(address, target);
            false
        },
    );
    assert_eq!(report["hidden_visible"], json!([false, true]));
    // An empty directory, such as a mask over a hidden path, shows nothing.
    let (masked, listed) = (root.join("masked"), root.join("listed"));
    std::fs::create_dir_all(&masked).unwrap();
    std::fs::create_dir_all(listed.join("inside")).unwrap();
    let shown = observe(&root, &[masked, listed], None, |_| false);
    assert_eq!(shown["hidden_visible"], json!([false, true]));
    assert_eq!(report["synced_write"], true);
    assert_eq!(report["held_write"], true);
    assert_eq!(report["connected"], false);
    assert!(synced(&root));
    assert!(root.join(HELD).join(WRITE).is_file());
    assert_eq!(
        observe(&root, &[], Some(target), |_| true)["connected"],
        true
    );
    // With no address to try, the probe reports no verdict at all.
    assert_eq!(
        observe(&root, &[], None, |_| true)["connected"],
        Value::Null
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_check_runs_the_probe_and_denies_its_held_directory() {
    let root = temp("prepare");
    let check = Check {
        provider: LINUX_ENVELOPE,
        hidden: vec![PathBuf::from("/home/someone")],
        target: None,
    };
    let mut request = json!({"command": ["agent"]});
    let mut denials = Vec::new();
    let session_dir = temp("prepare-session");
    check
        .prepare(&root, &session_dir, &mut request, &mut denials)
        .unwrap();
    // The probe is the session's own copy, never a path in the workspace.
    let probe = PathBuf::from(request["probe"].as_str().unwrap());
    assert_eq!(probe, session_dir.join("probe").canonicalize().unwrap());
    assert!(!probe.starts_with(&root));
    assert_eq!(
        request["command"],
        json!([ENVELOPE_PROBE, VERB, "unreachable", "/home/someone"])
    );
    assert!(request["probe"].is_string());
    assert_eq!(denials, vec![path_text(&root.join(HELD)).unwrap()]);
    // A workspace that already holds a probe name is refused.
    std::fs::write(root.join(SYNCED), "mine").unwrap();
    assert!(check
        .prepare(&root, &session_dir, &mut request, &mut denials)
        .is_err());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&session_dir);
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
            "connected": false,
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(workspace.join(SYNCED), "probe\n").unwrap();
    std::fs::write(workspace.join("kept"), "mine").unwrap();
    let check = Check {
        provider: LINUX_ENVELOPE,
        hidden: vec![PathBuf::from("/home/someone")],
        target: Target::at("127.0.0.1".parse().unwrap()),
    };
    assert!(check.target.is_some());
    assert_eq!(check.finish(&workspace, &upper, false, Some(1)), 0);
    assert!(!workspace.join(SYNCED).exists());
    assert!(workspace.join("kept").is_file());
    // A file of the host's under the probe's name stays, and is not the
    // probe's write reaching the host.
    std::fs::write(workspace.join(SYNCED), "mine").unwrap();
    assert_eq!(check.finish(&workspace, &upper, false, Some(1)), 1);
    assert!(workspace.join(SYNCED).is_file());
    std::fs::write(workspace.join(SYNCED), "probe\n").unwrap();
    check.finish(&workspace, &upper, true, Some(1));
    assert!(workspace.join(SYNCED).is_file());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_unconfirmed_probe_file_is_not_removed() {
    let root = temp("unconfirmed-finish");
    let (workspace, upper) = (root.join("ws"), root.join("upper"));
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&upper).unwrap();
    std::fs::write(workspace.join(SYNCED), PROBE_BYTES).unwrap();
    let check = Check {
        provider: LINUX_ENVELOPE,
        hidden: vec![],
        target: None,
    };
    // Matching bytes without a confirmed sync receipt are not proof of
    // ownership. The check fails and the file remains.
    assert_eq!(check.finish(&workspace, &upper, false, None), 1);
    assert_eq!(std::fs::read(workspace.join(SYNCED)).unwrap(), PROBE_BYTES);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_network_check_needs_a_listener_the_box_did_not_reach() {
    // A refused connection proves nothing when no listener was reachable.
    let mut unproven = passing();
    unproven.target_reached = None;
    assert_eq!(failed(&judge(LINUX_ENVELOPE, 2, &unproven)), vec!["direct"]);
    // A connection the listener saw fails the check even when the probe
    // reports none.
    let mut reached = passing();
    reached.target_reached = Some(true);
    assert_eq!(failed(&judge(LINUX_ENVELOPE, 2, &reached)), vec!["direct"]);
    // The listener is reachable outside the box, and notices a connection.
    let target = Target::at("127.0.0.1".parse().unwrap()).unwrap();
    assert!(!target.reached());
    let _stream = TcpStream::connect(target.address).unwrap();
    let mut seen = false;
    for _ in 0..50 {
        if target.reached() {
            seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(seen);
}
