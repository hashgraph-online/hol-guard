use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::{json, Value};

use super::{host, keep_dashboard_for_worker};

#[test]
fn a_detached_worker_gets_a_dashboard_that_outlives_a_frozen_caller() {
    let home = tempfile::tempdir().unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let unpacked = tempfile::tempdir().unwrap();
    fs::create_dir(unpacked.path().join("assets")).unwrap();
    fs::write(unpacked.path().join("index.html"), "<head></head>").unwrap();
    fs::write(unpacked.path().join("assets/guard-dashboard.js"), "page").unwrap();
    let request = json!({"launch": {"dashboard_dir": unpacked.path(), "port": 0}});
    let worker = |frozen_runtime: bool| {
        let caller = host::Caller {
            guard_home: home.path().to_path_buf(),
            implicit_home: String::new(),
            own_pid: i64::from(std::process::id()),
            parent_pid: 0,
            frozen_runtime,
            frozen_parent_trusted: false,
            executable_name: None,
        };
        let mut worker = request.as_object().unwrap().clone();
        keep_dashboard_for_worker(&caller, &mut worker);
        Value::Object(worker)
    };

    // An installed package keeps its files, so nothing is copied for it.
    assert_eq!(worker(false), request);
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);

    let kept = worker(true);
    let dir = Path::new(kept["launch"]["dashboard_dir"].as_str().unwrap());
    assert!(dir.starts_with(home.path()));
    assert_eq!(kept["launch"]["port"], 0);

    // A start is never refused over the dashboard: the launch stays as it was.
    fs::remove_dir_all(unpacked.path()).unwrap();
    assert_eq!(worker(true), request);
    assert!(dir.join("index.html").is_file());
}
