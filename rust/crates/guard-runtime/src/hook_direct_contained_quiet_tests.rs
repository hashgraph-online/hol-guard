//! The snapshot a contained pytest call runs.

use super::super::request::REQUEST_FILE_NAME;
use super::super::{route_on, Host, SinkTarget};
use super::{platform, requests, scratch, shell_payload, workspace_denial};
use serde_json::Value;
use std::fs;

#[test]
fn the_native_sink_snapshot_runs_pytest_quietly() {
    let root = scratch("quiet");
    let temp = root.join("tmp");
    let workspace = root.join("work space").to_str().unwrap().to_owned();
    let missing = vec![root.join("gone").to_str().unwrap().to_owned()];
    let target = SinkTarget {
        command: &missing,
        harness: "claude-code",
        guard_home: "/g",
        home_dir: "/h",
        workspace: &workspace,
    };
    let held = route_on(
        &workspace_denial(),
        &shell_payload("pytest tests"),
        &target,
        Host {
            platform: platform("darwin"),
            native: |_, _, _, _| Some("/opt/guard/guard-runtime".to_owned()),
        },
        &temp,
    )
    .unwrap()
    .unwrap();
    let written = requests(&temp);
    assert_eq!(written.len(), 1);
    let bytes = fs::read(written[0].join(REQUEST_FILE_NAME)).unwrap();
    let snapshot: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        snapshot["payload"]["tool_input"]["command"],
        "pytest -q --no-header tests"
    );
    drop(held);
    fs::remove_dir_all(root).unwrap();
}
