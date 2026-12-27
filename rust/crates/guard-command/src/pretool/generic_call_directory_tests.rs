use super::{names_call_directory, remove_call_directory, HOST_FIELD, INPUT_KEYS};
use crate::pretool::generic::extract::EMBEDDED_ARGUMENT_KEYS;
use serde_json::{json, Value};

/// A call that sends its command in every container the folder may sit in.
fn call() -> Value {
    json!({
        "cwd": "/example/project",
        "tool_name": "bash",
        "tool_input": {"command": "git status", "timeout": 5},
        "toolInput": {"command": "git status"},
        "arguments": {"command": "git status"},
        "guard_execution_environment": {"cwd": "/example", "names": ["TMPDIR"]},
        "workspace_roots": ["/example/project"],
        "workspace_dirs": ["/example/project"],
    })
}

#[test]
fn a_call_without_a_folder_names_none() {
    assert!(!names_call_directory(&call()));
    assert!(!names_call_directory(&json!({
        "cwd": "/example", "tool_input": {"command": "x", "description": "a folder", "limit": 1}
    })));
    assert!(!names_call_directory(&json!({
        "cwd": "/example", "tool_input": "{\"command\": \"git status\"}"
    })));
    // A command sent as plain text is not encoded arguments.
    assert!(!names_call_directory(
        &json!({"cwd": "/example", "input": "git status"})
    ));
    assert!(!names_call_directory(&json!(["cwd"])));
}

#[test]
fn a_folder_counts_in_every_container_whatever_its_value() {
    let values = [
        json!("/example"),
        json!(""),
        Value::Null,
        json!(7),
        json!(["/example"]),
        json!({"path": "/example"}),
    ];
    for container in EMBEDDED_ARGUMENT_KEYS {
        for value in &values {
            let mut named = call();
            named[container] = json!({"command": "git status", HOST_FIELD: value});
            assert!(names_call_directory(&named), "{container}: {value}");
        }
    }
    assert!(INPUT_KEYS
        .iter()
        .all(|key| EMBEDDED_ARGUMENT_KEYS.contains(key)));
}

#[test]
fn every_spelling_of_the_field_counts() {
    for field in [
        "cwd",
        "Cwd",
        "workdir",
        "work_dir",
        "working_dir",
        "workingDir",
        "working_directory",
        "workingDirectory",
        "current-directory",
        "exec_dir",
        "directory",
        "dir_path",
        "dir",
        "folder",
    ] {
        let mut named = call();
        named["toolInput"][field] = json!("/example");
        assert!(names_call_directory(&named), "{field}");
        // Beside the containers the same names count, the hook's `cwd` aside.
        let mut beside = call();
        beside[field] = json!("/example");
        assert_eq!(names_call_directory(&beside), field != "cwd", "{field}");
    }
}

#[test]
fn a_folder_below_the_container_counts() {
    for input in [
        json!({"name": "bash", "arguments": {"cwd": "/example"}}),
        json!({"calls": [{"command": "git status"}, {"workdir": "/example"}]}),
        json!("{\"command\": \"git status\", \"cwd\": \"/example\"}"),
        json!({"args": "{\"params\": \"{\\\"cwd\\\": \\\"/example\\\"}\"}"}),
        json!(["{\"cwd\": \"/example\"}"]),
        // Text that starts like arguments and cannot be read proves nothing.
        json!("{\"command\": \"git status\""),
    ] {
        let mut named = call();
        named["arguments"] = input.clone();
        assert!(names_call_directory(&named), "{input}");
    }
}

#[test]
fn the_folder_is_removed_from_every_container_the_tool_is_judged_by() {
    let mut payload = call();
    for key in INPUT_KEYS {
        payload[key][HOST_FIELD] = json!("/example");
    }
    remove_call_directory(payload.as_object_mut().unwrap());
    assert_eq!(payload, call());
}
