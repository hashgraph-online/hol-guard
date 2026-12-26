use super::*;

#[test]
fn only_a_settings_file_that_turns_the_sandbox_on_counts() {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("settings.json");
    let on = |text: &str| {
        std::fs::write(&file, text).unwrap();
        sandbox_on(std::iter::once(file.clone()))
    };
    assert!(on(r#"{"sandbox": {"enabled": true}}"#));
    assert!(on("{not settings"));
    assert!(!on(r#"{"sandbox": {"enabled": false}}"#));
    assert!(!on(r#"{"permissions": {}}"#));
    assert!(!on(""));
    assert!(!sandbox_on(std::iter::once(
        folder.path().join("absent.json")
    )));
}

#[cfg(unix)]
#[test]
fn settings_that_cannot_be_looked_at_keep_the_review() {
    let folder = tempfile::tempdir().unwrap();
    let on = |file: std::path::PathBuf| sandbox_on(std::iter::once(file));
    // A link that leads to itself cannot be followed, whoever asks.
    let looped = folder.path().join("settings.json");
    std::os::unix::fs::symlink(&looped, &looped).unwrap();
    assert!(on(looped));
    assert!(on(folder.path().join("x".repeat(300))));
    // Below a plain file there is no settings file to miss.
    let plain = folder.path().join("plain");
    std::fs::write(&plain, "").unwrap();
    assert!(!on(plain.join("settings.json")));
}

#[test]
fn a_project_that_turns_claude_codes_sandbox_on_keeps_the_review() {
    let guard_home = tempfile::tempdir().unwrap();
    let gate =
        guard_command::contained_entry::Gate::new(["claude-code".to_owned()].into()).unwrap();
    guard_command::contained_entry::write(guard_home.path(), &gate).unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir(project.path().join(".claude")).unwrap();
    std::fs::write(
        project.path().join(".claude/settings.local.json"),
        r#"{"sandbox": {"enabled": true}}"#,
    )
    .unwrap();
    let mut data = serde_json::json!({"tool_name": "Bash", "cwd": project.path()}).to_string();

    mark_sandboxed(&mut data, Some(guard_home.path()), "claude-code");

    let value: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(
        value[guard_command::contained_entry::UNREACHABLE_FIELD],
        Value::Bool(true)
    );
}
