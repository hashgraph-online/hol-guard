use super::*;
use guard_command::browser_cli_driver::read_command;
use serde_json::json;

const HARNESS: &str = "claude-code";

fn read(home: &Path, session: &str, command: &str) -> BrowserProfileModeV1 {
    let call = read_command(command).expect("driver command");
    let folder = home.to_str();
    profile_mode(
        home,
        HARNESS,
        &json!({"session_id": session}),
        folder,
        folder,
        &call,
    )
}

fn run(home: &Path, session: &str, command: &str) {
    let call = read_command(command).expect("driver command");
    let payload = json!({"session_id": session});
    assert!(note_before(home, HARNESS, &payload, &call));
    note_started(home, HARNESS, &payload, &call);
}

#[test]
fn a_kept_profile_is_not_a_fresh_browser() {
    let home = tempfile::tempdir().expect("home");
    run(
        home.path(),
        "s1",
        "playwright-cli open --persistent https://example.com",
    );
    let mode = read(home.path(), "s1", "playwright-cli snapshot");
    assert_eq!(mode, BrowserProfileModeV1::Dedicated);
}

#[test]
fn a_takeover_is_never_forgotten_for_a_later_fresh_start() {
    let home = tempfile::tempdir().expect("home");
    run(home.path(), "s1", "playwright-cli attach --extension");
    run(home.path(), "s1", "playwright-cli open https://example.com");
    let mode = read(home.path(), "s1", "playwright-cli snapshot");
    assert_eq!(mode, BrowserProfileModeV1::Shared);
}

#[test]
fn a_held_start_leaves_the_browser_unknown() {
    let home = tempfile::tempdir().expect("home");
    let open = "playwright-cli open https://example.com";
    let call = read_command(open).expect("driver command");
    assert!(note_before(
        home.path(),
        HARNESS,
        &json!({"session_id": "s1"}),
        &call
    ));
    let mode = read(home.path(), "s1", "playwright-cli snapshot");
    assert_eq!(mode, BrowserProfileModeV1::Unknown);
}

#[test]
fn a_start_that_cannot_be_recorded_keeps_the_browser_unknown() {
    // Use the same SQLite connection setup as the asynchronous strip writer,
    // but hold its reservation exactly across the start. No browser executes.
    let home = tempfile::tempdir().expect("home");
    drop(writable(home.path()).expect("initialize session store"));
    let mut recorder = crate::browser_live::open(home.path()).expect("strip writer");
    let transaction = recorder
        .connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .expect("reserve store write");
    run(home.path(), "s1", "playwright-cli open https://example.com");
    transaction.rollback().expect("release store write");
    drop(recorder);

    assert_eq!(
        read(home.path(), "s1", "playwright-cli snapshot"),
        BrowserProfileModeV1::Unknown
    );
    run(home.path(), "s1", "playwright-cli open https://example.com");
    assert_eq!(
        read(home.path(), "s1", "playwright-cli snapshot"),
        BrowserProfileModeV1::Isolated
    );
}

#[test]
fn an_unknown_folder_counts_as_one_with_a_settings_file() {
    assert!(settings_file(CliDriver::PlaywrightCli, None, Some("/")));
    assert!(settings_file(CliDriver::AgentBrowser, Some("/"), None));
}

#[test]
fn an_unknown_browser_names_no_launch() {
    assert!(launch(BrowserProfileModeV1::Unknown).is_none());
    let own = launch(BrowserProfileModeV1::Shared).expect("launch");
    assert_eq!(own.args, ["--extension"]);
}

#[cfg(unix)]
#[test]
fn a_command_runs_in_the_folder_its_tool_names() {
    let folder = |input: Value| {
        command_folder(
            &json!({"tool_input": input}),
            Some("/work"),
            Some("/users/a"),
        )
    };
    assert_eq!(folder(json!({})).as_deref(), Some("/work"));
    assert_eq!(
        folder(json!({"workdir": "/other"})).as_deref(),
        Some("/other")
    );
    assert_eq!(
        folder(json!({"workdir": "app"})).as_deref(),
        Some("/work/app")
    );
    assert_eq!(
        folder(json!({"cwd": "~/app"})).as_deref(),
        Some("/users/a/app")
    );
    assert_eq!(folder(json!({"workdir": 3})), None);
    assert_eq!(folder(json!({"workdir": "/a", "cwd": "/b"})), None);
}
