use super::*;
use crate::browser_driver_connect::DRIVERS;
use crate::claude_session_start_live::tests::{live_home, serve, Reply, CURRENT_HEALTH};

#[test]
fn a_service_found_only_through_its_state_file_signs_the_connect_page() {
    let (home, listener, state) = live_home("browser-connect-state", |_| {});
    let port = listener.local_addr().unwrap().port();
    let server = serve(
        listener,
        state,
        vec![Reply::Challenge, Reply::Health(200, CURRENT_HEALTH, None)],
    );
    let url = connect_link(&home.home, &DRIVERS[0], "codex");
    server.join().unwrap();
    let url = url.expect("a verified service in the state file makes a link");
    let page =
        format!("http://127.0.0.1:{port}/extensions/browser/connect/browser.playwright-mcp/codex");
    assert!(url.starts_with(&format!("{page}#guard-token=")), "{url}");
    assert_eq!(locator_connect_link(&home.home, &DRIVERS[0], "codex"), None);
}

#[test]
fn an_unreadable_key_is_named_instead_of_a_missing_service() {
    let home = tempfile::tempdir().unwrap();
    let gap =
        link_for_service(home.path(), "http://127.0.0.1:4781", &DRIVERS[0], "codex").unwrap_err();
    assert_eq!(gap, LinkGap::NoSigningKey);
    assert_eq!(gap.code(), "guard_service_key_unreadable");
    assert!(gap.message(home.path()).contains("hol-guard daemon repair"));
}

#[test]
fn a_state_file_with_an_unreadable_key_names_the_key() {
    let (home, _listener, _state) = live_home("browser-connect-open-key", |_| {});
    let key = home.home.join("daemon-auth-token");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let gap = connect_link(&home.home, &DRIVERS[0], "codex").unwrap_err();
    assert_eq!(gap, LinkGap::NoSigningKey);
}

#[test]
fn a_recorded_service_that_fails_its_proof_is_not_trusted() {
    let (home, listener, state) = live_home("browser-connect-unproven", |_| {});
    let server = serve(listener, state, vec![Reply::Refuse(403)]);
    let gap = connect_link(&home.home, &DRIVERS[0], "codex").unwrap_err();
    server.join().unwrap();
    assert_eq!(gap, LinkGap::Unverified);
    assert_eq!(gap.code(), "guard_service_unverified");
    assert!(gap.message(&home.home).contains("hol-guard daemon ensure"));
}

#[test]
fn a_home_with_no_service_says_how_to_start_one() {
    let home = tempfile::tempdir().unwrap();
    let gap = connect_link(home.path(), &DRIVERS[0], "codex").unwrap_err();
    assert_eq!(gap, LinkGap::NoService);
    let message = gap.message(home.path());
    assert!(message.contains("hol-guard daemon ensure"), "{message}");
    assert!(message.contains("--guard-home"), "{message}");
    assert_eq!(
        locator_connect_link(home.path(), &DRIVERS[0], "codex"),
        None
    );
}

#[test]
fn recovery_commands_name_the_selected_guard_home() {
    let home = Path::new("/tmp/guard home's");
    for gap in [LinkGap::NoService, LinkGap::Unverified] {
        let message = gap.message(home);
        assert!(
            message.contains("hol-guard daemon ensure --guard-home '/tmp/guard home'\"'\"'s'"),
            "{message}"
        );
    }
    let message = LinkGap::NoSigningKey.message(home);
    assert!(
        message.contains("hol-guard daemon repair --guard-home '/tmp/guard home'\"'\"'s'"),
        "{message}"
    );
}

#[test]
fn a_windows_home_with_shell_metacharacters_stays_one_word() {
    assert_eq!(
        windows_recovery(r"C:\Guard&Data (x86)", "ensure"),
        r#"`hol-guard daemon ensure --guard-home "C:\Guard&Data (x86)"`"#
    );
    // cmd.exe keeps `$` literal; PowerShell gets a single-quoted form.
    assert_eq!(
        windows_recovery(r"C:\Guard$Data's", "repair"),
        "`hol-guard daemon repair --guard-home \"C:\\Guard$Data's\"` in Command Prompt \
         (`hol-guard daemon repair --guard-home 'C:\\Guard$Data''s'` in PowerShell)"
    );
}
