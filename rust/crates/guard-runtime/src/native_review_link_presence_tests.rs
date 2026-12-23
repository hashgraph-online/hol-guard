use std::fs;
use std::path::Path;

use rusqlite::Connection;

use super::super::{has_handoff_code, SIGNED_LINK_UNAVAILABLE};
use super::{agent_link_token, agent_review_reason, presence_enrolled};

const URL: &str = "http://127.0.0.1:4781/requests/0123456789abcdef0123456789abcdef";
const KEY: &str = "synthetic-daemon-key-for-link-tests";
const REASON: &str = "HOL Guard paused this push.";
const NOW: i64 = 1_800_000_000_000_000;
const HARNESSES: [&str; 4] = ["codex", "claude-code", "cursor", "mcp"];

fn write_key(home: &Path) {
    let path = home.join("daemon-auth-token");
    fs::write(&path, KEY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The key is read only from a private Guard home.
        fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn enroll(home: &Path, revoked_at: Option<&str>) {
    let connection = Connection::open(home.join("guard.db")).unwrap();
    crate::guard_store_presence::ensure(&connection).unwrap();
    connection
        .execute(
            "insert into guard_presence_devices
               (device_id, public_key, label, enrolled_at, revoked_at)
             values ('device-1', 'key-1', 'Test device', '2026-12-14T00:00:00Z', ?1)",
            [revoked_at],
        )
        .unwrap();
}

fn signed(reason: &str) -> bool {
    reason.contains("guard-token") || has_handoff_code(reason)
}

#[test]
fn a_host_without_a_device_keeps_the_signed_link() {
    let home = tempfile::tempdir().unwrap();
    write_key(home.path());
    assert!(!presence_enrolled(home.path()));
    // A store without the device table, then one whose only device is revoked.
    drop(Connection::open(home.path().join("guard.db")).unwrap());
    assert!(!presence_enrolled(home.path()));
    enroll(home.path(), Some("2026-12-14T01:00:00Z"));
    assert!(!presence_enrolled(home.path()));
    assert_eq!(agent_link_token(home.path()).as_deref(), Some(KEY));
    let reason = agent_review_reason("claude-code", REASON, URL, home.path(), NOW).unwrap();
    assert!(signed(&reason), "{reason}");
}

#[test]
fn an_enrolled_device_keeps_every_session_out_of_agent_text() {
    let home = tempfile::tempdir().unwrap();
    write_key(home.path());
    enroll(home.path(), None);
    assert!(presence_enrolled(home.path()));
    assert_eq!(agent_link_token(home.path()), None);
    for harness in HARNESSES {
        let reason = agent_review_reason(harness, REASON, URL, home.path(), NOW).unwrap();
        assert!(reason.contains(URL), "{harness}: {reason}");
        assert!(!signed(&reason), "{harness}: {reason}");
        assert!(!reason.contains(KEY), "{harness}: {reason}");
        assert!(
            !reason.contains(SIGNED_LINK_UNAVAILABLE),
            "{harness}: {reason}"
        );
    }
}

#[test]
fn a_store_that_cannot_be_read_counts_as_enrolled() {
    let home = tempfile::tempdir().unwrap();
    write_key(home.path());
    fs::write(home.path().join("guard.db"), "not a database").unwrap();
    assert!(presence_enrolled(home.path()));
    assert_eq!(agent_link_token(home.path()), None);
}
