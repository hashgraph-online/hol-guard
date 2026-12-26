//! The kept connection of [`SessionHold`]: it must never answer for a store that has changed.

use std::path::Path;

use rusqlite::Connection;

use super::super::control::{self, Cause, Change};
use super::super::{now_unix, prepare};
use super::SessionHold;
use crate::local_store_read::STORE_FILE_NAME;

const PAUSE: Change<'static> = Change::Pause {
    cause: Cause::User,
    site: None,
};

fn store(path: &Path) -> Connection {
    let store = Connection::open(path).expect("store");
    prepare(&store).expect("tables");
    store
}

fn tell(store: &Connection, change: Change<'_>) {
    control::apply(store, "s", "codex", change, now_unix()).expect("change");
}

#[test]
fn a_stop_or_a_pause_holds_from_the_next_command_on() {
    let home = tempfile::tempdir().expect("home");
    let hold = SessionHold::of(home.path().to_path_buf(), Some("s".to_owned()));
    assert_eq!(hold.line(), None, "no store yet");
    let store = store(&home.path().join(STORE_FILE_NAME));
    assert_eq!(hold.line(), None);
    tell(&store, PAUSE);
    assert_eq!(hold.line(), Some(control::PAUSED_LINE));
    tell(&store, Change::Continue);
    assert_eq!(hold.line(), None);
    tell(&store, Change::Stop);
    assert_eq!(hold.line(), Some(control::STOPPED_LINE));
}

#[cfg(unix)]
#[test]
fn the_connection_is_kept_from_one_command_to_the_next() {
    let home = tempfile::tempdir().expect("home");
    let hold = SessionHold::of(home.path().to_path_buf(), Some("s".to_owned()));
    let _store = store(&home.path().join(STORE_FILE_NAME));
    assert_eq!(hold.line(), None);
    assert!(hold.kept.lock().expect("kept").is_some());
}

#[cfg(unix)]
#[test]
fn a_store_that_is_replaced_or_removed_is_not_read_from_the_old_file() {
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join(STORE_FILE_NAME);
    let hold = SessionHold::of(home.path().to_path_buf(), Some("s".to_owned()));
    drop(store(&path));
    assert_eq!(hold.line(), None);

    let newer = home.path().join("newer.db");
    tell(&store(&newer), PAUSE);
    std::fs::rename(&newer, &path).expect("replaced");
    assert_eq!(hold.line(), Some(control::PAUSED_LINE));

    std::fs::remove_file(&path).expect("removed");
    assert_eq!(hold.line(), None);

    std::fs::write(
        &path,
        b"this is not a store, and it is long enough to be read",
    )
    .expect("bad");
    assert_eq!(hold.line(), Some(control::UNREADABLE_LINE));
}
