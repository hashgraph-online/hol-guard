//! One automatic approval page at a time: when a page waits its turn, and
//! that everything uncertain opens it at once.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};

use super::{
    another_page_waits, open_in_turn, take_turn, ApprovalPage, Opened, RECORD_FILE, TURN_SECONDS,
};

const NOW: i64 = 1_800_000_000;

struct Home(PathBuf);

/// A request id of the shape the daemon issues.
fn id(number: usize) -> String {
    format!("{number:032x}")
}

fn link(number: usize) -> String {
    format!("http://127.0.0.1:4781/requests/{}", id(number))
}

impl Home {
    fn new() -> Self {
        let home = std::env::temp_dir().join(format!(
            "guard-codex-page-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
        std::fs::create_dir_all(&home).unwrap();
        let connection = rusqlite::Connection::open(home.join("guard.db")).unwrap();
        connection
            .execute_batch("create table approval_requests (request_id text, status text)")
            .unwrap();
        Self(home)
    }

    fn set(&self, number: usize, status: &str) {
        let id = id(number);
        let connection = rusqlite::Connection::open(self.0.join("guard.db")).unwrap();
        connection
            .execute("delete from approval_requests where request_id = ?1", [&id])
            .unwrap();
        connection
            .execute(
                "insert into approval_requests values (?1, ?2)",
                [id.as_str(), status],
            )
            .unwrap();
    }

    /// Files the request as waiting and reports whether a page opened for it.
    fn ask(&self, number: usize, now: i64) -> bool {
        self.set(number, "pending");
        ask(&self.0, &link(number), now, true).0
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ask(home: &Path, url: &str, now: i64, launched: bool) -> (bool, String) {
    let opened = Cell::new(false);
    let said = RefCell::new(String::new());
    let outcome = open_in_turn(
        home,
        url,
        &format!("{url}/signed"),
        now,
        |link| {
            assert!(link.ends_with("/signed"));
            opened.set(true);
            launched
        },
        |text| said.borrow_mut().push_str(text),
    );
    assert_eq!(outcome == Opened::Waiting, !opened.get());
    (opened.get(), said.into_inner())
}

#[test]
fn reviews_nobody_answers_share_one_page() {
    let home = Home::new();
    let opened = (0..30)
        .filter(|index| home.ask(*index, NOW + *index as i64))
        .count();
    assert_eq!(opened, 1);
}

#[test]
fn a_waiting_request_still_gives_the_person_its_signed_link() {
    let home = Home::new();
    assert!(home.ask(1, NOW));
    home.set(2, "pending");
    let (opened, said) = ask(&home.0, &link(2), NOW + 1, true);
    assert!(!opened);
    assert!(said.contains(&format!("{}/signed", link(2))), "{said}");
}

#[test]
fn an_answered_page_or_an_old_one_opens_a_new_page() {
    for status in ["resolved", "expired"] {
        let home = Home::new();
        assert!(home.ask(1, NOW));
        home.set(1, status);
        assert!(home.ask(2, NOW + 1), "{status}");
    }
    let home = Home::new();
    assert!(home.ask(1, NOW));
    assert!(!home.ask(2, NOW + TURN_SECONDS - 1));
    assert!(home.ask(3, NOW + TURN_SECONDS));
    // The new page is the one the next request waits on.
    assert!(!home.ask(4, NOW + TURN_SECONDS + 1));
}

#[test]
fn whatever_cannot_be_trusted_opens_a_page() {
    // A browser that did not start leaves nothing to reuse.
    let home = Home::new();
    home.set(1, "pending");
    assert!(ask(&home.0, &link(1), NOW, false).0);
    assert!(home.ask(2, NOW + 1));
    // The daemon moved: its old page cannot be answered any more.
    let moved = link(9).replace("4781", "4790");
    assert!(another_page_waits(&home.0, &link(9), NOW + 1));
    assert!(!another_page_waits(&home.0, &moved, NOW + 1));
    // The clock went back.
    assert!(!another_page_waits(&home.0, &link(9), NOW));
    // A record that is damaged, or that others can write to.
    let record = home.0.join(RECORD_FILE);
    std::fs::write(&record, b"{").unwrap();
    assert!(home.ask(3, NOW + 2));
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(home.ask(4, NOW + 3));
    // No store to ask about the request.
    std::fs::remove_file(&record).unwrap();
    assert!(home.ask(5, NOW + 4));
    std::fs::remove_file(home.0.join("guard.db")).unwrap();
    assert!(ask(&home.0, &link(6), NOW + 5, true).0);
}

/// The bridge itself: two reviews in a row, nobody answering the first.
#[test]
fn the_codex_bridge_opens_one_page_for_reviews_nobody_answers() {
    use std::os::unix::fs::PermissionsExt;

    let home = Home::new();
    std::fs::set_permissions(&home.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let token = home.0.join("daemon-auth-token");
    std::fs::write(&token, "page-token-fixture").unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut source = crate::managed_policy_load::ManagedPolicySource::native();
    source.machine_root = Some(home.0.join("machine-root"));
    std::fs::create_dir_all(source.machine_root.as_ref().unwrap()).unwrap();
    let opened = Cell::new(0);
    let wait_on = |number: usize| {
        super::open_pending_with_source(
            Some(&link(number)),
            &home.0.join("daemon.json"),
            |_| {
                opened.set(opened.get() + 1);
                true
            },
            &source,
        )
    };
    let state_path = home.0.join("daemon.json");
    let third = link(3);
    for number in 1..=3 {
        home.set(number, "pending");
        let waits = wait_on(number) == Opened::Waiting;
        assert_eq!(waits, number > 1);
    }
    assert_eq!(opened.get(), 1);
    // The third hook is still waiting: its page opens once the first request
    // is answered, and only once.
    let mut page = ApprovalPage::open_with(Some(&third), &state_path, |_, _| wait_on(3));
    page.open_when_free();
    assert_eq!(opened.get(), 1);
    home.set(1, "resolved");
    page.open_when_free();
    page.open_when_free();
    assert_eq!(opened.get(), 2);
    assert_eq!(wait_on(2), Opened::Waiting);
}

#[test]
fn hooks_that_see_an_answer_together_take_turns() {
    let home = Home::new();
    let turn = take_turn(&home.0).unwrap();
    assert!(turn.is_some());
    assert!(!home.ask(1, NOW));
    drop(turn);
    assert!(home.ask(1, NOW));
}

/// The hook has a deadline, so a store another process holds is not waited
/// for: the page opens.
#[test]
fn a_busy_store_does_not_hold_the_hook_up() {
    let home = Home::new();
    assert!(home.ask(1, NOW));
    let connection = rusqlite::Connection::open(home.0.join("guard.db")).unwrap();
    connection.execute_batch("begin exclusive").unwrap();
    let started = std::time::Instant::now();
    assert!(!another_page_waits(&home.0, &link(2), NOW + 1));
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
}
