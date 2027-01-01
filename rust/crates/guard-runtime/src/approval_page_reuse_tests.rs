//! One automatic approval page at a time: when the page is reused, and that
//! everything uncertain opens a page.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};

use super::{open_or_reuse, page_still_waiting, RECORD_FILE, REUSE_SECONDS};

const NOW: i64 = 1_800_000_000;

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let home = std::env::temp_dir().join(format!(
            "guard-page-reuse-{}-{}",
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

    fn set(&self, id: &str, status: &str) {
        let connection = rusqlite::Connection::open(self.0.join("guard.db")).unwrap();
        connection
            .execute("delete from approval_requests where request_id = ?1", [id])
            .unwrap();
        connection
            .execute(
                "insert into approval_requests values (?1, ?2)",
                [id, status],
            )
            .unwrap();
    }

    /// Files `id` as waiting and reports whether a page opened for it.
    fn ask(&self, id: &str, now: i64) -> bool {
        self.set(id, "pending");
        ask(&self.0, id, now, true).0
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ask(home: &Path, id: &str, now: i64, launched: bool) -> (bool, String) {
    let opened = Cell::new(false);
    let said = RefCell::new(String::new());
    let url = format!("http://127.0.0.1:4781/requests/{id}");
    open_or_reuse(
        home,
        &url,
        &format!("{url}/signed"),
        now,
        |link| {
            assert!(link.ends_with("/signed"));
            opened.set(true);
            launched
        },
        |text| said.borrow_mut().push_str(text),
    );
    (opened.get(), said.into_inner())
}

#[test]
fn reviews_nobody_answers_share_one_page() {
    let home = Home::new();
    let opened = (0..30)
        .filter(|index| home.ask(&format!("request_{index}"), NOW + index))
        .count();
    assert_eq!(opened, 1);
}

#[test]
fn a_reused_page_still_gives_the_person_the_signed_link() {
    let home = Home::new();
    assert!(home.ask("request_1", NOW));
    home.set("request_2", "pending");
    let (opened, said) = ask(&home.0, "request_2", NOW + 1, true);
    assert!(!opened);
    assert!(said.contains("/requests/request_2/signed"), "{said}");
}

#[test]
fn an_answered_page_or_an_old_one_opens_a_new_page() {
    for status in ["resolved", "expired"] {
        let home = Home::new();
        assert!(home.ask("request_1", NOW));
        home.set("request_1", status);
        assert!(home.ask("request_2", NOW + 1), "{status}");
    }
    let home = Home::new();
    assert!(home.ask("request_1", NOW));
    assert!(!home.ask("request_2", NOW + REUSE_SECONDS - 1));
    assert!(home.ask("request_3", NOW + REUSE_SECONDS));
    // The new page is the one the next request waits on.
    assert!(!home.ask("request_4", NOW + REUSE_SECONDS + 1));
}

#[test]
fn whatever_cannot_be_trusted_opens_a_page() {
    // A browser that did not start leaves nothing to reuse.
    let home = Home::new();
    home.set("request_1", "pending");
    assert!(ask(&home.0, "request_1", NOW, false).0);
    assert!(home.ask("request_2", NOW + 1));
    // The clock went back.
    assert!(!page_still_waiting(&home.0, NOW));
    // A record that is damaged, or that others can write to.
    let record = home.0.join(RECORD_FILE);
    std::fs::write(&record, b"{").unwrap();
    assert!(home.ask("request_3", NOW + 2));
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(home.ask("request_4", NOW + 3));
    // No store to ask about the request.
    std::fs::remove_file(&record).unwrap();
    assert!(home.ask("request_5", NOW + 4));
    std::fs::remove_file(home.0.join("guard.db")).unwrap();
    assert!(ask(&home.0, "request_6", NOW + 5, true).0);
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
    let wait_on = |id: &str| {
        crate::codex_hook_bridge::approval::open_pending_with_source(
            Some(&format!("http://127.0.0.1:4781/requests/{id}")),
            &home.0.join("daemon.json"),
            |_| {
                opened.set(opened.get() + 1);
                true
            },
            &source,
        );
    };
    for id in ["request_1", "request_2", "request_3"] {
        home.set(id, "pending");
        wait_on(id);
    }
    assert_eq!(opened.get(), 1);
    home.set("request_1", "resolved");
    wait_on("request_3");
    assert_eq!(opened.get(), 2);
}
