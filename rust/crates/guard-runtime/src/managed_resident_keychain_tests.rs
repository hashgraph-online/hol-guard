use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use security_framework::item::{ItemClass, ItemSearchOptions, Limit};
use security_framework::os::macos::keychain::SecKeychain;

use super::disable_keychain_interaction_for_process;

const SERVICE: &str = "org.hol.guard.test.keychain-interaction";
const ACCOUNT: &str = "resident-fixture";

/// A read that waits on a dialog never answers inside this. A non-interactive
/// read of a locked keychain answers in milliseconds.
const ANSWER_WITHIN: Duration = Duration::from_secs(5);

fn security(arguments: &[&std::ffi::OsStr]) {
    let status = Command::new("/usr/bin/security")
        .args(arguments)
        .status()
        .expect("run /usr/bin/security");
    assert!(status.success(), "security {arguments:?}");
}

/// A locked keychain outside the search list, holding an item this test binary
/// may read, as the resident may read the items it stored. The keychain is made
/// by `security`, as the login keychain is made outside the resident: a
/// keychain this process created itself does not honor the interaction switch.
fn locked_fixture_keychain(path: &Path) -> SecKeychain {
    let unlock = format!("fixture-{}", std::process::id());
    let reader = std::env::current_exe().expect("test binary path");
    security(&[
        "create-keychain".as_ref(),
        "-p".as_ref(),
        unlock.as_ref(),
        path.as_os_str(),
    ]);
    security(&[
        "add-generic-password".as_ref(),
        "-s".as_ref(),
        SERVICE.as_ref(),
        "-a".as_ref(),
        ACCOUNT.as_ref(),
        "-w".as_ref(),
        "fixture-value".as_ref(),
        "-T".as_ref(),
        reader.as_os_str(),
        path.as_os_str(),
    ]);
    security(&["lock-keychain".as_ref(), path.as_os_str()]);
    SecKeychain::open(path).expect("open the fixture keychain")
}

#[test]
fn a_locked_keychain_fails_the_read_instead_of_waiting_on_a_dialog() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("resident-fixture.keychain-db");
    let keychain = locked_fixture_keychain(&path);

    disable_keychain_interaction_for_process().expect("turn Keychain interaction off");
    assert_eq!(SecKeychain::user_interaction_allowed().ok(), Some(false));

    let (sender, receiver) = mpsc::channel();
    let started = Instant::now();
    // Detached on purpose: a read that waits on a dialog never returns, and
    // the test must fail on the deadline rather than hang with it.
    thread::spawn(move || {
        let found = ItemSearchOptions::new()
            .class(ItemClass::generic_password())
            .keychains(&[keychain])
            .service(SERVICE)
            .account(ACCOUNT)
            .load_data(true)
            .limit(Limit::Max(1))
            .search();
        let _ = sender.send(found.map(|items| items.len()));
    });
    let answer = receiver.recv_timeout(ANSWER_WITHIN).unwrap_or_else(|_| {
        panic!(
            "a locked-keychain read was still waiting after {:?}; a resident \
             holding the approval-authority transition would hold it as long",
            started.elapsed()
        )
    });
    assert!(
        answer.is_err(),
        "a locked keychain must not yield its item: {answer:?}"
    );
    security(&["delete-keychain".as_ref(), path.as_os_str()]);
}
