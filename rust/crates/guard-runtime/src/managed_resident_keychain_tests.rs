use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use security_framework::item::{ItemClass, ItemSearchOptions, Limit, SearchResult};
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

/// `errSecInteractionNotAllowed`: the read needed a dialog it may not show.
const INTERACTION_NOT_ALLOWED: i32 = -25293;

/// A keychain outside the search list, holding an item this test binary may
/// read, as the resident may read the items it stored. The keychain is made by
/// `security`, as the login keychain is made outside the resident: a keychain
/// this process created itself does not honor the interaction switch.
fn fixture_keychain(path: &Path) {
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
}

/// Reads the fixture item and returns its value or the Keychain error code.
/// The read runs detached: one that waits on a dialog never returns, and the
/// test must fail on the deadline rather than hang with it.
fn read_fixture_item(path: &Path) -> Result<Vec<u8>, i32> {
    let keychain = SecKeychain::open(path).expect("open the fixture keychain");
    let (sender, receiver) = mpsc::channel();
    let started = Instant::now();
    thread::spawn(move || {
        let found = ItemSearchOptions::new()
            .class(ItemClass::generic_password())
            .keychains(&[keychain])
            .service(SERVICE)
            .account(ACCOUNT)
            .load_data(true)
            .limit(Limit::Max(1))
            .search();
        let answer = match found {
            Ok(items) => match items.into_iter().next() {
                Some(SearchResult::Data(value)) => Ok(value),
                other => panic!("unexpected search result: {other:?}"),
            },
            Err(error) => Err(error.code()),
        };
        let _ = sender.send(answer);
    });
    receiver.recv_timeout(ANSWER_WITHIN).unwrap_or_else(|_| {
        panic!(
            "a Keychain read was still waiting after {:?}; a resident holding \
             the approval-authority transition would hold it as long",
            started.elapsed()
        )
    })
}

#[test]
fn a_locked_keychain_fails_the_read_instead_of_waiting_on_a_dialog() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("resident-fixture.keychain-db");
    fixture_keychain(&path);

    assert!(disable_keychain_interaction_for_process());
    assert_eq!(SecKeychain::user_interaction_allowed().ok(), Some(false));

    // Unlocked, the item reads back: the fixture matches what the read asks for.
    assert_eq!(read_fixture_item(&path), Ok(b"fixture-value".to_vec()));

    security(&["lock-keychain".as_ref(), path.as_os_str()]);
    let locked = read_fixture_item(&path);
    security(&["delete-keychain".as_ref(), path.as_os_str()]);
    assert_eq!(locked, Err(INTERACTION_NOT_ALLOWED));
}
