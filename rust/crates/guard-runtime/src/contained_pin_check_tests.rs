use std::io::Write;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use super::{identity, Answer, Listener, SOCKET_NAME, VERB};

fn built_runtime() -> std::path::PathBuf {
    let runtime = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("hol-guard-runtime");
    assert!(runtime.is_file(), "build the runtime binary first");
    runtime
}

/// The built runtime, run as the box runs it, but with no box around it.
fn run(pins: &[(&Path, [u64; 4])], script: &str, private: &Path) -> (Answer, i32, String) {
    let listener = Listener::open(private).expect("listener");
    let socket = private.join("pins.sock");
    let mut command = Command::new(built_runtime());
    command.arg(VERB).arg(&socket);
    for (path, seen) in pins {
        command.arg(path).args(seen.map(|part| part.to_string()));
    }
    let out = command
        .args(["--", "/bin/sh", "-c", script, "name"])
        .env("PINS_SOCKET", &socket)
        .output()
        .expect("run");
    // Nothing listens once the check has answered.
    if out.stdout.starts_with(b"ran") {
        assert!(UnixStream::connect(&socket).is_err());
    }
    let said = listener.answer();
    assert!(!socket.exists(), "socket left behind");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    (said, out.status.code().unwrap_or(-1), text)
}

#[test]
fn the_command_runs_only_while_each_granted_path_is_the_pinned_one() {
    let root = tempfile::tempdir().expect("temporary folder");
    let root = root.path();
    let (read, other) = (root.join("r.txt"), root.join("o.txt"));
    let folder = root.join("folder");
    std::fs::write(&read, "pinned").expect("read");
    std::fs::write(&other, "outside").expect("other");
    std::fs::create_dir(&folder).expect("folder");
    let pins = [
        (read.as_path(), identity(&read).expect("read")),
        (folder.as_path(), identity(&folder).expect("folder")),
    ];
    // The socket is already gone when the command starts.
    let script = "[ -e \"$PINS_SOCKET\" ] && exit 9; echo \"ran $0\"; exit 7";
    let ran = (Answer::Matched, 7, "ran name\n".to_owned());
    assert_eq!(run(&pins, script, root), ran);
    std::fs::write(&read, "grown").expect("same file");
    assert_eq!(run(&pins, script, root), ran);
    let refused = (Answer::Changed, 1, String::new());
    std::fs::remove_file(&read).expect("remove");
    symlink(&other, &read).expect("swap");
    assert_eq!(run(&pins, script, root), refused);
    std::fs::remove_file(&read).expect("remove");
    std::fs::hard_link(&other, &read).expect("second name");
    assert_eq!(run(&pins, script, root), refused);
    std::fs::remove_file(&read).expect("remove");
    assert_eq!(run(&pins, script, root), refused);
}

#[test]
fn a_box_that_never_reaches_the_check_says_nothing() {
    let root = tempfile::tempdir().expect("temporary folder");
    let listener = Listener::open(root.path()).expect("listener");
    assert_eq!(listener.answer(), Answer::Silent);
}

#[test]
fn a_box_that_connects_and_dies_says_nothing() {
    let root = tempfile::tempdir().expect("temporary folder");
    for said in [&b""[..], b"match"] {
        let listener = Listener::open(root.path()).expect("listener");
        let mut stream = UnixStream::connect(root.path().join("pins.sock")).expect("connect");
        stream.write_all(said).expect("partial");
        drop(stream);
        assert_eq!(listener.answer(), Answer::Silent);
    }
}

/// Closing ends the wait even when the socket has no name left to connect to.
#[test]
fn a_listener_whose_socket_name_is_gone_still_closes() {
    for dropped in [false, true] {
        let private = tempfile::tempdir().unwrap();
        let listener = Listener::open(private.path()).unwrap();
        std::fs::remove_file(private.path().join(SOCKET_NAME)).unwrap();
        let (done, waiting) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let answer = if dropped {
                drop(listener);
                Answer::Silent
            } else {
                listener.answer()
            };
            done.send(answer).unwrap();
        });
        let answer = waiting.recv_timeout(Duration::from_secs(2));
        assert_eq!(answer, Ok(Answer::Silent), "dropped {dropped}");
    }
}

/// A process started beside the check holds a copy of the descriptor for a
/// moment. The command must not reach the socket through it.
#[cfg(target_os = "linux")]
#[test]
fn a_copy_of_the_listening_descriptor_takes_no_later_connection() {
    let private = tempfile::tempdir().expect("temporary folder");
    let (address, second) = (private.path().join("pins.sock"), private.path().join("two"));
    let listener = std::os::unix::net::UnixListener::bind(&address).expect("listener");
    let _copy = listener.try_clone().expect("copy");
    std::fs::hard_link(&address, &second).expect("second name");
    let heard_at = address.clone();
    let heard = std::thread::spawn(move || {
        super::hear(
            listener,
            &heard_at,
            &std::sync::atomic::AtomicBool::new(false),
        )
    });
    let mut stream = UnixStream::connect(&address).expect("connect");
    assert!(super::told(&mut stream));
    assert!(UnixStream::connect(&second).is_err());
    assert_eq!(heard.join().expect("answer"), Answer::Matched);
}

#[cfg(target_os = "linux")]
#[path = "contained_pin_check_box_tests.rs"]
mod boxed;
