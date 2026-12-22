use std::io::Write;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;

use super::{identity, Answer, Listener, VERB};

/// The built runtime, run as the box runs it, but with no box around it.
fn run(pins: &[(&Path, [u64; 4])], script: &str, private: &Path) -> (Answer, i32, String) {
    let runtime = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("hol-guard-runtime");
    assert!(runtime.is_file(), "build the runtime binary first");
    let listener = Listener::open(private).expect("listener");
    let socket = private.join("pins.sock");
    let mut command = Command::new(runtime);
    command.arg(VERB).arg(&socket);
    for (path, seen) in pins {
        command.arg(path).args(seen.map(|part| part.to_string()));
    }
    let out = command
        .args(["--", "/bin/sh", "-c", script, "name"])
        .env("PINS_SOCKET", &socket)
        .output()
        .expect("run");
    // Whatever connects after the check is not listened to.
    if let Ok(mut late) = UnixStream::connect(&socket) {
        late.write_all(b"changed").expect("late answer");
    }
    let said = listener.answer();
    std::fs::remove_file(&socket).expect("remove socket");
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
    let script = "echo \"ran $0\"; exit 7";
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
