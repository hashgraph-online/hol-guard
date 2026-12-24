use std::path::Path;

use guard_contained_process::detached::spawn_detached;
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;

use super::*;

/// Runs `script` in a shell that leads a session of its own.
fn leader(script: &str) -> u32 {
    let env = [("PATH".into(), "/usr/bin:/bin".into())];
    spawn_detached(Path::new("/bin/sh"), &["-c".into(), script.into()], &env).unwrap()
}

/// A session leader that starts `sleepers` children, each in a group of its
/// own as the launcher does, names them and is then killed and reaped.
fn lost_session(sleepers: usize) -> (u32, Vec<Pid>) {
    let folder = tempfile::tempdir().unwrap();
    let named = folder.path().join("named");
    // `set -m` gives each background job its own process group.
    let id = leader(&format!(
        "set -m; for n in {}; do sleep 60 & echo $! >> '{path}'; done; \
         echo done >> '{path}'; exec sleep 60",
        "x ".repeat(sleepers),
        path = named.display(),
    ));
    let until = soon();
    let children = loop {
        let text = std::fs::read_to_string(&named).unwrap_or_default();
        if let Some(pids) = text.strip_suffix("done\n") {
            break pids
                .lines()
                .map(|line| Pid::from_raw(line.parse().unwrap()))
                .collect();
        }
        assert!(
            Instant::now() < until,
            "the leader never named its children"
        );
        std::thread::sleep(STOP_POLL);
    };
    end(id);
    (id, children)
}

fn end(id: u32) {
    let id = Pid::from_raw(id.try_into().unwrap());
    kill(id, Signal::SIGKILL).unwrap();
    assert!(gone(id));
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn session(id: u32, group: Option<u32>) -> LostSession {
    LostSession { id, group }
}

fn gone(pid: Pid) -> bool {
    let until = soon();
    while kill(pid, None).is_ok() && Instant::now() < until {
        std::thread::sleep(STOP_POLL);
    }
    kill(pid, None).is_err()
}

#[test]
fn an_unnamed_child_is_found_and_stopped() {
    let (id, children) = lost_session(1);
    assert!(kill(children[0], None).is_ok());
    assert_eq!(stop_lost(&[session(id, None)], soon()), [id]);
    assert!(gone(children[0]));
}

#[test]
fn a_launch_that_started_nothing_is_confirmed_at_once() {
    let (id, children) = lost_session(0);
    assert!(children.is_empty());
    assert_eq!(stop_lost(&[session(id, None)], Instant::now()), [id]);
}

#[test]
fn a_session_with_a_member_left_is_not_confirmed_by_the_signal_alone() {
    let (id, children) = lost_session(1);
    assert!(!stop_session(session(id, None)));
    assert!(gone(children[0]));
}

#[test]
fn only_the_named_group_of_a_session_is_stopped() {
    let (id, children) = lost_session(2);
    let named = u32::try_from(children[0].as_raw()).unwrap();
    assert_eq!(stop_lost(&[session(id, Some(named))], soon()), [id]);
    assert!(gone(children[0]));
    assert!(kill(children[1], None).is_ok());
    kill(children[1], Signal::SIGKILL).unwrap();
}

#[test]
fn a_reused_id_counts_as_ended_and_is_never_signalled() {
    let other = leader("exec sleep 60");
    assert_eq!(stop_lost(&[session(other, None)], Instant::now()), [other]);
    // A signal would have ended it well within this time.
    std::thread::sleep(Duration::from_millis(200));
    end(other);
}

#[test]
fn ids_that_would_reach_other_processes_are_refused() {
    let own = nix::unistd::getsid(None).unwrap().as_raw() as u32;
    for id in [0, 1, own, u32::MAX] {
        assert!(!stop_session(session(id, None)), "{id}");
    }
}
