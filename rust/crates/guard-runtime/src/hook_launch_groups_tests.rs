use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

use super::*;

fn soon() -> Instant {
    Instant::now() + STOP_WINDOW
}

fn sleeper() -> Child {
    Command::new("/bin/sh")
        // One process, so the test that reaps its child leaves none behind.
        .args(["-c", "exec sleep 60"])
        .stdin(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap()
}

fn marker(pid: u32) -> String {
    crate::resident_process_identity::process_start_marker(pid).unwrap()
}

fn lost(pid: u32, marker: Option<String>) -> LostGroup {
    LostGroup { pid, marker }
}

fn end(mut child: Child) {
    let group = nix::unistd::Pid::from_raw(-(child.id() as i32));
    let _ = nix::sys::signal::kill(group, nix::sys::signal::Signal::SIGKILL);
    child.wait().unwrap();
}

#[test]
fn a_lost_launchers_group_is_stopped_and_confirmed_gone() {
    let mut child = sleeper();
    let pid = child.id();
    let group = lost(pid, Some(marker(pid)));
    // The real leader is reaped by init once its launcher is dead.
    let reaper = std::thread::spawn(move || child.wait().unwrap());
    assert_eq!(stop_lost(&[group], soon()), [pid]);
    assert!(!reaper.join().unwrap().success());
}

#[test]
fn a_reused_id_counts_as_ended_and_is_never_signalled() {
    let mut child = sleeper();
    let pid = child.id();
    assert_eq!(
        stop_lost(&[lost(pid, Some("earlier".into()))], soon()),
        [pid]
    );
    assert!(child.try_wait().unwrap().is_none());
    end(child);
}

#[test]
fn a_running_leader_without_a_start_marker_is_left_alone() {
    let mut child = sleeper();
    assert!(stop_lost(&[lost(child.id(), None)], soon()).is_empty());
    assert!(child.try_wait().unwrap().is_none());
    end(child);
}

#[test]
fn ids_that_would_reach_other_processes_are_refused() {
    let own = nix::unistd::getpgrp().as_raw() as u32;
    for pid in [0, 1, own, u32::MAX] {
        assert!(!stop_group(&lost(pid, None)), "{pid}");
    }
}

#[test]
fn a_group_whose_leader_cannot_be_named_is_left_alone() {
    // The leader ends at once and is reaped, while a member keeps its group.
    let mut leader = Command::new("/bin/sh")
        .args(["-c", "sleep 60 & exit 0"])
        .stdin(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let pid = leader.id();
    leader.wait().unwrap();
    let members = nix::unistd::Pid::from_raw(-(pid as i32));
    let stopped = stop_lost(&[lost(pid, Some("began".into()))], soon());
    let left = nix::sys::signal::kill(members, nix::sys::signal::Signal::SIGKILL);
    assert!(stopped.is_empty());
    assert_eq!(left, Ok(()));
}
