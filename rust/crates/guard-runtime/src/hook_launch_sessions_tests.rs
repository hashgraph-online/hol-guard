use std::path::Path;
use std::time::{Duration, Instant};

use guard_contained_process::detached::spawn_detached;
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;

use super::*;

const POLL: Duration = Duration::from_millis(10);

/// Runs a Perl `script` as the leader of a session of its own.
fn leader(script: &str) -> u32 {
    let env = [("PATH".into(), "/usr/bin:/bin".into())];
    spawn_detached(
        Path::new("/usr/bin/perl"),
        &["-e".into(), script.into()],
        &env,
    )
    .unwrap()
}

/// A session leader that starts `sleepers` children, each in a group of its
/// own as the launcher does, names them and is then killed and reaped.
fn lost_session(sleepers: usize) -> (u32, Vec<Pid>) {
    let folder = tempfile::tempdir().unwrap();
    let named = folder.path().join("named");
    let id = leader(&format!(
        "open(my $out, '>', '{}'); \
         for (1..{sleepers}) {{ my $pid = fork(); \
           if (!$pid) {{ setpgrp(0, 0); exec('sleep', '60'); }} \
           setpgrp($pid, $pid); print $out \"$pid\\n\"; }} \
         print $out \"done\\n\"; close($out); sleep 60;",
        named.display(),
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
        std::thread::sleep(POLL);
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

fn stop_sessions(sessions: &[LostSession]) -> Vec<u32> {
    crate::hook_launch_groups::stop_lost(&[], sessions).1
}

fn session(id: u32, group: Option<u32>) -> LostSession {
    LostSession { id, group }
}

fn gone(pid: Pid) -> bool {
    let until = soon();
    while kill(pid, None).is_ok() && Instant::now() < until {
        std::thread::sleep(POLL);
    }
    kill(pid, None).is_err()
}

#[test]
fn an_unnamed_child_is_found_and_stopped() {
    let (id, children) = lost_session(1);
    assert!(kill(children[0], None).is_ok());
    assert_eq!(stop_sessions(&[session(id, None)]), [id]);
    assert!(gone(children[0]));
}

#[test]
fn a_launch_that_started_nothing_is_confirmed_at_once() {
    let (id, children) = lost_session(0);
    assert!(children.is_empty());
    assert_eq!(stop_sessions(&[session(id, None)]), [id]);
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
    assert_eq!(stop_sessions(&[session(id, Some(named))]), [id]);
    assert!(gone(children[0]));
    assert!(kill(children[1], None).is_ok());
    kill(children[1], Signal::SIGKILL).unwrap();
}

#[test]
fn a_reused_id_counts_as_ended_and_is_never_signalled() {
    let other = leader("sleep 60");
    assert_eq!(stop_sessions(&[session(other, None)]), [other]);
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

#[test]
fn a_group_without_its_leader_leaves_time_to_settle_its_session() {
    let folder = tempfile::tempdir().unwrap();
    let named = folder.path().join("named");
    // The named child ends and leaves a descendant in its group.
    let id = leader(&format!(
        "my $pid = fork(); \
         if (!$pid) {{ setpgrp(0, 0); my $left = fork(); \
           if (!$left) {{ exec('sleep', '60'); }} \
           open(my $out, '>', '{}'); print $out \"$$ $left\\n\"; close($out); exit 0; }} \
         waitpid($pid, 0); sleep 60;",
        named.display(),
    ));
    let until = soon();
    let (group, left) = loop {
        let text = std::fs::read_to_string(&named).unwrap_or_default();
        if let Some((group, left)) = text
            .strip_suffix('\n')
            .and_then(|text| text.split_once(' '))
        {
            break (group.parse::<u32>().unwrap(), left.parse().unwrap());
        }
        assert!(Instant::now() < until, "the child never named what it left");
        std::thread::sleep(POLL);
    };
    assert!(gone(Pid::from_raw(group.try_into().unwrap())));
    end(id);
    let lost = serde_json::from_value(
        serde_json::json!({ "pid": group, "marker": "the leader that ended" }),
    )
    .unwrap();
    let (_, ended) = crate::hook_launch_groups::stop_lost(&[lost], &[session(id, Some(group))]);
    assert_eq!(ended, [id]);
    assert!(gone(Pid::from_raw(left)));
}

#[test]
fn a_process_that_vanished_during_the_last_look_proves_nothing() {
    let look = |vanished: &[i32]| Look {
        members: Vec::new(),
        vanished: vanished.iter().copied().map(Pid::from_raw).collect(),
    };
    assert!(look(&[]).proves_empty_after(&look(&[])));
    assert!(look(&[]).proves_empty_after(&look(&[70])));
    // Ended before the last look and still listed.
    assert!(look(&[70]).proves_empty_after(&look(&[70])));
    // A member that started 71 and ended, which then did the same.
    assert!(!look(&[71]).proves_empty_after(&look(&[70])));
}

#[test]
fn a_process_outside_the_session_is_not_signalled() {
    let other = leader("sleep 60");
    let pid = Pid::from_raw(other.try_into().unwrap());
    let of = Membership {
        session: Pid::from_raw(i32::MAX),
        group: None,
    };
    stop_member(pid, of);
    std::thread::sleep(Duration::from_millis(200));
    end(other);
}
