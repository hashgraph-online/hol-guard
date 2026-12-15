use super::*;
use std::fs::OpenOptions;
use std::process::Stdio;
use std::time::Duration;

fn resources() -> ResourceLimits {
    ResourceLimits {
        cpu_seconds: 30,
        memory_bytes: 4 * 1024 * 1024 * 1024,
        file_bytes: 256 * 1024 * 1024,
        open_files: 256,
        processes: libc::RLIM_INFINITY,
    }
}

#[test]
fn startup_gate_requires_an_explicit_release() {
    use std::io::Write as _;
    for (payload, expected) in [(None, false), (Some(0), false), (Some(1), true)] {
        let (read, write) = crate::unix::process_io::pipe().unwrap();
        let mut write = std::fs::File::from(write);
        if let Some(byte) = payload {
            write.write_all(&[byte]).unwrap();
        }
        drop(write);
        assert_eq!(unsafe { await_release(read.as_raw_fd()) }, expected);
    }
}

#[test]
fn terminal_outcomes_do_not_infer_a_target_result_from_missing_frames() {
    let target = RestrictedOutcome::Target(ExitStatus::from_raw(126 << 8));
    assert_eq!(RestrictedOutcome::decode(&target.frame()).unwrap(), target);
    let deadline = RestrictedOutcome::Deadline;
    assert_eq!(
        RestrictedOutcome::decode(&deadline.frame()).unwrap(),
        deadline
    );
    let cancelled = RestrictedOutcome::Cancelled;
    assert_eq!(
        RestrictedOutcome::decode(&cancelled.frame()).unwrap(),
        cancelled
    );
    for invalid in [
        &[][..],
        &[1, 0][..],
        &[2, 0, 0, 0, 1][..],
        &[3, 0, 0, 0, 1][..],
    ] {
        assert!(RestrictedOutcome::decode(invalid).is_err());
    }
}

#[test]
fn ordinary_sleep_returns_an_explicit_supervisor_deadline() {
    let mut command = Command::new("/bin/sleep");
    command.arg("2").stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = RestrictedChild::spawn(
        command,
        resources(),
        false,
        Instant::now() + Duration::from_millis(250),
    )
    .unwrap();
    assert_eq!(child.wait().unwrap(), RestrictedOutcome::Deadline);
    assert_eq!(child.try_wait().unwrap(), Some(RestrictedOutcome::Deadline));
}

#[test]
fn ordinary_sleep_returns_an_explicit_supervisor_cancellation() {
    let mut command = Command::new("/bin/sleep");
    command.arg("2").stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = RestrictedChild::spawn(
        command,
        resources(),
        false,
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    child.cancel();
    assert_eq!(child.wait().unwrap(), RestrictedOutcome::Cancelled);
    assert_eq!(
        child.try_wait().unwrap(),
        Some(RestrictedOutcome::Cancelled)
    );
}

#[test]
fn target_status_and_file_output_survive_leader_cleanup() {
    let mut output = tempfile::tempfile().unwrap();
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "printf '\\377\\033raw'; exit 7"]);
    command
        .stdin(Stdio::null())
        .stdout(output.try_clone().unwrap());
    let mut child = RestrictedChild::spawn(
        command,
        resources(),
        false,
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    let expected = RestrictedOutcome::Target(ExitStatus::from_raw(7 << 8));
    assert_eq!(child.wait().unwrap(), expected);
    assert_eq!(child.try_wait().unwrap(), Some(expected));
    use std::io::{Seek, SeekFrom};
    output.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = Vec::new();
    output.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"\xff\x1braw");
}

#[test]
fn target_exec_failure_does_not_wait_for_the_request_deadline() {
    let root = tempfile::tempdir().unwrap();
    let started = Instant::now();
    let result = RestrictedChild::spawn(
        Command::new(root.path().join("absent")),
        resources(),
        false,
        started + Duration::from_secs(10),
    );
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
}

fn probe_command(role: &str, root: &std::path::Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", "unix::restricted::tests::probe", "--nocapture"]);
    command.env("GUARD_RESTRICTED_PROBE_ROLE", role);
    command.env("GUARD_RESTRICTED_PROBE_ROOT", root);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn write_identity(name: &str, root: &std::path::Path) {
    let identity = format!(
        "{name} pid={} ppid={} pgid={} sid={} uid={} euid={}",
        std::process::id(),
        unsafe { libc::getppid() },
        unsafe { libc::getpgrp() },
        unsafe { libc::getsid(0) },
        unsafe { libc::getuid() },
        unsafe { libc::geteuid() },
    );
    std::fs::write(root.join(format!("{name}.identity")), identity).unwrap();
}

fn pid_of(name: &str, root: &std::path::Path) -> Option<libc::pid_t> {
    let identity = std::fs::read_to_string(root.join(format!("{name}.identity"))).ok()?;
    identity
        .split_whitespace()
        .find_map(|field| field.strip_prefix("pid="))?
        .parse()
        .ok()
}

fn alive(pid: libc::pid_t) -> bool {
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[test]
fn probe() {
    let Ok(role) = std::env::var("GUARD_RESTRICTED_PROBE_ROLE") else {
        return;
    };
    let root = std::path::PathBuf::from(std::env::var_os("GUARD_RESTRICTED_PROBE_ROOT").unwrap());
    match role.as_str() {
        "supervisor" => {
            let mut child = RestrictedChild::spawn(
                probe_command("target", &root),
                resources(),
                false,
                Instant::now() + Duration::from_secs(15),
            )
            .unwrap();
            write_identity("supervisor", &root);
            std::fs::write(
                root.join("leader.identity"),
                format!("leader pid={}", child.id()),
            )
            .unwrap();
            child.wait().unwrap();
        }
        "target" => {
            write_identity("target", &root);
            probe_command("descendant", &root)
                .spawn()
                .unwrap()
                .wait()
                .unwrap();
        }
        "descendant" => {
            write_identity("descendant", &root);
            let lock = OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("lock"))
                .unwrap();
            assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
            std::fs::write(root.join("ready"), b"ready").unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline && !root.join("stop").exists() {
                if let Ok(mut beat) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(root.join("beat"))
                {
                    let _ = std::io::Write::write_all(&mut beat, b"x");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        _ => panic!("unexpected probe role"),
    }
}

#[test]
fn supervisor_death_releases_descendant_lock() {
    let root = tempfile::tempdir().unwrap();
    let mut supervisor = probe_command("supervisor", root.path()).spawn().unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while !root.path().join("ready").exists() {
        assert!(supervisor.try_wait().unwrap().is_none());
        assert!(
            Instant::now() < ready_deadline,
            "descendant did not become ready"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let lock = OpenOptions::new()
        .append(true)
        .open(root.path().join("lock"))
        .unwrap();
    assert_ne!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    supervisor.kill().unwrap();
    supervisor.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let released = loop {
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if !released {
        let identities = ["supervisor", "leader", "target", "descendant"]
            .iter()
            .filter_map(|name| {
                std::fs::read_to_string(root.path().join(format!("{name}.identity"))).ok()
            })
            .collect::<Vec<_>>()
            .join("\n");
        let liveness = ["leader", "target", "descendant"]
            .iter()
            .filter_map(|name| {
                pid_of(name, root.path()).map(|pid| {
                    format!(
                        "{name}={pid} alive={} pgid={} sid={}",
                        alive(pid),
                        unsafe { libc::getpgid(pid) },
                        unsafe { libc::getsid(pid) },
                    )
                })
            })
            .collect::<Vec<_>>()
            .join("\n");
        let beat =
            |path: std::path::PathBuf| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        let beat_before = beat(root.path().join("beat"));
        std::thread::sleep(Duration::from_millis(300));
        let beat_after = beat(root.path().join("beat"));
        let direct = pid_of("descendant", root.path())
            .map(|pid| {
                let result = unsafe { libc::kill(pid, libc::SIGKILL) };
                format!("{result} ({})", io::Error::last_os_error())
            })
            .unwrap_or_else(|| "no pid".to_owned());
        let direct_deadline = Instant::now() + Duration::from_secs(1);
        let mut released_after_direct_kill = false;
        while Instant::now() < direct_deadline {
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                released_after_direct_kill = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let detail = format!(
            "beat {beat_before}->{beat_after} direct_kill={direct} released_after_direct_kill={released_after_direct_kill}"
        );
        std::fs::write(root.path().join("stop"), b"stop").unwrap();
        panic!("descendant outlived its supervisor\n{identities}\n{liveness}\n{detail}");
    }
    std::fs::write(root.path().join("stop"), b"stop").unwrap();
}
