use super::launch::LaunchDeadline;
use crate::ResourceLimits;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus};
use std::time::Instant;

pub struct RestrictedChild {
    child: Child,
    report: File,
    failure: File,
    failure_errno: Option<i32>,
    _liveness: OwnedFd,
    reaped: bool,
    status: Option<ExitStatus>,
}

impl RestrictedChild {
    pub fn spawn(
        mut command: Command,
        resources: ResourceLimits,
        node: bool,
        deadline: Instant,
    ) -> io::Result<Self> {
        let limits = super::resources::prepare_restricted(resources, node)?;
        let deadline = LaunchDeadline::prepare(deadline)?;
        let (report, writer) = super::process_io::pipe()?;
        let (liveness, liveness_writer) = super::process_io::pipe()?;
        let (failure, failure_writer) = super::process_io::pipe()?;
        let report_writer = writer.as_raw_fd();
        let liveness_reader = liveness.as_raw_fd();
        let liveness_owner = liveness_writer.as_raw_fd();
        let failure_reader = failure.as_raw_fd();
        let failure_owner = failure_writer.as_raw_fd();
        let liveness_flags = unsafe { libc::fcntl(liveness_reader, libc::F_GETFL) };
        if liveness_flags < 0
            || unsafe {
                libc::fcntl(
                    liveness_reader,
                    libc::F_SETFL,
                    liveness_flags | libc::O_NONBLOCK,
                )
            } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let failure_flags = unsafe { libc::fcntl(failure_reader, libc::F_GETFL) };
        if failure_flags < 0
            || unsafe {
                libc::fcntl(
                    failure_reader,
                    libc::F_SETFL,
                    failure_flags | libc::O_NONBLOCK,
                )
            } != 0
        {
            return Err(io::Error::last_os_error());
        }
        #[cfg(target_os = "macos")]
        let mut descriptors = super::supervisor::DescriptorTable::prepare(4)?;
        let parent = unsafe { libc::getpid() };
        let mut signals: libc::sigset_t = unsafe { std::mem::zeroed() };
        let mut child_action: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut signals);
            libc::sigaddset(&mut signals, libc::SIGINT);
            libc::sigaddset(&mut signals, libc::SIGTERM);
            libc::sigemptyset(&mut child_action.sa_mask);
        }
        child_action.sa_sigaction = libc::SIG_DFL;
        // Only prepared storage and syscalls are used in either post-fork branch.
        unsafe {
            command.pre_exec(move || {
                if libc::sigprocmask(libc::SIG_BLOCK, &signals, std::ptr::null_mut()) != 0
                    || libc::sigaction(libc::SIGCHLD, &child_action, std::ptr::null_mut()) != 0
                    || libc::setsid() < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent || deadline.expired() {
                    return Err(io::Error::from_raw_os_error(libc::ECANCELED));
                }
                let target = libc::fork();
                if target < 0 {
                    return Err(io::Error::last_os_error());
                }
                if target == 0 {
                    libc::close(report_writer);
                    libc::close(liveness_reader);
                    libc::close(liveness_owner);
                    libc::close(failure_reader);
                    if !super::resources::apply(&limits) {
                        report_failure(failure_owner, libc::ENOTSUP);
                    }
                    if libc::sigprocmask(libc::SIG_UNBLOCK, &signals, std::ptr::null_mut()) != 0 {
                        let errno = io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(libc::EINVAL);
                        report_failure(failure_owner, errno);
                    }
                    libc::close(failure_owner);
                    return Ok(());
                }
                libc::close(liveness_owner);
                libc::close(failure_owner);
                #[cfg(target_os = "macos")]
                let closed = descriptors.close_except(&[report_writer, liveness_reader]);
                #[cfg(target_os = "linux")]
                let closed = close_except(&[report_writer, liveness_reader]);
                #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                let closed = false;
                if !closed {
                    terminate_group();
                }
                supervise(target, report_writer, liveness_reader, &deadline);
            });
        }
        let child = command.spawn()?;
        Ok(Self {
            child,
            report: report.into(),
            failure: failure.into(),
            failure_errno: None,
            _liveness: liveness_writer,
            reaped: false,
            status: None,
        })
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.reaped {
            if let Some(errno) = self.failure_errno {
                return Err(io::Error::from_raw_os_error(errno));
            }
            return self
                .status
                .map(Some)
                .ok_or_else(|| io::Error::other("invalid target status"));
        }
        let Some(leader_status) = self.child.try_wait()? else {
            return Ok(None);
        };
        self.reaped = true;
        let mut failure_bytes = [0_u8; 4];
        let failure_count = loop {
            match self.failure.read(&mut failure_bytes) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break 0,
                result => break result?,
            }
        };
        if failure_count == 4 {
            let errno = i32::from_ne_bytes(failure_bytes);
            self.failure_errno = Some(errno);
            return Err(io::Error::from_raw_os_error(errno));
        }
        let mut bytes = [0_u8; 5];
        let count = loop {
            match self.report.read(&mut bytes) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        let status = match count {
            0 => leader_status,
            4 => ExitStatus::from_raw(i32::from_ne_bytes(bytes[..4].try_into().unwrap())),
            _ => return Err(io::Error::other("invalid target status")),
        };
        self.status = Some(status);
        Ok(Some(status))
    }

    pub fn terminate(&mut self) -> io::Result<()> {
        if self.reaped {
            return Ok(());
        }
        let result = unsafe { libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL) };
        if result != 0 {
            self.child.kill()?;
        }
        Ok(())
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait()?;
        self.try_wait()?
            .ok_or_else(|| io::Error::other("missing target status"))
    }
}

impl Drop for RestrictedChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.terminate();
            let _ = self.child.wait();
        }
    }
}

#[cfg(target_os = "linux")]
unsafe fn close_except(keep: &[i32; 2]) -> bool {
    let (low, high) = if keep[0] < keep[1] {
        (keep[0], keep[1])
    } else {
        (keep[1], keep[0])
    };
    let close = |first: u32, last: u32| {
        first > last || unsafe { libc::syscall(libc::SYS_close_range, first, last, 0_u32) } == 0
    };
    let before = low == 0 || close(0, low as u32 - 1);
    let between = low + 1 > high - 1 || close(low as u32 + 1, high as u32 - 1);
    before && between && close(high as u32 + 1, u32::MAX)
}

unsafe fn report_failure(descriptor: i32, errno: i32) -> ! {
    // The target never execs, so the parent must learn why instead of seeing an exit status.
    let bytes = errno.to_ne_bytes();
    unsafe {
        libc::write(descriptor, bytes.as_ptr().cast(), bytes.len());
        libc::_exit(126);
    }
}

unsafe fn terminate_group() -> ! {
    // The live leader selects its own group, never a recycled external PID.
    unsafe {
        libc::kill(0, libc::SIGKILL);
        libc::_exit(126);
    }
}

unsafe fn supervise(
    target: libc::pid_t,
    report: i32,
    liveness: i32,
    deadline: &LaunchDeadline,
) -> ! {
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    loop {
        if unsafe { deadline.expired() } {
            unsafe { terminate_group() };
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(target, &mut status, libc::WNOHANG) };
        if waited == target {
            let bytes = status.to_ne_bytes();
            unsafe {
                libc::write(report, bytes.as_ptr().cast(), bytes.len());
                terminate_group();
            }
        }
        if waited < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            unsafe { terminate_group() };
        }
        let mut byte = 0_u8;
        let read = unsafe { libc::read(liveness, (&mut byte as *mut u8).cast(), 1) };
        if read >= 0 {
            unsafe { terminate_group() };
        }
        let error = io::Error::last_os_error().raw_os_error();
        if error != Some(libc::EAGAIN) && error != Some(libc::EINTR) {
            unsafe { terminate_group() };
        }
        unsafe { libc::usleep(10_000) };
    }
}

#[cfg(test)]
mod tests {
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
        assert_eq!(child.wait().unwrap().code(), Some(7));
        assert_eq!(child.try_wait().unwrap().unwrap().code(), Some(7));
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
        let root =
            std::path::PathBuf::from(std::env::var_os("GUARD_RESTRICTED_PROBE_ROOT").unwrap());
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
            let beat = |path: std::path::PathBuf| {
                std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0)
            };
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
}
