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
#[path = "restricted_tests.rs"]
mod tests;
