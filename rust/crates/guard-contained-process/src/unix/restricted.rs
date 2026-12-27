use super::launch::LaunchDeadline;
use crate::ResourceLimits;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestrictedOutcome {
    Target(ExitStatus),
    Deadline,
    Cancelled,
}

impl RestrictedOutcome {
    fn frame(self) -> [u8; 5] {
        match self {
            Self::Target(status) => {
                let [a, b, c, d] = status.into_raw().to_ne_bytes();
                [1, a, b, c, d]
            }
            Self::Deadline => [2, 0, 0, 0, 0],
            Self::Cancelled => [3, 0, 0, 0, 0],
        }
    }

    fn decode(frame: &[u8]) -> io::Result<Self> {
        match frame {
            [1, a, b, c, d] => {
                let status = ExitStatus::from_raw(i32::from_ne_bytes([*a, *b, *c, *d]));
                if status.code().is_some() || status.signal().is_some() {
                    return Ok(Self::Target(status));
                }
            }
            [2, 0, 0, 0, 0] => return Ok(Self::Deadline),
            [3, 0, 0, 0, 0] => return Ok(Self::Cancelled),
            _ => {}
        }
        Err(io::Error::other(
            "missing or invalid restricted target outcome",
        ))
    }
}

pub struct RestrictedChild {
    child: Child,
    report: File,
    failure: File,
    failure_errno: Option<i32>,
    liveness: Option<OwnedFd>,
    reaped: bool,
    outcome: Option<RestrictedOutcome>,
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
        let mut descriptors = super::supervisor::DescriptorTable::prepare(6)?;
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
                // The caller must not retain a writer if the leader exits
                // before releasing the target.
                let (release_read, release_write) = super::process_io::pipe()?;
                let release_read = release_read.into_raw_fd();
                let release_write = release_write.into_raw_fd();
                let target = libc::fork();
                if target < 0 {
                    let error = io::Error::last_os_error();
                    libc::close(release_read);
                    libc::close(release_write);
                    return Err(error);
                }
                if target == 0 {
                    libc::close(release_write);
                    libc::close(report_writer);
                    libc::close(liveness_reader);
                    libc::close(liveness_owner);
                    libc::close(failure_reader);
                    let released = await_release(release_read);
                    libc::close(release_read);
                    if !released {
                        // The leader publishes setup failures. Do not replace
                        // that structured result with a target exec error.
                        libc::_exit(126);
                    }
                    if deadline.expired() {
                        report_failure(failure_owner, libc::ECANCELED);
                    }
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
                libc::close(release_read);
                libc::close(liveness_owner);
                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let keep = [report_writer, liveness_reader, failure_owner, release_write];
                #[cfg(target_os = "macos")]
                let closed = descriptors.close_except(&keep);
                #[cfg(target_os = "linux")]
                let closed = close_except(keep);
                #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                let closed = false;
                if !closed || deadline.expired() {
                    let errno = if closed { libc::ECANCELED } else { libc::EIO };
                    refuse_release(failure_owner, release_write, errno);
                }
                if libc::write(release_write, [1_u8].as_ptr().cast(), 1) != 1 {
                    refuse_release(failure_owner, release_write, libc::EIO);
                }
                libc::close(release_write);
                libc::close(failure_owner);
                supervise(target, report_writer, liveness_reader, &deadline);
            });
        }
        let child = command.spawn()?;
        Ok(Self {
            child,
            report: report.into(),
            failure: failure.into(),
            failure_errno: None,
            liveness: Some(liveness_writer),
            reaped: false,
            outcome: None,
        })
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<RestrictedOutcome>> {
        if self.reaped {
            if let Some(errno) = self.failure_errno {
                return Err(io::Error::from_raw_os_error(errno));
            }
            return self
                .outcome
                .map(Some)
                .ok_or_else(|| io::Error::other("missing or invalid restricted target outcome"));
        }
        if self.child.try_wait()?.is_none() {
            return Ok(None);
        }
        self.reaped = true;
        let mut failure_bytes = [0_u8; 5];
        let failure_count = loop {
            match self.failure.read(&mut failure_bytes) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break 0,
                result => break result?,
            }
        };
        if failure_count == 4 {
            let errno = i32::from_ne_bytes(failure_bytes[..4].try_into().unwrap());
            if errno > 0 {
                self.failure_errno = Some(errno);
                return Err(io::Error::from_raw_os_error(errno));
            }
        }
        if failure_count != 0 {
            return Err(io::Error::other("invalid restricted launch refusal"));
        }
        let mut bytes = [0_u8; 6];
        let count = loop {
            match self.report.read(&mut bytes) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        let outcome = RestrictedOutcome::decode(&bytes[..count])?;
        self.outcome = Some(outcome);
        Ok(Some(outcome))
    }

    /// Ask the live leader to cancel and publish the outcome before group cleanup.
    pub fn cancel(&mut self) {
        drop(self.liveness.take());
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

    pub fn wait(&mut self) -> io::Result<RestrictedOutcome> {
        self.child.wait()?;
        self.try_wait()?
            .ok_or_else(|| io::Error::other("missing restricted target outcome"))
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
unsafe fn close_except(mut keep: [i32; 4]) -> bool {
    keep.sort_unstable();
    let mut first = 0;
    for fd in keep.map(|fd| fd as u32) {
        if first < fd && unsafe { libc::syscall(libc::SYS_close_range, first, fd - 1, 0_u32) } != 0
        {
            return false;
        }
        first = fd + 1;
    }
    unsafe { libc::syscall(libc::SYS_close_range, first, u32::MAX, 0_u32) == 0 }
}

unsafe fn await_release(gate: i32) -> bool {
    loop {
        let mut release = 0_u8;
        let read = unsafe { libc::read(gate, (&mut release as *mut u8).cast(), 1) };
        if read >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return read == 1 && release == 1;
        }
    }
}

unsafe fn refuse_release(failure: i32, gate: i32, errno: i32) -> ! {
    let bytes = errno.to_ne_bytes();
    unsafe {
        libc::write(failure, bytes.as_ptr().cast(), bytes.len());
        libc::close(gate);
        terminate_group();
    }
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
        let mut status = 0;
        let waited = unsafe { libc::waitpid(target, &mut status, libc::WNOHANG) };
        if waited < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            unsafe { terminate_group() };
        }
        let outcome = if waited == target {
            Some(RestrictedOutcome::Target(ExitStatus::from_raw(status)))
        } else if unsafe { deadline.expired() } {
            Some(RestrictedOutcome::Deadline)
        } else {
            None
        };
        if let Some(outcome) = outcome {
            let bytes = outcome.frame();
            unsafe {
                libc::write(report, bytes.as_ptr().cast(), bytes.len());
                terminate_group();
            }
        }
        let mut byte = 0_u8;
        let read = unsafe { libc::read(liveness, (&mut byte as *mut u8).cast(), 1) };
        if read == 0 {
            // Closing the private liveness writer also cancels if the owner dies.
            let bytes = RestrictedOutcome::Cancelled.frame();
            unsafe {
                libc::write(report, bytes.as_ptr().cast(), bytes.len());
                terminate_group();
            }
        }
        if read > 0 {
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
