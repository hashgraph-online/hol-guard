//! The Chrome process Guard starts, and this process's two ends of its debugging pipe.

#[cfg(unix)]
pub(super) use unix::Chrome;
#[cfg(windows)]
pub(super) use windows::Chrome;

/// This process's ends of the debugging pipe.
pub(super) struct Ends<R, W> {
    pub(super) from_browser: R,
    pub(super) to_browser: W,
}

#[cfg(unix)]
mod unix {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::io;
    use std::path::Path;
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
    use std::time::Instant;

    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;

    use super::super::{POLL, STOP_LIMIT};
    use super::Ends;

    /// Puts the two ends of the debugging pipe on the descriptors Chrome reads and writes it on
    /// (3 and 4) and becomes Chrome, so the child's process id is Chrome's.
    const PIPE_ON_3_AND_4: &str = r#"exec "$0" "$@" 3<&0 4>&1 0</dev/null 1>/dev/null 2>/dev/null"#;

    pub(in super::super) struct Chrome(Child);

    impl Chrome {
        pub(in super::super) fn spawn(
            chrome: &Path,
            arguments: &[OsString],
            environment: &BTreeMap<String, String>,
        ) -> io::Result<(Self, Ends<ChildStdout, ChildStdin>)> {
            let mut child = Command::new("/bin/sh")
                .arg("-c")
                .arg(PIPE_ON_3_AND_4)
                .arg(chrome)
                .args(arguments)
                .env_clear()
                .envs(environment)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            let ends = child.stdout.take().zip(child.stdin.take());
            let mut chrome = Self(child);
            let Some((from_browser, to_browser)) = ends else {
                chrome.stop();
                return Err(io::Error::other("the browser has no debugging pipe"));
            };
            let ends = Ends {
                from_browser,
                to_browser,
            };
            Ok((chrome, ends))
        }

        pub(in super::super) fn exited(&mut self) -> bool {
            !matches!(self.0.try_wait(), Ok(None))
        }

        /// Asks Chrome to quit, then kills it. The child is not reaped before its signal is
        /// sent, so the process id is still its own.
        pub(in super::super) fn stop(&mut self) {
            if self.exited() {
                return;
            }
            if let Ok(id) = i32::try_from(self.0.id()) {
                let _ = kill(Pid::from_raw(id), Signal::SIGTERM);
            }
            let asked = Instant::now();
            while asked.elapsed() < STOP_LIMIT {
                if self.exited() {
                    return;
                }
                std::thread::sleep(POLL);
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::path::Path;
    use std::time::Duration;

    use guard_runtime_windows_process::{spawn_owned_browser_child, ManagedChild};

    use super::super::STOP_LIMIT;
    use super::Ends;

    pub(in super::super) struct Chrome(ManagedChild);

    impl Chrome {
        /// Chrome gets this process's own environment, which the driver's is built from.
        pub(in super::super) fn spawn(
            chrome: &Path,
            arguments: &[OsString],
            _environment: &BTreeMap<String, String>,
        ) -> io::Result<(Self, Ends<File, File>)> {
            let arguments: Vec<&OsStr> = arguments.iter().map(OsString::as_os_str).collect();
            let started = spawn_owned_browser_child(chrome, &arguments)?;
            let ends = Ends {
                from_browser: started.from_browser,
                to_browser: started.to_browser,
            };
            Ok((Self(started.child), ends))
        }

        pub(in super::super) fn exited(&mut self) -> bool {
            let waited = self.0.wait_success_with_timeout(Duration::ZERO);
            !matches!(waited, Err(error) if error.kind() == io::ErrorKind::TimedOut)
        }

        pub(in super::super) fn stop(&mut self) {
            let _ = self.0.terminate_with_timeout(STOP_LIMIT);
        }
    }
}
