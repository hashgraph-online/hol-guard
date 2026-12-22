//! Bounded, non-interactive Git subprocess probes with an explicit environment.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::git_execution_safety_config::Environment;

const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const OUTPUT_LIMIT: u64 = 8 * 1024 * 1024;
/// Environment names a probe may inherit from the caller's snapshot. Anything
/// else is dropped so ambient state cannot redirect the query.
const PROBE_ENVIRONMENT: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
    "SYSTEMROOT",
    "WINDIR",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
];
/// Set for an offline probe. Git then allows no transport, even one the
/// repository's configuration allows (`/` names none; an empty value can read
/// as unset), and a partial clone does not fetch a missing object. So the
/// probe never reaches the network or starts a remote helper; a missing
/// object fails it instead.
const OFFLINE_ENVIRONMENT: &[(&str, &str)] =
    &[("GIT_ALLOW_PROTOCOL", "/"), ("GIT_NO_LAZY_FETCH", "1")];

#[derive(Clone)]
pub(crate) struct ProbeOutput {
    pub(crate) code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    /// Captured only by [`Prober::run_capturing_stderr`]; empty otherwise.
    pub(crate) stderr: Vec<u8>,
}

impl ProbeOutput {
    pub(crate) fn success(&self) -> bool {
        self.code == Some(0)
    }

    pub(crate) fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.stdout).ok()
    }
}

/// The branch `git push origin <branch>` sends, given the branch checked out
/// now. Without a `reference`, `branch` must be that branch or `HEAD`, which
/// pushes the checked-out branch to the same name. A `reference` of `HEAD`
/// says the same `&&` chain first creates `branch` at the checked-out commit
/// and switches to it (`git switch -c`). That creation fails when `branch`
/// exists, so the chain stops before its push. The verdict relies on that only
/// for the checked-out branch, whose push is allowed without a `reference`
/// anyway. For any other `branch`, a known `origin` branch of that name, which
/// the push could move if the local branch were gone, keeps it out.
pub(crate) fn pushed_branch<'a>(
    prober: &Prober<'_>,
    current: &'a str,
    branch: &'a str,
    reference: Option<&str>,
) -> Option<&'a str> {
    match reference {
        None => (branch == "HEAD" || branch == current).then_some(current),
        Some("HEAD") if branch != "HEAD" => {
            let found = |reference: String| {
                prober
                    .run(&["rev-parse", "--verify", "--quiet", &reference])
                    .and_then(|found| found.code)
            };
            match found(format!("refs/heads/{branch}"))? {
                // `git switch -c` refuses a branch that exists, so the chain
                // stops there and the push never runs. Should the checked-out
                // branch vanish before the chain runs, its push is still no
                // more than the plain push of that branch allowed above.
                0 if branch == current => return Some(branch),
                0 | 1 => {}
                _ => return None,
            }
            (found(format!("refs/remotes/origin/{branch}")) == Some(1)).then_some(branch)
        }
        Some(_) => None,
    }
}

pub(crate) struct Prober<'a> {
    pub(crate) git: &'a Path,
    pub(crate) cwd: &'a Path,
    pub(crate) environment: &'a Environment,
}

impl Prober<'_> {
    pub(crate) fn run(&self, arguments: &[&str]) -> Option<ProbeOutput> {
        self.run_with_input(arguments, None)
    }

    /// Like [`Prober::run`], but keeps stderr as well (bounded the same way).
    pub(crate) fn run_capturing_stderr(&self, arguments: &[&str]) -> Option<ProbeOutput> {
        self.execute(arguments, None, true, false, None)
    }

    /// Like [`Prober::run`], with Git's fetches off (see [`OFFLINE_ENVIRONMENT`])
    /// and stopped at `until` when that comes before the probe's own timeout.
    pub(crate) fn run_offline_until(
        &self,
        arguments: &[&str],
        until: Instant,
    ) -> Option<ProbeOutput> {
        self.execute(arguments, None, false, true, Some(until))
    }

    pub(crate) fn run_with_input(
        &self,
        arguments: &[&str],
        input: Option<Vec<u8>>,
    ) -> Option<ProbeOutput> {
        self.execute(arguments, input, false, false, None)
    }

    fn execute(
        &self,
        arguments: &[&str],
        input: Option<Vec<u8>>,
        capture_stderr: bool,
        offline: bool,
        until: Option<Instant>,
    ) -> Option<ProbeOutput> {
        let mut command = Command::new(self.git);
        command
            .args(arguments)
            .current_dir(self.cwd)
            .env_clear()
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(if capture_stderr {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        for name in PROBE_ENVIRONMENT {
            if let Some(value) = self.environment.get(*name) {
                command.env(name, value);
            }
        }
        if offline {
            command.envs(OFFLINE_ENVIRONMENT.iter().copied());
        }
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let deadline = until.map_or(deadline, |until| until.min(deadline));
        let mut child = command.spawn().ok()?;
        let writer = input.and_then(|bytes| {
            let mut stdin = child.stdin.take()?;
            Some(std::thread::spawn(move || {
                // A child that exits early closes the pipe; the exit status
                // and output decide the result, not this write.
                let _ = stdin.write_all(&bytes);
            }))
        });
        let stdout = child.stdout.take()?;
        let read_bounded = move |stream: Box<dyn Read + Send>| {
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                stream.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes).ok()?;
                (bytes.len() as u64 <= OUTPUT_LIMIT).then_some(bytes)
            })
        };
        let stderr_reader = child
            .stderr
            .take()
            .map(|stream| read_bounded(Box::new(stream)));
        let reader = read_bounded(Box::new(stdout));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        if let Some(writer) = writer {
            let _ = writer.join();
        }
        let stdout = reader.join().ok()??;
        let stderr = match stderr_reader {
            Some(reader) => reader.join().ok()??,
            None => Vec::new(),
        };
        Some(ProbeOutput {
            code: status?.code(),
            stdout,
            stderr,
        })
    }
}
