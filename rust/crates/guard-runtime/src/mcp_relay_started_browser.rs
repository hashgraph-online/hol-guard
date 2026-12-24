//! BPN-T054: the browser Guard starts for a connected driver.
//!
//! The protocol relay asks for the browser when the driver first connects and hands it back when
//! the driver's connection ends, so no window opens before the agent uses the browser. It is the
//! installed Google Chrome, which both drivers would have started themselves, with a new empty
//! profile each time.
//!
//! Nothing outlives the session. Chrome's debugging port is its own pick on loopback, and it also
//! holds a debugging pipe from this process: when this process goes away, however it ends, the
//! pipe closes and Chrome exits (on Windows a kill-on-close job does the same). The profile is
//! removed when the browser stops. One left behind by a killed process is removed by a later
//! start: each running browser holds a lock in its profile folder.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use fs2::FileExt;
use guard_browser_relay::upstream::{StartedBrowser, Upstream};

/// The folder under Guard home that holds the running browsers' profiles.
pub(crate) const PROFILES: &str = "browser-profiles";
/// The folder in each profile where downloads wait for Guard's decision.
pub(crate) const HOLDING: &str = "guard-downloads";
/// The file in each profile folder its running browser's owner keeps locked.
const LOCK: &str = "guard.lock";
/// Where Chrome writes the port it picked and its browser socket path.
const PORT_FILE: &str = "DevToolsActivePort";
/// How long Chrome may take to open its debugging port. A cold start on a busy machine takes
/// several seconds; both drivers give up at 30.
const START_LIMIT: Duration = Duration::from_secs(25);
const POLL: Duration = Duration::from_millis(40);
/// How long Chrome may take to exit when asked, before it is killed.
const STOP_LIMIT: Duration = Duration::from_secs(3);
/// A profile this new may belong to a start that has not locked it yet, or to a browser that is
/// still exiting.
const SWEEP_AGE: Duration = Duration::from_secs(60);

/// The installed Google Chrome, at the places its own installers put it. `PATH` is not searched:
/// a project can put its own program there.
pub(crate) fn installed_chrome(environment: &BTreeMap<String, String>) -> Option<PathBuf> {
    chrome_locations(environment)
        .into_iter()
        .find(|path| path.is_file())
}

#[cfg(target_os = "macos")]
fn chrome_locations(environment: &BTreeMap<String, String>) -> Vec<PathBuf> {
    const APP: &str = "Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
    let home = environment
        .get("HOME")
        .map(|home| Path::new(home).join(APP));
    std::iter::once(Path::new("/").join(APP))
        .chain(home)
        .collect()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn chrome_locations(_environment: &BTreeMap<String, String>) -> Vec<PathBuf> {
    [
        "/opt/google/chrome/chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/google-chrome",
    ]
    .map(PathBuf::from)
    .to_vec()
}

#[cfg(windows)]
fn chrome_locations(environment: &BTreeMap<String, String>) -> Vec<PathBuf> {
    ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"]
        .iter()
        .filter_map(|name| {
            environment
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, folder)| Path::new(folder).join("Google/Chrome/Application/chrome.exe"))
        })
        .collect()
}

/// Host settings Chrome needs that a driver's filtered environment leaves out: the folders its
/// Windows installers use and the display it shows a window on.
const HOST_SETTINGS: &[&str] = &[
    "DISPLAY",
    "LOCALAPPDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
];

/// The environment Chrome is found and started with: the driver's, plus each host setting in
/// [`HOST_SETTINGS`] taken from this process's own `inherited` one where the driver's has none.
pub(crate) fn browser_environment(
    driver: &BTreeMap<String, String>,
    inherited: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut environment = driver.clone();
    for (name, value) in inherited {
        let wanted = HOST_SETTINGS
            .iter()
            .any(|kept| name.eq_ignore_ascii_case(kept));
        let present = environment
            .keys()
            .any(|have| have.eq_ignore_ascii_case(name));
        if wanted && !present {
            environment.insert(name.clone(), value.clone());
        }
    }
    environment
}

/// Whether Chrome can show a window. Both drivers show one wherever they can.
fn has_display(environment: &BTreeMap<String, String>) -> bool {
    if cfg!(any(target_os = "macos", windows)) {
        return true;
    }
    ["DISPLAY", "WAYLAND_DISPLAY"].iter().any(|name| {
        environment
            .get(*name)
            .is_some_and(|value| !value.is_empty())
    })
}

/// Chrome's arguments for a throwaway browser on `profile`.
fn chrome_arguments(profile: &Path, display: bool) -> Vec<std::ffi::OsString> {
    let mut folder = std::ffi::OsString::from("--user-data-dir=");
    folder.push(profile);
    let mut arguments: Vec<std::ffi::OsString> = vec![
        "--remote-debugging-port=0".into(),
        folder,
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        // A throwaway profile keeps nothing, so it must not ask for the person's keychain.
        "--password-store=basic".into(),
        "--use-mock-keychain".into(),
    ];
    if cfg!(unix) {
        arguments.push("--remote-debugging-pipe".into());
    }
    if !display {
        arguments.push("--headless=new".into());
    }
    // Chrome DevTools MCP finds no page to work on when the browser opens without one.
    arguments.push("about:blank".into());
    arguments
}

/// The browser socket Chrome wrote to its port file; `None` until both lines are there.
fn socket_from(port_file: &str) -> Option<Upstream> {
    let (port, rest) = port_file.split_once('\n')?;
    let port: u16 = port.trim().parse().ok()?;
    let path = rest.lines().next()?.trim();
    Upstream::parse(&format!("ws://127.0.0.1:{port}{path}")).ok()
}

/// One running Chrome and its profile.
struct Running {
    process: process::Chrome,
    upstream: Upstream,
    /// Dropped after the process has stopped.
    _profile: Profile,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.process.stop();
    }
}

/// A profile folder, locked while its browser runs and removed when dropped.
struct Profile {
    folder: PathBuf,
    lock: Option<File>,
}

impl Profile {
    fn create(root: &Path) -> io::Result<Self> {
        let folder = tempfile::Builder::new()
            .prefix("session-")
            .tempdir_in(root)?
            .keep();
        let mut profile = Self { folder, lock: None };
        profile.lock = Some(lock(&profile.folder)?);
        Ok(profile)
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        // Windows cannot remove an open file.
        self.lock = None;
        // Chrome's helper processes may write for a moment after it exits.
        for _ in 0..10 {
            if remove(&self.folder) {
                return;
            }
            std::thread::sleep(POLL);
        }
    }
}

fn remove(folder: &Path) -> bool {
    match fs::remove_dir_all(folder) {
        Ok(()) => true,
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

/// The folder's lock, held until the file is dropped; an error while another process holds it.
fn lock(folder: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(folder.join(LOCK))?;
    FileExt::try_lock_exclusive(&file)?;
    Ok(file)
}

/// Removes profiles no running browser holds.
fn sweep(root: &Path, now: SystemTime) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let folder = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&folder) else {
            continue;
        };
        let old = metadata
            .modified()
            .ok()
            .and_then(|changed| now.duration_since(changed).ok())
            .is_some_and(|age| age >= SWEEP_AGE);
        if !metadata.is_dir() || !old {
            continue;
        }
        if let Ok(held) = lock(&folder) {
            drop(held);
            remove(&folder);
        }
    }
}

enum State {
    Idle,
    Running(Running),
    /// The session is over; no browser starts again.
    Closed,
}

/// The browser one MCP relay process starts for its driver.
pub(crate) struct GuardBrowser {
    chrome: PathBuf,
    environment: BTreeMap<String, String>,
    root: PathBuf,
    state: Mutex<State>,
}

impl GuardBrowser {
    /// Checks everything that can be checked before the driver starts, so a failure here can
    /// still fall back to the driver's own browser.
    pub(crate) fn prepare(
        guard_home: &Path,
        environment: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let chrome = installed_chrome(environment).ok_or("Google Chrome is not installed")?;
        Self::with_chrome(chrome, guard_home, environment)
    }

    pub(crate) fn with_chrome(
        chrome: PathBuf,
        guard_home: &Path,
        environment: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let root = guard_home.join(PROFILES);
        crate::cloud_actions_host_apply::files::private_dir(&root)
            .map_err(|_| "the browser profile folder cannot be created")?;
        sweep(&root, SystemTime::now());
        Ok(Self {
            chrome,
            environment: environment.clone(),
            root,
            state: Mutex::new(State::Idle),
        })
    }

    /// Ends the session: stops the browser, removes its profile and starts no other.
    pub(crate) fn close(&self) {
        *self.lock_state() = State::Closed;
    }

    /// The state behind its lock. Every change is one assignment, so a panicked thread left it
    /// whole.
    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn launch(&self) -> io::Result<Running> {
        let profile = Profile::create(&self.root)?;
        let holding = profile.folder.join(HOLDING);
        crate::cloud_actions_host_apply::files::private_dir(&holding)?;
        crate::browser_relay_download::holding(&holding);
        let arguments = chrome_arguments(&profile.folder, has_display(&self.environment));
        let mut process = process::Chrome::spawn(&self.chrome, &arguments, &self.environment)?;
        match wait_for_socket(&profile.folder, &mut process) {
            Ok(upstream) => Ok(Running {
                process,
                upstream,
                _profile: profile,
            }),
            Err(error) => {
                process.stop();
                Err(error)
            }
        }
    }
}

fn wait_for_socket(profile: &Path, process: &mut process::Chrome) -> io::Result<Upstream> {
    let started = Instant::now();
    while started.elapsed() < START_LIMIT {
        let written = fs::read_to_string(profile.join(PORT_FILE)).unwrap_or_default();
        if let Some(upstream) = socket_from(&written) {
            return Ok(upstream);
        }
        if process.exited() {
            return Err(io::Error::other("the browser exited while starting"));
        }
        std::thread::sleep(POLL);
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "the browser did not open its debugging port",
    ))
}

impl StartedBrowser for GuardBrowser {
    fn start(&self) -> io::Result<Upstream> {
        let mut state = self.lock_state();
        match &mut *state {
            State::Closed => return Err(io::Error::other("the browser session is over")),
            State::Running(running) => {
                if !running.process.exited() {
                    return Ok(running.upstream.clone());
                }
            }
            State::Idle => {}
        }
        let started = self.launch();
        if let Err(error) = &started {
            crate::runtime_output::stderr_line(format_args!(
                "hol-guard mcp-relay: Guard could not start the browser: {error}"
            ));
        }
        let running = started?;
        let upstream = running.upstream.clone();
        *state = State::Running(running);
        Ok(upstream)
    }

    fn finished(&self) {
        let mut state = self.lock_state();
        if matches!(*state, State::Running(_)) {
            *state = State::Idle;
        }
    }

    fn holding_folder(&self) -> Option<PathBuf> {
        match &*self.lock_state() {
            State::Running(running) => Some(running._profile.folder.join(HOLDING)),
            State::Idle | State::Closed => None,
        }
    }
}

#[cfg(unix)]
mod process {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::io;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;

    use super::{POLL, STOP_LIMIT};

    /// Puts the two ends of the debugging pipe on the descriptors Chrome reads and writes it on
    /// (3 and 4) and becomes Chrome, so the child's process id is Chrome's.
    const PIPE_ON_3_AND_4: &str = r#"exec "$0" "$@" 3<&0 4>&1 0</dev/null 1>/dev/null 2>/dev/null"#;

    pub(super) struct Chrome(Child);

    impl Chrome {
        pub(super) fn spawn(
            chrome: &Path,
            arguments: &[OsString],
            environment: &BTreeMap<String, String>,
        ) -> io::Result<Self> {
            Command::new("/bin/sh")
                .arg("-c")
                .arg(PIPE_ON_3_AND_4)
                .arg(chrome)
                .args(arguments)
                .env_clear()
                .envs(environment)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map(Self)
        }

        pub(super) fn exited(&mut self) -> bool {
            !matches!(self.0.try_wait(), Ok(None))
        }

        #[cfg(test)]
        pub(super) fn close_pipe(&mut self) {
            drop(self.0.stdin.take());
        }

        /// Asks Chrome to quit, then kills it. The child is not reaped before its signal is
        /// sent, so the process id is still its own.
        pub(super) fn stop(&mut self) {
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
mod process {
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::io;
    use std::path::Path;
    use std::time::Duration;

    use guard_runtime_windows_process::{spawn_owned_browser_child, ManagedChild};

    use super::STOP_LIMIT;

    pub(super) struct Chrome(ManagedChild);

    impl Chrome {
        /// Chrome gets this process's own environment, which the driver's is built from.
        pub(super) fn spawn(
            chrome: &Path,
            arguments: &[OsString],
            _environment: &BTreeMap<String, String>,
        ) -> io::Result<Self> {
            let arguments: Vec<&OsStr> = arguments.iter().map(OsString::as_os_str).collect();
            spawn_owned_browser_child(chrome, &arguments).map(Self)
        }

        pub(super) fn exited(&mut self) -> bool {
            let waited = self.0.wait_success_with_timeout(Duration::ZERO);
            !matches!(waited, Err(error) if error.kind() == io::ErrorKind::TimedOut)
        }

        pub(super) fn stop(&mut self) {
            let _ = self.0.terminate_with_timeout(STOP_LIMIT);
        }
    }
}

#[cfg(test)]
#[path = "mcp_relay_started_browser_tests.rs"]
mod tests;
