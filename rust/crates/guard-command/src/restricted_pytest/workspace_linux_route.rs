//! Who mounts the workspace's overlay on this host, and why none can.
//!
//! Bubblewrap mounts it where it has `--overlay` (0.11 and later). Older
//! releases build the same box without one, so there the runtime mounts the
//! overlay itself, in a user and mount namespace of its own, gives up every
//! capability and becomes bubblewrap, which binds the result at the
//! workspace's path. The box, the upper layer and the check of what it
//! recorded are the same either way.

use super::*;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The runtime mode that mounts the overlays and then becomes bubblewrap:
/// `overlay-box (<lower> <upper> <work> <merged>)+ -- <bwrap> <argument>…`.
pub const OVERLAY_BOX_VERB: &str = "overlay-box";
const PROBE_SECONDS: u64 = 5;
/// What the probe leaves behind, one of each kind of change an upper layer
/// has to record.
const PROBE_SCRIPT: &str = "echo x > new && rm gone && rm -rf d && mkdir d";

/// Who mounts the overlays of a launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Route {
    Backend,
    /// The runtime at this path, before it becomes the backend.
    Runtime(PathBuf),
}

/// Why this host cannot start the workspace sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoxOutage {
    BackendMissing,
    BackendUntrusted,
    /// AppArmor takes every right from a namespace the backend makes.
    AppArmor,
    /// The kernel lets no ordinary user make a namespace.
    NamespacesOff,
    /// The backend starts a box, and AppArmor keeps the runtime from mounting
    /// the overlay the backend cannot mount.
    OverlayNeedsBackend,
    NoOverlay,
    BackendFailed,
}

impl BoxOutage {
    pub fn code(self) -> &'static str {
        match self {
            Self::BackendMissing => "bubblewrap_missing",
            Self::BackendUntrusted => "bubblewrap_untrusted",
            Self::AppArmor => "blocked_by_apparmor",
            Self::NamespacesOff => "user_namespaces_off",
            Self::OverlayNeedsBackend => "bubblewrap_without_overlay",
            Self::NoOverlay => "no_overlay",
            Self::BackendFailed => "bubblewrap_failed",
        }
    }

    pub fn sentence(self) -> &'static str {
        match self {
            Self::BackendMissing => "bubblewrap (bwrap) is not installed in /usr/bin or /bin",
            Self::BackendUntrusted => {
                "bubblewrap (bwrap) is not a system program that only root can change"
            }
            Self::AppArmor => {
                "AppArmor blocks bubblewrap from making a user namespace; an administrator can \
                 load the distribution's bwrap profile"
            }
            Self::NamespacesOff => "this system does not let ordinary users make a user namespace",
            Self::OverlayNeedsBackend => {
                "this bubblewrap cannot mount an overlay and AppArmor blocks Guard from mounting \
                 one; bubblewrap 0.11 or later can"
            }
            Self::NoOverlay => "this system does not let an ordinary user mount an overlay",
            Self::BackendFailed => "bubblewrap could not start a box on this system",
        }
    }
}

/// The route this host can take, probed once per process.
pub(super) fn route() -> Option<&'static Route> {
    static ROUTE: OnceLock<Option<Route>> = OnceLock::new();
    ROUTE
        .get_or_init(|| {
            if !cfg!(target_os = "linux") {
                return None;
            }
            let (_, bwrap) = select_backend("linux", None, "/usr/bin:/bin").ok()?;
            probe(&bwrap, runtime().as_deref())
        })
        .as_ref()
}

/// The only programs [`OVERLAY_BOX_VERB`] becomes, whoever asks.
const OVERLAY_BACKENDS: [&str; 2] = ["/usr/bin/bwrap", "/bin/bwrap"];

/// Whether `program` is spelled as a backend a box may be started with.
pub fn is_overlay_backend(program: &str) -> bool {
    OVERLAY_BACKENDS.contains(&program)
}

/// The file behind such a spelling, under the check every backend passes: a
/// system program that only root can change.
pub fn trusted_overlay_backend(program: &str) -> Option<PathBuf> {
    is_overlay_backend(program)
        .then(|| trusted_backend_executable(Path::new(program)))
        .flatten()
}

/// Why `route` found none; `None` where it found one. Only a status asks, so
/// the probes that tell the causes apart cost no launch anything.
pub fn box_outage() -> Option<BoxOutage> {
    if route().is_some() {
        return None;
    }
    let Ok((_, bwrap)) = select_backend("linux", None, "/usr/bin:/bin") else {
        let present = OVERLAY_BACKENDS
            .iter()
            .any(|path| Path::new(path).symlink_metadata().is_ok());
        return Some(if present {
            BoxOutage::BackendUntrusted
        } else {
            BoxOutage::BackendMissing
        });
    };
    let mut bare = base_argv(&bwrap, &[]);
    bare.extend(["--", "/bin/sh", "-c", ":"].map(str::to_owned));
    let setting = |path: &str| {
        fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok())
    };
    Some(cause(succeeds(&bare) == Some(true), setting))
}

/// The cause, from whether the backend starts a box with no overlay and from
/// what the kernel's settings say.
fn cause(starts: bool, setting: impl Fn(&str) -> Option<u64>) -> BoxOutage {
    let apparmor = setting("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == Some(1);
    let off = setting("/proc/sys/user/max_user_namespaces") == Some(0)
        || setting("/proc/sys/kernel/unprivileged_userns_clone") == Some(0);
    match (starts, off, apparmor) {
        (false, true, _) => BoxOutage::NamespacesOff,
        (false, false, true) => BoxOutage::AppArmor,
        (false, false, false) => BoxOutage::BackendFailed,
        (true, _, true) => BoxOutage::OverlayNeedsBackend,
        (true, _, false) => BoxOutage::NoOverlay,
    }
}

/// This process's own program, when it is the runtime: any other program that
/// links this code has no such mode.
fn runtime() -> Option<PathBuf> {
    let program = std::env::current_exe().ok()?;
    let named = program
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("hol-guard"));
    (named && program.is_file()).then_some(program)
}

/// The first route whose upper layer records every kind of change.
pub(super) fn probe(bwrap: &Path, runtime: Option<&Path>) -> Option<Route> {
    let routes = std::iter::once(Route::Backend)
        .chain(runtime.map(|runtime| Route::Runtime(runtime.to_path_buf())));
    routes.into_iter().find(|route| works(bwrap, route))
}

fn works(bwrap: &Path, route: &Route) -> bool {
    let Some(root) = probe_root() else {
        return false;
    };
    let result = run_probe(bwrap, route, &root);
    remove_overlay_root(&root);
    result == Some(true)
}

fn probe_root() -> Option<PathBuf> {
    let root = Path::new(OVERLAY_PARENT).join(format!(
        "hol-guard-overlay-probe-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos()
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&root).ok()?;
    Some(root)
}

fn run_probe(bwrap: &Path, route: &Route, root: &Path) -> Option<bool> {
    let (lower, upper, work) = (root.join("lower"), root.join("upper"), root.join("work"));
    for directory in [&lower, &upper, &work, &lower.join("d")] {
        std::fs::create_dir_all(directory).ok()?;
    }
    std::fs::write(lower.join("d/old"), b"").ok()?;
    std::fs::write(lower.join("gone"), b"").ok()?;
    let mut overlays = Overlays::new(Some(route));
    let mut argv = base_argv(bwrap, &[]);
    let lower_text = lower.to_string_lossy().into_owned();
    argv.extend(overlays.mount(&lower_text, &upper, &work));
    argv.extend(["--chdir", &lower_text, "--", "/bin/sh", "-c", PROBE_SCRIPT].map(str::to_owned));
    let ran = succeeds(&overlays.launched(argv))?;
    Some(ran && workspace_overlay::probe_changes(&upper)?)
}

/// Whether `argv` exits 0 within the probe's time.
fn succeeds(argv: &[String]) -> Option<bool> {
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(PROBE_SECONDS);
    loop {
        if let Some(status) = child.try_wait().ok()? {
            return Some(status.success());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The overlays of one launch, mounted by whichever program this host lets.
pub(super) struct Overlays {
    runtime: Option<PathBuf>,
    mounts: Vec<String>,
}

impl Overlays {
    /// With no known route the backend is asked, which then says itself what
    /// it cannot do.
    pub(super) fn new(route: Option<&Route>) -> Self {
        let runtime = match route {
            Some(Route::Runtime(runtime)) => Some(runtime.clone()),
            Some(Route::Backend) | None => None,
        };
        Self {
            runtime,
            mounts: Vec::new(),
        }
    }

    /// The backend's arguments that put the overlay of `lower` at its path.
    pub(super) fn mount(&mut self, lower: &str, upper: &Path, work: &Path) -> Vec<String> {
        let (upper_text, work) = (upper.to_string_lossy().into_owned(), work.to_string_lossy());
        if self.runtime.is_none() {
            return [
                "--overlay-src",
                lower,
                "--overlay",
                &upper_text,
                &work,
                lower,
            ]
            .map(str::to_owned)
            .to_vec();
        }
        // Beside the upper layer, in the folder only this user can enter. The
        // workspace's own path stays as it is until the box is built, so every
        // other mount is made from the same files as with the backend's own.
        let merged = upper
            .with_file_name("merged")
            .to_string_lossy()
            .into_owned();
        self.mounts.extend([
            lower.to_owned(),
            upper_text,
            work.into_owned(),
            merged.clone(),
        ]);
        vec!["--bind".to_owned(), merged, lower.to_owned()]
    }

    /// The program to start for the backend's whole argv.
    pub(super) fn launched(self, argv: Vec<String>) -> Vec<String> {
        let Some(runtime) = self.runtime.filter(|_| !self.mounts.is_empty()) else {
            return argv;
        };
        let mut launched = vec![
            runtime.to_string_lossy().into_owned(),
            OVERLAY_BOX_VERB.to_owned(),
        ];
        launched.extend(self.mounts);
        launched.push("--".to_owned());
        launched.extend(argv);
        launched
    }
}

#[cfg(test)]
#[path = "workspace_linux_route_tests.rs"]
mod tests;
