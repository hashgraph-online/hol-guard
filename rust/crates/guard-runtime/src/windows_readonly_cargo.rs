//! The cargo launch of the Windows read-only backend.
//!
//! A contained `cargo build|check|test` runs the crate's own Rust toolchain
//! from a copy of its sysroot placed beside the snapshot, with a private home,
//! a private target folder, no network, and the system's MSVC linker and
//! libraries, which an all-users install lets the container read.
use super::{canonical, first_on_path, Launch, NodeBuild};
use guard_command::pretool::windows_workspace::cargo_step;
use guard_command::restricted_command::RestrictedPytestError;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// What the container needs on top of the workspace copy.
pub(super) struct CargoLaunch {
    pub(super) sysroot: PathBuf,
    /// The staged program, relative to the copy of `sysroot`.
    pub(super) program: PathBuf,
    pub(super) host: &'static str,
    pub(super) environment: Vec<(OsString, OsString)>,
}

const UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";
const MAX_SETTINGS_BYTES: u64 = 64 * 1024;

fn unavailable(message: &str) -> RestrictedPytestError {
    super::error(UNAVAILABLE, message)
}

/// The Rust host triple of this machine, which the toolchain must share:
/// the container runs the compiler natively.
pub(crate) fn host_triple() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64-pc-windows-msvc"),
        "aarch64" => Some("aarch64-pc-windows-msvc"),
        _ => None,
    }
}

pub(super) fn named(executable: &str) -> bool {
    Path::new(executable)
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("cargo.exe"))
}

/// The sysroot a `cargo.exe` belongs to, when it is the toolchain's own
/// program: `bin\cargo.exe` beside `bin\rustc.exe`, over a standard library
/// for this machine's host. A rustup proxy has none of that.
fn sysroot_of(cargo: &Path) -> Option<PathBuf> {
    let bin = cargo.parent()?;
    if !bin.file_name()?.eq_ignore_ascii_case("bin") || !bin.join("rustc.exe").is_file() {
        return None;
    }
    let sysroot = bin.parent()?;
    sysroot
        .join("lib")
        .join("rustlib")
        .join(host_triple()?)
        .join("lib")
        .is_dir()
        .then(|| sysroot.to_path_buf())
}

fn plain_toolchain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

/// The settings rustup keeps: the default toolchain, and whether a directory
/// override covers `workspace`, which would pick another toolchain.
fn settings(rustup_home: &Path, workspace: &Path) -> Result<Option<String>, RestrictedPytestError> {
    let file = rustup_home.join("settings.toml");
    let Ok(metadata) = std::fs::metadata(&file) else {
        return Ok(None);
    };
    if !metadata.is_file() || metadata.len() > MAX_SETTINGS_BYTES {
        return Err(unavailable("The Rust toolchain settings are unreadable."));
    }
    let text = std::fs::read_to_string(&file)
        .map_err(|_| unavailable("The Rust toolchain settings are unreadable."))?;
    let covered = |key: &str| {
        let key = key.replace("\\\\", "\\").replace('/', "\\").to_lowercase();
        let key = key.trim_end_matches('\\');
        let ancestors = workspace.ancestors().map(|path| {
            path.to_string_lossy()
                .replace('/', "\\")
                .to_lowercase()
                .trim_end_matches('\\')
                .to_owned()
        });
        let found: Vec<String> = ancestors.collect();
        found.iter().any(|path| path == key)
    };
    let (mut section, mut default) = (String::new(), None);
    for line in text.lines().map(str::trim) {
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            section = name.trim().to_owned();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim().trim_matches('"'), value.trim().trim_matches('"'));
        match section.as_str() {
            "" if key == "default_toolchain" => default = Some(value.to_owned()),
            "overrides" if covered(key) => {
                return Err(unavailable(
                    "A rustup directory override picks this workspace's toolchain.",
                ))
            }
            _ => {}
        }
    }
    Ok(default)
}

/// The toolchain's own `cargo.exe` for the command `cargo [+toolchain] ...`
/// found on `search_path`. A rustup proxy is resolved to the toolchain it
/// would pick, from the settings rustup keeps and never by running it, since
/// the proxy installs a missing toolchain from the network.
pub(crate) fn resolve(
    search_path: &str,
    toolchain: Option<&str>,
    workspace: &Path,
) -> Result<PathBuf, RestrictedPytestError> {
    let found = first_on_path(&["cargo.exe".to_owned()], search_path)
        .and_then(|path| canonical(&path))
        .ok_or_else(|| unavailable("The Rust toolchain could not be resolved."))?;
    if toolchain.is_none() && sysroot_of(&found).is_some() {
        return Ok(found);
    }
    let host = host_triple().ok_or_else(|| unavailable("This machine has no Rust host."))?;
    let rustup_home = match std::env::var_os("RUSTUP_HOME") {
        Some(home) if Path::new(&home).is_absolute() => PathBuf::from(home),
        _ => found
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|home| home.join(".rustup"))
            .ok_or_else(|| unavailable("The Rust toolchain could not be resolved."))?,
    };
    let default = settings(&rustup_home, workspace)?;
    let from_environment = std::env::var("RUSTUP_TOOLCHAIN").ok();
    let name = toolchain
        .map(str::to_owned)
        .or(from_environment)
        .or(default)
        .filter(|name| plain_toolchain(name))
        .ok_or_else(|| unavailable("The Rust toolchain could not be resolved."))?;
    let toolchains = rustup_home.join("toolchains");
    for candidate in [name.clone(), format!("{name}-{host}")] {
        let cargo = toolchains.join(&candidate).join("bin").join("cargo.exe");
        if let Some(cargo) = canonical(&cargo) {
            if sysroot_of(&cargo).is_some() && cargo.starts_with(&toolchains) {
                return Ok(cargo);
            }
        }
    }
    Err(unavailable(
        "The Rust toolchain is not installed for this machine's host.",
    ))
}

/// The toolchain files a run does not need: debug symbols, documentation, and
/// standard libraries of other targets.
pub(super) fn withheld(host: &'static str) -> impl Fn(&Path) -> bool {
    move |relative: &Path| {
        let parts: Vec<String> = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().to_lowercase())
            .collect();
        if relative
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("pdb"))
        {
            return true;
        }
        match parts.as_slice() {
            [first, ..] if matches!(first.as_str(), "share" | "etc" | "libexec") => true,
            [first, second, target, ..] if first == "lib" && second == "rustlib" => target != host,
            _ => false,
        }
    }
}

/// Newest entry of `directory` for which `usable` holds, comparing names as
/// dotted numbers.
fn newest(directory: &Path, usable: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let key = |name: &str| -> Vec<u64> {
        name.split(|c: char| !c.is_ascii_digit())
            .filter_map(|part| part.parse().ok())
            .collect()
    };
    let mut entries: Vec<(Vec<u64>, PathBuf)> = std::fs::read_dir(directory)
        .ok()?
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| (key(&entry.file_name().to_string_lossy()), entry.path()))
        .collect();
    entries.sort_by(|a, b| b.0.cmp(&a.0));
    entries
        .into_iter()
        .map(|(_, path)| path)
        .find(|path| usable(path))
}

/// The directory holding the system's `link.exe` for `host` and the library
/// folders it links against, from an all-users Visual Studio and Windows SDK.
pub(super) fn linker(host: &str) -> Option<(PathBuf, Vec<PathBuf>)> {
    let (tools_host, arch) = if host.starts_with("aarch64") {
        ("HostARM64", "arm64")
    } else {
        ("Hostx64", "x64")
    };
    let roots = guard_runtime_windows_process::trusted_install_roots();
    let mut found = None;
    'search: for root in &roots {
        let studio = root.join("Microsoft Visual Studio");
        let Ok(years) = std::fs::read_dir(&studio) else {
            continue;
        };
        for year in years.flatten().filter(|entry| entry.path().is_dir()) {
            let Ok(editions) = std::fs::read_dir(year.path()) else {
                continue;
            };
            for edition in editions.flatten() {
                let msvc = edition.path().join("VC").join("Tools").join("MSVC");
                let version = newest(&msvc, |version| {
                    version
                        .join("bin")
                        .join(tools_host)
                        .join(arch)
                        .join("link.exe")
                        .is_file()
                        && version.join("lib").join(arch).is_dir()
                });
                if let Some(version) = version {
                    found = Some(version);
                    break 'search;
                }
            }
        }
    }
    let version = found?;
    let mut libraries = vec![version.join("lib").join(arch)];
    let sdk = roots.iter().find_map(|root| {
        newest(&root.join("Windows Kits").join("10").join("Lib"), |sdk| {
            sdk.join("ucrt").join(arch).is_dir() && sdk.join("um").join(arch).is_dir()
        })
    })?;
    libraries.push(sdk.join("ucrt").join(arch));
    libraries.push(sdk.join("um").join(arch));
    Some((version.join("bin").join(tools_host).join(arch), libraries))
}

fn environment(linker_directory: &Path, libraries: &[PathBuf]) -> Vec<(OsString, OsString)> {
    let staged = guard_contained_process::ENVIRONMENT_FOLDER;
    let temp = guard_contained_process::TEMPORARY_FOLDER;
    let mut environment: Vec<(OsString, OsString)> = super::INHERITED_ENVIRONMENT
        .iter()
        .filter(|name| !name.starts_with("PYTHON"))
        .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(name), value)))
        .collect();
    let mut path = vec![
        PathBuf::from(format!("{staged}\\bin")),
        linker_directory.to_path_buf(),
    ];
    if let Some(root) = std::env::var_os("SystemRoot") {
        let root = PathBuf::from(root);
        path.push(root.join("System32"));
        path.push(root);
    }
    if let Ok(path) = std::env::join_paths(path) {
        environment.push(("PATH".into(), path));
    }
    if let Ok(libraries) = std::env::join_paths(libraries) {
        environment.push(("LIB".into(), libraries));
    }
    for (name, value) in [
        ("RUSTC", format!("{staged}\\bin\\rustc.exe")),
        ("RUSTDOC", format!("{staged}\\bin\\rustdoc.exe")),
        ("CARGO_HOME", format!("{temp}\\cargo-home")),
        ("CARGO_TARGET_DIR", format!("{temp}\\target")),
        ("CARGO_NET_OFFLINE", "true".to_owned()),
        ("CARGO_INCREMENTAL", "0".to_owned()),
        ("CARGO_TERM_PROGRESS_WHEN", "never".to_owned()),
    ] {
        environment.push((name.into(), value.into()));
    }
    environment
}

/// The launch a plan's `cargo.exe` command stands for, after the same
/// admission the hook applied: the words are a local build, check or test,
/// the toolchain is installed beside this machine's host, and the crate needs
/// no registry or Git source.
pub(super) fn launch(
    workspace: PathBuf,
    cwd: PathBuf,
    timeout: u64,
    executable: &str,
    rest: &[String],
) -> Result<Launch, RestrictedPytestError> {
    let invalid = || super::error(super::INVALID, "Invalid protected evaluation launch.");
    let cargo = canonical(Path::new(executable)).ok_or_else(invalid)?;
    let sysroot = sysroot_of(&cargo).ok_or_else(invalid)?;
    // The toolchain is an installed tree of its own, never part of the work.
    if sysroot.starts_with(&workspace) || workspace.starts_with(&sysroot) {
        return Err(invalid());
    }
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    cargo_step::arguments_admitted(&words).ok_or_else(invalid)?;
    cargo_step::workspace_admitted(&words, &cwd, &workspace).ok_or_else(invalid)?;
    let host = host_triple().ok_or_else(invalid)?;
    let (linker_directory, libraries) = linker(host)
        .ok_or_else(|| unavailable("The Visual Studio build tools could not be found."))?;
    let relative = cargo.strip_prefix(&sysroot).map_err(|_| invalid())?;
    if relative
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(invalid());
    }
    Ok(Launch {
        workspace,
        cwd,
        timeout: Duration::from_secs(timeout),
        executable: cargo.clone(),
        arguments: rest.iter().map(OsString::from).collect(),
        node: false,
        build: Some(NodeBuild {
            dependencies: Vec::new(),
            outputs: Vec::new(),
        }),
        environment: None,
        outside_environment: None,
        environment_binaries: None,
        environment_interpreter: None,
        workspace_writes: true,
        python_path: None,
        cargo: Some(CargoLaunch {
            sysroot,
            program: relative.to_path_buf(),
            host,
            environment: environment(&linker_directory, &libraries),
        }),
    })
}

#[cfg(test)]
#[path = "windows_readonly_cargo_tests.rs"]
mod tests;
