//! The go launch of the Windows read-only backend.
//!
//! A contained `go build|test|vet` runs the Go toolchain found on `PATH` from
//! a copy of its root placed beside the snapshot, with the user's `go env`
//! file ignored, no module proxy, no toolchain download, no cgo, and a private
//! build cache, module cache and `GOPATH` in the run's temporary folder.
use super::{canonical, first_on_path, Launch, NodeBuild};
use guard_command::pretool::windows_workspace::go_step;
use guard_command::restricted_command::RestrictedPytestError;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

const UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";

/// The program a staged Go root starts, relative to the root.
pub(super) const PROGRAM: &str = "bin\\go.exe";

/// The Go `GOOS_GOARCH` tool folders this build of Guard can start, its own
/// first. An x64 Guard on an ARM64 machine runs under emulation and starts
/// the ARM64 Go the machine has natively; an ARM64 Guard never starts x64
/// tools, which fail inside the container under emulation.
fn runnable_tools() -> &'static [&'static str] {
    match std::env::consts::ARCH {
        "x86_64" => &["windows_amd64", "windows_arm64"],
        "aarch64" => &["windows_arm64"],
        _ => &[],
    }
}

/// The tool folder of the Go root that this build of Guard can start.
fn tools_of(root: &Path) -> Option<&'static str> {
    runnable_tools().iter().copied().find(|tools| {
        root.join("pkg")
            .join("tool")
            .join(tools)
            .join("compile.exe")
            .is_file()
    })
}

pub(super) fn named(executable: &str) -> bool {
    Path::new(executable)
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("go.exe"))
}

/// The Go root a `go.exe` belongs to, when it is the distribution's own
/// program: `bin\go.exe` over a standard library and compiler tools this
/// build of Guard can start. A shim or wrapper has none of that.
fn root_of(go: &Path) -> Option<PathBuf> {
    let bin = go.parent()?;
    if !bin.file_name()?.eq_ignore_ascii_case("bin") {
        return None;
    }
    let root = bin.parent()?;
    (root.join("src").join("runtime").is_dir() && tools_of(root).is_some())
        .then(|| root.to_path_buf())
}

/// The distribution's own `go.exe` found on `search_path`.
pub(crate) fn resolve(search_path: &str) -> Result<PathBuf, RestrictedPytestError> {
    let unavailable = || super::error(UNAVAILABLE, "The Go toolchain could not be resolved.");
    let found = first_on_path(&["go.exe".to_owned()], search_path)
        .and_then(|path| canonical(&path))
        .ok_or_else(unavailable)?;
    root_of(&found).ok_or_else(unavailable)?;
    Ok(found)
}

/// The Go root files a run does not need: the distribution's own tests,
/// documentation and tools for other machines.
pub(super) fn withheld(tools: &'static str) -> impl Fn(&Path) -> bool {
    move |relative: &Path| {
        let parts: Vec<String> = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().to_lowercase())
            .collect();
        if parts.iter().any(|part| part == "testdata") {
            return true;
        }
        if parts.first().is_some_and(|first| first == "src")
            && parts.last().is_some_and(|last| last.ends_with("_test.go"))
        {
            return true;
        }
        match parts.as_slice() {
            [first, ..] if matches!(first.as_str(), "test" | "doc" | "misc" | "api") => true,
            [first, second, target, ..] if first == "pkg" && second == "tool" => target != tools,
            _ => false,
        }
    }
}

fn environment() -> Vec<(OsString, OsString)> {
    let staged = guard_contained_process::ENVIRONMENT_FOLDER;
    let temp = guard_contained_process::TEMPORARY_FOLDER;
    let mut environment: Vec<(OsString, OsString)> = super::INHERITED_ENVIRONMENT
        .iter()
        .filter(|name| !name.starts_with("PYTHON"))
        .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(name), value)))
        .collect();
    let mut path = vec![PathBuf::from(format!("{staged}\\bin"))];
    if let Some(root) = std::env::var_os("SystemRoot") {
        let root = PathBuf::from(root);
        path.push(root.join("System32"));
        path.push(root);
    }
    if let Ok(path) = std::env::join_paths(path) {
        environment.push(("PATH".into(), path));
    }
    for (name, value) in [
        ("GOROOT", staged.to_owned()),
        ("GOENV", "off".to_owned()),
        // At most four builds at once: go.exe, its compilers and the test
        // binaries stay well under the container's process limit on any host.
        ("GOFLAGS", "-mod=readonly -p=4".to_owned()),
        ("GOTOOLCHAIN", "local".to_owned()),
        ("GOPROXY", "off".to_owned()),
        ("GOSUMDB", "off".to_owned()),
        ("GOWORK", "off".to_owned()),
        ("GOTELEMETRY", "off".to_owned()),
        ("CGO_ENABLED", "0".to_owned()),
        ("GOCACHE", format!("{temp}\\go-build")),
        ("GOMODCACHE", format!("{temp}\\go-mod")),
        ("GOPATH", format!("{temp}\\go-path")),
    ] {
        environment.push((name.into(), value.into()));
    }
    environment
}

/// The launch a plan's `go.exe` command stands for, after the same admission
/// the hook applied: the words are a local build, test or vet, and the module
/// requires nothing from outside the root.
pub(super) fn launch(
    workspace: PathBuf,
    cwd: PathBuf,
    timeout: u64,
    executable: &str,
    rest: &[String],
) -> Result<Launch, RestrictedPytestError> {
    let invalid = || super::error(super::INVALID, "Invalid protected evaluation launch.");
    let go = canonical(Path::new(executable)).ok_or_else(invalid)?;
    let root = root_of(&go).ok_or_else(invalid)?;
    // The toolchain is an installed tree of its own, never part of the work.
    if root.starts_with(&workspace) || workspace.starts_with(&root) {
        return Err(invalid());
    }
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    go_step::arguments_admitted(&words).ok_or_else(invalid)?;
    go_step::workspace_admitted(&cwd, &workspace).ok_or_else(invalid)?;
    super::cargo::builds_start()?;
    let tools = tools_of(&root).ok_or_else(invalid)?;
    if go.strip_prefix(&root).ok() != Some(Path::new(PROGRAM)) {
        return Err(invalid());
    }
    Ok(Launch {
        workspace,
        cwd,
        timeout: Duration::from_secs(timeout),
        executable: go,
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
        settings: Vec::new(),
        cargo: None,
        go: Some(GoLaunch {
            root,
            tools,
            environment: environment(),
        }),
        python: None,
    })
}

/// What the container needs on top of the workspace copy.
pub(super) struct GoLaunch {
    pub(super) root: PathBuf,
    pub(super) tools: &'static str,
    pub(super) environment: Vec<(OsString, OsString)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_staged_root_leaves_out_tests_docs_and_other_machines_tools() {
        let withhold = withheld("windows_amd64");
        for path in [
            "test\\fixedbugs\\x.go",
            "doc\\go_spec.html",
            "src\\strings\\strings_test.go",
            "src\\crypto\\tls\\testdata\\key.pem",
            "pkg\\tool\\linux_amd64\\compile",
        ] {
            assert!(withhold(Path::new(path)), "{path}");
        }
        for path in [
            "bin\\go.exe",
            "src\\strings\\strings.go",
            "src\\testing\\testing.go",
            "pkg\\tool\\windows_amd64\\compile.exe",
            "pkg\\include\\textflag.h",
            "VERSION",
        ] {
            assert!(!withhold(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn the_environment_cuts_the_network_and_ignores_the_users_go_settings() {
        let environment = environment();
        let value = |name: &str| {
            environment
                .iter()
                .rev()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.to_string_lossy().into_owned())
        };
        assert_eq!(value("GOENV").as_deref(), Some("off"));
        assert_eq!(value("GOPROXY").as_deref(), Some("off"));
        assert_eq!(value("GOTOOLCHAIN").as_deref(), Some("local"));
        assert_eq!(value("GOFLAGS").as_deref(), Some("-mod=readonly -p=4"));
        assert_eq!(value("CGO_ENABLED").as_deref(), Some("0"));
        assert!(value("GOCACHE")
            .is_some_and(|cache| cache.starts_with(guard_contained_process::TEMPORARY_FOLDER)));
    }

    #[test]
    fn a_go_exe_without_a_distribution_around_it_is_no_toolchain() {
        let temp = tempfile::tempdir().unwrap();
        let bin = temp.path().join("shims");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("go.exe"), b"").unwrap();
        assert!(root_of(&bin.join("go.exe")).is_none());
        let root = temp.path().join("go");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("src").join("runtime")).unwrap();
        let tools = root.join("pkg").join("tool").join(runnable_tools()[0]);
        std::fs::create_dir_all(&tools).unwrap();
        std::fs::write(root.join("bin").join("go.exe"), b"").unwrap();
        assert!(root_of(&root.join("bin").join("go.exe")).is_none());
        std::fs::write(tools.join("compile.exe"), b"").unwrap();
        assert_eq!(root_of(&root.join("bin").join("go.exe")), Some(root));
    }

    #[test]
    fn an_x64_guard_on_arm_starts_the_arm64_go_and_never_the_reverse() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("go");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("src").join("runtime")).unwrap();
        std::fs::write(root.join("bin").join("go.exe"), b"").unwrap();
        // A Go that has only the other machine's tools.
        let other = match std::env::consts::ARCH {
            "x86_64" => "windows_arm64",
            _ => "windows_amd64",
        };
        let tools = root.join("pkg").join("tool").join(other);
        std::fs::create_dir_all(&tools).unwrap();
        std::fs::write(tools.join("compile.exe"), b"").unwrap();
        let found = root_of(&root.join("bin").join("go.exe"));
        if std::env::consts::ARCH == "x86_64" {
            assert_eq!(found, Some(root.clone()));
            assert_eq!(tools_of(&root), Some("windows_arm64"));
        } else {
            assert_eq!(found, None);
        }
    }
}
