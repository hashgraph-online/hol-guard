//! Windows backend for the read-only Python and Node evaluation profiles, and
//! the `contained-readonly-windows` entry the local Node tool profiles share
//! (`windows_node_build`).
//!
//! The resident plans `python <script>` / `python -c` launches for an
//! interpreter installed under a trusted install root or copied from a
//! complete install of the user's own (`windows_readonly_python`), `node <script>` /
//! `node -e` launches for an installed Node.js runtime, and the
//! `contained-readonly-windows` entry runs the plan inside the LPAC snapshot
//! runner: a credential-filtered copy of the workspace, private HOME/TEMP, no
//! network capability and a kill-on-close job. The live workspace and the
//! user profile are never granted to the container.
use guard_command::contained_argv::{
    inline_eval, node_runtime_args, node_script_index, python_runtime_args,
};
use guard_command::contained_stage_clock::{self as clock, Stage};
use guard_command::restricted_command::{normalized_command, RestrictedPytestError};
use guard_contained_process::ReadonlyStep;
use regex::Regex;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

pub(crate) const PROFILE: &str = "python-eval-readonly-v1";
pub(crate) const NODE_PROFILE: &str = "node-eval-readonly-v1";
pub(crate) const BACKEND: &str = "windows-appcontainer";
pub(crate) const COMMAND: &str = "contained-readonly-windows";
const INVALID: &str = "inline_eval_invalid_command";
const UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";
const MAX_TIMEOUT_SECONDS: u64 = 86_400;
const MAX_ENTRIES: usize = 20_000;
const MAX_BYTES: usize = 256 * 1024 * 1024;
const OUTPUT_CAP: usize = 1024 * 1024;
/// A build's installed dependencies; a mid-sized Vite app is well below.
const MAX_DEPENDENCY_ENTRIES: usize = 200_000;
const MAX_DEPENDENCY_BYTES: usize = 2 * 1024 * 1024 * 1024;
/// Directories that never enter a snapshot, whatever the run keeps: never
/// needed by an installed interpreter and often large, and `.git` may hold
/// remote credentials in its config. A run is allowed to name the virtual
/// environment it needs, so this list is what naming one must never drag in
/// with it.
const WITHHELD_DIRECTORIES: [&str; 3] = [".git", "node_modules", "__pycache__"];
/// Withheld unless it is the environment the run was launched from, which
/// `keep` names. A `.venv` nested inside that one is still withheld.
const ENVIRONMENT_DIRECTORIES: [&str; 1] = [".venv"];
/// Presentation and locale only; nothing here selects code to load. The list
/// lives beside the hook's environment-prefix screen, which has to read the
/// same names as the ones a contained run keeps.
const INHERITED_ENVIRONMENT: [&str; 22] = guard_command::contained_argv::WINDOWS_SINK_ENVIRONMENT;

fn error(reason_code: &str, message: &str) -> RestrictedPytestError {
    RestrictedPytestError {
        reason_code: reason_code.to_owned(),
        message: message.to_owned(),
    }
}

/// `canonicalize` returns verbatim paths; callers and Python use drive paths.
pub(crate) fn canonical(path: &Path) -> Option<PathBuf> {
    let resolved = path.canonicalize().ok()?;
    let text = resolved.to_str()?;
    Some(match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => resolved,
    })
}

/// The first `PATH` match, as the shell would run it; a later trusted match
/// is never substituted for an untrusted first one.
pub(crate) fn resolve_executable(
    name: &str,
    search_path: &str,
    workspace: &Path,
) -> Result<PathBuf, RestrictedPytestError> {
    let candidate = Path::new(name);
    if candidate.is_absolute() {
        return python::interpreter(candidate, workspace);
    }
    if candidate.components().count() != 1 {
        return Err(error(
            INVALID,
            "Relative interpreter paths are not supported.",
        ));
    }
    match locate(name, search_path) {
        Some(path) => python::interpreter(&path, workspace),
        None => Err(error(
            UNAVAILABLE,
            "The Python interpreter could not be resolved.",
        )),
    }
}

fn locate(name: &str, search_path: &str) -> Option<PathBuf> {
    let names: Vec<String> = if Path::new(name).extension().is_some() {
        vec![name.to_owned()]
    } else {
        vec![name.to_owned(), format!("{name}.exe")]
    };
    // The shell skips a directory without `python3`, such as a virtualenv's
    // Scripts, so the whole PATH is searched for the exact name first.
    first_on_path(&names, search_path).or_else(|| {
        // Installs ship only `python.exe`; it stands in for a
        // missing `python3`, and PATH order still decides which one.
        name.eq_ignore_ascii_case("python3")
            .then(|| first_on_path(&["python.exe".to_owned()], search_path))
            .flatten()
    })
}

pub(crate) fn first_on_path(names: &[String], search_path: &str) -> Option<PathBuf> {
    std::env::split_paths(search_path)
        .filter(|directory| directory.is_absolute())
        .flat_map(|directory| names.iter().map(move |name| directory.join(name)))
        .find(|path| path.is_file())
}

pub(crate) fn workspace_and_cwd(
    workspace: &Path,
    cwd: &Path,
) -> Result<(PathBuf, PathBuf), RestrictedPytestError> {
    let invalid = || {
        error(
            "pytest_restricted_invalid_workspace",
            "The workspace is not a directory.",
        )
    };
    let workspace = canonical(workspace)
        .filter(|path| path.is_dir())
        .ok_or_else(invalid)?;
    let cwd = canonical(cwd)
        .filter(|path| path.is_dir() && path.starts_with(&workspace))
        .ok_or_else(invalid)?;
    Ok((workspace, cwd))
}

fn python_name(executable: &str) -> bool {
    let name = Path::new(executable)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    stem == "python"
        || stem == "python3"
        || stem.strip_prefix("python3.").is_some_and(|minor| {
            !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Whether a launch starts a Python interpreter, which runs with Winsock:
/// pytest plugins such as anyio import `asyncio`, and `asyncio` creates a
/// socket on import. Every other program keeps LPAC, which refuses sockets.
fn winsock(executable: &Path) -> bool {
    executable.to_str().is_some_and(python_name)
}

fn node_name(executable: &str) -> bool {
    let name = Path::new(executable)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        name.strip_suffix(".exe").unwrap_or(&name),
        "node" | "nodejs"
    )
}

/// The `node` the shell would run: the first `PATH` match, which must be a
/// full Node.js image (`windows_node_build::node_executable`).
fn resolve_node(name: &str, search_path: &str) -> Result<PathBuf, RestrictedPytestError> {
    let candidate = Path::new(name);
    if candidate.is_absolute() {
        return crate::windows_node_build::node_executable(candidate);
    }
    if candidate.components().count() != 1 {
        return Err(error(
            INVALID,
            "Relative interpreter paths are not supported.",
        ));
    }
    let names = if candidate.extension().is_some() {
        vec![name.to_owned()]
    } else {
        vec![name.to_owned(), format!("{name}.exe")]
    };
    let path = first_on_path(&names, search_path)
        .ok_or_else(|| error(UNAVAILABLE, "The Node.js runtime could not be resolved."))?;
    crate::windows_node_build::node_executable(&path)
}

fn plan_inline(input: &Value) -> Result<Value, RestrictedPytestError> {
    let invalid = || error(INVALID, "Protected evaluation requires direct inline argv.");
    let command: Vec<String> = input
        .get("command")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(invalid)?;
    let path = |key: &str| input.get(key).and_then(Value::as_str).map(PathBuf::from);
    let (workspace, cwd) = workspace_and_cwd(
        &path("workspace").ok_or_else(invalid)?,
        &path("cwd").ok_or_else(invalid)?,
    )?;
    let argv = normalized_command(&command)?;
    let node = node_name(&argv[0]);
    if !inline_eval(&argv)? || !(node || python_name(&argv[0])) {
        return Err(invalid());
    }
    let (index, inline) = if node {
        (1 + node_runtime_args(&argv)?.len(), &["-e", "--eval"][..])
    } else {
        (
            1 + python_runtime_args(&argv).unwrap_or_default().len(),
            &["-c", "-m"][..],
        )
    };
    if !argv
        .get(index)
        .is_some_and(|flag| inline.contains(&flag.as_str()))
    {
        // Node skips the same neutral flags `inline_eval` admitted.
        let index = if node {
            node_script_index(&argv, index).ok_or_else(invalid)?
        } else {
            index
        };
        let script = argv
            .get(index)
            .and_then(|script| canonical(&cwd.join(script)));
        if !script.is_some_and(|script| script.is_file() && script.starts_with(&workspace)) {
            return Err(error(INVALID, "Test script is not in the workspace."));
        }
    }
    let search_path = input
        .get("search_path")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let executable = if node {
        resolve_node(&argv[0], search_path)?
    } else {
        resolve_executable(&argv[0], search_path, &workspace)?
    };
    let runtime = std::env::current_exe()
        .ok()
        .and_then(|path| canonical(&path))
        .ok_or_else(|| error(UNAVAILABLE, "The Guard runtime path is unavailable."))?;
    let mut launch = vec![executable.to_string_lossy().into_owned()];
    launch.extend(argv[1..].iter().cloned());
    Ok(json!({
        "profile_version": if node { NODE_PROFILE } else { PROFILE },
        "backend": BACKEND,
        "backend_executable": runtime,
        "workspace": workspace,
        "cwd": cwd,
        "executable": executable,
        "command": launch,
        "allowed_executables": [executable],
        "denied_capabilities": ["host-home-read","host-secret-environment","network","workspace-write","workspace-credential-read","privileged-operation"],
    }))
}

/// Resident `prepare_inline` on Windows.
pub(crate) fn prepare_inline(input: &Value) -> Value {
    match plan_inline(input) {
        Ok(plan) => json!({ "value": plan }),
        Err(error) => json!({ "reason_code": error.reason_code, "message": error.message }),
    }
}

pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.first().map(String::as_str) == Some(COMMAND)
}

struct Launch {
    workspace: PathBuf,
    cwd: PathBuf,
    timeout: Duration,
    executable: PathBuf,
    arguments: Vec<OsString>,
    /// A Node.js launch, which takes no Python settings.
    node: bool,
    build: Option<NodeBuild>,
    /// A contained pytest launch: the workspace-relative virtual environment
    /// the snapshot has to keep, and the path from the run's directory to its
    /// executables. Both are relative because the snapshot root is created at
    /// launch, after the plan was written.
    environment: Option<PathBuf>,
    environment_binaries: Option<PathBuf>,
    /// A contained pytest launch starts the environment's base interpreter
    /// itself; this is the path from the run's directory to the environment's
    /// own `python.exe`, handed over as `__PYVENV_LAUNCHER__`.
    environment_interpreter: Option<PathBuf>,
    /// A contained pytest launch whose environment sits outside the
    /// workspace: its live directory, copied beside the snapshot.
    outside_environment: Option<PathBuf>,
    /// A workspace-contained launch: every change the run made in the private
    /// copy is published back to the workspace afterwards.
    workspace_writes: bool,
    /// A workspace-contained Python launch's import path: one folder of the
    /// private copy, relative to the run's directory.
    python_path: Option<PathBuf>,
    /// The settings the command put in front of that Python launch.
    settings: python_settings::Settings,
    /// A workspace-contained cargo launch: the toolchain copied beside the
    /// snapshot, and the environment the run starts with.
    cargo: Option<cargo::CargoLaunch>,
    /// A workspace-contained go launch: the Go root copied beside the
    /// snapshot, and the environment the run starts with.
    go: Option<go::GoLaunch>,
    /// A per-user Python, copied beside the snapshot and started there.
    python: Option<python::PythonLaunch>,
}

/// The staged dependencies and published outputs of a node build launch.
struct NodeBuild {
    dependencies: Vec<(PathBuf, PathBuf)>,
    outputs: Vec<PathBuf>,
}

/// A folder named relative to the run's directory that cannot leave it: plain
/// names and `.` only, no root, drive, `..` or path-list separator.
fn copy_relative(value: &str) -> Option<PathBuf> {
    let path = PathBuf::from(value.replace('/', "\\"));
    let plain = !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
    plain.then_some(path)
}

/// A staged file, relative to the run directory, as the relative URL Node's
/// `--import` resolves against it. Only plain names are spelled, so nothing in
/// the path is read as URL syntax.
fn relative_import(staged: &Path) -> Option<String> {
    let text = staged.to_str()?.replace('\\', "/");
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-/@".contains(&byte))
    {
        return None;
    }
    Some(if text.starts_with("../") {
        text
    } else {
        format!("./{text}")
    })
}

fn invalid() -> RestrictedPytestError {
    error(INVALID, "Invalid protected evaluation launch.")
}

fn parse(arguments: &[String]) -> Result<Launch, RestrictedPytestError> {
    let (options, command) = arguments
        .iter()
        .position(|argument| argument == "--")
        .map(|index| (&arguments[1..index], &arguments[index + 1..]))
        .ok_or_else(invalid)?;
    let (mut profile, mut workspace, mut cwd, mut timeout) = (None, None, None, None);
    let mut python_path = None;
    let mut outputs = Vec::new();
    let mut settings = python_settings::Settings::new();
    for pair in options.chunks(2) {
        let [name, value] = pair else {
            return Err(invalid());
        };
        let slot = match name.as_str() {
            "--profile" => &mut profile,
            "--workspace" => &mut workspace,
            "--cwd" => &mut cwd,
            "--timeout-seconds" => &mut timeout,
            "--python-path" => &mut python_path,
            "--output" => {
                outputs.push(PathBuf::from(value));
                continue;
            }
            "--setting" => {
                python_settings::add(&mut settings, value).ok_or_else(invalid)?;
                continue;
            }
            _ => return Err(invalid()),
        };
        if slot.replace(value.as_str()).is_some() {
            return Err(invalid());
        }
    }
    // A staged run copies the install's dependencies and the runtime into a
    // writable private snapshot. Only the build profile publishes anything
    // back from it, so only the build profile declares an output; a tool that
    // reports declares none and leaves the live workspace untouched.
    let workspace_writes = profile == Some(crate::windows_workspace::PROFILE);
    let (build, node, publishes, pytest) = match profile {
        None | Some(PROFILE) => (false, false, false, false),
        Some(NODE_PROFILE) => (false, true, false, false),
        Some(profile) if profile == crate::windows_pytest::PROFILE => (false, false, false, true),
        Some(profile) if profile == crate::windows_node_build::PROFILE => (true, true, true, false),
        // A workspace-contained run stages like a build and declares no output:
        // the whole copy is compared with the workspace when the run ends.
        Some(crate::windows_workspace::PROFILE) => (true, true, false, false),
        // A test run stages the same way a reporting tool does and publishes
        // nothing: snapshots, coverage and caches stay in the private copy.
        Some(profile)
            if profile == crate::windows_node_build::TOOL_PROFILE
                || profile == crate::windows_node_test::PROFILE
                || profile == crate::windows_node_test::NODE_TEST_PROFILE =>
        {
            (true, true, false, false)
        }
        Some(_) => return Err(invalid()),
    };
    if publishes == outputs.is_empty() {
        return Err(invalid());
    }
    let timeout = timeout
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| (1..=MAX_TIMEOUT_SECONDS).contains(seconds))
        .ok_or_else(invalid)?;
    let (workspace, cwd) = workspace_and_cwd(
        Path::new(workspace.ok_or_else(invalid)?),
        Path::new(cwd.ok_or_else(invalid)?),
    )?;
    let (executable, rest) = command.split_first().ok_or_else(invalid)?;
    // Only a workspace-contained Python launch or a contained pytest launch
    // takes an import path.
    let python_path = match python_path {
        None => None,
        Some(value) if (workspace_writes && python_name(executable)) || pytest => {
            Some(copy_relative(value).ok_or_else(invalid)?)
        }
        Some(_) => return Err(invalid()),
    };
    // Settings the command put in front of the interpreter belong to a
    // workspace-contained Python run alone.
    if !(settings.is_empty() || workspace_writes && python_name(executable)) {
        return Err(invalid());
    }
    if pytest {
        return pytest::launch(workspace, cwd, timeout, executable, rest, python_path);
    }
    if node && !build {
        // Node's JavaScript realpath lstats the drive root, which an LPAC
        // token cannot do; the snapshot holds no links to resolve.
        let arguments = ["--preserve-symlinks", "--preserve-symlinks-main"]
            .into_iter()
            .map(OsString::from)
            .chain(rest.iter().map(OsString::from))
            .collect();
        return Ok(Launch {
            workspace,
            cwd,
            timeout: Duration::from_secs(timeout),
            executable: crate::windows_node_build::node_executable(Path::new(executable))?,
            arguments,
            node: true,
            build: None,
            environment: None,
            outside_environment: None,
            environment_binaries: None,
            environment_interpreter: None,
            workspace_writes: false,
            python_path: None,
            settings: Vec::new(),
            cargo: None,
            go: None,
            python: None,
        });
    }
    if !build {
        if !python_name(executable) {
            return Err(invalid());
        }
        let executable = python::interpreter(Path::new(executable), &workspace)?;
        return Ok(Launch {
            python: python::PythonLaunch::of(&executable, &workspace, rest, None)?,
            workspace,
            cwd,
            timeout: Duration::from_secs(timeout),
            executable,
            arguments: rest.iter().map(OsString::from).collect(),
            node: false,
            build: None,
            environment: None,
            outside_environment: None,
            environment_binaries: None,
            environment_interpreter: None,
            workspace_writes: false,
            python_path: None,
            settings: Vec::new(),
            cargo: None,
            go: None,
        });
    }
    // A workspace-contained Python run: the interpreter on the private copy of
    // the workspace, whose changes are copied back.
    if workspace_writes && python_name(executable) {
        let executable = python::interpreter(Path::new(executable), &workspace)?;
        return Ok(Launch {
            python: python::PythonLaunch::of(&executable, &workspace, rest, None)?,
            workspace,
            cwd,
            timeout: Duration::from_secs(timeout),
            executable,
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
            workspace_writes,
            python_path,
            settings,
            cargo: None,
            go: None,
        });
    }
    // A workspace-contained cargo run: the toolchain's own `cargo.exe`, which
    // the planner resolved, on the private copy of the crate.
    if workspace_writes && cargo::named(executable) {
        return cargo::launch(workspace, cwd, timeout, executable, rest);
    }
    // A workspace-contained go run: the distribution's own `go.exe`, which
    // the planner resolved, on the private copy of the module.
    if workspace_writes && go::named(executable) {
        return go::launch(workspace, cwd, timeout, executable, rest);
    }
    if let Some(launch) = bun::launch(profile, executable, rest, &workspace, &cwd, timeout)? {
        return Ok(launch);
    }
    let executable = crate::windows_node_build::node_executable(Path::new(executable))?;
    let runtime = rest
        .iter()
        .take_while(|argument| crate::windows_node_build::runtime_option(argument))
        .count();
    if runtime > 1 {
        return Err(invalid());
    }
    let dependencies = crate::windows_node_build::dependencies(&workspace, &cwd)?;
    let relative_cwd = cwd.strip_prefix(&workspace).map_err(|_| invalid())?;
    let stage = |file: &Path| {
        crate::windows_node_build::staged_entry(file, &dependencies, relative_cwd)
            .ok_or_else(invalid)
    };
    // A tsx test run names no entry: Node imports tsx's installed loader from
    // the staged copy, then runs the paths that follow as its own test runner.
    let tsx_test = profile == Some(crate::windows_node_test::PROFILE);
    // `node --test` names no entry either: Node is its own test runner.
    let node_test = profile == Some(crate::windows_node_test::NODE_TEST_PROFILE);
    let (lead, tail): (Vec<OsString>, &[String]) = match &rest[runtime..] {
        words @ [flag, ..] if node_test && flag == "--test" => (Vec::new(), words),
        [flag, loader, tail @ ..] if tsx_test && flag == "--import" => {
            let loader = crate::windows_node_test::tsx_loader_import(loader).ok_or_else(invalid)?;
            let import = relative_import(&stage(&loader)?).ok_or_else(invalid)?;
            (vec!["--import".into(), import.into()], tail)
        }
        [entry, tail @ ..] => (vec![stage(Path::new(entry))?.into_os_string()], tail),
        [] => return Err(invalid()),
    };
    let outputs = outputs
        .iter()
        .map(|output| crate::windows_node_build::output_location(output, &workspace))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    // Node's JavaScript realpath lstats the drive root before walking a path,
    // which an LPAC token cannot do. The staged copy holds no links, so its
    // module loaders resolve the same files without that realpath.
    let mut arguments: Vec<OsString> = ["--preserve-symlinks", "--preserve-symlinks-main"]
        .into_iter()
        .chain(rest[..runtime].iter().map(String::as_str))
        .map(OsString::from)
        .collect();
    // Node's test runner starts a child Node for each test file unless told
    // otherwise. A child started under the LPAC token never reports back, so
    // the run waits out its deadline. Running the files in the one process
    // keeps the same token, snapshot and loader.
    let test_run = (tsx_test || node_test) && tail.iter().any(|word| word == "--test");
    if test_run {
        if !crate::windows_node_test::runs_in_one_process(&executable, tail) {
            return Err(invalid());
        }
        arguments.push(crate::windows_node_test::ONE_PROCESS.into());
    }
    arguments.extend(lead);
    for word in tail {
        arguments.push(if test_run {
            crate::windows_node_test::staged_test_word(word, &workspace, relative_cwd)
                .ok_or_else(invalid)?
        } else {
            word.into()
        });
    }
    Ok(Launch {
        workspace,
        cwd,
        timeout: Duration::from_secs(timeout),
        executable,
        arguments,
        node: true,
        build: Some(NodeBuild {
            dependencies,
            outputs,
        }),
        environment: None,
        outside_environment: None,
        environment_binaries: None,
        environment_interpreter: None,
        workspace_writes,
        python_path: None,
        settings: Vec::new(),
        cargo: None,
        go: None,
        python: None,
    })
}

fn environment(
    executable: &Path,
    node: bool,
    copied: bool,
    binaries: Option<&Path>,
) -> Vec<(OsString, OsString)> {
    let mut environment: Vec<(OsString, OsString)> = INHERITED_ENVIRONMENT
        .iter()
        .filter(|name| !node || !name.starts_with("PYTHON"))
        .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(name), value)))
        .collect();
    // A contained pytest run's interpreter lives inside the snapshot, whose
    // root the plan could not name, so its `PATH` entry is relative to the
    // run's own directory instead of to the executable.
    let mut path = match binaries {
        Some(binaries) => vec![binaries.to_path_buf()],
        None if copied => vec![PathBuf::from(guard_contained_process::PYTHON_FOLDER)],
        None => vec![executable.parent().unwrap_or(executable).to_path_buf()],
    };
    if let Some(root) = std::env::var_os("SystemRoot") {
        let root = PathBuf::from(root);
        path.push(root.join("System32"));
        path.push(root);
    }
    // Inline Python often shells out to `git` for a read such as
    // `git status`; without it on `PATH` the child fails to start
    // (`WinError 2`). The run stays inside the read-only, offline sandbox, so
    // the copy of git it starts is held to the same limits.
    if !node && binaries.is_none() {
        if let Some(git) = git_directory(
            std::env::var_os("PATH").as_deref(),
            &guard_runtime_windows_process::trusted_install_roots(),
        ) {
            path.push(git);
        }
    }
    if let Ok(path) = std::env::join_paths(path) {
        environment.push(("PATH".into(), path));
    }
    if !node {
        environment.push(("PYTHONNOUSERSITE".into(), "1".into()));
        environment.push(("PYTHONDONTWRITEBYTECODE".into(), "1".into()));
    }
    if binaries.is_some() {
        // The snapshot is read-only and discarded, so pytest's own cache has
        // nowhere to land; the plugin would fail the run writing it.
        environment.push(("PYTEST_ADDOPTS".into(), "-p no:cacheprovider".into()));
    }
    environment
}

/// The first `PATH` folder holding `git.exe`, accepted only inside an
/// installed-programs root so that a folder a user can write to never lends
/// the contained run a program of its own choosing.
fn git_directory(search_path: Option<&std::ffi::OsStr>, roots: &[PathBuf]) -> Option<PathBuf> {
    let directory = std::env::split_paths(search_path?)
        .filter(|directory| directory.is_absolute())
        .find(|directory| directory.join("git.exe").is_file())?;
    let directory = canonical(&directory)?;
    roots
        .iter()
        .filter_map(|root| canonical(root))
        .any(|root| directory.starts_with(root))
        .then_some(directory)
}

/// `keep` is a virtual environment a contained pytest run reads from: it is
/// copied although `.venv` is withheld from every other profile, while the
/// bulky and credential-bearing directories inside it are withheld as usual.
fn withheld<'a>(patterns: &'a [Regex], keep: Option<&'a Path>) -> impl Fn(&Path) -> bool + 'a {
    move |relative: &Path| {
        let text = relative
            .components()
            .map(|component| component.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let named = |component: &Component, names: &[&str]| {
            names
                .iter()
                .any(|name| component.as_os_str().eq_ignore_ascii_case(name))
        };
        // `keep` exempts an environment directory from its own name, never
        // from this list: an environment rooted at `.git` would otherwise
        // carry the repository's metadata into the snapshot with it.
        if relative
            .components()
            .any(|component| named(&component, &WITHHELD_DIRECTORIES))
        {
            return true;
        }
        let scanned = keep
            .and_then(|keep| relative.strip_prefix(keep).ok())
            .unwrap_or(relative);
        scanned
            .components()
            .any(|component| named(&component, &ENVIRONMENT_DIRECTORIES))
            || patterns.iter().any(|pattern| pattern.is_match(&text))
    }
}

/// What a toolchain copy leaves out: the files a run does not need, and,
/// like every other staged tree, credential material and Git metadata.
fn toolchain_withheld<'a>(
    host: &'static str,
    patterns: &'a [Regex],
) -> impl Fn(&Path) -> bool + 'a {
    let unneeded = cargo::withheld(host);
    let credentials = dependency_withheld(patterns);
    move |relative: &Path| unneeded(relative) || credentials(relative)
}

/// Whether `relative` lies in a `target` folder beside a `Cargo.toml` of the
/// workspace, or at its root: build output cargo does not read, wherever the
/// crate sits. A source folder that merely has that name, with no manifest
/// beside it, stays.
fn cargo_output_folder(workspace: &Path, relative: &Path) -> bool {
    let mut parent = PathBuf::new();
    for component in relative.components() {
        if component.as_os_str().eq_ignore_ascii_case("target")
            && (parent.as_os_str().is_empty()
                || workspace.join(&parent).join("Cargo.toml").is_file())
        {
            return true;
        }
        parent.push(component);
    }
    false
}

/// Dependencies keep their own bulky directories; only credential material
/// and Git metadata stay out.
fn dependency_withheld(patterns: &[Regex]) -> impl Fn(&Path) -> bool + '_ {
    move |relative: &Path| {
        let text = relative
            .components()
            .map(|component| component.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        relative
            .components()
            .any(|component| component.as_os_str().eq_ignore_ascii_case(".git"))
            || patterns.iter().any(|pattern| pattern.is_match(&text))
    }
}

/// What a virtual environment holds at its root: its config, the folders
/// `venv`, `virtualenv` and `uv` install into on Windows, and the POSIX-shaped
/// ones an MSYS or Cygwin Python uses.
const ENVIRONMENT_ROOT_ENTRIES: [&str; 9] = [
    "pyvenv.cfg",
    "Lib",
    "lib64",
    "Scripts",
    "bin",
    "Include",
    "share",
    "etc",
    "lib",
];

/// An environment copied from outside the workspace keeps only what an
/// environment holds at its root, so a stray file beside `pyvenv.cfg` (an
/// environment made in a documents folder, say) never reaches the container.
/// Below that it drops what a dependency copy drops, plus the caches the
/// workspace copy also leaves out.
fn outside_environment_withheld(patterns: &[Regex]) -> impl Fn(&Path) -> bool + '_ {
    let dependency = dependency_withheld(patterns);
    move |relative: &Path| {
        let mut components = relative.components();
        let at_root = components.next().is_some_and(|first| {
            ENVIRONMENT_ROOT_ENTRIES
                .iter()
                .any(|name| first.as_os_str().eq_ignore_ascii_case(name))
        });
        !at_root
            || relative.components().any(|component| {
                WITHHELD_DIRECTORIES
                    .iter()
                    .any(|name| component.as_os_str().eq_ignore_ascii_case(name))
            })
            || dependency(relative)
    }
}

/// The stage a step of the run is timed as. The program's own time is none.
fn timed_stage(step: ReadonlyStep) -> Option<Stage> {
    match step {
        ReadonlyStep::Workspace => Some(Stage::BoxWorkspaceIndex),
        ReadonlyStep::Program => Some(Stage::BoxPrograms),
        ReadonlyStep::Launch => Some(Stage::Spawn),
        ReadonlyStep::Running => None,
        ReadonlyStep::Ended => Some(Stage::Teardown),
    }
}

/// Runs a parsed launch and returns what it printed. A workspace-contained
/// run publishes its changes into `launch.workspace`; with `refuse_withheld`
/// one that left a withheld name publishes nothing and is an error.
fn capture(
    launch: &Launch,
    refuse_withheld: bool,
    errors_to_output: bool,
    started: &std::cell::Cell<bool>,
    refused: &std::cell::Cell<bool>,
) -> Result<guard_contained_process::CapturedOutput, RestrictedPytestError> {
    let patterns: Vec<Regex> = guard_command::credential_patterns::patterns()
        .iter()
        .map(|pattern| Regex::new(pattern))
        .collect::<Result<_, _>>()
        .map_err(|_| error(UNAVAILABLE, "Credential patterns are unavailable."))?;
    let base_withhold = withheld(&patterns, launch.environment.as_deref());
    // A cargo run builds in a private target folder, so the `target` folder
    // of any crate the workspace holds is never copied in.
    let cargo_run = launch.cargo.is_some();
    let withhold = |relative: &Path| {
        base_withhold(relative) || (cargo_run && cargo_output_folder(&launch.workspace, relative))
    };
    let withhold_dependency = dependency_withheld(&patterns);
    let withhold_outside = outside_environment_withheld(&patterns);
    let mut environment = match (&launch.cargo, &launch.go) {
        (Some(cargo), _) => cargo.environment.clone(),
        (None, Some(go)) => go.environment.clone(),
        (None, None) => environment(
            &launch.executable,
            launch.node,
            launch.python.is_some(),
            launch.environment_binaries.as_deref(),
        ),
    };
    if let Some(interpreter) = &launch.environment_interpreter {
        environment.push(("__PYVENV_LAUNCHER__".into(), interpreter.into()));
    }
    if let Some(path) = &launch.python_path {
        environment.push(("PYTHONPATH".into(), path.into()));
    }
    python_settings::apply(&mut environment, &launch.settings);
    // A virtual environment is an installed tree, not a source checkout, so a
    // run that copies one needs the budget a staged dependency gets.
    let (max_entries, max_bytes) = match launch.environment {
        Some(_) => (MAX_DEPENDENCY_ENTRIES, MAX_DEPENDENCY_BYTES),
        None => (MAX_ENTRIES, MAX_BYTES),
    };
    // The toolchain copy leaves out what a run does not need and, like every
    // other staged tree, credential material and Git metadata.
    let withhold_toolchain = launch
        .cargo
        .as_ref()
        .map(|cargo| toolchain_withheld(cargo.host, &patterns));
    let withhold_go = launch.go.as_ref().map(|go| {
        let unneeded = go::withheld(go.tools);
        let credentials = dependency_withheld(&patterns);
        move |relative: &Path| unneeded(relative) || credentials(relative)
    });
    let go_program = Path::new(go::PROGRAM);
    let outside = match (&launch.cargo, &withhold_toolchain, &launch.go, &withhold_go) {
        (_, _, Some(go), Some(withhold_go)) => Some(guard_contained_process::StagedEnvironment {
            source: &go.root,
            executable: Some(go_program),
            withhold: withhold_go,
            max_entries: MAX_DEPENDENCY_ENTRIES,
            max_bytes: MAX_DEPENDENCY_BYTES,
        }),
        (Some(cargo), Some(withhold_toolchain), _, _) => {
            Some(guard_contained_process::StagedEnvironment {
                source: &cargo.sysroot,
                executable: Some(&cargo.program),
                withhold: withhold_toolchain,
                max_entries: MAX_DEPENDENCY_ENTRIES,
                max_bytes: MAX_DEPENDENCY_BYTES,
            })
        }
        _ => launch.outside_environment.as_deref().map(|source| {
            guard_contained_process::StagedEnvironment {
                source,
                executable: None,
                withhold: &withhold_outside,
                max_entries: MAX_DEPENDENCY_ENTRIES,
                max_bytes: MAX_DEPENDENCY_BYTES,
            }
        }),
    };
    let withhold_python = launch.python.as_ref().map(|python| {
        let unneeded = python::withheld(python.packages);
        let credentials = dependency_withheld(&patterns);
        move |relative: &Path| unneeded(relative) || credentials(relative)
    });
    let staged_python = match (&launch.python, &withhold_python) {
        (Some(python), Some(withhold)) => {
            python.still_installed()?;
            Some(guard_contained_process::StagedPython {
                source: &python.root,
                program: Path::new(python::PROGRAM),
                environment: launch.environment.as_deref(),
                withhold,
                max_entries: MAX_ENTRIES,
                max_bytes: MAX_BYTES,
            })
        }
        _ => None,
    };
    // Inline Python that starts Git reads the repository from a copy of its
    // state, with a configuration holding only how Git reads the working tree.
    let git_config = (!launch.node
        && launch.build.is_none()
        && launch.environment.is_none()
        && launch.outside_environment.is_none()
        && git::reads_git(&launch.arguments))
    .then(|| {
        git_directory(
            std::env::var_os("PATH").as_deref(),
            &guard_runtime_windows_process::trusted_install_roots(),
        )
    })
    .flatten()
    .and_then(|directory| {
        let git = directory.join("git.exe");
        let files = git::history_without_contents(&git, &launch.workspace, MAX_BYTES)?;
        Some((git::configuration(&git, &launch.workspace), files))
    });
    let git_metadata =
        git_config
            .as_ref()
            .map(|(config, files)| guard_contained_process::GitMetadata {
                keep: &git::kept,
                config,
                files,
                max_entries: MAX_ENTRIES,
                max_bytes: MAX_BYTES,
            });
    let cancel = AtomicBool::new(false);
    if let Some(build) = &launch.build {
        if build.outputs.iter().any(|output| withhold(output)) {
            return Err(error(
                INVALID,
                "Build output must not be a withheld directory.",
            ));
        }
    }
    let protected = guard_command::sandbox_write_rule(&launch.workspace);
    let build = launch
        .build
        .as_ref()
        .map(|build| guard_contained_process::BuildRun {
            dependencies: &build.dependencies,
            withhold_dependency: &withhold_dependency,
            max_dependency_entries: MAX_DEPENDENCY_ENTRIES,
            max_dependency_bytes: MAX_DEPENDENCY_BYTES,
            outputs: &build.outputs,
            max_output_entries: MAX_ENTRIES,
            max_output_bytes: MAX_BYTES,
            protected,
            workspace_writes: launch.workspace_writes.then_some(
                guard_contained_process::WorkspaceWrites {
                    max_entries: MAX_ENTRIES,
                    max_bytes: MAX_BYTES,
                    refuse_withheld,
                    protected,
                },
            ),
            // A workspace Python run starts an interpreter that needs the
            // libraries installed beside it.
            executable_in_place: !launch.node,
        });
    // Only the box layer can drop a run that the preload ended.
    let preload = refuse_withheld.then(|| box_run::preload(launch)).flatten();
    let run = guard_contained_process::ReadonlySnapshotRun {
        workspace: &launch.workspace,
        cwd: &launch.cwd,
        executable: &launch.executable,
        arguments: &launch.arguments,
        environment: &environment,
        withhold: &withhold,
        max_entries,
        max_bytes,
        output_cap: OUTPUT_CAP,
        time_limit: launch.timeout,
        cancel: &cancel,
        job_limits: guard_runtime_windows_process::ResourceLimits {
            cpu_user_seconds: Some(launch.timeout.as_secs()),
            committed_memory_bytes: Some(4 * 1024 * 1024 * 1024),
            active_processes: Some(32),
        },
        build,
        stage_executable: launch.node,
        staged_environment: outside,
        python: staged_python,
        git_metadata,
        winsock: winsock(&launch.executable),
        node_preload: preload.map(|text| guard_contained_process::NodePreload { text, refused }),
        errors_to_output,
    };
    let stage = std::cell::RefCell::new(None);
    let note = |step| {
        if step == ReadonlyStep::Running {
            started.set(true);
        }
        // The step before ends first, so neither is timed inside the other.
        drop(stage.take());
        *stage.borrow_mut() = timed_stage(step).map(clock::start);
    };
    guard_contained_process::run_readonly_snapshot_noted(run, &note).map_err(|failure| {
        error(
            UNAVAILABLE,
            &crate::windows_box::refusal::program_failure(&failure.to_string()),
        )
    })
}

fn launch(arguments: &[String]) -> Result<i32, RestrictedPytestError> {
    launch_to(
        arguments,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        &std::cell::Cell::new(false),
    )
}

/// Run the launch `arguments` name, printing to `stdout` and `stderr`.
/// `started` is set once the program runs, whatever it ends with.
pub(crate) fn launch_to(
    arguments: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    started: &std::cell::Cell<bool>,
) -> Result<i32, RestrictedPytestError> {
    let launch = parse(arguments)?;
    let unset = std::cell::Cell::new(false);
    let output = capture(&launch, false, false, started, &unset)?;
    let _ = stdout.write_all(&output.stdout);
    let _ = stdout.flush();
    let _ = stderr.write_all(&output.stderr);
    if output.output_limited {
        let _ = writeln!(
            stderr,
            "\n[HOL Guard truncated protected evaluation output]"
        );
    }
    if output.timed_out {
        let _ = writeln!(
            stderr,
            "HOL Guard stopped protected evaluation after its {}-second deadline.",
            launch.timeout.as_secs()
        );
        return Ok(124);
    }
    let status = output.exit_code.unwrap_or(1);
    if let Some(note) = launch.python.as_ref().and_then(|p| p.failure_note(status)) {
        let _ = writeln!(stderr, "{note}");
    }
    Ok(status)
}

/// Entry point for `hol-guard-runtime contained-readonly-windows`.
pub(crate) fn main(arguments: &[String]) -> i32 {
    match launch(arguments) {
        Ok(code) => code,
        Err(error) => {
            crate::runtime_output::stderr_line(format_args!(
                "{}: {}",
                error.reason_code, error.message
            ));
            2
        }
    }
}

#[path = "windows_readonly_box.rs"]
pub(crate) mod box_run;
#[path = "windows_readonly_bun.rs"]
mod bun;
#[path = "windows_readonly_cargo.rs"]
pub(crate) mod cargo;
#[path = "windows_readonly_git.rs"]
mod git;
#[path = "windows_readonly_go.rs"]
pub(crate) mod go;
#[path = "windows_readonly_import_folder.rs"]
mod import_folder;
#[path = "windows_readonly_pytest.rs"]
mod pytest;
#[path = "windows_readonly_python.rs"]
pub(crate) mod python;
#[path = "windows_readonly_python_settings.rs"]
pub(crate) mod python_settings;

#[cfg(test)]
#[path = "windows_readonly_tests.rs"]
mod tests;
