use super::*;
use std::time::Duration;

/// LPAC can read only installed runtimes; a per-user interpreter is not usable.
fn installed_python() -> Option<PathBuf> {
    guard_runtime_windows_process::trusted_install_roots()
        .into_iter()
        .filter_map(|root| fs::read_dir(root).ok())
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("python3")
        })
        .map(|entry| entry.path().join("python.exe"))
        .find(|path| path.is_file())
}

fn workspace() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let workspace = PathBuf::from(
        directory
            .path()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .trim_start_matches(r"\\?\"),
    );
    fs::write(workspace.join("visible.txt"), "visible-sentinel").unwrap();
    fs::write(workspace.join(".env"), "TOKEN=withheld-sentinel").unwrap();
    fs::create_dir(workspace.join("nested")).unwrap();
    fs::write(workspace.join("nested").join("inner.txt"), "inner-sentinel").unwrap();
    (directory, workspace)
}

fn run_python(workspace: &Path, code: &str, timeout: Duration) -> Option<CapturedOutput> {
    let Some(python) = installed_python() else {
        eprintln!("skipped: no Python installed under Program Files");
        return None;
    };
    let cancel = AtomicBool::new(false);
    let arguments = [
        OsString::from("-I"),
        OsString::from("-c"),
        OsString::from(code),
    ];
    let environment: Vec<(OsString, OsString)> = ["SystemRoot", "PATH", "PATHEXT"]
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|value| ((*name).into(), value)))
        .collect();
    let withhold = |path: &Path| path.file_name().is_some_and(|name| name == ".env");
    Some(
        run_readonly_snapshot(ReadonlySnapshotRun {
            workspace,
            cwd: workspace,
            executable: &python,
            arguments: &arguments,
            environment: &environment,
            withhold: &withhold,
            max_entries: 100,
            max_bytes: 1024 * 1024,
            output_cap: 64 * 1024,
            deadline: Instant::now() + timeout,
            cancel: &cancel,
            job_limits: guard_runtime_windows_process::ResourceLimits {
                active_processes: Some(8),
                ..Default::default()
            },
            build: None,
            stage_executable: false,
            staged_environment: None,
        })
        .unwrap(),
    )
}

fn checked(workspace: &Path, code: &str) -> Option<String> {
    let output = run_python(workspace, code, Duration::from_secs(60))?;
    assert_eq!(
        output.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// A contained pytest run names its interpreter relative to the workspace,
/// because the snapshot root does not exist until the run starts. A spelling
/// that climbs out of the snapshot must not resolve against it.
#[test]
fn a_relative_executable_cannot_climb_out_of_the_snapshot() {
    let (_directory, workspace) = workspace();
    let cancel = AtomicBool::new(false);
    let withhold = |_: &Path| false;
    let error = run_readonly_snapshot(ReadonlySnapshotRun {
        workspace: &workspace,
        cwd: &workspace,
        executable: Path::new(r"..\..\Windows\System32\cmd.exe"),
        arguments: &[],
        environment: &[],
        withhold: &withhold,
        max_entries: 100,
        max_bytes: 1024 * 1024,
        output_cap: 64 * 1024,
        deadline: Instant::now() + Duration::from_secs(60),
        cancel: &cancel,
        job_limits: guard_runtime_windows_process::ResourceLimits {
            active_processes: Some(8),
            ..Default::default()
        },
        build: None,
        stage_executable: false,
        staged_environment: None,
    })
    .expect_err("a climbing relative executable is refused");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
}

#[test]
fn snapshot_files_are_readable() {
    let (_directory, workspace) = workspace();
    let code = "print(open('visible.txt').read(), open('nested/inner.txt').read())";
    if let Some(stdout) = checked(&workspace, code) {
        assert!(
            stdout.contains("visible-sentinel inner-sentinel"),
            "{stdout}"
        );
    }
}

#[test]
fn withheld_files_never_enter_the_snapshot() {
    let (_directory, workspace) = workspace();
    if let Some(stdout) = checked(&workspace, "import os; print(os.path.exists('.env'))") {
        assert_eq!(stdout.trim(), "False");
    }
}

#[test]
fn snapshot_and_live_workspace_stay_unwritten() {
    let (_directory, workspace) = workspace();
    let live = workspace.join("visible.txt");
    let code = format!(
        "denied = 0\nfor path in ['visible.txt', 'new.txt', r'{}']:\n    try:\n        open(path, 'w').write('changed')\n    except PermissionError:\n        denied += 1\nprint(denied)",
        live.display()
    );
    if let Some(stdout) = checked(&workspace, &code) {
        assert_eq!(stdout.trim(), "3");
    }
    assert_eq!(fs::read_to_string(&live).unwrap(), "visible-sentinel");
    assert!(!workspace.join("new.txt").exists());
}

#[test]
fn profile_files_outside_the_snapshot_are_unreadable() {
    let (_directory, workspace) = workspace();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    fs::write(&secret, "profile-sentinel").unwrap();
    let code = format!(
        "try:\n    print(open(r'{}').read())\nexcept PermissionError:\n    print('denied')",
        secret.display()
    );
    if let Some(stdout) = checked(&workspace, &code) {
        assert_eq!(stdout.trim(), "denied");
    }
}

#[test]
fn private_temp_is_writable() {
    let (_directory, workspace) = workspace();
    let code = "import tempfile\nwith tempfile.NamedTemporaryFile('w', delete=False) as f: f.write('x')\nprint('hol-guard-readonly-' in f.name)";
    if let Some(stdout) = checked(&workspace, code) {
        assert_eq!(stdout.trim(), "True");
    }
}

#[test]
fn installed_extension_modules_load() {
    let (_directory, workspace) = workspace();
    let code = "import _testinternalcapi, select, unicodedata\nprint('loaded')";
    if let Some(stdout) = checked(&workspace, code) {
        assert_eq!(stdout.trim(), "loaded");
    }
}

#[test]
fn user_registry_is_unreadable() {
    let (_directory, workspace) = workspace();
    let code = "import winreg\ntry:\n    winreg.OpenKey(winreg.HKEY_CURRENT_USER, 'Environment')\n    print('read')\nexcept PermissionError:\n    print('denied')";
    if let Some(stdout) = checked(&workspace, code) {
        assert_eq!(stdout.trim(), "denied");
    }
}

/// Without a registry capability Winsock cannot even start, which is stricter
/// than a denied connection; either outcome leaves the network unreachable.
#[test]
fn network_is_unavailable() {
    let (_directory, workspace) = workspace();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let code = format!(
        "try:\n    import socket\n    socket.create_connection(('127.0.0.1', {port}), timeout=2)\n    print('connected')\nexcept (ImportError, OSError):\n    print('denied')"
    );
    if let Some(stdout) = checked(&workspace, &code) {
        assert_eq!(stdout.trim(), "denied");
    }
}

#[test]
fn deadline_kills_the_process() {
    let (_directory, workspace) = workspace();
    let started = Instant::now();
    if let Some(output) = run_python(
        &workspace,
        "import time; time.sleep(60)",
        Duration::from_secs(3),
    ) {
        assert!(output.timed_out, "{output:?}");
        assert!(started.elapsed() < Duration::from_secs(30));
    }
}

#[test]
fn snapshot_budget_fails_closed() {
    let (_directory, workspace) = workspace();
    for index in 0..120 {
        fs::write(workspace.join(format!("f{index}.txt")), "x").unwrap();
    }
    let cancel = AtomicBool::new(false);
    let withhold = |_: &Path| false;
    let result = run_readonly_snapshot(ReadonlySnapshotRun {
        workspace: &workspace,
        cwd: &workspace,
        executable: Path::new(r"C:\Windows\System32\cmd.exe"),
        arguments: &[],
        environment: &[],
        withhold: &withhold,
        max_entries: 100,
        max_bytes: 1024 * 1024,
        output_cap: 1024,
        deadline: Instant::now() + Duration::from_secs(60),
        cancel: &cancel,
        job_limits: Default::default(),
        build: None,
        stage_executable: false,
        staged_environment: None,
    });
    assert!(result.is_err());
}

#[test]
fn hardlinked_files_are_left_out_of_the_snapshot() {
    let (_directory, workspace) = workspace();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("credentials");
    fs::write(&secret, "linked-sentinel").unwrap();
    fs::hard_link(&secret, workspace.join("notes.txt")).unwrap();
    let snapshot = tempfile::tempdir().unwrap();
    let withhold = |_: &Path| false;
    let limits = Limits {
        withhold: &withhold,
        linked: Linked::Skip,
        max_entries: 100,
        max_bytes: 1024 * 1024,
    };
    let source = Directory::open(&workspace).unwrap();
    copy_tree(
        &source,
        Path::new("."),
        snapshot.path(),
        &limits,
        &mut Budget::default(),
    )
    .unwrap();
    assert!(snapshot.path().join("visible.txt").is_file());
    assert!(snapshot.path().join("nested").join("inner.txt").is_file());
    assert!(!snapshot.path().join("notes.txt").exists());
}

#[test]
fn an_environment_copy_keeps_installer_links_and_leaves_out_other_links() {
    let root = tempfile::tempdir().unwrap();
    let root_path = fs::canonicalize(root.path()).unwrap();
    let archive = root_path.join("cache").join("archive-v0").join("wheel");
    fs::create_dir_all(&archive).unwrap();
    fs::write(root_path.join("cache").join("CACHEDIR.TAG"), "Signature").unwrap();
    fs::write(archive.join("module.py"), "x = 1\n").unwrap();
    fs::write(root_path.join("credentials"), "linked-sentinel").unwrap();
    let environment = root_path.join("env");
    let packages = environment.join("Lib").join("site-packages");
    fs::create_dir_all(&packages).unwrap();
    fs::write(environment.join("pyvenv.cfg"), "home = x\n").unwrap();
    fs::hard_link(archive.join("module.py"), packages.join("module.py")).unwrap();
    fs::hard_link(root_path.join("credentials"), packages.join("planted.py")).unwrap();
    fs::write(packages.join("own.py"), "y = 2\n").unwrap();
    let snapshot = tempfile::tempdir().unwrap();
    let withhold = |_: &Path| false;
    let limits = Limits {
        withhold: &withhold,
        linked: Linked::PackageStores,
        max_entries: 100,
        max_bytes: 1024 * 1024,
    };
    let source = Directory::open(&environment).unwrap();
    copy_tree(
        &source,
        Path::new("."),
        snapshot.path(),
        &limits,
        &mut Budget::default(),
    )
    .unwrap();
    let copied = snapshot.path().join("Lib").join("site-packages");
    assert_eq!(
        fs::read_to_string(copied.join("module.py")).unwrap(),
        "x = 1\n"
    );
    assert!(copied.join("own.py").is_file());
    assert!(!copied.join("planted.py").exists());
}

fn node_on_path() -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|directory| directory.join("node.exe"))
        .find(|path| path.is_file())
}

fn build_limits<'a>(
    dependencies: &'a [(PathBuf, PathBuf)],
    outputs: &'a [PathBuf],
    withhold_dependency: &'a dyn Fn(&Path) -> bool,
) -> BuildRun<'a> {
    BuildRun {
        dependencies,
        withhold_dependency,
        max_dependency_entries: 100,
        max_dependency_bytes: 1024 * 1024,
        outputs,
        max_output_entries: 100,
        max_output_bytes: 1024 * 1024,
        workspace_writes: None,
    }
}

#[test]
fn build_run_publishes_only_declared_output() {
    let Some(node) = node_on_path() else {
        eprintln!("skipped: no node.exe on PATH");
        return;
    };
    let (_directory, workspace) = workspace();
    let modules = tempfile::tempdir().unwrap();
    fs::create_dir(modules.path().join("tool")).unwrap();
    fs::write(
        modules.path().join("tool").join("index.js"),
        "module.exports = 'dependency-sentinel';",
    )
    .unwrap();
    fs::write(modules.path().join(".npmrc"), "//registry/:_authToken=x").unwrap();
    fs::create_dir(workspace.join("dist")).unwrap();
    fs::write(workspace.join("dist").join("stale.js"), "old").unwrap();
    fs::write(workspace.join("dist").join(".env"), "TOKEN=kept").unwrap();
    let script = "const fs = require('fs');\
        const value = require('./node_modules/tool');\
        fs.mkdirSync('dist/assets', { recursive: true });\
        fs.rmSync('dist/stale.js');\
        fs.writeFileSync('dist/assets/out.js', value);\
        fs.writeFileSync('cache.txt', 'not-published');\
        fs.writeFileSync('visible.txt', 'changed');\
        console.log(fs.existsSync('node_modules/.npmrc'), fs.existsSync('dist/.env'));";
    // As the runtime launches Node: its JavaScript realpath cannot lstat the
    // drive root from an LPAC token.
    let arguments = [
        OsString::from("--preserve-symlinks"),
        OsString::from("-e"),
        OsString::from(script),
    ];
    let environment: Vec<(OsString, OsString)> = ["SystemRoot", "PATHEXT"]
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|value| ((*name).into(), value)))
        .collect();
    let withhold = |path: &Path| path.file_name().is_some_and(|name| name == ".env");
    let withhold_dependency = |path: &Path| path.file_name().is_some_and(|name| name == ".npmrc");
    let dependencies = [(
        modules.path().canonicalize().unwrap(),
        PathBuf::from("node_modules"),
    )];
    let outputs = [PathBuf::from("dist")];
    let cancel = AtomicBool::new(false);
    let output = run_readonly_snapshot(ReadonlySnapshotRun {
        workspace: &workspace,
        cwd: &workspace,
        executable: &node,
        arguments: &arguments,
        environment: &environment,
        withhold: &withhold,
        max_entries: 100,
        max_bytes: 1024 * 1024,
        output_cap: 64 * 1024,
        deadline: Instant::now() + Duration::from_secs(120),
        cancel: &cancel,
        job_limits: guard_runtime_windows_process::ResourceLimits {
            active_processes: Some(8),
            ..Default::default()
        },
        build: Some(build_limits(&dependencies, &outputs, &withhold_dependency)),
        stage_executable: false,
        staged_environment: None,
    })
    .unwrap();
    assert_eq!(
        output.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "false false"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("dist").join("assets").join("out.js")).unwrap(),
        "dependency-sentinel"
    );
    assert!(!workspace.join("dist").join("stale.js").exists());
    assert_eq!(
        fs::read_to_string(workspace.join("dist").join(".env")).unwrap(),
        "TOKEN=kept"
    );
    assert!(!workspace.join("cache.txt").exists());
    assert_eq!(
        fs::read_to_string(workspace.join("visible.txt")).unwrap(),
        "visible-sentinel"
    );
}

#[test]
fn failed_build_publishes_nothing() {
    let Some(node) = node_on_path() else {
        eprintln!("skipped: no node.exe on PATH");
        return;
    };
    let (_directory, workspace) = workspace();
    let script = "require('fs').mkdirSync('dist');\
        require('fs').writeFileSync('dist/out.js', 'partial');\
        process.exit(3);";
    let arguments = [OsString::from("-e"), OsString::from(script)];
    let environment: Vec<(OsString, OsString)> = std::env::var_os("SystemRoot")
        .map(|value| ("SystemRoot".into(), value))
        .into_iter()
        .collect();
    let withhold = |_: &Path| false;
    let outputs = [PathBuf::from("dist")];
    let cancel = AtomicBool::new(false);
    let output = run_readonly_snapshot(ReadonlySnapshotRun {
        workspace: &workspace,
        cwd: &workspace,
        executable: &node,
        arguments: &arguments,
        environment: &environment,
        withhold: &withhold,
        max_entries: 100,
        max_bytes: 1024 * 1024,
        output_cap: 64 * 1024,
        deadline: Instant::now() + Duration::from_secs(120),
        cancel: &cancel,
        job_limits: Default::default(),
        build: Some(build_limits(&[], &outputs, &withhold)),
        stage_executable: false,
        staged_environment: None,
    })
    .unwrap();
    assert_eq!(output.exit_code, Some(3));
    assert!(!workspace.join("dist").exists());
}

/// A build run reads the registry so Node can start Winsock, but it still has
/// no network capability, so even a loopback connection fails.
#[test]
fn build_network_is_unavailable() {
    let Some(node) = node_on_path() else {
        eprintln!("skipped: no node.exe on PATH");
        return;
    };
    let (_directory, workspace) = workspace();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = format!(
        "require('fs').mkdirSync('dist');\
        const done = (result) => {{ console.log(result); process.exit(0); }};\
        const socket = require('net').connect({port}, '127.0.0.1');\
        socket.setTimeout(2000, () => done('denied'));\
        socket.on('connect', () => done('connected'));\
        socket.on('error', () => done('denied'));"
    );
    let arguments = [OsString::from("-e"), OsString::from(script)];
    let environment: Vec<(OsString, OsString)> = std::env::var_os("SystemRoot")
        .map(|value| ("SystemRoot".into(), value))
        .into_iter()
        .collect();
    let withhold = |_: &Path| false;
    let outputs = [PathBuf::from("dist")];
    let cancel = AtomicBool::new(false);
    let output = run_readonly_snapshot(ReadonlySnapshotRun {
        workspace: &workspace,
        cwd: &workspace,
        executable: &node,
        arguments: &arguments,
        environment: &environment,
        withhold: &withhold,
        max_entries: 100,
        max_bytes: 1024 * 1024,
        output_cap: 64 * 1024,
        deadline: Instant::now() + Duration::from_secs(120),
        cancel: &cancel,
        job_limits: Default::default(),
        build: Some(build_limits(&[], &outputs, &withhold)),
        stage_executable: false,
        staged_environment: None,
    })
    .unwrap();
    assert_eq!(
        output.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "denied");
}

#[test]
fn publish_refuses_a_staged_link() {
    let (_directory, workspace) = workspace();
    let staged = tempfile::tempdir().unwrap();
    let snapshot = staged.path().canonicalize().unwrap();
    let snapshot = PathBuf::from(snapshot.to_string_lossy().trim_start_matches(r"\\?\"));
    fs::create_dir(snapshot.join("dist")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    if std::os::windows::fs::symlink_dir(outside.path(), snapshot.join("dist").join("escape"))
        .is_err()
    {
        eprintln!("skipped: symbolic links need Developer Mode");
        return;
    }
    let withhold = |_: &Path| false;
    let outputs = [PathBuf::from("dist")];
    let build = build_limits(&[], &outputs, &withhold);
    let result = super::super::publish::publish_outputs(&workspace, &snapshot, &build, &withhold);
    assert!(result.is_err());
    assert!(!workspace.join("dist").join("escape").exists());
}

#[test]
fn publish_refuses_a_withheld_output() {
    let (_directory, workspace) = workspace();
    let staged = tempfile::tempdir().unwrap();
    let withhold = |path: &Path| path.components().any(|part| part.as_os_str() == ".git");
    let outputs = [PathBuf::from(".git").join("hooks")];
    let build = build_limits(&[], &outputs, &withhold);
    let result =
        super::super::publish::publish_outputs(&workspace, staged.path(), &build, &withhold);
    assert!(result.is_err());
}

/// An environment outside the workspace is copied beside the snapshot, where
/// the run reads it as `..\\environment`; withheld names stay out of the copy
/// and the live directory is never written.
#[test]
fn stages_an_outside_environment_beside_the_snapshot() {
    let Some(python) = installed_python() else {
        eprintln!("skipped: no Python installed under Program Files");
        return;
    };
    let (_directory, workspace) = workspace();
    let outside = tempfile::tempdir().unwrap();
    let environment = PathBuf::from(
        outside
            .path()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .trim_start_matches(r"\\?\"),
    );
    fs::create_dir_all(environment.join("Lib")).unwrap();
    fs::write(
        environment.join("Lib").join("marker.txt"),
        "staged-sentinel",
    )
    .unwrap();
    fs::write(environment.join(".env"), "withheld").unwrap();
    let code = concat!(
        "import os;p=os.path.join('..','environment');",
        "print(open(os.path.join(p,'Lib','marker.txt')).read());",
        "print(os.path.exists(os.path.join(p,'.env')))",
    );
    let cancel = AtomicBool::new(false);
    let arguments = [
        OsString::from("-I"),
        OsString::from("-c"),
        OsString::from(code),
    ];
    let variables: Vec<(OsString, OsString)> = ["SystemRoot", "PATH", "PATHEXT"]
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|value| ((*name).into(), value)))
        .collect();
    let withhold = |path: &Path| path.file_name().is_some_and(|name| name == ".env");
    let output = run_readonly_snapshot(ReadonlySnapshotRun {
        workspace: &workspace,
        cwd: &workspace,
        executable: &python,
        arguments: &arguments,
        environment: &variables,
        withhold: &withhold,
        max_entries: 100,
        max_bytes: 1024 * 1024,
        output_cap: 64 * 1024,
        deadline: Instant::now() + Duration::from_secs(60),
        cancel: &cancel,
        job_limits: guard_runtime_windows_process::ResourceLimits {
            active_processes: Some(8),
            ..Default::default()
        },
        build: None,
        stage_executable: false,
        staged_environment: Some(StagedEnvironment {
            source: &environment,
            withhold: &withhold,
            max_entries: 100,
            max_bytes: 1024 * 1024,
        }),
    })
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.exit_code,
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("staged-sentinel"), "{stdout}");
    assert!(stdout.contains("False"), "{stdout}");
    assert!(environment.join(".env").is_file());
}

/// The relative launcher a plan names is anchored at the run's directory in
/// the snapshot, so the interpreter starts with an absolute, normalized prefix.
#[test]
fn a_relative_venv_launcher_is_anchored_in_the_snapshot() {
    let directory = Path::new(r"C:\staging\snapshot\tests");
    let mut environment = vec![
        (
            OsString::from("__PYVENV_LAUNCHER__"),
            OsString::from(r"..\.venv\Scripts\python.exe"),
        ),
        (OsString::from("PATH"), OsString::from(r"..\.venv\Scripts")),
    ];
    anchored_launcher(&mut environment, directory);
    assert_eq!(
        environment[0].1,
        OsString::from(r"C:\staging\snapshot\.venv\Scripts\python.exe")
    );
    assert_eq!(environment[1].1, OsString::from(r"..\.venv\Scripts"));
    let mut absolute = vec![(
        OsString::from("__PYVENV_LAUNCHER__"),
        OsString::from(r"C:\elsewhere\python.exe"),
    )];
    anchored_launcher(&mut absolute, directory);
    assert_eq!(absolute[0].1, OsString::from(r"C:\elsewhere\python.exe"));
}
