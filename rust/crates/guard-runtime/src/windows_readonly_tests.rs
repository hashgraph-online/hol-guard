use super::*;

pub(super) fn installed_python() -> Option<PathBuf> {
    guard_runtime_windows_process::trusted_install_roots()
        .into_iter()
        .filter_map(|root| std::fs::read_dir(root).ok())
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
    let workspace = canonical(directory.path()).unwrap();
    std::fs::write(workspace.join("test_calc.py"), "print('calc-ok')").unwrap();
    (directory, workspace)
}

fn plan(workspace: &Path, command: &[&str], search_path: &str) -> Value {
    prepare_inline(&json!({
        "command": command,
        "workspace": workspace,
        "cwd": workspace,
        "search_path": search_path,
    }))
}

#[test]
fn python_names_are_recognized() {
    for name in [
        "python",
        "python3",
        "PYTHON3.EXE",
        r"C:\Python\python3.12.exe",
    ] {
        assert!(python_name(name), "{name}");
    }
    for name in ["pythonw", "python3.x", "node", "py"] {
        assert!(!python_name(name), "{name}");
    }
}

#[test]
fn only_python_interpreters_run_with_winsock() {
    for path in [
        r"C:\Program Files\Python312\python.exe",
        r"C:\Python\python3.12.exe",
    ] {
        assert!(winsock(Path::new(path)), "{path}");
    }
    for path in [
        r"C:\Program Files\nodejs\node.exe",
        r"C:\Users\u\.cargo\bin\cargo.exe",
        r"C:\Program Files\Go\bin\go.exe",
        r"C:\Program Files\Git\cmd\git.exe",
        r"C:\Python\pythonw.exe",
    ] {
        assert!(!winsock(Path::new(path)), "{path}");
    }
}

#[test]
fn credential_and_bulky_paths_are_withheld() {
    let patterns: Vec<Regex> = guard_command::credential_patterns::patterns()
        .iter()
        .map(|pattern| Regex::new(pattern).unwrap())
        .collect();
    let withhold = withheld(&patterns, None);
    for path in [
        ".env",
        r"app\.ENV.local",
        r"keys\id.key",
        r"nested\.ssh",
        ".git",
        r"a\node_modules",
    ] {
        assert!(withhold(Path::new(path)), "{path}");
    }
    for path in ["test_calc.py", r"src\environment.py", "README.md"] {
        assert!(!withhold(Path::new(path)), "{path}");
    }
}

#[test]
fn the_toolchain_copy_withholds_credential_paths_too() {
    let patterns: Vec<Regex> = guard_command::credential_patterns::patterns()
        .iter()
        .map(|pattern| Regex::new(pattern).unwrap())
        .collect();
    let host = cargo::host_triple().unwrap();
    let withhold = toolchain_withheld(host, &patterns);
    for path in [
        r"bin\.env",
        r"lib\.ssh\id",
        r"lib\private.key",
        r"lib\.git\config",
        r"share\doc\readme",
    ] {
        assert!(withhold(Path::new(path)), "{path}");
    }
    for path in [r"bin\cargo.exe", r"bin\rustc.exe", r"lib\rustc_driver.dll"] {
        assert!(!withhold(Path::new(path)), "{path}");
    }
}

/// A cargo run builds in a private target folder, so the `target` folder of a
/// crate below the workspace root is never copied, but a source folder that
/// only shares the name is.
#[test]
fn a_nested_crates_target_folder_is_withheld_from_a_cargo_run() {
    let (_directory, workspace) = workspace();
    std::fs::create_dir_all(workspace.join("rust").join("src").join("target")).unwrap();
    std::fs::write(workspace.join("rust").join("Cargo.toml"), "").unwrap();
    for path in [
        "target",
        r"target\debug\app.exe",
        r"rust\target",
        r"rust\target\debug\deps\a.rlib",
        r"RUST\Target\release",
    ] {
        assert!(cargo_output_folder(&workspace, Path::new(path)), "{path}");
    }
    for path in [
        r"rust\src\target\mod.rs",
        r"rust\src\lib.rs",
        r"other\target\mod.rs",
        r"rust\targets",
    ] {
        assert!(!cargo_output_folder(&workspace, Path::new(path)), "{path}");
    }
}

/// A contained pytest run reads the project's own virtual environment, so the
/// `keep` prefix copies it while everything withheld *inside* it stays out.
#[test]
fn a_kept_environment_is_copied_without_what_it_contains() {
    let patterns: Vec<Regex> = guard_command::credential_patterns::patterns()
        .iter()
        .map(|pattern| Regex::new(pattern).unwrap())
        .collect();
    let withhold = withheld(&patterns, Some(Path::new(".venv")));
    for path in [
        r".venv\Scripts\python.exe",
        r".venv\Lib\site-packages\pytest\__init__.py",
    ] {
        assert!(!withhold(Path::new(path)), "{path}");
    }
    for path in [
        r".venv\.git\config",
        r".venv\src\node_modules\pkg\index.js",
        r".venv\.env",
    ] {
        assert!(withhold(Path::new(path)), "{path}");
    }
}

/// `keep` exempts an environment from the name it is withheld under. It must
/// not exempt repository metadata: an environment named `.git` would
/// otherwise copy `.git/config`, which no credential pattern covers.
#[test]
fn a_kept_environment_cannot_exempt_repository_metadata() {
    let patterns: Vec<Regex> = guard_command::credential_patterns::patterns()
        .iter()
        .map(|pattern| Regex::new(pattern).unwrap())
        .collect();
    for keep in [r".git", r"src\.git", r".git\hooks"] {
        let withhold = withheld(&patterns, Some(Path::new(keep)));
        for path in [r".git\config", r".git\hooks\pre-commit", r"src\.git\config"] {
            assert!(withhold(Path::new(path)), "{keep} kept {path}");
        }
    }
    let withhold = withheld(&patterns, Some(Path::new("node_modules")));
    assert!(withhold(Path::new(r"node_modules\pkg\index.js")));
}

#[test]
fn script_outside_the_workspace_is_rejected() {
    let (_directory, workspace) = workspace();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("other.py"), "").unwrap();
    let script = outside.path().join("other.py");
    let response = plan(&workspace, &["python3", script.to_str().unwrap()], "");
    assert_eq!(response["reason_code"], INVALID, "{response}");
}

/// The runner starts in the staged copy of `cwd`, so only a relative script
/// path names the staged file; any other spelling could reach the live one.
#[test]
fn only_relative_scripts_below_the_cwd_are_planned() {
    let (_directory, workspace) = workspace();
    let nested = workspace.join("pkg");
    std::fs::create_dir(&nested).unwrap();
    let absolute = workspace.join("test_calc.py");
    for (cwd, script) in [
        (&workspace, absolute.to_str().unwrap()),
        (&nested, absolute.to_str().unwrap()),
        (&nested, "../test_calc.py"),
        (&nested, r"..\test_calc.py"),
    ] {
        let response = prepare_inline(&json!({
            "command": ["python3", script],
            "workspace": workspace,
            "cwd": cwd,
            "search_path": "",
        }));
        assert_eq!(response["reason_code"], INVALID, "{script}: {response}");
    }
}

#[test]
fn untrusted_first_interpreter_is_rejected() {
    let (_directory, workspace) = workspace();
    let bin = tempfile::tempdir().unwrap();
    std::fs::write(bin.path().join("python3.exe"), "").unwrap();
    let response = plan(
        &workspace,
        &["python3", "test_calc.py"],
        bin.path().to_str().unwrap(),
    );
    assert_eq!(response["reason_code"], UNAVAILABLE, "{response}");
}

#[test]
fn python3_falls_back_to_python_exe_in_the_same_directory() {
    let bin = tempfile::tempdir().unwrap();
    std::fs::write(bin.path().join("python.exe"), "").unwrap();
    let search_path = bin.path().to_str().unwrap();
    // The match is found, then rejected only because the directory is untrusted.
    let error = resolve_executable("python3", search_path, bin.path()).unwrap_err();
    assert!(
        error.message.contains("installed for all users"),
        "{}",
        error.message
    );
    let error = resolve_executable("node", search_path, bin.path()).unwrap_err();
    assert!(
        error.message.contains("could not be resolved"),
        "{}",
        error.message
    );
}

/// A virtualenv's Scripts holds only `python.exe`; the shell runs the
/// `python3` found later on PATH, and so does the plan.
#[test]
fn python3_later_on_path_wins_over_an_earlier_python_exe() {
    let venv = tempfile::tempdir().unwrap();
    std::fs::write(venv.path().join("python.exe"), "").unwrap();
    let install = tempfile::tempdir().unwrap();
    std::fs::write(install.path().join("python3.exe"), "").unwrap();
    let search_path = std::env::join_paths([venv.path(), install.path()]).unwrap();
    let search_path = search_path.to_str().unwrap();
    assert_eq!(
        locate("python3", search_path),
        Some(install.path().join("python3.exe"))
    );
    // Without a `python3` anywhere, the first `python.exe` stands in.
    std::fs::remove_file(install.path().join("python3.exe")).unwrap();
    std::fs::write(install.path().join("python.exe"), "").unwrap();
    assert_eq!(
        locate("python3", search_path),
        Some(venv.path().join("python.exe"))
    );
}

#[test]
fn launch_requires_known_options() {
    for arguments in [
        vec![COMMAND, "--", "python"],
        vec![
            COMMAND,
            "--workspace",
            ".",
            "--cwd",
            ".",
            "--timeout-seconds",
            "0",
            "--",
            "python",
        ],
        vec![
            COMMAND,
            "--workspace",
            ".",
            "--workspace",
            ".",
            "--cwd",
            ".",
            "--timeout-seconds",
            "5",
            "--",
            "python",
        ],
        vec![
            COMMAND,
            "--workspace",
            ".",
            "--cwd",
            ".",
            "--timeout-seconds",
            "5",
            "--output",
            "dist",
            "--",
            "python",
        ],
        vec![
            COMMAND,
            "--profile",
            "node-eval-readonly-v1",
            "--workspace",
            ".",
            "--cwd",
            ".",
            "--timeout-seconds",
            "5",
            "--",
            "node",
        ],
        vec![
            COMMAND,
            "--profile",
            "node-build-output-v1",
            "--workspace",
            ".",
            "--cwd",
            ".",
            "--timeout-seconds",
            "5",
            "--",
            "node",
        ],
        // A reporting tool publishes nothing, so naming an output is not a
        // form of this run: it would write into the live workspace.
        vec![
            COMMAND,
            "--profile",
            "node-tool-readonly-v1",
            "--workspace",
            ".",
            "--cwd",
            ".",
            "--timeout-seconds",
            "5",
            "--output",
            "dist",
            "--",
            "node",
        ],
        vec![
            COMMAND,
            "--workspace",
            ".",
            "--cwd",
            ".",
            "--timeout-seconds",
            "5",
            "--shell",
            "1",
            "--",
            "python",
        ],
    ] {
        let arguments: Vec<String> = arguments.into_iter().map(str::to_owned).collect();
        assert!(parse(&arguments).is_err());
    }
}

#[test]
fn installed_python_plans_and_runs_in_the_snapshot() {
    let Some(python) = installed_python() else {
        eprintln!("skipped: no Python installed under Program Files");
        return;
    };
    let (_directory, workspace) = workspace();
    let search_path = python.parent().unwrap().to_str().unwrap();
    let response = plan(&workspace, &["python3", "test_calc.py"], search_path);
    let value = &response["value"];
    assert_eq!(value["backend"], BACKEND, "{response}");
    assert_eq!(value["profile_version"], PROFILE);
    let command: Vec<String> = serde_json::from_value(value["command"].clone()).unwrap();
    assert_eq!(command[1], "test_calc.py");
    let workspace = workspace.to_string_lossy().into_owned();
    let mut arguments: Vec<String> = [
        COMMAND,
        "--workspace",
        &workspace,
        "--cwd",
        &workspace,
        "--timeout-seconds",
        "60",
        "--",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    arguments.extend(command);
    assert_eq!(launch(&arguments).unwrap(), 0);
}

/// A Windows virtual environment's `python.exe` is a launcher, and the child
/// it starts is refused inside the container (`Unable to create process`,
/// exit 101). The run starts the base install the environment names and hands
/// it the environment's own interpreter, relative to the run's directory, the
/// way the launcher would.
#[test]
fn a_pytest_run_starts_the_base_install_its_environment_names() {
    let Some(python) = installed_python() else {
        eprintln!("skipped: no Python installed under Program Files");
        return;
    };
    let (_directory, workspace) = workspace();
    let environment = workspace.join(".venv");
    std::fs::create_dir_all(environment.join("Scripts")).unwrap();
    std::fs::write(
        environment.join("pyvenv.cfg"),
        format!("home = {}\n", python.parent().unwrap().display()),
    )
    .unwrap();
    std::fs::write(environment.join("Scripts").join("python.exe"), b"").unwrap();
    let nested = workspace.join("tests");
    std::fs::create_dir(&nested).unwrap();
    let arguments: Vec<String> = [
        COMMAND,
        "--profile",
        crate::windows_pytest::PROFILE,
        "--workspace",
        &workspace.to_string_lossy(),
        "--cwd",
        &nested.to_string_lossy(),
        "--timeout-seconds",
        "5",
        "--",
        ".venv/Scripts/python.exe",
        "-m",
        "pytest",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let launch = parse(&arguments).unwrap();
    assert_eq!(
        launch.executable,
        python::interpreter(&python, &workspace).unwrap()
    );
    assert_eq!(
        launch.environment_interpreter.as_deref(),
        Some(Path::new(r"..\.venv\Scripts\python.exe"))
    );
    assert_eq!(launch.environment.as_deref(), Some(Path::new(".venv")));
    assert_eq!(
        launch.arguments,
        vec![OsString::from("-m"), OsString::from("pytest")]
    );
}

fn bun_launch(profile: &str, workspace: &Path, bun: &Path) -> Vec<String> {
    [
        COMMAND,
        "--profile",
        profile,
        "--workspace",
        &workspace.to_string_lossy(),
        "--cwd",
        &workspace.to_string_lossy(),
        "--timeout-seconds",
        "5",
        "--",
        &bun.to_string_lossy(),
        "test",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn installed_bun() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|directory| directory.join("bun.exe"))
            .find(|candidate| candidate.is_file())
    })
}

#[test]
fn a_bun_test_run_launches_bun_and_not_a_node_entry() {
    // `bun test` names bun.exe itself; the Node launcher refused it as
    // "The Node.js runtime could not be resolved", so every planned Bun test
    // run exited 2 before Bun started.
    let Some(bun) = installed_bun() else {
        return;
    };
    let (_directory, workspace) = workspace();
    let launch = parse(&bun_launch(
        crate::windows_node_test::NODE_TEST_PROFILE,
        &workspace,
        &bun,
    ))
    .unwrap();
    assert_eq!(launch.executable, canonical(&bun).unwrap());
    assert_eq!(launch.arguments, vec![OsString::from("test")]);
    assert!(launch.node);
    assert!(launch.build.is_some_and(|build| build.outputs.is_empty()));
    assert!(!launch.workspace_writes);
}

#[test]
fn a_bun_from_the_workspace_or_another_profile_is_refused() {
    // A real Bun image, so only the rule under test can refuse it.
    let Some(bun) = installed_bun() else {
        return;
    };
    let (_directory, workspace) = workspace();
    let planted = workspace.join("bun.exe");
    std::fs::copy(&bun, &planted).unwrap();
    assert!(parse(&bun_launch(
        crate::windows_node_test::NODE_TEST_PROFILE,
        &workspace,
        &planted,
    ))
    .is_err());
    for profile in [
        crate::windows_node_build::TOOL_PROFILE,
        crate::windows_node_test::PROFILE,
    ] {
        assert!(
            parse(&bun_launch(profile, &workspace, &bun)).is_err(),
            "{profile}"
        );
    }
}

/// An outside environment is copied with only what an environment holds at
/// its root, and without the caches the workspace copy also leaves out.
#[test]
fn an_outside_environment_keeps_only_its_own_root_entries() {
    let patterns = Vec::new();
    let withhold = outside_environment_withheld(&patterns);
    for kept in [
        "pyvenv.cfg",
        r"Lib\site-packages\pkg\mod.py",
        r"Scripts\python.exe",
        r"lib\x",
    ] {
        assert!(!withhold(Path::new(kept)), "{kept}");
    }
    for left_out in [
        "private_notes.txt",
        r"Projects\notes.md",
        r"Lib\site-packages\pkg\__pycache__\mod.cpython-312.pyc",
        r"Lib\site-packages\.git\config",
        r"share\node_modules\x.js",
    ] {
        assert!(withhold(Path::new(left_out)), "{left_out}");
    }
}

#[test]
fn an_import_path_must_be_a_folder_of_the_private_copy() {
    assert_eq!(copy_relative("src"), Some(PathBuf::from("src")));
    assert_eq!(
        copy_relative("./src/lib"),
        Some(PathBuf::from(".\\src\\lib"))
    );
    for escaping in [
        "",
        "..",
        "src/../..",
        "/src",
        "C:/src",
        "src;C:/other",
        "src:lib",
        "~/src",
        "$HOME",
        "src\\..\\..",
    ] {
        assert_eq!(copy_relative(escaping), None, "{escaping}");
    }
}

#[test]
fn only_a_workspace_python_run_takes_an_import_path() {
    let (_directory, workspace) = workspace();
    let text = workspace.to_string_lossy().into_owned();
    let mut arguments: Vec<String> = [COMMAND, "--workspace", &text, "--cwd", &text]
        .into_iter()
        .chain(["--timeout-seconds", "10", "--python-path", "src", "--"])
        .chain(["python.exe", "-c", "print(1)"])
        .map(str::to_owned)
        .collect();
    // The read-only evaluation profile never takes one.
    assert!(parse(&arguments).is_err());
    // Nor does a workspace run of anything other than Python.
    arguments.splice(
        1..1,
        [
            "--profile".to_owned(),
            crate::windows_workspace::PROFILE.to_owned(),
        ],
    );
    let node = arguments
        .iter()
        .position(|word| word == "python.exe")
        .unwrap();
    arguments[node] = "node.exe".to_owned();
    assert!(parse(&arguments).is_err());
}

fn tsx_workspace() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let workspace = canonical(directory.path()).unwrap();
    for file in [
        "package.json",
        "a.test.ts",
        "node_modules/tsx/package.json",
        "node_modules/tsx/dist/cli.mjs",
        "node_modules/tsx/dist/loader.mjs",
        "node_modules/other/dist/loader.mjs",
    ] {
        let path = workspace.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{}").unwrap();
    }
    let bin = directory.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let node = bin.join("node.exe");
    std::fs::write(&node, b"MZ fixture --experimental-test-isolation").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&node)
        .unwrap()
        .set_len(crate::windows_node_build::MINIMUM_RUNTIME_BYTES)
        .unwrap();
    (directory, workspace, bin)
}

fn test_launch(workspace: &Path, profile: &str, command: &[String]) -> Vec<String> {
    let workspace = workspace.to_string_lossy();
    [
        COMMAND,
        "--profile",
        profile,
        "--workspace",
        &workspace,
        "--cwd",
        &workspace,
        "--timeout-seconds",
        "5",
        "--",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(command.iter().cloned())
    .collect()
}

#[test]
fn a_planned_tsx_test_run_imports_the_staged_loader() {
    // The Windows plan for `npx tsx --test` names tsx's loader as a `file:`
    // URL; the runner hands Node the staged copy's loader instead, so the run
    // never reads the live workspace or starts tsx's launcher.
    let (_directory, workspace, bin) = tsx_workspace();
    let response = crate::windows_node_test::prepare_vitest(&json!({
        "command": ["npx", "tsx", "--test", "a.test.ts"],
        "workspace": workspace,
        "cwd": workspace,
        "search_path": bin,
    }));
    let command: Vec<String> =
        serde_json::from_value(response["value"]["command"].clone()).expect("plan");
    let launch = parse(&test_launch(
        &workspace,
        crate::windows_node_test::PROFILE,
        &command,
    ))
    .unwrap();
    let arguments: Vec<String> = launch
        .arguments
        .iter()
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    // Node's per-file test children never report back under the LPAC token,
    // so the test files run in the one process.
    assert_eq!(
        arguments[..4],
        [
            "--preserve-symlinks",
            "--preserve-symlinks-main",
            "--experimental-test-isolation=none",
            "--import"
        ]
    );
    assert!(
        arguments[4].starts_with("./") && arguments[4].ends_with("/tsx/dist/loader.mjs"),
        "{arguments:?}"
    );
    assert_eq!(arguments[5..], ["--test", "a.test.ts"], "{arguments:?}");
    assert!(launch.build.is_some_and(|build| build.outputs.is_empty()));
}

#[test]
fn a_node_test_run_reads_its_files_from_the_private_copy() {
    let (directory, workspace, bin) = tsx_workspace();
    let app = workspace.join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("a.test.js"), "").unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let outside = canonical(elsewhere.path()).unwrap().join("outside.test.js");
    std::fs::write(&outside, "").unwrap();
    let text = |path: &Path| path.to_string_lossy().into_owned();
    let node = text(&bin.join("node.exe"));
    let launch = |node: &str, words: &[&str]| {
        let command: Vec<String> = [node, "--test"]
            .iter()
            .chain(words)
            .map(|word| (*word).to_owned())
            .collect();
        parse(&test_launch(
            &workspace,
            crate::windows_node_test::NODE_TEST_PROFILE,
            &command,
        ))
    };
    // A file spelled from the drive is read from the copy, not the live tree.
    let started = launch(&node, &[&text(&app.join("a.test.js"))]).unwrap();
    let last = Path::new(started.arguments.last().unwrap());
    assert!(!last.is_absolute(), "{last:?}");
    assert!(last.ends_with("app/a.test.js"), "{last:?}");
    assert!(launch(&node, &["--test-isolation=none", "app/a.test.js"]).is_ok());
    let import = format!("--import={}", text(&app.join("a.test.js")));
    for words in [
        &[text(&outside).as_str()][..],
        &[import.as_str(), "app/a.test.js"],
        &["--test-isolation=process", "app/a.test.js"],
        &["--experimental-test-isolation=process", "app/a.test.js"],
    ] {
        assert!(launch(&node, words).is_err(), "{words:?}");
    }
    // A Node without the option would refuse to start.
    let old = directory.path().join("old");
    std::fs::create_dir_all(&old).unwrap();
    let old = old.join("node.exe");
    std::fs::write(&old, b"MZ fixture").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&old)
        .unwrap()
        .set_len(crate::windows_node_build::MINIMUM_RUNTIME_BYTES)
        .unwrap();
    assert!(launch(&text(&old), &["app/a.test.js"]).is_err());
}

#[test]
fn only_a_test_run_runs_its_files_in_one_process() {
    // The same staged tsx loader without `--test` keeps Node's own options.
    let (_directory, workspace, bin) = tsx_workspace();
    let loader = url::Url::from_file_path(workspace.join("node_modules/tsx/dist/loader.mjs"))
        .unwrap()
        .to_string();
    let command = vec![
        bin.join("node.exe").to_string_lossy().into_owned(),
        "--import".to_owned(),
        loader,
        "a.test.ts".to_owned(),
    ];
    let launch = parse(&test_launch(
        &workspace,
        crate::windows_node_test::PROFILE,
        &command,
    ))
    .unwrap();
    assert!(!launch
        .arguments
        .iter()
        .any(|word| word.to_string_lossy().contains("test-isolation")));
}

#[test]
fn only_the_tsx_loader_is_imported_and_only_by_a_test_run() {
    let (_directory, workspace, bin) = tsx_workspace();
    let node = bin.join("node.exe").to_string_lossy().into_owned();
    let url = |file: &str| {
        url::Url::from_file_path(workspace.join(file))
            .unwrap()
            .to_string()
    };
    let call = |import: String| {
        vec![
            node.clone(),
            "--import".to_owned(),
            import,
            "--test".to_owned(),
            "a.test.ts".to_owned(),
        ]
    };
    let loader = url("node_modules/tsx/dist/loader.mjs");
    assert!(parse(&test_launch(
        &workspace,
        crate::windows_node_test::PROFILE,
        &call(loader.clone())
    ))
    .is_ok());
    for refused in [
        url("node_modules/other/dist/loader.mjs"),
        url("a.test.ts"),
        workspace
            .join("node_modules/tsx/dist/loader.mjs")
            .to_string_lossy()
            .into_owned(),
        "./node_modules/tsx/dist/loader.mjs".to_owned(),
    ] {
        assert!(
            parse(&test_launch(
                &workspace,
                crate::windows_node_test::PROFILE,
                &call(refused.clone())
            ))
            .is_err(),
            "{refused}"
        );
    }
    for profile in [
        crate::windows_node_build::TOOL_PROFILE,
        crate::windows_node_test::NODE_TEST_PROFILE,
    ] {
        assert!(
            parse(&test_launch(&workspace, profile, &call(loader.clone()))).is_err(),
            "{profile}"
        );
    }
}

#[test]
fn inline_python_finds_an_installed_git_on_its_path() {
    // `python -c 'import subprocess; subprocess.run(["git", "status"])'` ran
    // with only the interpreter's folder and the Windows folders on `PATH`, so
    // starting git failed with `WinError 2` and the contained run exited 1.
    let roots = guard_runtime_windows_process::trusted_install_roots();
    let git = git_directory(std::env::var_os("PATH").as_deref(), &roots)
        .expect("git.exe must be on PATH under an installed-programs root");
    let python = Path::new(r"C:\Program Files\Python312\python.exe");
    let path = environment(python, false, false, None)
        .into_iter()
        .find(|(name, _)| name == "PATH")
        .map(|(_, value)| value)
        .unwrap();
    assert!(std::env::split_paths(&path).any(|entry| entry == git));
    let node = environment(python, true, false, None)
        .into_iter()
        .find(|(name, _)| name == "PATH")
        .map(|(_, value)| value)
        .unwrap();
    assert!(!std::env::split_paths(&node).any(|entry| entry == git));
}

#[test]
fn a_git_outside_the_installed_programs_roots_is_not_lent_to_the_run() {
    let directory = tempfile::tempdir().unwrap();
    let folder = canonical(directory.path()).unwrap();
    std::fs::write(folder.join("git.exe"), b"").unwrap();
    let search = std::env::join_paths([folder.clone()]).unwrap();
    let roots = guard_runtime_windows_process::trusted_install_roots();
    assert_eq!(git_directory(Some(&search), &roots), None);
    // The same folder is accepted once it counts as an installed-programs
    // root, so the refusal above is the root check and not a missing file.
    assert_eq!(
        git_directory(Some(&search), std::slice::from_ref(&folder)),
        Some(folder)
    );
}
