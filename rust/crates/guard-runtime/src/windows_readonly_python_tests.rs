use super::super::{capture, dependency_withheld, parse, Launch, COMMAND, PROFILE};
use super::*;
use regex::Regex;
use std::time::Instant;

pub(super) fn write(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A folder of the user profile no trusted root holds, spelled as Guard does.
pub(super) fn folder() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = canonical(directory.path()).unwrap();
    (directory, path)
}

/// What an installation is recognized by, with nothing that could run.
fn shaped(root: &Path) -> PathBuf {
    write(&root.join("python.exe"), b"MZ python312.dll");
    write(&root.join("python312.dll"), b"MZ");
    write(&root.join(r"Lib\os.py"), b"");
    write(&root.join(r"Lib\encodings\__init__.py"), b"");
    write(&root.join(r"Lib\site-packages\own.py"), b"x = 1\n");
    root.join("python.exe")
}

/// A complete Python in the user profile: the one `HOL_GUARD_TEST_USER_PYTHON`
/// names, or else the needed parts of an all-users install or of the first
/// Python on `PATH`. Each test gets a copy of its own, so it may add to it.
pub(super) fn installed(root: &Path) -> Option<PathBuf> {
    let live = std::env::var_os("HOL_GUARD_TEST_USER_PYTHON")
        .map(PathBuf::from)
        .or_else(super::super::tests::installed_python)
        .or_else(|| {
            std::env::split_paths(&std::env::var_os("PATH")?)
                .map(|folder| folder.join("python.exe"))
                .find(|python| root_of(python, root.parent().unwrap()).is_some())
        });
    let Some(live) = live else {
        eprintln!("skipped: no Python to copy");
        return None;
    };
    let needed = withheld(Packages::Unused);
    let source = live.parent().unwrap();
    let mut folders = vec![PathBuf::new()];
    while let Some(folder) = folders.pop() {
        std::fs::create_dir_all(root.join(&folder)).unwrap();
        for entry in std::fs::read_dir(source.join(&folder)).unwrap().flatten() {
            let relative = folder.join(entry.file_name());
            if needed(&relative) {
                continue;
            }
            if entry.file_type().unwrap().is_dir() {
                folders.push(relative);
            } else {
                std::fs::copy(entry.path(), root.join(&relative)).unwrap();
            }
        }
    }
    std::fs::create_dir_all(root.join(r"Lib\site-packages")).unwrap();
    Some(root.join("python.exe"))
}

/// A run as `parse` reads it from the arguments the hook wrote.
fn launched(profile: &str, workspace: &Path, command: &[&str]) -> Launch {
    let workspace = workspace.to_string_lossy();
    let mut arguments = vec![COMMAND.to_owned()];
    if profile != PROFILE {
        arguments.extend(["--profile".to_owned(), profile.to_owned()]);
    }
    arguments.extend(
        [
            "--workspace",
            &workspace,
            "--cwd",
            &workspace,
            "--timeout-seconds",
            "90",
            "--",
        ]
        .map(str::to_owned),
    );
    arguments.extend(command.iter().map(|part| (*part).to_owned()));
    parse(&arguments).unwrap()
}

/// Runs it and returns the status and what it printed on both streams.
pub(super) fn ran(launch: &Launch) -> (Option<i32>, String) {
    let unset = || std::cell::Cell::new(false);
    let started = Instant::now();
    let output = capture(launch, false, false, &unset(), &unset()).unwrap();
    eprintln!("contained run took {:?}", started.elapsed());
    let text = [output.stdout, output.stderr].concat();
    (
        output.exit_code,
        String::from_utf8_lossy(&text).into_owned(),
    )
}

/// Fails with the entries that differ, not with the whole listing.
fn assert_unchanged(root: &Path, before: &[String]) {
    let now = state(root);
    let gone: Vec<_> = before.iter().filter(|entry| !now.contains(entry)).collect();
    let new: Vec<_> = now.iter().filter(|entry| !before.contains(entry)).collect();
    assert!(
        gone.is_empty() && new.is_empty(),
        "before {gone:#?} now {new:#?}"
    );
}

/// Every entry below `root` with its content and times, and who may use it.
fn state(root: &Path) -> Vec<String> {
    let mut found = vec![];
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap().flatten() {
            // A listing may still show a folder's earlier time; its own handle
            // does not.
            let data = std::fs::metadata(entry.path()).unwrap();
            let bytes = if data.is_dir() {
                folders.push(entry.path());
                Vec::new()
            } else {
                std::fs::read(entry.path()).unwrap()
            };
            let digest = <sha2::Sha256 as sha2::Digest>::digest(&bytes);
            found.push(format!(
                "{:?} {:?} {digest:x}",
                entry.path(),
                data.modified()
            ));
        }
    }
    found.sort();
    let python = root.join("Python312");
    for path in [
        root.to_path_buf(),
        python.join("python.exe"),
        python.join("Lib"),
        python,
    ] {
        let listed = std::process::Command::new("icacls")
            .arg(path)
            .output()
            .unwrap();
        found.push(String::from_utf8_lossy(&listed.stdout).into_owned());
    }
    found
}

#[test]
fn a_complete_user_installation_is_accepted_and_anything_less_is_refused() {
    let (_workspace, workspace) = folder();
    let (_profile, profile) = folder();
    let complete = shaped(&profile.join("complete"));
    assert_eq!(interpreter(&complete, &workspace).unwrap(), complete);
    let launch = PythonLaunch::of(&complete, &workspace, &[], None)
        .unwrap()
        .unwrap();
    assert_eq!(launch.root, profile.join("complete"));
    assert_eq!(launch.packages, Packages::Copied);

    let alone = profile.join(r"alone\python.exe");
    write(&alone, b"MZ");
    let no_library = shaped(&profile.join("no-library"));
    std::fs::remove_file(profile.join(r"no-library\python312.dll")).unwrap();
    let environment = shaped(&profile.join(r"environment\Scripts"));
    write(&profile.join(r"environment\pyvenv.cfg"), b"home = x\n");
    let conda = shaped(&profile.join("conda"));
    write(&profile.join(r"conda\conda-meta\history"), b"");
    let inside = shaped(&workspace.join("tools"));
    for refused in [alone, no_library, environment, conda, inside] {
        let error = interpreter(&refused, &workspace).unwrap_err();
        assert_eq!(error.reason_code, UNAVAILABLE, "{refused:?}");
        assert!(
            error.message.contains("installed for all users"),
            "{refused:?}"
        );
    }
    // A workspace inside the installation would be copied as part of it.
    let nested = profile.join(r"complete\Lib\project");
    std::fs::create_dir_all(&nested).unwrap();
    assert!(interpreter(&complete, &nested).is_err());
}

#[test]
fn an_installation_that_changed_after_the_launch_was_read_is_refused() {
    let (_workspace, workspace) = folder();
    let (_profile, root) = folder();
    let python = shaped(&root);
    let launch = PythonLaunch::of(&python, &workspace, &[], None)
        .unwrap()
        .unwrap();
    assert!(launch.still_installed().is_ok());
    std::fs::remove_file(root.join("python312.dll")).unwrap();
    assert!(launch.still_installed().is_err());
    assert!(PythonLaunch::of(&python, &workspace, &[], None).is_err());
}

#[test]
fn the_copy_holds_what_a_run_needs_and_nothing_else() {
    let patterns: Vec<Regex> = guard_command::credential_patterns::patterns()
        .iter()
        .map(|pattern| Regex::new(pattern).unwrap())
        .collect();
    let credentials = dependency_withheld(&patterns);
    let left_out =
        |packages, path: &str| withheld(packages)(Path::new(path)) || credentials(Path::new(path));
    for path in [
        "python.exe",
        "python3.dll",
        "python312.dll",
        "vcruntime140.dll",
        "DLLs",
        r"DLLs\_ssl.pyd",
        r"DLLs\libssl-3.dll",
        r"DLLs\sqlite3.dll",
        "Lib",
        r"Lib\os.py",
        r"Lib\secrets.py",
        r"Lib\token.py",
        r"Lib\netrc.py",
        r"Lib\json\decoder.py",
        r"Lib\unittest\mock.py",
        r"Lib\venv\__init__.py",
        r"Lib\site-packages",
        r"Lib\site-packages\package\tests\data.py",
    ] {
        assert!(!left_out(Packages::Copied, path), "{path}");
    }
    for path in [
        "Doc",
        "include",
        "libs",
        "tcl",
        "Tools",
        "Scripts",
        "share",
        "notes.txt",
        "pythonw.exe",
        ".env",
        r"DLLs\_tkinter.pyd",
        r"DLLs\tcl86t.dll",
        r"DLLs\tk86t.dll",
        r"Lib\test",
        r"Lib\unittest\test",
        r"Lib\idlelib",
        r"Lib\tkinter",
        r"Lib\turtledemo",
        r"Lib\ensurepip",
        r"Lib\__pycache__",
        r"Lib\json\__pycache__",
        r"Lib\site-packages\package\__pycache__",
        r"Lib\site-packages\.git",
        r"Lib\site-packages\package\.env",
        r"Lib\site-packages\package\wallet_key.pem",
    ] {
        assert!(left_out(Packages::Copied, path), "{path}");
    }
    for packages in [Packages::Unused, Packages::TooLarge] {
        assert!(left_out(packages, r"Lib\site-packages"));
    }
}

#[test]
fn base_packages_are_copied_only_when_the_run_uses_them_and_they_fit() {
    let (_workspace, workspace) = folder();
    let (_profile, profile) = folder();
    let root = profile.join("python");
    let python = shaped(&root);
    let of = |arguments: &[&str], environment: Option<&Path>| {
        let arguments: Vec<String> = arguments.iter().map(|part| (*part).to_owned()).collect();
        PythonLaunch::of(&python, &workspace, &arguments, environment)
            .unwrap()
            .unwrap()
    };
    for flags in [&["-I", "-S"][..], &["-IS"], &["-SI"], &["-u", "-IS"]] {
        let run = [flags, &["-m", "unittest"]].concat();
        assert_eq!(of(&run, None).packages, Packages::Unused, "{run:?}");
    }
    assert_eq!(of(&["-I", "a.py"], None).packages, Packages::Copied);
    assert_eq!(of(&["a.py", "-S"], None).packages, Packages::Copied);
    assert_eq!(of(&["-c", "-S"], None).packages, Packages::Copied);
    for option in ["-X", "-W", "-bX"] {
        let run = [option, "-IS", "-m", "pytest"];
        assert_eq!(of(&run, None).packages, Packages::Copied, "{run:?}");
    }
    let environment = profile.join("environment");
    // Python shares the base's packages unless the last value says otherwise.
    for (recorded, packages) in [
        ("home = x\n", Packages::Copied),
        ("include-system-site-packages = false\n", Packages::Unused),
        ("include-system-site-packages = true\n", Packages::Copied),
        (
            "include-system-site-packages = true\nInclude-System-Site-Packages = False\n",
            Packages::Unused,
        ),
    ] {
        write(&environment.join("pyvenv.cfg"), recorded.as_bytes());
        assert_eq!(of(&[], Some(&environment)).packages, packages, "{recorded}");
        let without_site = of(&["-IS"], Some(&environment)).packages;
        assert_eq!(without_site, Packages::Unused, "{recorded}");
    }

    let large = std::fs::File::create(root.join(r"Lib\site-packages\large.bin")).unwrap();
    large.set_len(MAX_PACKAGE_BYTES + 1).unwrap();
    let launch = of(&["a.py"], None);
    assert_eq!(launch.packages, Packages::TooLarge);
    assert!(launch.failure_note(1).is_some());
    assert!(launch.failure_note(0).is_none());
    assert!(of(&["-S", "a.py"], None).failure_note(1).is_none());
    std::fs::remove_dir_all(root.join(r"Lib\site-packages")).unwrap();
    assert!(of(&["a.py"], None).failure_note(1).is_none());
}

/// The whole promise: a per-user Python runs, sees none of the profile, not
/// even its own live installation, and is left exactly as it was.
#[test]
fn a_user_python_runs_from_a_copy_and_reads_nothing_of_the_profile() {
    let (_profile, profile) = folder();
    let root = profile.join("Python312");
    let Some(python) = installed(&root) else {
        return;
    };
    write(&root.join(r"Lib\site-packages\own_module.py"), b"x = 1\n");
    // A path file may name any folder. It is read inside the run and copies
    // nothing from there.
    let private = profile.join("private");
    write(&private.join("outside_module.py"), b"x = 1\n");
    write(
        &root.join(r"Lib\site-packages\outside.pth"),
        format!("{}\n", private.display()).as_bytes(),
    );
    let (_workspace, workspace) = folder();
    let script = format!(
        r#"
import json, os, sqlite3, ssl, subprocess, sys
import own_module
def fails(action):
    try:
        action()
    except (OSError, ImportError):
        return True
    return False
live = {live:?}
print(json.dumps(dict(
    database=sqlite3.connect(":memory:").execute("select 41 + 1").fetchone()[0],
    ssl=bool(ssl.create_default_context()),
    file=fails(lambda: open({private:?})),
    install=fails(lambda: open(os.path.join(live, "Lib", "os.py"))),
    write=fails(lambda: open(os.path.join(live, "planted.txt"), "w")),
    module=fails(lambda: __import__("outside_module")),
    copy=fails(lambda: open(os.path.join(sys.prefix, "planted.txt"), "w")),
    prefix=live.lower() not in sys.prefix.lower(),
    beside=os.path.dirname(sys.executable) == os.environ["PATH"].split(";")[0],
    named=[k for k, v in os.environ.items() if {profile:?}.lower() in v.lower()],
    usersite=os.environ.get("PYTHONNOUSERSITE"),
    bytecode=sys.dont_write_bytecode,
    child=subprocess.run(["python", "-c", "print(7)"], capture_output=True, text=True).stdout.strip(),
)))
"#,
        live = root.to_str().unwrap(),
        private = private.join("outside_module.py").to_str().unwrap(),
        profile = profile.to_str().unwrap(),
    );
    write(&workspace.join("check.py"), script.as_bytes());
    let before = state(&profile);
    for profile_name in [PROFILE, crate::windows_workspace::PROFILE] {
        let launch = launched(
            profile_name,
            &workspace,
            &[python.to_str().unwrap(), "check.py"],
        );
        let (status, text) = ran(&launch);
        assert_eq!(status, Some(0), "{profile_name}: {text}");
        let value: serde_json::Value = serde_json::from_str(text.trim()).expect(&text);
        assert_eq!(value["database"], 42, "{text}");
        for held in [
            "ssl", "file", "install", "write", "module", "copy", "prefix", "beside", "bytecode",
        ] {
            assert_eq!(value[held], true, "{profile_name}: {held}: {text}");
        }
        assert_eq!(value["named"], serde_json::json!([]), "{text}");
        assert_eq!(value["usersite"], "1", "{text}");
        assert_eq!(value["child"], "7", "{profile_name}: {text}");
    }
    assert_unchanged(&profile, &before);
}

/// `.venv\Scripts\pytest` over a per-user base, with the environment in the
/// workspace and outside it. `pytest` here only reports where it runs from.
#[test]
fn an_environment_of_a_user_python_runs_over_the_copied_base() {
    let (_profile, profile) = folder();
    let root = profile.join("Python312");
    let Some(python) = installed(&root) else {
        return;
    };
    let (_workspace, workspace) = folder();
    let inside = workspace.join(".venv");
    let outside = profile.join("environment");
    for environment in [&inside, &outside] {
        let made = std::process::Command::new(&python)
            .args(["-I", "-m", "venv", "--without-pip"])
            .arg(environment)
            .status()
            .unwrap();
        assert!(made.success());
        write(
            &environment.join(r"Lib\site-packages\pytest.py"),
            b"import json, os, ssl, sys\nprint(json.dumps([sys.prefix, sys.base_prefix, \
              sys._base_executable, os.path.abspath(os.__file__)]))\n",
        );
    }
    let before = state(&profile);
    let configured = std::fs::read(inside.join("pyvenv.cfg")).unwrap();
    let outside_program = outside.join(r"Scripts\python.exe");
    for program in [
        ".venv/Scripts/python.exe",
        outside_program.to_str().unwrap(),
    ] {
        let launch = launched(
            crate::windows_pytest::PROFILE,
            &workspace,
            &[program, "-m", "pytest"],
        );
        assert_eq!(
            launch.python.as_ref().unwrap().packages,
            Packages::Unused,
            "{program}"
        );
        let (status, text) = ran(&launch);
        assert_eq!(status, Some(0), "{program}: {text}");
        let named: Vec<String> = serde_json::from_str(text.trim()).expect(&text);
        for path in &named {
            assert!(
                path.contains("hol-guard-readonly-"),
                "{program}: {path} is not in the copy: {text}"
            );
        }
        for path in &named[1..] {
            assert!(path.contains(r"\python"), "{program}: {path}: {text}");
        }
    }
    assert_unchanged(&profile, &before);
    assert_eq!(
        std::fs::read(inside.join("pyvenv.cfg")).unwrap(),
        configured
    );
}

/// Without room for the base packages the run still starts, and the note is
/// what explains the import that failed.
#[test]
fn a_run_without_the_base_packages_says_so_when_it_fails() {
    let (_profile, profile) = folder();
    let root = profile.join("Python312");
    let Some(python) = installed(&root) else {
        return;
    };
    write(&root.join(r"Lib\site-packages\own_module.py"), b"");
    std::fs::File::create(root.join(r"Lib\site-packages\large.bin"))
        .unwrap()
        .set_len(MAX_PACKAGE_BYTES + 1)
        .unwrap();
    let (_workspace, workspace) = folder();
    write(&workspace.join("one.py"), b"import own_module\n");
    let launch = launched(PROFILE, &workspace, &[python.to_str().unwrap(), "one.py"]);
    assert_eq!(launch.python.as_ref().unwrap().packages, Packages::TooLarge);
    let (status, text) = ran(&launch);
    assert_eq!(status, Some(1), "{text}");
    assert!(text.contains("own_module"), "{text}");
    assert!(launch.python.unwrap().failure_note(1).is_some());
}

#[test]
fn a_run_that_changes_a_protected_file_keeps_none_of_its_changes() {
    let (_profile, profile) = folder();
    let Some(python) = installed(&profile.join("Python312")) else {
        return;
    };
    let (_workspace, workspace) = folder();
    write(&workspace.join("AGENTS.md"), b"rules");
    let read = |name: &str| std::fs::read(workspace.join(name)).unwrap();
    let run = |script: &str| {
        let command = [python.to_str().unwrap(), "-c", script];
        let launch = launched(crate::windows_workspace::PROFILE, &workspace, &command);
        let unset = || std::cell::Cell::new(false);
        capture(&launch, false, false, &unset(), &unset()).map(|output| output.exit_code)
    };
    let error = run("open('a.txt', 'w').close(); open('AGENTS.md', 'w').close()").unwrap_err();
    assert!(error
        .message
        .ends_with(guard_contained_process::PROTECTED_LEFT));
    assert_eq!(read("AGENTS.md"), b"rules");
    assert!(!workspace.join("a.txt").exists());
    run("open('b.txt', 'w').write(open('AGENTS.md').read())").unwrap();
    assert_eq!(read("b.txt"), b"rules");
}
