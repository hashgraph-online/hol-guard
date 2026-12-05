//! Copies of virtual environments: one staged from outside the workspace,
//! and the hard links a package installer leaves in one.

use super::tests::{installed_python, workspace};
use super::*;
use std::time::Duration;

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
        git_metadata: None,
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
