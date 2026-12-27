//! Git started by a contained run reads the repository from the copy of its
//! state, never from the live `.git` or its configuration.
use super::tests::{installed_python, workspace};
use super::*;
use std::process::Command;
use std::time::Duration;

// Dedicated native Git CI must not count missing prerequisites as passing tests.
// Local developers can still run the suite without the optional installed tools.
fn skip_unavailable(reason: &str) {
    report_unavailable(
        reason,
        std::env::var_os("HOL_GUARD_REQUIRE_NATIVE_GIT_TESTS").is_some(),
    );
}

fn report_unavailable(reason: &str, required: bool) {
    assert!(
        !required,
        "required native Git regression could not execute: {reason}"
    );
    eprintln!("skipped: {reason}");
}

#[test]
fn missing_prerequisite_fails_in_strict_mode() {
    let required = std::panic::catch_unwind(|| {
        report_unavailable("synthetic unavailable prerequisite", true);
    });
    let optional = std::panic::catch_unwind(|| {
        report_unavailable("synthetic unavailable prerequisite", false);
    });
    assert!(required.is_err());
    assert!(optional.is_ok());
}

/// `HEAD`, the index, refs, objects and `info` only, as the runtime admits.
fn kept(relative: &Path) -> bool {
    let first = relative
        .components()
        .next()
        .map(|part| part.as_os_str().to_string_lossy().to_ascii_lowercase());
    matches!(
        first.as_deref(),
        Some("head" | "index" | "refs" | "objects" | "info")
    )
}

fn git(workspace: &Path, arguments: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(arguments)
        .output()
        .is_ok_and(|output| output.status.success())
}

/// A repository with one committed file, a change to it, an untracked file,
/// a credential in its configuration and a hook.
fn repository() -> Option<(tempfile::TempDir, PathBuf)> {
    let (directory, workspace) = workspace();
    let ready = git(&workspace, &["init", "-q"])
        && git(&workspace, &["add", "visible.txt"])
        && git(
            &workspace,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "-qm",
                "init",
            ],
        )
        && git(
            &workspace,
            &[
                "config",
                "remote.origin.url",
                "https://config-secret-sentinel@example.invalid/repo",
            ],
        );
    if !ready {
        skip_unavailable("git repository fixture setup failed");
        return None;
    }
    fs::write(workspace.join("visible.txt"), "changed").unwrap();
    fs::write(workspace.join("untracked.txt"), "new").unwrap();
    fs::write(
        workspace.join(".git").join("hooks").join("hook-sentinel"),
        "hook",
    )
    .unwrap();
    Some((directory, workspace))
}

fn run(
    workspace: &Path,
    code: &str,
    git_metadata: Option<GitMetadata<'_>>,
) -> Option<CapturedOutput> {
    let python = if std::env::var_os("HOL_GUARD_REQUIRE_NATIVE_GIT_TESTS").is_some() {
        std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .map(|root| root.join("Python314-HolGitFixture").join("python.exe"))
            .filter(|path| path.is_file())
    } else {
        installed_python()
    }
    .or_else(|| {
        skip_unavailable("required Python fixture is unavailable under Program Files");
        None
    })?;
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
    let withhold = |path: &Path| {
        path.components()
            .next()
            .is_some_and(|part| part.as_os_str() == ".git" || part.as_os_str() == ".env")
    };
    Some(
        run_readonly_snapshot(ReadonlySnapshotRun {
            workspace,
            cwd: workspace,
            executable: &python,
            arguments: &arguments,
            environment: &environment,
            withhold: &withhold,
            max_entries: 1000,
            max_bytes: 16 * 1024 * 1024,
            output_cap: 64 * 1024,
            time_limit: Duration::from_secs(120),
            cancel: &cancel,
            job_limits: guard_runtime_windows_process::ResourceLimits {
                active_processes: Some(16),
                ..Default::default()
            },
            build: None,
            stage_executable: false,
            staged_environment: None,
            python: None,
            git_metadata,
            winsock: false,
            node_preload: None,
        })
        .unwrap(),
    )
}

// Preserve the original Git status decision and subprocess input. On the
// known synthetic fixture failure, report a bounded child-stdio diagnostic;
// neither alternate launch can change the original exit or expected output.
const STATUS: &str = r#"import os, subprocess, sys
r = subprocess.run(['git', 'status', '--short'], capture_output=True, text=True)
if r.returncode and '/dev/null' in r.stderr and 'Permission denied' in r.stderr:
    try:
        os.fstat(0)
        print('fixture-stdin:valid', file=sys.stderr)
    except OSError:
        print('fixture-stdin:invalid', file=sys.stderr)
    for label, kwargs in [('inherited', {}), ('empty-pipe', {'input': ''})]:
        try:
            probe = subprocess.run(['git', 'status', '--short'], capture_output=True, text=True, timeout=5, **kwargs)
            denied = '/dev/null' in probe.stderr and 'Permission denied' in probe.stderr
            print(f'fixture-git-{label}:exit={probe.returncode};devnull-denied={denied}', file=sys.stderr)
        except (OSError, subprocess.TimeoutExpired):
            print(f'fixture-git-{label}:unavailable', file=sys.stderr)
sys.stdout.write(r.stdout)
sys.stderr.write(r.stderr)
sys.exit(r.returncode)
"#;

#[test]
fn python_fixture_starts_in_readonly_containment() {
    let (_directory, workspace) = workspace();
    let Some(output) = run(
        &workspace,
        "import os; print(open('visible.txt').read()); print(os.path.exists('.env'))",
        None,
    ) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.exit_code, Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("visible-sentinel"), "{stdout}{stderr}");
    assert_eq!(stdout.lines().last(), Some("False"), "{stdout}{stderr}");
}

#[test]
fn git_status_in_a_contained_run_reads_the_copied_repository() {
    let Some((_directory, workspace)) = repository() else {
        return;
    };
    let config = b"[core]\n\trepositoryformatversion = 0\n";
    let Some(output) = run(
        &workspace,
        STATUS,
        Some(GitMetadata {
            keep: &kept,
            config,
            files: &[],
            max_entries: 1000,
            max_bytes: 16 * 1024 * 1024,
        }),
    ) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.exit_code, Some(0), "{stdout}{stderr}");
    assert!(stdout.contains(" M visible.txt"), "{stdout}{stderr}");
    assert!(stdout.contains("?? untracked.txt"), "{stdout}{stderr}");
    // Only the written configuration and the admitted paths are copied.
    let Some(output) = run(
        &workspace,
        "import os; print(open('.git/config').read()); print(os.path.exists('.git/hooks'))",
        Some(GitMetadata {
            keep: &kept,
            config,
            files: &[],
            max_entries: 1000,
            max_bytes: 16 * 1024 * 1024,
        }),
    ) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!stdout.contains("config-secret-sentinel"), "{stdout}");
    assert!(stdout.contains("repositoryformatversion"), "{stdout}");
    assert_eq!(stdout.lines().last(), Some("False"), "{stdout}");
}

#[test]
fn git_without_the_copied_repository_reports_no_repository() {
    let Some((_directory, workspace)) = repository() else {
        return;
    };
    let Some(output) = run(&workspace, STATUS, None) else {
        return;
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.exit_code, Some(0), "{stderr}");
    assert!(stderr.contains("not a git repository"), "{stderr}");
    assert!(!stderr.contains("Permission denied"), "{stderr}");
}

#[test]
fn a_repository_over_the_budget_is_left_out() {
    let Some((_directory, workspace)) = repository() else {
        return;
    };
    let Some(output) = run(
        &workspace,
        "import os; print(os.path.exists('.git'))",
        Some(GitMetadata {
            keep: &kept,
            config: b"",
            files: &[],
            max_entries: 2,
            max_bytes: 16 * 1024 * 1024,
        }),
    ) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(stdout.trim(), "False", "{stdout}");
}

fn metadata<'a>(keep: &'a dyn Fn(&Path) -> bool) -> GitMetadata<'a> {
    GitMetadata {
        keep,
        files: &[],
        config: b"[core]\n\trepositoryformatversion = 0\n",
        max_entries: 1000,
        max_bytes: 16 * 1024 * 1024,
    }
}

/// A linked worktree of `repository()`, with its own change and untracked
/// file, so its status differs from the main checkout's.
fn linked_worktree(main: &Path, parent: &Path) -> Option<PathBuf> {
    let linked = parent.join("linked");
    if !git(
        main,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "side",
            &linked.to_string_lossy(),
        ],
    ) {
        skip_unavailable("git worktree add failed");
        return None;
    }
    fs::write(linked.join("visible.txt"), "linked change").unwrap();
    fs::write(linked.join("linked-only.txt"), "new").unwrap();
    // Match the ordinary workspace fixture's canonical drive-path spelling.
    // Keep the runtime's exact filesystem-binding checks unchanged.
    let Ok(canonical) = linked.canonicalize() else {
        skip_unavailable("linked worktree canonicalization failed");
        return None;
    };
    Some(fixture_drive_spelling(canonical))
}

/// Only the Windows verbatim drive prefix needs to match the workspace's
/// ordinary drive spelling. UNC and volume paths are already absolute.
fn fixture_drive_spelling(canonical: PathBuf) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Component, Prefix};

    if matches!(
        canonical.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_))
    ) {
        let ordinary: Vec<u16> = canonical.as_os_str().encode_wide().skip(4).collect();
        PathBuf::from(OsString::from_wide(&ordinary))
    } else {
        canonical
    }
}

#[test]
fn fixture_path_spelling_preserves_non_drive_prefixes() {
    for (source, expected) in [
        (r"\\?\C:\linked", r"C:\linked"),
        (
            r"\\?\UNC\server\share\linked",
            r"\\?\UNC\server\share\linked",
        ),
        (r"\\?\Volume{fixture}\linked", r"\\?\Volume{fixture}\linked"),
        (r"C:\linked", r"C:\linked"),
    ] {
        assert_eq!(
            fixture_drive_spelling(PathBuf::from(source)).as_os_str(),
            OsStr::new(expected)
        );
    }
}

#[test]
fn git_status_in_a_linked_worktree_reads_that_worktree() {
    let Some((_directory, main)) = repository() else {
        return;
    };
    let parent = tempfile::tempdir().unwrap();
    let Some(linked) = linked_worktree(&main, parent.path()) else {
        return;
    };
    assert!(linked.join(".git").is_file());
    let Some(output) = run(&linked, STATUS, Some(metadata(&kept))) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.exit_code, Some(0), "{stdout}{stderr}");
    assert!(stdout.contains(" M visible.txt"), "{stdout}{stderr}");
    assert!(stdout.contains("?? linked-only.txt"), "{stdout}{stderr}");
    // The main checkout's untracked file is not this worktree's.
    assert!(!stdout.contains("untracked.txt"), "{stdout}{stderr}");
    let Some(output) = run(
        &linked,
        "import subprocess; print(subprocess.run(['git', 'branch', '--show-current'], capture_output=True, text=True).stdout)",
        Some(metadata(&kept)),
    ) else {
        return;
    };
    assert_eq!(
        output.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "side");
}

#[test]
fn a_git_file_naming_a_worktree_that_does_not_name_it_back_is_not_followed() {
    let Some((_directory, main)) = repository() else {
        return;
    };
    let parent = tempfile::tempdir().unwrap();
    let Some(_linked) = linked_worktree(&main, parent.path()) else {
        return;
    };
    // A second folder claims the registered worktree's Git folder.
    let (_other, impostor) = workspace();
    let registered = main.join(".git").join("worktrees").join("linked");
    fs::write(
        impostor.join(".git"),
        format!("gitdir: {}\n", registered.display()),
    )
    .unwrap();
    let Some(output) = run(
        &impostor,
        "import os; print(os.path.exists('.git'))",
        Some(metadata(&kept)),
    ) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(stdout.trim(), "False", "{stdout}");
}
