//! Git started by a contained run reads the repository from the copy of its
//! state, never from the live `.git` or its configuration.
use super::tests::{installed_python, workspace};
use super::*;
use std::process::Command;
use std::time::Duration;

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
        eprintln!("skipped: git is not available");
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
    let python = installed_python().or_else(|| {
        eprintln!("skipped: no Python installed under Program Files");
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
            deadline: Instant::now() + Duration::from_secs(120),
            cancel: &cancel,
            job_limits: guard_runtime_windows_process::ResourceLimits {
                active_processes: Some(16),
                ..Default::default()
            },
            build: None,
            stage_executable: false,
            staged_environment: None,
            git_metadata,
        })
        .unwrap(),
    )
}

const STATUS: &str = "import subprocess, sys; r = subprocess.run(['git', 'status', '--short'], capture_output=True, text=True); sys.stdout.write(r.stdout); sys.stderr.write(r.stderr); sys.exit(r.returncode)";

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
            max_entries: 1000,
            max_bytes: 16 * 1024 * 1024,
        }),
    ) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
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
            max_entries: 2,
            max_bytes: 16 * 1024 * 1024,
        }),
    ) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.trim(), "False", "{stdout}");
}
