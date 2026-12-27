use super::*;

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

#[test]
fn only_repository_state_is_kept() {
    for path in [
        "HEAD",
        "index",
        "packed-refs",
        "refs",
        "refs/heads/main",
        "sharedindex.0123abcd",
        "info",
        "info/exclude",
        "info/attributes",
    ] {
        assert!(kept(Path::new(path)), "{path}");
    }
    for path in [
        "config",
        "config.worktree",
        "hooks",
        "hooks/pre-commit",
        "logs/HEAD",
        "FETCH_HEAD",
        "ORIG_HEAD",
        "modules/sub/config",
        "lfs/objects/x",
        "info/refs",
        "objects",
        "objects/pack/pack-1.pack",
        "objects/ab/cdef",
        "objects/info/alternates",
        "objects/info/http-alternates",
        "credentials",
    ] {
        assert!(!kept(Path::new(path)), "{path}");
    }
}

#[test]
fn the_written_configuration_holds_only_read_settings() {
    let text = String::from_utf8(written(
        "core.repositoryformatversion 0\n\
         core.filemode false\n\
         core.autocrlf input\n\
         core.autocrlf true\n\
         core.fsmonitor true\n\
         core.sshcommand ssh\n\
         remote.origin.url https://token@example.invalid/repo\n\
         core.eol crlf lf\n\
         core.ignorecase\n\
         extensions.objectformat sha256\n",
    ))
    .unwrap();
    assert_eq!(
        text,
        "[status]\n\trenames = false\n[diff]\n\trenames = false\n\
         [core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tautocrlf = true\n\
         \tignorecase = true\n[extensions]\n\tobjectformat = sha256\n"
    );
    assert_eq!(
        written(":"),
        b"[status]\n\trenames = false\n[diff]\n\trenames = false\n"
    );
}

#[test]
fn only_code_that_names_git_copies_the_repository() {
    let arguments = |code: &str| vec![OsString::from("-c"), OsString::from(code)];
    assert!(reads_git(&arguments(
        "import subprocess; subprocess.run(['git', 'status'])"
    )));
    assert!(!reads_git(&arguments("print(1)")));
}

fn git_in(arguments: &[&std::ffi::OsStr]) -> Option<std::process::Output> {
    Command::new("git").args(arguments).output().ok()
}

fn git_ok(directory: &Path, arguments: &[&str]) -> Option<String> {
    let mut all: Vec<&std::ffi::OsStr> = vec!["-C".as_ref(), directory.as_os_str()];
    all.extend(
        arguments
            .iter()
            .map(|argument| std::ffi::OsStr::new(*argument)),
    );
    git_in(&all)
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[test]
fn the_copied_history_names_files_but_holds_none_of_their_contents() {
    let source = tempfile::tempdir().unwrap();
    let source = source.path();
    if git_ok(source, &["init", "-q"]).is_none() {
        skip_unavailable("git repository fixture setup failed");
        return;
    }
    fs::write(source.join(".env"), "TOKEN=history-secret-sentinel\n").unwrap();
    fs::write(source.join("visible.txt"), "one\n").unwrap();
    git_ok(source, &["add", "-A"]).unwrap();
    git_ok(
        source,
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
    .unwrap();
    fs::write(source.join("visible.txt"), "two\n").unwrap();
    let files = history_without_contents(Path::new("git"), source, 16 * 1024 * 1024)
        .expect("the history is prepared");
    assert_eq!(files.len(), 2);
    // A repository holding only what the snapshot copies: HEAD, the index,
    // the branch ref, the written configuration and the prepared pack.
    let copy = tempfile::tempdir().unwrap();
    let dot = copy.path().join(".git");
    fs::create_dir_all(dot.join("objects").join("info")).unwrap();
    fs::copy(source.join(".git").join("HEAD"), dot.join("HEAD")).unwrap();
    fs::copy(source.join(".git").join("index"), dot.join("index")).unwrap();
    let branch = git_ok(source, &["symbolic-ref", "HEAD"]).unwrap();
    let commit = git_ok(source, &["rev-parse", "HEAD"]).unwrap();
    let reference = dot.join(&branch);
    fs::create_dir_all(reference.parent().unwrap()).unwrap();
    fs::write(&reference, format!("{commit}\n")).unwrap();
    for (relative, bytes) in &files {
        let path = dot.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
    fs::write(dot.join("config"), written("")).unwrap();
    let in_copy = |arguments: &[&str]| {
        let mut all: Vec<&std::ffi::OsStr> = vec![
            "--git-dir".as_ref(),
            dot.as_os_str(),
            "--work-tree".as_ref(),
            source.as_os_str(),
        ];
        all.extend(
            arguments
                .iter()
                .map(|argument| std::ffi::OsStr::new(*argument)),
        );
        git_in(&all).unwrap()
    };
    let status = in_copy(&["status", "--short"]);
    let stdout = String::from_utf8_lossy(&status.stdout);
    let stderr = String::from_utf8_lossy(&status.stderr);
    assert!(status.status.success(), "{stdout}{stderr}");
    assert_eq!(stdout.trim(), "M visible.txt", "{stdout}{stderr}");
    assert!(in_copy(&["cat-file", "-e", "HEAD"]).status.success());
    let secret = in_copy(&["cat-file", "-p", "HEAD:.env"]);
    assert!(!secret.status.success());
    assert!(!String::from_utf8_lossy(&secret.stdout).contains("history-secret-sentinel"));
    // Every pack file was prepared here; the live store was not copied.
    assert!(files
        .iter()
        .all(|(relative, _)| relative.starts_with(Path::new("objects").join("pack"))));
}

#[test]
fn a_repository_with_no_commit_gets_no_history() {
    let source = tempfile::tempdir().unwrap();
    if git_ok(source.path(), &["init", "-q"]).is_none() {
        skip_unavailable("git repository fixture setup failed");
        return;
    }
    assert_eq!(
        history_without_contents(Path::new("git"), source.path(), 1024),
        Some(Vec::new())
    );
}
