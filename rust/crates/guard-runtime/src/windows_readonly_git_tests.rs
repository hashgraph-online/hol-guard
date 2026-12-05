use super::*;

#[test]
fn only_repository_state_is_kept() {
    for path in [
        "HEAD",
        "index",
        "packed-refs",
        "refs",
        "refs/heads/main",
        "objects",
        "objects/pack/pack-1.pack",
        "objects/ab/cdef",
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
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tautocrlf = true\n\
         [extensions]\n\tobjectformat = sha256\n"
    );
    assert!(written(":").is_empty());
}

#[test]
fn only_code_that_names_git_copies_the_repository() {
    let arguments = |code: &str| vec![OsString::from("-c"), OsString::from(code)];
    assert!(reads_git(&arguments(
        "import subprocess; subprocess.run(['git', 'status'])"
    )));
    assert!(!reads_git(&arguments("print(1)")));
}
