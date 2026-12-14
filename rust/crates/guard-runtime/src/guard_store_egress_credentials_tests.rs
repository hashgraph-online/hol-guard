use super::*;

#[test]
fn only_plain_https_remotes_are_asked_about() {
    let remotes: Vec<String> = [
        "https://code.example.test/example-org/app.git",
        "https://example-user@Code.Example.Test/example-org/other.git",
        "https://mirror.example.test/example-org/app.git",
        "https://user:embedded@leaky.example.test/example-org/app.git",
        "https://ported.example.test:8443/example-org/app.git",
        "http://plain.example.test/example-org/app.git",
        "git@ssh.example.test:example-org/app.git",
        "ssh://git@ssh.example.test/example-org/app.git",
        "not a url",
    ]
    .iter()
    .map(|text| (*text).to_owned())
    .collect();
    assert_eq!(
        https_hosts(&remotes),
        vec![
            ("code.example.test".to_owned(), None),
            ("mirror.example.test".to_owned(), None),
        ]
    );
}

#[test]
fn a_fill_answer_must_name_the_host_and_carry_both_parts() {
    let good = b"protocol=https\nhost=code.example.test\nusername=example-user\npassword=synthetic-fill-secret\n";
    let (user, secret) = parse_fill(good, "code.example.test").unwrap();
    assert_eq!(
        (user.as_str(), secret.as_str()),
        ("example-user", "synthetic-fill-secret")
    );
    assert!(parse_fill(good, "other.example.test").is_none());
    assert!(parse_fill(
        b"host=code.example.test\nusername=example-user\n",
        "code.example.test"
    )
    .is_none());
    assert!(parse_fill(
        b"username=u\npassword=synthetic-fill-secret\n",
        "code.example.test"
    )
    .is_none());
}

#[test]
fn nothing_is_lent_unless_the_gate_names_the_family() {
    let remotes = vec!["https://code.example.test/example-org/app.git".to_owned()];
    let credentials = lend(
        &BTreeSet::new(),
        &remotes,
        Path::new("/nonexistent-home"),
        Path::new("/nonexistent-work"),
    );
    assert_eq!(credentials.hosts().count(), 0);
}

#[test]
fn a_home_the_box_can_write_is_never_asked() {
    let work = Path::new("/synthetic/work");
    assert!(box_writes_home(work, work));
    assert!(box_writes_home(&work.join("home"), work));
    assert!(box_writes_home(Path::new("relative-home"), work));
    assert!(!box_writes_home(Path::new("/synthetic/home"), work));
    // A workspace under the home folder is the usual layout.
    assert!(!box_writes_home(Path::new("/synthetic"), work));
}

#[cfg(unix)]
mod helper {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A stand-in `git` that answers a fill from what it was run with.
    fn fake_git(directory: &Path, body: &str) -> PathBuf {
        let path = directory.join("git");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn the_helper_runs_outside_any_repository_with_prompts_off() {
        let directory = tempfile::tempdir().unwrap();
        let git = fake_git(
            directory.path(),
            r#"[ "$1 $2" = "credential fill" ] || exit 3
while read -r line && [ -n "$line" ]; do
  case "$line" in host=*) host="${line#host=}";; username=*) user="${line#username=}";; esac
done
printf 'protocol=https\nhost=%s\nusername=%s\npassword=cwd%s-dir%s-prompt%s-home%s\n' \
  "$host" "$user" "$(pwd)" "${GIT_DIR:-none}" "$GIT_TERMINAL_PROMPT" "$HOME""#,
        );
        let (user, secret) = fill(
            &git,
            "code.example.test",
            Some("example-user"),
            Path::new("/synthetic-home"),
        )
        .unwrap();
        assert_eq!(user.as_str(), "example-user");
        assert_eq!(secret.as_str(), "cwd/-dirnone-prompt0-home/synthetic-home");
    }

    #[test]
    fn a_failed_or_slow_helper_lends_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let failing = fake_git(directory.path(), "exit 1");
        assert!(fill(&failing, "code.example.test", None, Path::new("/h")).is_none());
        let slow_directory = tempfile::tempdir().unwrap();
        let slow = fake_git(slow_directory.path(), "sleep 30");
        let started = Instant::now();
        assert!(fill_within(
            &slow,
            "code.example.test",
            None,
            Path::new("/h"),
            Duration::from_millis(300)
        )
        .is_none());
        assert!(started.elapsed() < Duration::from_secs(10));
        // Git exits, but a helper it left behind keeps the output open.
        let lingering_directory = tempfile::tempdir().unwrap();
        let lingering = fake_git(lingering_directory.path(), "sleep 30 &\nexit 0");
        let started = Instant::now();
        assert!(fill_within(
            &lingering,
            "code.example.test",
            None,
            Path::new("/h"),
            Duration::from_millis(300)
        )
        .is_none());
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
