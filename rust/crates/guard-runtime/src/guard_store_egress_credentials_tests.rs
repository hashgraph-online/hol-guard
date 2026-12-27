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
        &[],
        Path::new("/nonexistent-home"),
        Path::new("/nonexistent-work"),
    );
    assert_eq!(credentials.hosts().count(), 0);
}

#[test]
fn a_registry_token_is_lent_without_git_and_never_from_a_box_written_home() {
    let home = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join(".npmrc"),
        "//registry.packages.example.test/:_authToken=synthetic-registry-token\n",
    )
    .unwrap();
    let families = BTreeSet::from([CredentialFamilyV1::PackageRegistry]);
    let registries = vec!["https://registry.packages.example.test/".to_owned()];
    let credentials = lend(&families, &[], &registries, home.path(), work.path());
    let lent: Vec<(String, String)> = credentials
        .registries()
        .map(|(host, prefix)| (host.to_string(), prefix.to_owned()))
        .collect();
    assert_eq!(
        lent,
        [("registry.packages.example.test".to_owned(), "/".to_owned())]
    );
    let inside = lend(&families, &[], &registries, home.path(), home.path());
    assert_eq!(inside.hosts().count(), 0);
}

#[test]
fn a_home_the_box_can_write_is_never_asked() {
    // An absolute path on every platform, which need not exist.
    let root = std::env::temp_dir().join("synthetic-egress-root");
    let work = root.join("work");
    let work = work.as_path();
    assert!(box_writes_home(work, work));
    assert!(box_writes_home(&work.join("home"), work));
    assert!(box_writes_home(Path::new("relative-home"), work));
    assert!(!box_writes_home(&root.join("home"), work));
    // A workspace under the home folder is the usual layout.
    assert!(!box_writes_home(&root, work));
}

#[test]
fn nothing_the_box_can_write_reaches_the_helper() {
    let root = std::env::temp_dir().join("synthetic-egress-root");
    let work = root.join("work");
    let outside = root.join("config");
    for name in ["XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "TMPDIR"] {
        assert!(forwarded(name, work.join("config").as_os_str(), &work).is_none());
        assert!(forwarded(name, std::ffi::OsStr::new("relative"), &work).is_none());
        assert_eq!(
            forwarded(name, outside.as_os_str(), &work).as_deref(),
            Some(outside.as_os_str())
        );
    }
    let bin = root.join("bin");
    let path = std::env::join_paths([
        work.join("node_modules").join(".bin"),
        bin.clone(),
        PathBuf::from("relative-bin"),
    ])
    .unwrap();
    let kept = forwarded("PATH", &path, &work).unwrap();
    assert_eq!(std::env::split_paths(&kept).collect::<Vec<_>>(), vec![bin]);
    let only_inside = std::env::join_paths([work.join("bin")]).unwrap();
    assert!(forwarded("PATH", &only_inside, &work).is_none());
    assert_eq!(
        forwarded("LANG", std::ffi::OsStr::new("C.UTF-8"), &work).as_deref(),
        Some(std::ffi::OsStr::new("C.UTF-8"))
    );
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
            Path::new("/synthetic-work"),
        )
        .unwrap();
        assert_eq!(user.as_str(), "example-user");
        assert_eq!(secret.as_str(), "cwd/-dirnone-prompt0-home/synthetic-home");
    }

    #[test]
    fn a_failed_or_slow_helper_lends_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let failing = fake_git(directory.path(), "exit 1");
        let (home, work) = (Path::new("/h"), Path::new("/w"));
        assert!(fill(&failing, "code.example.test", None, home, work).is_none());
        let slow_directory = tempfile::tempdir().unwrap();
        let slow = fake_git(slow_directory.path(), "sleep 30");
        let started = Instant::now();
        assert!(fill_within(
            &slow,
            "code.example.test",
            None,
            home,
            work,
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
            home,
            work,
            Duration::from_millis(300)
        )
        .is_none());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn an_answer_past_the_output_cap_lends_nothing() {
        let directory = tempfile::tempdir().unwrap();
        // A synthetic password long enough that a capped read would cut it
        // and still leave a `password=` line to parse.
        let long = fake_git(
            directory.path(),
            "printf 'host=code.example.test\\nusername=user\\npassword='\nhead -c 70000 /dev/zero | tr '\\0' a\nprintf '\\n'",
        );
        let (home, work) = (Path::new("/h"), Path::new("/w"));
        assert!(fill(&long, "code.example.test", None, home, work).is_none());
    }
}

#[test]
fn ssh_remotes_of_the_git_user_are_reached_over_https() {
    let remotes: Vec<String> = [
        "git@code.example.test:owner/app.git",
        "ssh://git@Mirror.Example.Test/owner/app.git",
        "ssh://git@port.example.test:22/owner/app.git",
        "git+ssh://git@plus.example.test/owner/app.git",
        "git@code.example.test:owner/other.git",
        // Another user, another port, an address, a local name, a path:
        // each keeps its own transport.
        "deploy@user.example.test:owner/app.git",
        "ssh://git@high-port.example.test:2222/owner/app.git",
        "git@192.0.2.10:owner/app.git",
        "git@localhost:owner/app.git",
        "/srv/repos/app.git",
        "https://web.example.test/owner/app.git",
        "git@bad_name.example.test:owner/app.git",
        // Spellings the box's rewrite would not match keep their transport
        // too: a padded default port and an absolute path on the SSH host.
        "ssh://git@padded.example.test:022/owner/app.git",
        "git@absolute.example.test:/srv/app.git",
    ]
    .map(str::to_owned)
    .to_vec();
    assert_eq!(
        ssh_hosts(&remotes),
        [
            "code.example.test",
            "mirror.example.test",
            "plus.example.test",
            "port.example.test",
        ]
    );
}

#[test]
fn the_box_rewrites_each_spelling_an_ssh_remote_uses() {
    let remotes: Vec<String> = [
        "git@code.example.test:owner/app.git",
        "git@Code.Example.Test:owner/tools.git",
        "ssh://git@CODE.example.test/owner/docs",
        "deploy@Other.Example.Test:owner/app.git",
        "https://Web.Example.Test/owner/app.git",
    ]
    .map(str::to_owned)
    .to_vec();
    // The credential and the pin key on the canonical host alone.
    assert_eq!(ssh_hosts(&remotes), ["code.example.test"]);
    assert_eq!(
        ssh_spellings(&remotes),
        [
            "CODE.example.test",
            "Code.Example.Test",
            "code.example.test"
        ]
    );
}

#[test]
fn a_host_credential_is_scoped_to_the_repositories_the_remotes_name() {
    let remotes: Vec<String> = [
        "https://code.example.test/owner/app.git",
        "git@code.example.test:owner/tools.git",
        "ssh://git@Code.Example.Test/owner/docs",
        "https://other.example.test/owner/private.git",
        "git@other.example.test:owner/elsewhere.git",
    ]
    .map(str::to_owned)
    .to_vec();
    assert_eq!(
        repository_paths(&remotes, "code.example.test"),
        ["/owner/app.git", "/owner/docs", "/owner/tools.git"]
    );
    assert!(repository_paths(&remotes, "absent.example.test").is_empty());
}

#[test]
fn a_remote_the_host_list_skips_adds_no_repository() {
    let remotes: Vec<String> = [
        "https://code.example.test/owner/allowed.git",
        "https://code.example.test:8443/owner/ported.git",
        "https://user:embedded@code.example.test/owner/embedded.git",
        "ssh://deploy@code.example.test/owner/other-user.git",
        "ssh://git@code.example.test:2222/owner/other-port.git",
        "deploy@code.example.test:owner/scp-user.git",
        "http://code.example.test/owner/plain.git",
        "git@code.example.test:owner/scp.git",
        "ssh://git@code.example.test:22/owner/ssh.git",
    ]
    .map(String::from)
    .to_vec();
    assert_eq!(
        repository_paths(&remotes, "code.example.test"),
        ["/owner/allowed.git", "/owner/scp.git", "/owner/ssh.git"]
    );
    assert_eq!(
        https_hosts(&remotes),
        [("code.example.test".to_owned(), None)]
    );
    assert_eq!(ssh_hosts(&remotes), ["code.example.test"]);
}

#[test]
fn only_plain_names_are_written_into_git_configuration() {
    for good in ["code.example.test", "a-b.example", "x1"] {
        assert!(plain_host_name(good), "{good}");
    }
    for bad in [
        "",
        "code.example.test\"]",
        "code example",
        "-lead.example",
        "trail.",
        "a..b",
        "Upper.example",
        "code.example.test\n[core]",
    ] {
        assert!(!plain_host_name(bad), "{bad:?}");
    }
}
