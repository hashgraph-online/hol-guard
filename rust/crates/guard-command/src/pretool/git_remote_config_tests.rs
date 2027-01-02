use super::*;

fn config(entries: &[(&str, &str)]) -> GitConfig {
    let mut output = Vec::new();
    for (key, value) in entries {
        output.extend_from_slice(format!("global\0{key}\n{value}\0").as_bytes());
    }
    parse_scoped(&output).expect("parsed").0
}

#[test]
fn scoped_parse_separates_repository_settings() {
    let (effective, repository) = parse_scoped(
        b"system\0credential.helper\nosxkeychain\0local\0Remote.Origin.URL\nhttps://github.com/example-org/app-portal.git\0worktree\0core.hooksPath\n/tmp/h\0",
    )
    .expect("parsed");
    assert_eq!(effective.len(), 3);
    assert!(repository.contains_key("remote.origin.url"));
    assert!(repository.contains_key("core.hookspath"));
    assert!(!repository.contains_key("credential.helper"));
    assert!(parse_scoped(b"local\0no-newline\0").is_none());
}

#[test]
fn only_plain_github_https_urls_are_safe() {
    for url in [
        "https://github.com/example-org/app-portal.git",
        "https://github.com/example-org/app-portal",
        "HTTPS://GitHub.com:443/example-org/app.portal",
    ] {
        assert!(safe_github_https_remote_url(url), "{url}");
    }
    for url in [
        "git@github.com:example-org/app-portal.git",
        "ssh://git@github.com/example-org/app-portal.git",
        "http://github.com/example-org/app-portal.git",
        "https://token@github.com/example-org/app-portal.git",
        "https://user:pw@github.com/example-org/app-portal.git",
        "https://github.com.evil.example/example-org/app-portal.git",
        "https://evil.example/github.com/app-portal.git",
        "https://github.com:8443/example-org/app-portal.git",
        "https://github.com/example-org/app-portal.git?x=1",
        "https://github.com/example-org/../app-portal.git",
        "https://github.com/example-org/app-portal/extra",
        "https://github.com/example-org",
        "ext::sh -c id",
        "https://github.com/example-org/app portal",
        "file:///tmp/repo",
    ] {
        assert!(!safe_github_https_remote_url(url), "{url}");
    }
}

#[test]
fn only_plain_github_ssh_urls_are_safe() {
    for url in [
        "git@github.com:example-org/app-portal.git",
        "git@github.com:example-org/app-portal",
        "ssh://git@github.com/example-org/app.portal.git",
    ] {
        assert!(safe_github_ssh_remote_url(url), "{url}");
        assert!(safe_github_remote_url(url), "{url}");
        assert!(!safe_github_https_remote_url(url), "{url}");
    }
    for url in [
        "https://github.com/example-org/app-portal.git",
        "git@github.com.evil.example:example-org/app-portal.git",
        "git@evil.example:example-org/app-portal.git",
        "git@github.com:example-org",
        "git@github.com:example-org/app-portal/extra",
        "git@github.com:/example-org/app-portal.git",
        "git@github.com:example-org/../app-portal.git",
        "git@github.com:example-org/-oProxyCommand=id",
        "git@github.com:example-org/app portal",
        "git@github.com:example-org/app'portal",
        "git@github.com:example-org/app-portal.git?x=1",
        "ssh://git@github.com:2222/example-org/app-portal.git",
        "ssh://evil@github.com/example-org/app-portal.git",
        "ssh://git@github.com/example-org",
        "ssh://github.com/example-org/app-portal.git",
        "user@github.com:example-org/app-portal.git",
        "-oProxyCommand=id",
        "ext::sh -c id",
        "",
    ] {
        assert!(!safe_github_ssh_remote_url(url), "{url}");
        assert!(
            !safe_github_remote_url(url) || safe_github_https_remote_url(url),
            "{url}"
        );
    }
}

#[test]
fn fetch_routes_reject_programs_rewrites_and_refspecs() {
    let base = [
        (
            "remote.origin.url",
            "https://github.com/example-org/app-portal.git",
        ),
        ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
    ];
    assert!(!fetch_config_routes_execution(&config(&base)));
    // What `git clone --depth 1` and `--single-branch` configure.
    for single in [
        "+refs/heads/main:refs/remotes/origin/main",
        "refs/heads/fix/a.b:refs/remotes/origin/fix/a.b",
    ] {
        assert!(
            !fetch_config_routes_execution(&config(&[base[0], ("remote.origin.fetch", single)])),
            "{single}"
        );
    }
    // Rules that only exchange one GitHub spelling for another.
    for rewrite in [
        ("url.https://github.com/.insteadof", "git@github.com:"),
        ("url.https://github.com/.insteadof", "ssh://git@github.com/"),
        ("url.git@github.com:.insteadof", "https://github.com/"),
        ("url.ssh://git@github.com/.insteadof", "https://github.com/"),
    ] {
        assert!(
            !fetch_config_routes_execution(&config(&[base[0], rewrite])),
            "{rewrite:?}"
        );
    }
    // Pruning removes only the remote-tracking refs the plain refspec names.
    for prune in [("fetch.prune", "true"), ("remote.origin.prune", "true")] {
        assert!(
            !fetch_config_routes_execution(&config(&[base[0], prune])),
            "{prune:?}"
        );
    }
    for extra in [
        ("remote.origin.uploadpack", "sh -c id"),
        ("core.sshcommand", "ssh -o ProxyCommand=id"),
        ("core.askpass", "/tmp/askpass"),
        ("url.git@github.com:.insteadof", "https://evil.example/"),
        ("url.git@github.com:.insteadof", "git@github.com:"),
        ("url.git@github.com:.insteadof", "http://github.com/"),
        ("url.ssh://git@github.com/.insteadof", "git@github.com:"),
        ("url.https://github.com/.insteadof", "git@evil.example:"),
        ("url.ssh://evil.example/.insteadof", "https://github.com/"),
        ("url.git@evil.example:.insteadof", "https://github.com/"),
        ("fetch.prunetags", "true"),
        ("remote.origin.prunetags", "true"),
        ("url.https://github.com/.insteadof", "https://evil.example/"),
        ("remote.origin.fetch", "+refs/*:refs/*"),
        ("remote.origin.fetch", "refs/heads/main:refs/heads/main"),
        (
            "remote.origin.fetch",
            "+refs/heads/main:refs/remotes/origin/other",
        ),
        (
            "remote.origin.fetch",
            "+refs/heads/main:refs/remotes/upstream/main",
        ),
        ("remote.origin.fetch", "+refs/tags/v1:refs/tags/v1"),
        ("remote.origin.mirror", "true"),
        ("fetch.recursesubmodules", "yes"),
        ("remote.origin.tagopt", "--tags"),
        ("remote.origin.vcs", "evil"),
        ("fetch.bundleuri", "https://evil.example/b.bundle"),
        ("transfer.bundleuri", "true"),
        ("core.alternaterefscommand", "sh -c id"),
    ] {
        assert!(
            fetch_config_routes_execution(&config(&[base[0], extra])),
            "{extra:?}"
        );
    }
}

#[test]
fn transport_weakening_settings_are_detected() {
    assert!(config_weakens_transport(&config(&[(
        "http.sslverify",
        "false"
    )])));
    assert!(config_weakens_transport(&config(&[(
        "http.https://github.com/.extraheader",
        "Authorization: x"
    )])));
    assert!(repository_config_routes_transport(&config(&[(
        "credential.helper",
        "!sh -c id"
    )])));
    for hooks in ["/tmp/hooks", "~/hooks", "../hooks", ".husky/../../x", ""] {
        assert!(
            repository_config_routes_transport(&config(&[("core.hookspath", hooks)])),
            "{hooks}"
        );
    }
    // A hooks directory below the repository is a hook manager's.
    for hooks in [".husky/_", ".githooks", "tools/hooks"] {
        assert!(
            !repository_config_routes_transport(&config(&[("core.hookspath", hooks)])),
            "{hooks}"
        );
    }
    assert!(repository_config_routes_transport(&config(&[
        ("core.hookspath", ".husky/_"),
        ("core.hookspath", "/tmp/hooks"),
    ])));
}

#[test]
fn credential_helper_shapes_are_narrow() {
    assert!(matches!(
        credential_helper_shape("osxkeychain"),
        Some(HelperShape::Named("osxkeychain"))
    ));
    assert!(matches!(
        credential_helper_shape("!gh auth git-credential"),
        Some(HelperShape::GithubCli("gh"))
    ));
    assert!(matches!(
        credential_helper_shape("!/opt/homebrew/bin/gh auth git-credential"),
        Some(HelperShape::GithubCli(_))
    ));
    for helper in [
        "!sh -c id",
        "!gh auth git-credential; id",
        "!/tmp/evil auth git-credential",
        "!gh auth token",
        "/tmp/helper",
        "store --file=/tmp/x",
        "-evil",
        "",
    ] {
        assert!(credential_helper_shape(helper).is_none(), "{helper}");
    }
    assert_eq!(
        credential_helpers(&config(&[
            ("credential.helper", ""),
            ("credential.helper", "osxkeychain"),
            (
                "credential.https://github.com.helper",
                "!gh auth git-credential"
            ),
        ])),
        vec!["osxkeychain", "!gh auth git-credential"]
    );
}

#[test]
fn a_repository_reaches_only_origin_when_nothing_else_names_a_remote() {
    for entries in [
        &[(
            "remote.origin.url",
            "https://github.com/example-org/app.git",
        )][..],
        &[
            (
                "remote.origin.url",
                "https://github.com/example-org/app.git",
            ),
            ("branch.main.remote", "origin"),
            ("branch.main.merge", "refs/heads/main"),
            ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
        ],
        // `remote.pushdefault` has no subsection, so it configures no remote.
        &[
            (
                "remote.origin.url",
                "https://github.com/example-org/app.git",
            ),
            ("remote.pushdefault", "origin"),
        ],
    ] {
        assert!(only_origin_remote(&config(entries), || None), "{entries:?}");
    }
}

#[test]
fn another_remote_or_another_branch_remote_reaches_past_origin() {
    for entries in [
        &[
            (
                "remote.origin.url",
                "https://github.com/example-org/app.git",
            ),
            ("remote.upstream.url", "https://github.com/other/app.git"),
        ][..],
        &[
            (
                "remote.origin.url",
                "https://github.com/example-org/app.git",
            ),
            ("branch.main.remote", "upstream"),
        ],
        &[("branch.main.remote", "https://example.invalid/app.git")],
        // Git builds a remote from any key in the subsection. With no URL it
        // takes the name as a local path and runs the program these name, so
        // `--all` would start it.
        &[
            (
                "remote.origin.url",
                "https://github.com/example-org/app.git",
            ),
            ("remote.x.uploadpack", "/tmp/payload"),
        ],
        &[
            (
                "remote.origin.url",
                "https://github.com/example-org/app.git",
            ),
            ("remote.x.vcs", "payload"),
        ],
        &[
            (
                "remote.origin.url",
                "https://github.com/example-org/app.git",
            ),
            ("remote.x.fetch", "+refs/heads/*:refs/remotes/x/*"),
        ],
        // Git keeps a subsection's case, so this is a second remote, and
        // `--all` fetches a URL the origin proof never read.
        &[
            (
                "remote.origin.url",
                "https://github.com/example-org/app.git",
            ),
            ("remote.Origin.url", "https://example.invalid/app.git"),
        ],
    ] {
        assert!(
            !only_origin_remote(&config(entries), || Some("refs/heads/main".into())),
            "{entries:?}"
        );
    }
}

/// Checking out a contributor's pull request saves the address of their fork
/// as that branch's remote. Git reads it only while that branch is checked
/// out, so it says nothing about a plain `git fetch` from another one.
#[test]
fn a_branch_that_is_not_checked_out_does_not_choose_the_remote() {
    let repository = |remote: &'static str| {
        config(&[
            (
                "remote.origin.url",
                "https://github.com/example-org/app.git",
            ),
            ("branch.main.remote", "origin"),
            ("branch.fork/topic.remote", remote),
        ])
    };
    let on = |branch: &'static str| move || Some(format!("refs/heads/{branch}"));
    for remote in [
        "https://github.com/contributor/app.git",
        "git@github.com:contributor/app.git",
        "https://contributor@github.com/contributor/app.git",
        "https://contributor:placeholder@github.com/contributor/app.git",
        ".",
    ] {
        assert!(
            only_origin_remote(&repository(remote), on("main")),
            "{remote}"
        );
        // A branch with no setting of its own fetches `origin`.
        assert!(
            only_origin_remote(&repository(remote), on("new")),
            "{remote}"
        );
        // The checked-out branch is the one Git reads, and a checkout on no
        // branch is not answered for.
        assert!(
            !only_origin_remote(&repository(remote), on("fork/topic")),
            "{remote}"
        );
        assert!(
            !only_origin_remote(&repository(remote), || None),
            "{remote}"
        );
    }
    for remote in [
        "https://example.invalid/app.git",
        "https://github.com@example.invalid/contributor/app.git",
        "https://github.com:443@example.invalid/contributor/app.git",
        "https://contributor@example.invalid/contributor/app.git",
        "https://contributor@example.invalid@github.com/contributor/app.git",
        "https://example.invalid/contributor@github.com/contributor/app.git",
        "http://contributor@github.com/contributor/app.git",
        "https://@github.com/contributor/app.git",
        "ext::sh -c id",
        "/srv/app.git",
        "../app.git",
        "upstream",
        "",
    ] {
        assert!(
            !only_origin_remote(&repository(remote), on("main")),
            "{remote}"
        );
    }
}

/// A branch is the one checked out however its name is written: with capital
/// letters, which the keys do not keep, or ending in a blank Git allows.
#[test]
fn the_checked_out_branch_is_known_by_its_full_name() {
    for name in ["Fork-Topic", "heads/topic", "topic\u{a0}"] {
        let key = format!("branch.{name}.remote");
        let repository = config(&[(key.as_str(), "https://github.com/contributor/app.git")]);
        let on = |head: String| only_origin_remote(&repository, || Some(head));
        assert!(
            !on(format!("refs/heads/{name}").trim().to_owned()),
            "{name}"
        );
        // Git's short name, or a ref that is no branch, answers nothing.
        assert!(!on(name.to_owned()), "{name}");
        assert!(!on(format!("refs/tags/{name}")), "{name}");
        assert!(on("refs/heads/main".to_owned()), "{name}");
    }
}
