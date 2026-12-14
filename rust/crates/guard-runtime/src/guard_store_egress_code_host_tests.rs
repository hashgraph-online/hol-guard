use super::*;
use guard_egress_broker::code_host::Scope;

#[test]
fn remotes_on_the_code_host_name_their_repository() {
    for remote in [
        "https://github.com/example-owner/example-repo.git",
        "https://github.com/example-owner/example-repo",
        "https://example-user@github.com/example-owner/example-repo/",
        "git@github.com:example-owner/example-repo.git",
        "ssh://git@github.com/example-owner/example-repo",
        "ssh://git@github.com:22/example-owner/example-repo.git",
    ] {
        assert_eq!(
            repository(remote),
            Some(("example-owner".to_owned(), "example-repo".to_owned())),
            "{remote}"
        );
    }
}

#[test]
fn other_remotes_name_nothing() {
    for remote in [
        "https://code.example.test/example-owner/example-repo.git",
        "https://github.com:8443/example-owner/example-repo.git",
        "https://example-user:pass@github.com/example-owner/example-repo.git",
        "http://github.com/example-owner/example-repo.git",
        "ssh://someone@github.com/example-owner/example-repo.git",
        "someone@github.com:example-owner/example-repo.git",
        "https://github.com/example-owner",
        "https://github.com/example-owner/example-repo/extra",
        "https://github.com/example-owner/..",
        "git@github.com:example-owner/exa mple.git",
        "/srv/repositories/example-repo.git",
    ] {
        assert_eq!(repository(remote), None, "{remote}");
    }
}

#[test]
fn the_scope_holds_each_named_repository() {
    let scope = scope(&[
        "https://github.com/example-owner/example-repo.git".to_owned(),
        "git@github.com:example-owner/example-fork.git".to_owned(),
        "https://code.example.test/another-owner/another-repo.git".to_owned(),
    ]);
    let mut expected = Scope::default();
    expected.add("example-owner", "example-repo", None);
    expected.add("example-owner", "example-fork", None);
    assert_eq!(scope, expected);
}
