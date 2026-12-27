use super::*;

const SECRET: &str = "synthetic-lent-secret-value";

fn lent() -> Lent {
    Lent::new(
        CredentialFamilyV1::GitHttps,
        "example-user".into(),
        SECRET.into(),
    )
    .unwrap()
}

#[test]
fn git_fetch_is_lent_and_push_is_held() {
    let cases = [
        (
            "GET",
            "/example-org/app.git/info/refs?service=git-upload-pack",
            Use::Lend,
        ),
        ("POST", "/example-org/app.git/git-upload-pack", Use::Lend),
        (
            "GET",
            "/example-org/app.git/info/refs?service=git-receive-pack",
            Use::Held,
        ),
        ("POST", "/example-org/app.git/git-receive-pack", Use::Held),
        ("PUT", "/x/git-receive-pack/y", Use::Held),
        ("GET", "/example-org/app.git/info/refs", Use::Pass),
        (
            "GET",
            "/example-org/app.git/info/refs?service=git-upload-pack&x=1",
            Use::Pass,
        ),
        (
            "POST",
            "/example-org/app.git/git-upload-pack?x=1",
            Use::Pass,
        ),
        ("PUT", "/example-org/app.git/git-upload-pack", Use::Pass),
        ("DELETE", "/repos/example-org/app", Use::Pass),
        (
            "GET",
            "/a/../b/info/refs?service=git-upload-pack",
            Use::Pass,
        ),
        ("GET", "/example-org/app", Use::Pass),
    ];
    for (method, target, expected) in cases {
        assert_eq!(git_use(method, target), expected, "{method} {target}");
    }
}

#[test]
fn a_credential_covers_only_the_repositories_the_remotes_name() {
    let scoped = lent().for_repositories(["/example-org/app.git", "/example-org/tools/"]);
    for target in [
        "/example-org/app.git/info/refs?service=git-upload-pack",
        "/example-org/app/info/refs?service=git-upload-pack",
        "/example-org/app.git/git-upload-pack",
        "/example-org/tools.git/git-upload-pack",
    ] {
        assert!(scoped.covers(target), "{target}");
    }
    for target in [
        "/other-org/private.git/info/refs?service=git-upload-pack",
        "/example-org/app-fork.git/git-upload-pack",
        "/example-org/app.git/extra/git-upload-pack",
        "/example-org/x/../app.git/git-upload-pack",
        "/example-org//app.git/git-upload-pack",
        "/example-org/app.git",
    ] {
        assert!(!scoped.covers(target), "{target}");
    }
    assert!(!lent().covers("/example-org/app.git/git-upload-pack"));
}

#[test]
fn a_credential_is_refused_when_it_cannot_be_framed() {
    let new = |user: &str, secret: &str| {
        Lent::new(CredentialFamilyV1::GitHttps, user.into(), secret.into()).is_some()
    };
    assert!(new("example-user", SECRET));
    assert!(!new("", SECRET));
    assert!(!new("example-user", ""));
    assert!(!new("example:user", SECRET));
    assert!(!new("example-user", "line\r\nX-Injected: 1"));
}

#[test]
fn the_authorization_is_basic_over_user_and_secret() {
    let header = lent().authorization();
    let encoded = header.strip_prefix("Basic ").unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    assert_eq!(decoded, format!("example-user:{SECRET}").into_bytes());
}

#[test]
fn every_lent_value_is_registered_and_short_ones_are_not_lent() {
    let host = Host::Name("code.example.test".into());
    let short = Host::Name("other.example.test".into());
    let credentials = Credentials::new(
        [
            (host.clone(), lent()),
            (
                short.clone(),
                Lent::new(CredentialFamilyV1::GitHttps, "u".into(), "short".into()).unwrap(),
            ),
        ]
        .into_iter()
        .collect(),
    );
    assert!(credentials.lends_for(&host));
    assert!(!credentials.lends_for(&short));
    assert!(credentials.known().found_in(SECRET.as_bytes()));
}

#[test]
fn nothing_held_shows_in_debug_output() {
    let credentials = Credentials::new(
        [(Host::Name("code.example.test".into()), lent())]
            .into_iter()
            .collect(),
    );
    let shown = format!("{credentials:?} {:?}", lent());
    assert!(!shown.contains(SECRET));
    assert!(!shown.contains("example-user"));
    assert!(shown.contains("code.example.test"));
}

#[test]
fn a_registry_token_is_lent_as_bearer_under_a_plain_path_only() {
    let lent = Lent::token(
        CredentialFamilyV1::PackageRegistry,
        "synthetic-token".into(),
    )
    .unwrap();
    assert_eq!(lent.authorization().as_str(), "Bearer synthetic-token");
    assert_eq!(lent.prefix(), "/");
    for bad in [
        "npm/", "/npm", "/a//b/", "/a/../b/", "/a/./", "/a?b/", "/a%2e/", "/a b/",
    ] {
        let lent = Lent::token(CredentialFamilyV1::PackageRegistry, "t".into()).unwrap();
        assert!(lent.under(bad).is_none(), "{bad}");
    }
    let lent = Lent::token(CredentialFamilyV1::PackageRegistry, "t".into())
        .and_then(|lent| lent.under("/npm/private/"))
        .unwrap();
    assert_eq!(lent.prefix(), "/npm/private/");
    for bad in ["", "with space", "line\nbreak"] {
        assert!(Lent::token(CredentialFamilyV1::PackageRegistry, bad.into()).is_none());
    }
}
