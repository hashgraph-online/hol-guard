use super::*;

fn scope() -> Scope {
    let mut scope = Scope::default();
    scope.add("Example-Org", "storefront", Some("R_owned"));
    scope
}

#[test]
fn reads_and_routine_writes_on_the_scoped_repository() {
    let scope = scope();
    let decide = |method: &str, path: &str, body: &str| {
        decide(&scope, "api.github.com", method, path, body.as_bytes()).reason
    };
    assert_eq!(
        decide("GET", "/repos/example-org/storefront", ""),
        "owned-repository-read"
    );
    assert_eq!(
        decide("GET", "/repos/example-org/other", ""),
        "foreign-repository"
    );
    assert_eq!(
        decide("GET", "/repos/someone/storefront", ""),
        "foreign-owner"
    );
    assert_eq!(
        decide("DELETE", "/repos/example-org/storefront", ""),
        "repository-settings-change"
    );
    assert_eq!(
        decide("GET", "/repos/example-org/%2e%2e/x", ""),
        "unsafe-path"
    );
    assert_eq!(
        decide(
            "PATCH",
            "/repos/example-org/storefront/pulls/1",
            "{\"title\":\"t\"}"
        ),
        "owned-pull-request-edit"
    );
    assert_eq!(
        decide(
            "PATCH",
            "/repos/example-org/storefront/pulls/1",
            "{\"maintainer_can_modify\":true}"
        ),
        "pull-request-edit-fields"
    );
}

#[test]
fn creation_is_forced_private() {
    let decision = decide(
        &scope(),
        "api.github.com",
        "POST",
        "/user/repos",
        br#"{"name":"demo","visibility":"public","private":false}"#,
    );
    assert_eq!(decision.reason, "create-forced-private");
    let body: serde_json::Value = serde_json::from_slice(&decision.body.unwrap()).unwrap();
    assert_eq!(body, serde_json::json!({"name": "demo", "private": true}));
}

#[test]
fn smart_http_needs_the_service_and_the_scope() {
    let scope = scope();
    let git = |method: &str, path: &str| decide(&scope, "github.com:443", method, path, b"").reason;
    assert_eq!(
        git(
            "GET",
            "/example-org/storefront.git/info/refs?service=git-upload-pack"
        ),
        "git-transport"
    );
    assert_eq!(
        git("GET", "/example-org/storefront.git/info/refs"),
        "path-not-allowed"
    );
    assert_eq!(
        git("POST", "/example-org/other.git/git-receive-pack"),
        "foreign-repository"
    );
    assert_eq!(
        decide(&scope, "example.test", "GET", "/", b"").reason,
        "host-not-allowed"
    );
}

#[test]
fn client_credentials_and_hop_headers_are_dropped() {
    for name in [
        "Authorization",
        "Cookie",
        "X-GitHub-Token",
        "Host",
        "Transfer-Encoding",
    ] {
        assert!(drops_header(name), "{name}");
    }
    assert!(!drops_header("Accept"));
}
