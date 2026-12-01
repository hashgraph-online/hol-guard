use crate::capability::{Capability, Route};

#[test]
fn a_fresh_capability_is_long_random_and_redacted_in_debug_output() {
    let first = Capability::new().unwrap();
    let second = Capability::new().unwrap();
    assert_ne!(first, second);
    assert_eq!(first.prefix().len(), 1 + 64);
    assert!(!format!("{first:?}").contains(&first.prefix()[1..]));
}

#[test]
fn only_paths_under_the_capability_are_served() {
    let capability = Capability::from_token("abc123");
    assert_eq!(
        capability.route("/abc123/json/version"),
        Some(Route::Version)
    );
    assert_eq!(capability.route("/abc123/json/list"), Some(Route::List));
    assert_eq!(capability.route("/abc123/json"), Some(Route::List));
    assert_eq!(
        capability.route("/abc123/json/version/"),
        Some(Route::Version)
    );
    assert_eq!(capability.route("/abc123/json/list/"), Some(Route::List));
    assert_eq!(capability.route("/abc123/json/"), Some(Route::List));
    assert_eq!(
        capability.route("/abc123/devtools/page/A1-b_2"),
        Some(Route::Socket("/devtools/page/A1-b_2"))
    );
    assert_eq!(
        capability.route("/abc123/devtools/browser/B1"),
        Some(Route::Socket("/devtools/browser/B1"))
    );
    for refused in [
        "/json/version",
        "/devtools/page/A1",
        "/abc124/json/version",
        "/abc12/json/version",
        "/abc1234/json/version",
        "/ABC123/json/version",
        "/abc123",
        "/abc123/",
        "/abc123/json/new?https://example.com",
        "/abc123/json/version?x",
        "/abc123/json/version//",
        "/abc123/json/version/x",
        "/abc123/devtools/page/",
        "/abc123/devtools/page/A1/extra",
        "/abc123/devtools/page/A%2e1",
        "/abc123/devtools/worker/A1",
        "/abc123/devtools/page/../browser/B1",
    ] {
        assert_eq!(capability.route(refused), None, "{refused}");
    }
}
