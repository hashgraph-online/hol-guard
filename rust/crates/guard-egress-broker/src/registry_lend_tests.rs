use super::*;

const ROOT: &str = "/";
const SCOPED: &str = "/npm/private/";

#[test]
fn package_reads_under_the_registry_path_are_lent() {
    for target in [
        "/left-pad",
        "/@example-org%2fwidgets",
        "/@example-org/widgets",
        "/left-pad/-/left-pad-1.3.0.tgz",
        "/@example-org/widgets/-/widgets-2.0.0.tgz?cache=1",
    ] {
        assert_eq!(registry_use("GET", target, ROOT), Use::Lend, "{target}");
        assert_eq!(registry_use("HEAD", target, ROOT), Use::Lend, "{target}");
    }
    assert_eq!(
        registry_use("GET", "/npm/private/widgets", SCOPED),
        Use::Lend
    );
}

#[test]
fn reads_outside_the_path_or_of_registry_endpoints_get_no_credential() {
    for (target, prefix) in [
        ("/widgets", SCOPED),
        ("/npm/other/widgets", SCOPED),
        ("/npm/private/", SCOPED),
        ("/-/whoami", ROOT),
        ("/-/npm/v1/tokens", ROOT),
        ("/-/npm/v1/user", ROOT),
        ("/npm/private/../other/widgets", SCOPED),
        ("/npm/private/%2E%2E/other/widgets", SCOPED),
        ("/npm/private/%2e%2e%2fother", SCOPED),
        ("/npm/private//widgets", SCOPED),
        ("/npm/private/..%5cother", SCOPED),
        ("*", ROOT),
    ] {
        assert_eq!(registry_use("GET", target, prefix), Use::Pass, "{target}");
    }
}

#[test]
fn audit_posts_go_on_without_a_credential() {
    for target in [
        "/-/npm/v1/security/advisories/bulk",
        "/-/npm/v1/security/audits/quick",
    ] {
        assert_eq!(registry_use("POST", target, ROOT), Use::Pass, "{target}");
    }
    assert_eq!(
        registry_use("POST", "/npm/private/-/npm/v1/security/audits", SCOPED),
        Use::Pass
    );
}

#[test]
fn every_write_is_held() {
    for (method, target) in [
        ("PUT", "/@example-org%2fwidgets"),
        ("PUT", "/left-pad"),
        ("DELETE", "/left-pad/-rev/3-abc"),
        ("PUT", "/-/package/left-pad/dist-tags/latest"),
        ("DELETE", "/-/package/left-pad/dist-tags/beta"),
        ("PUT", "/-/user/org.couchdb.user:someone"),
        ("POST", "/-/v1/login"),
        ("POST", "/-/npm/v1/tokens"),
        ("DELETE", "/-/npm/v1/tokens/token/abc"),
        ("POST", "/-/org/example-org/user"),
        ("PATCH", "/left-pad"),
        ("POST", "/left-pad"),
        ("POST", "/-/npm/v1/security/audits/quick/extra"),
        ("OPTIONS", "/left-pad"),
        ("get", "/left-pad"),
    ] {
        assert_eq!(
            registry_use(method, target, ROOT),
            Use::Held,
            "{method} {target}"
        );
    }
}
