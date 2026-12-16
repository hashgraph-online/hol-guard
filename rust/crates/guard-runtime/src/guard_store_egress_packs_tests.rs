use super::*;

#[test]
fn every_shipped_declarative_action_compiles_for_the_broker() {
    let routes = routes(shipped_packs());
    assert!(!routes.is_empty());
    assert_eq!(
        catalog().len(),
        routes.len(),
        "a shipped template did not compile"
    );
}

#[test]
fn shipped_code_host_actions_hold_what_the_pack_calls_irreversible() {
    let packs = catalog();
    let host = "api.github.com";
    assert_eq!(
        packs.class(host, "PUT", "/repos/example-org/app/pulls/7/merge", true),
        Some("cloud.execute.held")
    );
    assert_eq!(
        packs.class(
            host,
            "DELETE",
            "/repos/example-org/app/git/refs/heads/topic",
            true
        ),
        Some("cloud.delete.held")
    );
    assert_eq!(
        packs.class(host, "GET", "/repos/example-org/app/issues", true),
        Some("cloud.read")
    );
}
