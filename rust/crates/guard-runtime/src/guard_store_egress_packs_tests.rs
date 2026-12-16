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

#[test]
fn only_a_stated_non_production_environment_is_not_production() {
    let mut pack = shipped_packs()
        .iter()
        .find(|pack| {
            pack.actions
                .iter()
                .any(|action| matches!(action.executor, Executor::DeclarativeHttp { .. }))
        })
        .expect("a shipped declarative action")
        .clone();
    pack.actions
        .retain(|action| matches!(action.executor, Executor::DeclarativeHttp { .. }));
    pack.actions.truncate(1);
    let production = |environment: Option<Extractor>| {
        let mut pack = pack.clone();
        pack.actions[0].facts.environment = environment;
        routes(std::slice::from_ref(&pack))
            .first()
            .map(|route| route.production)
    };
    assert_eq!(production(None), Some(true));
    assert_eq!(
        production(Some(Extractor::Const(Value::String("production".into())))),
        Some(true)
    );
    assert_eq!(
        production(Some(Extractor::Const(Value::String(
            "non-production".into()
        )))),
        Some(false)
    );
}
