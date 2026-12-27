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

/// A concrete request a route's templates match: each `{arg}` becomes one
/// label or segment and each `{arg*}` two segments.
fn concrete(template: &str, filler: &str) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let end = rest[start..].find('}').expect("closed template") + start;
        out.push_str(if rest[start..end].ends_with('*') {
            "a1/b2"
        } else {
            filler
        });
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

#[test]
fn shipped_message_and_payment_actions_are_held_by_default() {
    use guard_contracts::ActionClassV2 as Class;
    let packs = catalog();
    let mut checked = 0;
    for route in routes(shipped_packs()) {
        if !matches!(route.class, Class::Send | Class::Share | Class::Pay) {
            continue;
        }
        // No shipped pack marks a message or a payment routine: that needs a
        // stated non-production audience the person pinned.
        assert!(
            route.production || !route.reversible,
            "{} {} {} is routine by default",
            route.method,
            route.host,
            route.path
        );
        let host = concrete(&route.host, "example");
        let path = concrete(&route.path, "a1");
        let class = packs
            .class(&host, &route.method, &path, true)
            .unwrap_or_else(|| panic!("{} {host}{path} is unmatched", route.method));
        assert!(
            class.ends_with(".held"),
            "{} {host}{path} is {class}",
            route.method
        );
        checked += 1;
    }
    assert!(checked >= 20, "only {checked} message and payment actions");
}
