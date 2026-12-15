use super::*;

fn header_for(session: &Session) -> String {
    let url = session.proxy_url("127.0.0.1", 9);
    let userinfo = url
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('@'))
        .map(|(userinfo, _)| userinfo.to_owned())
        .unwrap();
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(userinfo)
    )
}

#[test]
fn sessions_get_distinct_identities() {
    let first = Session::new(Context::default(), 10).unwrap();
    let second = Session::new(Context::default(), 10).unwrap();
    assert_ne!(first.id, second.id);
    assert_ne!(first.key(), second.key());
    assert_eq!(first.id.len(), 32);
}

#[test]
fn the_presented_credential_maps_to_the_session_key() {
    let session = Session::new(Context::default(), 10).unwrap();
    assert_eq!(presented_key(&header_for(&session)), Some(session.key()));
}

#[test]
fn other_credentials_map_to_nothing() {
    let encode = |text: &str| {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(text)
        )
    };
    for header in [
        encode(&format!("someone:{}", "a".repeat(64))),
        encode("guard:short"),
        encode("guard"),
        "Bearer abc".to_owned(),
        "Basic !!!".to_owned(),
        String::new(),
    ] {
        assert_eq!(presented_key(&header), None, "{header}");
    }
}

#[test]
fn the_budget_refuses_without_spending() {
    let budget = Budget::new(100);
    assert_eq!(budget.charge(60), Ok(()));
    assert_eq!(budget.charge(50), Err(Refusal::WebReadBudget));
    assert_eq!(budget.spent(), 60);
    assert_eq!(budget.charge(40), Ok(()));
    assert_eq!(budget.charge(1), Err(Refusal::WebReadBudget));
    assert_eq!(budget.charge(u64::MAX), Err(Refusal::WebReadBudget));
}
