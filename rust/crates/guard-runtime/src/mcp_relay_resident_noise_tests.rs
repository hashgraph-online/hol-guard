//! BP-T127: the relay names its agent session on browser calls only.

use super::*;

#[test]
fn only_a_browser_call_names_the_noise_session() {
    let mut facts = facts();
    let catalog = RelayCatalog::default();
    let call = params(json!({"name": "read", "arguments": {}}));
    let (request, _) = decide_request(&facts, &call, None, &catalog, &no_prompt()).unwrap();
    assert!(request.get("noise_session").is_none());
    facts.server_name = "playwright".to_owned();
    let call = params(json!({"name": "browser_navigate", "arguments": {}}));
    let (request, _) = decide_request(&facts, &call, None, &catalog, &no_prompt()).unwrap();
    assert_eq!(request["noise_session"], json!(facts.noise_session));
    assert!(crate::provider_noise_session::valid_session(
        &facts.noise_session
    ));
    let decoded: McpRelayDecideRequestV1 = serde_json::from_value(request).unwrap();
    assert_eq!(
        decoded.noise_session.as_deref(),
        Some(facts.noise_session.as_str())
    );
}
