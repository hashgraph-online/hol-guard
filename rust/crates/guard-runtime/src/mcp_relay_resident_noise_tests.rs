//! BP-T127: the relay names its agent session on browser calls only.

use super::*;

#[test]
fn only_a_browser_call_names_the_noise_session() {
    let mut facts = facts();
    let catalog = RelayCatalog::default();
    let call = params(json!({"name": "read", "arguments": {}}));
    let (request, _) = decide_request(&facts, &call, None, &catalog, &no_prompt()).unwrap();
    assert!(request.get("noise_session").is_none());
    assert!(request.get("browser_stops").is_none());
    facts.server_name = "playwright".to_owned();
    facts.browser_stops = Some(3);
    let call = params(json!({"name": "browser_navigate", "arguments": {}}));
    let (request, _) = decide_request(&facts, &call, None, &catalog, &no_prompt()).unwrap();
    let session = facts.noise_session.clone().unwrap();
    assert_eq!(request["noise_session"], json!(session));
    assert!(crate::provider_noise_session::valid_session(&session));
    let decoded: McpRelayDecideRequestV1 = serde_json::from_value(request).unwrap();
    assert_eq!(decoded.noise_session.as_deref(), Some(session.as_str()));
    assert_eq!(decoded.browser_stops, Some(3));
}

#[test]
fn a_relay_whose_session_draw_failed_still_sends_its_browser_calls() {
    let mut facts = facts();
    facts.server_name = "playwright".to_owned();
    facts.noise_session = None;
    let catalog = RelayCatalog::default();
    let call = params(json!({"name": "browser_navigate", "arguments": {}}));
    let (request, _) = decide_request(&facts, &call, None, &catalog, &no_prompt()).unwrap();
    assert!(request.get("noise_session").is_none());
}

#[test]
fn every_part_of_one_relay_process_names_the_same_session() {
    let session = facts().noise_session;
    assert!(session.is_some());
    assert_eq!(facts().noise_session, session);
}
