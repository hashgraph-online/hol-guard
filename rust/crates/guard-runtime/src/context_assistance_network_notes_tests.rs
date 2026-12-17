use super::*;
use crate::agent_network_local::deliver_test_document;

#[test]
#[ignore = "requires an alpha build and the approved installed persistent runtime"]
fn installed_network_notes_follow_review_and_withdrawal() {
    let fixture = Fixture::new();
    super::super::workspace::candidate_with_storage(&fixture, true, true, true);
    let config = fixture.home.join("config.toml");
    let original = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        format!("experimental_agent_networks_enabled = true\n{original}"),
    )
    .unwrap();
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let local = "Local deployment instructions";
    let remote = "Orchid delivery checklist for the lighthouse project";
    let note = "Orchid checklist requires Tuesday review.";
    std::fs::write(root.join("README.md"), local).unwrap();
    let scope = data(fixture.ask_input(
        "workspace_grant",
        json!({"action":"grant","workspace":root,"app":"codex","sources":["README.md"],
            "shared_notes":{"read":true,"propose":true}}),
    ));
    let id = &scope["scope_id"];
    let package = "0123456789abcdef0123456789abcdef";
    let digest = deliver_test_document(&fixture.home, package, remote);
    let admitted = data(fixture.ask_input("workspace_grant", json!({
        "action":"admit_network_context","scope_id":id,"package_id":package,"ciphertext_digest":digest
    })));
    assert_eq!(admitted["state"], "admitted");
    let client = pair(&fixture, &scope);
    let compile = |query: &str| {
        result(agent(&fixture, &client, "compile", json!({"query":query})))["result"]["brief"]
            .clone()
    };
    let propose = |brief: &Value, key: &str, text: &str| {
        agent(
            &fixture,
            &client,
            "propose_note",
            json!({"snapshot_id":brief["snapshot_id"],"request_key":key,"text":text}),
        )
    };
    let admit = |pid: &Value| {
        fixture.ask_input(
            "workspace_grant",
            json!({"action":"admit_proposal","scope_id":id,"proposal_id":pid}),
        )
    };
    let query = "orchid delivery checklist lighthouse";
    let first = compile(query);
    assert!(first.to_string().contains(remote), "{first}");
    let pending = result(propose(&first, "orchid:first", note));
    let competing = result(propose(&first, "orchid:competing", "Review on Thursday."));
    let pid = &pending["proposal_id"];
    let detail = data(fixture.ask_input(
        "workspace",
        json!({"action":"proposal","scope_id":id,"proposal_id":pid}),
    ));
    assert!(detail["proposal"]["documents"].to_string().contains(note));
    assert_eq!(data(admit(pid))["state"], "admitted");
    assert_eq!(
        admit(&competing["proposal_id"])["code"],
        "native_context_assistance_context_conflict"
    );
    let rejected = data(fixture.ask_input(
        "workspace_access",
        json!({"action":"reject_proposal","scope_id":id,"proposal_id":competing["proposal_id"]}),
    ));
    assert_eq!(rejected["state"], "rejected");
    let shared = compile("orchid checklist Tuesday review");
    assert!(shared.to_string().contains(note), "{shared}");
    assert!(!shared.to_string().contains("Review on Thursday."));
    let second = result(propose(&shared, "orchid:next", "Review again on Friday."));

    std::fs::write(config, original).unwrap();
    // Refresh revokes the old client and removes its pending proposals.
    data(fixture.ask_input("workspace", json!({"action":"list"})));
    assert_eq!(
        admit(&second["proposal_id"])["code"],
        "native_context_assistance_context_stale"
    );
    assert!(!compile(query).to_string().contains(remote));
    assert!(!compile("orchid checklist Tuesday review")
        .to_string()
        .contains(note));
    let restricted = compile("local deployment instructions");
    assert!(restricted.to_string().contains(local), "{restricted}");
    assert_eq!(
        propose(&restricted, "orchid:last", "Another review.")["code"],
        "native_context_assistance_context_scope_denied"
    );
    assert_eq!(fixture.ask("stop")["status"], "ok");
}
