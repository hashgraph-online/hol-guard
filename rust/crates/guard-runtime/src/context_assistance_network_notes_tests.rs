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
    let local = "Orchid checklist local instructions.";
    let remote = "Orchid checklist private instructions.";
    let note = "Orchid checklist requires Tuesday review.";
    std::fs::write(root.join("README.md"), local).unwrap();
    let scope = data(fixture.ask_input(
        "workspace_grant",
        json!({"action":"grant","workspace":root,"app":"codex","sources":["README.md"],
            "shared_notes":{"read":true,"propose":true}}),
    ));
    let id = &scope["scope_id"];
    let package = "orchid-checklist";
    let digest = deliver_test_document(&fixture.home, package, remote);
    let admitted = data(fixture.ask_input("workspace_grant", json!({
        "action":"admit_network_context","scope_id":id,"package_id":package,"ciphertext_digest":digest
    })));
    assert_eq!(admitted["state"], "admitted");
    let client = pair(&fixture, &scope);
    let compile = || {
        result(agent(
            &fixture,
            &client,
            "compile",
            json!({"query":"Orchid checklist instructions Tuesday review"}),
        ))["result"]["brief"]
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
    let first = compile();
    assert!(first.to_string().contains(remote));
    let pending = result(propose(&first, "orchid:first", note));
    let pid = &pending["proposal_id"];
    let detail = data(fixture.ask_input(
        "workspace",
        json!({"action":"proposal","scope_id":id,"proposal_id":pid}),
    ));
    assert!(detail["proposal"]["documents"].to_string().contains(note));
    assert_eq!(data(admit(pid))["state"], "admitted");
    let shared = compile();
    assert!(shared.to_string().contains(note));
    let second = result(propose(&shared, "orchid:next", "Review again on Friday."));

    std::fs::write(config, original).unwrap();
    // Refresh first so a stale snapshot alone cannot satisfy the denial check.
    data(fixture.ask_input("workspace", json!({"action":"list"})));
    let denied = "native_context_assistance_context_scope_denied";
    assert_eq!(admit(&second["proposal_id"])["code"], denied);
    let restricted = compile();
    assert!(restricted.to_string().contains(local));
    assert!(!restricted.to_string().contains(remote));
    assert!(!restricted.to_string().contains(note));
    assert_eq!(
        propose(&restricted, "orchid:last", "Another review.")["code"],
        denied
    );
    assert_eq!(fixture.ask("stop")["status"], "ok");
}
