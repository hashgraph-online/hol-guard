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

#[test]
#[ignore = "requires an alpha build and the approved installed persistent runtime"]
fn stale_cluster_reply_cannot_admit_a_successor_attachment() {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    fn durable_files(root: &Path) -> BTreeMap<PathBuf, String> {
        fn walk(root: &Path, directory: &Path, files: &mut BTreeMap<PathBuf, String>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let kind = entry.file_type().unwrap();
                let path = entry.path();
                if kind.is_dir() {
                    walk(root, &path, files);
                } else if kind.is_file()
                    && matches!(
                        entry.file_name().to_str(),
                        Some("state.json" | "broker.sqlite3" | "broker.sqlite3-journal")
                    )
                {
                    files.insert(
                        path.strip_prefix(root).unwrap().to_owned(),
                        hex::encode(Sha256::digest(std::fs::read(path).unwrap())),
                    );
                }
            }
        }
        let mut files = BTreeMap::new();
        walk(root, root, &mut files);
        files
    }

    let fixture = Fixture::new();
    super::super::workspace::candidate_with_storage(&fixture, true, true, true);
    let config = fixture.home.join("config.toml");
    let original = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        format!("experimental_agent_networks_enabled = true\n{original}"),
    )
    .unwrap();

    // A local synthetic network and two registered CLI apps; no app is started.
    let (status, created) = crate::agent_network_local::create(
        &fixture.home,
        &json!({"display_name":"Synthetic round identity"}),
    );
    assert_eq!(status, 201);
    let network = created["network_id"].as_str().unwrap();
    let owner = created["invite"]["owner_public_key"].as_str().unwrap();
    let digest = crate::package_authority_op::request_digest_with_limit(
        &("guard-cluster-device-v1", network, owner),
        1024,
    )
    .unwrap();
    let device = format!("device:{}", digest.strip_prefix("sha256:").unwrap());
    for app in ["claude-code", "cursor"] {
        let (status, _) = crate::agent_network_local::register_agent(
            &fixture.home,
            &json!({"network_id":network,"device_ref":device,"local_app":app}),
        );
        assert_eq!(status, 201);
    }
    let recipient = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let grant = |app: &str, path: &Path| {
        let root = path.canonicalize().unwrap();
        std::fs::write(root.join("README.md"), "Synthetic reviewed project.").unwrap();
        data(fixture.ask_input(
            "workspace_grant",
            json!({
                "action":"grant","workspace":root,"app":app,"sources":["README.md"],
                "shared_notes":{"read":true,"propose":true}
            }),
        ))
    };
    let recipient_scope = grant("claude-code", recipient.path());
    let source_scope = grant("cursor", source.path());
    let a = pair(&fixture, &recipient_scope);
    let b = pair(&fixture, &source_scope);
    let participants = json!([
        [a["session_id"], recipient_scope["scope_id"]],
        [b["session_id"], source_scope["scope_id"]]
    ]);
    let start =
        |attachment: Value| {
            data(fixture.ask_input("workspace_grant", json!({
            "action":"start_cluster_thread","network_id":network,"device_ref":device,
            "participants":participants,"message":"Synthetic discussion","attachment":attachment
        })))["thread"]["thread_id"].as_str().unwrap().to_owned()
        };
    let reply = |client: &Value, thread: &str, text: &str| {
        agent(
            &fixture,
            client,
            "reply_cluster_thread",
            json!({"thread_id":thread,"text":text}),
        )
    };
    let notes = |scope: &Value| {
        data(fixture.ask_input(
            "workspace",
            json!({
                "action":"cluster_notes","scope_id":scope["scope_id"]
            }),
        ))
    };
    let transcript =
        crate::encrypted_secret_store::EncryptedFileSecretStore::new(&fixture.home).path_for(
            &format!("cluster_round_v1_{:x}", Sha256::digest(network.as_bytes())),
        );
    let cache_root = fixture.home.join("context-assistance");
    let proposals = || {
        data(fixture.ask_input(
            "workspace",
            json!({
                "action":"proposals","scope_id":recipient_scope["scope_id"]
            }),
        ))
    };

    let old = start(Value::Null);
    result(reply(&a, &old, "First old answer"));
    result(reply(&b, &old, "Second old answer"));

    let recipient_text = "Existing reviewed recipient note";
    assert_eq!(
        data(fixture.ask_input(
            "workspace_grant",
            json!({
                "action":"save_cluster_brief","network_id":network,"device_ref":device,
                "scope_id":recipient_scope["scope_id"],"text":recipient_text
            })
        ))["saved"],
        true
    );
    let selected_text = "Synthetic approved attachment for the successor";
    assert_eq!(
        data(fixture.ask_input(
            "workspace_grant",
            json!({
                "action":"save_cluster_brief","network_id":network,"device_ref":device,
                "scope_id":source_scope["scope_id"],"text":selected_text
            })
        ))["saved"],
        true
    );
    let selected = notes(&source_scope);
    let selected_note = selected["notes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|note| note["text"] == selected_text)
        .unwrap();
    let new = start(json!({
        "scope_id":source_scope["scope_id"],"revision":selected["revision"],
        "note_id":selected_note["id"],"text":selected_note["text"]
    }));
    assert_ne!(old, new);
    // Do not ask the recipient to read the new turn: that would legitimately
    // admit the attachment before the stale reply is tested.
    let before_notes = notes(&recipient_scope);
    let existing_notes = before_notes["notes"].as_array().unwrap();
    assert!(existing_notes
        .iter()
        .any(|note| note["text"] == recipient_text));
    let before_proposals = proposals();
    let before_transcript = std::fs::read(&transcript).unwrap();
    let before_files = durable_files(&cache_root);
    assert!(before_files.keys().any(|p| p.ends_with("state.json")));
    assert!(before_files.keys().any(|p| p.ends_with("broker.sqlite3")));
    for (stale, text) in [
        (old.as_str(), "stale"),
        ("other-round", "unmatched"),
        (new.as_str(), ""),
    ] {
        assert_eq!(
            reply(&a, stale, text)["code"],
            "native_context_assistance_context_request_invalid"
        );
        assert_eq!(std::fs::read(&transcript).unwrap(), before_transcript);
        assert_eq!(durable_files(&cache_root), before_files);
        assert_eq!(notes(&recipient_scope), before_notes);
        assert_eq!(proposals(), before_proposals);
    }

    let valid = result(reply(&a, &new, "First new answer"));
    assert_eq!(valid["replies"].as_array().unwrap().len(), 1);
    assert_eq!(valid["replies"][0]["text"], "First new answer");
    let after_notes = notes(&recipient_scope);
    assert_ne!(after_notes["revision"], before_notes["revision"]);
    let after_documents = after_notes["notes"].as_array().unwrap();
    assert_eq!(after_documents.len(), existing_notes.len() + 1);
    assert!(existing_notes
        .iter()
        .all(|note| after_documents.contains(note)));
    let expected = format!("Shared by cursor\n{selected_text}");
    assert_eq!(
        after_notes["notes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|note| note["text"] == expected)
            .count(),
        1
    );
    let after_proposals = proposals();
    let after_transcript = std::fs::read(&transcript).unwrap();
    assert_ne!(after_transcript, before_transcript);
    let after_files = durable_files(&cache_root);
    assert_ne!(after_files, before_files);
    assert_eq!(
        reply(&a, &new, "Conflicting duplicate")["code"],
        "native_context_assistance_context_scope_denied"
    );
    assert_eq!(
        result(reply(&a, &new, "First new answer"))["replies"],
        valid["replies"]
    );
    assert_eq!(std::fs::read(&transcript).unwrap(), after_transcript);
    assert_eq!(durable_files(&cache_root), after_files);
    assert_eq!(notes(&recipient_scope), after_notes);
    assert_eq!(proposals(), after_proposals);
    assert_eq!(
        result(reply(&b, &new, "Second new answer"))["replies"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(fixture.ask("stop")["status"], "ok");
}
