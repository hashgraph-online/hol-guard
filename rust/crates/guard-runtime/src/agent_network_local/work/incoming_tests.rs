use super::*;
use crate::agent_network_local::context::apply_relay_context_enabled;
use crate::agent_network_local::context_workspace::admit_verified_context_enabled;
use guard_context_assistance::RuntimeError;

#[test]
fn only_reviewed_peer_work_reaches_the_journal_once() {
    exercise_offer("plan");
    exercise_offer("run");
}

fn paired_homes(
    sender_home: &tempfile::TempDir,
    home: &Path,
) -> (String, State, State, LocalMlsGroup) {
    let (status, created) =
        super::super::core::create_enabled(sender_home.path(), &json!({"display_name":"Test"}));
    assert_eq!(status, 201);
    let id = created["network_id"].as_str().unwrap();
    let mut sender = load(sender_home.path());
    let mut recipient = super::super::core::fresh();
    let mut group = restore_group(&sender, id).unwrap();
    let member = LocalMlsMember::new(recipient.device_key_id.as_bytes()).unwrap();
    let key = member.key_package().unwrap();
    let (_, welcome) = group.add_member_with_commit(key.key_package()).unwrap();
    let joined = join_group_from_serialized(
        member,
        &welcome,
        id.as_bytes(),
        &group.serialized_ratchet_tree().unwrap(),
    )
    .unwrap();
    recipient.networks.push(sender.networks[0].clone());
    recipient.networks[0].mls_snapshot = Some(encode(&joined.snapshot().unwrap()));
    sender.networks[0].mls_snapshot = Some(encode(&group.snapshot().unwrap()));
    reset_send_window(&mut sender, id, group.current_epoch());
    save(sender_home.path(), &sender).unwrap();
    save(home, &recipient).unwrap();
    (id.into(), sender, recipient, group)
}

pub(crate) fn deliver_test_document(home: &Path, package: &str, text: &str) -> Value {
    let sender = tempfile::tempdir().unwrap();
    let (id, _, recipient, _) = paired_homes(&sender, home);
    let (status, prepared) = encrypt_enabled(
        sender.path(),
        &json!({
            "network_id":id, "context_documents":{
                "recipient_key_id":recipient.device_key_id,"package_id":package,
                "disclosure_class":"summary","expires_at":"2099-01-01T00:00:00Z",
                "documents":[{"id":"example","text":text,"start_line":1}]
            }
        }),
    );
    assert_eq!(status, 200, "{prepared}");
    let envelope = serde_json::from_value(prepared["envelope"].clone()).unwrap();
    assert_eq!(apply_relay_context_enabled(home, &envelope, None).0, 202);
    let (status, preview) =
        super::super::context_workspace::preview_verified_context(&load(home), package);
    assert_eq!(status, 200);
    preview["ciphertext_digest"].clone()
}

fn exercise_offer(mode: &str) {
    let sender_home = tempfile::tempdir().unwrap();
    let recipient_home = tempfile::tempdir().unwrap();
    let home = recipient_home.path();
    let (id, sender, recipient, group) = paired_homes(&sender_home, home);

    let package_id = "0123456789abcdef0123456789abcdef";
    let deadline = (chrono::Utc::now() + chrono::Duration::minutes(15))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let offer = json!({"epoch":group.current_epoch(),"request":{
        "schema_version":guard_contracts::AGENT_NETWORK_WORK_SCHEMA_V1,
        "work_id":package_id,"mode":mode,"capability_pack_digest":"a".repeat(64),
        "budget_units":20,"deadline_at":deadline,"cancellation_digest":"b".repeat(64)
    }});
    let (code, prepared) = encrypt_enabled(
        sender_home.path(),
        &json!({
            "network_id":id, "context_documents":{
                "recipient_key_id":recipient.device_key_id,"package_id":package_id,
                "disclosure_class":"work-request-v1","expires_at":deadline,
                "documents":[{"id":"request","text":offer.to_string(),"start_line":1}]
            }
        }),
    );
    assert_eq!(code, 200, "{prepared}");
    assert_eq!(prepared["envelope"]["expires_at"], deadline);
    assert!(!prepared.to_string().contains("budget_units"));
    let wire = &prepared["envelope"];
    let message = json!({"network_id":id, "ciphertext":wire["ciphertext"]});
    assert_eq!(
        messages::decrypt_enabled(home, &message),
        (403, json!({"error":"network_mls_decrypt_failed"}))
    );
    let stripped = json!({
        "network_id":id, "sender_key_id":wire["sender_key_id"], "mls_ciphertext":wire["ciphertext"]
    });
    assert_eq!(
        crate::agent_network_local::context::quarantine_context(home, &stripped),
        (403, json!({"error":"work_envelope_required"}))
    );
    assert!(load(home).context_proposals.is_empty());
    let envelope = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(apply_relay_context_enabled(home, &envelope, None).0, 202);
    assert!(load(home).work.is_empty());
    let (code, preview) =
        super::super::context_workspace::preview_verified_context(&load(home), package_id);
    assert_eq!(code, 200);
    assert_eq!(preview["work"]["budget_units"], 20);
    assert_eq!(preview["documents"], json!([]));
    assert!(!preview.to_string().contains("cancellation_digest"));
    let quarantined = load(home);
    let proposal = &quarantined.context_proposals[0];
    let source = proposal.verified_source.as_ref().unwrap();
    let validate = |draft: Value| {
        let documents = [guard_context_assistance::ContextDocument {
            id: "review".into(),
            start_line: 1,
            text: draft.to_string(),
        }];
        super::super::work::reviewed_request(
            &quarantined,
            proposal,
            source,
            "reviewed",
            Some(&documents),
        )
    };
    for (field, value) in [
        ("task", json!("local command")),
        ("budget_units", json!(0)),
        ("work_id", json!("other")),
        ("deadline_at", json!("2100-01-01T00:00:00Z")),
    ] {
        let mut invalid = offer.clone();
        invalid["request"][field] = value;
        assert!(validate(invalid).is_err());
    }
    let mut stale = offer.clone();
    stale["epoch"] = json!(group.current_epoch() + 1);
    assert!(matches!(validate(stale), Err(RuntimeError::ContextStale)));
    let digest = preview["ciphertext_digest"].as_str().unwrap();
    assert_eq!(digest, source.ciphertext_digest);
    for decision in ["rejected", "reported"] {
        let mut state = load(home);
        for stale in [None, Some("different")] {
            let error =
                super::super::agents::transition_context(&mut state, package_id, decision, stale)
                    .unwrap_err();
            assert_eq!(error.1["error"], "context_not_current");
            assert!(state.audit.is_empty());
        }
        super::super::agents::transition_context(&mut state, package_id, decision, Some(digest))
            .unwrap();
        assert_eq!(state.context_proposals[0].state, decision);
        assert_eq!(state.audit.len(), 1);
        assert_eq!(state.audit[0].outcome, decision);
    }
    assert_eq!(
        admit_verified_context_enabled(home, package_id, &"0".repeat(64), "reviewed", |_| panic!()),
        Err(RuntimeError::ContextStale)
    );
    assert!(load(home).context_proposals[0].cigar_scope_id.is_none());
    let failed = admit_verified_context_enabled(home, package_id, digest, "reviewed", |_| {
        Err(RuntimeError::StorageOutcomeUnknown)
    });
    assert!(failed.is_err());
    assert!(load(home).audit.is_empty());
    assert!(load(home).work.is_empty());
    assert!(
        admit_verified_context_enabled(home, package_id, digest, "other", |_| panic!()).is_err()
    );
    admit_verified_context_enabled(home, package_id, digest, "reviewed", |admission| {
        assert!(admission.eligible && admission.documents.is_some());
        Ok(())
    })
    .unwrap();
    admit_verified_context_enabled(home, package_id, digest, "reviewed", |admission| {
        assert!(admission.existing_source.is_some());
        Ok(())
    })
    .unwrap();
    let restored = load(home);
    assert_eq!(restored.audit.len(), 1);
    assert_eq!(restored.audit[0].action, "context_review");
    assert_eq!(restored.audit[0].outcome, "admitted");
    assert_eq!(
        restored.audit[0].target_digest,
        hex::encode(Sha256::digest(format!(
            "hol-agent-network-audit-target|v1|{digest}"
        )))
    );
    assert_eq!(restored.work.len(), 1);
    let work = &restored.work[0];
    assert_eq!(work.state, "awaiting_approval");
    assert!(work.request.work_id.starts_with("peer-"));
    assert_eq!(work.request.budget_units, 20);
    assert!(work.executor.is_none() && work.handoff_digest.is_none());
    let origin = serde_json::to_value(work.origin.as_ref().unwrap()).unwrap();
    assert_eq!(origin["network_id"], id);
    assert_eq!(origin["sender_key_id"], sender.device_key_id);
    assert_eq!(origin["scope_id"], "reviewed");
    assert_eq!(origin["epoch"], group.current_epoch());
    let binding = work.origin.as_ref().unwrap();
    let mut launch = guard_swarm::Launch {
        request_id: "operator-local".into(),
        epoch: "resident".into(),
        workspace: home.display().to_string(),
        harness: "codex".into(),
        task: "Inspect local tests".into(),
        model: None,
        blocked: None,
    };
    let check = |state: &State, draft: &guard_swarm::Launch, workspace: &str, execute: bool| {
        super::super::network_host::proposal_for_state(
            state,
            &work.request.work_id,
            draft,
            workspace,
            7,
            execute,
        )
    };
    if mode == "plan" {
        assert!(check(&restored, &launch, "reviewed", false).is_err());
        launch.harness = "claude-code".into();
    }
    {
        let prepared = check(&restored, &launch, "reviewed", false).unwrap();
        let approved = check(&restored, &launch, "reviewed", true).unwrap();
        assert_eq!(prepared.effect, approved.effect);
        assert_eq!(prepared.pack(), work.request.capability_pack_digest);
        assert!(check(&restored, &launch, "other", true).is_err());
        launch.task.push_str(" and report");
        assert_ne!(
            check(&restored, &launch, "reviewed", true).unwrap().effect,
            prepared.effect
        );
        let mut cancelled = restored.clone();
        cancelled.work[0].state = "canceled".into();
        assert!(check(&cancelled, &launch, "reviewed", true).is_err());
    }
    assert!(binding.current(&restored, "reviewed"));
    assert!(!binding.current(&restored, "other"));
    let mut changed = restored.clone();
    changed.context_proposals[0].cigar_source_installed = false;
    assert!(!binding.current(&changed, "reviewed"));
    changed.context_proposals[0].cigar_source_installed = true;
    changed.networks[0].mls_snapshot = None;
    assert!(check(&changed, &launch, "reviewed", true).is_err());
    assert!(!binding.current(&changed, "reviewed"));
}
