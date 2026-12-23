use super::*;

#[test]
fn device_selection_requires_live_local_membership_without_a_run() {
    if !crate::guard_config_load::network_alpha_eligible() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let config = home.join("config.toml");
    std::fs::write(&config, "experimental_agent_networks_enabled = true\n").unwrap();
    for name in ["Lab", "Studio"] {
        assert_eq!(
            core::create_enabled(home, &json!({"display_name":name})).0,
            201
        );
    }
    let status = network_status::status(home, true).1;
    assert_eq!(status["enrollment_provisioned"], false);
    let first = &status["local_networks"][0];
    let network = first["network_id"].as_str().unwrap();
    let reference = first["device_enrollment_ref"].as_str().unwrap();
    assert_eq!(reference.len(), 71);
    assert!(network_status::status(home, false).1["local_networks"][0]
        .get("device_enrollment_ref")
        .is_none());
    assert_eq!(
        target(home, network, reference).unwrap().as_deref(),
        Some(reference)
    );
    let other = status["local_networks"][1]["network_id"].as_str().unwrap();
    assert_eq!(target(home, other, reference).unwrap_err().0, 409);
    let mut state = core::load(home);
    assert!(state.enrollments.is_empty());
    state.recovery.required = true;
    assert!(network_status::device_reference(&state, network).is_none());
    state.recovery.required = false;
    state.networks[0].mls_snapshot = None;
    core::save(home, &state).unwrap();
    assert_eq!(target(home, network, reference).unwrap_err().0, 409);
    std::fs::write(&config, "").unwrap();
    assert_eq!(target(home, network, reference).unwrap_err().0, 403);
}

fn quoted() -> Intent {
    Intent {
        id: "intent".into(),
        owner: [1; 32],
        network_id: "network".into(),
        agent_ref: "agent".into(),
        agent: "identity".into(),
        quote_id: "quote".into(),
        link_digest: None,
        pending_link_uaid: None,
        fee: Some(7),
        expires: (chrono::Utc::now() + chrono::Duration::minutes(1)).to_rfc3339(),
        confirmation: None,
        runtime_id: None,
        finished: false,
    }
}

#[test]
fn link_recovery_accepts_the_same_null_reference_before_and_after_attachment() {
    let home = tempfile::tempdir().unwrap();
    let mut state = core::fresh();
    state.enrollments.push(Intent {
        link_digest: Some("identity".into()),
        quote_id: String::new(),
        fee: None,
        ..quoted()
    });
    core::save(home.path(), &state).unwrap();
    let mut state = core::load(home.path());
    let pending = &mut state.enrollments[0];
    assert!(pending.matches_reference(&Value::Null));
    assert!(!pending.matches_reference(&json!("quote")));
    assert!(pending.runtime_id.is_none());
    assert!(!quoted().matches_reference(&Value::Null));
    pending.confirmation.clone_from(&pending.link_digest);
    let link = pending.clone();
    link.attach_to(&mut state.enrollments, "runtime").unwrap();
    core::save(home.path(), &state).unwrap();
    let linked = &core::load(home.path()).enrollments[0];
    assert!(linked.matches_reference(&Value::Null));
    assert_eq!(linked.runtime_id.as_deref(), Some("runtime"));
    assert!(!linked.matches_reference(&json!("")));
}

#[test]
fn link_preview_is_bound_to_identity_and_cannot_authorize_a_purchase() {
    let mut link = Intent {
        link_digest: Some("identity".into()),
        quote_id: String::new(),
        fee: None,
        ..quoted()
    };
    assert!(quoted().check_link("identity").is_err());
    assert!(link.check_link("identity").is_ok());
    assert!(link.check_link("changed").is_err());
    assert!(link.accept("", 0, "identity".into()).is_err());
    let mut journal = [link.clone()];
    assert!(journal[0].reserve_link("changed").is_err());
    journal[0].reserve_link("identity").unwrap();
    assert!(journal[0].reserve_link("identity").is_err());
    link.expires = chrono::Utc::now().to_rfc3339();
    assert!(link.check_link("identity").is_err());
    assert!(link.reserve_link("identity").is_err());
    assert!(!journal[0].reclaimable(&[]));
    journal[0].pending_link_uaid = Some("owned".into());
    journal[0].expires = link.expires.clone();
    assert!(!journal[0].reclaimable(&[]));
    link.attach_to(&mut journal, "runtime").unwrap();
    assert!(journal[0].pending_link_uaid.is_none());
    assert_eq!(journal[0].runtime_id.as_deref(), Some("runtime"));
}

#[test]
fn unsent_link_retires_only_the_matching_unattached_claim() {
    let mut reserved = Intent {
        link_digest: Some("identity".into()),
        quote_id: String::new(),
        fee: None,
        ..quoted()
    };
    reserved.reserve_link("identity").unwrap();
    let mut items = [reserved.clone()];
    let old_owner = Intent {
        owner: [2; 32],
        ..reserved.clone()
    };
    assert!(old_owner.retire_matching(&mut items).is_err());
    let mut attached = items.clone();
    reserved.attach_to(&mut attached, "runtime").unwrap();
    assert!(reserved.retire_matching(&mut attached).is_err());
    reserved.retire_matching(&mut items).unwrap();
    assert!(items[0].confirmation.is_none());
    assert!(items[0].reclaimable(&[]));
    assert!(items[0].check_link("identity").is_err());
    assert!(items[0].matches_reference(&Value::Null));
}

#[test]
fn restart_reconciles_same_name_agents_and_reversed_replies_without_another_debit() {
    let home = tempfile::tempdir().unwrap();
    let mut state = core::fresh();
    let mut first = quoted();
    let mut second = Intent {
        id: "second".into(),
        agent_ref: "ref-two".into(),
        agent: "identity-two".into(),
        network_id: "second-network".into(),
        quote_id: "quote-two".into(),
        ..quoted()
    };
    for item in [&mut first, &mut second] {
        let quote = item.quote_id.clone();
        let digest =
            request_digest_with_limit(&(&quote, 7u64, "same name", "other"), 2048).unwrap();
        assert_eq!(
            item.reconcile_only(&quote, 7, "same name", "other"),
            Ok(false)
        );
        item.accept(&quote, 7, digest).unwrap();
        state.enrollments.push(item.clone());
    }
    core::save(home.path(), &state).unwrap();
    drop(state);
    let mut restored = core::load(home.path());
    let items = &mut restored.enrollments;
    assert_eq!(
        items[0].reconcile_only("quote", 7, "same name", "other"),
        Ok(true)
    );
    assert!(items[0]
        .reconcile_only("quote-two", 7, "same name", "other")
        .is_err());
    second.attach_to(items, "runtime-two").unwrap();
    assert!(first.attach_to(items, "runtime-two").is_err());
    assert!(Intent {
        agent: "stale".into(),
        ..first.clone()
    }
    .attach_to(items, "runtime-one")
    .is_err());
    first.attach_to(items, "runtime-one").unwrap();
    first.attach_to(items, "runtime-one").unwrap();
    assert!(first.attach_to(items, "different").is_err());
    core::save(home.path(), &restored).unwrap();
    let saved = &core::load(home.path()).enrollments;
    for (item, expected, runtime) in [
        (&saved[0], first, "runtime-one"),
        (&saved[1], second, "runtime-two"),
    ] {
        assert_eq!(item.network_id, expected.network_id);
        assert_eq!(item.agent_ref, expected.agent_ref);
        item.check_runtime(runtime).unwrap();
    }
}

#[test]
fn reviewed_free_relink_requires_a_disconnected_completed_binding() {
    let home = tempfile::tempdir().unwrap();
    let id = "68294d43-217b-4e5b-8fac-1ef6759653a8";
    let previous = Intent {
        runtime_id: Some(id.into()),
        finished: true,
        confirmation: Some("paid".into()),
        ..quoted()
    };
    let next = Intent {
        id: "next".into(),
        agent: "new-run".into(),
        agent_ref: "new-ref".into(),
        quote_id: String::new(),
        fee: None,
        link_digest: Some("review".into()),
        pending_link_uaid: Some("uaid:aid:owned".into()),
        confirmation: Some("review".into()),
        ..quoted()
    };
    let replace =
        |items: &mut Vec<Intent>| next.replace_disconnected(home.path(), items, id, &previous);
    for old in [
        Intent {
            finished: false,
            ..previous.clone()
        },
        Intent {
            owner: [2; 32],
            ..previous.clone()
        },
        Intent {
            network_id: "other".into(),
            ..previous.clone()
        },
        Intent {
            agent_ref: "changed".into(),
            ..previous.clone()
        },
        Intent {
            id: "newer".into(),
            ..previous.clone()
        },
    ] {
        let mut items = vec![old, next.clone()];
        assert!(replace(&mut items).is_err());
        assert_eq!(items.len(), 2);
        assert!(items[1].runtime_id.is_none());
    }
    for changed in [
        Intent {
            confirmation: None,
            ..next.clone()
        },
        Intent {
            fee: Some(7),
            ..next.clone()
        },
        Intent {
            pending_link_uaid: None,
            ..next.clone()
        },
    ] {
        assert!(replace(&mut vec![previous.clone(), changed]).is_err());
    }
    let mut items = vec![previous.clone(), next.clone()];
    assert!(next.attach_to(&mut items, id).is_err());
    let mut store = EncryptedFileSecretStore::new(home.path());
    store.set_secret(&grant_key(id), "unreadable").unwrap();
    assert!(replace(&mut items).is_err());
    store.delete_secret(&grant_key(id));
    replace(&mut items).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, next.id);
    items[0].check_runtime(id).unwrap();
    assert!(replace(&mut items).is_err());
}

#[test]
fn an_unreachable_resident_is_not_an_ended_run() {
    let home = tempfile::tempdir().unwrap();
    let reference = format!("sha256:{}", "a".repeat(64));
    assert_eq!(target(home.path(), "test", &reference).unwrap_err().0, 503);
}

#[test]
fn only_the_exact_confirmed_receipt_survives_quote_expiry() {
    let mut item = quoted();
    assert!(item.accept("quote", 6, "a".into()).is_err());
    assert!(item.accept("other", 7, "a".into()).is_err());
    assert!(item.accept("quote", 7, "a".into()).is_ok());
    assert!(item.accept("quote", 7, "a".into()).is_err());
    item.expires = "2001-01-01T00:00:00Z".into();
    assert!(!item.reclaimable(&[]));
    let mut uncertain = vec![item.clone(); LIMIT];
    assert!(Intent::make_room(&mut uncertain, &[]).is_ok());
    assert_eq!(uncertain.len(), LIMIT);
    uncertain.resize(2 * LIMIT, item.clone());
    assert!(Intent::make_room(&mut uncertain, &[]).is_err());
    assert!(item.accept("quote", 7, "a".into()).is_err());
    assert!(item.accept("quote", 7, "b".into()).is_err());
    let mut lost = item.clone();
    lost.confirmation =
        Some(request_digest_with_limit(&("quote", 7u64, "agent", "other"), 2048).unwrap());
    assert_eq!(lost.reconcile_only("quote", 7, "agent", "other"), Ok(true));
    assert!(lost.reconcile_only("quote", 7, "other", "other").is_err());
    assert!(item.check_runtime("runtime").is_err());
    item.runtime_id = Some("runtime".into());
    assert!(!item.reclaimable(&[]));
    item.finished = true;
    assert!(!item.reclaimable(&["runtime".into()]));
    assert!(item.reclaimable(&[]));
    assert!(item.check_runtime("runtime").is_ok());
    assert!(item.check_runtime("other").is_err());
    item.confirmation = None;
    item.runtime_id = None;
    assert!(item.reclaimable(&[]));
    assert!(item.accept("quote", 7, "a".into()).is_err());
}
