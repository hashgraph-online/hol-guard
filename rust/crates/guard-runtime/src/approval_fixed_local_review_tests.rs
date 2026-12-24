//! The real approval fence must rederive the original local command, not a
//! projected payload or a required-containment receipt. Nothing executes it.
use super::*;
use guard_contracts::GuardExecutionEnvironmentV1;

#[test]
fn fixed_local_optional_box_review_binds_original_envelope() {
    let (guard, store, mut envelope) = store_and_envelope("fixed-local-review");
    let scratch_dir = tempfile::Builder::new().prefix("hol-guard-local-review-").tempdir().unwrap();
    let scratch = scratch_dir.path().canonicalize().unwrap();
    let workspace = scratch.join("workspace");
    let home = scratch.join("home");
    for path in [&workspace, &home] {
        fs::create_dir(path).unwrap();
    }
    fs::create_dir(workspace.join(".git")).unwrap();
    fs::write(workspace.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    fs::write(workspace.join("README.md"), "synthetic\n").unwrap();
    fs::write(workspace.join("package.json"), "{}").unwrap();
    let launcher = workspace.join("rig");
    fs::write(&launcher, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();

    // Publish the real signed command controls under the existing committed
    // authority-marker fixture, so this is not the no-controls review route.
    let mut signed: PolicySnapshotV3 =
        serde_json::from_value(envelope.policy_snapshot.clone()).unwrap();
    signed.generation += 1;
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let mut binding: guard_contracts::NativeCommandControlBindingV1 =
        serde_json::from_value(serde_json::json!({
            "schema":"guard.native-command-control-binding.v1",
            "program_digest":program.program_digest,
            "catalog_digest":program.catalog_digest,
            "trust_digest":program.trust_digest,
            "health":"protected",
            "revision":1,
            "managed_revision":0,
            "effective_digest":"",
            "layers":[],
            "authority":{
                "epoch":1,
                "mutation_revision":signed.generation,
                "authority_key_id":"a".repeat(64),
                "recovery":null,
            },
        })).unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    signed.command_extensions = Some(binding);
    signed.policy_digest = policy_digest(&signed).unwrap();
    signed.integrity.mac = integrity_mac(&signed, &[7u8; 32]).unwrap();
    crate::policy_store::tests::command_authority_tests::publish_marker(
        &store, &signed, "committed",
    );
    store.push(&serde_json::to_value(guard_policy_snapshot::PolicySnapshotPushV1 {
        schema: POLICY_SNAPSHOT_PUSH_SCHEMA.into(),
        snapshot: signed.clone(),
        direct_lane: None,
    }).unwrap()).unwrap();
    envelope.policy_generation = signed.generation;
    envelope.policy_snapshot = serde_json::to_value(signed).unwrap();
    envelope.harness = "omp".into();
    envelope.deadline_budget_ms = Some(9000);
    envelope.source.cwd = workspace.to_str().map(str::to_owned);
    envelope.source.home_dir = home.to_str().unwrap().into();
    envelope.source.execution_environment = Some(GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".into(),
        environment_names: vec!["HOME".into(), "PATH".into()],
        environment_digest: "0".repeat(64),
        home: home.to_str().map(str::to_owned),
        ..Default::default()
    });
    let session = "synthetic-local-review-session";
    use guard_command::contained_entry::{self, Gate};
    use std::collections::BTreeSet;
    let gate_off = Gate::with_declined(BTreeSet::new(), BTreeSet::from(["omp".into()])).unwrap();
    contained_entry::write(&guard, &gate_off).unwrap();
    assert!(!contained_entry::enabled(Some(&guard), "omp"));
    envelope.raw_payload = serde_json::json!({
        "session_id":session,
        "tool_name":"bash",
        "tool_input":{"command":"T=./rig\nfor h in web-1 web-2; do\n  $T status \"$h\"\ndone"},
    });
    let expected = crate::edge::request_identity(&envelope).unwrap();
    let challenge = challenge_for(&store, &envelope);
    assert_eq!(challenge.request_id, expected.0);
    assert_eq!(challenge.request_digest, expected.1);
    assert!(challenge.approval_eligible);
    assert_eq!(challenge.intrinsic_action, "review");
    assert_eq!(challenge.minimum_action, "review");
    let artifact = artifact_from_challenge(&challenge, &store.test_approval_signing_seed());

    // Even a similar local spelling is a different raw request; it cannot
    // consume or validate the first request's signed artifact.
    let mut changed = envelope.clone();
    changed.raw_payload["tool_input"]["command"] =
        serde_json::json!("T=./rig\nfor h in web-1 web-3; do\n  $T status \"$h\"\ndone");
    let changed_challenge = challenge_for(&store, &changed);
    assert_ne!(challenge.request_digest, changed_challenge.request_digest);
    assert_eq!(challenge.action_digest, changed_challenge.action_digest);
    assert_eq!(
        validate_artifact_error(&store, &changed, artifact),
        "native_approval_binding_mismatch"
    );

    // A real named session with no opened view passed above: this is not a
    // claim that persisted grants do not exist. An active mismatched view
    // must not be used by the projected local review.
    {
        let _other = guard_command::contained_box_view::open(
            Some(&guard), "omp", Some("different-session"), &workspace, Some(&home),
        );
        assert_no_local_review_challenge(&store, &envelope);
    }

    // Now test named entry with no grant, and the same actual scope after an
    // independently admissible synthetic external grant becomes visible.
    let gate_on = Gate::new(BTreeSet::from(["omp".into()])).unwrap();
    contained_entry::write(&guard, &gate_on).unwrap();
    assert!(contained_entry::enabled(Some(&guard), "omp"));
    let gate_challenge = challenge_for(&store, &envelope);
    assert_eq!(gate_challenge.request_digest, challenge.request_digest);
    assert_eq!(gate_challenge.action_digest, challenge.action_digest);
    assert!(gate_challenge.approval_eligible);
    let gate_artifact = artifact_from_challenge(&gate_challenge, &store.test_approval_signing_seed());

    let external = scratch.join("external");
    fs::create_dir(&external).unwrap();
    let root = guard_command::contained_prompt_reads::admissible(
        &external, &workspace, Some(&home), Some(&guard),
    ).expect("synthetic external fixture must be admissible");
    guard_command::contained_prompt_reads::record(
        &guard, "omp", session, &[root.clone()],
    ).unwrap();
    let stored = guard_command::contained_prompt_reads::granted(&guard, "omp", session);
    assert_eq!(guard_command::contained_prompt_reads::rechecked(
        &stored, &workspace, Some(&home), Some(&guard),
    ), vec![root]);
    {
        let _visible = guard_command::contained_box_view::open(
            Some(&guard), "omp", Some(session), &workspace, Some(&home),
        );
        assert_no_local_review_challenge(&store, &envelope);
    }
    // Outer default VIEW is again empty. The actual entry screen must not
    // mint a local-review witness if its internally opened view sees roots.
    assert_no_local_review_challenge(&store, &envelope);
    let stale = validate_artifact_error(&store, &envelope, gate_artifact);
    assert!(matches!(
        stale.as_str(),
        "native_approval_floor_not_overridable" | "native_approval_action_reconstruction_failed"
    ), "{stale}");

    // The historical original hard refusal still cannot mint a challenge.
    let mut blocked = envelope;
    blocked.raw_payload =
        serde_json::json!({"tool_name":"bash","tool_input":{"command":"rm -rf /"}});
    let error = create_challenge(
        ApprovalChallengeRequestV3 {
            schema: NATIVE_APPROVAL_CHALLENGE_REQUEST_V3_SCHEMA.into(),
            version: 3,
            envelope: blocked,
        },
        &store,
    ).unwrap_err();
    assert_eq!(error, "native_approval_floor_not_overridable");
}

fn assert_no_local_review_challenge(
    store: &crate::policy_store::PolicySnapshotStore,
    envelope: &GuardHookEnvelopeV2,
) {
    let error = create_challenge(
        ApprovalChallengeRequestV3 {
            schema: NATIVE_APPROVAL_CHALLENGE_REQUEST_V3_SCHEMA.into(),
            version: 3,
            envelope: envelope.clone(),
        },
        store,
    ).unwrap_err();
    assert!(matches!(
        error.as_str(),
        "native_approval_floor_not_overridable" | "native_approval_action_reconstruction_failed"
    ), "{error}");
}
