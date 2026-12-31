use super::{client_request_with_deadline, lease, requires_live_resident, startup_limit};
use std::time::{Duration, Instant};

fn requires_live_resident_payload(payload: &[u8]) -> bool {
    crate::strict_json_value(payload).is_ok_and(|envelope| requires_live_resident(&envelope))
}

#[test]
fn diagnostics_publication_handoffs_and_config_commands_require_a_live_resident() {
    assert!(requires_live_resident_payload(
        br#"{"operation":"resident_health"}"#
    ));
    assert!(requires_live_resident_payload(
        br#"{"operation":"guard_config_load"}"#
    ));
    assert!(requires_live_resident_payload(
        br#"{"operation":"policy_effective"}"#
    ));
    assert!(requires_live_resident_payload(br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"consumer":{"resident_generation":7}}}}"#));
    assert!(requires_live_resident_payload(br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"consumer_candidates":{"attempted":"test"}}}}"#));
    assert!(requires_live_resident_payload(
        br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"observe_only":true}}}"#
    ));
    assert!(!requires_live_resident_payload(
        br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"shutdown":false}}}"#
    ));
    assert!(!requires_live_resident_payload(
        br#"{"operation":"prompt_analyze"}"#
    ));
    assert!(!requires_live_resident_payload(br"{}"));
    assert!(!requires_live_resident_payload(br"not json"));
}

#[test]
fn live_only_requests_do_not_prepare_a_replacement_resident() {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-observe-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let client_lease = lease::acquire(&root).unwrap();
    let health = br#"{"operation":"resident_health"}"#.as_slice();
    let drain = br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"shutdown":true,"consumer":{"resident_generation":7}}}}"#.as_slice();
    let config = br#"{"operation":"guard_config_load"}"#.as_slice();
    let policy = br#"{"operation":"policy_effective"}"#.as_slice();
    let receipt =
        br#"{"operation":"swarm","request":{"query":{"input":{"action":"launch_receipt"}}}}"#
            .as_slice();
    let enrollment =
        br#"{"operation":"swarm","request":{"query":{"input":{"action":"enrollment_target"}}}}"#
            .as_slice();
    let sync =
        br#"{"operation":"swarm","request":{"query":{"input":{"action":"sync_network_work"}}}}"#
            .as_slice();
    assert!(!requires_live_resident_payload(
        br#"{"operation":"swarm","request":{"query":{"input":{"action":"launch"}}}}"#
    ));
    for payload in [receipt, enrollment, sync] {
        let envelope = crate::strict_json_value(payload).unwrap();
        assert!(super::swarm_lookup(&envelope));
        assert!(!super::needs_same_live_runtime(&envelope));
        assert!(!super::super::handoff::requires_own_runtime(payload));
    }
    let watch =
        br#"{"operation":"context_agent","request":{"query":{"input":{"action":"watch"}}}}"#
            .as_slice();
    assert!(super::context_tool_watch(
        &crate::strict_json_value(watch).unwrap()
    ));
    for payload in [
        health, drain, config, policy, receipt, enrollment, sync, watch,
    ] {
        let result = client_request_with_deadline(
            &root,
            payload,
            Instant::now() + Duration::from_secs(4),
            &client_lease,
        );
        // A work request on this empty root reaches the verifier-key
        // check. These stop before the startup lock or restart budget.
        assert_eq!(result.unwrap_err(), "native_resident_not_serving");
    }
    drop(client_lease);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn daemon_lifecycle_startup_keeps_the_cold_start_budget() {
    assert_eq!(
        startup_limit(br#"{"operation":"daemon_lifecycle_decide"}"#),
        Duration::from_secs(30)
    );
    assert_eq!(
        startup_limit(br#"{"operation":"prompt_analyze","deadline_budget_ms":30000}"#),
        Duration::from_secs(9)
    );
    assert_eq!(startup_limit(br"{}"), Duration::from_secs(9));
}

#[test]
fn a_package_launcher_waits_for_a_starting_service_as_long_as_it_asked() {
    let limit = |budget: u64| {
        let payload =
            format!(r#"{{"operation":"package_intent_parse","deadline_budget_ms":{budget}}}"#);
        startup_limit(payload.as_bytes())
    };
    assert_eq!(limit(20_000), Duration::from_secs(20));
    assert_eq!(limit(90_000), Duration::from_secs(20));
    // A caller with a shorter budget is cut off by that budget, as before.
    assert_eq!(limit(5_000), Duration::from_secs(9));
}

#[cfg(unix)]
#[test]
fn foreign_policy_snapshot_receives_the_legacy_binding() {
    use super::delivery::foreign_publication_payload;

    let envelope = serde_json::json!({
        "operation": "policy_snapshot_push",
        "deadline_budget_ms": 500,
        "request": {
            "schema": "guard-policy-snapshot-push.v1",
            "snapshot": {"generation": 1, "policy_digest": "a".repeat(64)},
            "direct_lane": {
                "workspaces": ["/example"],
                "inputs": [],
                "evidence_consumer": "a".repeat(32),
                "workspace_readiness_lease": {"publication": "a".repeat(32), "device": 4, "inode": 2}
            }
        }
    });
    let payload = serde_json::to_vec(&envelope).unwrap();
    let legacy_payload = foreign_publication_payload(&payload).unwrap();
    let legacy: serde_json::Value = serde_json::from_slice(&legacy_payload).unwrap();
    let mut expected = envelope;
    let binding = expected["request"]["direct_lane"].as_object_mut().unwrap();
    binding.remove("workspace_readiness_lease");
    binding.remove("evidence_consumer");
    assert_eq!(legacy, expected);
    assert!(matches!(
        foreign_publication_payload(&legacy_payload).unwrap(),
        std::borrow::Cow::Borrowed(_)
    ));
}

#[cfg(windows)]
#[test]
fn windows_workspace_readiness_keeps_foreign_evidence_consumer() {
    let mut envelope = serde_json::json!({
        "operation": "policy_snapshot_push",
        "request": {"direct_lane": {
            "windows_workspace_readiness_lease": {"publication": "a".repeat(32)},
            "evidence_consumer": "b".repeat(32),
        }}
    });
    let payload = serde_json::to_vec(&envelope).unwrap();
    let legacy = super::delivery::foreign_publication_payload(&payload).unwrap();
    envelope["request"]["direct_lane"]
        .as_object_mut()
        .unwrap()
        .remove("windows_workspace_readiness_lease");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&legacy).unwrap(),
        envelope
    );
}
