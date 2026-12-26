//! Parity vectors recorded from the retired Python approval-resolution
//! derivation (`apply_approval_resolution` and its key helpers): every case
//! carries the narrowed wire request and the plan the Python produced.

use guard_contracts::{ApprovalResolutionPlanRequestV1, APPROVAL_RESOLUTION_PLAN_REQUEST_SCHEMA};
use serde_json::Value;

use super::evaluate;
use crate::store_vectors_support_tests::gunzip_json;

const VECTORS: &[u8] = include_bytes!("../tests/fixtures/approval_plan_vectors.json.gz");

#[test]
fn plans_match_the_retired_python() {
    let vectors = gunzip_json(VECTORS);
    let cases = vectors["cases"].as_array().expect("cases");
    assert!(cases.len() > 5000);
    for (index, case) in cases.iter().enumerate() {
        let mut wire = case["wire"].clone();
        wire["schema"] = Value::String(APPROVAL_RESOLUTION_PLAN_REQUEST_SCHEMA.to_owned());
        let request: ApprovalResolutionPlanRequestV1 =
            serde_json::from_value(wire).unwrap_or_else(|error| panic!("case {index}: {error}"));
        let expected = &case["expected"];
        let actual = evaluate(&request);
        let unbound_native_once = request.action == "allow"
            && request
                .approval
                .artifact_id
                .as_deref()
                .is_some_and(|id| id.contains(":native-pretool:"))
            && !request
                .approval
                .artifact_hash
                .as_deref()
                .is_some_and(|hash| {
                    crate::guard_store_native_review_consume::binding_pattern().is_match(hash)
                })
            && !(request.scope == "artifact"
                && request.persist_policy == Some(true)
                && [&request.approval.artifact_hash, &request.native_exact_token]
                    .iter()
                    .any(|token| {
                        token.as_ref().is_some_and(|token| {
                            crate::context_digest::parse_context_token(&Value::String(
                                token.clone(),
                            ))
                            .is_some()
                        })
                    }));
        if unbound_native_once {
            assert_eq!(
                actual,
                Err("execution_binding_unavailable".to_owned()),
                "case {index}"
            );
            continue;
        }
        if expected["status"] == "error" {
            assert!(
                actual.is_err(),
                "case {index}: expected error, got {actual:?}"
            );
            continue;
        }
        let mut want = expected.clone();
        want.as_object_mut().unwrap().remove("status");
        // No recorded review carried a package key.
        want["package_decision"] = Value::Null;
        // The retired Python saved nothing for a "do not remember" allow, even when
        // the request can only run on a one-shot grant. It now gets that grant.
        let one_shot_only = request.action == "allow"
            && request.scope == "artifact"
            && request.persist_policy == Some(false)
            && request.requires_local_once
            && !request.temporary_mcp
            && !request.local_tool
            && want["persistence"] == "none";
        if one_shot_only {
            // The grant carries an expiry, so a resolution time that cannot be read
            // now fails instead of silently saving nothing.
            let Ok(expires_at) = super::once_expires_at(&request.resolved_at) else {
                assert!(
                    actual.is_err(),
                    "case {index}: expected error, got {actual:?}"
                );
                continue;
            };
            let decision = want["decision"].clone();
            want["persistence"] = Value::from("exact_once");
            want["local_once"] = serde_json::json!({
                "harness": decision["harness"],
                "artifact_id": decision["artifact_id"],
                "artifact_hash": decision["artifact_hash"],
                "workspace": decision["workspace"],
                "publisher": decision["publisher"],
                "action": "allow",
                "expires_at": expires_at,
            });
        }
        assert_eq!(
            actual.as_ref().ok(),
            Some(&want),
            "case {index}: {}",
            case["wire"]
        );
    }
}

#[test]
fn older_clients_cannot_save_unavailable_once_consent() {
    let vectors = gunzip_json(VECTORS);
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["expected"]["status"] != "error")
        .unwrap();
    let mut wire = case["wire"].clone();
    wire["schema"] = Value::String(APPROVAL_RESOLUTION_PLAN_REQUEST_SCHEMA.to_owned());
    let mut request: ApprovalResolutionPlanRequestV1 = serde_json::from_value(wire).unwrap();
    request.action = "allow".to_owned();
    request.scope = "artifact".to_owned();
    request.persist_policy = Some(false);
    request.approval.harness = Some("omp".to_owned());
    request.approval.artifact_id = Some("omp:native-pretool:bash".to_owned());
    request.approval.artifact_hash = Some("unbound-request".to_owned());
    request.native_exact_token = None;
    assert_eq!(
        evaluate(&request),
        Err("execution_binding_unavailable".to_owned())
    );
    request.approval.artifact_hash = Some(format!(
        "native-review-v4:{}:deny:review:review:test",
        "a".repeat(64)
    ));
    assert!(evaluate(&request).is_ok());
    request.action = "block".to_owned();
    request.approval.artifact_hash = Some("unbound-request".to_owned());
    assert!(evaluate(&request).is_ok());
}

#[test]
fn malformed_tokens_are_not_context_tokens() {
    use crate::context_digest::parse_context_token;
    let valid = |token: &str| parse_context_token(&Value::String(token.to_owned())).is_some();
    assert!(!valid("guard-approval-context:v1:"));
    assert!(!valid("guard-approval-context:v1:@@@"));
    assert!(!valid("guard-approval-context:v1:A"));
    assert!(!valid("not-a-token"));
}

#[test]
fn native_bash_legacy_descriptors_cannot_save_consent_but_can_record_refusal() {
    use guard_contracts::ContextDigestComponentsV1;
    use serde_json::json;
    let token = crate::context_digest::build_context_token(&ContextDigestComponentsV1 {
        identity: json!({}),
        content: json!({}),
        capabilities: json!({}),
        policy: json!({}),
        sandbox: json!({}),
        extension_control_digest: "a".repeat(64),
    })
    .unwrap();
    let vectors = gunzip_json(VECTORS);
    let mut wire = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["expected"]["status"] != "error")
        .unwrap()["wire"]
        .clone();
    wire["schema"] = json!(APPROVAL_RESOLUTION_PLAN_REQUEST_SCHEMA);
    let mut request: ApprovalResolutionPlanRequestV1 = serde_json::from_value(wire).unwrap();
    request.scope = "artifact".into();
    request.approval.harness = Some("omp".into());
    request.approval.artifact_type = Some("tool_call".into());
    request.approval.artifact_id = Some(guard_contracts::NATIVE_BASH_ARTIFACT_ID.into());
    request.approval.artifact_hash = Some(token.clone());
    request.native_exact_token = Some(token);
    request.action = "allow".into();
    for persist in [None, Some(false), Some(true)] {
        request.persist_policy = persist;
        assert_eq!(
            evaluate(&request),
            Err("execution_binding_unavailable".into())
        );
    }
    request.action = "block".into();
    for persist in [None, Some(false)] {
        request.persist_policy = persist;
        let plan = evaluate(&request).unwrap();
        assert_eq!(plan["persistence"], "none");
        assert!(
            plan["matching"].is_null(),
            "another user intent must remain pending"
        );
        assert!(plan["local_once"].is_null());
    }
    request.persist_policy = Some(true);
    assert_eq!(
        evaluate(&request),
        Err("execution_binding_unavailable".into())
    );
}

#[test]
fn a_do_not_remember_allow_grants_one_shot_only_to_requests_that_need_it() {
    let vectors = gunzip_json(VECTORS);
    let mut wire = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| {
            let wire = &case["wire"];
            case["expected"]["status"] != "error"
                && case["expected"]["persistence"] == "none"
                && wire["action"] == "allow"
                && wire["scope"] == "artifact"
                && wire["persist_policy"] == Value::Bool(false)
                && wire["temporary_mcp"] == Value::Bool(false)
                && wire["local_tool"] == Value::Bool(false)
                && wire["requires_local_once"] == Value::Bool(false)
        })
        .expect("a do-not-remember allow vector")["wire"]
        .clone();
    wire["schema"] = Value::String(APPROVAL_RESOLUTION_PLAN_REQUEST_SCHEMA.to_owned());
    let mut request: ApprovalResolutionPlanRequestV1 = serde_json::from_value(wire).unwrap();
    let plan = evaluate(&request).unwrap();
    assert_eq!(plan["persistence"], "none");
    assert!(plan["local_once"].is_null());

    request.requires_local_once = true;
    let plan = evaluate(&request).unwrap();
    assert_eq!(plan["persistence"], "exact_once");
    assert_eq!(plan["local_once"]["action"], "allow");
    assert_eq!(
        plan["local_once"]["artifact_hash"],
        Value::from(request.approval.artifact_hash.clone())
    );

    request.local_tool = true;
    let plan = evaluate(&request).unwrap();
    assert_eq!(plan["persistence"], "none");
    assert!(plan["local_once"].is_null());

    request.local_tool = false;
    request.action = "block".to_owned();
    let plan = evaluate(&request).unwrap();
    assert_eq!(plan["persistence"], "none");
    assert!(plan["local_once"].is_null());
}

/// A review of one exact action that a person answered with Always allow.
fn always_allow_request() -> ApprovalResolutionPlanRequestV1 {
    let vectors = gunzip_json(VECTORS);
    let mut wire = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| {
            let wire = &case["wire"];
            case["expected"]["status"] != "error"
                && wire["action"] == "allow"
                && wire["scope"] == "artifact"
                && wire["persist_policy"] == Value::Bool(true)
                && wire["approval"]["harness"].is_string()
        })
        .expect("an Always allow vector")["wire"]
        .clone();
    wire["schema"] = Value::String(APPROVAL_RESOLUTION_PLAN_REQUEST_SCHEMA.to_owned());
    serde_json::from_value(wire).unwrap()
}

#[test]
fn an_always_allow_on_a_package_review_is_saved_under_its_package_key() {
    use guard_contracts::{
        ApprovalResolutionPlanEnvelopeV1, ContextDigestComponentsV1, PackageApprovalKeyV1,
    };
    use serde_json::json;
    let token = crate::context_digest::build_context_token(&ContextDigestComponentsV1 {
        identity: json!({}),
        content: json!({}),
        capabilities: json!({}),
        policy: json!({}),
        sandbox: json!({}),
        extension_control_digest: "b".repeat(64),
    })
    .unwrap();
    let mut request = always_allow_request();
    let harness = request.approval.harness.clone().unwrap();
    let key = PackageApprovalKeyV1 {
        harness: harness.clone(),
        artifact_id: format!("{harness}:project:package-request:{}", "c".repeat(64)),
        artifact_hash: token.clone(),
    };
    let mut envelope = request.approval.envelope.clone().unwrap_or_default();
    envelope.package_approval = Some(key.clone());
    request.approval.envelope = Some(envelope);
    let plan = evaluate(&request).unwrap();
    assert_eq!(plan["persistence"], "persisted");
    assert_eq!(
        plan["package_decision"],
        json!({
            "harness": harness,
            "scope": "artifact",
            "action": "allow",
            "artifact_id": key.artifact_id,
            "artifact_hash": token,
            "workspace": null,
            "publisher": null,
        })
    );

    // Allow once, Do not remember, a block, or a broader scope saves no key.
    for change in [
        |request: &mut ApprovalResolutionPlanRequestV1| request.persist_policy = None,
        |request: &mut ApprovalResolutionPlanRequestV1| request.persist_policy = Some(false),
        |request: &mut ApprovalResolutionPlanRequestV1| request.action = "block".to_owned(),
        |request: &mut ApprovalResolutionPlanRequestV1| request.scope = "workspace".to_owned(),
    ] {
        let mut changed = request.clone();
        change(&mut changed);
        if let Ok(plan) = evaluate(&changed) {
            assert!(plan["package_decision"].is_null(), "{plan}");
        }
    }
    // Only this harness's own package request, keyed by a context token.
    for bad in [
        PackageApprovalKeyV1 {
            harness: "other".to_owned(),
            ..key.clone()
        },
        PackageApprovalKeyV1 {
            artifact_id: format!("other:project:package-request:{}", "c".repeat(64)),
            ..key.clone()
        },
        PackageApprovalKeyV1 {
            artifact_id: format!("{harness}:native-pretool:bash"),
            ..key.clone()
        },
        PackageApprovalKeyV1 {
            artifact_id: format!("{harness}:project:package-request:"),
            ..key.clone()
        },
        PackageApprovalKeyV1 {
            artifact_hash: "sha256:abc".to_owned(),
            ..key.clone()
        },
    ] {
        let mut changed = request.clone();
        changed.approval.envelope = Some(ApprovalResolutionPlanEnvelopeV1 {
            package_approval: Some(bad),
            ..ApprovalResolutionPlanEnvelopeV1::default()
        });
        assert!(evaluate(&changed).unwrap()["package_decision"].is_null());
    }
}

/// An Always allow on held text is saved for the exact call and, beside it, for the two places.
/// Allow once and a block save neither.
#[test]
fn an_always_allow_on_held_text_is_saved_for_its_two_places_too() {
    let mut request = always_allow_request();
    let key = format!("browser-leaving:v1:{}", "c".repeat(64));
    let with = |request: &ApprovalResolutionPlanRequestV1, key: &str| {
        let mut request = request.clone();
        let mut envelope = request.approval.envelope.clone().unwrap_or_default();
        envelope.package_approval = None;
        envelope.browser_leaving = Some(key.to_owned());
        request.approval.envelope = Some(envelope);
        request
    };
    request = with(&request, &key);
    let plan = evaluate(&request).unwrap();
    assert_eq!(plan["persistence"], "persisted");
    assert_eq!(plan["package_decision"]["artifact_id"], key);
    assert_eq!(plan["package_decision"]["action"], "allow");
    assert_eq!(plan["package_decision"]["workspace"], Value::Null);

    let bad = with(&request, "browser-leaving:v1:not-a-digest");
    assert!(evaluate(&bad).unwrap()["package_decision"].is_null());
    let mut once = request.clone();
    once.persist_policy = Some(false);
    assert!(evaluate(&once).unwrap()["package_decision"].is_null());
    let mut block = request;
    block.action = "block".to_owned();
    if let Ok(plan) = evaluate(&block) {
        assert!(plan["package_decision"].is_null(), "{plan}");
    }
}

/// A call with no URL of its own files the origin of the page the relay last
/// reported, and the exact allow saved from that review binds it, so the allow
/// never answers the same call on another site.
#[test]
fn a_page_origin_is_bound_into_the_saved_browser_exact_key() {
    let approval = |intent: Value| -> guard_contracts::ApprovalResolutionPlanApprovalV1 {
        serde_json::from_value(serde_json::json!({
            "artifact_id": "codex:project:mcp-tool:playwright:browser_tabs",
            "artifact_type": "tool_call",
            "browser_intent": intent,
        }))
        .expect("approval")
    };
    let base = serde_json::json!({
        "intent": "browser.inspect",
        "operation": "tabs.list",
        "mcp_server_identity_hash": "server",
        "mcp_tool_identity_hash": "tool",
        "mcp_schema_hash": "schema",
        "sensitive_surface_flags": [],
    });
    let mut paged = base.clone();
    paged["target_origin"] = Value::from("https://docs.example.test");
    paged["origin_source"] = Value::from("page");
    let mut named = paged.clone();
    named["origin_source"] = Value::Null;

    let mut elsewhere = paged.clone();
    elsewhere["target_origin"] = Value::from("https://other.example.test");

    let unscoped = super::browser_key(&approval(base), "artifact").expect("key");
    let from_page = super::browser_key(&approval(paged), "artifact").expect("key");
    let from_call = super::browser_key(&approval(named), "artifact").expect("key");
    let other_site = super::browser_key(&approval(elsewhere), "artifact").expect("key");
    assert_ne!(from_page, unscoped);
    assert_eq!(from_page, from_call);
    assert_ne!(from_page, other_site);
}

#[test]
fn a_page_scoped_filed_intent_saves_the_context_its_lookup_reads() {
    use guard_contracts::{BrowserMcpArtifactV1, McpToolArgumentsV1};
    let artifact = BrowserMcpArtifactV1 {
        name: "playwright".to_owned(),
        command: Some("browser_tabs".to_owned()),
        metadata: serde_json::json!({
            "server_name": "playwright",
            "mcp_server_identity": {"identity_hash": "server"},
            "mcp_tool_identity": {"schema_hash": "schema", "identity_hash": "tool"},
        })
        .as_object()
        .cloned()
        .unwrap(),
    };
    let args = serde_json::json!({"action": "list"})
        .as_object()
        .cloned()
        .unwrap();
    let filed =
        crate::mcp_proxy_projection::browser_intent(artifact.clone(), &args).expect("filed");
    let scoped = crate::browser_grant_scope::scoped_intent(
        &filed,
        Some("driver"),
        &args,
        "codex",
        Some("https://docs.example.test/guide/article"),
    );
    let pick = |key: &str| scoped.get(key).cloned().unwrap_or(Value::Null);
    let glue = serde_json::json!({
        "intent": pick("intent"), "operation": pick("operation"),
        "target_origin": pick("target_origin"), "origin_source": pick("origin_source"),
        "target_path_prefix": pick("target_path_prefix"), "profile_mode": pick("profile_mode"),
        "mcp_server_identity_hash": pick("mcp_server_identity_hash"),
        "mcp_tool_identity_hash": pick("mcp_tool_identity_hash"),
        "mcp_schema_hash": pick("mcp_schema_hash"),
        "sensitive_surface_flags": pick("sensitive_surface_flags"),
    });
    let approval: guard_contracts::ApprovalResolutionPlanApprovalV1 =
        serde_json::from_value(serde_json::json!({
            "artifact_id": "codex:project:mcp-tool:playwright:browser_tabs",
            "artifact_type": "tool_call",
            "browser_intent": glue.clone(),
        }))
        .expect("approval");
    let saved_ctx = crate::mcp_tool_policy_grants::saved_browser_context(
        approval.browser_intent.as_ref().unwrap(),
    );
    let arguments = McpToolArgumentsV1::Mapping {
        entries: args.clone().into_iter().collect(),
    };
    let normalized =
        crate::mcp_tool_policy_grants::normalized_browser_intent(&artifact, &arguments)
            .expect("normalize");
    let lookup = |page: Option<&str>| {
        crate::mcp_tool_policy_grants::lookup_context(normalized.as_ref(), &arguments, page)
    };
    let lookup_ctx = lookup(Some("https://docs.example.test/other/page"));
    assert_eq!(saved_ctx, lookup_ctx, "filed={filed}\nscoped={scoped}");
    // The same call on another site, or on a page the relay does not know, is not answered.
    assert_ne!(
        saved_ctx,
        lookup(Some("https://other.example.test/guide/article"))
    );
    assert_ne!(saved_ctx, lookup(None));
}
