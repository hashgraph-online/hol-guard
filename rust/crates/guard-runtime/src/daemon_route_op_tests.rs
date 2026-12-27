//! Vectors recorded from the retired Python daemon handler, plus transport
//! binding checks for `DaemonRoute`.

use guard_contracts::{DAEMON_ROUTE_MAX_BYTES, DAEMON_ROUTE_REQUEST_SCHEMA};
use serde_json::{json, Value};

const VECTORS: &str = include_str!("../tests/fixtures/daemon_route_vectors.json");

#[test]
fn context_assistance_control_routes_require_existing_dashboard_or_header_authorization() {
    for path in [
        "/v1/context-assistance",
        "/v1/context-assistance/installations",
        "/v1/context-assistance/recheck",
        "/v1/context-assistance/activate",
        "/v1/context-assistance/stop",
        "/v1/context-assistance/workspace",
        "/v1/context-assistance/workspace-access",
        "/v1/context-assistance/workspace-grant",
        "/v1/context-assistance/folders",
        "/v1/context-assistance/codex-lean",
        "/v1/context-assistance/codex-short-replies",
        "/v1/context-assistance/usage",
    ] {
        assert!(crate::daemon_route_paths::requires_header_token(path));
        assert!(crate::daemon_route_paths::session_path("GET", path));
        assert!(!crate::daemon_route_paths::protection_repair_session_allowed("POST", path));
    }
}

fn request_with(schema: &str, query: &Value) -> Value {
    json!({
        "operation": "daemon_route",
        "request": {"schema": schema, "request_id": "req-route", "query": query}
    })
}

fn try_resident(query: &Value) -> Result<Value, String> {
    let request = request_with(DAEMON_ROUTE_REQUEST_SCHEMA, query);
    let out =
        crate::resident_protocol::evaluate_resident_bytes(request.to_string().as_bytes(), None)?;
    Ok(serde_json::from_slice(&out).unwrap())
}

fn payload(query: &Value) -> Value {
    let reply = try_resident(query).expect("daemon route op should answer");
    assert_eq!(reply["status"], "ok", "{query}");
    reply["payload"].clone()
}

#[test]
fn matches_vectors_recorded_from_python() {
    let document: Value = serde_json::from_str(VECTORS).unwrap();
    let vectors = document["vectors"].as_array().unwrap();
    assert!(vectors.len() > 250, "{} vectors", vectors.len());
    for vector in vectors {
        let name = vector["name"].as_str().unwrap();
        let mut expected = vector["expected"].clone();
        let kind = vector["query"]["kind"].clone();
        expected["kind"] = kind;
        // Replaying a consumed nonce is the caller's state, checked in Python.
        expected.as_object_mut().unwrap().remove("replay_allowed");
        assert_eq!(payload(&vector["query"]), expected, "vector {name}");
    }
}

#[test]
fn vectors_cover_every_query_kind_and_rejection_branch() {
    let document: Value = serde_json::from_str(VECTORS).unwrap();
    let names: Vec<&str> = document["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|vector| vector["name"].as_str().unwrap())
        .collect();
    for prefix in [
        "route.",
        "origin.",
        "strict_loopback.",
        "session.protection_repair.",
        "session.local_surface.",
        "session.scoped_read.",
        "session.cloud_app.",
        "session.supply_chain.",
        "resolve.",
    ] {
        assert!(
            names.iter().any(|name| name.starts_with(prefix)),
            "no vectors for {prefix}"
        );
    }
}

#[test]
fn reply_is_bound_to_the_request_digest() {
    let query = json!({"kind": "route", "method": "POST", "path": "/v1/hooks/codex/pre"});
    let request = request_with(DAEMON_ROUTE_REQUEST_SCHEMA, &query);
    let reply: Value = serde_json::from_slice(
        &crate::resident_protocol::evaluate_resident_bytes(request.to_string().as_bytes(), None)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reply["request_id"], "req-route");
    let digest = reply["request_sha256"].as_str().unwrap();
    assert!(digest.starts_with("sha256:") && digest.len() == 71);
    let other = request_with(
        DAEMON_ROUTE_REQUEST_SCHEMA,
        &json!({"kind": "route", "method": "GET", "path": "/v1/hooks/codex/pre"}),
    );
    let other_reply: Value = serde_json::from_slice(
        &crate::resident_protocol::evaluate_resident_bytes(other.to_string().as_bytes(), None)
            .unwrap(),
    )
    .unwrap();
    assert_ne!(other_reply["request_sha256"], reply["request_sha256"]);
}

#[test]
fn schema_mismatch_is_a_bound_error() {
    let query = json!({"kind": "route", "method": "GET", "path": "/v1/runtime"});
    let request = request_with("guard-daemon-route-request.v0", &query);
    let reply: Value = serde_json::from_slice(
        &crate::resident_protocol::evaluate_resident_bytes(request.to_string().as_bytes(), None)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reply["status"], "error");
    assert_eq!(reply["code"], "native_daemon_route_schema_mismatch");
    assert!(reply.get("payload").is_none());
}

#[test]
fn oversized_request_is_refused_before_any_decision() {
    let query = json!({
        "kind": "route",
        "method": "GET",
        "path": format!("/{}", "a".repeat(DAEMON_ROUTE_MAX_BYTES)),
    });
    let request = request_with(DAEMON_ROUTE_REQUEST_SCHEMA, &query);
    let error =
        crate::resident_protocol::evaluate_resident_bytes(request.to_string().as_bytes(), None)
            .unwrap_err();
    assert_eq!(error, "native_daemon_route_too_large");
}

#[test]
fn unknown_fields_and_kinds_are_rejected() {
    for query in [
        json!({"kind": "route", "method": "GET", "path": "/v1/runtime", "extra": 1}),
        json!({"kind": "no_such_query"}),
        json!({"kind": "origin", "origin": "http://localhost"}),
        json!({"kind": "resolve_request", "path": "/", "action": {"state": "text"},
               "scope": {"state": "absent"}, "scope_contract_version": {"state": "absent"},
               "scope_contract_digest": {"state": "absent"}}),
    ] {
        assert!(try_resident(&query).is_err(), "{query}");
    }
}

#[test]
fn nonce_is_named_only_when_the_claim_scopes_the_action() {
    let claims = |action_path: &str| {
        json!({"surface": null, "action_path": action_path, "nonce": "n-1",
               "allowed_action_paths": ["package_shims_repair"]})
    };
    let query = |action_path: &str, path: &str| {
        json!({"kind": "session_authorize", "method": "POST", "path": path,
               "claims": claims(action_path), "payload": null})
    };
    let scoped = payload(&query(
        "package_shims_status",
        "/v1/supply-chain/package-shims",
    ));
    assert_eq!(scoped["consume_nonce"], "n-1");
    let unscoped = payload(&query(
        "package_shims_test",
        "/v1/supply-chain/package-shims",
    ));
    assert_eq!(unscoped["consume_nonce"], Value::Null);
    assert_eq!(unscoped["allowed"], false);
    let listed = payload(&query(
        "package_shims_test",
        "/v1/supply-chain/package-shims/repair",
    ));
    assert_eq!(listed["consume_nonce"], "n-1");
}

#[test]
fn harness_version_writes_require_the_header_token() {
    for path in [
        "/v1/harness-versions/refresh",
        "/v1/harness-versions/acknowledge",
        "/v1/harness-versions/clear-acknowledgement",
    ] {
        assert!(
            crate::daemon_route_paths::requires_header_token(path),
            "{path}"
        );
        assert!(
            crate::daemon_route_paths::session_path("POST", path),
            "{path}"
        );
        assert_eq!(
            crate::daemon_route_paths::route_class(path),
            "none",
            "{path}"
        );
    }
}

#[test]
fn the_releases_screen_reads_are_session_paths() {
    // The dashboard tab carries a minted session token, not the daemon auth
    // token. Without these two reads on the session table the Releases screen
    // renders and then 401s on every request it makes.
    for path in ["/v1/releases/index", "/v1/releases/release"] {
        assert!(
            crate::daemon_route_paths::session_path("GET", path),
            "{path}"
        );
        // The archive is read-only: nothing on it is posted.
        assert!(
            !crate::daemon_route_paths::session_path("POST", path),
            "{path}"
        );
    }
    // A neighbouring release route is not opened by accident.
    assert!(!crate::daemon_route_paths::session_path(
        "GET",
        "/v1/releases/contributors"
    ));
}

#[test]
fn plugin_update_prompts_are_token_gated_session_paths() {
    use crate::daemon_route_paths::{requires_header_token, session_path};
    // The check downloads HOL's public indexes, so a page without the
    // dashboard session must not be able to start one.
    assert!(requires_header_token("/v1/plugins/updates"));
    assert!(requires_header_token("/v1/plugins/updates/dismiss"));
    assert!(session_path("GET", "/v1/plugins/updates"));
    assert!(!session_path("POST", "/v1/plugins/updates"));
    assert!(session_path("POST", "/v1/plugins/updates/dismiss"));
    assert!(!session_path("GET", "/v1/plugins/updates/dismiss"));
    // Reset stays a CLI action; the dashboard cannot clear every dismissal.
    assert!(!session_path("POST", "/v1/plugins/updates/reset"));
}

fn approval_session(request_id: Option<&str>, method: &str, path: &str) -> Value {
    let claims = json!({"surface": "approval-center", "request_id": request_id});
    payload(
        &json!({"kind": "session_authorize", "method": method, "path": path,
                    "claims": claims, "payload": null}),
    )
}

#[test]
fn a_link_bound_session_decides_only_its_own_request() {
    let own = "0123456789abcdef0123456789abcdef";
    let other = "fedcba9876543210fedcba9876543210";
    let bound =
        |method: &str, path: &str| approval_session(Some(own), method, path)["allowed"].clone();
    for action in ["approve", "block", "resume"] {
        assert_eq!(
            bound("POST", &format!("/v1/requests/{own}/{action}")),
            true,
            "{action}"
        );
        assert_eq!(
            bound("POST", &format!("/v1/requests/{other}/{action}")),
            false,
            "{action}"
        );
    }
    assert_eq!(
        bound("POST", &format!("/v1/mcp-policy/requests/{own}/decision")),
        true
    );
    assert_eq!(
        bound("POST", &format!("/v1/mcp-policy/requests/{other}/decision")),
        false
    );
    // The page still loads and marks what the user has seen.
    assert_eq!(bound("GET", "/v1/requests"), true);
    assert_eq!(bound("GET", &format!("/v1/requests/{own}")), true);
    assert_eq!(bound("POST", "/v1/read-state"), true);
    // Bulk exports are not part of the page.
    for path in ["/v1/evidence/export", "/v1/settings/export"] {
        assert_eq!(bound("GET", path), false, "{path}");
    }
    // Nor the saved effect decisions, grants and presence devices.
    for path in [
        "/v1/effects/reviews",
        "/v1/effects/sessions",
        "/v1/effects/policy",
        "/v1/effects/decisions",
        "/v1/effects/grants",
        "/v1/presence/devices",
    ] {
        assert_eq!(bound("GET", path), false, "{path}");
    }
    // Nothing else the approval center can change is open to it.
    for path in [
        "/v1/requests/bulk-allow-once",
        "/v1/settings/reset",
        "/v1/policy/clear",
        "/v1/update",
    ] {
        assert_eq!(bound("POST", path), false, "{path}");
    }
}

#[test]
fn an_unbound_approval_session_keeps_every_approval_center_route() {
    let other = "fedcba9876543210fedcba9876543210";
    for path in [
        format!("/v1/requests/{other}/approve"),
        "/v1/requests/bulk-allow-once".to_string(),
        "/v1/settings/reset".to_string(),
        "/v1/policy/clear".to_string(),
        "/v1/update".to_string(),
    ] {
        assert_eq!(
            approval_session(None, "POST", &path)["allowed"],
            true,
            "{path}"
        );
    }
    for path in ["/v1/evidence/export", "/v1/settings/export"] {
        assert_eq!(
            approval_session(None, "GET", path)["allowed"],
            true,
            "{path}"
        );
    }
}

#[test]
fn the_effect_screens_are_session_paths() {
    use crate::daemon_route_paths::session_path;
    for path in [
        "/v1/effects/reviews",
        "/v1/effects/sessions",
        "/v1/effects/policy",
        "/v1/effects/decisions",
        "/v1/effects/grants",
        "/v1/presence/devices",
    ] {
        assert!(session_path("GET", path), "{path}");
        assert!(!session_path("POST", path), "{path}");
    }
    for path in [
        "/v1/effects/reviews/decision",
        "/v1/effects/reviews/challenge",
        "/v1/effects/decisions/remove",
        "/v1/effects/grants/issue",
        "/v1/presence/devices/enroll",
    ] {
        assert!(session_path("POST", path), "{path}");
        assert!(!session_path("GET", path), "{path}");
    }
    assert!(!session_path("POST", "/v1/effects/reviews/decision/extra"));
}
