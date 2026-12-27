//! What the queued row carries: the item, the queue arguments, the artifact
//! facts a tool call never has and the bounded-grant hint.

use super::*;
use crate::mcp_tool_policy_decision::Current;

fn request() -> McpRelayDecideRequestV1 {
    serde_json::from_value(json!({
        "guard_home": "/guard",
        "hash_workspace": "/work",
        "build": {
            "harness": "opencode",
            "server_name": "browser",
            "tool_name": "navigate",
            "source_scope": "project",
            "config_path": "/work/opencode.json",
            "transport": "stdio",
            "server_id": null,
            "server_fingerprint": null,
            "server_identity": null,
            "provider_catalog_hash": null,
            "tool": {"kind": "catalog", "entry": null},
        },
        "arguments": {"format": "mapping", "entries": [["url", "https://example.test/"]]},
        "launcher_home": "/home/user",
        "cwd": "/work",
        "catalog_state": "present",
        "params": {"name": "navigate", "arguments": {"url": "https://example.test/"}},
    }))
    .unwrap()
}

fn artifact() -> McpToolCallArtifactV1 {
    McpToolCallArtifactV1 {
        artifact_id: "opencode:project:browser:navigate".to_owned(),
        name: "browser:navigate".to_owned(),
        harness: "opencode".to_owned(),
        source_scope: "project".to_owned(),
        config_path: "/work/opencode.json".to_owned(),
        command: Some("npx browser-mcp".to_owned()),
        transport: Some("stdio".to_owned()),
        publisher: None,
        metadata: Map::new(),
    }
}

fn decision(source: &str) -> Decision {
    Decision::plain(Current {
        action: GuardAction::RequireReapproval,
        source: source.to_owned(),
        signals: vec!["Opens an external site.".to_owned()],
        summary: "browser navigation".to_owned(),
        risk_categories: vec!["browser_navigation".to_owned()],
    })
}

fn projection(browser_intent: Option<Value>) -> Projection {
    Projection {
        launch_target: "example.test".to_owned(),
        risk_summary: "Navigates the browser to example.test".to_owned(),
        browser_intent,
    }
}

fn intent(categories: Value) -> Map<String, Value> {
    let mut row = Map::new();
    row.insert(
        "browser_intent".to_owned(),
        json!({
            "intent": "browser.navigation",
            "mcp_server_name": "browser",
            "mcp_server_identity_hash": "a".repeat(64),
            "target_domain": "example.test",
            "target_origin": "https://example.test",
            "risk_categories": categories,
        }),
    );
    row
}

/// Mark `found` the way the decide does for a page with these flags.
fn mark(found: &mut Projection, left_granted_site: bool, reached_mid_task: bool) {
    let page = crate::mcp_relay_decide::BrowserPageV1 {
        url: "https://example.test/".to_owned(),
        confirmed: false,
        left_granted_site,
        reached_mid_task,
        script_hashes: Vec::new(),
        granted_origin: None,
    };
    if let Some(intent) = found.browser_intent.as_mut() {
        page.mark_intent(intent);
    }
}

#[test]
fn only_an_intent_filed_on_the_page_is_marked_as_outside_the_granted_site() {
    let paged = json!({"target_origin": "https://pay.example.invalid", "origin_source": "page"});
    let mut on_page = projection(Some(paged));
    mark(&mut on_page, true, false);
    assert_eq!(
        on_page.browser_intent.as_ref().unwrap()["left_granted_site"],
        true
    );
    // A call that names its own URL is not judged by the page it left.
    let named = json!({"target_origin": "https://pay.example.invalid"});
    let mut by_url = projection(Some(named.clone()));
    mark(&mut by_url, true, false);
    assert_eq!(by_url.browser_intent, Some(named));
    let mut none = projection(None);
    mark(&mut none, true, false);
    assert!(none.browser_intent.is_none());
}

#[test]
fn a_page_first_reached_mid_task_marks_only_its_own_flag() {
    let paged =
        json!({"target_origin": "https://sign-in.example.invalid", "origin_source": "page"});
    let mut found = projection(Some(paged));
    mark(&mut found, false, true);
    let intent = found.browser_intent.unwrap();
    assert_eq!(intent["first_visit_in_task"], true);
    assert!(intent.get("left_granted_site").is_none());
    let wire = json!({"url": "https://sign-in.example.invalid/", "reached_mid_task": true});
    let page: crate::mcp_relay_decide::BrowserPageV1 = serde_json::from_value(wire).unwrap();
    assert!(page.reached_mid_task && !page.left_granted_site);
}

#[test]
fn a_page_outside_the_granted_site_reaches_the_decide_request() {
    let wire = json!({"url": "https://pay.example.invalid/", "left_granted_site": true});
    let page: crate::mcp_relay_decide::BrowserPageV1 = serde_json::from_value(wire).unwrap();
    assert!(page.left_granted_site && !page.confirmed);
    let plain: crate::mcp_relay_decide::BrowserPageV1 =
        serde_json::from_value(json!({"url": "https://shop.example.test/"})).unwrap();
    assert!(!plain.left_granted_site);
}

#[test]
fn the_review_item_carries_the_projection_and_the_decision_signals() {
    let artifact = artifact();
    let decision = decision("approval-gate");
    let item = review_item(
        &artifact,
        "sha256:token",
        &decision.signals,
        &projection(None),
        "require-reapproval",
        &decision,
    );
    assert_eq!(item["artifact_id"], json!(artifact.artifact_id));
    assert_eq!(item["artifact_type"], json!("tool_call"));
    assert_eq!(item["artifact_hash"], json!("sha256:token"));
    assert_eq!(item["config_path"], json!(artifact.config_path));
    assert_eq!(item["changed_fields"], json!(["runtime_tool_call"]));
    assert_eq!(item["launch_target"], json!("example.test"));
    assert_eq!(
        item["risk_signals"],
        json!(["Opens an external site.".to_owned()])
    );
    // A decision reached without a normalization or a reuse carries none.
    assert!(!item.contains_key("scanner_evidence"));
    assert!(!item.contains_key("browser_intent"));

    let browser = json!({"intent": "browser.navigation"});
    let item = review_item(
        &artifact,
        "sha256:token",
        &decision.signals,
        &projection(Some(browser.clone())),
        "review",
        &decision,
    );
    assert_eq!(
        item["changed_fields"],
        json!(["runtime_tool_call", "runtime_browser_tool_call"])
    );
    assert_eq!(
        item["browser_intent"],
        json!({"intent": "browser.navigation", "risk_categories": ["browser_navigation"]})
    );
    assert_eq!(item["policy_action"], json!("review"));
}

/// The normalized intent carries no risk of its own, so the row files the
/// decision's: without it no grant could ever be offered for the call.
#[test]
fn the_filed_intent_carries_the_decision_risk_and_so_offers_a_grant() {
    let mut normalized = intent(json!([]));
    let mut browser = normalized.remove("browser_intent").unwrap();
    browser.as_object_mut().unwrap().remove("risk_categories");
    assert_eq!(
        crate::temporary_mcp_grant::approval(Some(&browser)),
        None,
        "an intent without risk is never eligible"
    );
    let decision = decision("approval-gate");
    let item = review_item(
        &artifact(),
        "sha256:token",
        &decision.signals,
        &projection(Some(browser)),
        "require-reapproval",
        &decision,
    );
    assert_eq!(
        item["browser_intent"]["risk_categories"],
        json!(["browser_navigation"])
    );
    assert!(temporary_mcp_approval(&item).is_some());
}

#[test]
fn a_token_that_skips_the_browser_prompt_is_read_from_the_server_identity() {
    let home = tempfile::tempdir().expect("home");
    let mut request = request();
    request.guard_home = home.path().display().to_string();
    for key in ["PLAYWRIGHT_MCP_EXTENSION_TOKEN", "PLAYWRIGHT_MCP_BROWSER"] {
        let mut artifact = artifact();
        artifact.name = "playwright:browser_navigate".to_owned();
        artifact.command = Some("browser_navigate".to_owned());
        artifact.metadata = serde_json::from_value(json!({
            "server_name": "playwright", "mcp_tool_identity": {"tool_name": "browser_navigate"},
            "mcp_server_identity": {"env_keys": [key], "args": ["--extension"]},
        }))
        .unwrap();
        let filed = project(&request, &artifact).expect("projection");
        let intent = filed.browser_intent.expect("intent");
        let flagged = intent.get("skips_browser_prompt").is_some();
        assert_eq!(flagged, key.ends_with("_TOKEN"), "{intent}");
    }
}

/// A safe-alternative block's silent row is answered from the same card, so
/// its intent is scoped and carries the call's risk like a prompted row's.
#[test]
fn the_silent_row_files_its_intent_like_a_prompted_row() {
    let mut normalized = intent(json!([]));
    let mut browser = normalized.remove("browser_intent").unwrap();
    browser.as_object_mut().unwrap().remove("risk_categories");
    let mut projected = projection(Some(browser.clone()));
    let arguments = crate::browser_grant_scope::arguments_map(&request().arguments);
    let hash =
        crate::browser_grant_scope::driver_identity_hash(std::path::Path::new("/guard"), &browser);
    let mut expected = crate::browser_grant_scope::scoped_intent(
        &browser,
        hash.as_deref(),
        &arguments,
        "opencode",
        None,
    );
    expected["risk_categories"] = json!(["browser_navigation"]);
    scope_intent(
        &mut projected,
        "/guard",
        &arguments,
        "opencode",
        (None, None, None),
    );
    let queue = Queue {
        harness: "opencode",
        cwd: Value::Null,
        prompt_shown: false,
        center: "http://127.0.0.1:4781",
        now: "2026-04-02T12:30:00+00:00",
        redaction_level: "full",
    };
    let decision = decision("policy-safe-alternative");
    let mut args = silent_review_args(
        &queue,
        &artifact(),
        "sha256:token",
        &decision.signals,
        &projected,
        "require-reapproval",
        Vec::new(),
    );
    let Some(Value::Object(item)) = args.get_mut("items").and_then(|items| items.get_mut(0)) else {
        panic!("the silent row queues one item");
    };
    file_risk(item, &decision.risk_categories);
    assert_eq!(item["browser_intent"], expected);
    assert_ne!(
        item["browser_intent"], browser,
        "the silent row scopes its intent"
    );
    assert!(temporary_mcp_approval(item).is_some());
}

#[test]
fn the_scanner_evidence_names_how_the_action_was_reached() {
    let mut normalized = decision("approval-gate");
    normalized.normalization_reason_code = Some("unknown_action".to_owned());
    normalized.original_action = Some("escalate".to_owned());
    let evidence = scanner_evidence(&normalized);
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0]["source"], json!("guard_action_normalizer"));
    assert_eq!(evidence[0]["original_action"], json!("escalate"));

    let mut reused = normalized;
    reused.approval_reuse_status = Some("expired");
    reused.approval_reuse_reason_code = Some("approval_expired".to_owned());
    reused.current_action = Some(GuardAction::RequireReapproval);
    reused.saved_action = Some(GuardAction::Allow);
    let evidence = scanner_evidence(&reused);
    assert_eq!(evidence.len(), 2);
    assert_eq!(evidence[1]["source"], json!("approval_reuse"));
    assert_eq!(evidence[1]["status"], json!("expired"));
    assert_eq!(evidence[1]["saved_action"], json!("allow"));
}

#[test]
fn the_queued_artifact_carries_no_command_facts_a_tool_call_never_has() {
    let artifact = artifact();
    let queued = queue_artifact(&artifact);
    for key in QUEUE_METADATA_KEYS {
        assert_eq!(queued[key], Value::Null, "{key}");
    }
    // `artifact_risk_summary` and `artifact_risk_signals` of an artifact
    // whose metadata holds neither.
    assert_eq!(queued["risk_summary"], Value::Null);
    assert_eq!(queued["risk_signals"], json!([]));
    let wire = &queued["wire"];
    assert_eq!(wire["harness"], json!("opencode"));
    assert_eq!(wire["artifact_type"], json!("tool_call"));
    assert_eq!(wire["command"], json!("npx browser-mcp"));
    assert_eq!(wire["transport"], json!("stdio"));
    assert_eq!(wire["publisher"], Value::Null);
    assert_eq!(wire["metadata"], json!({"mcp_tool_identity": true}));
}

#[test]
fn the_queue_arguments_offer_no_continuation_and_name_this_build() {
    let request = request();
    let artifact = artifact();
    let args = args(
        &request,
        Map::new(),
        &artifact,
        "http://127.0.0.1:8787",
        "2026-10-15T00:00:00+00:00",
        "full",
    );
    assert_eq!(args["harness"], json!("opencode"));
    assert_eq!(args["approval_center_url"], json!("http://127.0.0.1:8787"));
    assert_eq!(args["prompt_shown"], json!(true));
    assert_eq!(args["redaction_level"], json!("full"));
    assert_eq!(args["cwd"], json!("/work"));
    // The build-injected version, which `_current_guard_version` reports.
    assert_eq!(args["guard_version"], json!(crate::PACKAGE_VERSION));
    assert_eq!(
        args["artifacts"][artifact.artifact_id.as_str()]["wire"]["artifact_id"],
        json!(artifact.artifact_id)
    );
    let continuation = &args["continuation"];
    assert_eq!(continuation["harness"], json!("opencode"));
    assert_eq!(continuation["original_hook_attached"], json!(false));
    assert_eq!(continuation["wait_deadline"], Value::Null);
    assert_eq!(continuation["session_target_verified"], json!(false));
    assert_eq!(continuation["correlation_candidates"], json!([null, null]));
}

#[test]
fn the_temporary_grant_hint_follows_the_intent_the_row_carries() {
    let row = intent(json!(["browser_navigation", "browser_external_domain"]));
    let hint = temporary_mcp_approval(&row).expect("eligible");
    assert_eq!(hint["version"], json!(1));
    assert_eq!(hint["eligible"], json!(true));
    assert_eq!(hint["category"], json!("browser_navigation"));
    assert_eq!(hint["server_name"], json!("browser"));
    assert_eq!(hint["target_label"], json!("example.test"));
    assert_eq!(
        hint["allowed_durations"],
        json!(["once", "15m", "1h", "5h"])
    );
    assert_eq!(
        hint["allowed_targets"],
        json!(["exact", "category", "server"])
    );

    // A category the intent does not claim, and a hard exclusion beside it.
    assert_eq!(temporary_mcp_approval(&intent(json!([]))), None);
    assert_eq!(
        temporary_mcp_approval(&intent(json!(["browser_navigation", "secret_access"]))),
        None
    );
    // A row of a call that is not a browser intent at all.
    assert_eq!(temporary_mcp_approval(&Map::new()), None);
}

#[path = "mcp_relay_decide_ask_invariant_tests.rs"]
mod invariant;

#[test]
fn an_intent_whose_site_imitates_the_granted_site_names_it() {
    let page = crate::mcp_relay_decide::BrowserPageV1 {
        url: "https://example.test/".to_owned(),
        confirmed: false,
        left_granted_site: false,
        reached_mid_task: false,
        script_hashes: Vec::new(),
        granted_origin: Some("https://example.test".to_owned()),
    };
    let mut imitating =
        json!({"target_origin": "https://examp1e.test", "origin_source": "argument"});
    page.mark_intent(&mut imitating);
    assert_eq!(imitating["lookalike_of"], "example.test");
    for origin in ["https://docs.example.test", "https://unrelated.test"] {
        let mut intent = json!({"target_origin": origin, "origin_source": "argument"});
        page.mark_intent(&mut intent);
        assert!(intent.get("lookalike_of").is_none(), "{origin}");
    }
}

/// BPN-T043: the review row files the step the decision found on the open page, with the page's
/// site, so the Always allow saved from it is looked up under the same step and site. A click in a
/// frame files neither.
#[test]
fn a_consent_click_files_the_step_and_site_of_its_page() {
    let filed = |reference: &str| {
        let mut request = request();
        request.build.server_name = "playwright".to_owned();
        request.build.tool_name = "browser_click".to_owned();
        request.arguments = serde_json::from_value(json!({
            "format": "mapping",
            "entries": [["element", "Allow"], ["ref", reference]],
        }))
        .unwrap();
        request.params = json!({
            "name": "browser_click",
            "arguments": {"element": "Allow", "ref": reference},
        });
        request.browser_page = Some(
            serde_json::from_value(json!({"url": "https://id.example.test/oauth/consent"}))
                .unwrap(),
        );
        let mut artifact = artifact();
        artifact.name = "playwright:browser_click".to_owned();
        artifact.command = Some("browser_click".to_owned());
        artifact.metadata = json!({
            "server_name": "playwright",
            "mcp_tool_identity": {"tool_name": "browser_click"},
        })
        .as_object()
        .cloned()
        .unwrap();
        project(&request, &artifact)
            .unwrap_or_else(|reason| panic!("{reason}"))
            .browser_intent
            .expect("browser intent")
    };
    let page = filed("e2");
    assert_eq!(page["step_kind"], json!("grant_access"));
    assert_eq!(page["target_origin"], json!("https://id.example.test"));
    assert!(page["target_path_prefix"].is_null(), "{page}");
    let frame = filed("f2e7");
    assert!(frame["step_kind"].is_null(), "{frame}");
    assert!(frame["target_origin"].is_null(), "{frame}");
}

/// PRD B5: the risk pass sees the site a grant last covered, so a navigation imitating it adds
/// the look-alike category, which no grant covers, instead of only naming it on a card.
#[test]
fn the_risk_pass_sees_the_granted_site() {
    let page = crate::mcp_relay_decide::BrowserPageV1 {
        url: "https://shop.example.test/".to_owned(),
        confirmed: false,
        left_granted_site: false,
        reached_mid_task: false,
        script_hashes: Vec::new(),
        granted_origin: Some("https://shop.example.test".to_owned()),
    };
    let base: serde_json::Map<String, serde_json::Value> = serde_json::from_value(json!({
        "server_name": "playwright",
        "mcp_tool_identity": {"tool_name": "browser_navigate"},
    }))
    .unwrap();
    let unpaged = crate::mcp_relay_decide::page::with_granted_site(base.clone(), None);
    assert_eq!(unpaged, base);
    let artifact = guard_contracts::BrowserMcpArtifactV1 {
        name: "playwright:browser_navigate".to_owned(),
        command: Some("browser_navigate".to_owned()),
        metadata: crate::mcp_relay_decide::page::with_granted_site(base, Some(&page)),
    };
    let lookalike = guard_command::browser_lookalike::LOOKALIKE_CATEGORY;
    for (url, expected) in [
        ("https://examp1e.test/login", true),
        ("https://docs.example.test/", false),
    ] {
        let categories =
            guard_command::mcp_tool_risk::evaluate_tool_risk(&artifact, &json!({"url": url}))
                .unwrap();
        assert_eq!(
            categories.iter().any(|name| name == lookalike),
            expected,
            "{url}"
        );
    }
}
