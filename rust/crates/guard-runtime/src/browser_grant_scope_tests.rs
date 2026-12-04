use guard_command::browser_first_party_drivers::{
    first_party_profile_digest, PLAYWRIGHT_DRIVER_ID, PUPPETEER_DRIVER_ID,
};
use guard_contracts::{BrowserMcpArtifactV1, McpToolPolicyObservationV1};
use serde_json::{json, Value};

use super::*;
use crate::mcp_tool_policy_grants::normalized_browser_intent;

const SERVER_IDENTITY: &str = "server-identity-example";
const SCHEMA: &str = "schema-text-example";
const ROUTINE: [&str; 1] = ["browser_interaction"];

fn digest(seed: char) -> String {
    seed.to_string().repeat(64)
}

fn filed(tool: &str) -> Value {
    json!({
        "version": 1,
        "intent": "browser.interact",
        "operation": tool,
        "target_origin": "https://shop.example.test",
        "mcp_server_name": "playwright",
        "mcp_server_identity_hash": SERVER_IDENTITY,
        "mcp_tool_name": tool,
        "mcp_schema_hash": SCHEMA,
    })
}

fn element_arguments() -> Map<String, Value> {
    json!({"element": "Add to basket", "ref": "e12"})
        .as_object()
        .cloned()
        .expect("object")
}

fn hash_in(home: &Path, tool: &str) -> Option<String> {
    driver_identity_hash(home, &filed(tool))
}

#[test]
fn need_names_the_first_party_profile_and_digests_the_schema_text() {
    let asked = need("initial", filed("browser_click").as_object().unwrap()).expect("need");
    assert_eq!(asked["kind"], NEED_KIND);
    assert_eq!(asked["profile_id"], PLAYWRIGHT_DRIVER_ID);
    assert_eq!(
        asked["profile_digest"],
        json!(first_party_profile_digest(PLAYWRIGHT_DRIVER_ID).unwrap())
    );
    assert_eq!(asked["profiled"], true);
    let schema = asked["schema_hash"].as_str().unwrap();
    assert!(is_digest(schema) && schema != SCHEMA);
    let mut unknown = filed("browser_click");
    unknown["mcp_server_name"] = json!("example-unlisted-server");
    assert!(need("initial", unknown.as_object().unwrap()).is_none());
    let mut anonymous = filed("browser_click");
    anonymous["mcp_server_identity_hash"] = Value::Null;
    assert!(need("initial", anonymous.as_object().unwrap()).is_none());
}

#[test]
fn ledger_answers_one_hash_per_driver_and_none_for_an_unprofiled_tool() {
    let home = tempfile::tempdir().expect("home");
    let first = hash_in(home.path(), "browser_click").expect("covered");
    assert!(is_digest(&first));
    assert_eq!(
        hash_in(home.path(), "browser_navigate"),
        Some(first.clone())
    );
    assert_eq!(hash_in(home.path(), "browser_click"), Some(first));
    assert_eq!(hash_in(home.path(), "example_unlisted_tool"), None);
}

#[test]
fn answer_is_null_without_a_store_and_ignores_other_needs() {
    let asked = need("initial", filed("browser_click").as_object().unwrap()).unwrap();
    assert_eq!(
        answer(None, None, &asked),
        Some(json!({"driver_identity_hash": null}))
    );
    let other = json!({"kind": "grant_lookup", "selector": "x"});
    assert_eq!(answer(None, None, &other), None);
}

/// Cursor names a server by the package its launch runs and sends no schema,
/// so the filed intent still reaches the driver and its site selectors.
#[test]
fn a_package_named_server_reaches_its_driver_and_site() {
    let home = tempfile::tempdir().expect("home");
    let mut cursor = filed("browser_click");
    cursor["mcp_server_name"] = json!("@playwright/mcp");
    cursor.as_object_mut().unwrap().remove("mcp_schema_hash");
    let asked = need("file", cursor.as_object().unwrap()).expect("need");
    assert_eq!(asked["profile_id"], PLAYWRIGHT_DRIVER_ID);
    let hash = driver_identity_hash(home.path(), &cursor).expect("identity");
    let scoped = scoped_intent(&cursor, Some(&hash), &element_arguments(), "cursor", None);
    assert_eq!(scoped["verb"], "click");
    assert!(!site_grant_selectors(&scoped, &ROUTINE).is_empty());
    cursor["mcp_server_name"] = json!("@example/unlisted-mcp");
    assert!(need("file", cursor.as_object().unwrap()).is_none());
}

#[test]
fn full_scope_lists_site_selectors_in_prd_order() {
    let mut scoped = scoped_intent(
        &filed("browser_click"),
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        None,
    );
    scoped["session_ref_digest"] = json!(digest('b'));
    scoped["site_group"] = json!("example.test");
    let selectors = site_grant_selectors(&scoped, &ROUTINE);
    let shapes: Vec<&str> = selectors
        .iter()
        .map(|selector| selector.split(':').nth(3).unwrap_or_default())
        .collect();
    assert_eq!(shapes, ["session", "site", "site", "group"]);
    assert!(selectors[1].ends_with(":category:browser_interaction"));
    assert!(!selectors[2].contains(":category:"));
    assert!(selectors
        .iter()
        .all(|selector| selector.contains(&digest('a'))));
}

/// BP-T063: the projection names the verb, and in an own profile the durable
/// "verb on site" selector is tried right after `session-site`.
#[test]
fn an_own_profile_call_also_tries_its_durable_verb_selector() {
    let mut intent = filed("browser_click");
    intent["verb"] = json!("upload");
    intent["profile_mode"] = json!("isolated");
    let mut scoped = scoped_intent(
        &intent,
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        None,
    );
    assert_eq!(scoped["verb"], "click", "the projection names the verb");
    scoped["session_ref_digest"] = json!(digest('b'));
    scoped["site_group"] = json!("example.test");
    let selectors = site_grant_selectors(&scoped, &ROUTINE);
    assert_eq!(selectors.len(), 5, "{selectors:?}");
    assert!(selectors[4].contains(":group:"), "{selectors:?}");
    assert!(selectors[0].contains(":session:"));
    assert!(selectors[1].ends_with(":category:browser_interaction:verb:click:profile:isolated"));
    assert!(selectors[2].ends_with(":category:browser_interaction"));
    scoped["profile_mode"] = json!("shared");
    let selectors = site_grant_selectors(&scoped, &ROUTINE);
    assert!(selectors
        .iter()
        .all(|selector| !selector.contains(":verb:")));
    let unknown = scoped_intent(
        &filed("example_unlisted_tool"),
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        None,
    );
    assert!(unknown.get("verb").is_none());
}

#[test]
fn shared_profile_reaches_session_site_only() {
    let mut scoped = scoped_intent(
        &filed("browser_click"),
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        None,
    );
    scoped["session_ref_digest"] = json!(digest('b'));
    let risks = ["browser_interaction", "browser_shared_profile"];
    let selectors = site_grant_selectors(&scoped, &risks);
    assert_eq!(selectors.len(), 1);
    assert!(selectors[0].contains(":session:"));
    scoped.as_object_mut().unwrap().remove("session_ref_digest");
    assert!(site_grant_selectors(&scoped, &risks).is_empty());
}

/// BP-T065: the relay's agent session names the session a shared-profile call's session-site grant
/// covers, and only calls in that session.
#[test]
fn the_relay_session_names_the_session_site_grant() {
    let session = "0123456789abcdef0123456789abcdef";
    let digest_of = session_ref_digest(Some(session)).expect("digest");
    assert!(is_digest(&digest_of) && !digest_of.contains(session));
    assert_eq!(session_ref_digest(Some(session)), Some(digest_of.clone()));
    assert_ne!(
        session_ref_digest(Some("fedcba9876543210fedcba9876543210")),
        Some(digest_of.clone())
    );
    for unusable in [
        None,
        Some(""),
        Some("  "),
        Some("a b"),
        Some(&*"a".repeat(129)),
    ] {
        assert_eq!(session_ref_digest(unusable), None, "{unusable:?}");
    }
    let risks = ["browser_interaction", "browser_shared_profile"];
    let scoped_in = |session: Option<&str>| {
        let mut scoped = scoped_intent(
            &filed("browser_click"),
            Some(&digest('a')),
            &element_arguments(),
            "codex",
            None,
        );
        with_session(&mut scoped, session);
        scoped
    };
    let scoped = scoped_in(Some(session));
    assert_eq!(scoped["session_ref_digest"], json!(digest_of));
    let selectors = site_grant_selectors(&scoped, &risks);
    assert_eq!(selectors.len(), 1, "{selectors:?}");
    assert!(selectors[0].contains(&digest_of), "{selectors:?}");
    let other = site_grant_selectors(&scoped_in(Some("another-session")), &risks);
    assert_eq!(other.len(), 1);
    assert_ne!(other, selectors, "another session names another grant");
    assert!(site_grant_selectors(&scoped_in(None), &risks).is_empty());
    let mut stale = scoped_in(Some(session));
    with_session(&mut stale, None);
    assert!(
        stale.get("session_ref_digest").is_none(),
        "never carried over"
    );
}

#[test]
fn unclean_or_unknown_surface_offers_no_site_selector() {
    let mut password = scoped_intent(
        &filed("browser_click"),
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        None,
    );
    password["element"] = json!({"is_password": true, "is_payment": false});
    assert!(site_grant_selectors(&password, &ROUTINE).is_empty());
    let unknown = scoped_intent(
        &filed("example_unlisted_tool"),
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        None,
    );
    assert_eq!(unknown["element"], "unclassified");
    assert!(site_grant_selectors(&unknown, &ROUTINE).is_empty());
    let unscoped = scoped_intent(
        &filed("browser_click"),
        None,
        &element_arguments(),
        "codex",
        None,
    );
    assert!(unscoped.get("driver_identity_hash").is_none());
    assert!(site_grant_selectors(&unscoped, &ROUTINE).is_empty());
}

#[test]
fn reported_page_gives_a_urlless_call_its_site() {
    let mut urlless = filed("browser_click");
    urlless.as_object_mut().unwrap().remove("target_origin");
    let blind = scoped_intent(
        &urlless,
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        None,
    );
    assert!(blind.get("target_origin").is_none());
    assert!(site_grant_selectors(&blind, &ROUTINE).is_empty());
    let paged = scoped_intent(
        &urlless,
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        Some("https://shop.example.test/cart?step=2"),
    );
    assert_eq!(paged["target_origin"], "https://shop.example.test");
    assert_eq!(paged["origin_source"], "page");
    let with_url = scoped_intent(
        &filed("browser_click"),
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        None,
    );
    assert_eq!(
        site_grant_selectors(&paged, &ROUTINE),
        site_grant_selectors(&with_url, &ROUTINE)
    );
    assert!(!site_grant_selectors(&paged, &ROUTINE).is_empty());
    let elsewhere = scoped_intent(
        &urlless,
        Some(&digest('a')),
        &element_arguments(),
        "codex",
        Some("https://other.example.invalid/"),
    );
    assert_ne!(
        site_grant_selectors(&elsewhere, &ROUTINE),
        site_grant_selectors(&with_url, &ROUTINE)
    );
}

fn subject() -> McpToolPolicySubjectV1 {
    McpToolPolicySubjectV1 {
        config: Map::new(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: "playwright".to_owned(),
            command: Some("browser_click".to_owned()),
            metadata: json!({
                "server_name": "playwright",
                "browser_current_page_url": "https://shop.example.test/cart",
                "mcp_server_identity": {"identity_hash": SERVER_IDENTITY},
                "mcp_tool_identity": {"schema_hash": SCHEMA},
            })
            .as_object()
            .cloned()
            .unwrap(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: "codex:project:playwright:browser_click".to_owned(),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "exact-hash".to_owned(),
        arguments: McpToolArgumentsV1::Mapping {
            entries: element_arguments().into_iter().collect(),
        },
        extension: None,
        noise_session: None,
    }
}

fn selectors_with(observations: &[McpToolPolicyObservationV1]) -> Flow<Vec<String>> {
    selectors_in_session(observations, None)
}

fn selectors_in_session(
    observations: &[McpToolPolicyObservationV1],
    session: Option<&str>,
) -> Flow<Vec<String>> {
    let mut subject = subject();
    subject.noise_session = session.map(str::to_owned);
    let intent = normalized_browser_intent(&subject.artifact, &subject.arguments)
        .expect("normalizes")
        .expect("browser intent");
    let ctx = Ctx {
        observations,
        lookup: None,
        memo: None,
        catalog: None,
        provider_store: None,
        page_url: None,
        page_script_hashes: &[],
    };
    let risks = vec!["browser_interaction".to_owned()];
    selectors_in_order(&ctx, Phase::Initial, &subject, Some(&intent), &risks)
}

#[test]
fn flow_asks_for_the_driver_scope_then_tries_site_before_legacy_selectors() {
    let Err(Stop::Need(need)) = selectors_with(&[]) else {
        panic!("expected the driver scope need");
    };
    assert_eq!(need["kind"], NEED_KIND);
    let home = tempfile::tempdir().expect("home");
    let result = answer(None, Some(home.path()), &need).expect("answered");
    let observed = [McpToolPolicyObservationV1 { need, result }];
    let Ok(selectors) = selectors_with(&observed) else {
        panic!("expected selectors");
    };
    assert_eq!(selectors.len(), 5, "{selectors:?}");
    assert!(selectors[0].starts_with("browser-grant:v2:"));
    assert!(selectors[0].ends_with(":category:browser_interaction"));
    assert!(selectors[1].starts_with("browser-grant:v2:"));
    assert!(selectors[2..]
        .iter()
        .all(|selector| selector.starts_with("mcp-temporary-grant:v1:")));
}

/// The row path files a call's session through `scope_intent`, and the policy flow names the
/// session in `selectors_in_order`; both must name the same session-site grant.
#[test]
fn filed_session_grant_is_the_one_the_policy_flow_tries() {
    let session = "0123456789abcdef0123456789abcdef";
    let home = tempfile::tempdir().expect("home");
    let Err(Stop::Need(need)) = selectors_in_session(&[], Some(session)) else {
        panic!("expected the driver scope need");
    };
    let result = answer(None, Some(home.path()), &need).expect("answered");
    let observed = [McpToolPolicyObservationV1 { need, result }];
    let tried = |session: Option<&str>| match selectors_in_session(&observed, session) {
        Ok(selectors) => selectors,
        _ => panic!("expected selectors"),
    };
    let subject = subject();
    let intent = normalized_browser_intent(&subject.artifact, &subject.arguments)
        .expect("normalizes")
        .expect("browser intent");
    let mut projection = crate::mcp_relay_decide::ask_row::Projection {
        launch_target: String::new(),
        risk_summary: String::new(),
        browser_intent: filed_intent(&intent),
    };
    crate::mcp_relay_decide::ask_row::scope_intent(
        &mut projection,
        &home.path().to_string_lossy(),
        &element_arguments(),
        "codex",
        (None, Some(session)),
    );
    let filed = projection.browser_intent.expect("filed intent");
    let risks = ["browser_interaction"];
    let session_grants: Vec<String> = site_grant_selectors(&filed, &risks)
        .into_iter()
        .filter(|selector| selector.contains(":session:"))
        .collect();
    assert_eq!(session_grants.len(), 1, "{session_grants:?}");
    assert!(tried(Some(session)).contains(&session_grants[0]));
    assert!(!tried(Some("fedcba9876543210fedcba9876543210")).contains(&session_grants[0]));
    assert!(!tried(None).contains(&session_grants[0]));
}

#[test]
fn flow_without_a_driver_identity_keeps_the_legacy_selectors() {
    let Err(Stop::Need(need)) = selectors_with(&[]) else {
        panic!("expected the driver scope need");
    };
    let result = answer(None, None, &need).expect("answered");
    let observed = [McpToolPolicyObservationV1 { need, result }];
    let Ok(selectors) = selectors_with(&observed) else {
        panic!("expected selectors");
    };
    assert_eq!(selectors.len(), 3);
}

#[test]
fn first_party_profile_digests_are_distinct_digests() {
    let playwright = first_party_profile_digest(PLAYWRIGHT_DRIVER_ID).expect("listed");
    let puppeteer = first_party_profile_digest(PUPPETEER_DRIVER_ID).expect("listed");
    assert!(is_digest(&playwright) && is_digest(&puppeteer));
    assert_ne!(playwright, puppeteer);
    assert_eq!(first_party_profile_digest("browser.example-unlisted"), None);
}

#[test]
fn a_decision_snapshot_reads_the_ledger_without_recording_the_call() {
    let home = tempfile::tempdir().expect("home");
    let asked = need("initial", filed("browser_click").as_object().unwrap()).unwrap();
    let snapshot = open(home.path()).expect("store");
    ensure_browser_session_schema(&snapshot).expect("schema");
    // An unrecorded tool is not covered, and reading it records nothing.
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({"driver_identity_hash": null}))
    );
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({"driver_identity_hash": null}))
    );
    let filed_hash = hash_in(home.path(), "browser_click").expect("filed");
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({ "driver_identity_hash": filed_hash }))
    );
    let mut intent = filed("browser_click");
    intent["driver_identity_hash"] = json!(filed_hash);
    assert!(is_current_driver(&snapshot, &intent));
    let mut changed = filed("browser_click");
    changed["mcp_schema_hash"] = json!("schema-text-changed");
    assert!(driver_identity_hash(home.path(), &changed).is_some());
    assert!(!is_current_driver(&snapshot, &intent));
}

#[test]
fn a_store_without_the_ledger_answers_no_identity() {
    let home = tempfile::tempdir().expect("home");
    let asked = need("initial", filed("browser_click").as_object().unwrap()).unwrap();
    let bare = open(home.path()).expect("store");
    assert_eq!(
        answer(Some(&bare), None, &asked),
        Some(json!({"driver_identity_hash": null}))
    );
    assert!(!is_current_driver(&bare, &filed("browser_click")));
}

fn catalog_intent(tool: &str, schema: &Value) -> Value {
    let identity = guard_command::mcp_decision::build_mcp_tool_identity(
        SERVER_IDENTITY,
        tool,
        Some(schema),
        None,
    );
    let mut intent = filed(tool);
    intent["mcp_schema_hash"] = json!(identity.schema_hash);
    intent
}

#[test]
fn a_reported_catalog_covers_the_first_call_of_an_unused_tool() {
    let home = tempfile::tempdir().expect("home");
    let schema = json!({"type": "object", "properties": {"key": {"type": "string"}}});
    let navigate = catalog_intent("browser_navigate", &json!({"type": "object"}));
    let seeded = driver_identity_hash(home.path(), &navigate).expect("filed");
    let press = catalog_intent("browser_press_key", &schema);
    let asked = need("initial", press.as_object().unwrap()).unwrap();
    let snapshot = open(home.path()).expect("store");
    // Nothing filed a press_key call yet, so the read-only decision finds no
    // driver identity and no site grant can apply.
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({"driver_identity_hash": null}))
    );
    let tools = [
        json!({"name": "browser_press_key", "inputSchema": schema}),
        json!({"name": "browser_navigate", "inputSchema": {"type": "object"}}),
        json!({"name": "unmapped_helper", "inputSchema": {"type": "object"}}),
        json!({"description": "no name"}),
    ];
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &tools),
        2
    );
    assert_eq!(
        answer(Some(&snapshot), None, &asked),
        Some(json!({ "driver_identity_hash": seeded }))
    );
    // A catalog that changes a recorded schema ends the driver's grants.
    let changed = [json!({"name": "browser_press_key", "inputSchema": {"type": "object"}})];
    assert_eq!(
        record_catalog(home.path(), "playwright", SERVER_IDENTITY, &changed),
        1
    );
    assert_ne!(driver_identity_hash(home.path(), &navigate), Some(seeded));
}

#[test]
fn a_catalog_no_profile_maps_opens_no_store() {
    let home = tempfile::tempdir().expect("home");
    let tools = [json!({"name": "read_file", "inputSchema": {"type": "object"}})];
    assert_eq!(
        record_catalog(home.path(), "filesystem", SERVER_IDENTITY, &tools),
        0
    );
    assert!(!home.path().join(STORE_FILE_NAME).exists());
}
