use guard_contracts::{BrowserAutomationIntentV1, McpToolPolicyObservationV1};
use serde_json::{json, Map, Value};

use super::*;
use crate::mcp_tool_policy_flow::{Ctx, Phase, Stop};
use crate::mcp_tool_policy_site_deny::site_denied;

const NOW: &str = "2026-07-21T12:00:00+00:00";

fn filed(origin: &str) -> Value {
    json!({"intent": "browser.navigation", "target_origin": origin})
}

fn pick(target: &str, duration: &str) -> Map<String, Value> {
    json!({"target": target, "duration": duration, "now": NOW})
        .as_object()
        .cloned()
        .expect("pick")
}

fn intent(origin: Option<&str>) -> BrowserAutomationIntentV1 {
    serde_json::from_value(json!({
        "version": 1,
        "intent": "browser.navigation",
        "operation": "navigate",
        "target_url": null,
        "target_origin": origin,
        "target_domain": null,
        "target_path_prefix": null,
        "method": "navigate",
        "profile_mode": "isolated",
        "mcp_server_name": "playwright",
        "mcp_server_identity_hash": null,
        "mcp_tool_name": "browser_navigate",
        "mcp_tool_identity_hash": null,
        "mcp_schema_hash": null,
        "sensitive_surface_flags": [],
        "volatile_fields_dropped": [],
    }))
    .expect("intent")
}

fn lookup_need(selector: &str) -> Value {
    json!({"kind": "grant_lookup", "phase": "initial", "harness": "codex", "selector": selector})
}

fn observed(selector: &str, row: Value) -> McpToolPolicyObservationV1 {
    McpToolPolicyObservationV1 {
        need: lookup_need(selector),
        result: json!({ "decision": row }),
    }
}

fn denied(observations: &[McpToolPolicyObservationV1], origin: Option<&str>) -> Result<bool, Stop> {
    let ctx = Ctx {
        observations,
        lookup: None,
        memo: None,
        catalog: None,
        provider_store: None,
        page_url: None,
        page_script_hashes: &[],
    };
    site_denied(&ctx, Phase::Initial, "codex", Some(&intent(origin)))
}

fn block_row() -> Value {
    json!({"action": "block", "source": "approval-gate"})
}

#[test]
fn an_origin_names_its_site_and_registrable_group() {
    let scope = deny_scope(Some(" HTTPS://Shop.Example-Org.co.uk ")).expect("scope");
    assert_eq!(scope.origin, "https://shop.example-org.co.uk");
    assert_eq!(scope.group, "example-org.co.uk");
    let local = deny_scope(Some("http://[::1]:8080")).expect("loopback");
    assert_eq!(local.group, "[::1]");
}

#[test]
fn a_call_without_a_web_origin_offers_and_matches_no_deny() {
    for origin in [
        None,
        Some(""),
        Some("about:blank"),
        Some("file:///tmp/x"),
        Some("https://"),
    ] {
        assert!(deny_scope(origin).is_none(), "{origin:?}");
        assert!(deny_selectors(origin).is_empty(), "{origin:?}");
    }
    assert!(offer(Some(&json!({"intent": "browser.inspect"}))).is_none());
    assert!(offer(None).is_none());
}

#[test]
fn the_offer_names_the_group_only_when_it_is_wider_than_the_host() {
    let wide = offer(Some(&filed("https://docs.example.test"))).expect("offer");
    assert_eq!(
        wide["allowed_targets"],
        json!(["deny-site", "deny-site-group"])
    );
    assert_eq!(wide["allowed_durations"], json!(["session", "always"]));
    assert_eq!(wide["site"], json!("https://docs.example.test"));
    let apex = offer(Some(&filed("http://localhost:3000"))).expect("offer");
    assert_eq!(apex["allowed_targets"], json!(["deny-site"]));
}

#[test]
fn a_pick_is_filed_under_the_selector_the_live_lookup_reads() {
    let origin = "https://docs.example.test";
    let live = deny_selectors(Some(origin));
    let site = select(Some(&filed(origin)), &pick("deny-site", "always"))
        .expect("request")
        .expect("pick");
    assert_eq!(site["artifact_id"], json!(live[0]));
    assert_eq!(site["expires_at"], Value::Null);
    let group = select(Some(&filed(origin)), &pick("deny-site-group", "session"))
        .expect("request")
        .expect("pick");
    assert_eq!(group["artifact_id"], json!(live[1]));
    assert_eq!(group["expires_at"], json!("2026-07-21T17:00:00+00:00"));
    let sibling = deny_selectors(Some("https://shop.example.test"));
    assert_ne!(sibling[0], live[0], "another origin is another site");
    assert_eq!(
        sibling[1], live[1],
        "the same registrable domain is the same group"
    );
}

#[test]
fn a_pick_the_card_does_not_offer_is_refused() {
    let origin = filed("https://docs.example.test");
    let refused = |target, duration| {
        select(Some(&origin), &pick(target, duration))
            .expect("request")
            .expect_err("refused")
    };
    assert_eq!(refused("deny-server", "always"), "invalid_mcp_grant_target");
    assert_eq!(refused("site", "always"), "invalid_mcp_grant_target");
    assert_eq!(refused("deny-site", "1h"), "invalid_mcp_grant_duration");
    let apex = filed("http://localhost:3000");
    assert_eq!(
        select(Some(&apex), &pick("deny-site-group", "always")).expect("request"),
        Err("invalid_mcp_grant_target")
    );
    assert_eq!(
        select(None, &pick("deny-site", "always")).expect("request"),
        Err("browser_site_deny_unavailable")
    );
    let mut undated = pick("deny-site", "always");
    undated.remove("now");
    assert!(select(Some(&origin), &undated).is_err());
}

#[test]
fn a_saved_deny_on_the_site_or_its_group_blocks_the_call() {
    let origin = "https://docs.example.test";
    let [site, group] = <[String; 2]>::try_from(deny_selectors(Some(origin))).expect("two");
    let on_site = [observed(&site, block_row())];
    assert!(matches!(denied(&on_site, Some(origin)), Ok(true)));
    let on_group = [observed(&site, Value::Null), observed(&group, block_row())];
    assert!(matches!(
        denied(&on_group, Some("https://docs.example.test")),
        Ok(true)
    ));
    let neither = [observed(&site, Value::Null), observed(&group, Value::Null)];
    assert!(matches!(denied(&neither, Some(origin)), Ok(false)));
}

#[test]
fn only_a_block_the_approval_gate_filed_is_a_deny() {
    let origin = "https://docs.example.test";
    let [site, group] = <[String; 2]>::try_from(deny_selectors(Some(origin))).expect("two");
    for row in [
        json!({"action": "allow", "source": "approval-gate"}),
        json!({"action": "block", "source": "policy-bundle"}),
    ] {
        let observations = [observed(&site, row.clone()), observed(&group, Value::Null)];
        assert!(
            matches!(denied(&observations, Some(origin)), Ok(false)),
            "{row}"
        );
    }
}

#[test]
fn the_deny_lookup_asks_for_the_site_first_and_skips_calls_without_an_origin() {
    let origin = "https://docs.example.test";
    match denied(&[], Some(origin)) {
        Err(Stop::Need(need)) => assert_eq!(need, lookup_need(&deny_selectors(Some(origin))[0])),
        _ => panic!("the first lookup is the site"),
    }
    assert!(
        matches!(denied(&[], None), Ok(false)),
        "no origin asks nothing"
    );
    let ctx = Ctx {
        observations: &[],
        lookup: None,
        memo: None,
        catalog: None,
        provider_store: None,
        page_url: None,
        page_script_hashes: &[],
    };
    assert!(
        matches!(site_denied(&ctx, Phase::Initial, "codex", None), Ok(false)),
        "not a browser call"
    );
}

#[test]
fn a_malformed_lookup_answer_fails_closed() {
    let origin = "https://docs.example.test";
    let site = deny_selectors(Some(origin))[0].clone();
    for result in [
        json!({"decision": "block"}),
        json!({"decision": {"action": "block"}}),
        json!({"decision": {"action": "block", "source": 7}}),
        json!({"decision": {"source": "approval-gate"}}),
    ] {
        let observations = [McpToolPolicyObservationV1 {
            need: lookup_need(&site),
            result: result.clone(),
        }];
        assert!(
            matches!(denied(&observations, Some(origin)), Err(Stop::Fail(_))),
            "{result}"
        );
    }
}

#[test]
fn every_spelling_of_one_origin_names_one_site() {
    let filed = deny_selectors(Some("https://docs.example.test"));
    for spelling in [
        "https://docs.example.test:443",
        "https://docs.example.test:0443",
        "https://docs.example.test.",
        "https://user@docs.example.test",
        "https://user:secret@docs.example.test.:443",
        "HTTPS://Docs.Example.Test",
        "https://docs%2Eexample.test",
        "https://%64ocs.example.test",
        // A browser ends the host at a backslash and loads docs.example.test.
        "https://docs.example.test\\@other.test",
        "https://docs.example.test\\path",
        // Full-width letters and an ideographic full stop map to ASCII.
        "https://\u{ff44}\u{ff4f}\u{ff43}\u{ff53}.example.test",
        "https://docs\u{3002}example.test",
    ] {
        assert_eq!(deny_selectors(Some(spelling)), filed, "{spelling}");
    }
    let picked = select(
        Some(&json!({"target_origin": "https://u@docs.example.test:443"})),
        &pick("deny-site", "always"),
    )
    .expect("request")
    .expect("pick");
    assert_eq!(picked["artifact_id"], json!(filed[0]));
    assert_eq!(
        deny_scope(Some("http://docs.example.test:80")),
        deny_scope(Some("http://docs.example.test"))
    );
    assert_ne!(
        deny_selectors(Some("https://docs.example.test:8443"))[0],
        filed[0],
        "another port is another origin"
    );
    assert_eq!(
        deny_scope(Some("http://[::1]:80"))
            .expect("loopback")
            .origin,
        "http://[::1]"
    );
    assert_eq!(
        deny_scope(Some("http://2130706433"))
            .expect("numeric ipv4")
            .origin,
        "http://127.0.0.1",
        "a numeric IPv4 spelling names the dotted origin"
    );
}

#[test]
fn padding_a_browser_drops_does_not_hide_the_origin() {
    let filed = deny_selectors(Some("https://docs.example.test"));
    let padding = "a".repeat(600);
    for spelling in [
        format!("https://{padding}@docs.example.test"),
        format!("https://docs.example.test{}", ".".repeat(600)),
    ] {
        assert_eq!(deny_selectors(Some(&spelling)), filed, "{spelling}");
    }
}

#[test]
fn a_saved_deny_blocks_a_backslash_spelling_a_browser_loads_from_its_origin() {
    let site = deny_selectors(Some("https://docs.example.test"))[0].clone();
    let observations = [observed(&site, block_row())];
    assert!(matches!(
        denied(
            &observations,
            Some("https://docs.example.test\\@other.test")
        ),
        Ok(true)
    ));
}

#[test]
fn a_saved_deny_blocks_another_spelling_of_its_origin() {
    let site = deny_selectors(Some("https://docs.example.test"))[0].clone();
    let observations = [observed(&site, block_row())];
    assert!(matches!(
        denied(&observations, Some("https://x@docs.example.test.:443")),
        Ok(true)
    ));
}

#[test]
fn a_saved_deny_blocks_a_target_url_a_browser_loads_without_slashes() {
    let site = deny_selectors(Some("https://docs.example.test"))[0].clone();
    let observations = [observed(&site, block_row())];
    let ctx = Ctx {
        observations: &observations,
        lookup: None,
        memo: None,
        catalog: None,
        provider_store: None,
        page_url: None,
        page_script_hashes: &[],
    };
    // The intent's own split finds no origin in these; a browser loads each
    // one from https://docs.example.test.
    for url in [
        "https:docs.example.test/",
        "https:/docs.example.test",
        "https:\\docs.example.test",
        "https:///docs.example.test/a",
        "HTTPS:docs.example.test",
    ] {
        let mut call = intent(None);
        call.target_url = Some(url.to_owned());
        assert!(
            matches!(
                site_denied(&ctx, Phase::Initial, "codex", Some(&call)),
                Ok(true)
            ),
            "{url}"
        );
    }
    for url in [
        "about:blank",
        "file:///docs.example.test",
        "data:text/html,x",
    ] {
        assert!(call_deny_selectors(None, Some(url)).is_empty(), "{url}");
    }
    assert_eq!(
        call_deny_selectors(Some("https://docs.example.test"), Some("https:other.test")),
        deny_selectors(Some("https://docs.example.test")),
        "a written origin is the call's site"
    );
}

#[test]
fn an_origin_that_cannot_be_canonicalized_names_no_site() {
    for origin in [
        "https://docs.example.test:https",
        "https://docs.example.test:99999",
        "https://docs%2gexample.test",
        "https://docs.example.test%2",
        "https://docs%00.example.test",
        "https://docs%3a1.example.test",
        "https://[::1",
        "https://[::1]x",
        "https://user@",
        "ftp://docs.example.test",
    ] {
        assert!(deny_scope(Some(origin)).is_none(), "{origin}");
    }
}

#[test]
fn a_deny_is_filed_under_the_site_its_live_lookup_checks() {
    // No written origin: the card and the lookup both use the loaded origin.
    let url_only = json!({
        "intent": "browser.navigation",
        "target_origin": null,
        "target_url": "https:docs.example.test/",
    });
    let card = offer(Some(&url_only)).expect("offer");
    assert_eq!(card["site"], json!("https://docs.example.test"));
    let site = select(Some(&url_only), &pick("deny-site", "always"))
        .expect("request")
        .expect("pick");
    assert_eq!(
        site["artifact_id"],
        json!(call_deny_selectors(None, Some("https:docs.example.test/"))[0])
    );
    // A written origin keeps its precedence over the target URL.
    let both = json!({
        "intent": "browser.navigation",
        "target_origin": "https://shop.example.test",
        "target_url": "https://other.test/",
    });
    assert_eq!(
        offer(Some(&both)).expect("offer")["site"],
        json!("https://shop.example.test")
    );
    let no_site = json!({"intent": "browser.navigation", "target_url": "about:blank"});
    assert!(offer(Some(&no_site)).is_none());
    assert_eq!(
        select(Some(&no_site), &pick("deny-site", "always")).expect("request"),
        Err("browser_site_deny_unavailable")
    );
}
